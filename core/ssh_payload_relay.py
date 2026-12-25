"""Local asyncio TCP/TLS HTTP-Payload & WebSocket-Upgrade relay for SSH tunnels.

Allows sing-box's native ``ssh`` outbound to connect through custom HTTP
CONNECT payloads, SSH-WS (``Upgrade: websocket``) endpoints, or raw TLS/SNI
tunnels (HTTP Injector / NetMod style) by listening on ``127.0.0.1:<port>``
and performing the proxy/TLS handshake on a single-threaded asyncio event loop
before piping raw SSH bytes (avoiding OpenSSL multi-thread SSLSocket hazards).

Also supports multi-host SSH rotation with persistent daily per-host byte
quota tracking, handshake failover, zero-bundle stall detection, and strict
daily quota bundle protection.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import datetime
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import socket
import ssl
import tempfile
import threading
import time
from typing import Any, Callable, Optional


_SPLIT_RE = re.compile(r"(\[delay_split\]|\[split\])", re.IGNORECASE)
_MAX_HANDSHAKE_ATTEMPTS = 5
_FLUSH_BYTES_THRESHOLD = 512 * 1024  # 512 KB
_FLUSH_INTERVAL_S = 5.0
_QUOTA_BLOCK_LOG_INTERVAL_S = 15.0

_FILE_LOCKS_GUARD = threading.Lock()
_FILE_LOCKS: dict[str, threading.RLock] = {}


def _get_path_lock(path: Path) -> threading.RLock:
    key = str(path.resolve())
    with _FILE_LOCKS_GUARD:
        lock = _FILE_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _FILE_LOCKS[key] = lock
        return lock


class _NonRetryableProxyError(ConnectionError):
    """Raised when the upstream proxy explicitly rejects the payload with a non-transient 4xx."""


class _StrictQuotaExhaustedError(ConnectionError):
    """Raised when all rotation hosts reached their daily quota and strict mode is enabled."""


@dataclass(frozen=True)
class HostEntry:
    """Normalized rotation host entry."""

    host: str
    sni: str = ""
    port: int = 0
    key: str = ""


class QuotaTracker:
    """Persistent daily per-host byte tracker backed by an atomic JSON file."""

    def __init__(
        self,
        quota_file: Path | str | None,
        profile_key: str,
        *,
        date_fn: Callable[[], str] | None = None,
        monotonic_fn: Callable[[], float] | None = None,
    ):
        self.quota_file = Path(quota_file) if quota_file else None
        self.profile_key = (profile_key or "default").strip() or "default"
        self._date_fn = date_fn or (lambda: datetime.date.today().isoformat())
        self._monotonic_fn = monotonic_fn or time.monotonic

        self._lock = threading.RLock()
        self._date: str = self._date_fn()
        self._usage: dict[str, int] = {}
        self._unflushed_bytes: int = 0
        self._rollover_dirty: bool = False
        self._last_flush_ts: float = self._monotonic_fn()

        self._load_initial()

    def _load_initial(self) -> None:
        if self.quota_file is None or not self.quota_file.exists():
            return
        file_lock = _get_path_lock(self.quota_file)
        with file_lock:
            try:
                raw = self.quota_file.read_text(encoding="utf-8")
                data = json.loads(raw)
            except Exception:
                return
            if not isinstance(data, dict):
                return
            today = self._date_fn()
            file_date = str(data.get("date") or "")
            if file_date != today:
                # Date rolled over since last session; start fresh for today.
                with self._lock:
                    self._date = today
                    self._usage.clear()
                    if file_date:
                        self._rollover_dirty = True
                return
            profiles = data.get("profiles")
            if isinstance(profiles, dict):
                prof_map = profiles.get(self.profile_key)
                if isinstance(prof_map, dict):
                    with self._lock:
                        self._date = today
                        for hk, val in prof_map.items():
                            try:
                                iv = int(val)
                                if iv >= 0:
                                    self._usage[str(hk)] = iv
                            except (TypeError, ValueError):
                                continue

    def _check_rollover_locked(self) -> bool:
        today = self._date_fn()
        if today != self._date:
            self._date = today
            self._usage.clear()
            self._unflushed_bytes = 0
            self._rollover_dirty = True
            return True
        return False

    def ensure_current_date(self) -> bool:
        with self._lock:
            rolled = self._check_rollover_locked()
        if rolled and self.quota_file is not None:
            self.flush(force=True)
        return rolled

    def get_bytes(self, host_key: str) -> int:
        rolled = False
        with self._lock:
            rolled = self._check_rollover_locked()
            val = int(self._usage.get(host_key, 0))
        if rolled and self.quota_file is not None:
            self.flush(force=True)
        return val

    def add_bytes(self, host_key: str, delta: int) -> int:
        if delta <= 0:
            return self.get_bytes(host_key)
        need_flush = False
        with self._lock:
            rolled = self._check_rollover_locked()
            new_val = int(self._usage.get(host_key, 0)) + int(delta)
            self._usage[host_key] = new_val
            self._unflushed_bytes += int(delta)
            now = self._monotonic_fn()
            if (
                rolled
                or self._unflushed_bytes >= _FLUSH_BYTES_THRESHOLD
                or (now - self._last_flush_ts) >= _FLUSH_INTERVAL_S
            ):
                need_flush = True
        if need_flush and self.quota_file is not None:
            self.flush(force=False)
        return new_val

    def flush(self, force: bool = False) -> None:
        if self.quota_file is None:
            with self._lock:
                self._check_rollover_locked()
                now = self._monotonic_fn()
                has_unflushed = self._unflushed_bytes > 0 or self._rollover_dirty
                if not has_unflushed:
                    self._last_flush_ts = now
                    return
                if (
                    not force
                    and not self._rollover_dirty
                    and self._unflushed_bytes < _FLUSH_BYTES_THRESHOLD
                    and (now - self._last_flush_ts) < _FLUSH_INTERVAL_S
                ):
                    return
                self._unflushed_bytes = 0
                self._rollover_dirty = False
                self._last_flush_ts = now
            return

        file_lock = _get_path_lock(self.quota_file)
        with file_lock:
            with self._lock:
                self._check_rollover_locked()
                now = self._monotonic_fn()
                has_unflushed = self._unflushed_bytes > 0 or self._rollover_dirty
                if not has_unflushed:
                    self._last_flush_ts = now
                    return
                if (
                    not force
                    and not self._rollover_dirty
                    and self._unflushed_bytes < _FLUSH_BYTES_THRESHOLD
                    and (now - self._last_flush_ts) < _FLUSH_INTERVAL_S
                ):
                    return
                snap_date = self._date
                snap_usage = dict(self._usage)
                self._unflushed_bytes = 0
                self._rollover_dirty = False
                self._last_flush_ts = now

            disk_profiles: dict[str, dict[str, int]] = {}
            if self.quota_file.exists():
                try:
                    existing = json.loads(self.quota_file.read_text(encoding="utf-8"))
                    if isinstance(existing, dict) and str(existing.get("date") or "") == snap_date:
                        raw_profiles = existing.get("profiles")
                        if isinstance(raw_profiles, dict):
                            for pk, pval in raw_profiles.items():
                                if isinstance(pval, dict):
                                    disk_profiles[str(pk)] = dict(pval)
                except Exception:
                    disk_profiles = {}

            if snap_usage:
                disk_profiles[self.profile_key] = snap_usage
            else:
                disk_profiles.pop(self.profile_key, None)

            out_obj = {
                "version": 1,
                "date": snap_date,
                "profiles": disk_profiles,
            }
            self.quota_file.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                prefix=".ssh_quota_",
                suffix=".tmp",
                dir=str(self.quota_file.parent),
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(out_obj, f, indent=2)
                os.replace(tmp_name, self.quota_file)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise


def _split_host_port_spec(spec: str) -> tuple[str, int | None]:
    raw = (spec or "").strip()
    if not raw:
        return "", None
    if raw.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", raw)
        if m:
            p = int(m.group(2)) if m.group(2) else None
            if p is not None and not (1 <= p <= 65535):
                p = None
            return m.group(1).strip(), p
        return raw.strip("[]"), None
    if raw.count(":") == 1:
        h_part, p_part = raw.rsplit(":", 1)
        if p_part.isdigit():
            p = int(p_part)
            return h_part.strip(), (p if 1 <= p <= 65535 else None)
    return raw, None


def expand_payload_template(
    template: str,
    target_host: str,
    target_port: int,
    sni: str = "",
) -> list[tuple[bytes, float]]:
    """Expand an HTTP Injector style payload template into ``(chunk, delay_s)`` steps."""
    raw = (template or "").strip()
    if not raw:
        return []

    host_port = f"{target_host}:{target_port}"
    effective_sni = (sni or target_host).strip()

    replacements = [
        ("[host_port]", host_port),
        ("[host]", target_host),
        ("[port]", str(target_port)),
        ("[sni]", effective_sni),
        ("[protocol]", "HTTP/1.1"),
        ("[crlf]", "\r\n"),
        ("[lfcr]", "\n\r"),
        ("[cr]", "\r"),
        ("[lf]", "\n"),
    ]
    text = raw
    for token, value in replacements:
        text = re.sub(re.escape(token), lambda _m, v=value: v, text, flags=re.IGNORECASE)

    if not (text.endswith("\r\n\r\n") or text.endswith("\n\n")):
        if text.endswith("\r\n"):
            text += "\r\n"
        elif text.endswith("\n"):
            text += "\n"
        else:
            text += "\r\n\r\n"

    parts = _SPLIT_RE.split(text)
    steps: list[tuple[bytes, float]] = []
    pending_delay = 0.0
    for part in parts:
        low = part.lower()
        if low == "[split]":
            pending_delay = max(pending_delay, 0.01)
        elif low == "[delay_split]":
            pending_delay = max(pending_delay, 0.06)
        elif part:
            steps.append((part.encode("utf-8", errors="replace"), pending_delay))
            pending_delay = 0.0
    return steps


def _extract_ssh_banner_tag(data: bytes) -> str:
    if len(data) < 4 or not data.startswith(b"SSH-"):
        return ""
    head = data[:64].decode("latin-1", errors="replace")
    return head.split("\r", 1)[0].split("\n", 1)[0].strip()


def _abort_writer(w: Optional[asyncio.StreamWriter]) -> None:
    if w is None:
        return
    try:
        tr = getattr(w, "transport", None)
        if tr is not None:
            tr.abort()
            return
    except Exception:
        pass
    try:
        w.close()
    except Exception:
        pass


class SshPayloadRelay:
    """Localhost asyncio TCP/TLS relay that upgrades an upstream connection for sing-box SSH."""

    def __init__(
        self,
        proxy_host: str,
        proxy_port: int,
        target_host: str,
        target_port: int,
        payload: str = "",
        use_tls: bool = False,
        sni: str = "",
        allow_insecure: bool = True,
        connect_host: str = "",
        log_callback: Optional[Callable[[str], None]] = None,
        hosts: list[dict[str, Any] | str] | None = None,
        resolved_hosts: dict[str, list[str]] | None = None,
        host_daily_mb: float = 0.0,
        strict_daily_quota: bool | None = None,
        quota_file: Path | str | None = None,
        profile_id: str = "",
        stall_timeout_s: float | None = None,
        cooldown_s: float = 60.0,
        date_fn: Callable[[], str] | None = None,
        monotonic_fn: Callable[[], float] | None = None,
    ):
        self.proxy_host = (proxy_host or "").strip()
        self.connect_host = (connect_host or "").strip() or self.proxy_host
        self.proxy_port = int(proxy_port or 80)
        self.target_host = (target_host or "").strip()
        self.target_port = int(target_port or 22)
        self.payload = payload or ""
        self.use_tls = bool(use_tls)
        self.sni = (sni or "").strip()
        self.allow_insecure = bool(allow_insecure)
        self._log = log_callback

        try:
            mb_val = float(host_daily_mb or 0.0)
            if not math.isfinite(mb_val) or mb_val <= 0.0:
                mb_val = 0.0
        except (TypeError, ValueError):
            mb_val = 0.0
        self.host_daily_mb: float = mb_val
        self.strict_daily_quota: bool = (
            bool(self.host_daily_mb > 0.0)
            if strict_daily_quota is None
            else bool(strict_daily_quota)
        )
        self._quota_bytes: int = int(round(self.host_daily_mb * 1024 * 1024)) if self.host_daily_mb > 0.0 else 0

        self._stall_explicit: bool = stall_timeout_s is not None
        if stall_timeout_s is None:
            self.stall_timeout_s = 12.0
        else:
            self.stall_timeout_s = max(0.0, float(stall_timeout_s))
        self.cooldown_s: float = max(0.0, float(cooldown_s))
        self._date_fn = date_fn or (lambda: datetime.date.today().isoformat())
        self._monotonic_fn = monotonic_fn or time.monotonic

        self._effective_hosts: list[HostEntry] = self._normalize_hosts(hosts)
        self._cached_targets_by_host: dict[str, list[str]] = {}
        if isinstance(resolved_hosts, dict):
            for k, ips in resolved_hosts.items():
                hk = str(k or "").strip().strip("[]").lower()
                clean_ips = [str(ip).strip() for ip in (ips or []) if str(ip).strip()]
                if hk and clean_ips:
                    self._cached_targets_by_host[hk] = clean_ips
        if self.connect_host and self.proxy_host:
            ch_clean = self.connect_host.strip("[]")
            ph_key = self.proxy_host.strip("[]").lower()
            try:
                ipaddress.ip_address(ch_clean)
                if ph_key not in self._cached_targets_by_host:
                    self._cached_targets_by_host[ph_key] = [ch_clean]
            except ValueError:
                pass

        self._cached_targets: list[str] = list(
            self._cached_targets_by_host.get(self.proxy_host.strip("[]").lower(), [])
        )

        clean_pid = (profile_id or "").strip()
        if not clean_pid:
            hosts_sig = ",".join(h.host.lower() for h in self._effective_hosts)
            clean_pid = f"{self.target_host}:{self.target_port}|{hosts_sig}"
        self.profile_key = clean_pid
        self._tracker = QuotaTracker(
            quota_file,
            self.profile_key,
            date_fn=self._date_fn,
            monotonic_fn=self._monotonic_fn,
        )

        self._lock = threading.RLock()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._server: Optional[asyncio.AbstractServer] = None
        self._stop_requested = False
        self._cooldown_until: dict[str, float] = {}
        self._last_quota_blocked_log_ts: float = -1e9
        self.port: int = 0

    def _normalize_hosts(self, hosts: list[dict[str, Any] | str] | None) -> list[HostEntry]:
        raw_items: list[tuple[str, str, int]] = []
        for item in hosts or []:
            h_str = ""
            s_str = ""
            p_int = 0
            if isinstance(item, dict):
                h_raw = str(item.get("host") or "").strip()
                h_str, parsed_p = _split_host_port_spec(h_raw)
                s_str = str(item.get("sni") or "").strip()
                raw_p = item.get("port")
                try:
                    cand = int(raw_p) if raw_p not in (None, "", 0) else (parsed_p or 0)
                    if 1 <= cand <= 65535:
                        p_int = cand
                except (TypeError, ValueError):
                    p_int = parsed_p or 0
            elif isinstance(item, str):
                h_str, parsed_p = _split_host_port_spec(item)
                p_int = parsed_p or 0
            if not h_str:
                continue
            eff_port = p_int if (1 <= p_int <= 65535) else self.proxy_port
            raw_items.append((h_str, s_str, eff_port))

        if not raw_items:
            fallback_h, parsed_p = _split_host_port_spec(self.proxy_host)
            if not fallback_h:
                fallback_h = self.connect_host or "127.0.0.1"
            eff_port = self.proxy_port or parsed_p or 80
            raw_items.append((fallback_h, self.sni, eff_port))

        name_counts: dict[str, int] = {}
        for h_str, _s_str, _eff_port in raw_items:
            hk = h_str.strip("[]").lower()
            name_counts[hk] = name_counts.get(hk, 0) + 1

        entries: list[HostEntry] = []
        for h_str, s_str, eff_port in raw_items:
            hk = h_str.strip("[]").lower()
            key = f"{hk}:{eff_port}" if name_counts[hk] > 1 else hk
            entries.append(HostEntry(host=h_str, sni=s_str, port=eff_port, key=key))
        return entries

    def _emit(self, message: str) -> None:
        if self._log:
            try:
                self._log(message)
            except Exception:
                pass

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._server is not None and not self._stop_requested

    @staticmethod
    def _tune_socket(writer: asyncio.StreamWriter) -> None:
        try:
            sock = writer.get_extra_info("socket")
            if sock is not None:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass

    def _build_ssl_context(self, host: str = "", sni: str = "") -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        eff_host = (host or self.proxy_host).strip()
        eff_sni = (sni or self.sni).strip()
        if self.allow_insecure or (eff_sni and eff_sni.lower() != eff_host.lower()):
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def _resolve_connect_targets(self) -> list[str]:
        host = self.connect_host.strip("[]")
        if not host:
            return []
        try:
            ipaddress.ip_address(host)
            return [host]
        except ValueError:
            pass
        try:
            infos = socket.getaddrinfo(host, self.proxy_port, socket.AF_INET, socket.SOCK_STREAM)
            v4s: list[str] = []
            for info in infos:
                ip = str(info[4][0])
                if ip not in v4s:
                    v4s.append(ip)
            if v4s:
                self._cached_targets = v4s
                return v4s
        except OSError:
            pass
        if self._cached_targets:
            return list(self._cached_targets)
        return [host]

    def _resolve_connect_targets_for_host(self, entry: HostEntry) -> list[str]:
        if len(self._effective_hosts) == 1 and self.connect_host and self.connect_host != self.proxy_host:
            return self._resolve_connect_targets()
        host = entry.host.strip("[]")
        if not host:
            return []
        try:
            ipaddress.ip_address(host)
            return [host]
        except ValueError:
            pass
        cache_key = host.lower()
        cached = self._cached_targets_by_host.get(cache_key)
        if cached:
            return list(cached)
        try:
            infos = socket.getaddrinfo(host, entry.port or self.proxy_port, socket.AF_INET, socket.SOCK_STREAM)
            v4s: list[str] = []
            for info in infos:
                ip = str(info[4][0])
                if ip not in v4s:
                    v4s.append(ip)
            if v4s:
                self._cached_targets_by_host[cache_key] = v4s
                return v4s
        except OSError:
            pass
        return [host]

    def _select_candidate_hosts(self) -> list[HostEntry]:
        self._tracker.ensure_current_date()
        now = self._monotonic_fn()

        if self._quota_bytes > 0:
            under_quota = [
                h for h in self._effective_hosts
                if self._tracker.get_bytes(h.key) < self._quota_bytes
            ]
            if not under_quota:
                if self.strict_daily_quota:
                    msg = (
                        "All SSH rotation hosts reached their daily quota today — "
                        "paused until midnight to protect your main bundle"
                    )
                    if (now - self._last_quota_blocked_log_ts) >= _QUOTA_BLOCK_LOG_INTERVAL_S:
                        self._last_quota_blocked_log_ts = now
                        self._emit(msg)
                    raise _StrictQuotaExhaustedError(msg)
                # Non-strict fallback: sort by (in_cooldown, used_bytes_today, original_index)
                indexed = list(enumerate(self._effective_hosts))
                indexed.sort(
                    key=lambda pair: (
                        1 if self._cooldown_until.get(pair[1].key, 0.0) > now else 0,
                        self._tracker.get_bytes(pair[1].key),
                        pair[0],
                    )
                )
                return [h for _idx, h in indexed]
        else:
            under_quota = list(self._effective_hosts)

        ready = [h for h in under_quota if self._cooldown_until.get(h.key, 0.0) <= now]
        if ready:
            return ready
        return sorted(under_quota, key=lambda h: self._cooldown_until.get(h.key, 0.0))

    def _pick_next_eligible_host(self, exclude_key: str) -> HostEntry | None:
        now = self._monotonic_fn()
        candidates = [h for h in self._effective_hosts if h.key != exclude_key]
        if self._quota_bytes > 0:
            candidates = [h for h in candidates if self._tracker.get_bytes(h.key) < self._quota_bytes]
        if not candidates:
            return None
        for h in candidates:
            if self._cooldown_until.get(h.key, 0.0) <= now:
                return h
        return candidates[0]

    async def _handshake_once(
        self,
        entry: HostEntry,
        dial_host: str,
        client_banner: bytes,
        attempt_idx: int,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes, bool]:
        eff_sni = (entry.sni or entry.host).strip()
        ssl_ctx = self._build_ssl_context(entry.host, eff_sni) if self.use_tls else None
        steps = expand_payload_template(
            self.payload,
            target_host=self.target_host,
            target_port=self.target_port,
            sni=eff_sni,
        )
        upstream_writer: Optional[asyncio.StreamWriter] = None
        try:
            kw: dict[str, Any] = {}
            if ssl_ctx is not None:
                kw["ssl"] = ssl_ctx
                kw["server_hostname"] = eff_sni or None
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(dial_host, entry.port, **kw),
                timeout=5.0,
            )
            self._tune_socket(upstream_writer)

            initial_server_bytes = b""
            banner_sent = False

            if steps:
                for chunk, delay_s in steps:
                    if delay_s > 0:
                        await asyncio.sleep(delay_s)
                    upstream_writer.write(chunk)
                    await upstream_writer.drain()

                buf = b""
                first_line = ""
                while b"\r\n\r\n" not in buf and len(buf) < 16384:
                    data = await asyncio.wait_for(upstream_reader.read(4096), timeout=7.0)
                    if not data:
                        raise ConnectionError("Upstream closed before completing HTTP payload handshake")
                    buf += data
                    if buf.startswith(b"SSH-"):
                        initial_server_bytes = buf
                        buf = b""
                        break

                if buf:
                    sep_idx = buf.find(b"\r\n\r\n")
                    if sep_idx == -1:
                        raise ConnectionError("HTTP payload response header exceeded 16 KiB")
                    header_bytes = buf[:sep_idx]
                    leftover = buf[sep_idx + 4 :]
                    first_line = header_bytes.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
                    parts = first_line.split()
                    status_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
                    if status_code != 101 and not (200 <= status_code < 300):
                        if 400 <= status_code < 500 and status_code not in (408, 429):
                            raise _NonRetryableProxyError(f"Proxy rejected SSH payload: {first_line}")
                        raise ConnectionError(f"Transient proxy error ({first_line})")
                    initial_server_bytes = leftover

                # Replay client SSH banner and confirm upstream sends its SSH server banner
                # (catches Cloudflare/nginx/Dropbear post-101 2s silent EOFs and retries transparently)
                if client_banner:
                    upstream_writer.write(client_banner)
                    await upstream_writer.drain()
                    banner_sent = True
                    if not initial_server_bytes.startswith(b"SSH-"):
                        srv_data = await asyncio.wait_for(upstream_reader.read(4096), timeout=3.5)
                        if not srv_data:
                            raise ConnectionError(
                                f"Upstream closed after {first_line or 'handshake'} before SSH banner"
                            )
                        initial_server_bytes += srv_data

                banner_tag = _extract_ssh_banner_tag(initial_server_bytes)
                suffix = f" [{banner_tag}]" if banner_tag else ""
                retry_note = f" (attempt {attempt_idx + 1})" if attempt_idx > 0 else ""
                self._emit(
                    f"[ModBox] SSH payload handshake OK ({first_line or 'SSH'} via {dial_host}:{entry.port})"
                    f"{suffix}{retry_note}"
                )
            elif client_banner:
                upstream_writer.write(client_banner)
                await upstream_writer.drain()
                banner_sent = True

            return upstream_reader, upstream_writer, initial_server_bytes, banner_sent
        except Exception:
            if upstream_writer is not None:
                _abort_writer(upstream_writer)
            raise

    async def _open_and_handshake(
        self,
        client_banner: bytes,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes, bool, HostEntry]:
        candidates = self._select_candidate_hosts()
        multi_host = len(self._effective_hosts) > 1

        if not multi_host:
            entry = candidates[0]
            targets = self._resolve_connect_targets_for_host(entry) or [entry.host]
            last_exc: Exception | None = None
            for attempt in range(_MAX_HANDSHAKE_ATTEMPTS):
                if self._stop_requested:
                    raise ConnectionError("Relay stopped")
                dial_host = targets[attempt % len(targets)]
                try:
                    ur, uw, srv_b, b_sent = await self._handshake_once(entry, dial_host, client_banner, attempt)
                    return ur, uw, srv_b, b_sent, entry
                except _NonRetryableProxyError:
                    raise
                except (asyncio.TimeoutError, TimeoutError, ConnectionError, OSError, ssl.SSLError) as exc:
                    last_exc = exc
                    if attempt + 1 < _MAX_HANDSHAKE_ATTEMPTS and not self._stop_requested:
                        self._emit(f"[ModBox] SSH handshake attempt {attempt + 1} retrying: {exc}")
                        await asyncio.sleep(0.2)
                        continue
                    raise
            assert last_exc is not None
            raise last_exc

        last_exc = None
        for idx, entry in enumerate(candidates):
            if self._stop_requested:
                raise ConnectionError("Relay stopped")
            targets = self._resolve_connect_targets_for_host(entry) or [entry.host]
            attempts_for_host = min(2, max(1, len(targets)))
            for attempt in range(attempts_for_host):
                if self._stop_requested:
                    raise ConnectionError("Relay stopped")
                dial_host = targets[attempt % len(targets)]
                try:
                    ur, uw, srv_b, b_sent = await self._handshake_once(entry, dial_host, client_banner, attempt)
                    return ur, uw, srv_b, b_sent, entry
                except (asyncio.TimeoutError, TimeoutError, ConnectionError, OSError, ssl.SSLError) as exc:
                    last_exc = exc
                    if attempt + 1 < attempts_for_host and not self._stop_requested:
                        await asyncio.sleep(0.1)
                        continue
                    break

            self._cooldown_until[entry.key] = self._monotonic_fn() + self.cooldown_s
            if idx + 1 < len(candidates):
                next_entry = candidates[idx + 1]
                self._emit(
                    f"[SSH-Rotate] Host {entry.host} handshake failed ({last_exc}) -> failing over to {next_entry.host}"
                )
                continue
        if last_exc is not None:
            raise last_exc
        raise ConnectionError("All SSH rotation hosts failed")

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        self._tune_socket(client_writer)
        upstream_writer: Optional[asyncio.StreamWriter] = None
        watchdog_task: Optional[asyncio.Task[None]] = None
        started_at = self._monotonic_fn()
        try:
            # Fast check before reading client banner or opening any upstream socket
            self._select_candidate_hosts()

            client_banner = b""
            try:
                client_banner = await asyncio.wait_for(client_reader.read(256), timeout=2.0)
            except (asyncio.TimeoutError, TimeoutError):
                client_banner = b""

            upstream_reader, upstream_writer, initial_server_bytes, banner_sent, active_host = (
                await self._open_and_handshake(client_banner)
            )

            if initial_server_bytes:
                client_writer.write(initial_server_bytes)
                await client_writer.drain()
            if client_banner and not banner_sent:
                upstream_writer.write(client_banner)
                await upstream_writer.drain()

            stats = {"up": len(client_banner), "down": len(initial_server_bytes)}
            quota_triggered = False
            aborted = False
            tx_waiting_since: Optional[float] = None

            def _abort_pair() -> None:
                nonlocal aborted
                aborted = True
                _abort_writer(upstream_writer)
                _abort_writer(client_writer)

            def _trigger_quota_rotation(new_used: int) -> None:
                nonlocal quota_triggered
                if quota_triggered:
                    return
                quota_triggered = True
                next_h = self._pick_next_eligible_host(active_host.key)
                if next_h is None and not self.strict_daily_quota:
                    return
                self._tracker.flush(force=True)
                used_mb = new_used / (1024 * 1024)
                limit_mb = self.host_daily_mb
                if next_h is not None:
                    self._emit(
                        f"[SSH-Rotate] Host {active_host.host} reached daily limit "
                        f"({used_mb:.1f} MB / {limit_mb:.1f} MB) -> switching to {next_h.host}"
                    )
                elif self.strict_daily_quota:
                    self._last_quota_blocked_log_ts = self._monotonic_fn()
                    self._emit(
                        "All SSH rotation hosts reached their daily quota today — "
                        "paused until midnight to protect your main bundle"
                    )
                _abort_pair()

            init_total = len(client_banner) + len(initial_server_bytes)
            if init_total > 0:
                init_used = self._tracker.add_bytes(active_host.key, init_total)
                if self._quota_bytes > 0 and init_used >= self._quota_bytes:
                    _trigger_quota_rotation(init_used)
                    if aborted:
                        return

            async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter, key: str) -> None:
                nonlocal tx_waiting_since
                try:
                    while not self._stop_requested and not aborted:
                        data = await src.read(32768)
                        if not data:
                            break
                        stats[key] += len(data)
                        if key == "up":
                            if tx_waiting_since is None:
                                tx_waiting_since = self._monotonic_fn()
                        else:
                            tx_waiting_since = None

                        new_used = self._tracker.add_bytes(active_host.key, len(data))
                        if self._quota_bytes > 0 and new_used >= self._quota_bytes:
                            _trigger_quota_rotation(new_used)
                            if aborted:
                                break

                        dst.write(data)
                        await dst.drain()
                except Exception:
                    pass
                finally:
                    if not aborted:
                        try:
                            if dst.can_write_eof():
                                dst.write_eof()
                        except Exception:
                            pass

            async def stall_watchdog() -> None:
                interval = min(1.0, max(0.02, self.stall_timeout_s / 3.0))
                try:
                    while not self._stop_requested and not aborted:
                        await asyncio.sleep(interval)
                        if self._stop_requested or aborted:
                            break
                        if tx_waiting_since is not None:
                            now = self._monotonic_fn()
                            if (now - tx_waiting_since) >= self.stall_timeout_s:
                                self._cooldown_until[active_host.key] = now + self.cooldown_s
                                next_h = self._pick_next_eligible_host(active_host.key)
                                if next_h is not None:
                                    self._emit(
                                        f"[SSH-Rotate] Host {active_host.host} stalled (0 RX after TX) "
                                        f"-> switching to {next_h.host}"
                                    )
                                else:
                                    self._emit(
                                        f"[SSH-Rotate] Host {active_host.host} stalled (0 RX after TX) "
                                        f"-> closing stalled tunnel"
                                    )
                                _abort_pair()
                                break
                except asyncio.CancelledError:
                    pass

            if self.stall_timeout_s > 0 and (len(self._effective_hosts) > 1 or self._stall_explicit):
                watchdog_task = asyncio.create_task(stall_watchdog())

            await asyncio.gather(
                pipe(client_reader, upstream_writer, "up"),
                pipe(upstream_reader, client_writer, "down"),
            )
            if not self._stop_requested:
                elapsed = self._monotonic_fn() - started_at
                self._emit(
                    f"[ModBox] SSH tunnel stream closed after {elapsed:.1f}s "
                    f"(up={stats['up'] // 1024} KB, down={stats['down'] // 1024} KB)"
                )
        except _StrictQuotaExhaustedError:
            # Already emitted rate-limited user-facing message inside _select_candidate_hosts.
            pass
        except Exception as exc:
            if not self._stop_requested:
                msg = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
                self._emit(f"[ModBox] SSH payload relay error: {msg}")
        finally:
            if watchdog_task is not None and not watchdog_task.done():
                watchdog_task.cancel()
                try:
                    await watchdog_task
                except Exception:
                    pass
            try:
                self._tracker.flush(force=True)
            except Exception:
                pass
            for w in (client_writer, upstream_writer):
                if w is not None:
                    try:
                        w.close()
                    except Exception:
                        pass

    def start(self) -> int:
        self.stop()
        with self._lock:
            self._stop_requested = False
            ready = threading.Event()
            err_box: list[BaseException] = []

            def _run() -> None:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                self._loop = loop

                async def _boot() -> None:
                    self._server = await asyncio.start_server(self._handle_client, "127.0.0.1", 0)
                    sock: socket.socket = self._server.sockets[0]
                    self.port = int(sock.getsockname()[1])

                try:
                    loop.run_until_complete(_boot())
                except BaseException as exc:
                    err_box.append(exc)
                    ready.set()
                    loop.close()
                    return
                ready.set()
                try:
                    loop.run_forever()
                finally:
                    try:
                        if self._server is not None:
                            self._server.close()
                            loop.run_until_complete(self._server.wait_closed())
                    except Exception:
                        pass
                    pending = asyncio.all_tasks(loop)
                    for t in pending:
                        t.cancel()
                    if pending:
                        loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                    loop.close()

            self._thread = threading.Thread(
                target=_run,
                name="ssh-payload-relay",
                daemon=True,
            )
            self._thread.start()
            ready.wait(timeout=4.0)
            if err_box:
                raise RuntimeError(f"Failed to start SSH payload relay: {err_box[0]}")
            if not self.port:
                raise RuntimeError("SSH payload relay failed to bind localhost port")

            mode = "TLS+" if self.use_tls else ""
            mode += "Payload" if self.payload.strip() else "Raw"
            host_desc = (
                ", ".join(f"{h.host}:{h.port}" for h in self._effective_hosts)
                if len(self._effective_hosts) > 1
                else f"{self.proxy_host}:{self.proxy_port}"
            )
            quota_desc = f", daily_limit={self.host_daily_mb:g}MB/host" if self.host_daily_mb > 0 else ""
            self._emit(
                f"[ModBox] SSH {mode} relay listening on 127.0.0.1:{self.port} -> "
                f"{host_desc} (target {self.target_host}:{self.target_port}{quota_desc})"
            )
            return self.port

    def stop(self) -> None:
        with self._lock:
            self._stop_requested = True
            loop = self._loop
            thread = self._thread
            srv = self._server
            self._loop = None
            self._thread = None
            self._server = None
            self.port = 0

        if loop and loop.is_running():
            def _shutdown() -> None:
                if srv is not None:
                    try:
                        srv.close()
                    except Exception:
                        pass
                loop.stop()

            try:
                loop.call_soon_threadsafe(_shutdown)
            except Exception:
                pass
        if thread and thread.is_alive():
            thread.join(timeout=2.0)
        try:
            self._tracker.flush(force=True)
        except Exception:
            pass
