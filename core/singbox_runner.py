"""sing-box subprocess runner: pipes config via stdin, tracks runtime, streams logs."""

from __future__ import annotations

import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, Any

from core.config_builder import (
    build_singbox_config,
    extract_all_needed_profile_ids,
    extract_profile_endpoints,
    extract_referenced_split_profile_ids,
    resolve_server_ipv4s,
    resolve_server_ipv6s,
)
from core.helper_service import HelperClient
from core.masque_relay import MASQUE_DIRECT_HOSTS, MasqueRelay, find_usque_binary
from core.ssh_payload_relay import SshPayloadRelay
from core.win_job import assign_process_to_job

if TYPE_CHECKING:
    from core.registry import AppContext


CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_CONSOLE = 0x00000010
DEFAULT_REALITY_ALT_PORT: int | None = None
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_WINTUN_BUSY_NEEDLES = (
    "already exists",
    "element not found",
    "open existing adapter",
    "configure tun interface",
    "create adapter",
    "open interface take too much time",
    "did not become ready",
)


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text or "").strip()


def _is_wintun_busy_error(err_text: str, startup_lines: list[str] | None = None) -> bool:
    """Return True if startup logs or error text indicate a Wintun ghost/busy adapter failure."""
    parts = [_strip_ansi(err_text or "")]
    if startup_lines:
        parts.extend(_strip_ansi(str(ln or "")) for ln in startup_lines)
    combined = "\n".join(p for p in parts if p).lower()
    if not combined:
        return False
    return any(needle in combined for needle in _WINTUN_BUSY_NEEDLES)


def _rotate_tun_interface_name(base_name: str, attempt: int) -> str:
    """Return a Windows-safe <=15-char TUN interface name, rotating on retry attempt >= 1."""
    raw = (base_name or "").strip()
    clean_base = raw if raw else "ModBoxVPN"
    if attempt <= 0:
        return clean_base
    suffix = f"-{attempt + 1}"
    sanitized = re.sub(r"[^A-Za-z0-9_-]", "", clean_base) or "ModBoxVPN"
    max_prefix = max(1, 15 - len(suffix))
    prefix = sanitized[:max_prefix].rstrip("-_")
    if not prefix:
        prefix = "ModBoxVPN"[:max_prefix]
    return f"{prefix}{suffix}"


def _apply_tun_interface_name(
    config: dict[str, Any],
    runtime: dict[str, Any],
    interface_name: str,
) -> dict[str, Any]:
    """Update runtime['tun_interface_name'] and every TUN inbound's interface_name in config."""
    runtime["tun_interface_name"] = interface_name
    for inb in config.get("inbounds") or []:
        if isinstance(inb, dict) and inb.get("type") == "tun":
            inb["interface_name"] = interface_name
    return config


def _parse_pnputil_disconnected_devices(output: str) -> list[dict[str, str]]:
    """Parse `pnputil /enum-devices /class Net /disconnected` output into device dicts."""
    devices: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for raw_line in (output or "").splitlines():
        line = raw_line.strip()
        if not line:
            if current:
                devices.append(current)
                current = {}
            continue
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        k_low = key.strip().lower()
        v_str = val.strip()
        if k_low == "instance id":
            if current:
                devices.append(current)
                current = {}
            current["instance_id"] = v_str
        elif k_low == "device description":
            current["description"] = v_str
        elif k_low == "status":
            current["status"] = v_str
    if current:
        devices.append(current)
    return devices


def _is_target_wintun_device(dev: dict[str, str], target_names: list[str]) -> bool:
    """Return True iff device is a disconnected SWD\\Wintun\\* matching one of target_names."""
    inst_id = str(dev.get("instance_id") or "").strip()
    if not inst_id.lower().startswith("swd\\wintun\\"):
        return False
    status_low = str(dev.get("status") or "").strip().lower()
    if status_low not in ("disconnected", "unknown"):
        return False
    desc_low = str(dev.get("description") or "").strip().lower()
    if not desc_low:
        return False
    for raw_name in target_names:
        t = str(raw_name or "").strip().lower()
        if not t:
            continue
        if (
            desc_low == t
            or desc_low == f"{t} tunnel"
            or desc_low.startswith(f"{t} ")
            or desc_low.startswith(f"{t}-")
        ):
            return True
    return False


def _parse_core_semver(version_text: str) -> tuple[int, ...]:
    m = re.search(r"(\d+(?:\.\d+)+)", str(version_text or ""))
    if not m:
        return (0,)
    parts: list[int] = []
    for tok in m.group(1).split("."):
        try:
            parts.append(int(tok))
        except ValueError:
            parts.append(0)
    return tuple(parts) or (0,)


def _probe_singbox_version(path: Path) -> str:
    """Safely probe `sing-box version` for binaries >= 65536 bytes; return '' on error/stub."""
    p = Path(path)
    if not p.exists() or not p.is_file():
        return ""
    try:
        if p.stat().st_size < 65_536:
            return ""
    except OSError:
        return ""
    try:
        res = subprocess.run(
            [str(p), "version"],
            capture_output=True,
            text=True,
            timeout=8,
            creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        if res.returncode != 0:
            return ""
        combined = (res.stdout or "") + "\n" + (res.stderr or "")
        m = re.search(r"(\d+(?:\.\d+)+)", combined)
        return m.group(1) if m else ""
    except (OSError, subprocess.SubprocessError, Exception):
        return ""


def _is_windows_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


class _HelperProcAdapter:
    """Minimal Popen-compatible handle for a sing-box process managed by ModBoxVPNHelper."""

    def __init__(self, pid: int, helper: HelperClient):
        self.pid = int(pid)
        self._helper = helper
        self._lock = threading.RLock()
        self._stopped = False
        self._exit_code: int | None = None
        self._consecutive_errors = 0
        self._first_error_mono: float | None = None
        self._last_ok_mono: float | None = None
        self._poll_ttl_sec: float = 0.6
        self._error_threshold: int = 5
        self._error_window_sec: float = 4.0
        self._stop_wait_event = threading.Event()
        self.stdout = None
        self.stdin = None

    def poll(self) -> int | None:
        with self._lock:
            if self._stopped:
                return self._exit_code if self._exit_code is not None else 0
            now = time.monotonic()
            if (
                self._last_ok_mono is not None
                and self._consecutive_errors == 0
                and 0.0 <= (now - self._last_ok_mono) < self._poll_ttl_sec
            ):
                return None

            try:
                st = self._helper.status()
            except Exception:
                st = {"ok": False, "unavailable": True}
            if not isinstance(st, dict):
                st = {"ok": False, "unavailable": True}

            if st.get("ok"):
                if st.get("running") and int(st.get("pid") or 0) == self.pid:
                    self._consecutive_errors = 0
                    self._first_error_mono = None
                    self._last_ok_mono = time.monotonic()
                    return None
                raw_rc = st.get("last_exit_code")
                try:
                    self._exit_code = int(raw_rc) if raw_rc is not None else 0
                except (TypeError, ValueError):
                    self._exit_code = 0
                self._stopped = True
                self._stop_wait_event.set()
                return self._exit_code

            err_now = time.monotonic()
            self._consecutive_errors += 1
            if self._first_error_mono is None:
                self._first_error_mono = err_now
            if (
                self._consecutive_errors >= self._error_threshold
                and (err_now - self._first_error_mono) >= self._error_window_sec
            ):
                self._exit_code = -1
                self._stopped = True
                self._stop_wait_event.set()
                return -1
            return None

    def wait(self, timeout: float | None = None) -> int:
        deadline = (time.monotonic() + timeout) if timeout is not None else None
        while True:
            rc = self.poll()
            if rc is not None:
                return rc
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise subprocess.TimeoutExpired(cmd="sing-box", timeout=timeout or 0)
                wait_slice = min(1.0, rem)
            else:
                wait_slice = 1.0
            self._stop_wait_event.wait(timeout=wait_slice)

    def mark_stopped(self, exit_code: int = 0) -> None:
        with self._lock:
            self._stopped = True
            if self._exit_code is None:
                self._exit_code = exit_code
            self._stop_wait_event.set()

    def terminate(self) -> None:
        self.mark_stopped(0)
        self._helper.stop_core()

    def kill(self) -> None:
        self.mark_stopped(0)
        self._helper.stop_core()


def _is_windows_shutting_down() -> bool:
    if os.name != "nt":
        return False
    try:
        import ctypes

        # SM_SHUTTINGDOWN = 0x2000
        return bool(ctypes.windll.user32.GetSystemMetrics(0x2000))
    except Exception:
        return False


def _graceful_stop_process(proc: subprocess.Popen[bytes], timeout: float = 3.5) -> None:
    """Stop sing-box cleanly so Wintun closes its TUN adapter without leaving stale handles.

    On Windows, TerminateProcess skips Go's shutdown handler and can leave the Wintun
    adapter stuck for ~15s on rapid reconnect. Sending CTRL_BREAK_EVENT to the hidden
    console via a tiny isolated helper lets sing-box close Wintun cleanly in <1s.
    """
    if proc.poll() is not None:
        return
    is_helper_proc = isinstance(proc, _HelperProcAdapter) or getattr(proc, "_helper", None) is not None
    if os.name == "nt" and not is_helper_proc:
        try:
            if getattr(sys, "frozen", False):
                cmd = [sys.executable, "--ctrl-break", str(int(proc.pid))]
            else:
                helper = (
                    "import ctypes; k=ctypes.windll.kernel32; "
                    f"k.FreeConsole(); k.AttachConsole({int(proc.pid)}) and k.GenerateConsoleCtrlEvent(1, 0)"
                )
                cmd = [sys.executable, "-c", helper]
            subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
                timeout=2.0,
            )
            proc.wait(timeout=timeout)
            return
        except Exception:
            pass
    try:
        proc.terminate()
        proc.wait(timeout=timeout if is_helper_proc else 3.0)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=2.0)
        except Exception:
            pass


def is_port_free(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if os.name == "nt":
            # SO_REUSEADDR on Windows allows binding ports already in use; use exclusive bind.
            so_exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", -5)
            try:
                s.setsockopt(socket.SOL_SOCKET, so_exclusive, 1)
            except OSError:
                pass
        else:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def pick_free_port(preferred: int, host: str = "127.0.0.1") -> int:
    if preferred and is_port_free(preferred, host):
        return preferred
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


class SingboxRunner:
    """Manages official sing-box process lifecycle via `sing-box run -c stdin`."""

    _serializable = False

    def __init__(self, ctx: "AppContext"):
        self.ctx = ctx
        self._lock = threading.RLock()
        self._state_lock = threading.RLock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._reader_thread: threading.Thread | None = None
        self._watcher_thread: threading.Thread | None = None
        self._health_thread: threading.Thread | None = None
        self._health_stop_event: threading.Event | None = None
        self._health_check_interval: float = 15.0
        self._health_probe_timeout: float = 4.0
        self._health_fail_threshold: int = 2
        self._sleep_monitor_thread: threading.Thread | None = None
        self._sleep_monitor_stop_event: threading.Event | None = None
        self._sleep_monitor_interval: float = 5.0
        self._sleep_jump_threshold: float = 15.0
        self._connected_at: float | None = None
        self._active_profile: dict[str, Any] | None = None
        self._runtime: dict[str, Any] = {}
        self._last_config: dict[str, Any] | None = None
        self._last_error: str | None = None
        self._stopping = False
        self._stopping_event = threading.Event()
        self._app_shutting_down = threading.Event()
        self._suspended = False
        self._wake_grace_until: float = 0.0
        self._wake_grace_seconds: float = 20.0
        self._power_reconnect_pending = False
        self._power_resume_lock = threading.Lock()
        self._last_power_resume_mono: float = 0.0
        self._connecting = False
        self._cached_core_version: tuple[str, str] | None = None
        self._cached_core_path: tuple[str, Path | None] | None = None
        self._last_resolved_ips: dict[str, list[str]] = {}
        self._ssh_relay: SshPayloadRelay | None = None
        self._extra_ssh_relays: list[SshPayloadRelay] = []
        self._masque_relay: MasqueRelay | None = None
        self._extra_masque_relays: list[MasqueRelay] = []
        self._mdns_routes: list[tuple[str, int]] = []
        self._session_marker_path = self.ctx.data_dir / "active_session.json"
        self._helper = HelperClient()
        self._helper_managed: bool = False
        self._helper_avail_cache: tuple[float, bool] | None = None
        self._wintun_recovery_active: bool = False

    def invalidate_helper_cache(self) -> None:
        self._helper_avail_cache = None

    def is_helper_available(self) -> bool:
        if os.name != "nt":
            return False
        now = time.monotonic()
        cached = self._helper_avail_cache
        if cached is not None:
            ttl = 5.0 if cached[1] else 1.5
            if 0.0 <= (now - cached[0]) < ttl:
                return cached[1]
        avail = self._helper.is_available()
        self._helper_avail_cache = (time.monotonic(), avail)
        return avail

    def find_core_binary(self) -> Path | None:
        settings = self.ctx.settings_store.load()
        custom = (settings.get("engine", {}).get("core_path") or "").strip()
        cached = self._cached_core_path
        if cached is not None and cached[0] == custom:
            cp = cached[1]
            if cp is None or (cp.exists() and cp.is_file()):
                return cp
        if custom:
            p = Path(custom)
            if p.exists() and p.is_file():
                self._cached_core_path = (custom, p)
                return p
        dyn_bin = self.ctx.data_dir / "bin" / "sing-box.exe"
        has_dyn = dyn_bin.exists() and dyn_bin.is_file()
        bundled_bin: Path | None = None
        for bp in (
            self.ctx.base_dir / "bin" / "sing-box.exe",
            self.ctx.base_dir / "sing-box.exe",
        ):
            if bp.exists() and bp.is_file():
                bundled_bin = bp
                break

        if has_dyn and bundled_bin is not None:
            dyn_ver = _probe_singbox_version(dyn_bin)
            bundled_ver = _probe_singbox_version(bundled_bin)
            dyn_t = _parse_core_semver(dyn_ver)
            bun_t = _parse_core_semver(bundled_ver)
            if dyn_t != (0,) and bun_t != (0,):
                n = max(len(dyn_t), len(bun_t))
                dyn_pad = dyn_t + (0,) * (n - len(dyn_t))
                bun_pad = bun_t + (0,) * (n - len(bun_t))
                if dyn_pad <= bun_pad:
                    for stale in (dyn_bin, dyn_bin.parent / "sing-box.exe.bak"):
                        try:
                            if stale.exists():
                                stale.unlink()
                        except OSError:
                            pass
                    self._cached_core_version = None
                    self._cached_core_path = (custom, bundled_bin)
                    return bundled_bin

        chosen = dyn_bin if has_dyn else bundled_bin
        self._cached_core_path = (custom, chosen)
        return chosen

    def invalidate_core_version_cache(self) -> None:
        with self._lock:
            self._cached_core_version = None
            self._cached_core_path = None

    def get_core_version(self) -> str:
        core = self.find_core_binary()
        if not core:
            return "not found"
        core_key = str(core)
        with self._lock:
            if self._cached_core_version and self._cached_core_version[0] == core_key:
                return self._cached_core_version[1]
        try:
            res = subprocess.run(
                [core_key, "version"],
                capture_output=True,
                text=True,
                timeout=8,
                creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
            first_line = (res.stdout or res.stderr or "").strip().splitlines()
            ver = first_line[0] if first_line else "unknown"
            if res.returncode == 0 and first_line:
                with self._lock:
                    self._cached_core_version = (core_key, ver)
            return ver
        except Exception as exc:
            return f"error: {exc}"

    def validate_config(self, config: dict[str, Any]) -> tuple[bool, str]:
        """Run `sing-box check -c <tmp>` to verify config schema against the actual binary."""
        core = self.find_core_binary()
        if not core:
            return False, "sing-box.exe binary not found in bin/."
        fd, tmp_path = tempfile.mkstemp(prefix="modbox_check_", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(config, f, indent=2)
            res = subprocess.run(
                [str(core), "check", "-c", tmp_path],
                capture_output=True,
                text=True,
                timeout=25,
                creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
            output = (res.stdout + "\n" + res.stderr).strip()
            return res.returncode == 0, output
        except subprocess.TimeoutExpired:
            self.ctx.emit_log(
                "WARN",
                "sing-box config validation timed out after 25s; proceeding with launch.",
            )
            return True, "validation timed out; proceeding"
        except Exception as exc:
            return False, str(exc)
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    @property
    def is_running(self) -> bool:
        with self._state_lock:
            proc = self._proc
            return proc is not None and proc.poll() is None

    def get_status(self) -> dict[str, Any]:
        with self._state_lock:
            proc = self._proc
            running = proc is not None and proc.poll() is None
            uptime = int(time.time() - self._connected_at) if (running and self._connected_at) else 0
            core_path = self.find_core_binary()
            return {
                "connected": running,
                "connecting": bool(self._connecting),
                "uptime_sec": uptime,
                "pid": self._proc.pid if running and self._proc else None,
                "active_profile": (
                    {
                        "id": self._active_profile.get("id"),
                        "name": self._active_profile.get("name"),
                        "protocol": self._active_profile.get("protocol"),
                        "server": self._active_profile.get("server"),
                        "port": self._active_profile.get("port"),
                    }
                    if self._active_profile
                    else None
                ),
                "runtime": dict(self._runtime) if running else {},
                "core_path": str(core_path) if core_path else None,
                "last_error": self._last_error,
            }

    def get_last_config(self, redact: bool = True) -> dict[str, Any] | None:
        if not self._last_config:
            return None
        cfg = json.loads(json.dumps(self._last_config))
        if redact:
            for ob in cfg.get("outbounds", []):
                for key in ("uuid", "password", "private_key", "private_key_passphrase"):
                    if key in ob:
                        ob[key] = "***REDACTED***"
                obfs = ob.get("obfs")
                if isinstance(obfs, dict) and "password" in obfs:
                    obfs["password"] = "***REDACTED***"
                tls = ob.get("tls") or {}
                reality = tls.get("reality") or {}
                if "public_key" in reality:
                    reality["public_key"] = "***REDACTED***"
                if "short_id" in reality:
                    reality["short_id"] = "***REDACTED***"
            for ep in cfg.get("endpoints", []):
                if "private_key" in ep:
                    ep["private_key"] = "***REDACTED***"
                for peer in ep.get("peers") or []:
                    if isinstance(peer, dict) and "pre_shared_key" in peer:
                        peer["pre_shared_key"] = "***REDACTED***"
            clash = (cfg.get("experimental") or {}).get("clash_api") or {}
            if "secret" in clash:
                clash["secret"] = "***REDACTED***"
        return cfg

    def _spawn_core(self, core: Path, payload: bytes) -> subprocess.Popen[bytes]:
        kwargs: dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "cwd": str(core.parent),
        }
        if os.name == "nt":
            # Use a hidden console so CTRL_BREAK_EVENT can trigger clean Wintun shutdown
            # without ever flashing a console window on screen.
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = 0
            kwargs["startupinfo"] = si
            kwargs["creationflags"] = CREATE_NEW_CONSOLE
        proc = subprocess.Popen([str(core), "run", "-c", "stdin"], **kwargs)
        assign_process_to_job(proc)
        assert proc.stdin is not None
        proc.stdin.write(payload)
        proc.stdin.close()
        return proc

    def _extract_startup_error(self, lines: list[str], rc: int | None) -> str:
        cleaned = [_strip_ansi(ln) for ln in lines if ln]
        for ln in reversed(cleaned):
            upper = ln.upper()
            if "FATAL" in upper or "ERROR" in upper:
                return ln
        for ln in reversed(cleaned):
            if "WARN" in ln.upper():
                return ln
        if rc is not None:
            return (
                f"sing-box exited (code {rc}). "
                "If TUN mode is enabled, make sure ModBox VPN is running as Administrator "
                "and no other TUN VPN (like House VPN) is holding the same subnet."
            )
        return "sing-box did not become ready in time (Clash API unreachable)."

    def _start_ssh_payload_relay_for_profile(
        self, prof: dict[str, Any]
    ) -> tuple[SshPayloadRelay, int, list[str]] | None:
        """Start a local SshPayloadRelay if `prof` uses SSH payload mode; otherwise return None."""
        ob_dict = prof.get("outbound") or {}
        proxy_meta = ob_dict.get("_proxy") if isinstance(ob_dict, dict) else None
        if not (
            isinstance(ob_dict, dict)
            and ob_dict.get("type") == "ssh"
            and isinstance(proxy_meta, dict)
            and str(proxy_meta.get("mode") or "").strip().lower() == "payload"
        ):
            return None
        p_host = str(proxy_meta.get("host") or ob_dict.get("server") or "").strip()
        p_port = int(
            proxy_meta.get("port")
            or ob_dict.get("server_port")
            or (443 if proxy_meta.get("tls") else 80)
        )
        t_host = str(ob_dict.get("server") or p_host).strip()
        t_port = int(ob_dict.get("server_port") or 22)

        raw_hosts = proxy_meta.get("hosts")
        norm_hosts: list[dict[str, Any]] = []
        if isinstance(raw_hosts, list):
            for item in raw_hosts:
                if isinstance(item, dict):
                    eh = str(item.get("host") or "").strip()
                    if not eh:
                        continue
                    entry: dict[str, Any] = {
                        "host": eh,
                        "sni": str(item.get("sni") or "").strip(),
                    }
                    if item.get("port"):
                        try:
                            ep = int(item["port"])
                            if 1 <= ep <= 65535:
                                entry["port"] = ep
                        except (TypeError, ValueError):
                            pass
                    norm_hosts.append(entry)
                elif isinstance(item, str) and item.strip():
                    norm_hosts.append({"host": item.strip(), "sni": ""})
        if not norm_hosts and p_host:
            norm_hosts = [
                {
                    "host": p_host,
                    "sni": str(proxy_meta.get("sni") or "").strip(),
                    "port": p_port,
                }
            ]

        hosts_to_resolve: list[str] = []
        for cand_h in [p_host, *(h["host"] for h in norm_hosts)]:
            ch = str(cand_h or "").strip()
            if ch and ch not in hosts_to_resolve:
                hosts_to_resolve.append(ch)

        relay_ips: list[str] = []
        resolved_hosts_map: dict[str, list[str]] = {}
        for cand_h in hosts_to_resolve:
            # Strip optional :port for DNS resolution if a string host entry carried :port
            dns_h = cand_h
            if dns_h.startswith("[") and "]" in dns_h:
                dns_h = dns_h[1 : dns_h.index("]")]
            elif dns_h.count(":") == 1 and dns_h.rsplit(":", 1)[1].isdigit():
                dns_h = dns_h.rsplit(":", 1)[0].strip()
            ips = resolve_server_ipv4s(dns_h) or list(self._last_resolved_ips.get(dns_h, []))
            if ips:
                self._last_resolved_ips[dns_h] = list(ips)
                resolved_hosts_map[dns_h.strip("[]").lower()] = list(ips)
                for ip in ips:
                    if ip not in relay_ips:
                        relay_ips.append(ip)

        try:
            host_daily_mb = max(0.0, float(proxy_meta.get("host_daily_mb") or 0.0))
        except (TypeError, ValueError):
            host_daily_mb = 0.0
        if "strict_daily_quota" in proxy_meta:
            strict_daily_quota = bool(proxy_meta.get("strict_daily_quota"))
        else:
            strict_daily_quota = bool(host_daily_mb > 0.0)
        quota_file = (self.ctx.data_dir / "ssh_host_quota.json") if (self.ctx and self.ctx.data_dir) else None
        profile_id = str(prof.get("id") or "").strip()
        primary_ips = resolved_hosts_map.get(p_host.strip("[]").lower()) or relay_ips

        relay = SshPayloadRelay(
            proxy_host=p_host,
            proxy_port=p_port,
            target_host=t_host,
            target_port=t_port,
            payload=str(proxy_meta.get("payload") or ""),
            use_tls=bool(proxy_meta.get("tls", False)),
            sni=str(proxy_meta.get("sni") or ""),
            allow_insecure=bool(proxy_meta.get("allow_insecure", True)),
            connect_host=primary_ips[0] if primary_ips else p_host,
            log_callback=lambda msg: self.ctx.emit_log("SYSTEM", msg),
            hosts=norm_hosts,
            resolved_hosts=resolved_hosts_map,
            host_daily_mb=host_daily_mb,
            strict_daily_quota=strict_daily_quota,
            quota_file=quota_file,
            profile_id=profile_id,
        )
        port = relay.start()
        return relay, port, relay_ips

    def _start_masque_relay_for_profile(
        self, prof: dict[str, Any]
    ) -> tuple[MasqueRelay, int, list[str]] | None:
        """Start a local MasqueRelay (usque.exe) if `prof` uses `_warp_masque`; otherwise None."""
        ob_dict = prof.get("outbound") or {}
        masque_meta = ob_dict.get("_warp_masque") if isinstance(ob_dict, dict) else None
        if not (isinstance(masque_meta, dict) and masque_meta.get("enabled")):
            return None
        usque_bin = find_usque_binary(self.ctx.base_dir, self.ctx.data_dir)
        if usque_bin is None:
            raise FileNotFoundError("usque.exe not found in bin/. Reinstall ModBox VPN or place usque.exe in bin/.")
        raw_cfg_path = str(masque_meta.get("config_path") or "").strip()
        if raw_cfg_path:
            cfg_path = Path(raw_cfg_path)
        else:
            pid = str(prof.get("id") or "default").strip()
            safe_pid = re.sub(r"[^A-Za-z0-9_-]+", "_", pid) or "default"
            cfg_path = self.ctx.data_dir / f"masque_{safe_pid}.json"
        relay = MasqueRelay(
            usque_bin=usque_bin,
            config_path=cfg_path,
            connect_port=int(masque_meta.get("connect_port") or 443),
            use_http2=bool(masque_meta.get("use_http2", False)),
            sni_address=str(masque_meta.get("sni_address") or "").strip(),
            mtu=int(masque_meta.get("mtu") or 1280),
            log_callback=lambda msg: self.ctx.emit_log("SYSTEM", msg),
        )
        port = relay.start()
        ips = list(MASQUE_DIRECT_HOSTS)
        ep_v4 = str(masque_meta.get("endpoint_v4") or relay.endpoint_v4 or "").strip()
        if ep_v4 and ep_v4 not in ips:
            ips.append(ep_v4)
        return relay, port, ips

    @staticmethod
    def _is_vless_reality_profile(profile: dict[str, Any]) -> bool:
        ob = profile.get("outbound")
        if not isinstance(ob, dict):
            return False
        if str(ob.get("type") or "").strip().lower() != "vless":
            return False
        tls = ob.get("tls")
        if not isinstance(tls, dict):
            return False
        reality = tls.get("reality")
        if not isinstance(reality, dict):
            return False
        return bool(reality.get("enabled") or reality.get("public_key"))

    @staticmethod
    def _get_profile_port(profile: dict[str, Any]) -> int:
        ob = profile.get("outbound")
        raw = ob.get("server_port") if isinstance(ob, dict) else None
        if raw is None:
            raw = profile.get("port")
        try:
            return int(raw or 0)
        except (TypeError, ValueError):
            return 0

    def _resolve_reality_fallback(
        self,
        profile: dict[str, Any],
        engine: dict[str, Any],
        all_profiles: list[dict[str, Any]],
    ) -> tuple[dict[str, Any], int] | None:
        """Return (cloned_fallback_profile, alt_port) for VLESS Reality on port 443 when explicitly enabled, else None."""
        if engine.get("reality_failover_enabled") is not True:
            return None
        if not self._is_vless_reality_profile(profile):
            return None
        primary_port = self._get_profile_port(profile)
        if primary_port != 443:
            return None

        ob = profile.get("outbound") or {}
        alt_port: int | None = None

        # 1. Explicit per-profile override
        for raw_candidate in (profile.get("alt_port"), ob.get("_alt_port"), ob.get("alt_port")):
            if raw_candidate is not None:
                try:
                    alt_port = int(raw_candidate)
                    break
                except (TypeError, ValueError):
                    pass

        # 2. Matching sibling profile in saved configs (same server + uuid, different port)
        if alt_port is None:
            server = str(ob.get("server") or profile.get("server") or "").strip().lower()
            uuid = str(ob.get("uuid") or "").strip()
            if server and uuid:
                for sibling in all_profiles:
                    if not isinstance(sibling, dict) or not self._is_vless_reality_profile(sibling):
                        continue
                    sib_ob = sibling.get("outbound") or {}
                    sib_server = str(sib_ob.get("server") or sibling.get("server") or "").strip().lower()
                    sib_uuid = str(sib_ob.get("uuid") or "").strip()
                    sib_port = self._get_profile_port(sibling)
                    if sib_server == server and sib_uuid == uuid and sib_port > 0 and sib_port != 443:
                        alt_port = sib_port
                        break

        # 3. Explicit engine settings override (never implicit port 2053)
        if alt_port is None:
            raw_eng = engine.get("reality_alt_port")
            if raw_eng is not None:
                try:
                    alt_port = int(raw_eng)
                except (TypeError, ValueError):
                    alt_port = DEFAULT_REALITY_ALT_PORT

        if not alt_port or alt_port <= 0 or alt_port == 443:
            return None

        cloned = json.loads(json.dumps(profile))
        if isinstance(cloned.get("outbound"), dict):
            cloned["outbound"]["server_port"] = alt_port
        cloned["port"] = alt_port
        return cloned, alt_port

    def begin_shutdown(self, *, app_exit: bool = False) -> None:
        """Atomically signal shutdown/disconnect without acquiring _lock."""
        if app_exit:
            self._app_shutting_down.set()
        self._stopping_event.set()
        self._stop_health_monitor()

    def is_in_wake_grace(self) -> bool:
        """Return True while system is suspended or within the post-wake grace window."""
        return self._suspended or (time.monotonic() < self._wake_grace_until)

    def is_in_wintun_recovery(self) -> bool:
        """Return True while SingboxRunner is inside a recoverable TUN Wintun retry attempt."""
        with self._state_lock:
            return bool(self._wintun_recovery_active)

    def _set_wintun_recovery_active(self, active: bool) -> None:
        with self._state_lock:
            self._wintun_recovery_active = bool(active)

    def _stop_health_monitor(self) -> None:
        ev = self._health_stop_event
        self._health_stop_event = None
        if ev is not None:
            ev.set()
        sleep_ev = self._sleep_monitor_stop_event
        self._sleep_monitor_stop_event = None
        if sleep_ev is not None:
            sleep_ev.set()

    def _start_and_verify_instance(
        self,
        *,
        core: Path,
        target_profile: dict[str, Any],
        engine: dict[str, Any],
        runtime: dict[str, Any],
        config_inputs: dict[str, Any],
        ssh_relay_port: int | None,
        masque_relay_port: int | None,
        clash_secret: str,
        resolved_ips: list[str],
        resolved_host_map: dict[str, list[str]],
        resolved_direct_dns: str | None,
        all_profiles: list[dict[str, Any]],
        extra_ssh_relay_ports: dict[str, int],
        extra_masque_relay_ports: dict[str, int],
        mixed_port: int,
        clash_port: int,
        skip_validation: bool = False,
    ) -> tuple[bool, subprocess.Popen[bytes] | None, dict[str, Any] | None, str]:
        """Build config, validate, spawn sing-box, wait until ready, and verify connectivity."""
        try:
            config = build_singbox_config(
                profile=target_profile,
                engine=engine,
                split_tunnel=config_inputs.get("split_tunnel"),
                limiter_relays=config_inputs.get("limiter_relays"),
                global_limiter_relay=config_inputs.get("global_limiter_relay"),
                ssh_payload_relay_port=ssh_relay_port,
                masque_relay_port=masque_relay_port,
                clash_secret=clash_secret,
                resolved_server_ips=resolved_ips,
                resolved_server_hosts=resolved_host_map,
                resolved_direct_dns=resolved_direct_dns,
                extra_profiles=all_profiles,
                extra_ssh_relay_ports=extra_ssh_relay_ports,
                extra_masque_relay_ports=extra_masque_relay_ports,
            )
        except Exception as exc:
            return False, None, None, f"Config build error: {exc}"

        if not skip_validation:
            ok_check, check_msg = self.validate_config(config)
            if not ok_check:
                return False, None, None, f"sing-box config validation failed: {check_msg}"

        self._last_config = config
        max_attempts = 3 if runtime["tun_enabled"] else 1
        ready_timeout = 20.0 if runtime["tun_enabled"] else 8.0
        base_tun_name = str(engine.get("tun_interface_name") or "ModBoxVPN").strip() or "ModBoxVPN"
        if runtime.get("tun_enabled"):
            _apply_tun_interface_name(config, runtime, base_tun_name)
            self._last_config = config
        payload = json.dumps(config).encode("utf-8")
        last_err = ""
        started_proc: Any = None

        # When running non-elevated on Windows with TUN enabled, delegate to ModBoxVPNHelper
        if os.name == "nt" and runtime["tun_enabled"] and not _is_windows_admin():
            if self.is_helper_available():
                try:
                    for attempt in range(max_attempts):
                        self._set_wintun_recovery_active(attempt + 1 < max_attempts)
                        if self._stopping_event.is_set():
                            return False, None, config, "Cancelled during shutdown."
                        current_tun_name = str(runtime.get("tun_interface_name") or base_tun_name)
                        if attempt == 0:
                            self.ctx.emit_log("SYSTEM", "Delegating TUN core launch to ModBoxVPNHelper service...")
                        h_res = self._helper.start_core(config, tun=True, cleanup_wintun=(attempt > 0))
                        if not h_res.get("ok"):
                            last_err = str(h_res.get("error") or "Helper failed to start sing-box.")
                            if attempt + 1 < max_attempts and _is_wintun_busy_error(last_err):
                                next_tun_name = _rotate_tun_interface_name(base_tun_name, attempt + 1)
                                self.ctx.emit_log(
                                    "SYSTEM",
                                    f"Wintun adapter '{current_tun_name}' is busy/ghosted ({last_err}); "
                                    f"cleaning orphaned sing-box processes and rotating TUN interface to '{next_tun_name}' "
                                    f"(attempt {attempt + 2}/{max_attempts})...",
                                )
                                self._cleanup_orphaned_singbox_processes()
                                if self._stopping_event.wait(0.8):
                                    return False, None, config, "Cancelled during shutdown."
                                _apply_tun_interface_name(config, runtime, next_tun_name)
                                self._last_config = config
                                continue
                            return False, None, config, last_err

                        h_proc = _HelperProcAdapter(int(h_res.get("pid") or 0), self._helper)
                        ready = self._wait_until_ready(h_proc, clash_port, clash_secret, timeout=ready_timeout)
                        if ready and not self._stopping_event.is_set():
                            if engine.get("bypass_lan", True):
                                # Helper runs as LocalSystem and handles mDNS route pinning directly;
                                # skip local netsh calls when non-admin to avoid spurious permission errors.
                                if _is_windows_admin():
                                    self._apply_windows_mdns_routes(runtime["tun_interface_name"])
                                self._write_session_marker(True, runtime["tun_interface_name"], self._mdns_routes)
                            else:
                                self._write_session_marker(True, runtime["tun_interface_name"])
                            probe_ok, probe_err = self._verify_tunnel_connectivity(h_proc, mixed_port, timeout=6.0)
                            if not probe_ok or self._stopping_event.is_set():
                                self._helper.stop_core()
                                self._cleanup_windows_mdns_routes()
                                return (
                                    False,
                                    None,
                                    config,
                                    "Cancelled during shutdown." if self._stopping_event.is_set() else probe_err,
                                )
                            self._helper_managed = True
                            return True, h_proc, config, ""

                        if self._stopping_event.is_set():
                            self._helper.stop_core()
                            return False, None, config, "Cancelled during shutdown."

                        h_status = self._helper.status()
                        self._helper.stop_core()
                        h_logs = [str(x) for x in (h_status.get("recent_logs") or []) if x]
                        h_last_err = str(h_status.get("last_error") or "").strip()
                        if not h_last_err and h_logs:
                            h_last_err = self._extract_startup_error(h_logs, h_status.get("last_exit_code"))
                        last_err = h_last_err or "Helper-managed sing-box did not become ready in time."
                        exited_early = bool(h_status.get("ok")) and (not bool(h_status.get("running")))
                        if attempt + 1 < max_attempts and (_is_wintun_busy_error(last_err, h_logs) or exited_early):
                            next_tun_name = _rotate_tun_interface_name(base_tun_name, attempt + 1)
                            self.ctx.emit_log(
                                "SYSTEM",
                                f"Wintun adapter '{current_tun_name}' is busy/ghosted ({last_err}); "
                                f"cleaning orphaned sing-box processes and rotating TUN interface to '{next_tun_name}' "
                                f"(attempt {attempt + 2}/{max_attempts})...",
                            )
                            self._cleanup_orphaned_singbox_processes()
                            if self._stopping_event.wait(0.8):
                                return False, None, config, "Cancelled during shutdown."
                            _apply_tun_interface_name(config, runtime, next_tun_name)
                            self._last_config = config
                            continue
                        return False, None, config, last_err
                    return False, None, config, last_err or "Helper-managed sing-box did not become ready in time."
                finally:
                    self._set_wintun_recovery_active(False)
            return (
                False,
                None,
                config,
                "TUN mode requires the ModBoxVPNHelper service or Administrator privileges. "
                "Relaunch as Administrator or disable TUN to use System Proxy mode.",
            )

        try:
            for attempt in range(max_attempts):
                self._set_wintun_recovery_active(bool(runtime["tun_enabled"]) and (attempt + 1 < max_attempts))
                if self._stopping_event.is_set():
                    return False, None, config, "Cancelled during shutdown."
                startup_lines: list[str] = []
                startup_lock = threading.Lock()
                try:
                    proc = self._spawn_core(core, payload)
                except Exception as exc:
                    last_err = f"Failed to launch sing-box: {exc}"
                    if not self._stopping_event.is_set():
                        self.ctx.emit_log("ERROR", last_err)
                    break

                reader = threading.Thread(
                    target=self._read_output,
                    args=(proc, startup_lines, startup_lock),
                    daemon=True,
                    name="singbox-logs",
                )
                reader.start()

                ready = self._wait_until_ready(
                    proc,
                    clash_port,
                    clash_secret,
                    timeout=ready_timeout,
                    startup_lines=startup_lines,
                    startup_lock=startup_lock,
                )
                if ready:
                    if self._stopping_event.is_set():
                        _graceful_stop_process(proc, timeout=3.0)
                        reader.join(timeout=0.5)
                        return False, None, config, "Cancelled during shutdown."
                    started_proc = proc
                    self._reader_thread = reader
                    break

                rc = proc.poll()
                if rc is None:
                    _graceful_stop_process(proc, timeout=3.0)
                    rc = proc.poll()
                reader.join(timeout=0.5)
                if self._stopping_event.is_set():
                    return False, None, config, "Cancelled during shutdown."
                with startup_lock:
                    lines_copy = list(startup_lines)
                last_err = self._extract_startup_error(lines_copy, rc)

                wintun_busy = runtime["tun_enabled"] and _is_wintun_busy_error(last_err, lines_copy)
                if attempt + 1 < max_attempts and wintun_busy:
                    current_tun_name = str(runtime.get("tun_interface_name") or base_tun_name)
                    next_tun_name = _rotate_tun_interface_name(base_tun_name, attempt + 1)
                    self.ctx.emit_log(
                        "SYSTEM",
                        f"Wintun adapter '{current_tun_name}' is busy/ghosted ({last_err}); "
                        f"cleaning orphaned sing-box processes and rotating TUN interface to '{next_tun_name}' "
                        f"(attempt {attempt + 2}/{max_attempts})...",
                    )
                    self._cleanup_orphaned_singbox_processes()
                    self._cleanup_ghost_wintun_adapters([current_tun_name])
                    if self._stopping_event.wait(0.8):
                        return False, None, config, "Cancelled during shutdown."
                    _apply_tun_interface_name(config, runtime, next_tun_name)
                    self._last_config = config
                    payload = json.dumps(config).encode("utf-8")
                    continue
                break
        finally:
            self._set_wintun_recovery_active(False)

        if started_proc is None:
            return False, None, config, last_err or "Failed to start sing-box."

        if self._stopping_event.is_set():
            _graceful_stop_process(started_proc, timeout=3.0)
            return False, None, config, "Cancelled during shutdown."

        if os.name == "nt" and runtime["tun_enabled"] and engine.get("bypass_lan", True):
            self._apply_windows_mdns_routes(runtime["tun_interface_name"])
            self._write_session_marker(True, runtime["tun_interface_name"], self._mdns_routes)
        else:
            self._write_session_marker(True, runtime["tun_interface_name"])

        probe_ok, probe_err = self._verify_tunnel_connectivity(started_proc, mixed_port, timeout=6.0)
        if not probe_ok or self._stopping_event.is_set():
            _graceful_stop_process(started_proc, timeout=3.0)
            self._cleanup_windows_mdns_routes()
            return False, None, config, "Cancelled during shutdown." if self._stopping_event.is_set() else probe_err

        return True, started_proc, config, ""

    def connect(self, profile: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if self._app_shutting_down.is_set():
                return {"ok": False, "error": "Application is shutting down.", "status": self.get_status()}
            self._stop_health_monitor()
            was_running = self.is_running
            if was_running:
                self.disconnect()
                # Give Windows NDIS/Wintun a brief settle window after clean shutdown
                # so rapid reconnects (e.g. Apply & Reconnect) never race the closing adapter.
                time.sleep(0.35)
            if self._app_shutting_down.is_set():
                return {"ok": False, "error": "Application is shutting down.", "status": self.get_status()}
            self._stopping_event.clear()
            self._power_reconnect_pending = False

            core = self.find_core_binary()
            if not core:
                self._last_error = "sing-box.exe not found. Put sing-box.exe in bin/ or set Core Path in Settings."
                return {"ok": False, "error": self._last_error}

            settings = self.ctx.settings_store.load()
            engine = dict(settings.get("engine", {}))

            # Pick collision-free local ports
            mixed_port = pick_free_port(int(engine.get("mixed_port", 12081)))
            clash_port = pick_free_port(int(engine.get("clash_api_port", 19090)))
            if clash_port == mixed_port:
                clash_port = pick_free_port(0)
            engine["mixed_port"] = mixed_port
            engine["clash_api_port"] = clash_port
            clash_secret = secrets.token_hex(16)

            # Fetch split_tunnel & saved profiles BEFORE resolving IPs / starting relays
            # so all extra split-tunnel target profiles are resolved and relays started cleanly.
            def _safe_get_module(mod_id: str) -> Any:
                if not self.ctx:
                    return None
                try:
                    return self.ctx.get_module(mod_id)
                except Exception:
                    return None

            early_split_tunnel: dict[str, Any] | None = None
            split_mod = _safe_get_module("split_tunnel")
            if split_mod is not None:
                if hasattr(split_mod, "get_config"):
                    try:
                        early_split_tunnel = split_mod.get_config()
                    except Exception:
                        early_split_tunnel = None
                elif hasattr(split_mod, "contribute_config"):
                    try:
                        tmp_inputs: dict[str, Any] = {}
                        split_mod.contribute_config(tmp_inputs)
                        early_split_tunnel = tmp_inputs.get("split_tunnel")
                    except Exception:
                        early_split_tunnel = None

            all_profiles: list[dict[str, Any]] = []
            cfg_mod = _safe_get_module("configs")
            if cfg_mod is not None and hasattr(cfg_mod, "list_profiles"):
                try:
                    listed = cfg_mod.list_profiles() or {}
                    all_profiles = list(listed.get("profiles") or [])
                except Exception:
                    all_profiles = []

            profiles_by_id = {
                str(p.get("id") or "").strip(): p
                for p in all_profiles
                if isinstance(p, dict) and p.get("id")
            }
            needed_extra_ids, direct_outer_hosts = extract_all_needed_profile_ids(
                profile,
                engine,
                early_split_tunnel,
                all_profiles,
            )
            referenced_extra_profiles = [
                profiles_by_id[pid] for pid in needed_extra_ids if pid in profiles_by_id
            ]

            # Resolve ONLY outermost direct hops' hosts before TUN comes up so inner
            # chained hops (e.g. Cloudflare WARP inside VLESS) are NOT excluded from TUN.
            resolved_ips: list[str] = []
            resolved_host_map: dict[str, list[str]] = {}
            include_v6 = not bool(engine.get("block_ipv6", True))
            for h in direct_outer_hosts:
                ips = resolve_server_ipv4s(h)
                if not ips and was_running:
                    time.sleep(0.25)
                    ips = resolve_server_ipv4s(h)
                if ips:
                    self._last_resolved_ips[h] = list(ips)
                elif h in self._last_resolved_ips:
                    ips = list(self._last_resolved_ips[h])
                ips_v6 = resolve_server_ipv6s(h) if include_v6 else []
                combined_host_ips = list(dict.fromkeys([*ips, *ips_v6]))
                if combined_host_ips:
                    resolved_host_map[h] = combined_host_ips
                for ip in ips:
                    if ip not in resolved_ips:
                        resolved_ips.append(ip)

            resolved_direct_dns: str | None = None
            raw_direct_dns = str(engine.get("direct_dns") or "auto").strip()
            if raw_direct_dns.lower() == "auto":
                resolved_direct_dns = self._pick_working_direct_dns()

            # Optional local SSH Payload / WebSocket / SSL+SNI relays (primary + chain hops + split targets)
            ssh_relay_port: int | None = None
            ssh_relay_ips: list[str] = []
            try:
                primary_relay_info = self._start_ssh_payload_relay_for_profile(profile)
            except Exception as exc:
                self._stop_ssh_relay()
                self._last_error = f"SSH payload relay failed: {exc}"
                self.ctx.emit_log("ERROR", self._last_error)
                return {"ok": False, "error": self._last_error}
            if primary_relay_info is not None:
                relay, ssh_relay_port, relay_ips = primary_relay_info
                self._ssh_relay = relay
                for ip in relay_ips:
                    if ip not in ssh_relay_ips:
                        ssh_relay_ips.append(ip)
                    if ip not in resolved_ips:
                        resolved_ips.append(ip)

            extra_ssh_relay_ports: dict[str, int] = {}
            for extra_prof in referenced_extra_profiles:
                pid = str(extra_prof.get("id") or "").strip()
                try:
                    extra_relay_info = self._start_ssh_payload_relay_for_profile(extra_prof)
                except Exception as exc:
                    self._stop_ssh_relay()
                    self._last_error = (
                        f"Chained/Split-tunnel SSH payload relay failed for '{extra_prof.get('name') or pid}': {exc}"
                    )
                    self.ctx.emit_log("ERROR", self._last_error)
                    return {"ok": False, "error": self._last_error}
                if extra_relay_info is not None:
                    extra_relay, extra_port, extra_relay_ips = extra_relay_info
                    self._extra_ssh_relays.append(extra_relay)
                    extra_ssh_relay_ports[pid] = extra_port
                    for ip in extra_relay_ips:
                        if ip not in ssh_relay_ips:
                            ssh_relay_ips.append(ip)
                        if ip not in resolved_ips:
                            resolved_ips.append(ip)

            # Optional native Cloudflare WARP MASQUE (usque.exe) relays
            masque_relay_port: int | None = None
            extra_masque_relay_ports: dict[str, int] = {}
            try:
                primary_masque = self._start_masque_relay_for_profile(profile)
            except Exception as exc:
                self._stop_ssh_relay()
                self._stop_masque_relay()
                self._last_error = f"WARP MASQUE relay failed: {exc}"
                self.ctx.emit_log("ERROR", self._last_error)
                return {"ok": False, "error": self._last_error}
            if primary_masque is not None:
                m_relay, masque_relay_port, m_ips = primary_masque
                self._masque_relay = m_relay
                for ip in m_ips:
                    if ip not in resolved_ips:
                        resolved_ips.append(ip)

            for extra_prof in referenced_extra_profiles:
                pid = str(extra_prof.get("id") or "").strip()
                try:
                    extra_masque = self._start_masque_relay_for_profile(extra_prof)
                except Exception as exc:
                    self._stop_ssh_relay()
                    self._stop_masque_relay()
                    self._last_error = f"WARP MASQUE relay failed for '{extra_prof.get('name') or pid}': {exc}"
                    self.ctx.emit_log("ERROR", self._last_error)
                    return {"ok": False, "error": self._last_error}
                if extra_masque is not None:
                    em_relay, em_port, em_ips = extra_masque
                    self._extra_masque_relays.append(em_relay)
                    extra_masque_relay_ports[pid] = em_port
                    for ip in em_ips:
                        if ip not in resolved_ips:
                            resolved_ips.append(ip)

            runtime: dict[str, Any] = {
                "core_path": str(core),
                "mixed_port": mixed_port,
                "clash_port": clash_port,
                "clash_secret": clash_secret,
                "resolved_server_ips": resolved_ips,
                "ssh_payload_relay_port": ssh_relay_port,
                "ssh_payload_relay_ips": ssh_relay_ips,
                "extra_ssh_relay_ports": dict(extra_ssh_relay_ports),
                "masque_relay_port": masque_relay_port,
                "extra_masque_relay_ports": dict(extra_masque_relay_ports),
                "tun_enabled": bool(engine.get("tun_enabled", True)),
                "tun_interface_name": engine.get("tun_interface_name") or "ModBoxVPN",
                "tun_address": engine.get("tun_address") or "172.19.0.1/30",
            }

            if os.name == "nt" and runtime["tun_enabled"] and not _is_windows_admin():
                cached_helper = self._helper_avail_cache
                if cached_helper is not None and not cached_helper[1]:
                    self.invalidate_helper_cache()

            # Let modules prepare before config build (e.g., start bandwidth limiter local relays)
            if self.ctx.registry:
                self.ctx.registry.dispatch("on_before_connect", profile, runtime)

            config_inputs: dict[str, Any] = {
                "split_tunnel": None,
                "limiter_relays": [],
                "global_limiter_relay": None,
            }
            if self.ctx.registry:
                self.ctx.registry.dispatch("contribute_config", config_inputs)

            self._last_error = None
            self._stopping = False
            primary_port = self._get_profile_port(profile)
            fallback_info = self._resolve_reality_fallback(profile, engine, all_profiles)
            active_port = primary_port
            failover_active = False

            self.ctx.emit_log(
                "SYSTEM",
                f"Starting sing-box ({core.name}) -> {profile.get('name')} "
                f"[TUN={'ON' if runtime['tun_enabled'] else 'OFF'}, stack={engine.get('tun_stack')}, "
                f"mtu={engine.get('tun_mtu')}, mixed=127.0.0.1:{mixed_port}, clash=127.0.0.1:{clash_port}]",
            )

            instance_kwargs: dict[str, Any] = {
                "core": core,
                "engine": engine,
                "runtime": runtime,
                "config_inputs": config_inputs,
                "ssh_relay_port": ssh_relay_port,
                "masque_relay_port": masque_relay_port,
                "clash_secret": clash_secret,
                "resolved_ips": resolved_ips,
                "resolved_host_map": resolved_host_map,
                "resolved_direct_dns": resolved_direct_dns,
                "all_profiles": all_profiles,
                "extra_ssh_relay_ports": extra_ssh_relay_ports,
                "extra_masque_relay_ports": extra_masque_relay_ports,
                "mixed_port": mixed_port,
                "clash_port": clash_port,
            }

            ok, started_proc, config, err_msg = self._start_and_verify_instance(
                target_profile=profile, **instance_kwargs
            )
            if not ok and fallback_info is not None and not self._stopping_event.is_set():
                fb_profile, alt_port = fallback_info
                self.ctx.emit_log(
                    "SYSTEM",
                    f"Primary VLESS Reality port {primary_port} failed ({err_msg}); "
                    f"failing over to alternate port {alt_port}...",
                )
                ok, started_proc, config, err_msg = self._start_and_verify_instance(
                    target_profile=fb_profile, **instance_kwargs
                )
                if ok:
                    active_port = alt_port
                    failover_active = True
                    self.ctx.emit_log(
                        "SYSTEM",
                        f"Connected via VLESS Reality alternate port {alt_port}.",
                    )

            if not ok or started_proc is None or self._stopping_event.is_set():
                if started_proc is not None:
                    _graceful_stop_process(started_proc, timeout=3.0)
                self._stopping = True
                self._proc = None
                self._cleanup_windows_mdns_routes()
                self._stop_ssh_relay()
                self._stop_masque_relay()
                self._connected_at = None
                self._runtime = {}
                self._write_session_marker(False)
                if self._stopping_event.is_set():
                    self._last_error = None
                    if self.ctx.registry:
                        self.ctx.registry.dispatch("on_disconnected")
                    return {"ok": False, "error": "Connection cancelled.", "status": self.get_status()}
                self._last_error = err_msg or "Failed to start sing-box."
                self.ctx.emit_log("ERROR", self._last_error)
                if self.ctx.registry:
                    self.ctx.registry.dispatch("on_disconnected")
                return {"ok": False, "error": self._last_error, "status": self.get_status()}

            runtime["active_port"] = active_port
            runtime["failover_active"] = failover_active
            self._last_config = config
            self._proc = started_proc
            self._active_profile = profile
            self._runtime = runtime
            self._connected_at = time.time()

            self._watcher_thread = threading.Thread(
                target=self._watch_process, args=(self._proc,), daemon=True, name="singbox-watch"
            )
            self._watcher_thread.start()

            sleep_stop_event = threading.Event()
            self._sleep_monitor_stop_event = sleep_stop_event
            self._sleep_monitor_thread = threading.Thread(
                target=self._watch_sleep_jump,
                args=(self._proc, sleep_stop_event),
                daemon=True,
                name="singbox-sleep-mon",
            )
            self._sleep_monitor_thread.start()

            if not failover_active and fallback_info is not None:
                fb_profile, alt_port = fallback_info
                stop_event = threading.Event()
                self._health_stop_event = stop_event
                fallback_ctx = {
                    "fallback_profile": fb_profile,
                    "alt_port": alt_port,
                    "instance_kwargs": instance_kwargs,
                }
                self._health_thread = threading.Thread(
                    target=self._watch_tunnel_health,
                    args=(self._proc, stop_event, fallback_ctx),
                    daemon=True,
                    name="singbox-health",
                )
                self._health_thread.start()

            if self.ctx.registry:
                self.ctx.registry.dispatch("on_connected", profile, runtime)

            return {"ok": True, "status": self.get_status()}

    @staticmethod
    def _run_net_cmd(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )

    def _discover_physical_lan_interface_idx(self, tun_if_name: str) -> int | None:
        """Return interface index of lowest-metric active physical IPv4 default-route adapter."""
        if os.name != "nt":
            return None
        try:
            iface_res = self._run_net_cmd(["netsh", "interface", "ipv4", "show", "interfaces"])
            route_res = self._run_net_cmd(["netsh", "interface", "ipv4", "show", "route"])
        except Exception:
            return None

        if iface_res.returncode != 0 or route_res.returncode != 0:
            return None

        tun_norm = (tun_if_name or "").strip().lower()
        ifaces: dict[int, tuple[int, str]] = {}
        for raw_line in (iface_res.stdout or "").splitlines():
            parts = raw_line.strip().split(None, 4)
            if len(parts) < 5:
                continue
            try:
                idx = int(parts[0])
                iface_met = int(parts[1])
                int(parts[2])
            except ValueError:
                continue
            state = parts[3].strip().lower()
            name = parts[4].strip()
            if idx == 1 or "loopback" in name.lower():
                continue
            if tun_norm and name.lower() == tun_norm:
                continue
            if state == "disconnected":
                continue
            ifaces[idx] = (iface_met, name)

        candidates: list[tuple[int, int, int]] = []
        for raw_line in (route_res.stdout or "").splitlines():
            parts = raw_line.strip().split(None, 5)
            if len(parts) < 5:
                continue
            try:
                route_met = int(parts[2])
                idx = int(parts[4])
            except ValueError:
                continue
            prefix = parts[3].strip()
            if prefix != "0.0.0.0/0" or idx not in ifaces:
                continue
            iface_met, _name = ifaces[idx]
            candidates.append((iface_met + route_met, route_met, idx))

        if not candidates:
            return None
        candidates.sort()
        return candidates[0][2]

    def _apply_windows_mdns_routes(self, tun_if_name: str) -> None:
        """Pin link-local mDNS multicast routes on the physical LAN adapter via longest-prefix match."""
        if os.name != "nt":
            return
        if self._mdns_routes:
            self._cleanup_windows_mdns_routes()

        phys_idx = self._discover_physical_lan_interface_idx(tun_if_name)
        if phys_idx is None:
            self.ctx.emit_log("SYSTEM", "Skipped pinning mDNS routes: no active physical LAN interface found.")
            return

        targets = [
            ("224.0.0.0/24", "224.0.0.0", "255.255.255.0"),
            ("224.0.0.251/32", "224.0.0.251", "255.255.255.255"),
        ]
        added_prefixes: list[str] = []
        for prefix, ip_addr, mask in targets:
            cmds = [
                ["netsh", "interface", "ipv4", "add", "route", f"prefix={prefix}", f"interface={phys_idx}", "nexthop=0.0.0.0", "metric=1", "store=active"],
                ["netsh", "interface", "ipv4", "set", "route", f"prefix={prefix}", f"interface={phys_idx}", "nexthop=0.0.0.0", "metric=1", "store=active"],
                ["route.exe", "ADD", ip_addr, "MASK", mask, "0.0.0.0", "METRIC", "1", "IF", str(phys_idx)],
            ]
            ok = False
            for cmd in cmds:
                try:
                    if self._run_net_cmd(cmd).returncode == 0:
                        ok = True
                        break
                except Exception:
                    continue

            if ok:
                self._mdns_routes.append((prefix, phys_idx))
                added_prefixes.append(prefix)

        if added_prefixes:
            self.ctx.emit_log(
                "SYSTEM",
                f"Pinned local mDNS ({', '.join(added_prefixes)}) to physical LAN interface #{phys_idx}.",
            )

    def _cleanup_windows_mdns_routes(self) -> None:
        if not self._mdns_routes:
            return
        routes = list(self._mdns_routes)
        self._mdns_routes.clear()
        if os.name != "nt":
            return
        for prefix, phys_idx in routes:
            try:
                self._run_net_cmd(
                    [
                        "netsh",
                        "interface",
                        "ipv4",
                        "delete",
                        "route",
                        f"prefix={prefix}",
                        f"interface={phys_idx}",
                        "store=active",
                    ]
                )
            except Exception:
                pass

    def _stop_ssh_relay(self) -> None:
        relay = self._ssh_relay
        self._ssh_relay = None
        if relay is not None:
            try:
                relay.stop()
            except Exception:
                pass
        extra_relays = list(self._extra_ssh_relays)
        self._extra_ssh_relays.clear()
        for extra_relay in extra_relays:
            try:
                extra_relay.stop()
            except Exception:
                pass

    def _stop_masque_relay(self) -> None:
        relay = self._masque_relay
        self._masque_relay = None
        if relay is not None:
            try:
                relay.stop()
            except Exception:
                pass
        extra_relays = list(self._extra_masque_relays)
        self._extra_masque_relays.clear()
        for extra_relay in extra_relays:
            try:
                extra_relay.stop()
            except Exception:
                pass

    def disconnect(self) -> dict[str, Any]:
        self.begin_shutdown()
        with self._lock:
            try:
                self._stopping = True
                self._power_reconnect_pending = False
                self._stop_health_monitor()
                proc = self._proc
                self._proc = None
                reader = self._reader_thread
                self._reader_thread = None
                was_helper = self._helper_managed
                self._helper_managed = False
                if was_helper:
                    self.ctx.emit_log("SYSTEM", "Stopping helper-managed sing-box core...")
                    if proc is not None:
                        if hasattr(proc, "mark_stopped"):
                            proc.mark_stopped(0)
                        elif hasattr(proc, "_stop_wait_event"):
                            proc._stopped = True
                            proc._stop_wait_event.set()
                    self._helper.stop_core()
                elif proc is not None and proc.poll() is None:
                    self.ctx.emit_log("SYSTEM", "Stopping sing-box core...")
                    _graceful_stop_process(proc, timeout=3.5)
                    if proc.poll() is None:
                        try:
                            proc.kill()
                            proc.wait(timeout=1.5)
                        except Exception:
                            pass
                if reader is not None and reader is not threading.current_thread():
                    try:
                        reader.join(timeout=1.0)
                    except Exception:
                        pass
                if proc is not None and getattr(proc, "stdout", None) is not None:
                    try:
                        proc.stdout.close()
                    except Exception:
                        pass
                self._cleanup_windows_mdns_routes()
                self._stop_ssh_relay()
                self._stop_masque_relay()
                self._connected_at = None
                self._runtime = {}
                self._write_session_marker(False)
                if self.ctx.registry:
                    self.ctx.registry.dispatch("on_disconnected")
                return {"ok": True, "status": self.get_status()}
            finally:
                if not self._app_shutting_down.is_set():
                    self._stopping_event.clear()

    def _write_session_marker(
        self,
        active: bool,
        tun_if_name: str = "ModBoxVPN",
        mdns_routes: list[tuple[str, int]] | None = None,
    ) -> None:
        try:
            if not active:
                if self._session_marker_path.exists():
                    self._session_marker_path.unlink()
                return
            payload = {
                "active": True,
                "pid": os.getpid(),
                "tun_interface": tun_if_name,
                "mdns_routes": [[p, int(idx)] for p, idx in (mdns_routes or [])],
                "ts": time.time(),
            }
            self._session_marker_path.parent.mkdir(parents=True, exist_ok=True)
            self._session_marker_path.write_text(json.dumps(payload), encoding="utf-8")
        except Exception:
            pass

    def _pick_working_direct_dns(self) -> str:
        """Select a working direct-dns resolver (local DNS / Cloudflare / Quad9 / Google)."""
        candidates = [
            ("1.1.1.1", 53, "udp://1.1.1.1"),
            ("9.9.9.9", 53, "udp://9.9.9.9"),
            ("8.8.8.8", 53, "udp://8.8.8.8"),
            ("1.1.1.1", 443, "https://1.1.1.1/dns-query"),
        ]
        # Prefer TCP port check against 1.1.1.1:443 / 853 or 53 so ISP port-53 blocks don't pass falsely
        tcp_candidates = [
            ("1.1.1.1", 443, "https://1.1.1.1/dns-query"),
            ("9.9.9.9", 443, "https://9.9.9.9/dns-query"),
            ("8.8.8.8", 443, "https://8.8.8.8/dns-query"),
            ("1.1.1.1", 53, "tcp://1.1.1.1"),
            ("9.9.9.9", 53, "tcp://9.9.9.9"),
            ("8.8.8.8", 53, "tcp://8.8.8.8"),
        ]
        for host, port, spec in tcp_candidates:
            try:
                with socket.create_connection((host, port), timeout=0.45):
                    return spec
            except OSError:
                continue
        return "local"

    def _verify_tunnel_connectivity(
        self,
        proc: subprocess.Popen[bytes],
        mixed_port: int,
        *,
        timeout: float = 6.0,
    ) -> tuple[bool, str]:
        """Verify actual DNS + HTTP egress through the running sing-box tunnel before reporting Connected."""
        proxy_url = f"http://127.0.0.1:{mixed_port}"
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
        )
        probe_urls = (
            "http://cp.cloudflare.com/generate_204",
            "http://connectivitycheck.gstatic.com/generate_204",
            "http://detectportal.firefox.com/canonical.html",
        )
        deadline = time.time() + timeout
        last_reason = "no response"
        for url in probe_urls:
            if self._stopping_event.is_set():
                return False, "Stopped during connectivity check."
            if proc.poll() is not None:
                return False, "sing-box exited during connectivity check."
            rem = deadline - time.time()
            if rem <= 0.2:
                break
            try:
                req = urllib.request.Request(url, method="GET", headers={"User-Agent": "ModBoxVPN-Probe/1.0"})
                with opener.open(req, timeout=min(2.5, rem)) as resp:
                    if 200 <= int(getattr(resp, "status", 0) or 0) < 400:
                        return True, ""
            except Exception as exc:
                last_reason = str(exc)
        return (
            False,
            f"Tunnel started, but internet connectivity check failed ({last_reason}). "
            "Check your server config or network.",
        )

    def _cleanup_all_mdns_routes(self) -> int:
        """Sweep any lingering 224.0.0.0/24 or 224.0.0.251/32 active mDNS routes on Windows."""
        if os.name != "nt":
            return 0
        removed = 0
        try:
            route_res = self._run_net_cmd(["netsh", "interface", "ipv4", "show", "route"])
            if route_res.returncode != 0:
                return 0
            seen: set[tuple[str, int]] = set()
            for raw_line in (route_res.stdout or "").splitlines():
                parts = raw_line.strip().split(None, 5)
                if len(parts) < 5:
                    continue
                prefix = parts[3].strip()
                if prefix not in ("224.0.0.0/24", "224.0.0.251/32"):
                    continue
                try:
                    idx = int(parts[4])
                except ValueError:
                    continue
                if (prefix, idx) in seen:
                    continue
                seen.add((prefix, idx))
                res = self._run_net_cmd(
                    [
                        "netsh",
                        "interface",
                        "ipv4",
                        "delete",
                        "route",
                        f"prefix={prefix}",
                        f"interface={idx}",
                        "store=active",
                    ]
                )
                if res.returncode == 0:
                    removed += 1
        except Exception:
            pass
        return removed

    def _cleanup_stale_tun_routes(self, tun_if_name: str = "ModBoxVPN") -> int:
        """Remove orphaned TUN split routes (0.0.0.0/1, 128.0.0.0/1, 172.19.0.x) for ModBoxVPN."""
        if os.name != "nt":
            return 0
        removed = 0
        try:
            route_res = self._run_net_cmd(["netsh", "interface", "ipv4", "show", "route"])
            if route_res.returncode != 0:
                return 0
            tun_low = (tun_if_name or "ModBoxVPN").strip().lower()
            for raw_line in (route_res.stdout or "").splitlines():
                parts = raw_line.strip().split(None, 5)
                if len(parts) < 6:
                    continue
                prefix = parts[3].strip()
                gw_or_if = parts[5].strip().lower()
                if tun_low not in gw_or_if:
                    continue
                if prefix in ("0.0.0.0/1", "128.0.0.0/1") or prefix.startswith("172.19.0."):
                    try:
                        idx = int(parts[4])
                    except ValueError:
                        continue
                    res = self._run_net_cmd(
                        [
                            "netsh",
                            "interface",
                            "ipv4",
                            "delete",
                            "route",
                            f"prefix={prefix}",
                            f"interface={idx}",
                            "store=active",
                        ]
                    )
                    if res.returncode == 0:
                        removed += 1
        except Exception:
            pass
        return removed

    def _revert_smart_dns_on_cleanup(self) -> bool:
        """Revert DisableSmartNameResolution if ModBox VPN set it."""
        win_mod = self.ctx.get_module("windows_integration") if self.ctx else None
        if win_mod is not None and hasattr(win_mod, "revert_smart_dns_if_owned"):
            try:
                return bool(win_mod.revert_smart_dns_if_owned())
            except Exception:
                pass
        if os.name != "nt":
            return False
        try:
            win_json = self.ctx.data_dir / "windows.json"
            if win_json.exists():
                data = json.loads(win_json.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("_smart_dns_set_by_modbox"):
                    from modules.windows_integration import set_disable_smart_name_resolution

                    ok, changed, _msg = set_disable_smart_name_resolution(False)
                    if ok:
                        data["_smart_dns_set_by_modbox"] = False
                        win_json.write_text(json.dumps(data, indent=2), encoding="utf-8")
                        return changed
        except Exception:
            pass
        return False

    def recover_dirty_state(self) -> dict[str, Any] | None:
        """Fast startup recovery: sweep leftovers only if previous run crashed or orphans exist."""
        self._clear_stale_modbox_system_proxy()
        self._revert_smart_dns_on_cleanup()

        dirty = False
        if self._session_marker_path.exists():
            try:
                marker = json.loads(self._session_marker_path.read_text(encoding="utf-8"))
                if isinstance(marker, dict) and marker.get("active"):
                    dirty = True
            except Exception:
                dirty = True

        if not dirty and os.name == "nt":
            try:
                import psutil

                bin_dirs = {
                    str((self.ctx.base_dir / "bin").resolve()).lower(),
                    str((self.ctx.data_dir / "bin").resolve()).lower(),
                }
                for p in psutil.process_iter(["name", "exe"]):
                    try:
                        pname = str(p.info.get("name") or "").lower()
                        if pname in ("sing-box.exe", "usque.exe"):
                            pexe = str(p.info.get("exe") or "").strip()
                            if pexe and str(Path(pexe).resolve().parent).lower() in bin_dirs:
                                dirty = True
                                break
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
            except Exception:
                pass

        if dirty:
            self.ctx.emit_log("SYSTEM", "Detected unclean previous VPN exit — running automatic network cleanup.")
            return self.repair_network()
        return None

    def _cleanup_stale_nrpt_rules(self) -> bool:
        """Remove orphaned sing-box / ModBoxVPN Windows DNS NRPT rules (non-fatal if not admin)."""
        if os.name != "nt":
            return False
        try:
            ps_cmd = (
                "Get-DnsClientNrptRule -ErrorAction SilentlyContinue | "
                "Where-Object { $_.Comment -match 'sing-box|ModBoxVPN' -or "
                "($_.NameServers -join ',') -match '172\\.19\\.0\\.' } | "
                "Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue"
            )
            res = self._run_net_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd])
            return res.returncode == 0
        except Exception:
            return False

    def _cleanup_orphaned_singbox_processes(self, exclude_pids: set[int] | None = None) -> list[int]:
        """Terminate orphaned ModBox-owned sing-box.exe processes (never usque.exe)."""
        if os.name != "nt":
            return []
        killed: list[int] = []
        bin_dirs: set[Path] = {
            (self.ctx.base_dir / "bin").resolve(),
            (self.ctx.data_dir / "bin").resolve(),
        }
        try:
            core_bin = self.find_core_binary()
            if core_bin is not None:
                bin_dirs.add(core_bin.resolve().parent)
        except Exception:
            pass
        bin_dir_strs = {str(p).lower() for p in bin_dirs}

        skip_pids: set[int] = {os.getpid()}
        if exclude_pids:
            skip_pids.update(int(p) for p in exclude_pids if p)
        active_proc = self._proc
        if active_proc is not None:
            try:
                if active_proc.poll() is None and active_proc.pid:
                    skip_pids.add(int(active_proc.pid))
            except Exception:
                pass

        psutil_used = False
        try:
            import psutil

            psutil_used = True
            for p in psutil.process_iter(["pid", "name", "exe"]):
                try:
                    pid = int(p.info.get("pid") or 0)
                    if not pid or pid in skip_pids:
                        continue
                    pname = str(p.info.get("name") or "").strip().lower()
                    if pname != "sing-box.exe":
                        continue
                    pexe = str(p.info.get("exe") or "").strip()
                    if not pexe:
                        continue
                    if str(Path(pexe).resolve().parent).lower() not in bin_dir_strs:
                        continue
                    try:
                        p.terminate()
                        p.wait(timeout=1.5)
                    except psutil.TimeoutExpired:
                        try:
                            p.kill()
                            p.wait(timeout=1.0)
                        except Exception:
                            pass
                    except Exception:
                        try:
                            self._run_net_cmd(["taskkill", "/F", "/PID", str(pid)])
                        except Exception:
                            pass
                    killed.append(pid)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
                except Exception:
                    continue
        except Exception:
            psutil_used = False

        if not psutil_used:
            try:
                ps_cmd = (
                    "Get-CimInstance Win32_Process -Filter \"Name='sing-box.exe'\" "
                    "-ErrorAction SilentlyContinue | Select-Object ProcessId, ExecutablePath | ConvertTo-Json -Compress"
                )
                res = self._run_net_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd])
                raw = (res.stdout or "").strip()
                if raw:
                    items = json.loads(raw)
                    if isinstance(items, dict):
                        items = [items]
                    for item in items or []:
                        pid = int(item.get("ProcessId") or 0)
                        exe_path = str(item.get("ExecutablePath") or "").strip()
                        if not pid or pid in skip_pids or not exe_path:
                            continue
                        if str(Path(exe_path).resolve().parent).lower() in bin_dir_strs:
                            try:
                                self._run_net_cmd(["taskkill", "/F", "/PID", str(pid)])
                                killed.append(pid)
                            except Exception:
                                pass
            except Exception:
                pass
        return killed

    def _cleanup_ghost_wintun_adapters(self, interface_names: list[str] | None = None) -> bool:
        """Best-effort, non-blocking removal of disconnected ModBox Wintun ghost adapters."""
        if os.name != "nt":
            return False
        if not _is_windows_admin():
            return False

        targets: list[str] = []
        for candidate in [*(interface_names or []), "ModBoxVPN"]:
            c = str(candidate or "").strip()
            if c and c not in targets:
                targets.append(c)

        cleaned = False
        deadline = time.monotonic() + 4.0
        try:
            res = subprocess.run(
                ["pnputil", "/enum-devices", "/class", "Net", "/disconnected"],
                capture_output=True,
                text=True,
                timeout=3.0,
                creationflags=CREATE_NO_WINDOW,
            )
            if res.returncode == 0 and res.stdout:
                for dev in _parse_pnputil_disconnected_devices(res.stdout):
                    rem = deadline - time.monotonic()
                    if rem <= 0.2:
                        break
                    if not _is_target_wintun_device(dev, targets):
                        continue
                    inst_id = dev["instance_id"]
                    try:
                        rm_res = subprocess.run(
                            ["pnputil", "/remove-device", inst_id],
                            capture_output=True,
                            text=True,
                            timeout=min(3.0, rem),
                            creationflags=CREATE_NO_WINDOW,
                        )
                        if rm_res.returncode == 0:
                            cleaned = True
                    except Exception:
                        continue
        except Exception:
            pass

        for if_name in targets:
            if time.monotonic() >= deadline:
                break
            try:
                if self._cleanup_stale_tun_routes(if_name) > 0:
                    cleaned = True
            except Exception:
                pass
        return cleaned

    def _cleanup_orphaned_binaries(self) -> list[int]:
        """Terminate orphaned sing-box.exe / usque.exe processes launched from ModBox's bin/ dir."""
        if os.name != "nt":
            return []
        killed: list[int] = []
        bin_dirs = {str((self.ctx.base_dir / "bin").resolve()).lower(), str((self.ctx.data_dir / "bin").resolve()).lower()}
        try:
            ps_cmd = (
                "Get-CimInstance Win32_Process -Filter \"Name='sing-box.exe' OR Name='usque.exe'\" "
                "-ErrorAction SilentlyContinue | Select-Object ProcessId, ExecutablePath | ConvertTo-Json -Compress"
            )
            res = self._run_net_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd])
            raw = (res.stdout or "").strip()
            if not raw:
                return []
            items = json.loads(raw)
            if isinstance(items, dict):
                items = [items]
            active_pid = self._proc.pid if (self._proc and self._proc.poll() is None) else None
            for item in items or []:
                pid = int(item.get("ProcessId") or 0)
                exe_path = str(item.get("ExecutablePath") or "").strip()
                if not pid or pid == active_pid or not exe_path:
                    continue
                parent_dir = str(Path(exe_path).resolve().parent).lower()
                if parent_dir in bin_dirs:
                    self._run_net_cmd(["taskkill", "/F", "/PID", str(pid)])
                    killed.append(pid)
        except Exception:
            pass
        return killed

    def _clear_stale_modbox_system_proxy(self) -> bool:
        """Clear HKCU Internet Settings ProxyEnable=0 ONLY if pointing to ModBox's local mixed port."""
        if os.name != "nt":
            return False
        try:
            import winreg

            settings = self.ctx.settings_store.load()
            mixed_port = int((settings.get("engine") or {}).get("mixed_port") or 12081)
            key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
                try:
                    proxy_srv, _ = winreg.QueryValueEx(key, "ProxyServer")
                except OSError:
                    return False
                srv_str = str(proxy_srv or "").strip().lower()
                if f"127.0.0.1:{mixed_port}" in srv_str:
                    winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
                    return True
        except Exception:
            pass
        return False

    def repair_network(self) -> dict[str, Any]:
        """Full 1-click Windows network recovery: stop cores, disarm kill switch, clean routes/NRPT/proxy/DNS."""
        with self._lock:
            candidate_ifaces: list[str] = []
            rt_iface = str(self._runtime.get("tun_interface_name") or "").strip()
            if rt_iface:
                candidate_ifaces.append(rt_iface)
            try:
                if self._session_marker_path.exists():
                    marker = json.loads(self._session_marker_path.read_text(encoding="utf-8"))
                    if isinstance(marker, dict):
                        m_iface = str(marker.get("tun_interface") or "").strip()
                        if m_iface and m_iface not in candidate_ifaces:
                            candidate_ifaces.append(m_iface)
            except Exception:
                pass
            if "ModBoxVPN" not in candidate_ifaces:
                candidate_ifaces.append("ModBoxVPN")

            self.disconnect()
            if os.name == "nt" and not _is_windows_admin() and self.is_helper_available():
                self._helper.repair_network()
            killed = self._cleanup_orphaned_binaries()
            mdns_cleaned = self._cleanup_all_mdns_routes()
            tun_routes_cleaned = 0
            for if_name in candidate_ifaces:
                tun_routes_cleaned += self._cleanup_stale_tun_routes(if_name)
            nrpt_ok = self._cleanup_stale_nrpt_rules()
            proxy_cleared = self._clear_stale_modbox_system_proxy()
            smart_dns_reverted = self._revert_smart_dns_on_cleanup()
            self._write_session_marker(False)
            dns_flushed = False
            if os.name == "nt":
                try:
                    dns_flushed = self._run_net_cmd(["ipconfig", "/flushdns"]).returncode == 0
                except Exception:
                    dns_flushed = False
            self.ctx.emit_log(
                "SYSTEM",
                f"Network repair completed (orphans_killed={len(killed)}, mdns_cleaned={mdns_cleaned}, "
                f"tun_routes_cleaned={tun_routes_cleaned}, nrpt_cleaned={nrpt_ok}, "
                f"proxy_cleared={proxy_cleared}, smart_dns_reverted={smart_dns_reverted}, dns_flushed={dns_flushed}).",
            )
            return {
                "ok": True,
                "orphans_killed": killed,
                "mdns_cleaned": mdns_cleaned,
                "tun_routes_cleaned": tun_routes_cleaned,
                "nrpt_cleaned": nrpt_ok,
                "proxy_cleared": proxy_cleared,
                "smart_dns_reverted": smart_dns_reverted,
                "dns_flushed": dns_flushed,
                "status": self.get_status(),
            }

    def reconnect(self) -> dict[str, Any]:
        with self._lock:
            prof = self._active_profile
            if not prof:
                return {"ok": False, "error": "No active profile to reconnect."}
            return self.connect(prof)

    @staticmethod
    def _build_loopback_opener() -> urllib.request.OpenerDirector:
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _wait_until_ready(
        self,
        proc: subprocess.Popen[bytes],
        clash_port: int,
        clash_secret: str,
        timeout: float,
        startup_lines: list[str] | None = None,
        startup_lock: threading.Lock | None = None,
    ) -> bool:
        start_ts = time.monotonic()
        deadline = start_ts + timeout
        max_deadline = start_ts + min(30.0, timeout + 10.0)
        extended = False
        url = f"http://127.0.0.1:{clash_port}/version"
        headers = {"Authorization": f"Bearer {clash_secret}"} if clash_secret else {}
        opener = self._build_loopback_opener()
        while True:
            if self._stopping_event.is_set() or proc.poll() is not None:
                return False
            if time.monotonic() >= deadline:
                if not extended and startup_lines is not None and deadline < max_deadline:
                    if startup_lock is not None:
                        with startup_lock:
                            snapshot = list(startup_lines)
                    else:
                        snapshot = list(startup_lines)
                    if any("open interface take too much time" in ln.lower() for ln in snapshot):
                        deadline = max_deadline
                        extended = True
                        continue
                return False
            try:
                req = urllib.request.Request(url, headers=headers)
                with opener.open(req, timeout=0.4) as resp:
                    if resp.status == 200:
                        return True
            except Exception:
                if self._stopping_event.wait(0.15):
                    return False

    def _read_output(
        self,
        proc: subprocess.Popen[bytes],
        startup_lines: list[str] | None = None,
        startup_lock: threading.Lock | None = None,
    ) -> None:
        if not proc.stdout:
            return
        try:
            for raw_line in iter(proc.stdout.readline, b""):
                if not raw_line:
                    break
                text = raw_line.decode("utf-8", errors="replace").rstrip()
                if text:
                    if startup_lines is not None:
                        if startup_lock is not None:
                            with startup_lock:
                                if len(startup_lines) < 80:
                                    startup_lines.append(text)
                        elif len(startup_lines) < 80:
                            startup_lines.append(text)
                    self.ctx.emit_log("CORE", text)
        except Exception:
            pass

    def _watch_tunnel_health(
        self,
        proc: subprocess.Popen[bytes],
        stop_event: threading.Event,
        fallback_ctx: dict[str, Any],
    ) -> None:
        """Monitor primary port 443 tunnel health; fail over to alternate port on consecutive stalls."""
        mixed_port = int(fallback_ctx["instance_kwargs"]["mixed_port"])
        consecutive_failures = 0
        while not stop_event.is_set():
            if stop_event.wait(self._health_check_interval):
                return
            if self._stopping_event.is_set() or proc.poll() is not None:
                return
            if self.is_in_wake_grace():
                consecutive_failures = 0
                continue
            probe_ok, _probe_err = self._verify_tunnel_connectivity(
                proc, mixed_port, timeout=self._health_probe_timeout
            )
            if stop_event.is_set() or self._stopping_event.is_set():
                return
            if self.is_in_wake_grace():
                consecutive_failures = 0
                continue
            if probe_ok:
                consecutive_failures = 0
                continue
            consecutive_failures += 1
            if consecutive_failures >= self._health_fail_threshold:
                self._perform_runtime_failover(proc, stop_event, fallback_ctx)
                return

    def _wait_network_after_resume(self, timeout: float = 15.0) -> bool:
        """Wait briefly for physical network interface/DNS readiness after wake from sleep."""
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            if self._stopping_event.is_set():
                return False
            for host, port in (("1.1.1.1", 443), ("1.1.1.1", 53), ("8.8.8.8", 53)):
                try:
                    with socket.create_connection((host, port), timeout=1.2):
                        return True
                except OSError:
                    continue
            if time.monotonic() >= deadline:
                return False
            if self._stopping_event.wait(0.8):
                return False

    def on_power_suspend(self) -> None:
        """Mark suspend/wake-grace window so standby blips never trigger false error spam."""
        if self._stopping_event.is_set():
            return
        with self._state_lock:
            self._suspended = True
            self._wake_grace_until = time.monotonic() + self._wake_grace_seconds
        if self.is_running or self._power_reconnect_pending:
            self.ctx.emit_log("SYSTEM", "System suspending; armed VPN wake-grace protection.")

    def on_power_resume(self, *, wait_timeout: float = 15.0) -> dict[str, Any]:
        """Recover stalled TUN/proxy sockets cleanly after Windows sleep/Modern Standby."""
        if self._stopping_event.is_set():
            return {"ok": False, "action": "cancelled"}

        with self._state_lock:
            self._suspended = False
            self._wake_grace_until = time.monotonic() + self._wake_grace_seconds

        if not self._power_resume_lock.acquire(blocking=False):
            return {"ok": True, "action": "already_resuming"}
        try:
            now_mono = time.monotonic()
            if self._last_power_resume_mono and (now_mono - self._last_power_resume_mono) < 4.0 and not self._power_reconnect_pending:
                return {"ok": True, "action": "debounced"}
            self._last_power_resume_mono = now_mono

            if self._stopping_event.is_set():
                return {"ok": False, "action": "cancelled"}

            proc = self._proc
            running = proc is not None and proc.poll() is None
            if not running and not self._power_reconnect_pending:
                return {"ok": True, "action": "idle"}

            prof = self._active_profile
            if not prof:
                self._power_reconnect_pending = False
                return {"ok": True, "action": "no_profile"}

            self._wait_network_after_resume(timeout=wait_timeout)
            if self._stopping_event.is_set():
                return {"ok": False, "action": "cancelled"}

            proc = self._proc
            if proc is not None and proc.poll() is None and not self._power_reconnect_pending:
                mixed_port = int(self._runtime.get("mixed_port") or 0)
                if mixed_port:
                    probe_ok, _ = self._verify_tunnel_connectivity(proc, mixed_port, timeout=3.0)
                    if probe_ok:
                        self.ctx.emit_log("SYSTEM", "System resumed from sleep; active VPN tunnel is healthy.")
                        return {"ok": True, "action": "healthy"}

            self._power_reconnect_pending = False
            self.ctx.emit_log("SYSTEM", "System resumed from sleep; reconnecting VPN cleanly...")
            res = self.connect(prof)
            return {"ok": bool(res.get("ok")), "action": "reconnected", "result": res}
        finally:
            self._power_resume_lock.release()

    def _watch_sleep_jump(self, proc: subprocess.Popen[bytes], stop_event: threading.Event) -> None:
        """Detect sleep/hibernation across ALL active profiles via wall-clock vs monotonic drift."""
        prev_mono = time.monotonic()
        prev_wall = time.time()
        while not stop_event.is_set() and not self._stopping_event.is_set():
            if stop_event.wait(self._sleep_monitor_interval):
                return
            if self._stopping_event.is_set() or proc.poll() is not None:
                return
            now_mono = time.monotonic()
            now_wall = time.time()
            drift = (now_wall - prev_wall) - (now_mono - prev_mono)
            prev_mono = now_mono
            prev_wall = now_wall
            if drift > self._sleep_jump_threshold:
                with self._state_lock:
                    self._wake_grace_until = max(
                        self._wake_grace_until,
                        now_mono + self._wake_grace_seconds,
                    )
                self.ctx.emit_log(
                    "SYSTEM",
                    f"Detected system sleep/wake jump ({int(drift)}s); verifying VPN tunnel...",
                )
                self.on_power_resume()
                return

    def _perform_runtime_failover(
        self,
        proc: subprocess.Popen[bytes],
        stop_event: threading.Event,
        fallback_ctx: dict[str, Any],
    ) -> None:
        alt_port = int(fallback_ctx["alt_port"])
        fb_profile = fallback_ctx["fallback_profile"]
        instance_kwargs = fallback_ctx["instance_kwargs"]
        with self._lock:
            if stop_event.is_set() or self._stopping or self._proc is not proc:
                return
            # Detach stalled proc before stopping it so _watch_process suppresses false-disconnect.
            self._proc = None
            if self._health_stop_event is stop_event:
                self._health_stop_event = None
            stop_event.set()
            self.ctx.emit_log(
                "SYSTEM",
                f"Detected tunnel stall on port 443; failing over to VLESS Reality alternate port {alt_port}...",
            )
            _graceful_stop_process(proc, timeout=3.0)
            self._cleanup_windows_mdns_routes()

            ok, new_proc, fb_config, err_msg = self._start_and_verify_instance(
                target_profile=fb_profile, skip_validation=True, **instance_kwargs
            )
            if not ok or new_proc is None:
                self._proc = None
                self._cleanup_windows_mdns_routes()
                self._stop_ssh_relay()
                self._stop_masque_relay()
                self._connected_at = None
                self._runtime = {}
                self._write_session_marker(False)
                self._last_error = f"Runtime failover to port {alt_port} failed: {err_msg}"
                self.ctx.emit_log("ERROR", self._last_error)
                if self.ctx.registry:
                    self.ctx.registry.dispatch("on_disconnected")
                return

            self._last_config = fb_config
            self._last_error = None
            self._proc = new_proc
            self._runtime["active_port"] = alt_port
            self._runtime["failover_active"] = True
            self._watcher_thread = threading.Thread(
                target=self._watch_process, args=(new_proc,), daemon=True, name="singbox-watch"
            )
            self._watcher_thread.start()
            self.ctx.emit_log(
                "SYSTEM",
                f"Runtime failover succeeded: now connected on VLESS Reality alternate port {alt_port}.",
            )

    def _watch_process(self, proc: subprocess.Popen[bytes]) -> None:
        rc = proc.wait()
        if self._stopping_event.is_set():
            return
        trigger_resume = False
        with self._lock:
            if self._stopping_event.is_set() or self._stopping or self._proc is not proc:
                return
            is_helper_proc = isinstance(proc, _HelperProcAdapter) or getattr(proc, "_helper", None) is not None
            if is_helper_proc or self._helper_managed:
                self._helper_managed = False
            self._stop_health_monitor()
            self._proc = None
            self._cleanup_windows_mdns_routes()
            self._stop_ssh_relay()
            self._stop_masque_relay()
            self._connected_at = None
            self._write_session_marker(False)

            if rc in (1073807364, -1073807364) or _is_windows_shutting_down():
                self._last_error = None
                if self.ctx.registry:
                    self.ctx.registry.dispatch("on_disconnected")
                return

            if self.is_in_wake_grace() and self._active_profile is not None:
                self._last_error = None
                self._power_reconnect_pending = True
                self.ctx.emit_log(
                    "SYSTEM",
                    f"sing-box exited during standby/wake grace (code {rc}); deferring to clean reconnect.",
                )
                trigger_resume = not self._suspended
                if self.ctx.registry:
                    self.ctx.registry.dispatch("on_disconnected")
            else:
                h_err = ""
                h_logs: list[str] = []
                if is_helper_proc:
                    try:
                        h_st = self._helper.status()
                        if isinstance(h_st, dict) and h_st.get("ok"):
                            h_err = str(h_st.get("last_error") or "").strip()
                            h_logs = [str(x) for x in (h_st.get("recent_logs") or []) if x]
                    except Exception:
                        pass
                for ln in h_logs[-5:]:
                    self.ctx.emit_log("CORE", ln)
                if h_err:
                    self._last_error = f"sing-box stopped unexpectedly (exit code {rc}): {h_err}"
                else:
                    self._last_error = f"sing-box stopped unexpectedly (exit code {rc})."
                self.ctx.emit_log("ERROR", self._last_error)
                if self.ctx.registry:
                    self.ctx.registry.dispatch("on_disconnected")
        if trigger_resume:
            threading.Thread(target=self.on_power_resume, daemon=True, name="modbox-wake-reconnect").start()
