"""Local asyncio TCP/TLS HTTP-Payload & WebSocket-Upgrade relay for SSH tunnels.

Allows sing-box's native ``ssh`` outbound to connect through custom HTTP
CONNECT payloads, SSH-WS (``Upgrade: websocket``) endpoints, or raw TLS/SNI
tunnels (HTTP Injector / NetMod style) by listening on ``127.0.0.1:<port>``
and performing the proxy/TLS handshake on a single-threaded asyncio event loop
before piping raw SSH bytes (avoiding OpenSSL multi-thread SSLSocket hazards).
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import ssl
import threading
import time
from typing import Callable, Optional


_SPLIT_RE = re.compile(r"(\[delay_split\]|\[split\])", re.IGNORECASE)
_MAX_HANDSHAKE_ATTEMPTS = 5


class _NonRetryableProxyError(ConnectionError):
    """Raised when the upstream proxy explicitly rejects the payload with a non-transient 4xx."""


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

        self._lock = threading.RLock()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._server: Optional[asyncio.AbstractServer] = None
        self._stop_requested = False
        self._cached_targets: list[str] = []
        self.port: int = 0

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

    def _build_ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        if self.allow_insecure or (self.sni and self.sni.lower() != self.proxy_host.lower()):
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

    async def _open_and_handshake(
        self,
        client_banner: bytes,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes, bool]:
        ssl_ctx = self._build_ssl_context() if self.use_tls else None
        sni_host = (self.sni or self.proxy_host).strip() or None
        steps = expand_payload_template(
            self.payload,
            target_host=self.target_host,
            target_port=self.target_port,
            sni=self.sni,
        )
        targets = self._resolve_connect_targets() or [self.connect_host]

        last_exc: Exception | None = None
        for attempt in range(_MAX_HANDSHAKE_ATTEMPTS):
            if self._stop_requested:
                raise ConnectionError("Relay stopped")
            upstream_writer: Optional[asyncio.StreamWriter] = None
            dial_host = targets[attempt % len(targets)]
            try:
                kw: dict = {}
                if ssl_ctx is not None:
                    kw["ssl"] = ssl_ctx
                    kw["server_hostname"] = sni_host
                upstream_reader, upstream_writer = await asyncio.wait_for(
                    asyncio.open_connection(dial_host, self.proxy_port, **kw),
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
                    retry_note = f" (attempt {attempt + 1})" if attempt > 0 else ""
                    self._emit(
                        f"[ModBox] SSH payload handshake OK ({first_line or 'SSH'} via {dial_host}:{self.proxy_port})"
                        f"{suffix}{retry_note}"
                    )
                elif client_banner:
                    upstream_writer.write(client_banner)
                    await upstream_writer.drain()
                    banner_sent = True

                return upstream_reader, upstream_writer, initial_server_bytes, banner_sent
            except _NonRetryableProxyError:
                if upstream_writer is not None:
                    try:
                        upstream_writer.close()
                    except Exception:
                        pass
                raise
            except (asyncio.TimeoutError, TimeoutError, ConnectionError, OSError, ssl.SSLError) as exc:
                last_exc = exc
                if upstream_writer is not None:
                    try:
                        upstream_writer.close()
                    except Exception:
                        pass
                if attempt + 1 < _MAX_HANDSHAKE_ATTEMPTS and not self._stop_requested:
                    self._emit(f"[ModBox] SSH handshake attempt {attempt + 1} retrying: {exc}")
                    await asyncio.sleep(0.2)
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        self._tune_socket(client_writer)
        upstream_writer: Optional[asyncio.StreamWriter] = None
        started_at = time.monotonic()
        try:
            client_banner = b""
            try:
                client_banner = await asyncio.wait_for(client_reader.read(256), timeout=2.0)
            except (asyncio.TimeoutError, TimeoutError):
                client_banner = b""

            upstream_reader, upstream_writer, initial_server_bytes, banner_sent = (
                await self._open_and_handshake(client_banner)
            )

            if initial_server_bytes:
                client_writer.write(initial_server_bytes)
                await client_writer.drain()
            if client_banner and not banner_sent:
                upstream_writer.write(client_banner)
                await upstream_writer.drain()

            stats = {"up": len(client_banner), "down": len(initial_server_bytes)}

            async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter, key: str) -> None:
                try:
                    while not self._stop_requested:
                        data = await src.read(32768)
                        if not data:
                            break
                        stats[key] += len(data)
                        dst.write(data)
                        await dst.drain()
                except Exception:
                    pass
                finally:
                    try:
                        if dst.can_write_eof():
                            dst.write_eof()
                    except Exception:
                        pass

            await asyncio.gather(
                pipe(client_reader, upstream_writer, "up"),
                pipe(upstream_reader, client_writer, "down"),
            )
            if not self._stop_requested:
                elapsed = time.monotonic() - started_at
                self._emit(
                    f"[ModBox] SSH tunnel stream closed after {elapsed:.1f}s "
                    f"(up={stats['up'] // 1024} KB, down={stats['down'] // 1024} KB)"
                )
        except Exception as exc:
            if not self._stop_requested:
                msg = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
                self._emit(f"[ModBox] SSH payload relay error: {msg}")
        finally:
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
            self._emit(
                f"[ModBox] SSH {mode} relay listening on 127.0.0.1:{self.port} -> "
                f"{self.proxy_host}:{self.proxy_port} (target {self.target_host}:{self.target_port})"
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
