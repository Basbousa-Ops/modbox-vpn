"""Global & Per-App Bandwidth Limiter module.

Spins up lightweight local asyncio token-bucket SOCKS5 relays:
  - Optional Global Tunnel Speed Cap relay (`throttle-global`) that caps ALL VPN TCP
    traffic (e.g. keep a 30 Mbps gaming-SNI bundle under 25-28 Mbps so it never spills
    into a secondary quota).
  - Optional Per-App relays (`throttle-0`, `throttle-1`, ...) for individual executables.
    When the Global Speed Cap is also enabled, per-app relays chain into the global relay
    so combined throughput never exceeds the global cap.

Works identically with EVERY proxy protocol (VLESS, VMess, Trojan, SS, Hysteria2, TUIC,
WireGuard) and allows live speed-limit updates without reconnecting!
"""

from __future__ import annotations

import asyncio
import collections
import socket
import threading
import time
import uuid
from typing import Any

from core.storage import JsonStore
from modules.base import BaseModule


DEFAULT_GLOBAL_CAP: dict[str, Any] = {
    "enabled": False,
    "down_rate": 25.0,
    "up_rate": 25.0,
    "unit": "Mbps",
}

DEFAULT_LIMITER_DATA: dict[str, Any] = {
    "enabled": True,
    "global": dict(DEFAULT_GLOBAL_CAP),
    "rules": [],  # [{"id", "name", "exe", "rate": 5.0, "unit": "Mbps"|"MB/s", "enabled": True}]
}


def rate_to_bytes_per_sec(rate: float, unit: str) -> float:
    val = max(0.05, float(rate))
    if (unit or "Mbps").strip() == "MB/s":
        return val * 1_000_000.0
    # Default: Mbps (megabits per second)
    return (val * 1_000_000.0) / 8.0


def _pick_free_local_port(exclude: set[int] | None = None) -> int:
    blocked = exclude or set()
    for _ in range(8):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = int(s.getsockname()[1])
            if port not in blocked:
                return port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class AsyncTokenBucket:
    """Smooth async token bucket supporting live rate updates and zero-lock fast-path."""

    def __init__(self, bytes_per_sec: float):
        self.rate = max(1024.0, float(bytes_per_sec))
        # Cap burst window to <= 50ms (and <= 128 KB) so VPS BBR STARTUP bursts backpressure quickly
        self.capacity = max(16384.0, min(self.rate * 0.05, 131_072.0))
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self._lock = asyncio.Lock()
        self._waiting = 0
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop | None) -> None:
        self._loop = loop

    def _apply_rate(self, bytes_per_sec: float) -> None:
        self.rate = max(1024.0, float(bytes_per_sec))
        self.capacity = max(16384.0, min(self.rate * 0.05, 131_072.0))
        if self.tokens > self.capacity:
            self.tokens = self.capacity

    def set_rate(self, bytes_per_sec: float) -> None:
        loop = self._loop
        if loop is not None and loop.is_running():
            try:
                running = asyncio.get_running_loop()
            except RuntimeError:
                running = None
            if running is not loop:
                loop.call_soon_threadsafe(self._apply_rate, bytes_per_sec)
                return
        self._apply_rate(bytes_per_sec)

    def try_consume_fast(self, nbytes: int) -> bool:
        """Lock-free synchronous fast-path for single-threaded event loop callbacks."""
        if nbytes <= 0:
            return True
        if self._waiting > 0 or self._lock.locked():
            return False
        now = time.monotonic()
        elapsed = now - self.updated
        if elapsed > 0.0:
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            self.updated = now
        if self.tokens >= nbytes:
            self.tokens -= nbytes
            return True
        return False

    async def consume(self, nbytes: int) -> None:
        if nbytes <= 0:
            return
        if self.try_consume_fast(nbytes):
            return
        remaining = float(nbytes)
        self._waiting += 1
        try:
            while remaining > 0:
                async with self._lock:
                    now = time.monotonic()
                    elapsed = max(0.0, now - self.updated)
                    self.updated = now
                    self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
                    if self.tokens >= 1.0:
                        take = min(self.tokens, remaining)
                        self.tokens -= take
                        remaining -= take
                        if remaining <= 0:
                            return
                    need = min(remaining, self.capacity) - self.tokens
                    sleep_for = max(0.001, need / self.rate)
                await asyncio.sleep(min(sleep_for, 0.25))
        finally:
            self._waiting -= 1


def _set_transport_nodelay(transport: asyncio.BaseTransport | None) -> None:
    if transport is None:
        return
    try:
        sock = transport.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass


class _PipeDirection:
    """Single-direction zero-copy relay with bounded queue and token-bucket pacing."""

    HIGH_WATER_QUEUE_BYTES = 32_768

    def __init__(
        self,
        relay: "_RelayServer",
        bucket: AsyncTokenBucket,
        is_down: bool,
        on_drain_close: Any,
    ):
        self.relay = relay
        self.bucket = bucket
        self.is_down = is_down
        self._on_drain_close = on_drain_close
        self.src_transport: asyncio.Transport | None = None
        self.dst_transport: asyncio.Transport | None = None
        self.queue: collections.deque[bytes] = collections.deque()
        self.queued_bytes = 0
        self.drain_task: asyncio.Task[None] | None = None
        self.eof_pending = False
        self.close_after_drain = False
        self.src_closed = False
        self.dst_write_paused = False
        self.read_paused = False
        self._write_resume_event: asyncio.Event | None = None

    def set_src(self, transport: asyncio.Transport) -> None:
        self.src_transport = transport

    def set_dst(self, transport: asyncio.Transport) -> None:
        self.dst_transport = transport
        if self.queue or self.eof_pending or self.close_after_drain:
            self._ensure_drain()

    def pause_writing(self) -> None:
        self.dst_write_paused = True
        if self.src_transport is not None and not self.src_transport.is_closing() and not self.read_paused:
            self.src_transport.pause_reading()
            self.read_paused = True

    def resume_writing(self) -> None:
        self.dst_write_paused = False
        if self._write_resume_event is not None:
            self._write_resume_event.set()
        if (
            self.read_paused
            and self.drain_task is None
            and self.queued_bytes < self.HIGH_WATER_QUEUE_BYTES
            and self.src_transport is not None
            and not self.src_transport.is_closing()
        ):
            self.src_transport.resume_reading()
            self.read_paused = False

    def feed(self, data: bytes) -> None:
        if not data:
            return
        dst = self.dst_transport
        if (
            dst is not None
            and not dst.is_closing()
            and not self.queue
            and self.drain_task is None
            and not self.dst_write_paused
            and len(data) <= self.HIGH_WATER_QUEUE_BYTES
            and (dst.get_write_buffer_size() + len(data)) <= self.HIGH_WATER_QUEUE_BYTES
            and self.bucket.try_consume_fast(len(data))
        ):
            dst.write(data)
            if self.is_down:
                self.relay.bytes_down += len(data)
            else:
                self.relay.bytes_up += len(data)
            return

        self.queue.append(data)
        self.queued_bytes += len(data)
        if (
            not self.read_paused
            and self.src_transport is not None
            and not self.src_transport.is_closing()
            and (self.queued_bytes >= self.HIGH_WATER_QUEUE_BYTES or dst is not None)
        ):
            # Pause reading while throttling/draining so socket buffers never bloat unboundedly
            self.src_transport.pause_reading()
            self.read_paused = True

        if dst is not None and self.drain_task is None:
            self._ensure_drain()

    def feed_eof(self) -> None:
        dst = self.dst_transport
        if dst is not None and not self.queue and self.drain_task is None:
            if not dst.is_closing():
                try:
                    if dst.can_write_eof():
                        dst.write_eof()
                except Exception:
                    pass
            return
        self.eof_pending = True
        if dst is not None and self.drain_task is None:
            self._ensure_drain()

    def mark_src_closed(self, abrupt: bool) -> bool:
        """Return True if peer can be closed immediately, False if drain task will close it."""
        self.src_closed = True
        if not abrupt and (self.queue or self.drain_task is not None) and self.dst_transport is not None:
            self.close_after_drain = True
            self._ensure_drain()
            return False
        self.cancel()
        return True

    def cancel(self) -> None:
        self.queue.clear()
        self.queued_bytes = 0
        if self.drain_task is not None and not self.drain_task.done():
            self.drain_task.cancel()
        self.drain_task = None

    def _ensure_drain(self) -> None:
        if self.drain_task is None and self.dst_transport is not None:
            loop = asyncio.get_running_loop()
            self.drain_task = loop.create_task(self._drain_loop())

    async def _drain_loop(self) -> None:
        try:
            while self.queue:
                dst = self.dst_transport
                if dst is None or dst.is_closing():
                    return
                if self.dst_write_paused:
                    if self._write_resume_event is None:
                        self._write_resume_event = asyncio.Event()
                    self._write_resume_event.clear()
                    if self.dst_write_paused:
                        await self._write_resume_event.wait()
                    continue

                chunk = self.queue.popleft()
                self.queued_bytes -= len(chunk)
                step = 16384
                if len(chunk) <= step:
                    await self.bucket.consume(len(chunk))
                    if dst.is_closing():
                        return
                    if self.dst_write_paused:
                        if self._write_resume_event is None:
                            self._write_resume_event = asyncio.Event()
                        self._write_resume_event.clear()
                        if self.dst_write_paused:
                            await self._write_resume_event.wait()
                    if dst.is_closing():
                        return
                    dst.write(chunk)
                    if self.is_down:
                        self.relay.bytes_down += len(chunk)
                    else:
                        self.relay.bytes_up += len(chunk)
                else:
                    view = memoryview(chunk)
                    for off in range(0, len(chunk), step):
                        if self.dst_write_paused:
                            if self._write_resume_event is None:
                                self._write_resume_event = asyncio.Event()
                            self._write_resume_event.clear()
                            if self.dst_write_paused:
                                await self._write_resume_event.wait()
                        part = bytes(view[off : off + step])
                        await self.bucket.consume(len(part))
                        if dst.is_closing():
                            return
                        dst.write(part)
                        if self.is_down:
                            self.relay.bytes_down += len(part)
                        else:
                            self.relay.bytes_up += len(part)

            dst = self.dst_transport
            if self.eof_pending and dst is not None and not dst.is_closing():
                self.eof_pending = False
                try:
                    if dst.can_write_eof():
                        dst.write_eof()
                except Exception:
                    pass
            if self.close_after_drain:
                self.close_after_drain = False
                self._on_drain_close()
                return
        except asyncio.CancelledError:
            return
        except Exception:
            self._on_drain_close()
            return
        finally:
            self.drain_task = None
            if (
                not self.src_closed
                and not self.dst_write_paused
                and self.read_paused
                and self.src_transport is not None
                and not self.src_transport.is_closing()
            ):
                self.src_transport.resume_reading()
                self.read_paused = False
            if self.queue and self.dst_transport is not None and not self.dst_transport.is_closing():
                self._ensure_drain()


class _RelaySession:
    """Pairs one accepted client transport with one upstream TCP transport."""

    def __init__(self, relay: "_RelayServer"):
        self.relay = relay
        self.client_transport: asyncio.Transport | None = None
        self.up_transport: asyncio.Transport | None = None
        self.connect_task: asyncio.Task[None] | None = None
        self._closed = False
        self.up_pipe = _PipeDirection(relay, relay.up_bucket, False, self.close)
        self.down_pipe = _PipeDirection(relay, relay.down_bucket, True, self.close)

    def start(self, client_transport: asyncio.Transport) -> None:
        self.client_transport = client_transport
        _set_transport_nodelay(client_transport)
        client_transport.set_write_buffer_limits(high=32_768, low=8_192)
        self.up_pipe.set_src(client_transport)
        self.down_pipe.set_dst(client_transport)
        self.relay.active_conns += 1
        self.relay._sessions.add(self)
        loop = asyncio.get_running_loop()
        self.connect_task = loop.create_task(self._connect_upstream(loop))

    async def _connect_upstream(self, loop: asyncio.AbstractEventLoop) -> None:
        try:
            up_transport, _ = await asyncio.wait_for(
                loop.create_connection(
                    lambda: _UpstreamProto(self),
                    self.relay.upstream_host,
                    self.relay.upstream_port,
                ),
                timeout=5.0,
            )
            if self._closed:
                up_transport.close()
                return
        except Exception:
            self.close()

    def on_upstream_connected(self, up_transport: asyncio.Transport) -> None:
        if self._closed:
            up_transport.close()
            return
        self.up_transport = up_transport
        _set_transport_nodelay(up_transport)
        up_transport.set_write_buffer_limits(high=32_768, low=8_192)
        self.down_pipe.set_src(up_transport)
        self.up_pipe.set_dst(up_transport)

    def on_client_lost(self, exc: BaseException | None) -> None:
        if self._closed:
            return
        if self.up_pipe.mark_src_closed(abrupt=exc is not None):
            self.close()

    def on_upstream_lost(self, exc: BaseException | None) -> None:
        if self._closed:
            return
        if self.down_pipe.mark_src_closed(abrupt=exc is not None):
            self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.relay._sessions.discard(self)
        self.relay.active_conns = max(0, self.relay.active_conns - 1)
        if self.connect_task is not None and not self.connect_task.done():
            self.connect_task.cancel()
        self.up_pipe.cancel()
        self.down_pipe.cancel()
        for t in (self.client_transport, self.up_transport):
            if t is not None and not t.is_closing():
                try:
                    t.close()
                except Exception:
                    pass


class _ClientProto(asyncio.Protocol):
    def __init__(self, relay: "_RelayServer"):
        self.session = _RelaySession(relay)

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.Transport)
        self.session.start(transport)

    def data_received(self, data: bytes) -> None:
        self.session.up_pipe.feed(data)

    def eof_received(self) -> bool:
        self.session.up_pipe.feed_eof()
        return True

    def pause_writing(self) -> None:
        self.session.down_pipe.pause_writing()

    def resume_writing(self) -> None:
        self.session.down_pipe.resume_writing()

    def connection_lost(self, exc: BaseException | None) -> None:
        self.session.on_client_lost(exc)


class _UpstreamProto(asyncio.Protocol):
    def __init__(self, session: _RelaySession):
        self.session = session

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.Transport)
        self.session.on_upstream_connected(transport)

    def data_received(self, data: bytes) -> None:
        self.session.down_pipe.feed(data)

    def eof_received(self) -> bool:
        self.session.down_pipe.feed_eof()
        return True

    def pause_writing(self) -> None:
        self.session.up_pipe.pause_writing()

    def resume_writing(self) -> None:
        self.session.up_pipe.resume_writing()

    def connection_lost(self, exc: BaseException | None) -> None:
        self.session.on_upstream_lost(exc)


class _RelayServer:
    """Local TCP->SOCKS5 relay with shared download & upload token buckets."""

    def __init__(
        self,
        exe: str,
        upstream_host: str,
        upstream_port: int,
        down_bytes_per_sec: float,
        up_bytes_per_sec: float | None = None,
    ):
        self.exe = exe
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        up_bps = down_bytes_per_sec if up_bytes_per_sec is None else up_bytes_per_sec
        self.down_bucket = AsyncTokenBucket(down_bytes_per_sec)
        self.up_bucket = AsyncTokenBucket(up_bps)
        self.server: asyncio.AbstractServer | None = None
        self.port: int = 0
        self.active_conns = 0
        self.bytes_down = 0
        self.bytes_up = 0
        self._sessions: set[_RelaySession] = set()

    def update_rate(self, bytes_per_sec: float) -> None:
        self.down_bucket.set_rate(bytes_per_sec)
        self.up_bucket.set_rate(bytes_per_sec)

    def update_rates(self, down_bytes_per_sec: float, up_bytes_per_sec: float) -> None:
        self.down_bucket.set_rate(down_bytes_per_sec)
        self.up_bucket.set_rate(up_bytes_per_sec)

    async def start(self) -> int:
        loop = asyncio.get_running_loop()
        self.down_bucket.bind_loop(loop)
        self.up_bucket.bind_loop(loop)
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            srv_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            srv_sock.bind(("127.0.0.1", 0))
            srv_sock.listen(256)
            srv_sock.setblocking(False)
            self.port = int(srv_sock.getsockname()[1])
            self.server = await loop.create_server(
                lambda: _ClientProto(self),
                sock=srv_sock,
                backlog=256,
            )
        except Exception:
            srv_sock.close()
            raise
        return self.port

    async def stop(self) -> None:
        for sess in list(self._sessions):
            sess.close()
        if self.server is not None:
            self.server.close()
            try:
                await self.server.wait_closed()
            except Exception:
                pass
            self.server = None


class BandwidthLimiterModule(BaseModule):
    """Global tunnel + per-app bandwidth throttling module."""

    module_id = "bandwidth_limiter"
    display_name = "Bandwidth Limiter"

    def __init__(self, ctx, manifest_entry):
        super().__init__(ctx, manifest_entry)
        self.store = JsonStore(ctx.data_dir / "limiter.json", DEFAULT_LIMITER_DATA)
        self._lock = threading.RLock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._relays: dict[str, _RelayServer] = {}  # exe.lower() -> _RelayServer
        self._relay_specs: list[dict[str, Any]] = []
        self._global_relay: _RelayServer | None = None
        self._global_relay_spec: dict[str, Any] | None = None
        self._dedicated_upstream_port: int | None = None

    def _load_normalized(self) -> dict[str, Any]:
        data = self.store.load()
        g = dict(DEFAULT_GLOBAL_CAP)
        if isinstance(data.get("global"), dict):
            g.update(data["global"])
        data["global"] = g
        if not isinstance(data.get("rules"), list):
            data["rules"] = []
        return data

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        with self._lock:
            if self._loop and self._loop.is_running():
                return self._loop
            ready = threading.Event()

            def _run() -> None:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                self._loop = loop
                ready.set()
                loop.run_forever()
                loop.close()

            self._thread = threading.Thread(target=_run, daemon=True, name="bandwidth-limiter")
            self._thread.start()
            ready.wait(timeout=3.0)
            assert self._loop is not None
            return self._loop

    def start_relays_for_upstream(self, upstream_host: str, upstream_port: int) -> list[dict[str, Any]]:
        """Start global + per-app local throttled relays and return per-app config specs."""
        self.stop_relays()
        data = self._load_normalized()
        if not data.get("enabled", True):
            return []

        g = data.get("global") or {}
        global_enabled = bool(g.get("enabled", False))
        active_rules = [r for r in data.get("rules", []) if r.get("enabled", True) and r.get("exe")]
        if not global_enabled and not active_rules:
            return []

        loop = self._ensure_loop()
        specs: list[dict[str, Any]] = []
        global_spec: dict[str, Any] | None = None
        global_relay_ref: list[_RelayServer | None] = [None]

        async def _spawn_all() -> None:
            nonlocal global_spec
            per_app_host = upstream_host
            per_app_port = int(upstream_port)

            if global_enabled:
                unit = "MB/s" if str(g.get("unit", "Mbps")).strip() == "MB/s" else "Mbps"
                down_rate = max(0.1, float(g.get("down_rate", 25.0)))
                up_rate = max(0.1, float(g.get("up_rate", down_rate)))
                down_bps = rate_to_bytes_per_sec(down_rate, unit)
                up_bps = rate_to_bytes_per_sec(up_rate, unit)
                g_relay = _RelayServer("__global__", upstream_host, int(upstream_port), down_bps, up_bps)
                g_port = await g_relay.start()
                global_relay_ref[0] = g_relay
                global_spec = {
                    "port": g_port,
                    "down_rate": down_rate,
                    "up_rate": up_rate,
                    "unit": unit,
                    "down_bytes_per_sec": down_bps,
                    "up_bytes_per_sec": up_bps,
                }
                # Chain per-app relays through the global relay so combined throughput stays within the global cap
                per_app_host = "127.0.0.1"
                per_app_port = g_port

            for rule in active_rules:
                bps = rate_to_bytes_per_sec(rule.get("rate", 5.0), rule.get("unit", "Mbps"))
                relay = _RelayServer(rule["exe"], per_app_host, per_app_port, bps)
                port = await relay.start()
                self._relays[rule["exe"].lower()] = relay
                specs.append(
                    {
                        "exe": rule["exe"],
                        "port": port,
                        "bytes_per_sec": bps,
                        "rate": rule.get("rate"),
                        "unit": rule.get("unit", "Mbps"),
                    }
                )

        fut = asyncio.run_coroutine_threadsafe(_spawn_all(), loop)
        fut.result(timeout=5.0)
        with self._lock:
            self._global_relay = global_relay_ref[0]
            self._global_relay_spec = global_spec
            self._relay_specs = specs

        if global_spec:
            self.ctx.emit_log(
                "LIMITER",
                f"Started global tunnel speed cap: ↓{global_spec['down_rate']} / ↑{global_spec['up_rate']} "
                f"{global_spec['unit']} @ :{global_spec['port']}",
            )
        if specs:
            self.ctx.emit_log(
                "LIMITER",
                f"Started {len(specs)} per-app bandwidth limiter relay(s): "
                + ", ".join(f"{s['exe']} ({s['rate']} {s['unit']} @ :{s['port']})" for s in specs),
            )
        return specs

    def stop_relays(self) -> None:
        with self._lock:
            relays = list(self._relays.values())
            if self._global_relay is not None:
                relays.append(self._global_relay)
            self._relays.clear()
            self._relay_specs = []
            self._global_relay = None
            self._global_relay_spec = None
            self._dedicated_upstream_port = None
            loop = self._loop
        if relays and loop and loop.is_running():
            async def _stop_all() -> None:
                for r in relays:
                    await r.stop()

            try:
                asyncio.run_coroutine_threadsafe(_stop_all(), loop).result(timeout=3.0)
            except Exception:
                pass

    def on_before_connect(self, profile: dict[str, Any], runtime: dict[str, Any]) -> None:
        mixed_port = int(runtime.get("mixed_port") or 12081)
        clash_port = int(runtime.get("clash_port") or 19090)
        tun_enabled = bool(runtime.get("tun_enabled", True))
        data = self._load_normalized()
        g = data.get("global") or {}
        has_active = bool(data.get("enabled", True)) and (
            bool(g.get("enabled", False))
            or any(r.get("enabled", True) and r.get("exe") for r in data.get("rules", []))
        )
        upstream_port = mixed_port
        dedicated_port: int | None = None
        if tun_enabled and has_active:
            dedicated_port = _pick_free_local_port(exclude={mixed_port, clash_port})
            upstream_port = dedicated_port
        self.start_relays_for_upstream("127.0.0.1", upstream_port)
        with self._lock:
            if dedicated_port and (self._global_relay_spec is not None or self._relay_specs):
                self._dedicated_upstream_port = dedicated_port
            else:
                self._dedicated_upstream_port = None

    def contribute_config(self, config_inputs: dict[str, Any]) -> None:
        with self._lock:
            up_port = self._dedicated_upstream_port
            relays = [dict(r) for r in self._relay_specs]
            g_spec = dict(self._global_relay_spec) if self._global_relay_spec else None
            if up_port:
                if g_spec is not None:
                    g_spec["upstream_port"] = up_port
                for r in relays:
                    r["upstream_port"] = up_port
            config_inputs["limiter_relays"] = relays
            config_inputs["global_limiter_relay"] = g_spec

    def on_disconnected(self) -> None:
        self.stop_relays()

    def on_shutdown(self) -> None:
        self.stop_relays()
        with self._lock:
            loop = self._loop
            self._loop = None
        if loop and loop.is_running():
            loop.call_soon_threadsafe(loop.stop)

    def get_config(self) -> dict[str, Any]:
        data = self._load_normalized()
        with self._lock:
            live = {
                k: {
                    "port": r.port,
                    "active_conns": r.active_conns,
                    "bytes_down": r.bytes_down,
                    "bytes_up": r.bytes_up,
                }
                for k, r in self._relays.items()
            }
            live_global = (
                {
                    "port": self._global_relay.port,
                    "active_conns": self._global_relay.active_conns,
                    "bytes_down": self._global_relay.bytes_down,
                    "bytes_up": self._global_relay.bytes_up,
                }
                if self._global_relay is not None
                else None
            )
        data["live"] = live
        data["live_global"] = live_global
        return data

    def set_enabled(self, enabled: bool) -> dict[str, Any]:
        data = self._load_normalized()
        data["enabled"] = bool(enabled)
        self.store.save(data)
        return {
            "ok": True,
            "data": self.get_config(),
            "reconnect_required": bool(self.ctx.runner and self.ctx.runner.is_running),
        }

    def set_global_limit(
        self,
        enabled: bool,
        down_rate: float,
        up_rate: float | None = None,
        unit: str = "Mbps",
    ) -> dict[str, Any]:
        down_val = max(0.1, float(down_rate))
        up_val = down_val if up_rate is None or str(up_rate).strip() == "" else max(0.1, float(up_rate))
        unit_clean = "MB/s" if (unit or "").strip() == "MB/s" else "Mbps"
        en = bool(enabled)

        data = self._load_normalized()
        data["global"] = {
            "enabled": en,
            "down_rate": down_val,
            "up_rate": up_val,
            "unit": unit_clean,
        }
        self.store.save(data)

        live_updated = False
        with self._lock:
            if en and data.get("enabled", True) and self._global_relay is not None:
                self._global_relay.update_rates(
                    rate_to_bytes_per_sec(down_val, unit_clean),
                    rate_to_bytes_per_sec(up_val, unit_clean),
                )
                if self._global_relay_spec is not None:
                    self._global_relay_spec["down_rate"] = down_val
                    self._global_relay_spec["up_rate"] = up_val
                    self._global_relay_spec["unit"] = unit_clean
                live_updated = True
            relay_running = self._global_relay is not None

        is_connected = bool(self.ctx.runner and self.ctx.runner.is_running)
        reconnect_required = is_connected and (en != relay_running) and bool(data.get("enabled", True))
        if live_updated:
            self.ctx.emit_log("LIMITER", f"Live-updated global tunnel cap to ↓{down_val} / ↑{up_val} {unit_clean}.")
        return {
            "ok": True,
            "data": self.get_config(),
            "live_updated": live_updated,
            "reconnect_required": reconnect_required,
        }

    def add_rule(self, exe: str, rate: float, unit: str = "Mbps", name: str = "") -> dict[str, Any]:
        exe_clean = (exe or "").strip().replace("/", "\\").split("\\")[-1]
        if not exe_clean:
            return {"ok": False, "error": "Executable name (e.g. chrome.exe) is required."}
        if not exe_clean.lower().endswith(".exe") and "." not in exe_clean:
            exe_clean = f"{exe_clean}.exe"
        rate_val = max(0.1, float(rate))
        unit_clean = "MB/s" if (unit or "").strip() == "MB/s" else "Mbps"

        data = self._load_normalized()
        for existing in data["rules"]:
            if existing["exe"].lower() == exe_clean.lower():
                existing["rate"] = rate_val
                existing["unit"] = unit_clean
                existing["enabled"] = True
                if name:
                    existing["name"] = name.strip()
                self.store.save(data)
                # Live-adjust rate immediately if relay is already running!
                with self._lock:
                    relay = self._relays.get(exe_clean.lower())
                    if relay:
                        relay.update_rate(rate_to_bytes_per_sec(rate_val, unit_clean))
                return {"ok": True, "data": self.get_config(), "live_updated": bool(relay)}

        data["rules"].append(
            {
                "id": uuid.uuid4().hex[:10],
                "name": (name or exe_clean.removesuffix(".exe").removesuffix(".EXE")).strip(),
                "exe": exe_clean,
                "rate": rate_val,
                "unit": unit_clean,
                "enabled": True,
            }
        )
        self.store.save(data)
        return {"ok": True, "data": self.get_config(), "reconnect_required": bool(self.ctx.runner and self.ctx.runner.is_running)}

    def toggle_rule(self, rule_id: str, enabled: bool) -> dict[str, Any]:
        data = self._load_normalized()
        for r in data["rules"]:
            if r["id"] == rule_id:
                r["enabled"] = bool(enabled)
                self.store.save(data)
                return {"ok": True, "data": self.get_config()}
        return {"ok": False, "error": "Rule not found."}

    def remove_rule(self, rule_id: str) -> dict[str, Any]:
        data = self._load_normalized()
        data["rules"] = [r for r in data["rules"] if r.get("id") != rule_id]
        self.store.save(data)
        return {"ok": True, "data": self.get_config()}

    def get_status(self) -> dict[str, Any]:
        data = self._load_normalized()
        g = data.get("global") or {}
        with self._lock:
            running = len(self._relays)
            global_active = self._global_relay is not None
        return {
            "enabled": bool(data.get("enabled", True)),
            "global_enabled": bool(data.get("enabled", True) and g.get("enabled", False)),
            "global_active": global_active,
            "global_down_rate": g.get("down_rate", 25.0),
            "global_up_rate": g.get("up_rate", 25.0),
            "global_unit": g.get("unit", "Mbps"),
            "rules": len([r for r in data.get("rules", []) if r.get("enabled", True)]),
            "active_relays": running,
        }

    def get_api(self) -> dict[str, Any]:
        return {
            "limiter_get": self.get_config,
            "limiter_set_enabled": self.set_enabled,
            "limiter_set_global": self.set_global_limit,
            "limiter_add_rule": self.add_rule,
            "limiter_toggle_rule": self.toggle_rule,
            "limiter_remove_rule": self.remove_rule,
        }
