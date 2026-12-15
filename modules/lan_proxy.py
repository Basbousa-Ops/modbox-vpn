"""LAN Proxy Sharing module.

Exposes a local HTTP + SOCKS5 gateway on `0.0.0.0:<port>` (default 2080) that forwards
LAN devices directly into sing-box's local `mixed-in` (`127.0.0.1:<mixed_port>`).
Includes LAN IP discovery, per-client byte & connection tracking, per-IP blocking,
device aliases, and an automatic Windows Firewall rule helper.
"""

from __future__ import annotations

import asyncio
import os
import socket
import subprocess
import threading
import time
from typing import Any

import psutil

from core.storage import JsonStore
from modules.base import BaseModule


DEFAULT_LAN_DATA: dict[str, Any] = {
    "enabled": False,
    "port": 2080,
    "blocked_ips": [],
    "aliases": {},  # ip -> friendly name
}


def get_lan_ipv4_addresses() -> list[str]:
    ips: list[str] = []
    for if_name, addrs in psutil.net_if_addrs().items():
        if "modbox" in if_name.lower() or "housevpn" in if_name.lower() or "wintun" in if_name.lower():
            continue
        for addr in addrs:
            if addr.family == socket.AF_INET:
                ip = addr.address
                if ip.startswith(("127.", "169.254.", "172.19.0.")):
                    continue
                if ip not in ips:
                    ips.append(ip)
    return ips


class LanProxyModule(BaseModule):
    """LAN HTTP/SOCKS5 proxy gateway sharing the active VPN tunnel on your LAN."""

    module_id = "lan_proxy"
    display_name = "LAN Proxy Sharing"

    def __init__(self, ctx, manifest_entry):
        super().__init__(ctx, manifest_entry)
        self.store = JsonStore(ctx.data_dir / "lan_proxy.json", DEFAULT_LAN_DATA)
        self._lock = threading.RLock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._server: asyncio.AbstractServer | None = None
        self._running = False
        self._bound_port: int | None = None
        self._upstream_port: int = 12081
        self._last_error: str | None = None
        self._clients: dict[str, dict[str, Any]] = {}  # ip -> stats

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

            self._thread = threading.Thread(target=_run, daemon=True, name="lan-proxy-gateway")
            self._thread.start()
            ready.wait(timeout=3.0)
            assert self._loop is not None
            return self._loop

    def start_gateway(self, port: int | None = None, upstream_port: int | None = None) -> dict[str, Any]:
        self.stop_gateway()
        data = self.store.load()
        listen_port = int(port or data.get("port") or 2080)
        if upstream_port is not None:
            self._upstream_port = int(upstream_port)

        loop = self._ensure_loop()

        async def _start() -> int:
            srv = await asyncio.start_server(self._handle_client, "0.0.0.0", listen_port)
            self._server = srv
            return int(srv.sockets[0].getsockname()[1])

        try:
            bound = asyncio.run_coroutine_threadsafe(_start(), loop).result(timeout=4.0)
            with self._lock:
                self._running = True
                self._bound_port = bound
                self._last_error = None
            self._ensure_firewall_rule(bound)
            self.ctx.emit_log("LAN", f"LAN Proxy listening on 0.0.0.0:{bound} -> 127.0.0.1:{self._upstream_port}")
            return {"ok": True, "port": bound}
        except Exception as exc:
            with self._lock:
                self._running = False
                self._bound_port = None
                self._last_error = str(exc)
            self.ctx.emit_log("ERROR", f"LAN Proxy failed to bind port {listen_port}: {exc}")
            return {"ok": False, "error": str(exc)}

    def stop_gateway(self) -> dict[str, Any]:
        with self._lock:
            srv = self._server
            self._server = None
            self._running = False
            self._bound_port = None
            loop = self._loop
        if srv and loop and loop.is_running():
            async def _close() -> None:
                srv.close()
                try:
                    await srv.wait_closed()
                except Exception:
                    pass

            try:
                asyncio.run_coroutine_threadsafe(_close(), loop).result(timeout=3.0)
            except Exception:
                pass
            self.ctx.emit_log("LAN", "LAN Proxy gateway stopped.")
        return {"ok": True}

    def _ensure_firewall_rule(self, port: int) -> None:
        if os.name != "nt":
            return
        try:
            rule_name = "ModBoxVPN LAN Proxy"
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
                capture_output=True,
                timeout=3,
                creationflags=0x08000000,
            )
            subprocess.run(
                [
                    "netsh",
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    f"name={rule_name}",
                    "dir=in",
                    "action=allow",
                    "protocol=TCP",
                    f"localport={port}",
                ],
                capture_output=True,
                timeout=3,
                creationflags=0x08000000,
            )
        except Exception:
            pass

    async def _handle_client(
        self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter
    ) -> None:
        peer = client_writer.get_extra_info("peername")
        peer_ip = str(peer[0]) if peer else "unknown"

        cfg = self.store.load()
        if peer_ip in (cfg.get("blocked_ips") or []):
            try:
                client_writer.close()
            except Exception:
                pass
            return

        with self._lock:
            entry = self._clients.setdefault(
                peer_ip,
                {
                    "ip": peer_ip,
                    "active_conns": 0,
                    "total_conns": 0,
                    "bytes_down": 0,
                    "bytes_up": 0,
                    "last_seen": time.time(),
                },
            )
            entry["active_conns"] += 1
            entry["total_conns"] += 1
            entry["last_seen"] = time.time()

        upstream_writer: asyncio.StreamWriter | None = None
        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", self._upstream_port),
                timeout=4.0,
            )

            async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter, is_down: bool) -> None:
                try:
                    while True:
                        chunk = await src.read(32768)
                        if not chunk:
                            break
                        dst.write(chunk)
                        await dst.drain()
                        with self._lock:
                            e = self._clients.get(peer_ip)
                            if e:
                                if is_down:
                                    e["bytes_down"] += len(chunk)
                                else:
                                    e["bytes_up"] += len(chunk)
                                e["last_seen"] = time.time()
                except Exception:
                    pass
                finally:
                    try:
                        if dst.can_write_eof():
                            dst.write_eof()
                    except Exception:
                        pass

            await asyncio.gather(
                pipe(client_reader, upstream_writer, False),
                pipe(upstream_reader, client_writer, True),
            )
        except Exception:
            pass
        finally:
            with self._lock:
                e = self._clients.get(peer_ip)
                if e:
                    e["active_conns"] = max(0, e["active_conns"] - 1)
            for w in (client_writer, upstream_writer):
                if w is not None:
                    try:
                        w.close()
                    except Exception:
                        pass

    def on_connected(self, profile: dict[str, Any], runtime: dict[str, Any]) -> None:
        self._upstream_port = int(runtime.get("mixed_port") or 12081)
        data = self.store.load()
        if data.get("enabled"):
            self.start_gateway(port=int(data.get("port") or 2080), upstream_port=self._upstream_port)

    def on_disconnected(self) -> None:
        self.stop_gateway()

    def on_shutdown(self) -> None:
        self.stop_gateway()
        with self._lock:
            loop = self._loop
            self._loop = None
        if loop and loop.is_running():
            loop.call_soon_threadsafe(loop.stop)

    def set_settings(self, enabled: bool, port: int = 2080) -> dict[str, Any]:
        port_val = max(1024, min(65535, int(port)))
        data = self.store.load()
        data["enabled"] = bool(enabled)
        data["port"] = port_val
        self.store.save(data)

        if enabled and self.ctx.runner and self.ctx.runner.is_running:
            rt = self.ctx.runner.get_status().get("runtime") or {}
            res = self.start_gateway(port=port_val, upstream_port=int(rt.get("mixed_port") or 12081))
            if not res.get("ok"):
                return {"ok": False, "error": res.get("error"), "state": self.get_state()}
        elif not enabled:
            self.stop_gateway()
        return {"ok": True, "state": self.get_state()}

    def set_client_blocked(self, ip: str, blocked: bool) -> dict[str, Any]:
        data = self.store.load()
        cur = set(data.get("blocked_ips") or [])
        if blocked:
            cur.add(ip)
        else:
            cur.discard(ip)
        data["blocked_ips"] = sorted(cur)
        self.store.save(data)
        return {"ok": True, "state": self.get_state()}

    def set_client_alias(self, ip: str, alias: str) -> dict[str, Any]:
        data = self.store.load()
        aliases = dict(data.get("aliases") or {})
        if alias.strip():
            aliases[ip] = alias.strip()
        else:
            aliases.pop(ip, None)
        data["aliases"] = aliases
        self.store.save(data)
        return {"ok": True, "state": self.get_state()}

    def get_state(self) -> dict[str, Any]:
        data = self.store.load()
        blocked = set(data.get("blocked_ips") or [])
        aliases = data.get("aliases") or {}
        with self._lock:
            clients = [
                {
                    **info,
                    "blocked": ip in blocked,
                    "alias": aliases.get(ip, ""),
                }
                for ip, info in self._clients.items()
            ]
            return {
                "enabled": bool(data.get("enabled", False)),
                "port": int(data.get("port") or 2080),
                "running": self._running,
                "bound_port": self._bound_port,
                "lan_ips": get_lan_ipv4_addresses(),
                "last_error": self._last_error,
                "clients": sorted(clients, key=lambda c: c["last_seen"], reverse=True),
            }

    def get_status(self) -> dict[str, Any]:
        st = self.get_state()
        return {"enabled": st["enabled"], "running": st["running"], "port": st["port"]}

    def get_api(self) -> dict[str, Any]:
        return {
            "lan_get": self.get_state,
            "lan_set": self.set_settings,
            "lan_block_client": self.set_client_blocked,
            "lan_alias_client": self.set_client_alias,
        }
