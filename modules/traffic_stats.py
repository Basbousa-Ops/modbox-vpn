"""Live Speed Graphs, Per-App Usage, Active Connections & Data Quota Cap module.

Connects to sing-box's local Clash API:
  - WebSocket `/traffic` -> 1-second live upload/download speed samples
  - REST `/connections`  -> per-app VPN vs Direct byte totals + active connections table
  - Quota Cap            -> optional auto-disconnect when daily VPN data hits cap_gb
"""

from __future__ import annotations

import asyncio
import collections
import http.client
import json
import os
import threading
import time
import urllib.request
from datetime import date
from typing import Any

import websockets

from core.storage import JsonStore
from modules.base import BaseModule


DEFAULT_STATS_DATA: dict[str, Any] = {
    "today": "",
    "daily": {"vpn_down": 0, "vpn_up": 0, "direct_down": 0, "direct_up": 0},
    "all_time": {"vpn_down": 0, "vpn_up": 0, "direct_down": 0, "direct_up": 0},
    "apps": {},  # exe -> {"vpn_down", "vpn_up", "direct_down", "direct_up"}
    "quota": {"enabled": False, "cap_gb": 50.0, "auto_disconnect": False},
}


class TrafficStatsModule(BaseModule):
    """Real-time Clash API speed/connections monitor + per-app stats + quota cap."""

    module_id = "traffic_stats"
    display_name = "Traffic & App Usage"

    def __init__(self, ctx, manifest_entry):
        super().__init__(ctx, manifest_entry)
        self.store = JsonStore(ctx.data_dir / "stats.json", DEFAULT_STATS_DATA)
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._ws_thread: threading.Thread | None = None
        self._poll_thread: threading.Thread | None = None
        self._clash_port: int | None = None
        self._clash_secret: str = ""

        # Live ephemeral state
        self._speed_history: collections.deque[dict[str, Any]] = collections.deque(maxlen=60)
        self._current_speed = {"up": 0, "down": 0}
        self._session_totals = {"vpn_down": 0, "vpn_up": 0, "direct_down": 0, "direct_up": 0}
        self._active_connections: list[dict[str, Any]] = []
        self._conn_prev: dict[str, tuple[int, int]] = {}
        self._quota_triggered = False
        self._dirty_store = False
        self._sorted_apps_cache: list[dict[str, Any]] | None = None

        # In-memory persisted mirror
        self._persisted = self._rollover_if_new_day(self.store.load())

    def _rollover_if_new_day(self, data: dict[str, Any]) -> dict[str, Any]:
        today = date.today().isoformat()
        if data.get("today") != today:
            data["today"] = today
            data["daily"] = {"vpn_down": 0, "vpn_up": 0, "direct_down": 0, "direct_up": 0}
            self.store.save(data)
        return data

    def on_connected(self, profile: dict[str, Any], runtime: dict[str, Any]) -> None:
        self._stop_monitors()
        with self._lock:
            self._clash_port = int(runtime.get("clash_port") or 19090)
            self._clash_secret = str(runtime.get("clash_secret") or "")
            self._session_totals = {"vpn_down": 0, "vpn_up": 0, "direct_down": 0, "direct_up": 0}
            self._conn_prev.clear()
            self._active_connections = []
            self._quota_triggered = False
            self._stop_event.clear()

        self._ws_thread = threading.Thread(
            target=self._run_traffic_ws, daemon=True, name="clash-traffic-ws"
        )
        self._poll_thread = threading.Thread(
            target=self._run_connections_poll, daemon=True, name="clash-conns-poll"
        )
        self._ws_thread.start()
        self._poll_thread.start()

    def on_disconnected(self) -> None:
        self._stop_monitors()
        with self._lock:
            self._current_speed = {"up": 0, "down": 0}
            self._active_connections = []
            self._conn_prev.clear()
            if self._dirty_store:
                self.store.save(self._persisted)
                self._dirty_store = False

    def on_shutdown(self) -> None:
        self.on_disconnected()

    def _stop_monitors(self) -> None:
        self._stop_event.set()
        for t in (self._ws_thread, self._poll_thread):
            if t and t.is_alive():
                t.join(timeout=1.5)
        self._ws_thread = None
        self._poll_thread = None

    def _run_traffic_ws(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(self._traffic_ws_loop())
        finally:
            loop.close()

    async def _traffic_ws_loop(self) -> None:
        while not self._stop_event.is_set():
            port = self._clash_port
            secret = self._clash_secret
            if not port:
                await asyncio.sleep(0.5)
                continue
            url = f"ws://127.0.0.1:{port}/traffic"
            if secret:
                url += f"?token={secret}"
            try:
                async with websockets.connect(url, open_timeout=3, close_timeout=1) as ws:
                    while not self._stop_event.is_set():
                        try:
                            msg = await asyncio.wait_for(ws.recv(), timeout=1.5)
                        except asyncio.TimeoutError:
                            continue
                        sample = json.loads(msg)
                        up = int(sample.get("up") or 0)
                        down = int(sample.get("down") or 0)
                        with self._lock:
                            self._current_speed = {"up": up, "down": down}
                            self._speed_history.append(
                                {"ts": int(time.time()), "up": up, "down": down}
                            )
            except Exception:
                await asyncio.sleep(1.0)

    def _run_connections_poll(self) -> None:
        last_flush = time.time()
        conn: http.client.HTTPConnection | None = None
        conn_port: int | None = None
        try:
            while not self._stop_event.is_set():
                port = self._clash_port
                secret = self._clash_secret
                if port:
                    try:
                        if conn is None or conn_port != port:
                            if conn is not None:
                                try:
                                    conn.close()
                                except Exception:
                                    pass
                            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
                            conn_port = port
                        headers = {"Authorization": f"Bearer {secret}"} if secret else {}
                        conn.request("GET", "/connections", headers=headers)
                        resp = conn.getresponse()
                        raw = resp.read()
                        if resp.status == 200:
                            payload = json.loads(raw.decode("utf-8", errors="replace"))
                            self._ingest_connections(payload)
                    except Exception:
                        if conn is not None:
                            try:
                                conn.close()
                            except Exception:
                                pass
                            conn = None
                if time.time() - last_flush >= 15.0:
                    with self._lock:
                        if self._dirty_store:
                            self.store.save(self._persisted)
                            self._dirty_store = False
                    last_flush = time.time()
                self._stop_event.wait(1.5)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _ingest_connections(self, payload: dict[str, Any]) -> None:
        conns = payload.get("connections") or []
        seen_ids: set[str] = set()
        summarized: list[dict[str, Any]] = []
        should_disconnect = False

        with self._lock:
            self._persisted = self._rollover_if_new_day(self._persisted)
            apps_map = self._persisted.setdefault("apps", {})

            for c in conns:
                cid = str(c.get("id") or "")
                if not cid:
                    continue
                seen_ids.add(cid)
                dl = int(c.get("download") or 0)
                ul = int(c.get("upload") or 0)
                prev_dl, prev_ul = self._conn_prev.get(cid, (0, 0))
                d_dl = max(0, dl - prev_dl)
                d_ul = max(0, ul - prev_ul)
                self._conn_prev[cid] = (dl, ul)

                meta = c.get("metadata") or {}
                proc_path = str(meta.get("processPath") or "")
                exe = os.path.basename(proc_path) if proc_path else "System / Unknown"
                chains = c.get("chains") or []
                is_direct = any(str(ch).lower() == "direct" for ch in chains)
                host = meta.get("host") or meta.get("destinationIP") or ""
                port = meta.get("destinationPort") or ""

                if d_dl or d_ul:
                    bucket_down = "direct_down" if is_direct else "vpn_down"
                    bucket_up = "direct_up" if is_direct else "vpn_up"
                    self._session_totals[bucket_down] += d_dl
                    self._session_totals[bucket_up] += d_ul
                    self._persisted["daily"][bucket_down] += d_dl
                    self._persisted["daily"][bucket_up] += d_ul
                    self._persisted["all_time"][bucket_down] += d_dl
                    self._persisted["all_time"][bucket_up] += d_ul

                    app_entry = apps_map.setdefault(
                        exe, {"vpn_down": 0, "vpn_up": 0, "direct_down": 0, "direct_up": 0}
                    )
                    app_entry[bucket_down] += d_dl
                    app_entry[bucket_up] += d_ul
                    self._dirty_store = True
                    self._sorted_apps_cache = None

                summarized.append(
                    {
                        "id": cid,
                        "app": exe,
                        "host": f"{host}:{port}" if port else host,
                        "network": meta.get("network") or "",
                        "route": "Direct" if is_direct else "VPN",
                        "chain": " -> ".join(chains),
                        "download": dl,
                        "upload": ul,
                        "rule": c.get("rule") or "",
                    }
                )

            # Prune closed connection tracking entries
            for stale_id in list(self._conn_prev.keys()):
                if stale_id not in seen_ids:
                    del self._conn_prev[stale_id]

            summarized.sort(key=lambda x: x["download"] + x["upload"], reverse=True)
            self._active_connections = summarized[:120]

            # Check Data Quota Cap
            quota = self._persisted.get("quota") or {}
            if quota.get("enabled") and quota.get("auto_disconnect") and not self._quota_triggered:
                cap_bytes = float(quota.get("cap_gb") or 0) * (1024 ** 3)
                daily_vpn = self._persisted["daily"]["vpn_down"] + self._persisted["daily"]["vpn_up"]
                if cap_bytes > 0 and daily_vpn >= cap_bytes:
                    self._quota_triggered = True
                    should_disconnect = True

        if should_disconnect:
            self.ctx.emit_log("SYSTEM", "Daily VPN data quota reached — auto-disconnecting tunnel.")
            if self.ctx.runner:
                threading.Thread(target=self.ctx.runner.disconnect, daemon=True).start()

    def get_dashboard_snapshot(self) -> dict[str, Any]:
        """Lightweight snapshot for get_status() polling (avoids sorting per-app history)."""
        with self._lock:
            return {
                "speed": dict(self._current_speed),
                "history": list(self._speed_history),
                "session": dict(self._session_totals),
                "daily": dict(self._persisted.get("daily", {})),
            }

    def get_snapshot(self) -> dict[str, Any]:
        with self._lock:
            if self._sorted_apps_cache is None:
                self._sorted_apps_cache = sorted(
                    [
                        {
                            "app": k,
                            **v,
                            "total": v["vpn_down"] + v["vpn_up"] + v["direct_down"] + v["direct_up"],
                        }
                        for k, v in (self._persisted.get("apps") or {}).items()
                    ],
                    key=lambda x: x["total"],
                    reverse=True,
                )[:60]
            return {
                "speed": dict(self._current_speed),
                "history": list(self._speed_history),
                "session": dict(self._session_totals),
                "daily": dict(self._persisted.get("daily", {})),
                "all_time": dict(self._persisted.get("all_time", {})),
                "quota": dict(self._persisted.get("quota", {})),
                "apps": list(self._sorted_apps_cache),
                "connections": list(self._active_connections),
            }

    def set_quota(self, enabled: bool, cap_gb: float, auto_disconnect: bool) -> dict[str, Any]:
        with self._lock:
            self._persisted["quota"] = {
                "enabled": bool(enabled),
                "cap_gb": max(0.1, float(cap_gb)),
                "auto_disconnect": bool(auto_disconnect),
            }
            self._quota_triggered = False
            self.store.save(self._persisted)
            return {"ok": True, "quota": self._persisted["quota"]}

    def reset_stats(self) -> dict[str, Any]:
        with self._lock:
            quota = dict(self._persisted.get("quota", {}))
            self._persisted = {
                "today": date.today().isoformat(),
                "daily": {"vpn_down": 0, "vpn_up": 0, "direct_down": 0, "direct_up": 0},
                "all_time": {"vpn_down": 0, "vpn_up": 0, "direct_down": 0, "direct_up": 0},
                "apps": {},
                "quota": quota,
            }
            self._session_totals = {"vpn_down": 0, "vpn_up": 0, "direct_down": 0, "direct_up": 0}
            self._sorted_apps_cache = []
            self._dirty_store = False
            self.store.save(self._persisted)
        return {"ok": True}

    def close_connection(self, conn_id: str = "") -> dict[str, Any]:
        port = self._clash_port
        if not port:
            return {"ok": False, "error": "Not connected."}
        url = f"http://127.0.0.1:{port}/connections" + (f"/{conn_id}" if conn_id else "")
        headers = {"Authorization": f"Bearer {self._clash_secret}"} if self._clash_secret else {}
        try:
            req = urllib.request.Request(url, headers=headers, method="DELETE")
            _direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with _direct_opener.open(req, timeout=2.0):
                return {"ok": True}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": True,
                "speed": dict(self._current_speed),
                "active_connections": len(self._active_connections),
            }

    def get_api(self) -> dict[str, Any]:
        return {
            "stats_snapshot": self.get_snapshot,
            "stats_set_quota": self.set_quota,
            "stats_reset": self.reset_stats,
            "stats_close_connection": self.close_connection,
        }
