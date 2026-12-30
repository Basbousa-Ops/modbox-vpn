"""Live Logs module: real-time categorized ring buffer for sing-box & module events."""

from __future__ import annotations

import collections
import re
import threading
import time
from datetime import datetime
from typing import Any

from core.crash_reporter import report_error
from core.singbox_runner import _is_wintun_busy_error
from modules.base import BaseModule


ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

_BENIGN_PROCESS_SEARCH_FRAGMENTS = (
    "router: failed to search process",
    "process not found for",
    "found process path",
)
_CORE_INFO_RE = re.compile(r"\bINFO\b")
_SEVERE_ERROR_RE = re.compile(
    r"\b(?:ERROR|FATAL|PANIC|CRASH)\b|STOPPED UNEXPECTEDLY|TRACEBACK|UNHANDLED EXCEPTION",
    re.IGNORECASE,
)
_MISSING_DEFAULT_IFACE_FRAGMENT = "network: missing default interface"
_MISSING_IFACE_WINDOW_SECONDS = 60.0


def classify_log(source: str, message: str) -> str:
    src = (source or "").upper()
    msg = message or ""
    low = msg.lower()
    is_benign_process = any(frag in low for frag in _BENIGN_PROCESS_SEARCH_FRAGMENTS)
    is_core_info = src == "CORE" and bool(_CORE_INFO_RE.search(msg)) and not bool(_SEVERE_ERROR_RE.search(msg))

    if not is_benign_process and not is_core_info:
        if src in ("ERROR", "FATAL", "CRASH"):
            return "Errors"
        if _SEVERE_ERROR_RE.search(msg):
            return "Errors"
    if src == "LAN":
        return "LAN"
    if src == "LIMITER":
        return "Limiter"
    if src == "KILLSWITCH":
        return "KillSwitch"
    if "dns:" in low or "dns/" in low or "hijack-dns" in low or "exchange" in low:
        return "DNS"
    if "tun:" in low or "inbound/tun" in low or "wintun" in low:
        return "TUN"
    if "outbound/vless" in low or "outbound/vmess" in low or "outbound/trojan" in low or "proxy-out" in low or "outbound/" in low:
        return "Proxy"
    return "System"


class LiveLogsModule(BaseModule):
    """Captures core & module logs into a searchable, filterable ring buffer."""

    module_id = "live_logs"
    display_name = "Live Logs"

    def __init__(self, ctx, manifest_entry):
        super().__init__(ctx, manifest_entry)
        self._lock = threading.RLock()
        self._buffer: collections.deque[dict[str, Any]] = collections.deque(maxlen=300)
        self._seq = 0
        self._missing_iface_ts: collections.deque[float] = collections.deque(maxlen=16)

    def on_start(self) -> None:
        self.ctx.add_log_listener(self._on_log)
        self._on_log("SYSTEM", "Live Logs module initialized.")

    def _should_suppress_error_upload(self, clean: str, now_mono: float) -> bool:
        runner = getattr(self.ctx, "runner", None)
        if runner is not None and _is_wintun_busy_error(clean):
            in_wintun_recovery = getattr(runner, "is_in_wintun_recovery", None)
            if callable(in_wintun_recovery):
                try:
                    if in_wintun_recovery():
                        return True
                except Exception:
                    pass
        if _MISSING_DEFAULT_IFACE_FRAGMENT not in clean.lower():
            return False
        if runner is not None:
            in_wake_grace = getattr(runner, "is_in_wake_grace", None)
            if callable(in_wake_grace):
                try:
                    if in_wake_grace():
                        return True
                except Exception:
                    pass
        with self._lock:
            while self._missing_iface_ts and (now_mono - self._missing_iface_ts[0]) > _MISSING_IFACE_WINDOW_SECONDS:
                self._missing_iface_ts.popleft()
            self._missing_iface_ts.append(now_mono)
            # Suppress single transient blip so it never burns the 5-minute error debounce.
            return len(self._missing_iface_ts) < 2

    def _on_log(self, source: str, message: str) -> None:
        clean = ANSI_RE.sub("", str(message or "")).strip()
        if not clean:
            return
        cat = classify_log(source, clean)
        now_mono = time.monotonic()
        with self._lock:
            self._seq += 1
            self._buffer.append(
                {
                    "id": self._seq,
                    "ts": datetime.now().strftime("%H:%M:%S"),
                    "epoch": time.time(),
                    "source": source,
                    "category": cat,
                    "message": clean,
                }
            )
            recent_snapshot = (
                [f"[{e['ts']}] [{e['source']}] {e['message']}" for e in list(self._buffer)[-50:]]
                if cat == "Errors"
                else None
            )
        if cat == "Errors" and not self._should_suppress_error_upload(clean, now_mono):
            try:
                report_error(summary=f"[{source}] {clean}", recent_logs=recent_snapshot)
            except Exception:
                pass

    def get_recent_lines(self, limit: int = 50) -> list[str]:
        with self._lock:
            return [f"[{e['ts']}] [{e['source']}] {e['message']}" for e in list(self._buffer)[-limit:]]

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {"enabled": True, "entries": len(self._buffer), "last_id": self._seq}

    def get_logs(self, category: str = "All", search: str = "", since_id: int = 0, limit: int = 300) -> dict[str, Any]:
        cat = (category or "All").strip()
        q = (search or "").strip().lower()
        since_val = int(since_id or 0)
        with self._lock:
            last_id = self._seq
            if since_val >= last_id:
                return {"ok": True, "entries": [], "last_id": last_id}
            items = [e for e in self._buffer if e["id"] > since_val]
        if cat and cat != "All":
            items = [e for e in items if e["category"].lower() == cat.lower()]
        if q:
            items = [e for e in items if q in e["message"].lower() or q in e["source"].lower()]
        if limit and len(items) > limit:
            items = items[-limit:]
        return {"ok": True, "entries": items, "last_id": last_id}

    def clear_logs(self) -> dict[str, Any]:
        with self._lock:
            self._buffer.clear()
        return {"ok": True}

    def export_logs(self) -> dict[str, Any]:
        out_path = self.ctx.data_dir / f"modbox_logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        with self._lock:
            lines = [f"[{e['ts']}] [{e['category']}] [{e['source']}] {e['message']}" for e in self._buffer]
        out_path.write_text("\n".join(lines), encoding="utf-8")
        return {"ok": True, "path": str(out_path), "lines": len(lines)}

    def get_api(self) -> dict[str, Any]:
        return {
            "logs_get": self.get_logs,
            "logs_clear": self.clear_logs,
            "logs_export": self.export_logs,
        }
