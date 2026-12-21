"""Wi-Fi SSID Auto-Bypass & Auto-Reconnect monitor for Windows."""

from __future__ import annotations

import os
import re
import subprocess
import threading
from typing import Any

from core.storage import JsonStore
from modules.base import BaseModule


DEFAULT_WIFI_RULES: dict[str, Any] = {
    "enabled": False,
    "bypass_ssids": [],
    "auto_reconnect": True,
}

_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def get_current_wifi_ssid() -> str:
    """Return currently connected Wi-Fi SSID on Windows, or empty string if none/ethernet."""
    if os.name != "nt":
        return ""
    try:
        proc = subprocess.run(  # noqa: S603
            ["netsh", "wlan", "show", "interfaces"],
            capture_output=True,
            text=True,
            timeout=3,
            creationflags=_CREATE_NO_WINDOW,
        )
        if proc.returncode != 0 or not proc.stdout:
            return ""
        state_connected = False
        ssid = ""
        for raw_line in proc.stdout.splitlines():
            line = raw_line.strip()
            if re.match(r"^State\s*:\s*connected$", line, re.IGNORECASE):
                state_connected = True
            elif re.match(r"^SSID\s*:\s*(.+)$", line, re.IGNORECASE) and not re.match(r"^BSSID", line, re.IGNORECASE):
                m = re.match(r"^SSID\s*:\s*(.+)$", line, re.IGNORECASE)
                if m:
                    ssid = m.group(1).strip()
        return ssid if state_connected else ""
    except Exception:
        return ""


class WifiMonitorModule(BaseModule):
    """Monitors Wi-Fi SSID changes and auto-bypasses VPN on trusted networks."""

    module_id = "wifi_monitor"
    display_name = "Wi-Fi Auto-Bypass"

    def __init__(self, ctx, manifest_entry: dict[str, Any]):
        super().__init__(ctx, manifest_entry)
        self.store = JsonStore(ctx.data_dir / "wifi_rules.json", DEFAULT_WIFI_RULES)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._current_ssid: str = ""
        self._auto_bypassed: bool = False
        self._last_ssid_seen: str | None = None
        self._poll_interval: float = 5.0

    def on_start(self) -> None:
        self._stop_event.clear()
        self._current_ssid = get_current_wifi_ssid()
        self._last_ssid_seen = self._current_ssid
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(target=self._loop, name="ModBoxWifiMonitor", daemon=True)
            self._thread.start()

    def on_shutdown(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)

    def _loop(self) -> None:
        while not self._stop_event.wait(self._poll_interval):
            try:
                ssid = get_current_wifi_ssid()
                self.evaluate_ssid(ssid)
            except Exception:
                pass

    def evaluate_ssid(self, ssid: str) -> dict[str, Any]:
        """Evaluate SSID transition and trigger auto-bypass or auto-reconnect."""
        cfg = self.store.load()
        clean_ssid = (ssid or "").strip()
        with self._lock:
            prev_ssid = self._last_ssid_seen
            self._current_ssid = clean_ssid
            self._last_ssid_seen = clean_ssid

        if not cfg.get("enabled"):
            return {"action": "disabled", "ssid": clean_ssid}

        bypass_set = {str(s).strip().lower() for s in cfg.get("bypass_ssids", []) if str(s).strip()}
        is_trusted = bool(clean_ssid and clean_ssid.lower() in bypass_set)
        runner = self.ctx.runner
        api_bridge = getattr(self.ctx, "api_bridge", None)

        if is_trusted:
            if runner and getattr(runner, "is_running", False):
                self.ctx.emit_log("SYSTEM", f"Wi-Fi Auto-Bypass: joined trusted SSID '{clean_ssid}', disconnecting VPN.")
                with self._lock:
                    self._auto_bypassed = True
                if api_bridge and hasattr(api_bridge, "disconnect"):
                    api_bridge.disconnect()
                else:
                    runner.disconnect()
                return {"action": "bypassed", "ssid": clean_ssid}
            return {"action": "trusted_idle", "ssid": clean_ssid}

        # Left a trusted SSID or on untrusted network
        with self._lock:
            was_bypassed = self._auto_bypassed
        if was_bypassed and prev_ssid != clean_ssid:
            with self._lock:
                self._auto_bypassed = False
            if cfg.get("auto_reconnect", True) and runner and not getattr(runner, "is_running", False):
                self.ctx.emit_log("SYSTEM", f"Wi-Fi Auto-Bypass: left trusted SSID '{prev_ssid}', reconnecting VPN.")
                if api_bridge and hasattr(api_bridge, "connect"):
                    api_bridge.connect()
                return {"action": "reconnected", "ssid": clean_ssid}
        return {"action": "none", "ssid": clean_ssid}

    def get_config(self) -> dict[str, Any]:
        cfg = self.store.load()
        ssid = get_current_wifi_ssid()
        with self._lock:
            self._current_ssid = ssid
            auto_bypassed = self._auto_bypassed
        return {
            "ok": True,
            "enabled": bool(cfg.get("enabled", False)),
            "bypass_ssids": list(cfg.get("bypass_ssids", [])),
            "auto_reconnect": bool(cfg.get("auto_reconnect", True)),
            "current_ssid": ssid,
            "auto_bypassed": auto_bypassed,
        }

    def save_config(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            return {"ok": False, "error": "Invalid payload."}
        raw_ssids = payload.get("bypass_ssids")
        if isinstance(raw_ssids, str):
            ssids = [s.strip() for s in re.split(r"[\r\n,;]+", raw_ssids) if s.strip()]
        elif isinstance(raw_ssids, list):
            ssids = [str(s).strip() for s in raw_ssids if str(s).strip()]
        else:
            ssids = list(self.store.load().get("bypass_ssids", []))
        # Deduplicate preserving order
        deduped: list[str] = []
        seen: set[str] = set()
        for s in ssids:
            k = s.lower()
            if k not in seen:
                seen.add(k)
                deduped.append(s)
        data = {
            "enabled": bool(payload.get("enabled", False)),
            "bypass_ssids": deduped,
            "auto_reconnect": bool(payload.get("auto_reconnect", True)),
        }
        self.store.save(data)
        if data["enabled"]:
            self.evaluate_ssid(get_current_wifi_ssid())
        return self.get_config()

    def add_current_ssid(self) -> dict[str, Any]:
        ssid = get_current_wifi_ssid()
        if not ssid:
            return {"ok": False, "error": "No active Wi-Fi network detected."}
        cfg = self.store.load()
        ssids = list(cfg.get("bypass_ssids", []))
        if ssid.lower() not in {s.lower() for s in ssids}:
            ssids.append(ssid)
        cfg["bypass_ssids"] = ssids
        cfg["enabled"] = True
        self.store.save(cfg)
        return self.get_config()

    def get_status(self) -> dict[str, Any]:
        cfg = self.store.load()
        with self._lock:
            ssid = self._current_ssid
            auto_bypassed = self._auto_bypassed
        return {
            "enabled": bool(cfg.get("enabled", False)),
            "bypass_count": len(cfg.get("bypass_ssids", [])),
            "current_ssid": ssid,
            "auto_bypassed": auto_bypassed,
        }

    def get_api(self) -> dict[str, Any]:
        return {
            "wifi_get_config": self.get_config,
            "wifi_save_config": self.save_config,
            "wifi_get_current_ssid": lambda: {"ok": True, "ssid": get_current_wifi_ssid()},
            "wifi_add_current_ssid": self.add_current_ssid,
        }
