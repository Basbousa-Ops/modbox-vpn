"""Global Windows Hotkeys module (Win32 RegisterHotKey)."""

from __future__ import annotations

import ctypes
import os
import threading
from typing import Any

from core.storage import JsonStore
from modules.base import BaseModule


DEFAULT_HOTKEYS: dict[str, Any] = {
    "enabled": True,
    "toggle_vpn": "Ctrl+Shift+M",
    "toggle_tun": "",
}

MOD_ALT = 0x0001
MOD_CONTROL = 0x0002
MOD_SHIFT = 0x0004
MOD_WIN = 0x0008
MOD_NOREPEAT = 0x4000

WM_HOTKEY = 0x0312
WM_QUIT = 0x0012

HOTKEY_ID_TOGGLE_VPN = 101
HOTKEY_ID_TOGGLE_TUN = 102

_SPECIAL_VK: dict[str, int] = {
    "SPACE": 0x20,
    "TAB": 0x09,
    "ENTER": 0x0D,
    "ESC": 0x1B,
    "ESCAPE": 0x1B,
    "UP": 0x26,
    "DOWN": 0x28,
    "LEFT": 0x25,
    "RIGHT": 0x27,
    "HOME": 0x24,
    "END": 0x23,
    "INSERT": 0x2D,
    "DELETE": 0x2E,
}
for _i in range(1, 13):
    _SPECIAL_VK[f"F{_i}"] = 0x6F + _i


def parse_hotkey_combo(combo: str) -> tuple[int, int] | None:
    """Parse a combo like 'Ctrl+Shift+M' into (win32_modifiers, vk_code), or None if invalid/empty."""
    raw = (combo or "").strip()
    if not raw:
        return None
    parts = [p.strip() for p in raw.split("+") if p.strip()]
    if not parts:
        return None
    mods = 0
    vk: int | None = None
    for token in parts:
        up = token.upper()
        if up in ("CTRL", "CONTROL"):
            mods |= MOD_CONTROL
        elif up == "SHIFT":
            mods |= MOD_SHIFT
        elif up == "ALT":
            mods |= MOD_ALT
        elif up in ("WIN", "META", "SUPER"):
            mods |= MOD_WIN
        else:
            if vk is not None:
                return None  # Only one primary key allowed
            if len(up) == 1 and ("A" <= up <= "Z" or "0" <= up <= "9"):
                vk = ord(up)
            elif up in _SPECIAL_VK:
                vk = _SPECIAL_VK[up]
            else:
                return None
    if vk is None:
        return None
    return (mods | MOD_NOREPEAT, vk)


class HotkeysModule(BaseModule):
    """Global Windows hotkey listener for toggling VPN and TUN mode."""

    module_id = "hotkeys"
    display_name = "Global Hotkeys"

    def __init__(self, ctx, manifest_entry: dict[str, Any]):
        super().__init__(ctx, manifest_entry)
        self.store = JsonStore(ctx.data_dir / "hotkeys.json", DEFAULT_HOTKEYS)
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._thread_id: int | None = None
        self._registered: dict[str, bool] = {"toggle_vpn": False, "toggle_tun": False}
        self._stop_event = threading.Event()

    def on_start(self) -> None:
        cfg = self.store.load()
        if cfg.get("enabled", True):
            self._start_listener()

    def on_shutdown(self) -> None:
        self._stop_listener()

    def _start_listener(self) -> None:
        if os.name != "nt":
            return
        self._stop_listener()
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_message_loop, name="ModBoxHotkeys", daemon=True)
        self._thread.start()

    def _stop_listener(self) -> None:
        self._stop_event.set()
        with self._lock:
            tid = self._thread_id
        if os.name == "nt" and tid:
            try:
                ctypes.windll.user32.PostThreadMessageW(tid, WM_QUIT, 0, 0)
            except Exception:
                pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        with self._lock:
            self._thread_id = None
            self._registered = {"toggle_vpn": False, "toggle_tun": False}

    def _run_message_loop(self) -> None:
        if os.name != "nt":
            return
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        tid = kernel32.GetCurrentThreadId()
        with self._lock:
            self._thread_id = tid

        cfg = self.store.load()
        reg_vpn = False
        reg_tun = False

        vpn_parsed = parse_hotkey_combo(str(cfg.get("toggle_vpn") or ""))
        if vpn_parsed:
            reg_vpn = bool(user32.RegisterHotKey(None, HOTKEY_ID_TOGGLE_VPN, vpn_parsed[0], vpn_parsed[1]))

        tun_parsed = parse_hotkey_combo(str(cfg.get("toggle_tun") or ""))
        if tun_parsed:
            reg_tun = bool(user32.RegisterHotKey(None, HOTKEY_ID_TOGGLE_TUN, tun_parsed[0], tun_parsed[1]))

        with self._lock:
            self._registered = {"toggle_vpn": reg_vpn, "toggle_tun": reg_tun}

        class _POINT(ctypes.Structure):
            _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

        class _MSG(ctypes.Structure):
            _fields_ = [
                ("hwnd", ctypes.c_void_p),
                ("message", ctypes.c_uint),
                ("wParam", ctypes.c_size_t),
                ("lParam", ctypes.c_ssize_t),
                ("time", ctypes.c_uint),
                ("pt", _POINT),
            ]

        msg = _MSG()
        try:
            while not self._stop_event.is_set():
                res = user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
                if res <= 0:
                    break
                if msg.message == WM_HOTKEY:
                    hk_id = int(msg.wParam)
                    if hk_id == HOTKEY_ID_TOGGLE_VPN:
                        threading.Thread(target=self._handle_toggle_vpn, daemon=True).start()
                    elif hk_id == HOTKEY_ID_TOGGLE_TUN:
                        threading.Thread(target=self._handle_toggle_tun, daemon=True).start()
        finally:
            if reg_vpn:
                try:
                    user32.UnregisterHotKey(None, HOTKEY_ID_TOGGLE_VPN)
                except Exception:
                    pass
            if reg_tun:
                try:
                    user32.UnregisterHotKey(None, HOTKEY_ID_TOGGLE_TUN)
                except Exception:
                    pass
            with self._lock:
                self._registered = {"toggle_vpn": False, "toggle_tun": False}
                self._thread_id = None

    def _handle_toggle_vpn(self) -> None:
        runner = self.ctx.runner
        api_bridge = getattr(self.ctx, "api_bridge", None)
        if not runner:
            return
        try:
            if getattr(runner, "is_running", False):
                self.ctx.emit_log("SYSTEM", "Global Hotkey: Disconnecting VPN.")
                if api_bridge and hasattr(api_bridge, "disconnect"):
                    api_bridge.disconnect()
                else:
                    runner.disconnect()
            else:
                self.ctx.emit_log("SYSTEM", "Global Hotkey: Connecting VPN.")
                if api_bridge and hasattr(api_bridge, "connect"):
                    api_bridge.connect()
        except Exception as exc:
            self.ctx.emit_log("ERROR", f"Hotkey toggle VPN failed: {exc}")

    def _handle_toggle_tun(self) -> None:
        try:
            settings = self.ctx.settings_store.load()
            cur_tun = bool((settings.get("engine") or {}).get("tun_enabled", True))
            new_tun = not cur_tun
            self.ctx.settings_store.update({"engine": {"tun_enabled": new_tun}})
            self.ctx.emit_log("SYSTEM", f"Global Hotkey: TUN Mode {'enabled' if new_tun else 'disabled'}.")
            runner = self.ctx.runner
            api_bridge = getattr(self.ctx, "api_bridge", None)
            if runner and getattr(runner, "is_running", False) and api_bridge and hasattr(api_bridge, "reconnect"):
                api_bridge.reconnect()
        except Exception as exc:
            self.ctx.emit_log("ERROR", f"Hotkey toggle TUN failed: {exc}")

    def get_config(self) -> dict[str, Any]:
        cfg = self.store.load()
        with self._lock:
            reg = dict(self._registered)
        return {
            "ok": True,
            "enabled": bool(cfg.get("enabled", True)),
            "toggle_vpn": str(cfg.get("toggle_vpn") or ""),
            "toggle_tun": str(cfg.get("toggle_tun") or ""),
            "registered": reg,
        }

    def save_config(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            return {"ok": False, "error": "Invalid payload."}
        enabled = bool(payload.get("enabled", True))
        toggle_vpn = str(payload.get("toggle_vpn") or "").strip()
        toggle_tun = str(payload.get("toggle_tun") or "").strip()

        if toggle_vpn and parse_hotkey_combo(toggle_vpn) is None:
            return {"ok": False, "error": f"Invalid VPN toggle hotkey: '{toggle_vpn}'"}
        if toggle_tun and parse_hotkey_combo(toggle_tun) is None:
            return {"ok": False, "error": f"Invalid TUN toggle hotkey: '{toggle_tun}'"}

        self.store.save({"enabled": enabled, "toggle_vpn": toggle_vpn, "toggle_tun": toggle_tun})
        if enabled:
            self._start_listener()
        else:
            self._stop_listener()
        return self.get_config()

    def get_status(self) -> dict[str, Any]:
        cfg = self.store.load()
        with self._lock:
            reg = dict(self._registered)
        return {
            "enabled": bool(cfg.get("enabled", True)),
            "toggle_vpn": str(cfg.get("toggle_vpn") or ""),
            "toggle_tun": str(cfg.get("toggle_tun") or ""),
            "registered": reg,
        }

    def get_api(self) -> dict[str, Any]:
        return {
            "hotkeys_get_config": self.get_config,
            "hotkeys_save_config": self.save_config,
        }
