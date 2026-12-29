"""ModBox VPN — Modular, clean-room sing-box Windows desktop client.

Run elevated for TUN mode & WFP Kill Switch (or use run_admin.bat):
    .venv\\Scripts\\python.exe app.py [--minimized]
"""

from __future__ import annotations

import os
import sys

# Fast-path helper used by frozen ModBoxVPN.exe to send CTRL_BREAK_EVENT cleanly
# to sing-box.exe's hidden console without booting WebView2 or acquiring the mutex.
if os.name == "nt" and len(sys.argv) == 3 and sys.argv[1] == "--ctrl-break":
    try:
        import ctypes

        _pid = int(sys.argv[2])
        _k32 = ctypes.windll.kernel32
        _k32.FreeConsole()
        if _k32.AttachConsole(_pid):
            _k32.GenerateConsoleCtrlEvent(1, 0)
    except Exception:
        pass
    sys.exit(0)


if len(sys.argv) >= 2 and sys.argv[1] == "--helper-service":
    from core.helper_service import run_helper_service as _run_helper_service

    sys.exit(_run_helper_service())


if len(sys.argv) >= 2 and sys.argv[1] == "--install-helper-service":
    from pathlib import Path as _Path
    from core.helper_service import install_and_start_helper_service as _install_helper_service

    _ok, _msg = _install_helper_service(_Path(sys.executable).resolve())
    if not _ok:
        try:
            sys.stderr.write(f"{_msg}\n")
        except Exception:
            pass
    sys.exit(0 if _ok else 1)


if len(sys.argv) >= 2 and sys.argv[1] == "--cleanup-network":
    try:
        from pathlib import Path as _Path
        from core.registry import AppContext as _AppContext
        from core.singbox_runner import SingboxRunner as _SingboxRunner

        if getattr(sys, "frozen", False):
            _base = _Path(sys.executable).resolve().parent
            if (_base / "portable.txt").exists():
                _data, _feat = _base / "data", _base / "features.json"
            else:
                _local_app = _Path(os.environ.get("LOCALAPPDATA") or (_Path.home() / "AppData" / "Local"))
                _user_root = _local_app / "ModBox VPN"
                _data, _feat = _user_root / "data", _user_root / "features.json"
        else:
            _base = _Path(__file__).resolve().parent
            _data, _feat = _base / "data", _base / "features.json"
        _ctx = _AppContext(_base, data_dir=_data, features_path=_feat)
        _runner = _SingboxRunner(_ctx)
        _ctx.runner = _runner
        _runner.repair_network()
    except Exception:
        pass
    sys.exit(0)

import argparse
import atexit
import ctypes
import signal
import socket
import threading
import time
from pathlib import Path
from typing import Any

import webview

from core.config_builder import resolve_server_ipv4s
from core.crash_reporter import init_crash_reporter
from core.registry import AppContext, DEFAULT_ENGINE_SETTINGS, ModuleRegistry
from core.singbox_runner import SingboxRunner
from modules.windows_integration import (
    detect_system_language,
    is_admin,
    resolve_effective_language,
)


IS_FROZEN = bool(getattr(sys, "frozen", False))
APP_USER_MODEL_ID = "ModBoxVPN.Desktop.App.1"
SINGLE_INSTANCE_MUTEX = "Local\\ModBoxVPN_SingleInstance_v1"
ACTIVATE_EVENT_NAME = "Local\\ModBoxVPN_ActivateWindow_v1"


def is_portable_mode(base_dir: Path | None = None) -> bool:
    """Return True when `portable.txt` exists next to ModBoxVPN.exe (or base_dir)."""
    base = Path(base_dir) if base_dir is not None else (
        Path(sys.executable).resolve().parent if IS_FROZEN else Path(__file__).resolve().parent
    )
    return (base / "portable.txt").exists()


def _resolve_runtime_paths() -> tuple[Path, Path, Path]:
    """Return (base_dir, data_dir, features_path) for installed (.exe), portable, or dev runs."""
    if IS_FROZEN:
        base = Path(sys.executable).resolve().parent
        if (base / "portable.txt").exists():
            return base, base / "data", base / "features.json"
        local_app = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        user_root = local_app / "ModBox VPN"
        return base, user_root / "data", user_root / "features.json"
    base = Path(__file__).resolve().parent
    return base, base / "data", base / "features.json"


BASE_DIR = Path(sys.executable).resolve().parent if IS_FROZEN else Path(__file__).resolve().parent


def _set_windows_app_id() -> None:
    if os.name != "nt":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_USER_MODEL_ID)
    except Exception:
        pass


def _acquire_single_instance() -> tuple[bool, int | None, int | None]:
    """Ensure only one ModBox VPN instance runs; signal existing instance to focus if active."""
    if os.name != "nt":
        return True, None, None
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
        k32.CreateMutexW.restype = ctypes.c_void_p
        k32.CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_bool, ctypes.c_wchar_p]
        k32.CreateEventW.restype = ctypes.c_void_p
        k32.SetEvent.argtypes = [ctypes.c_void_p]
        k32.SetEvent.restype = ctypes.c_bool
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_bool

        mutex_h = k32.CreateMutexW(None, False, SINGLE_INSTANCE_MUTEX)
        err = ctypes.get_last_error()
        already = err in (183, 5)  # ERROR_ALREADY_EXISTS or ERROR_ACCESS_DENIED (elevated instance)
        event_h = k32.CreateEventW(None, False, False, ACTIVATE_EVENT_NAME)
        if already:
            if event_h:
                k32.SetEvent(event_h)
                k32.CloseHandle(event_h)
            if mutex_h:
                k32.CloseHandle(mutex_h)
            return False, None, None
        return True, mutex_h, event_h
    except Exception:
        return True, None, None


def _apply_native_window_icon(window: Any, ico_path: Path) -> None:
    """Apply the .ico emblem to the native WinForms window titlebar & taskbar."""
    if os.name != "nt" or not ico_path.exists():
        return
    try:
        native = getattr(window, "native", None)
        if native is None:
            return
        import System
        from System.Drawing import Icon as NetIcon

        def _set_icon() -> None:
            try:
                native.Icon = NetIcon(str(ico_path))
            except Exception:
                pass

        if getattr(native, "InvokeRequired", False):
            native.Invoke(System.Action(_set_icon))
        else:
            _set_icon()
    except Exception:
        pass


def _bring_window_to_front(window: Any) -> None:
    try:
        window.show()
        window.restore()
    except Exception:
        pass
    if os.name != "nt":
        return
    try:
        native = getattr(window, "native", None)
        if native is None:
            return
        import System

        def _focus() -> None:
            try:
                if native.WindowState.ToString() == "Minimized":
                    from System.Windows.Forms import FormWindowState

                    native.WindowState = FormWindowState.Normal
                native.Show()
                native.Activate()
                native.TopMost = True
                native.TopMost = False
                native.Focus()
            except Exception:
                pass

        if getattr(native, "InvokeRequired", False):
            native.Invoke(System.Action(_focus))
        else:
            _focus()
    except Exception:
        pass


def _is_windows_shutting_down() -> bool:
    if os.name != "nt":
        return False
    try:
        # SM_SHUTTINGDOWN = 0x2000
        return bool(ctypes.windll.user32.GetSystemMetrics(0x2000))
    except Exception:
        return False


def _hook_windows_session_ending(on_session_end) -> None:
    """Ensure Windows reboot/shutdown cleanly disconnects sing-box & Wintun instead of vetoing."""
    if os.name != "nt":
        return
    try:
        from Microsoft.Win32 import SystemEvents

        def _handler(_sender, _args) -> None:
            on_session_end()

        SystemEvents.SessionEnding += _handler
    except Exception:
        pass


def _hook_windows_power_events(on_suspend, on_resume) -> None:
    """Hook Windows sleep/resume events without blocking the WinForms/SystemEvents message loop."""
    if os.name != "nt":
        return
    try:
        from Microsoft.Win32 import PowerModes, SystemEvents

        def _handler(_sender, args) -> None:
            try:
                mode = getattr(args, "Mode", None)
                if mode == PowerModes.Suspend:
                    on_suspend()
                elif mode == PowerModes.Resume:
                    threading.Thread(
                        target=on_resume,
                        daemon=True,
                        name="modbox-power-resume",
                    ).start()
            except Exception:
                pass

        SystemEvents.PowerModeChanged += _handler
    except Exception:
        pass


def _wait_for_network_ready(
    server_host: str,
    stop_event: threading.Event,
    cancel_event: threading.Event,
    timeout: float = 30.0,
) -> bool:
    """Wait until DNS or upstream TCP connectivity is ready after Windows logon."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if stop_event.is_set() or cancel_event.is_set():
            return False
        if server_host:
            if resolve_server_ipv4s(server_host):
                return True
        for host, port in (("1.1.1.1", 443), ("1.1.1.1", 53), ("8.8.8.8", 53)):
            try:
                with socket.create_connection((host, port), timeout=1.5):
                    return True
            except OSError:
                continue
        if stop_event.wait(1.0) or cancel_event.is_set():
            return False
    return False


def _run_startup_auto_connect(
    api: "ApiBridge",
    ctx: AppContext,
    stop_event: threading.Event,
    cancel_event: threading.Event,
    *,
    retry_delays: tuple[float, ...] = (2.0, 4.0, 6.0, 10.0),
    net_wait_timeout: float = 30.0,
) -> bool:
    """Reliably auto-connect on Windows startup with network readiness wait & bounded retries."""
    cfg_mod = ctx.get_module("configs")
    prof = cfg_mod.get_profile() if cfg_mod else None
    if not prof:
        ctx.emit_log("SYSTEM", "Auto-connect skipped: no server profile selected.")
        return False

    server_host = str(prof.get("server") or "")
    ctx.emit_log("SYSTEM", f"Auto-connect armed for '{prof.get('name')}'; waiting for network...")
    _wait_for_network_ready(server_host, stop_event, cancel_event, timeout=net_wait_timeout)

    max_attempts = len(retry_delays) + 1
    for attempt in range(max_attempts):
        if stop_event.is_set() or cancel_event.is_set():
            return False
        if ctx.runner and ctx.runner.is_running:
            return True
        res = api.connect()
        if res.get("ok"):
            ctx.emit_log("SYSTEM", f"Auto-connect succeeded on attempt {attempt + 1}.")
            return True
        err = res.get("error") or "unknown error"
        if attempt < len(retry_delays):
            wait_s = retry_delays[attempt]
            ctx.emit_log(
                "SYSTEM",
                f"Auto-connect attempt {attempt + 1}/{max_attempts} failed ({err}); retrying in {int(wait_s)}s...",
            )
            if stop_event.wait(wait_s) or cancel_event.is_set():
                return False
        else:
            ctx.emit_log("ERROR", f"Auto-connect failed after {max_attempts} attempts: {err}")
    return False


class ApiBridge:
    """JavaScript <-> Python bridge exposed to WebView2 (`window.pywebview.api`).

    IMPORTANT: Keep internal object references private (leading `_`) so pywebview's
    recursive `inject_pywebview()` introspection only exposes ApiBridge's public
    methods and never walks `ctx.window.native` (WinForms Form / WebView2 COM).
    """

    def __init__(self, ctx: AppContext, runner: SingboxRunner, registry: ModuleRegistry, quit_fn, user_cancel_event: threading.Event | None = None):
        self._ctx = ctx
        self._runner = runner
        self._registry = registry
        self._quit_fn = quit_fn
        self._user_cancel_event = user_cancel_event
        self._api_cache: dict[str, Any] | None = None
        self._ctx.api_bridge = self

    def get_language(self) -> dict[str, str]:
        settings = self._ctx.settings_store.load()
        raw_pref = str((settings.get("ui") or {}).get("language") or "auto").strip().lower()
        pref = raw_pref if raw_pref in ("auto", "en", "ar") else "auto"
        sys_lang = detect_system_language()
        eff = resolve_effective_language(pref)
        return {"preference": pref, "effective": eff, "system": sys_lang}

    def set_language(self, lang: str) -> dict[str, Any]:
        norm = str(lang or "").strip().lower()
        if norm not in ("auto", "en", "ar"):
            return {"ok": False, "error": "Language must be 'auto', 'en', or 'ar'."}
        self._ctx.settings_store.update({"ui": {"language": norm}})
        win_mod = self._ctx.get_module("windows_integration")
        if win_mod is not None and hasattr(win_mod, "update_tray_language"):
            try:
                win_mod.update_tray_language()
            except Exception:
                pass
        return {"ok": True, **self.get_language()}

    def bootstrap(self) -> dict[str, Any]:
        settings = self._ctx.settings_store.load()
        modules = self._registry.list_modules_status()
        cfg_mod = self._ctx.get_module("configs")
        profiles_data = cfg_mod.list_profiles() if cfg_mod else {"profiles": [], "subscriptions": [], "selected_id": None}
        return {
            "app_name": self._registry.get_manifest().get("app_name", "ModBox VPN"),
            "version": self._registry.get_manifest().get("version", "1.0.0"),
            "is_admin": is_admin(),
            "portable_mode": is_portable_mode(self._ctx.base_dir),
            "helper_service_available": self._runner.is_helper_available(),
            "core_version": self._runner.get_core_version(),
            "language": self.get_language(),
            "status": self.get_status(),
            "settings": settings,
            "modules": modules,
            "profiles_data": profiles_data,
        }

    def call_api(self, method_name: str, args: list[Any] | None = None) -> Any:
        """Generic dispatcher into all currently enabled modules."""
        if self._api_cache is None:
            self._api_cache = self._registry.collect_api()
        fn = self._api_cache.get(method_name)
        if not callable(fn):
            self._api_cache = self._registry.collect_api()
            fn = self._api_cache.get(method_name)
        if not callable(fn):
            return {"ok": False, "error": f"API '{method_name}' is unavailable (module disabled or missing)."}
        try:
            call_args = list(args) if isinstance(args, list) else ([] if args is None else [args])
            return fn(*call_args)
        except Exception as exc:
            self._ctx.emit_log("ERROR", f"API {method_name} error: {exc}")
            return {"ok": False, "error": str(exc)}

    def get_status(self) -> dict[str, Any]:
        st = self._runner.get_status()
        st["is_admin"] = is_admin()
        st["portable_mode"] = is_portable_mode(self._ctx.base_dir)
        st["helper_service_available"] = self._runner.is_helper_available()
        if st.get("connected"):
            st["state"] = "connected"
        elif st.get("connecting"):
            st["state"] = "connecting"
        elif st.get("last_error"):
            st["state"] = "error"
        else:
            st["state"] = "disconnected"
        lang_info = self.get_language()
        st["language"] = {"preference": lang_info["preference"], "effective": lang_info["effective"]}
        stats_mod = self._ctx.get_module("traffic_stats")
        if stats_mod:
            if hasattr(stats_mod, "get_dashboard_snapshot"):
                snap = stats_mod.get_dashboard_snapshot()
            else:
                snap = stats_mod.get_snapshot()
            st["speed"] = snap["speed"]
            st["session"] = snap["session"]
            st["daily"] = snap["daily"]
            st["speed_history"] = snap.get("history", [])
        else:
            st["speed"] = {"up": 0, "down": 0}
            st["speed_history"] = []
        ks_mod = self._ctx.get_module("kill_switch")
        st["kill_switch_armed"] = bool(ks_mod.get_status().get("armed")) if ks_mod else False
        lan_mod = self._ctx.get_module("lan_proxy")
        st["lan_running"] = bool(lan_mod.get_status().get("running")) if lan_mod else False
        split_mod = self._ctx.get_module("split_tunnel")
        st["split_mode"] = split_mod.get_status().get("mode", "global") if split_mod else "global"
        lim_mod = self._ctx.get_module("bandwidth_limiter")
        st["limiter"] = lim_mod.get_status() if lim_mod else {"enabled": False, "global_enabled": False}
        upd_mod = self._ctx.get_module("updater")
        st["updater"] = (
            upd_mod.get_status()
            if upd_mod
            else {"enabled": False, "app_update_available": False, "app_update_latest": ""}
        )
        return st

    def connect(self, profile_id: str | None = None) -> dict[str, Any]:
        cfg_mod = self._ctx.get_module("configs")
        if not cfg_mod:
            return {"ok": False, "error": "Configs module is not loaded."}
        if profile_id:
            cfg_mod.select_profile(profile_id)
        profile = cfg_mod.get_profile(profile_id)
        if not profile:
            return {"ok": False, "error": "Please import or select a server config first."}
        return self._runner.connect(profile)

    def disconnect(self) -> dict[str, Any]:
        if self._user_cancel_event is not None:
            self._user_cancel_event.set()
        return self._runner.disconnect()

    def reconnect(self) -> dict[str, Any]:
        cfg_mod = self._ctx.get_module("configs")
        if not cfg_mod:
            return {"ok": False, "error": "Configs module not loaded."}
        prof = cfg_mod.get_profile()
        if not prof:
            return {"ok": False, "error": "No server selected."}
        return self._runner.connect(prof)

    def repair_network(self) -> dict[str, Any]:
        if self._user_cancel_event is not None:
            self._user_cancel_event.set()
        return self._runner.repair_network()

    def warp_generate_masque(self, name: str = "Cloudflare WARP MASQUE (Direct)", select: bool = True) -> dict[str, Any]:
        cfg_mod = self._ctx.get_module("configs")
        if not cfg_mod:
            return {"ok": False, "error": "Configs module is not loaded."}
        return cfg_mod.generate_masque_profile(name=name, select=select)

    def get_settings(self) -> dict[str, Any]:
        return self._ctx.settings_store.load()

    def save_engine_settings(self, engine_patch: dict[str, Any]) -> dict[str, Any]:
        clean = dict(engine_patch or {})
        clean["tun_auto_route"] = True
        if "tun_strict_route" in clean:
            clean["tun_strict_route"] = bool(clean["tun_strict_route"])
        if "allow_insecure_tls" in clean:
            clean["allow_insecure_tls"] = bool(clean["allow_insecure_tls"])
        for int_key in ("tun_mtu", "dns_cache_capacity", "mixed_port", "clash_api_port"):
            if int_key in clean:
                clean[int_key] = int(clean[int_key])
        if "warp_prefer_ipv6" in clean:
            clean["warp_prefer_ipv6"] = bool(clean["warp_prefer_ipv6"])
        if "gaming_udp_fastpath" in clean:
            g_val = str(clean["gaming_udp_fastpath"] or "off").strip().lower()
            clean["gaming_udp_fastpath"] = g_val if g_val in ("off", "direct") else "off"
        if "clean_leak_guard" in clean:
            clean["clean_leak_guard"] = bool(clean["clean_leak_guard"])
        if "vless_reality_xudp" in clean:
            clean["vless_reality_xudp"] = bool(clean["vless_reality_xudp"])
        if "protocol_sniffer" in clean:
            clean["protocol_sniffer"] = bool(clean["protocol_sniffer"])
        if "sniff_override_destination" in clean:
            clean["sniff_override_destination"] = bool(clean["sniff_override_destination"])
        updated = self._ctx.settings_store.update({"engine": clean})
        self._runner.invalidate_core_version_cache()
        self._ctx.emit_log("SYSTEM", "Engine settings saved.")
        return {
            "ok": True,
            "settings": updated,
            "reconnect_required": self._runner.is_running,
        }

    def reset_engine_defaults(self) -> dict[str, Any]:
        updated = self._ctx.settings_store.update(
            {"engine": dict(DEFAULT_ENGINE_SETTINGS), "settings_migration_v1310": True}
        )
        self._runner.invalidate_core_version_cache()
        self._ctx.emit_log("SYSTEM", "Engine settings reset to House VPN fast defaults.")
        return {"ok": True, "settings": updated, "reconnect_required": self._runner.is_running}

    def save_ui_settings(self, ui_patch: dict[str, Any]) -> dict[str, Any]:
        updated = self._ctx.settings_store.update({"ui": dict(ui_patch or {})})
        return {"ok": True, "settings": updated}

    def _build_preview_config(
        self,
        prof: dict[str, Any],
        *,
        clash_secret: str,
        resolved_server_ips: list[str],
    ) -> dict[str, Any]:
        import inspect
        from core.config_builder import build_singbox_config

        settings = self._ctx.settings_store.load()
        inputs: dict[str, Any] = {"split_tunnel": None, "limiter_relays": [], "global_limiter_relay": None}
        self._registry.dispatch("contribute_config", inputs)

        cfg_mod = self._ctx.get_module("configs")
        all_profiles = (cfg_mod.list_profiles().get("profiles", []) if cfg_mod else []) or []
        ssh_payload_relay_port: int | None = None
        prof_ob = prof.get("outbound") or {}
        if isinstance(prof_ob, dict) and str(prof_ob.get("type") or "").lower() == "ssh":
            prof_px = prof_ob.get("_proxy")
            if isinstance(prof_px, dict) and str(prof_px.get("mode") or "").lower() == "payload":
                ssh_payload_relay_port = 19990

        extra_ssh_relay_ports: dict[str, int] = {}
        next_port = 19991
        for p in all_profiles:
            ob = p.get("outbound") or {}
            if isinstance(ob, dict) and str(ob.get("type") or "").lower() == "ssh":
                px = ob.get("_proxy")
                if isinstance(px, dict) and str(px.get("mode") or "").lower() == "payload":
                    pid = str(p.get("id") or "")
                    if pid:
                        extra_ssh_relay_ports[pid] = next_port
                        next_port += 1

        kwargs: dict[str, Any] = {
            "profile": prof,
            "engine": settings["engine"],
            "split_tunnel": inputs.get("split_tunnel"),
            "limiter_relays": [],
            "global_limiter_relay": None,
            "ssh_payload_relay_port": ssh_payload_relay_port,
            "clash_secret": clash_secret,
            "resolved_server_ips": resolved_server_ips,
        }
        sig = inspect.signature(build_singbox_config)
        if "extra_profiles" in sig.parameters:
            kwargs["extra_profiles"] = all_profiles
        if "extra_ssh_relay_ports" in sig.parameters:
            kwargs["extra_ssh_relay_ports"] = extra_ssh_relay_ports
        return build_singbox_config(**kwargs)

    def get_generated_config(self) -> dict[str, Any]:
        cfg = self._runner.get_last_config(redact=True)
        if cfg is not None:
            return {"ok": True, "live": True, "config": cfg}
        # Preview config for currently selected profile even while disconnected
        cfg_mod = self._ctx.get_module("configs")
        prof = cfg_mod.get_profile() if cfg_mod else None
        if not prof:
            return {"ok": False, "error": "No server selected to preview."}

        preview = self._build_preview_config(
            prof,
            clash_secret="***PREVIEW***",
            resolved_server_ips=[],
        )
        # Redact preview secrets across all outbounds and WireGuard endpoints
        for ob in preview.get("outbounds", []):
            for k in ("uuid", "password", "private_key", "private_key_passphrase"):
                if k in ob:
                    ob[k] = "***REDACTED***"
            obfs = ob.get("obfs")
            if isinstance(obfs, dict) and "password" in obfs:
                obfs["password"] = "***REDACTED***"
            reality = (ob.get("tls") or {}).get("reality") or {}
            if "public_key" in reality:
                reality["public_key"] = "***REDACTED***"
            if "short_id" in reality:
                reality["short_id"] = "***REDACTED***"
        for ep in preview.get("endpoints", []) or []:
            if "private_key" in ep:
                ep["private_key"] = "***REDACTED***"
            for peer in ep.get("peers", []) or []:
                if "pre_shared_key" in peer:
                    peer["pre_shared_key"] = "***REDACTED***"
        return {"ok": True, "live": False, "config": preview}

    def validate_current_config(self) -> dict[str, Any]:
        cfg_mod = self._ctx.get_module("configs")
        prof = cfg_mod.get_profile() if cfg_mod else None
        if not prof:
            return {"ok": False, "error": "Select a server profile first."}

        cfg = self._build_preview_config(
            prof,
            clash_secret="check",
            resolved_server_ips=["1.2.3.4"],
        )
        ok, msg = self._runner.validate_config(cfg)
        return {"ok": ok, "message": msg or "sing-box check passed!"}

    def list_modules(self) -> list[dict[str, Any]]:
        return self._registry.list_modules_status()

    def set_module_enabled(self, module_id: str, enabled: bool) -> dict[str, Any]:
        res = self._registry.set_module_enabled(module_id, enabled)
        self._api_cache = self._registry.collect_api()
        res["modules"] = self._registry.list_modules_status()
        return res

    def quit_app(self) -> dict[str, Any]:
        threading.Timer(0.15, self._quit_fn).start()
        return {"ok": True}


def main() -> None:
    parser = argparse.ArgumentParser(description="ModBox VPN")
    parser.add_argument("--minimized", action="store_true", help="Start hidden in system tray")
    args = parser.parse_args()

    _set_windows_app_id()
    is_primary, _mutex_h, activate_event_h = _acquire_single_instance()
    if not is_primary:
        return

    base_dir, data_dir, features_path = _resolve_runtime_paths()
    ctx = AppContext(base_dir, data_dir=data_dir, features_path=features_path)

    # Persist SYSTEM/ERROR/KILLSWITCH startup events to startup.log for troubleshooting
    startup_log_path = ctx.data_dir / "startup.log"
    _log_file_lock = threading.Lock()
    try:
        if startup_log_path.exists() and startup_log_path.stat().st_size > 256_000:
            startup_log_path.write_text("", encoding="utf-8")
    except OSError:
        pass

    def _file_log_sink(src: str, msg: str) -> None:
        if src not in ("SYSTEM", "ERROR", "KILLSWITCH", "UPDATER"):
            return
        try:
            with _log_file_lock:
                with startup_log_path.open("a", encoding="utf-8") as fh:
                    fh.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [{src}] {msg}\n")
        except OSError:
            pass

    ctx.add_log_listener(_file_log_sink)
    app_version = "1.3.17"
    try:
        app_version = str(ctx.manifest.get("version") or "1.3.17")
    except Exception:
        pass
    crash_reporter = init_crash_reporter(
        data_dir=ctx.data_dir,
        app_version=app_version,
        install_hooks=True,
        flush_async=True,
    )
    ctx.emit_log("SYSTEM", f"ModBox VPN starting (frozen={IS_FROZEN}, minimized={args.minimized}, admin={is_admin()}).")

    runner = SingboxRunner(ctx)
    ctx.runner = runner
    registry = ModuleRegistry(ctx)
    registry.load_enabled_modules()
    registry.start_all()
    live_logs_mod = ctx.get_module("live_logs")
    if live_logs_mod is not None and hasattr(live_logs_mod, "get_recent_lines"):
        crash_reporter.set_recent_logs_provider(live_logs_mod.get_recent_lines)
    runner.recover_dirty_state()

    shutting_down = threading.Event()
    auto_connect_cancelled = threading.Event()

    def _cleanup_on_exit() -> None:
        runner.begin_shutdown(app_exit=True)
        if shutting_down.is_set():
            return
        shutting_down.set()
        auto_connect_cancelled.set()
        try:
            runner.disconnect()
        except Exception:
            pass
        try:
            registry.shutdown_all()
        except Exception:
            pass

    atexit.register(_cleanup_on_exit)

    def _handle_signal(_signum, _frame) -> None:
        _cleanup_on_exit()
        os._exit(0)

    for _sig in (getattr(signal, "SIGINT", None), getattr(signal, "SIGTERM", None)):
        if _sig is not None:
            try:
                signal.signal(_sig, _handle_signal)
            except Exception:
                pass

    def do_quit(destroy_window: bool = True) -> None:
        runner.begin_shutdown(app_exit=True)
        if shutting_down.is_set():
            return
        shutting_down.set()
        auto_connect_cancelled.set()
        ctx.emit_log("SYSTEM", "Shutting down ModBox VPN...")
        try:
            runner.disconnect()
        except Exception:
            pass
        registry.shutdown_all()
        if destroy_window and ctx.window is not None:
            try:
                ctx.window.destroy()
            except Exception:
                pass
        os._exit(0)

    win_mod = ctx.get_module("windows_integration")
    if win_mod:
        win_mod.set_quit_callback(do_quit)
        win_mod.start_tray()

    api = ApiBridge(ctx, runner, registry, do_quit, user_cancel_event=auto_connect_cancelled)
    ctx.api_bridge = api
    ui_entry = (base_dir / "ui" / "index.html").resolve()
    ico_path = base_dir / "assets" / "modbox.ico"

    window = webview.create_window(
        title="ModBox VPN",
        url=ui_entry.as_uri(),
        js_api=api,
        width=1200,
        height=800,
        min_size=(960, 640),
        background_color="#0b0d12",
        minimized=bool(args.minimized and win_mod),
    )
    ctx.window = window

    if os.name == "nt" and activate_event_h:
        def _activation_listener() -> None:
            k32 = ctypes.windll.kernel32
            k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            k32.WaitForSingleObject.restype = ctypes.c_uint32
            while not shutting_down.is_set():
                rc = k32.WaitForSingleObject(activate_event_h, 1000)
                if rc == 0 and not shutting_down.is_set():
                    _bring_window_to_front(window)

        threading.Thread(target=_activation_listener, daemon=True, name="modbox-activate").start()

    def on_closing() -> bool:
        if shutting_down.is_set() or _is_windows_shutting_down():
            return True
        if win_mod and win_mod.should_minimize_to_tray():
            try:
                window.hide()
            except Exception:
                pass
            return False  # Cancel close -> stay in tray
        # Allow WinForms FormClosing to finish without blocking the UI thread or
        # re-entrantly calling window.destroy(); `finally: do_quit(...)` cleans up.
        return True

    window.events.closing += on_closing

    # Start auto-connect independently so WebView2/tray hiding can never delay or block it
    if win_mod and win_mod.should_auto_connect():
        threading.Thread(
            target=_run_startup_auto_connect,
            args=(api, ctx, shutting_down, auto_connect_cancelled),
            daemon=True,
            name="modbox-autoconnect",
        ).start()

    def on_loaded() -> None:
        def _on_session_end() -> None:
            runner.begin_shutdown(app_exit=True)
            do_quit(destroy_window=False)

        _hook_windows_session_ending(_on_session_end)
        _hook_windows_power_events(
            runner.on_power_suspend,
            lambda: None if shutting_down.is_set() else runner.on_power_resume(),
        )
        try:
            window.events.shown.wait(10)
        except Exception:
            pass
        _apply_native_window_icon(window, ico_path)
        if args.minimized and win_mod:
            try:
                window.hide()
            except Exception:
                pass

    wv2_dir = ctx.data_dir / "webview2"
    wv2_dir.mkdir(parents=True, exist_ok=True)
    try:
        webview.start(
            func=on_loaded,
            gui="edgechromium",
            storage_path=str(wv2_dir),
            private_mode=False,
            debug=False,
            icon=str(ico_path) if ico_path.exists() else None,
        )
    finally:
        do_quit(destroy_window=False)


if __name__ == "__main__":
    main()
