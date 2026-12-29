"""Windows Integration module: System Tray, Auto-Start, Auto-Connect, Prevent Sleep, UAC."""

from __future__ import annotations

import ctypes
import locale
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from PIL import Image, ImageDraw
import pystray

from core.helper_service import HelperClient, install_and_start_helper_service
from core.storage import JsonStore
from modules.base import BaseModule


DEFAULT_WIN_DATA: dict[str, Any] = {
    "auto_start": False,
    "start_minimized": True,
    "auto_connect": False,
    "minimize_to_tray": True,
    "prevent_sleep": True,
    "disable_smart_name_resolution": True,
    "_smart_dns_set_by_modbox": False,
}

_IS_ADMIN_CACHE: bool | None = None

_TRAY_STRINGS: dict[str, dict[str, str]] = {
    "en": {
        "open": "Open ModBox VPN",
        "connect": "Connect",
        "disconnect": "Disconnect",
        "toggle": "Connect / Disconnect",
        "exit": "Exit ModBox VPN",
        "title_disconnected": "ModBox VPN (Disconnected)",
        "title_connected": "ModBox VPN - Connected ({name})",
    },
    "ar": {
        "open": "فتح ModBox VPN",
        "connect": "اتصال",
        "disconnect": "قطع الاتصال",
        "toggle": "اتصال / قطع الاتصال",
        "exit": "خروج من ModBox VPN",
        "title_disconnected": "ModBox VPN (غير متصل)",
        "title_connected": "ModBox VPN - متصل ({name})",
    },
}


def detect_system_language() -> str:
    """Detect OS UI language ('ar' or 'en')."""
    if os.name == "nt":
        try:
            lang_id = int(ctypes.windll.kernel32.GetUserDefaultUILanguage())
            if (lang_id & 0x3FF) == 0x01:  # LANG_ARABIC
                return "ar"
        except Exception:
            pass
    try:
        loc = locale.getlocale()[0] or ""
        if loc.lower().startswith("ar"):
            return "ar"
    except Exception:
        pass
    env_lang = (os.environ.get("LANG") or os.environ.get("LC_ALL") or "").strip().lower()
    if env_lang.startswith("ar"):
        return "ar"
    return "en"


def resolve_effective_language(preference: str | None) -> str:
    pref = str(preference or "auto").strip().lower()
    if pref == "ar":
        return "ar"
    if pref == "en":
        return "en"
    return detect_system_language()

ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001
TASK_NAME = "ModBoxVPN_AutoStart"
DNS_POLICY_SUBKEY = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
DNS_SMHNR_VALUE = "DisableSmartNameResolution"


def is_admin() -> bool:
    global _IS_ADMIN_CACHE
    if _IS_ADMIN_CACHE is not None:
        return _IS_ADMIN_CACHE
    if os.name != "nt":
        _IS_ADMIN_CACHE = False
        return False
    try:
        _IS_ADMIN_CACHE = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        _IS_ADMIN_CACHE = False
    return _IS_ADMIN_CACHE


def is_smart_name_resolution_disabled() -> bool:
    r"""Return True if HKLM DNSClient\DisableSmartNameResolution is set to 1."""
    if os.name != "nt":
        return False
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, DNS_POLICY_SUBKEY, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, DNS_SMHNR_VALUE)
            return int(val) == 1
    except OSError:
        return False
    except Exception:
        return False


def set_disable_smart_name_resolution(disable: bool) -> tuple[bool, bool, str]:
    """Ensure DisableSmartNameResolution is set to 1 (or reverted). Returns (ok, changed, msg)."""
    if os.name != "nt":
        return False, False, "Windows only."
    current = is_smart_name_resolution_disabled()
    if disable and current:
        return True, False, "DisableSmartNameResolution is already applied."
    if not disable and not current:
        return True, False, "DisableSmartNameResolution is already at Windows default."
    if not is_admin():
        return False, False, "Administrator privileges required to update DisableSmartNameResolution."
    try:
        import winreg

        if disable:
            with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, DNS_POLICY_SUBKEY, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, DNS_SMHNR_VALUE, 0, winreg.REG_DWORD, 1)
            return True, True, "Applied DisableSmartNameResolution=1 (DNS leak protection)."
        else:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, DNS_POLICY_SUBKEY, 0, winreg.KEY_SET_VALUE) as key:
                try:
                    winreg.DeleteValue(key, DNS_SMHNR_VALUE)
                except FileNotFoundError:
                    pass
            return True, True, "Reverted DisableSmartNameResolution to Windows default."
    except Exception as exc:
        return False, False, f"Registry update failed: {exc}"


def _make_tray_image(connected: bool) -> Image.Image:
    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    bg = (22, 163, 74, 255) if connected else (71, 85, 105, 255)
    ring = (134, 239, 172, 255) if connected else (148, 163, 184, 255)
    draw.ellipse((4, 4, size - 4, size - 4), fill=bg, outline=ring, width=4)
    # Clean shield/box glyph
    draw.polygon([(32, 15), (48, 23), (44, 43), (32, 51), (20, 43), (16, 23)], fill=(255, 255, 255, 235))
    return img


class WindowsIntegrationModule(BaseModule):
    """System tray, startup task, auto-connect, sleep prevention, and UAC helper."""

    module_id = "windows_integration"
    display_name = "Windows Integration"

    def __init__(self, ctx, manifest_entry):
        super().__init__(ctx, manifest_entry)
        self.store = JsonStore(ctx.data_dir / "windows.json", DEFAULT_WIN_DATA)
        self._tray: pystray.Icon | None = None
        self._tray_thread: threading.Thread | None = None
        self._on_quit_callback = None
        self._tray_connected = False
        self._tray_server_name = ""

    def set_quit_callback(self, fn) -> None:
        self._on_quit_callback = fn

    def _current_lang(self) -> str:
        try:
            settings = self.ctx.settings_store.load()
            pref = (settings.get("ui") or {}).get("language", "auto")
        except Exception:
            pref = "auto"
        return resolve_effective_language(pref)

    def _build_tray_menu(self, lang: str, connected: bool) -> pystray.Menu:
        strings = _TRAY_STRINGS.get(lang, _TRAY_STRINGS["en"])
        toggle_label = strings["disconnect"] if connected else strings["connect"]
        return pystray.Menu(
            pystray.MenuItem(strings["open"], self._tray_open, default=True),
            pystray.MenuItem(toggle_label, self._tray_toggle_vpn),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(strings["exit"], self._tray_exit),
        )

    def _tray_title_text(self, lang: str, connected: bool, server_name: str = "") -> str:
        strings = _TRAY_STRINGS.get(lang, _TRAY_STRINGS["en"])
        if connected:
            return strings["title_connected"].format(name=server_name or "VPN")
        return strings["title_disconnected"]

    def start_tray(self) -> None:
        if os.name != "nt" or self._tray is not None:
            return
        try:
            lang = self._current_lang()
            menu = self._build_tray_menu(lang, False)
            self._tray = pystray.Icon(
                "ModBoxVPN",
                _make_tray_image(False),
                self._tray_title_text(lang, False),
                menu,
            )
            self._tray_thread = threading.Thread(target=self._tray.run, daemon=True, name="modbox-tray")
            self._tray_thread.start()
        except Exception as exc:
            self.ctx.emit_log("SYSTEM", f"Tray icon could not start: {exc}")

    def update_tray_language(self) -> None:
        if not self._tray:
            return
        try:
            lang = self._current_lang()
            self._tray.menu = self._build_tray_menu(lang, self._tray_connected)
            self._tray.title = self._tray_title_text(lang, self._tray_connected, self._tray_server_name)
            self._tray.update_menu()
        except Exception:
            pass

    def _tray_open(self, icon=None, item=None) -> None:
        if self.ctx.window is not None:
            def _worker() -> None:
                try:
                    self.ctx.window.show()
                    self.ctx.window.restore()
                except Exception:
                    pass

            threading.Thread(target=_worker, daemon=True, name="modbox-tray-open").start()

    def _tray_toggle_vpn(self, icon=None, item=None) -> None:
        def _worker() -> None:
            if not self.ctx.runner:
                return
            try:
                if self.ctx.runner.is_running:
                    self.ctx.runner.disconnect()
                else:
                    cfg_mod = self.ctx.get_module("configs")
                    if cfg_mod:
                        prof = cfg_mod.get_profile()
                        if prof:
                            self.ctx.runner.connect(prof)
            except Exception as exc:
                self.ctx.emit_log("ERROR", f"Tray toggle error: {exc}")

        threading.Thread(target=_worker, daemon=True, name="modbox-tray-toggle").start()

    def _tray_exit(self, icon=None, item=None) -> None:
        if callable(self._on_quit_callback):
            threading.Thread(target=self._on_quit_callback, daemon=True, name="modbox-tray-exit").start()

    def _update_tray(self, connected: bool, server_name: str = "") -> None:
        self._tray_connected = bool(connected)
        self._tray_server_name = server_name
        if not self._tray:
            return
        try:
            lang = self._current_lang()
            self._tray.icon = _make_tray_image(connected)
            self._tray.menu = self._build_tray_menu(lang, connected)
            self._tray.title = self._tray_title_text(lang, connected, server_name)
            self._tray.update_menu()
        except Exception:
            pass

    def _set_prevent_sleep(self, active: bool) -> None:
        if os.name != "nt":
            return
        try:
            flags = (ES_CONTINUOUS | ES_SYSTEM_REQUIRED) if active else ES_CONTINUOUS
            ctypes.windll.kernel32.SetThreadExecutionState(flags)
        except Exception:
            pass

    def _ensure_smart_dns_policy(self) -> None:
        cfg = self.store.load()
        if not cfg.get("disable_smart_name_resolution", True):
            return
        if is_smart_name_resolution_disabled():
            return
        ok, changed, msg = set_disable_smart_name_resolution(True)
        if ok and changed:
            self.store.update({"_smart_dns_set_by_modbox": True})
            self.ctx.emit_log("SYSTEM", msg)
        elif not ok:
            self.ctx.emit_log("SYSTEM", f"DNS leak guard skipped: {msg}")

    def revert_smart_dns_if_owned(self) -> bool:
        """Revert DisableSmartNameResolution if ModBox VPN was the one that applied it."""
        cfg = self.store.load()
        if not cfg.get("_smart_dns_set_by_modbox", False):
            return False
        ok, changed, msg = set_disable_smart_name_resolution(False)
        if ok:
            self.store.update({"_smart_dns_set_by_modbox": False})
            if changed:
                self.ctx.emit_log("SYSTEM", msg)
            return True
        return False

    def on_start(self) -> None:
        # Clean up any leftover DisableSmartNameResolution from a previous crash;
        # policy is strictly scoped to active VPN connections.
        self.revert_smart_dns_if_owned()
        self._upgrade_autostart_task_if_needed()

    def _upgrade_autostart_task_if_needed(self) -> None:
        """Ensure an existing auto-start task uses battery-safe, unlimited-runtime XML."""
        if os.name != "nt" or not getattr(sys, "frozen", False):
            return
        cfg = self.store.load()
        if not cfg.get("auto_start", False):
            return
        try:
            q = subprocess.run(
                ["schtasks", "/Query", "/TN", TASK_NAME, "/XML"],
                capture_output=True,
                text=True,
                timeout=4,
                creationflags=0x08000000,
            )
            xml_txt = q.stdout or ""
            needs_upgrade = (
                q.returncode != 0
                or "<DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>" in xml_txt
                or "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>" not in xml_txt
                or "<WorkingDirectory>" not in xml_txt
            )
            if needs_upgrade:
                ok, msg = self._apply_autostart_task(True, bool(cfg.get("start_minimized", True)))
                if ok:
                    self.ctx.emit_log("SYSTEM", f"Refreshed Windows startup task ({msg}).")
        except Exception:
            pass

    def on_connected(self, profile: dict[str, Any], runtime: dict[str, Any]) -> None:
        cfg = self.store.load()
        self._ensure_smart_dns_policy()
        if cfg.get("prevent_sleep", True):
            self._set_prevent_sleep(True)
        self._update_tray(True, str(profile.get("name") or ""))

    def on_disconnected(self) -> None:
        self._set_prevent_sleep(False)
        self.revert_smart_dns_if_owned()
        self._update_tray(False)

    def on_shutdown(self) -> None:
        self._set_prevent_sleep(False)
        self.revert_smart_dns_if_owned()
        if self._tray:
            try:
                self._tray.stop()
            except Exception:
                pass
            self._tray = None

    def should_minimize_to_tray(self) -> bool:
        return bool(self.store.load().get("minimize_to_tray", True))

    def should_auto_connect(self) -> bool:
        return bool(self.store.load().get("auto_connect", False))

    @staticmethod
    def _build_autostart_task_xml(
        command: str,
        arguments: str,
        working_dir: str,
        run_highest: bool,
    ) -> str:
        run_level = "HighestAvailable" if run_highest else "LeastPrivilege"
        args_xml = f"\n      <Arguments>{xml_escape(arguments)}</Arguments>" if arguments else ""
        wd_xml = f"\n      <WorkingDirectory>{xml_escape(working_dir)}</WorkingDirectory>" if working_dir else ""
        return (
            '<?xml version="1.0" encoding="UTF-16"?>\r\n'
            '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\r\n'
            "  <Triggers>\r\n"
            "    <LogonTrigger>\r\n"
            "      <Enabled>true</Enabled>\r\n"
            "      <Delay>PT3S</Delay>\r\n"
            "    </LogonTrigger>\r\n"
            "  </Triggers>\r\n"
            "  <Principals>\r\n"
            '    <Principal id="Author">\r\n'
            "      <LogonType>InteractiveToken</LogonType>\r\n"
            f"      <RunLevel>{run_level}</RunLevel>\r\n"
            "    </Principal>\r\n"
            "  </Principals>\r\n"
            "  <Settings>\r\n"
            "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n"
            "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n"
            "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n"
            "    <AllowHardTerminate>true</AllowHardTerminate>\r\n"
            "    <StartWhenAvailable>true</StartWhenAvailable>\r\n"
            "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n"
            "    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n"
            "    <Enabled>true</Enabled>\r\n"
            "    <Hidden>false</Hidden>\r\n"
            "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n"
            "    <Priority>7</Priority>\r\n"
            "  </Settings>\r\n"
            '  <Actions Context="Author">\r\n'
            "    <Exec>\r\n"
            f"      <Command>{xml_escape(command)}</Command>{args_xml}{wd_xml}\r\n"
            "    </Exec>\r\n"
            "  </Actions>\r\n"
            "</Task>\r\n"
        )

    def _apply_autostart_task(self, enabled: bool, minimized: bool) -> tuple[bool, str]:
        if os.name != "nt":
            return False, "Windows only."
        if not enabled:
            subprocess.run(
                ["schtasks", "/Delete", "/TN", TASK_NAME, "/F"],
                capture_output=True,
                creationflags=0x08000000,
            )
            return True, "Startup task removed."

        if getattr(sys, "frozen", False):
            exe_path = Path(sys.executable).resolve()
            command = str(exe_path)
            arguments = "--minimized" if minimized else ""
            working_dir = str(exe_path.parent)
        else:
            python_exe = Path(sys.executable)
            pythonw = python_exe.with_name("pythonw.exe")
            command = str(pythonw if pythonw.exists() else python_exe)
            app_script = str(self.ctx.base_dir / "app.py")
            arguments = f'"{app_script}"' + (" --minimized" if minimized else "")
            working_dir = str(self.ctx.base_dir)

        xml_body = self._build_autostart_task_xml(
            command=command,
            arguments=arguments,
            working_dir=working_dir,
            run_highest=is_admin(),
        )
        fd, tmp_xml = tempfile.mkstemp(prefix="modbox_task_", suffix=".xml")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(xml_body.encode("utf-16"))
            res = subprocess.run(
                ["schtasks", "/Create", "/TN", TASK_NAME, "/XML", tmp_xml, "/F"],
                capture_output=True,
                text=True,
                creationflags=0x08000000,
            )
            if res.returncode != 0:
                err = (res.stderr or res.stdout or "").strip()
                return False, f"schtasks failed: {err}"
            return True, "Startup task registered."
        finally:
            try:
                os.unlink(tmp_xml)
            except OSError:
                pass

    def _is_portable_mode(self) -> bool:
        return (self.ctx.base_dir / "portable.txt").exists()

    def _is_helper_available(self) -> bool:
        if os.name != "nt":
            return False
        runner = getattr(self.ctx, "runner", None)
        if runner is not None and hasattr(runner, "is_helper_available"):
            try:
                return bool(runner.is_helper_available())
            except Exception:
                return False
        return HelperClient().is_available()

    def get_settings(self) -> dict[str, Any]:
        data = self.store.load()
        data["is_admin"] = is_admin()
        data["helper_service_available"] = self._is_helper_available()
        data["portable_mode"] = self._is_portable_mode()
        data["smart_dns_policy_active"] = is_smart_name_resolution_disabled()
        return data

    def save_settings(self, patch: dict[str, Any]) -> dict[str, Any]:
        cur = self.store.load()
        old_auto = (cur.get("auto_start"), cur.get("start_minimized"))
        old_dns = bool(cur.get("disable_smart_name_resolution", True))
        for k in DEFAULT_WIN_DATA:
            if k == "_smart_dns_set_by_modbox":
                continue
            if k in patch:
                cur[k] = bool(patch[k])
        new_auto = (cur.get("auto_start"), cur.get("start_minimized"))
        new_dns = bool(cur.get("disable_smart_name_resolution", True))
        is_connected = bool(self.ctx.runner and self.ctx.runner.is_running)
        messages: list[str] = []
        if new_auto != old_auto:
            ok, task_msg = self._apply_autostart_task(cur["auto_start"], cur["start_minimized"])
            if not ok:
                return {"ok": False, "error": task_msg, "data": self.get_settings()}
            if task_msg:
                messages.append(task_msg)
        if not new_dns and (old_dns or cur.get("_smart_dns_set_by_modbox", False)):
            ok_dns, changed_dns, dns_msg = set_disable_smart_name_resolution(False)
            if not ok_dns:
                return {"ok": False, "error": dns_msg, "data": self.get_settings()}
            cur["_smart_dns_set_by_modbox"] = False
            if changed_dns:
                self.ctx.emit_log("SYSTEM", dns_msg)
                messages.append(dns_msg)
        elif new_dns and is_connected and not is_smart_name_resolution_disabled():
            ok_dns, changed_dns, dns_msg = set_disable_smart_name_resolution(True)
            if not ok_dns:
                return {"ok": False, "error": dns_msg, "data": self.get_settings()}
            if changed_dns:
                cur["_smart_dns_set_by_modbox"] = True
                self.ctx.emit_log("SYSTEM", dns_msg)
                messages.append(dns_msg)
        self.store.save(cur)
        if self.ctx.runner and self.ctx.runner.is_running:
            self._set_prevent_sleep(cur["prevent_sleep"])
        return {"ok": True, "message": " ".join(messages), "data": self.get_settings()}

    def install_helper_service(self) -> dict[str, Any]:
        if os.name != "nt":
            return {"ok": False, "helper_service_available": False, "error": "Windows only."}
        if self._is_portable_mode():
            return {
                "ok": False,
                "helper_service_available": False,
                "portable_mode": True,
                "error": "Portable mode does not install Windows services. Use Restart as Administrator instead.",
            }
        runner = getattr(self.ctx, "runner", None)
        if HelperClient().is_available():
            if runner is not None and hasattr(runner, "invalidate_helper_cache"):
                runner.invalidate_helper_cache()
            return {
                "ok": True,
                "helper_service_available": True,
                "message": "ModBoxVPNHelper service is already running.",
            }
        if is_admin():
            target_exe = Path(sys.executable).resolve()
            ok, msg = install_and_start_helper_service(target_exe)
            if ok and runner is not None and hasattr(runner, "invalidate_helper_cache"):
                runner.invalidate_helper_cache()
            if ok:
                return {"ok": True, "helper_service_available": True, "message": msg}
            return {"ok": False, "helper_service_available": False, "error": msg}

        if not getattr(sys, "frozen", False):
            return {
                "ok": False,
                "helper_service_available": False,
                "error": "Helper service installation requires the installed ModBoxVPN.exe build (or run as Administrator in dev mode).",
            }

        target_exe = Path(sys.executable).resolve()
        rc = int(
            ctypes.windll.shell32.ShellExecuteW(
                None,
                "runas",
                str(target_exe),
                "--install-helper-service",
                str(self.ctx.base_dir),
                0,
            )
        )
        if rc <= 32:
            return {
                "ok": False,
                "helper_service_available": False,
                "error": f"UAC elevation cancelled or failed (code {rc}).",
            }

        deadline = time.monotonic() + 12.0
        client = HelperClient()
        while time.monotonic() < deadline:
            if client.is_available():
                if runner is not None and hasattr(runner, "invalidate_helper_cache"):
                    runner.invalidate_helper_cache()
                return {
                    "ok": True,
                    "helper_service_available": True,
                    "message": "ModBoxVPNHelper service installed and running.",
                }
            time.sleep(0.4)

        return {
            "ok": False,
            "helper_service_available": False,
            "error": "ModBoxVPNHelper service did not respond within 12 seconds after elevation.",
        }

    def relaunch_as_admin(self) -> dict[str, Any]:
        if os.name != "nt":
            return {"ok": False, "error": "Windows only."}
        if is_admin():
            return {"ok": True, "message": "Already running as Administrator."}
        if getattr(sys, "frozen", False):
            exe = str(sys.executable)
            params = ""
        else:
            app_script = str(self.ctx.base_dir / "app.py")
            python_exe = Path(sys.executable)
            pythonw = python_exe.with_name("pythonw.exe")
            exe = str(pythonw if pythonw.exists() else python_exe)
            params = f'"{app_script}"'
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, str(self.ctx.base_dir), 1)
        if rc > 32:
            if callable(self._on_quit_callback):
                threading.Timer(0.4, self._on_quit_callback).start()
            return {"ok": True}
        return {"ok": False, "error": f"UAC elevation cancelled or failed (code {rc})."}

    def get_status(self) -> dict[str, Any]:
        data = self.store.load()
        return {
            "enabled": True,
            "is_admin": is_admin(),
            "helper_service_available": self._is_helper_available(),
            "portable_mode": self._is_portable_mode(),
            "auto_start": data.get("auto_start", False),
            "smart_dns_policy_active": is_smart_name_resolution_disabled(),
        }

    def get_api(self) -> dict[str, Any]:
        return {
            "win_get_settings": self.get_settings,
            "win_save_settings": self.save_settings,
            "win_relaunch_admin": self.relaunch_as_admin,
            "win_install_helper_service": self.install_helper_service,
        }
