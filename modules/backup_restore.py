"""Full Backup & Restore module (.json / .modbox) with cross-platform schema validation."""

from __future__ import annotations

import copy
import datetime
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from core.registry import DEFAULT_ENGINE_SETTINGS, DEFAULT_SETTINGS, DEFAULT_UI_SETTINGS
from modules.base import BaseModule


BACKUP_FORMAT = "modbox-vpn-backup"
BACKUP_SCHEMA_VERSION = 1


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.stem + "_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp:
            json.dump(data, tmp, indent=2, ensure_ascii=False)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _read_json_safe(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def validate_backup_envelope(payload: Any) -> tuple[bool, str | None]:
    if not isinstance(payload, dict):
        return False, "Backup must be a JSON object."
    if payload.get("format") != BACKUP_FORMAT:
        return False, f"Unsupported backup format: expected '{BACKUP_FORMAT}'."
    sv = payload.get("schema_version")
    if not isinstance(sv, int) or sv < 1 or sv > BACKUP_SCHEMA_VERSION:
        return False, f"Unsupported or missing schema_version: {sv!r}."
    if not isinstance(payload.get("data"), dict):
        return False, "Backup 'data' section must be a JSON object."
    return True, None


class BackupRestoreModule(BaseModule):
    """1-click export/import of ModBox VPN settings, profiles, and split tunnel rules."""

    module_id = "backup_restore"
    display_name = "Backup & Restore"

    def build_backup_envelope(self) -> dict[str, Any]:
        data_dir = self.ctx.data_dir
        manifest = self.ctx.registry.get_manifest() if self.ctx.registry else {}
        app_version = str(manifest.get("version") or "1.3.12")

        profiles_doc = _read_json_safe(data_dir / "profiles.json", {})
        profiles = profiles_doc.get("profiles", []) if isinstance(profiles_doc, dict) else []
        subscriptions = profiles_doc.get("subscriptions", []) if isinstance(profiles_doc, dict) else []

        split_tunnel = _read_json_safe(data_dir / "split_tunnel.json", {})
        settings = self.ctx.settings_store.load()
        kill_switch = _read_json_safe(data_dir / "kill_switch.json", {})
        limiter = _read_json_safe(data_dir / "bandwidth_limiter.json", {})
        lan_proxy = _read_json_safe(data_dir / "lan_proxy.json", {})
        windows = _read_json_safe(data_dir / "windows_integration.json", {})

        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "format": BACKUP_FORMAT,
            "schema_version": BACKUP_SCHEMA_VERSION,
            "platform": "windows",
            "app_version": app_version,
            "exported_at": now_iso,
            "data": {
                "profiles": profiles if isinstance(profiles, list) else [],
                "subscriptions": subscriptions if isinstance(subscriptions, list) else [],
                "split_tunnel": split_tunnel if isinstance(split_tunnel, dict) else {},
                "settings": settings if isinstance(settings, dict) else {},
                "kill_switch": kill_switch if isinstance(kill_switch, dict) else {},
                "limiter": limiter if isinstance(limiter, dict) else {},
                "lan_proxy": lan_proxy if isinstance(lan_proxy, dict) else {},
                "windows": windows if isinstance(windows, dict) else {},
            },
        }

    def export_backup_json(self) -> dict[str, Any]:
        envelope = self.build_backup_envelope()
        return {
            "ok": True,
            "envelope": envelope,
            "json": json.dumps(envelope, indent=2, ensure_ascii=False),
        }

    def import_backup_json(self, raw_json: str | dict[str, Any]) -> dict[str, Any]:
        if isinstance(raw_json, str):
            try:
                payload = json.loads(raw_json)
            except json.JSONDecodeError as exc:
                return {"ok": False, "error": f"Malformed JSON: {exc}"}
        elif isinstance(raw_json, dict):
            payload = raw_json
        else:
            return {"ok": False, "error": "Backup input must be a JSON string or object."}

        valid, err = validate_backup_envelope(payload)
        if not valid:
            return {"ok": False, "error": err}

        data = payload["data"]
        data_dir = self.ctx.data_dir
        restored: list[str] = []

        # Profiles & Subscriptions
        if isinstance(data.get("profiles"), list) or isinstance(data.get("subscriptions"), list):
            existing_prof = _read_json_safe(data_dir / "profiles.json", {"profiles": [], "subscriptions": [], "selected_id": None})
            if not isinstance(existing_prof, dict):
                existing_prof = {"profiles": [], "subscriptions": [], "selected_id": None}
            if isinstance(data.get("profiles"), list):
                existing_prof["profiles"] = data["profiles"]
                if existing_prof["profiles"] and not existing_prof.get("selected_id"):
                    existing_prof["selected_id"] = existing_prof["profiles"][0].get("id")
                restored.append("profiles")
            if isinstance(data.get("subscriptions"), list):
                existing_prof["subscriptions"] = data["subscriptions"]
                restored.append("subscriptions")
            _atomic_write_json(data_dir / "profiles.json", existing_prof)
            cfg_mod = self.ctx.get_module("configs")
            if cfg_mod and hasattr(cfg_mod, "store"):
                cfg_mod.store.invalidate_cache()

        # Settings
        if isinstance(data.get("settings"), dict) and data["settings"]:
            settings_patch = copy.deepcopy(data["settings"])
            for key, default_val in DEFAULT_SETTINGS.items():
                if isinstance(default_val, dict) and key in settings_patch and not isinstance(settings_patch[key], dict):
                    settings_patch.pop(key)
            for section_key, defaults_dict in (
                ("engine", DEFAULT_ENGINE_SETTINGS),
                ("ui", DEFAULT_UI_SETTINGS),
            ):
                subdict = settings_patch.get(section_key)
                if isinstance(subdict, dict):
                    for subkey, default_subval in defaults_dict.items():
                        if subkey in subdict:
                            val = subdict[subkey]
                            if isinstance(default_subval, bool):
                                if not isinstance(val, bool):
                                    subdict.pop(subkey)
                            elif isinstance(default_subval, int):
                                if not (isinstance(val, int) and not isinstance(val, bool)):
                                    subdict.pop(subkey)
                            elif isinstance(default_subval, str):
                                if not isinstance(val, str):
                                    subdict.pop(subkey)
                            elif isinstance(default_subval, list):
                                if not isinstance(val, list):
                                    subdict.pop(subkey)
                            elif isinstance(default_subval, dict):
                                if not isinstance(val, dict):
                                    subdict.pop(subkey)
            if isinstance(settings_patch.get("engine"), dict):
                settings_patch["engine"]["tun_auto_route"] = True
            settings_patch["settings_migration_v1310"] = True
            self.ctx.settings_store.update(settings_patch)
            restored.append("settings")

        # Module-specific stores (unknown keys in data are ignored gracefully)
        store_map = [
            ("split_tunnel", "split_tunnel.json", "split_tunnel"),
            ("kill_switch", "kill_switch.json", "kill_switch"),
            ("limiter", "bandwidth_limiter.json", "bandwidth_limiter"),
            ("lan_proxy", "lan_proxy.json", "lan_proxy"),
            ("windows", "windows_integration.json", "windows_integration"),
        ]
        for key, filename, mod_id in store_map:
            val = data.get(key)
            if isinstance(val, dict) and val:
                _atomic_write_json(data_dir / filename, val)
                mod = self.ctx.get_module(mod_id)
                if mod and hasattr(mod, "store"):
                    mod.store.invalidate_cache()
                restored.append(key)

        self.ctx.emit_log("SYSTEM", f"Restored ModBox VPN backup ({', '.join(restored) or 'empty'}).")
        return {"ok": True, "restored": restored, "source_platform": payload.get("platform", "unknown")}

    def export_backup_file(self, target_path: str | None = None) -> dict[str, Any]:
        envelope = self.build_backup_envelope()
        path_str = target_path
        if not path_str and self.ctx.window is not None:
            try:
                import webview

                ts = datetime.datetime.now().strftime("%Y%m%d-%H%M")
                res = self.ctx.window.create_file_dialog(
                    webview.SAVE_DIALOG,
                    save_filename=f"modbox-vpn-backup-{ts}.modbox",
                    file_types=("ModBox Backup (*.modbox;*.json)", "All files (*.*)"),
                )
                if res:
                    path_str = res[0] if isinstance(res, (list, tuple)) else str(res)
            except Exception as exc:
                return {"ok": False, "error": f"File dialog error: {exc}"}
        if not path_str:
            return {"ok": False, "cancelled": True, "error": "Export cancelled."}
        try:
            out_path = Path(path_str)
            _atomic_write_json(out_path, envelope)
            return {"ok": True, "path": str(out_path)}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def import_backup_file(self, source_path: str | None = None) -> dict[str, Any]:
        path_str = source_path
        if not path_str and self.ctx.window is not None:
            try:
                import webview

                res = self.ctx.window.create_file_dialog(
                    webview.OPEN_DIALOG,
                    allow_multiple=False,
                    file_types=("ModBox Backup (*.modbox;*.json)", "All files (*.*)"),
                )
                if res:
                    path_str = res[0] if isinstance(res, (list, tuple)) else str(res)
            except Exception as exc:
                return {"ok": False, "error": f"File dialog error: {exc}"}
        if not path_str:
            return {"ok": False, "cancelled": True, "error": "Import cancelled."}
        try:
            raw = Path(path_str).read_text(encoding="utf-8")
        except Exception as exc:
            return {"ok": False, "error": f"Could not read file: {exc}"}
        return self.import_backup_json(raw)

    def get_api(self) -> dict[str, Any]:
        return {
            "backup_export": self.export_backup_json,
            "backup_import": self.import_backup_json,
            "backup_export_file": self.export_backup_file,
            "backup_import_file": self.import_backup_file,
        }
