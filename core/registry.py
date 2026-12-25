"""Modular feature registry: loads/unloads modules strictly from features.json."""

from __future__ import annotations

import copy
import importlib
import json
import shutil
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from core.storage import JsonStore
from modules.base import BaseModule

if TYPE_CHECKING:
    from core.singbox_runner import SingboxRunner


DEFAULT_ENGINE_SETTINGS: dict[str, Any] = {
    "core_path": "",  # Empty = auto-detect bin/sing-box.exe
    "tun_enabled": True,
    "tun_interface_name": "ModBoxVPN",
    "tun_address": "172.19.0.1/30",
    "tun_ipv6_address": "fdfe:dcba:9876::1/126",
    "tun_stack": "mixed",
    "tun_mtu": 1400,
    "tun_auto_route": True,
    "tun_strict_route": True,
    "tun_endpoint_independent_nat": True,
    "block_quic_udp443": True,
    "block_ipv6": True,
    "dns_strategy": "ipv4_only",
    "remote_dns": "https://1.1.1.1/dns-query",
    "direct_dns": "auto",
    "dns_cache_capacity": 2048,
    "mixed_port": 12081,
    "clash_api_port": 19090,
    "log_level": "info",
    "bypass_lan": True,
    "allow_insecure_tls": True,
    "utls_fingerprint_override": "",  # Empty = keep profile fingerprint (e.g. edge, firefox, safari, ios, chrome)
    "warp_prefer_ipv6": True,
    "gaming_udp_fastpath": "off",
    "clean_leak_guard": True,
    "vless_reality_xudp": True,
    "protocol_sniffer": True,
    "sniff_override_destination": False,
    "reality_failover_enabled": False,
}

DEFAULT_UI_SETTINGS: dict[str, Any] = {
    "theme": "obsidian-gold",
    "accent": "#e5b84b",
    "language": "auto",
}

DEFAULT_SETTINGS: dict[str, Any] = {
    "engine": DEFAULT_ENGINE_SETTINGS,
    "ui": DEFAULT_UI_SETTINGS,
    "settings_migration_v1310": False,
}


REMOVED_BUILTIN_MODULES = frozenset({"wifi_monitor", "hotkeys"})


def migrate_settings_v1310(settings_store: JsonStore) -> None:
    """Apply one-time v1.3.10 defaults without overwriting subsequent user changes."""
    data = settings_store.load()
    if not isinstance(data, dict):
        data = copy.deepcopy(DEFAULT_SETTINGS)
    if data.get("settings_migration_v1310"):
        return
    if not isinstance(data.get("engine"), dict):
        data["engine"] = copy.deepcopy(DEFAULT_ENGINE_SETTINGS)
    data["engine"]["tun_auto_route"] = True
    data["engine"]["tun_strict_route"] = True
    data["engine"]["allow_insecure_tls"] = True
    data["settings_migration_v1310"] = True
    settings_store.save(data)


class AppContext:
    """Shared dependency container passed to every loaded module."""

    # Prevent pywebview's recursive js_api introspection from ever walking into
    # AppContext (which holds the live WinForms/WebView2 `window` reference).
    _serializable = False

    def __init__(
        self,
        base_dir: Path,
        runner: "SingboxRunner | None" = None,
        *,
        data_dir: Path | None = None,
        features_path: Path | None = None,
    ):
        self.base_dir = Path(base_dir)
        self.data_dir = Path(data_dir) if data_dir is not None else (self.base_dir / "data")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.features_path = Path(features_path) if features_path is not None else (self.base_dir / "features.json")
        # When installed in Program Files, seed writable user features.json & merge newly bundled modules on upgrade
        bundled_features = self.base_dir / "features.json"
        if bundled_features.exists() and self.features_path != bundled_features:
            if not self.features_path.exists():
                self.features_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(bundled_features, self.features_path)
            else:
                self._merge_bundled_features(bundled_features)
        bundled_rs = self.base_dir / "rule_sets"
        if bundled_rs.is_dir():
            target_rs = self.data_dir / "rule_sets"
            target_rs.mkdir(parents=True, exist_ok=True)
            for srs in bundled_rs.glob("*.srs"):
                if srs.name.lower() == "geosite-category-porn.srs":
                    continue
                dst = target_rs / srs.name
                if not dst.exists():
                    try:
                        shutil.copy2(srs, dst)
                    except OSError:
                        pass
        self.settings_store = JsonStore(self.data_dir / "settings.json", DEFAULT_SETTINGS)
        migrate_settings_v1310(self.settings_store)
        self.runner: "SingboxRunner | None" = runner
        self.registry: "ModuleRegistry | None" = None
        self.window: Any = None
        self._log_listeners: list[Callable[[str, str], None]] = []

    def add_log_listener(self, fn: Callable[[str, str], None]) -> None:
        if fn not in self._log_listeners:
            self._log_listeners.append(fn)

    def emit_log(self, source: str, message: str) -> None:
        for fn in list(self._log_listeners):
            try:
                fn(source, message)
            except Exception:
                pass

    def _merge_bundled_features(self, bundled_features: Path) -> None:
        """Merge newly added modules from bundled features.json into an existing user manifest."""
        try:
            bundled = json.loads(bundled_features.read_text(encoding="utf-8"))
            current = json.loads(self.features_path.read_text(encoding="utf-8"))
            if not isinstance(bundled, dict) or not isinstance(current, dict):
                return
            cur_mods = current.setdefault("modules", [])
            if not isinstance(cur_mods, list):
                return
            changed = False
            pruned_mods = [
                m for m in cur_mods
                if not (isinstance(m, dict) and m.get("id") in REMOVED_BUILTIN_MODULES)
            ]
            if len(pruned_mods) != len(cur_mods):
                cur_mods = pruned_mods
                current["modules"] = cur_mods
                changed = True
            existing_ids = {m.get("id") for m in cur_mods if isinstance(m, dict)}
            for mod in bundled.get("modules", []):
                if isinstance(mod, dict) and mod.get("id") and mod["id"] not in existing_ids:
                    cur_mods.append(mod)
                    existing_ids.add(mod["id"])
                    changed = True
            if bundled.get("version") and bundled.get("version") != current.get("version"):
                current["version"] = bundled["version"]
                changed = True
            if changed:
                self.features_path.write_text(
                    json.dumps(current, indent=2, ensure_ascii=False),
                    encoding="utf-8",
                )
        except Exception:
            pass

    def get_module(self, module_id: str) -> BaseModule | None:
        if not self.registry:
            return None
        return self.registry.modules.get(module_id)


class ModuleRegistry:
    """Loads enabled modules from features.json; disabled or deleted modules never load."""

    _serializable = False

    def __init__(self, ctx: AppContext):
        self.ctx = ctx
        self.ctx.registry = self
        self.features_store = JsonStore(ctx.features_path, {"modules": []})
        self.modules: dict[str, BaseModule] = {}
        self.load_errors: dict[str, str] = {}

    def get_manifest(self) -> dict[str, Any]:
        return self.features_store.load()

    def load_enabled_modules(self) -> dict[str, BaseModule]:
        manifest = self.get_manifest()
        self.modules.clear()
        self.load_errors.clear()

        for entry in manifest.get("modules", []):
            mod_id = entry.get("id")
            if not mod_id:
                continue
            if not entry.get("enabled", True) and not entry.get("core_required", False):
                continue
            try:
                py_mod = importlib.import_module(entry["module_path"])
                cls = getattr(py_mod, entry["class_name"])
                instance: BaseModule = cls(self.ctx, entry)
                self.modules[mod_id] = instance
            except Exception as exc:
                self.load_errors[mod_id] = f"{type(exc).__name__}: {exc}"
                self.ctx.emit_log("SYSTEM", f"Failed to load module '{mod_id}': {exc}")

        return self.modules

    def set_module_enabled(self, module_id: str, enabled: bool) -> dict[str, Any]:
        manifest = self.get_manifest()
        changed = False
        for entry in manifest.get("modules", []):
            if entry.get("id") == module_id:
                if entry.get("core_required") and not enabled:
                    return {"ok": False, "error": f"Module '{module_id}' is required by core."}
                entry["enabled"] = bool(enabled)
                changed = True
                break
        if not changed:
            return {"ok": False, "error": f"Unknown module '{module_id}'."}
        self.features_store.save(manifest)

        # Hot-toggle lifecycle cleanly where possible
        if not enabled and module_id in self.modules:
            try:
                self.modules[module_id].on_shutdown()
            except Exception:
                pass
            del self.modules[module_id]
        elif enabled and module_id not in self.modules:
            for entry in manifest.get("modules", []):
                if entry.get("id") == module_id:
                    try:
                        py_mod = importlib.import_module(entry["module_path"])
                        cls = getattr(py_mod, entry["class_name"])
                        inst: BaseModule = cls(self.ctx, entry)
                        self.modules[module_id] = inst
                        inst.on_start()
                    except Exception as exc:
                        self.load_errors[module_id] = str(exc)
                        return {"ok": False, "error": str(exc)}
        return {"ok": True, "module_id": module_id, "enabled": bool(enabled), "manifest": manifest}

    def start_all(self) -> None:
        for mod in list(self.modules.values()):
            try:
                mod.on_start()
            except Exception as exc:
                self.ctx.emit_log("SYSTEM", f"Module '{mod.module_id}' on_start error: {exc}")

    def shutdown_all(self) -> None:
        for mod in reversed(list(self.modules.values())):
            try:
                mod.on_shutdown()
            except Exception:
                pass

    def dispatch(self, hook_name: str, *args: Any, **kwargs: Any) -> None:
        for mod in list(self.modules.values()):
            fn = getattr(mod, hook_name, None)
            if callable(fn):
                try:
                    fn(*args, **kwargs)
                except Exception as exc:
                    self.ctx.emit_log("SYSTEM", f"Module '{mod.module_id}' {hook_name} error: {exc}")

    def collect_api(self) -> dict[str, Callable[..., Any]]:
        api: dict[str, Callable[..., Any]] = {}
        for mod in self.modules.values():
            for name, fn in mod.get_api().items():
                api[name] = fn
        return api

    def list_modules_status(self) -> list[dict[str, Any]]:
        manifest = self.get_manifest()
        result: list[dict[str, Any]] = []
        for entry in manifest.get("modules", []):
            mod_id = entry["id"]
            loaded = mod_id in self.modules
            item = dict(entry)
            item["loaded"] = loaded
            item["error"] = self.load_errors.get(mod_id)
            if loaded:
                try:
                    item["status"] = self.modules[mod_id].get_status()
                except Exception as exc:
                    item["status"] = {"error": str(exc)}
            else:
                item["status"] = {"enabled": False}
            result.append(item)
        return result
