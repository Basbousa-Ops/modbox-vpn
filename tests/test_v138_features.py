"""Unit tests for ModBox VPN v1.3.8 Milestone C modules."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from app import ApiBridge
from core.config_builder import build_singbox_config
from core.registry import AppContext, ModuleRegistry
from core.singbox_runner import SingboxRunner
from modules.backup_restore import BackupRestoreModule, validate_backup_envelope
from modules.configs import parse_share_uri
from modules.ip_quality import IpQualityModule, _parse_ipapi, _parse_iplocate
from modules.presets_client import PresetsClientModule
from modules.split_tunnel import SplitTunnelModule


class _DummyRunner:
    def __init__(self, running: bool = False):
        self.is_running = running
        self.disconnect_calls = 0

    def disconnect(self):
        self.is_running = False
        self.disconnect_calls += 1
        return {"ok": True}


class _DummyBridge:
    def __init__(self, runner: _DummyRunner):
        self.runner = runner
        self.connect_calls = 0
        self.disconnect_calls = 0

    def connect(self):
        self.runner.is_running = True
        self.connect_calls += 1
        return {"ok": True}

    def disconnect(self):
        self.runner.is_running = False
        self.disconnect_calls += 1
        return {"ok": True}


def _make_ctx(tmp_path: Path, running: bool = False) -> tuple[AppContext, _DummyRunner, _DummyBridge]:
    runner = _DummyRunner(running=running)
    ctx = AppContext(tmp_path, runner=runner, data_dir=tmp_path / "data", features_path=tmp_path / "features.json")
    bridge = _DummyBridge(runner)
    ctx.api_bridge = bridge
    reg = ModuleRegistry(ctx)
    ctx.registry = reg
    return ctx, runner, bridge


def test_ip_quality_parsers_and_check(tmp_path: Path):
    parsed = _parse_ipapi({
        "ip": "207.244.199.55",
        "location": {"country": "Germany", "country_code": "DE"},
        "asn": {"asn": 212238, "org": "Datacamp Limited"},
        "is_datacenter": True,
    })
    assert parsed["ip"] == "207.244.199.55"
    assert parsed["country_code"] == "DE"
    assert parsed["asn"] == "AS212238"
    assert parsed["ip_type"] == "datacenter"
    assert parsed["risk_level"] in ("low", "medium", "high")

    loc = _parse_iplocate({
        "ip": "1.2.3.4",
        "country": "United States",
        "country_code": "US",
        "asn": {"asn": "15169", "name": "Google LLC", "type": "isp"},
        "privacy": {"is_hosting": False},
    })
    assert loc["asn"] == "AS15169"
    assert loc["ip_type"] == "residential"
    assert loc["source"] == "iplocate.io"

    ctx, _, _ = _make_ctx(tmp_path, running=True)
    mod = IpQualityModule(ctx, {"id": "ip_quality", "name": "IP Quality"})

    def fake_get(url, opener, timeout=6.0, headers=None):
        if "ipapi.is" in url:
            return 200, json.dumps({"ip": "207.244.199.55", "location": {"country": "Germany", "country_code": "DE"}, "asn": {"asn": 212238, "org": "Datacamp"}, "is_datacenter": True}), {}
        if "google.com" in url:
            return 200, "<html>ok</html>", {}
        if "chatgpt.com" in url:
            return 200, "fl=123\nh=chatgpt.com", {}
        if "netflix.com" in url:
            return 200, "ok", {}
        if "youtube.com" in url:
            return 204, "", {}
        return 404, "", {}

    with patch("modules.ip_quality._http_get", side_effect=fake_get):
        res = mod.check_ip_quality()
    assert res["ok"] is True
    assert res["ip"] == "207.244.199.55"
    assert res["checks"]["google_captcha"] == "clean"
    assert res["checks"]["chatgpt"] == "accessible"
    assert res["checks"]["netflix"] == "full"
    assert res["checks"]["youtube"] == "accessible"


def test_presets_client_toggle_into_split_tunnel(tmp_path: Path):
    ctx, _, _ = _make_ctx(tmp_path)
    split_mod = SplitTunnelModule(ctx, {"id": "split_tunnel", "name": "Split"})
    ctx.registry.modules["split_tunnel"] = split_mod
    mod = PresetsClientModule(ctx, {"id": "presets_client", "name": "Presets"})

    listing = mod.list_presets()
    assert listing["ok"] is True
    assert listing["presets"] == []

    # Simulate a preset added from Hub
    mod.cache_store.save({
        "schema_version": 1,
        "version": 2,
        "updated_at": "2026-12-21T18:56:00Z",
        "presets": [{
            "id": "youtube",
            "name": "YouTube",
            "name_ar": "يوتيوب",
            "icon": "▶️",
            "category": "streaming",
            "default_action": "proxy",
            "windows_processes": [],
            "android_packages": ["com.google.android.youtube"],
            "domains": ["youtube.com", "googlevideo.com"],
            "ip_cidrs": [],
        }],
    })
    listing2 = mod.list_presets()
    assert any(p["id"] == "youtube" for p in listing2["presets"])

    t1 = mod.toggle_preset("youtube", enable=True)
    assert t1["ok"] is True and t1["active"] is True
    split_data = split_mod.get_config()
    assert any(w["value"] == "youtube.com" and w["note"] == "preset:youtube" for w in split_data["websites"])

    t2 = mod.toggle_preset("youtube", enable=False)
    assert t2["ok"] is True and t2["active"] is False
    split_data2 = split_mod.get_config()
    assert not any(w["note"] == "preset:youtube" for w in split_data2["websites"])


def test_backup_restore_roundtrip_and_validation(tmp_path: Path):
    ok, err = validate_backup_envelope({"format": "wrong", "schema_version": 1, "data": {}})
    assert ok is False and err

    ctx, _, _ = _make_ctx(tmp_path)
    mod = BackupRestoreModule(ctx, {"id": "backup_restore", "name": "Backup"})
    ctx.settings_store.update({"engine": {"tun_mtu": 1380}})
    exported = mod.export_backup_json()
    assert exported["ok"] is True
    env = exported["envelope"]
    assert env["format"] == "modbox-vpn-backup"
    assert env["schema_version"] == 1
    assert env["platform"] == "windows"
    assert "wifi_rules" not in env["data"]
    assert "hotkeys" not in env["data"]

    # Modify setting then restore
    ctx.settings_store.update({"engine": {"tun_mtu": 1500}})
    env["data"]["unknown_future_key"] = {"foo": "bar"}
    res = mod.import_backup_json(json.dumps(env))
    assert res["ok"] is True
    assert ctx.settings_store.load()["engine"]["tun_mtu"] == 1380


def test_backup_restore_ignores_legacy_wifi_hotkeys_and_forces_auto_route(tmp_path: Path):
    ctx, _, _ = _make_ctx(tmp_path)
    mod = BackupRestoreModule(ctx, {"id": "backup_restore", "name": "Backup"})
    legacy_env = {
        "format": "modbox-vpn-backup",
        "schema_version": 1,
        "platform": "windows",
        "app_version": "1.3.9",
        "data": {
            "wifi_rules": {"enabled": True, "bypass_ssids": ["Home_5G"]},
            "hotkeys": {"enabled": True, "toggle_vpn": "Ctrl+Shift+M"},
            "settings": {
                "wifi_bypass": {"enabled": True, "bypass_ssids": ["Office"]},
                "hotkeys": {"toggle_tun": "Ctrl+Shift+T"},
                "engine": {
                    "tun_mtu": 1360,
                    "tun_auto_route": False,
                    "tun_strict_route": False,
                    "allow_insecure_tls": False,
                },
            },
        },
    }
    res = mod.import_backup_json(legacy_env)
    assert res["ok"] is True
    assert "wifi_rules" not in res["restored"]
    assert "hotkeys" not in res["restored"]
    # Input dict must not be mutated in-place
    assert legacy_env["data"]["settings"]["engine"]["tun_auto_route"] is False
    loaded = ctx.settings_store.load()
    assert loaded["engine"]["tun_mtu"] == 1360
    assert loaded["engine"]["tun_auto_route"] is True
    assert loaded["settings_migration_v1310"] is True


def test_app_context_merge_bundled_features_prunes_removed_modules(tmp_path: Path):
    install_dir = tmp_path / "install"
    user_dir = tmp_path / "user"
    install_dir.mkdir()
    user_dir.mkdir()

    bundled = {
        "app_name": "ModBox VPN",
        "version": "1.3.10",
        "modules": [
            {"id": "configs", "enabled": True, "module_path": "modules.configs", "class_name": "ConfigsModule"},
            {"id": "ip_quality", "enabled": True, "module_path": "modules.ip_quality", "class_name": "IpQualityModule"},
        ],
    }
    existing_user = {
        "app_name": "ModBox VPN",
        "version": "1.3.9",
        "modules": [
            {"id": "configs", "enabled": False, "module_path": "modules.configs", "class_name": "ConfigsModule"},
            {"id": "wifi_monitor", "enabled": True, "module_path": "modules.wifi_monitor", "class_name": "WifiMonitorModule"},
            {"id": "hotkeys", "enabled": True, "module_path": "modules.hotkeys", "class_name": "HotkeysModule"},
        ],
    }
    (install_dir / "features.json").write_text(json.dumps(bundled), encoding="utf-8")
    user_features = user_dir / "features.json"
    user_features.write_text(json.dumps(existing_user), encoding="utf-8")

    AppContext(install_dir, data_dir=user_dir / "data", features_path=user_features)
    merged = json.loads(user_features.read_text(encoding="utf-8"))
    by_id = {m["id"]: m for m in merged["modules"]}
    assert "wifi_monitor" not in by_id
    assert "hotkeys" not in by_id
    assert set(by_id) == {"configs", "ip_quality"}
    assert by_id["configs"]["enabled"] is False
    assert merged["version"] == "1.3.10"


@pytest.mark.parametrize(
    "corrupt_settings",
    [
        {"engine": "bad", "ui": ["bad"]},
        {"engine": None, "ui": "bad"},
        {"engine": ["bad"], "ui": None},
        {"engine": 123, "ui": {"language": "ar"}},
        {"engine": {"tun_mtu": 1350, "tun_auto_route": False}, "ui": ["bad"]},
    ],
)
def test_backup_restore_drops_corrupted_non_dict_settings(tmp_path: Path, corrupt_settings: dict):
    ctx, runner, _ = _make_ctx(tmp_path)
    ctx.settings_store.update({
        "engine": {"tun_mtu": 1410, "tun_strict_route": False},
        "ui": {"language": "en", "theme": "obsidian-gold"},
    })
    mod = BackupRestoreModule(ctx, {"id": "backup_restore", "name": "Backup"})
    env = {
        "format": "modbox-vpn-backup",
        "schema_version": 1,
        "platform": "windows",
        "app_version": "1.3.10",
        "data": {"settings": corrupt_settings},
    }

    res = mod.import_backup_json(json.dumps(env))
    assert res["ok"] is True
    assert "settings" in res["restored"]

    on_disk = json.loads((ctx.data_dir / "settings.json").read_text(encoding="utf-8"))
    assert isinstance(on_disk["engine"], dict)
    assert isinstance(on_disk["ui"], dict)
    assert on_disk["settings_migration_v1310"] is True

    if not isinstance(corrupt_settings.get("engine"), dict):
        assert on_disk["engine"]["tun_mtu"] == 1410
        assert on_disk["engine"]["tun_strict_route"] is False
    else:
        assert on_disk["engine"]["tun_mtu"] == 1350
        assert on_disk["engine"]["tun_auto_route"] is True

    if not isinstance(corrupt_settings.get("ui"), dict):
        assert on_disk["ui"]["language"] == "en"
        assert on_disk["ui"]["theme"] == "obsidian-gold"
    else:
        assert on_disk["ui"]["language"] == "ar"

    api = ApiBridge(ctx, runner, ctx.registry, lambda: None)
    loaded = api.get_settings()
    assert isinstance(loaded["engine"], dict)
    assert isinstance(loaded["ui"], dict)
    assert loaded["settings_migration_v1310"] is True
    assert api.get_language()["preference"] in ("auto", "en", "ar")

    profile = parse_share_uri(
        "vless://11111111-2222-3333-4444-555555555555@example.com:10410"
        "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=ea.com"
        "&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1a2b3c&type=tcp#TestNode"
    )
    cfg = build_singbox_config(profile=profile, engine=loaded["engine"], resolved_server_ips=["203.0.113.10"])
    assert cfg["inbounds"][0]["type"] == "tun"
    assert cfg["inbounds"][0]["auto_route"] is True


@pytest.mark.parametrize("bad_tun_mtu", ["bad", True])
def test_backup_restore_sanitizes_malformed_nested_subkeys(tmp_path: Path, bad_tun_mtu):
    ctx, _, _ = _make_ctx(tmp_path)
    ctx.settings_store.update({
        "engine": {
            "core_path": "",
            "dns_strategy": "prefer_ipv4",
            "tun_mtu": 1410,
            "mixed_port": 12082,
            "clash_api_port": 19091,
            "dns_cache_capacity": 1024,
            "tun_enabled": True,
            "tun_strict_route": True,
            "log_level": "info",
        },
        "ui": {
            "theme": "obsidian-gold",
            "language": "en",
            "accent": "#e5b84b",
        },
    })
    mod = BackupRestoreModule(ctx, {"id": "backup_restore", "name": "Backup"})
    env = {
        "format": "modbox-vpn-backup",
        "schema_version": 1,
        "platform": "windows",
        "app_version": "1.3.10",
        "data": {
            "settings": {
                "engine": {
                    "core_path": 123,
                    "dns_strategy": ["ipv4_only"],
                    "tun_mtu": bad_tun_mtu,
                    "mixed_port": None,
                    "clash_api_port": {"p": 1},
                    "dns_cache_capacity": "bad",
                    "tun_enabled": "yes",
                    "tun_auto_route": "bad",
                    "tun_strict_route": False,
                    "log_level": "debug",
                },
                "ui": {
                    "theme": 999,
                    "language": ["en"],
                    "accent": "#ffffff",
                },
            }
        },
    }

    res = mod.import_backup_json(env)
    assert res["ok"] is True
    assert "settings" in res["restored"]
    # Input envelope must not be mutated in-place
    assert env["data"]["settings"]["engine"]["core_path"] == 123
    assert env["data"]["settings"]["engine"]["tun_auto_route"] == "bad"

    loaded = ctx.settings_store.load()
    eng = loaded["engine"]
    ui = loaded["ui"]

    # Malformed subkeys dropped -> existing/default types preserved
    assert isinstance(eng["core_path"], str) and eng["core_path"] == ""
    assert isinstance(eng["dns_strategy"], str) and eng["dns_strategy"] == "prefer_ipv4"
    assert type(eng["tun_mtu"]) is int and eng["tun_mtu"] == 1410
    assert type(eng["mixed_port"]) is int and eng["mixed_port"] == 12082
    assert type(eng["clash_api_port"]) is int and eng["clash_api_port"] == 19091
    assert type(eng["dns_cache_capacity"]) is int and eng["dns_cache_capacity"] == 1024
    assert isinstance(eng["tun_enabled"], bool) and eng["tun_enabled"] is True
    assert isinstance(ui["theme"], str) and ui["theme"] == "obsidian-gold"
    assert isinstance(ui["language"], str) and ui["language"] == "en"

    # Valid subkeys preserved + forced v1.3.10 invariants
    assert eng["tun_strict_route"] is False
    assert eng["log_level"] == "debug"
    assert ui["accent"] == "#ffffff"
    assert eng["tun_auto_route"] is True
    assert loaded["settings_migration_v1310"] is True

    # Downstream consumers remain crash-free
    runner = SingboxRunner(ctx)
    ctx.runner = runner
    core_ver = runner.get_core_version()
    assert isinstance(core_ver, str) and core_ver != ""

    api = ApiBridge(ctx, runner, ctx.registry, lambda: None)
    profile = parse_share_uri(
        "vless://11111111-2222-3333-4444-555555555555@example.com:10410"
        "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=ea.com"
        "&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1a2b3c&type=tcp#TestNode"
    )
    preview_cfg = api._build_preview_config(
        profile,
        clash_secret="***PREVIEW***",
        resolved_server_ips=["203.0.113.10"],
    )
    direct_cfg = build_singbox_config(
        profile=profile,
        engine=loaded["engine"],
        resolved_server_ips=["203.0.113.10"],
    )
    for cfg in (preview_cfg, direct_cfg):
        assert cfg["inbounds"][0]["type"] == "tun"
        assert cfg["inbounds"][0]["mtu"] == 1410
        assert cfg["inbounds"][0]["auto_route"] is True
        assert cfg["inbounds"][0]["strict_route"] is False
        assert cfg["log"]["level"] == "debug"
