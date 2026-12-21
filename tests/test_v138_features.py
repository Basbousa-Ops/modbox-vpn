"""Unit tests for ModBox VPN v1.3.8 Milestone C modules."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from core.registry import AppContext, ModuleRegistry
from modules.backup_restore import BackupRestoreModule, validate_backup_envelope
from modules.hotkeys import HotkeysModule, parse_hotkey_combo
from modules.ip_quality import IpQualityModule, _parse_ipapi, _parse_iplocate
from modules.presets_client import PresetsClientModule
from modules.split_tunnel import SplitTunnelModule
from modules.wifi_monitor import WifiMonitorModule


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


def test_wifi_monitor_auto_bypass_and_reconnect(tmp_path: Path):
    ctx, runner, bridge = _make_ctx(tmp_path, running=True)
    mod = WifiMonitorModule(ctx, {"id": "wifi_monitor", "name": "Wi-Fi"})
    mod.save_config({"enabled": True, "bypass_ssids": ["Home_5G"], "auto_reconnect": True})

    r1 = mod.evaluate_ssid("Home_5G")
    assert r1["action"] == "bypassed"
    assert runner.is_running is False
    assert bridge.disconnect_calls == 1

    r2 = mod.evaluate_ssid("Cafe_Public")
    assert r2["action"] == "reconnected"
    assert runner.is_running is True
    assert bridge.connect_calls == 1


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


def test_hotkeys_parser_and_config(tmp_path: Path):
    parsed = parse_hotkey_combo("Ctrl+Shift+M")
    assert parsed is not None
    assert parsed[1] == ord("M")
    assert parse_hotkey_combo("InvalidKeyNameXYZ") is None

    ctx, _, _ = _make_ctx(tmp_path)
    mod = HotkeysModule(ctx, {"id": "hotkeys", "name": "Hotkeys"})
    bad = mod.save_config({"enabled": False, "toggle_vpn": "NotAKey"})
    assert bad["ok"] is False
    good = mod.save_config({"enabled": False, "toggle_vpn": "Ctrl+Shift+M", "toggle_tun": "Ctrl+Shift+T"})
    assert good["ok"] is True
    assert good["toggle_vpn"] == "Ctrl+Shift+M"
    assert good["toggle_tun"] == "Ctrl+Shift+T"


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

    # Modify setting then restore
    ctx.settings_store.update({"engine": {"tun_mtu": 1500}})
    env["data"]["unknown_future_key"] = {"foo": "bar"}
    res = mod.import_backup_json(json.dumps(env))
    assert res["ok"] is True
    assert ctx.settings_store.load()["engine"]["tun_mtu"] == 1380
