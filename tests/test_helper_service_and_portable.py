"""Tests for Milestone B: Hardened Helper Service, Portable Mode, Protocol Sniffer, and Packaging."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

import app as app_mod
from core.config_builder import build_singbox_config
from core.helper_service import (
    ALLOWED_COMMANDS,
    HELPER_VERSION,
    MAX_IPC_LINE_BYTES,
    PIPE_NAME,
    HelperCoreManager,
    _is_trusted_caller_exe,
    _is_valid_caller_sid,
    materialize_config_atomic,
    verify_singbox_binary,
)
from core.registry import DEFAULT_ENGINE_SETTINGS

ROOT = Path(__file__).resolve().parent.parent


def _sample_profile() -> dict:
    return {
        "id": "p-test",
        "name": "Test VLESS",
        "protocol": "vless",
        "server": "1.2.3.4",
        "port": 443,
        "outbound": {
            "type": "vless",
            "tag": "proxy-out",
            "server": "1.2.3.4",
            "server_port": 443,
            "uuid": "00000000-0000-0000-0000-000000000001",
        },
    }


def test_portable_mode_resolution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_exe = tmp_path / "ModBoxVPN.exe"
    fake_exe.write_bytes(b"MZ")
    monkeypatch.setattr(app_mod, "IS_FROZEN", True)
    monkeypatch.setattr(app_mod.sys, "executable", str(fake_exe))

    # Without portable.txt -> %LOCALAPPDATA%\ModBox VPN
    base, data_dir, feat_path = app_mod._resolve_runtime_paths()
    assert base == tmp_path.resolve()
    assert data_dir != tmp_path.resolve() / "data"
    assert not app_mod.is_portable_mode(tmp_path)

    # With portable.txt -> base/data and base/features.json
    (tmp_path / "portable.txt").write_text("portable", encoding="utf-8")
    base_p, data_p, feat_p = app_mod._resolve_runtime_paths()
    assert base_p == tmp_path.resolve()
    assert data_p == tmp_path.resolve() / "data"
    assert feat_p == tmp_path.resolve() / "features.json"
    assert app_mod.is_portable_mode(tmp_path)


def test_protocol_sniffer_configurable_and_no_fakeip() -> None:
    assert DEFAULT_ENGINE_SETTINGS["protocol_sniffer"] is True
    assert DEFAULT_ENGINE_SETTINGS["sniff_override_destination"] is False

    # Default: sniff enabled, override_destination omitted
    cfg_default = build_singbox_config(_sample_profile(), dict(DEFAULT_ENGINE_SETTINGS))
    assert "fakeip" not in cfg_default.get("dns", {})
    sniff_rules = [r for r in cfg_default["route"]["rules"] if r.get("action") == "sniff"]
    assert sniff_rules == [{"action": "sniff"}]

    # Override destination enabled
    eng_override = dict(DEFAULT_ENGINE_SETTINGS, protocol_sniffer=True, sniff_override_destination=True)
    cfg_override = build_singbox_config(_sample_profile(), eng_override)
    assert "fakeip" not in cfg_override.get("dns", {})
    sniff_rules_ov = [r for r in cfg_override["route"]["rules"] if r.get("action") == "sniff"]
    assert sniff_rules_ov == [{"action": "sniff", "override_destination": True}]

    # Sniffer disabled
    eng_off = dict(DEFAULT_ENGINE_SETTINGS, protocol_sniffer=False, sniff_override_destination=True)
    cfg_off = build_singbox_config(_sample_profile(), eng_off)
    assert "fakeip" not in cfg_off.get("dns", {})
    assert not [r for r in cfg_off["route"]["rules"] if r.get("action") == "sniff"]


def test_helper_verify_singbox_binary(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    sb = bin_dir / "sing-box.exe"
    payload = b"fake-sing-box-binary-v1.14.11"
    sb.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()

    # Missing sha256 file -> rejected
    ok, msg, _ = verify_singbox_binary(tmp_path)
    assert not ok and "Missing pinned hash" in msg

    # Mismatched sha256 -> rejected
    (bin_dir / "sing-box.sha256").write_text("0" * 64 + "  sing-box.exe", encoding="utf-8")
    ok, msg, _ = verify_singbox_binary(tmp_path)
    assert not ok and "mismatch" in msg.lower()

    # Matching sha256 -> accepted
    (bin_dir / "sing-box.sha256").write_text(f"{digest}  sing-box.exe", encoding="utf-8")
    ok, msg, resolved = verify_singbox_binary(tmp_path)
    assert ok and resolved == sb.resolve()

    # Path outside install dir -> rejected
    outside = tmp_path.parent / "evil.exe"
    ok, msg, _ = verify_singbox_binary(tmp_path, core_path=outside)
    assert not ok and "Untrusted" in msg


def test_helper_atomic_config_and_limits(tmp_path: Path) -> None:
    cfg_path = materialize_config_atomic({"log": {"level": "info"}}, runtime_dir=tmp_path)
    assert cfg_path == tmp_path / "config.json"
    assert json.loads(cfg_path.read_text(encoding="utf-8"))["log"]["level"] == "info"

    with pytest.raises(ValueError):
        materialize_config_atomic(["not", "a", "dict"], runtime_dir=tmp_path)  # type: ignore[arg-type]

    huge = {"pad": "x" * (MAX_IPC_LINE_BYTES + 100)}
    with pytest.raises(ValueError):
        materialize_config_atomic(huge, runtime_dir=tmp_path)


def test_helper_command_allowlist_and_sid_exe_checks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert PIPE_NAME == r"\\.\pipe\ModBoxVPN_Helper_v1"
    assert ALLOWED_COMMANDS == {"ping", "start_core", "stop_core", "status", "apply_kill_switch", "repair_network"}

    mgr = HelperCoreManager(tmp_path, runtime_dir=tmp_path / "rt")
    ping = mgr.handle_request({"cmd": "ping"}, caller_pid=1234)
    assert ping == {"ok": True, "version": HELPER_VERSION, "elevated": True}

    bad = mgr.handle_request({"cmd": "exec_shell"}, caller_pid=1234)
    assert not bad["ok"]

    # SID checks
    assert _is_valid_caller_sid("S-1-5-21-3623811015-3361044348-30300820-1013")
    assert _is_valid_caller_sid("S-1-5-18")
    assert not _is_valid_caller_sid("S-1-5-7")   # Anonymous
    assert not _is_valid_caller_sid("S-1-5-2")   # Network
    assert not _is_valid_caller_sid("")

    # Exe checks
    trusted_exe = tmp_path / "ModBoxVPN.exe"
    trusted_exe.write_bytes(b"MZ")
    assert _is_trusted_caller_exe(str(trusted_exe), tmp_path)
    assert not _is_trusted_caller_exe(r"C:\Windows\System32\cmd.exe", tmp_path)

    monkeypatch.delenv("MODBOX_HELPER_DEV", raising=False)
    assert not _is_trusted_caller_exe(r"C:\Python312\python.exe", tmp_path)
    monkeypatch.setenv("MODBOX_HELPER_DEV", "1")
    assert _is_trusted_caller_exe(r"C:\Python312\python.exe", tmp_path)


def test_packaging_and_module_registry_contracts() -> None:
    manifest = json.loads((ROOT / "features.json").read_text(encoding="utf-8"))
    assert manifest["version"] == "1.3.13"
    mods = {m["id"]: m for m in manifest["modules"]}
    expected_c_mods = {
        "ip_quality": ("modules.ip_quality", "IpQualityModule"),
        "presets_client": ("modules.presets_client", "PresetsClientModule"),
        "backup_restore": ("modules.backup_restore", "BackupRestoreModule"),
    }
    for mod_id, (mpath, cname) in expected_c_mods.items():
        assert mod_id in mods
        assert mods[mod_id]["module_path"] == mpath
        assert mods[mod_id]["class_name"] == cname
        assert mods[mod_id]["tab_id"] is None

    # Removed v1.3.10 modules must not exist on disk or in manifests/packaging
    assert not (ROOT / "modules" / "wifi_monitor.py").exists()
    assert not (ROOT / "modules" / "hotkeys.py").exists()
    assert "wifi_monitor" not in mods
    assert "hotkeys" not in mods

    spec_txt = (ROOT / "installer" / "modbox.spec").read_text(encoding="utf-8")
    assert "uac_admin=False" in spec_txt
    assert '"core.helper_service"' in spec_txt
    assert '"modules.wifi_monitor"' not in spec_txt
    assert '"modules.hotkeys"' not in spec_txt
    for mpath, _ in expected_c_mods.values():
        assert f'"{mpath}"' in spec_txt

    iss_txt = (ROOT / "installer" / "modbox_setup.iss").read_text(encoding="utf-8")
    assert '#define MyAppVersion "1.3.13"' in iss_txt
    assert "ModBoxVPNHelper" in iss_txt
    assert "sing-box.sha256" in iss_txt

    ver_txt = (ROOT / "installer" / "version_info.txt").read_text(encoding="utf-8")
    assert "1.3.13.0" in ver_txt
    assert "u'1.3.13'" in ver_txt
