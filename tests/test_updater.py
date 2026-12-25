"""Unit tests for the Windows Auto-Updater module (modules/updater.py)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from modules.updater import (
    CREATE_NEW_PROCESS_GROUP,
    CREATE_NO_WINDOW,
    DEFAULT_APP_REPO,
    DEFAULT_APP_UPDATE_URL,
    DEFAULT_UPDATER_DATA,
    DETACHED_PROCESS,
    LEGACY_VPS_UPDATE_HOST,
    UpdaterModule,
    _resolve_powershell_exe,
    is_newer_version,
    parse_semver,
)


def _make_updater(tmp_path: Path, app_version: str = "1.1.0") -> tuple[UpdaterModule, SimpleNamespace]:
    base_dir = tmp_path / "app"
    data_dir = tmp_path / "data"
    base_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    (base_dir / "features.json").write_text(
        json.dumps({"version": app_version}), encoding="utf-8"
    )
    bridge = SimpleNamespace(quit_app=MagicMock())
    ctx = SimpleNamespace(
        base_dir=base_dir,
        data_dir=data_dir,
        runner=None,
        registry=None,
        api_bridge=bridge,
        emit_log=MagicMock(),
    )
    mod = UpdaterModule(ctx, {"id": "updater", "enabled": True})
    return mod, ctx


def _make_release_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_parse_semver_and_comparison():
    assert parse_semver("1.3.0") == (1, 3, 0)
    assert parse_semver("sing-box version 1.14.9") == (1, 14, 9)
    assert parse_semver("invalid") == (0,)
    assert is_newer_version("1.3.0", "1.2.1") is True
    assert is_newer_version("1.3.0", "1.3.0") is False
    assert is_newer_version("1.2.1", "1.3.0") is False
    assert is_newer_version("1.3.0.1", "1.3.0") is True


def test_default_updater_url_uses_github_releases_not_vps():
    assert LEGACY_VPS_UPDATE_HOST not in DEFAULT_APP_UPDATE_URL
    assert LEGACY_VPS_UPDATE_HOST not in DEFAULT_UPDATER_DATA["app_update_url"]
    assert DEFAULT_APP_UPDATE_URL == f"https://github.com/{DEFAULT_APP_REPO}/releases/latest/download/manifest.json"
    assert DEFAULT_APP_UPDATE_URL.startswith("https://github.com/")


def test_legacy_vps_url_auto_migrated_on_load_and_check(tmp_path: Path):
    base_dir = tmp_path / "app"
    data_dir = tmp_path / "data"
    base_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    (base_dir / "features.json").write_text(json.dumps({"version": "1.2.1"}), encoding="utf-8")
    (data_dir / "updater.json").write_text(
        json.dumps(
            {
                "app_update_url": "https://updates.elhadary.cfd/manifest.json",
                "app_repo": "",
                "last_check_summary": {
                    "app": {
                        "update_url": "https://updates.elhadary.cfd/manifest.json",
                        "download_url": "https://updates.elhadary.cfd/files/ModBoxVPN-win64-1.2.1.zip",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    ctx = SimpleNamespace(
        base_dir=base_dir,
        data_dir=data_dir,
        runner=None,
        registry=None,
        api_bridge=SimpleNamespace(quit_app=MagicMock()),
        emit_log=MagicMock(),
    )
    mod = UpdaterModule(ctx, {"id": "updater", "enabled": True})
    state = mod.get_state()
    assert state["settings"]["app_update_url"] == DEFAULT_APP_UPDATE_URL
    assert LEGACY_VPS_UPDATE_HOST not in state["settings"]["app_update_url"]
    assert "app" not in state["last_check_summary"]

    persisted = json.loads((data_dir / "updater.json").read_text(encoding="utf-8"))
    assert persisted["app_update_url"] == DEFAULT_APP_UPDATE_URL

    called_urls: list[str] = []

    def fake_fetch_json(url: str, timeout: float = 15.0):
        called_urls.append(url)
        return {
            "platform": "windows",
            "version": "1.3.0",
            "version_code": 6,
            "filename": "ModBoxVPN-win64-1.3.0.zip",
            "url": f"https://github.com/{DEFAULT_APP_REPO}/releases/download/v1.3.0/ModBoxVPN-win64-1.3.0.zip",
            "sha256": "b" * 64,
        }

    with patch.object(mod, "_fetch_json", side_effect=fake_fetch_json):
        info = mod._check_app_latest(update_url="https://updates.elhadary.cfd/manifest.json")
    assert called_urls == [DEFAULT_APP_UPDATE_URL]
    assert info["latest"] == "1.3.0"
    assert info["update_available"] is True


def test_resolve_powershell_exe():
    ps_exe = _resolve_powershell_exe()
    assert ps_exe.lower().endswith("powershell.exe")
    if os.name == "nt":
        assert Path(ps_exe).exists()


def test_check_app_latest_deterministic_github_manifest(tmp_path: Path):
    mod, _ = _make_updater(tmp_path, app_version="1.2.1")
    manifest = {
        "platform": "windows",
        "version": "1.3.0",
        "version_code": 6,
        "filename": "ModBoxVPN-win64-1.3.0.zip",
        "url": f"https://github.com/{DEFAULT_APP_REPO}/releases/download/v1.3.0/ModBoxVPN-win64-1.3.0.zip",
        "sha256": "a" * 64,
        "installer_url": f"https://github.com/{DEFAULT_APP_REPO}/releases/download/v1.3.0/ModBoxVPN-Setup-1.3.0.exe",
        "installer_sha256": "c" * 64,
        "size": 123456,
        "notes": "Offloaded to GitHub Releases",
    }
    with patch.object(mod, "_fetch_json", return_value=manifest):
        info = mod._check_app_latest(update_url=DEFAULT_APP_UPDATE_URL)

    assert info["configured"] is True
    assert info["source"] == "github_manifest"
    assert info["current"] == "1.2.1"
    assert info["latest"] == "1.3.0"
    assert info["version_code"] == 6
    assert info["update_available"] is True
    assert info["format"] == "zip"
    assert info["sha256"] == "a" * 64
    assert info["installer_sha256"] == "c" * 64
    assert info["asset_name"] == "ModBoxVPN-win64-1.3.0.zip"


def test_check_app_latest_github_api_fallback_with_digest_and_sha256sums(tmp_path: Path):
    mod, _ = _make_updater(tmp_path, app_version="1.2.1")
    zip_sha = "d" * 64
    exe_sha = "e" * 64
    gh_release_with_digest = {
        "tag_name": "v1.3.0",
        "name": "ModBox VPN 1.3.0",
        "html_url": f"https://github.com/{DEFAULT_APP_REPO}/releases/tag/v1.3.0",
        "assets": [
            {
                "name": "ModBoxVPN-win64-1.3.0.zip",
                "browser_download_url": f"https://github.com/{DEFAULT_APP_REPO}/releases/download/v1.3.0/ModBoxVPN-win64-1.3.0.zip",
                "digest": f"sha256:{zip_sha}",
                "size": 222222,
            },
            {
                "name": "ModBoxVPN-Setup-1.3.0.exe",
                "browser_download_url": f"https://github.com/{DEFAULT_APP_REPO}/releases/download/v1.3.0/ModBoxVPN-Setup-1.3.0.exe",
                "digest": f"sha256:{exe_sha}",
                "size": 333333,
            },
        ],
    }

    with patch.object(mod, "_fetch_json", side_effect=[RuntimeError("HTTP 404"), gh_release_with_digest]):
        info = mod._check_app_latest(repo=DEFAULT_APP_REPO, update_url=DEFAULT_APP_UPDATE_URL)

    assert info["configured"] is True
    assert info["source"] == "github_api"
    assert info["latest"] == "1.3.0"
    assert info["update_available"] is True
    assert info["asset_name"] == "ModBoxVPN-win64-1.3.0.zip"
    assert info["sha256"] == zip_sha
    assert info["installer_sha256"] == exe_sha

    # Also verify SHA256SUMS.txt fallback when asset digest is absent
    gh_release_no_digest = {
        "tag_name": "v1.3.0",
        "html_url": f"https://github.com/{DEFAULT_APP_REPO}/releases/tag/v1.3.0",
        "assets": [
            {
                "name": "ModBoxVPN-win64-1.3.0.zip",
                "browser_download_url": f"https://github.com/{DEFAULT_APP_REPO}/releases/download/v1.3.0/ModBoxVPN-win64-1.3.0.zip",
                "size": 222222,
            },
            {
                "name": "SHA256SUMS.txt",
                "browser_download_url": f"https://github.com/{DEFAULT_APP_REPO}/releases/download/v1.3.0/SHA256SUMS.txt",
                "size": 200,
            },
        ],
    }
    sums_txt = f"{zip_sha}  ModBoxVPN-win64-1.3.0.zip\n{exe_sha}  ModBoxVPN-Setup-1.3.0.exe\n".encode("utf-8")
    with patch.object(mod, "_fetch_json", side_effect=[RuntimeError("HTTP 404"), gh_release_no_digest]), \
         patch.object(mod, "_fetch_bytes", return_value=sums_txt):
        info2 = mod._check_app_latest(repo=DEFAULT_APP_REPO, update_url=DEFAULT_APP_UPDATE_URL)

    assert info2["sha256"] == zip_sha


def test_safe_extract_zip_normal_and_unwrap(tmp_path: Path):
    # Single top-level folder should be unwrapped
    zbytes = _make_release_zip(
        {
            "ModBoxVPN/app.py": b"print('hi')",
            "ModBoxVPN/ui/index.html": b"<html></html>",
        }
    )
    root = UpdaterModule._safe_extract_zip(zbytes, tmp_path / "stage1")
    assert (root / "app.py").read_bytes() == b"print('hi')"
    assert (root / "ui" / "index.html").exists()

    # Flat archive without top-level folder
    zbytes_flat = _make_release_zip(
        {
            "app.py": b"v2",
            "features.json": b'{"version":"1.2.0"}',
        }
    )
    root2 = UpdaterModule._safe_extract_zip(zbytes_flat, tmp_path / "stage2")
    assert root2 == tmp_path / "stage2"
    assert (root2 / "app.py").read_bytes() == b"v2"


def test_safe_extract_zip_rejects_zip_slip(tmp_path: Path):
    bad_zip = _make_release_zip({"../evil.txt": b"pwned"})
    with pytest.raises(ValueError, match="Unsafe zip entry path"):
        UpdaterModule._safe_extract_zip(bad_zip, tmp_path / "stage_bad")


@pytest.mark.skipif(os.name != "nt", reason="PowerShell parser & execution test requires Windows")
def test_windows_apply_script_syntax_and_e2e_execution(tmp_path: Path):
    stage_parent = tmp_path / "update_stage"
    stage_root = stage_parent / "v1.2.0"
    target_dir = tmp_path / "target_app"
    stage_root.mkdir(parents=True)
    target_dir.mkdir(parents=True)

    # Existing target files
    (target_dir / "features.json").write_text('{"version": "1.1.0"}', encoding="utf-8")
    (target_dir / "sub").mkdir()
    (target_dir / "sub" / "file.txt").write_text("old", encoding="utf-8")
    # Data directory should be preserved (skipped)
    (target_dir / "data").mkdir()
    (target_dir / "data" / "user.json").write_text('{"keep": true}', encoding="utf-8")

    # Staged update files
    (stage_root / "features.json").write_text('{"version": "1.2.0"}', encoding="utf-8")
    (stage_root / "sub").mkdir()
    (stage_root / "sub" / "file.txt").write_text("new", encoding="utf-8")
    (stage_root / "data").mkdir()
    (stage_root / "data" / "user.json").write_text('{"keep": false}', encoding="utf-8")

    # Diagnostic log in stage_parent must remain intact after script completes
    apply_log = stage_parent / "apply_update.log"
    apply_log.write_text("diag\n", encoding="utf-8")

    startup_log = tmp_path / "startup.log"
    relaunch_marker = tmp_path / "relaunched.txt"
    ps_exe = _resolve_powershell_exe()

    script_text = UpdaterModule._build_windows_apply_script(
        stage_root=stage_root,
        target_dir=target_dir,
        pid=99999999,  # non-existent PID so wait loop exits immediately
        launch_exe=Path(ps_exe),
        launch_args=[
            "-NoProfile",
            "-Command",
            f"Set-Content -Path '{relaunch_marker}' -Value 'ok'",
        ],
        log_path=startup_log,
    )
    script_path = stage_parent / "apply_update.ps1"
    script_path.write_text(script_text, encoding="utf-8")

    # 1. Verify PowerShell syntax via Language.Parser
    parse_cmd = (
        "$err = $null; "
        f"[System.Management.Automation.Language.Parser]::ParseFile('{script_path}', [ref]$null, [ref]$err) | Out-Null; "
        "if ($err.Count -gt 0) { $err | ForEach-Object { Write-Error $_.Message }; exit 1 }"
    )
    chk = subprocess.run(
        [ps_exe, "-NoProfile", "-Command", parse_cmd],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert chk.returncode == 0, f"PowerShell syntax error: {chk.stderr}"

    # 2. Execute script end-to-end
    run = subprocess.run(
        [ps_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script_path)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert run.returncode == 0, f"apply_update.ps1 failed: {run.stderr}"

    # Verify files updated and data/ preserved
    assert json.loads((target_dir / "features.json").read_text(encoding="utf-8"))["version"] == "1.2.0"
    assert (target_dir / "sub" / "file.txt").read_text(encoding="utf-8") == "new"
    assert json.loads((target_dir / "data" / "user.json").read_text(encoding="utf-8"))["keep"] is True
    assert startup_log.exists()
    assert "In-place app update completed successfully" in startup_log.read_text(encoding="utf-8")
    # Stage and backup cleaned up, but apply_update.log preserved
    assert not stage_root.exists()
    assert not (stage_parent / "rollback_backup").exists()
    assert apply_log.exists()


def test_update_app_missing_sha256_refused(tmp_path: Path):
    mod, ctx = _make_updater(tmp_path, app_version="1.2.1")
    manifest_info = {
        "configured": True,
        "source": "github_api",
        "current": "1.2.1",
        "latest": "1.3.0",
        "update_available": True,
        "download_url": f"https://github.com/{DEFAULT_APP_REPO}/releases/download/v1.3.0/ModBoxVPN-win64-1.3.0.zip",
        "asset_name": "ModBoxVPN-win64-1.3.0.zip",
        "format": "zip",
        "sha256": "",
    }
    with patch.object(mod, "_check_app_latest", return_value=manifest_info), \
         patch.object(mod, "_fetch_bytes") as mock_fetch:
        res = mod.update_app()

    assert res["ok"] is False
    assert "missing or invalid SHA-256" in res["error"]
    mock_fetch.assert_not_called()
    ctx.api_bridge.quit_app.assert_not_called()


def test_update_app_sha256_mismatch_aborts(tmp_path: Path):
    mod, ctx = _make_updater(tmp_path, app_version="1.2.1")
    payload = _make_release_zip({"app.py": b"new", "features.json": b'{"version":"1.3.0"}'})
    manifest_info = {
        "configured": True,
        "source": "github_manifest",
        "current": "1.2.1",
        "latest": "1.3.0",
        "update_available": True,
        "download_url": f"https://github.com/{DEFAULT_APP_REPO}/releases/download/v1.3.0/ModBoxVPN-win64-1.3.0.zip",
        "asset_name": "ModBoxVPN-win64-1.3.0.zip",
        "format": "zip",
        "sha256": "0" * 64,
    }
    with patch.object(mod, "_check_app_latest", return_value=manifest_info), \
         patch.object(mod, "_fetch_bytes", return_value=payload):
        res = mod.update_app()

    assert res["ok"] is False
    assert "SHA-256 verification failed" in res["error"]
    ctx.api_bridge.quit_app.assert_not_called()


def test_update_app_popen_flags_stdio_and_liveness(tmp_path: Path):
    mod, ctx = _make_updater(tmp_path, app_version="1.2.1")
    payload = _make_release_zip({"app.py": b"new", "features.json": b'{"version":"1.3.0"}'})
    sha = hashlib.sha256(payload).hexdigest()
    manifest_info = {
        "configured": True,
        "source": "github_manifest",
        "current": "1.2.1",
        "latest": "1.3.0",
        "update_available": True,
        "download_url": f"https://github.com/{DEFAULT_APP_REPO}/releases/download/v1.3.0/ModBoxVPN-win64-1.3.0.zip",
        "asset_name": "ModBoxVPN-win64-1.3.0.zip",
        "format": "zip",
        "sha256": sha,
    }

    fake_proc = MagicMock()
    fake_proc.poll.return_value = None  # still running
    fake_timer = MagicMock()

    with patch.object(mod, "_check_app_latest", return_value=manifest_info), \
         patch.object(mod, "_fetch_bytes", return_value=payload), \
         patch("modules.updater.os.name", "nt"), \
         patch("modules.updater.time.sleep"), \
         patch("modules.updater.subprocess.Popen", return_value=fake_proc) as mock_popen, \
         patch("modules.updater.threading.Timer", return_value=fake_timer) as mock_timer:
        res = mod.update_app()

    assert res["ok"] is True
    assert res["restarting"] is True
    mock_popen.assert_called_once()
    args, kwargs = mock_popen.call_args
    cmd = args[0]
    assert cmd[0].lower().endswith("powershell.exe")
    assert "-File" in cmd
    flags = kwargs["creationflags"]
    assert flags & CREATE_NO_WINDOW
    assert flags & CREATE_NEW_PROCESS_GROUP
    assert not (flags & DETACHED_PROCESS)
    assert kwargs["stdin"] == subprocess.DEVNULL
    assert kwargs["stderr"] == subprocess.STDOUT
    assert kwargs["close_fds"] is False
    assert (ctx.data_dir / "update_stage" / "apply_update.log").exists()
    mock_timer.assert_called_once_with(0.8, ctx.api_bridge.quit_app)
    fake_timer.start.assert_called_once()


def test_update_app_does_not_quit_when_helper_exits_nonzero(tmp_path: Path):
    mod, ctx = _make_updater(tmp_path, app_version="1.2.1")
    payload = _make_release_zip({"app.py": b"new", "features.json": b'{"version":"1.3.0"}'})
    sha = hashlib.sha256(payload).hexdigest()
    manifest_info = {
        "configured": True,
        "source": "github_manifest",
        "current": "1.2.1",
        "latest": "1.3.0",
        "update_available": True,
        "download_url": f"https://github.com/{DEFAULT_APP_REPO}/releases/download/v1.3.0/ModBoxVPN-win64-1.3.0.zip",
        "asset_name": "ModBoxVPN-win64-1.3.0.zip",
        "format": "zip",
        "sha256": sha,
    }

    dead_proc = MagicMock()
    dead_proc.poll.return_value = 1  # exited immediately with error

    with patch.object(mod, "_check_app_latest", return_value=manifest_info), \
         patch.object(mod, "_fetch_bytes", return_value=payload), \
         patch("modules.updater.os.name", "nt"), \
         patch("modules.updater.time.sleep"), \
         patch("modules.updater.subprocess.Popen", return_value=dead_proc), \
         patch("modules.updater.threading.Timer") as mock_timer:
        res = mod.update_app()

    assert res["ok"] is False
    assert "exited immediately (code 1)" in res["error"]
    mock_timer.assert_not_called()
    ctx.api_bridge.quit_app.assert_not_called()


def test_get_status_exposes_and_reconciles_app_update(tmp_path: Path):
    mod, _ctx = _make_updater(tmp_path, app_version="1.3.5")
    cfg = mod._load_migrated_config()
    cfg["last_check_summary"] = {
        "app": {
            "latest": "v1.3.6",
            "update_available": True,
            "notes": "Update banner release",
        }
    }
    mod.store.save(cfg)

    st = mod.get_status()
    assert st["enabled"] is True
    assert st["app_update_available"] is True
    assert st["app_update_latest"] == "1.3.6"
    assert st["app_update_notes"] == "Update banner release"

    # After upgrading to 1.3.6, stale cached summary must not report an update
    (tmp_path / "app" / "features.json").write_text(
        json.dumps({"version": "1.3.6"}), encoding="utf-8"
    )
    st_after = mod.get_status()
    assert st_after["app_update_available"] is False
    assert st_after["app_update_latest"] == ""
    assert st_after["app_update_notes"] == ""


def test_update_banner_locale_keys_present():
    root = Path(__file__).resolve().parent.parent
    for locale in ("en.json", "ar.json"):
        data = json.loads((root / "ui" / "locales" / locale).read_text(encoding="utf-8"))
        for key in ("upd.banner_title", "upd.banner_update_now", "upd.banner_later"):
            assert key in data and isinstance(data[key], str) and data[key].strip()
        assert "{version}" in data["upd.banner_title"]


def test_probe_usque_version_stderr_prefix_and_small_mz_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from core.masque_relay import BUNDLED_USQUE_FALLBACK_VER, probe_usque_version
    from core.singbox_runner import _probe_singbox_version

    assert BUNDLED_USQUE_FALLBACK_VER == "5.0.0"

    # Small dummy b"MZ" binary must NOT spawn subprocess or raise WinError 193/216
    small_bin = tmp_path / "usque.exe"
    small_bin.write_bytes(b"MZ" + b"\x00" * 64)
    ver_file = tmp_path / ".usque_version"
    ver_file.write_text("4.2.1", encoding="utf-8")

    spawn_calls: list[list[str]] = []

    def _forbid_spawn(*_a, **_kw):
        spawn_calls.append(list(_a[0]))
        raise AssertionError("subprocess.run must not be called for <65536 byte stub")

    monkeypatch.setattr("core.masque_relay.subprocess.run", _forbid_spawn)
    assert probe_usque_version(small_bin, version_file=ver_file) == "4.2.1"
    assert probe_usque_version(small_bin) == BUNDLED_USQUE_FALLBACK_VER
    assert _probe_singbox_version(small_bin) == ""
    assert spawn_calls == []

    # Large binary (>= 65536 bytes): parses `usque version: v5.0.0` despite stderr timestamp lines
    large_bin = tmp_path / "usque_real.exe"
    large_bin.write_bytes(b"MZ" + b"\x00" * 70_000)

    def _fake_usque_run(cmd, **_kw):
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="usque version: v5.0.0\nCommit: 671805cc9fd54748ace416710c886d556fb33bd0\n",
            stderr=(
                "2026/12/25 20:41:12 EET Config file not found: failed to open config file\n"
                "2026/12/25 20:41:12 EET You may only use the register command to generate one.\n"
            ),
        )

    monkeypatch.setattr("core.masque_relay.subprocess.run", _fake_usque_run)
    assert probe_usque_version(large_bin, version_file=ver_file) == "5.0.0"

    # OSError guard if subprocess.run fails on >=65536 byte unexecutable binary
    monkeypatch.setattr("core.masque_relay.subprocess.run", MagicMock(side_effect=OSError("bad exe")))
    monkeypatch.setattr("core.singbox_runner.subprocess.run", MagicMock(side_effect=OSError("bad exe")))
    assert probe_usque_version(large_bin, version_file=ver_file) == "4.2.1"
    assert probe_usque_version(large_bin) == BUNDLED_USQUE_FALLBACK_VER
    assert _probe_singbox_version(large_bin) == ""


def test_stale_dynamic_usque_and_singbox_override_and_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import core.masque_relay as mr
    import core.singbox_runner as sr
    from core.registry import AppContext

    base_dir = tmp_path / "app"
    data_dir = tmp_path / "data"
    (base_dir / "bin").mkdir(parents=True)
    (data_dir / "bin").mkdir(parents=True)

    bun_uq = base_dir / "bin" / "usque.exe"
    dyn_uq = data_dir / "bin" / "usque.exe"
    dyn_uq_bak = data_dir / "bin" / "usque.exe.bak"
    dyn_uq_ver = data_dir / "bin" / ".usque_version"

    bun_uq.write_bytes(b"MZ" + b"\x00" * 70_000)
    dyn_uq.write_bytes(b"MZ" + b"\x00" * 70_000)
    dyn_uq_bak.write_bytes(b"MZ")
    dyn_uq_ver.write_text("4.2.1", encoding="utf-8")

    # 1. Stale dynamic usque (4.2.1 <= bundled 5.0.0) -> cleaned up & bundled returned
    monkeypatch.setattr(mr, "probe_usque_version", lambda p, version_file=None, fallback="5.0.0": (
        version_file.read_text(encoding="utf-8").strip()
        if version_file and version_file.exists()
        else ("5.0.0" if Path(p) == bun_uq else fallback)
    ))
    chosen_uq = mr.find_usque_binary(base_dir, data_dir)
    assert chosen_uq == bun_uq
    assert not dyn_uq.exists()
    assert not dyn_uq_bak.exists()
    assert not dyn_uq_ver.exists()

    # 2. Newer dynamic usque (5.1.0 > bundled 5.0.0) -> preserved & preferred
    dyn_uq.write_bytes(b"MZ" + b"\x00" * 70_000)
    dyn_uq_ver.write_text("5.1.0", encoding="utf-8")
    assert mr.find_usque_binary(base_dir, data_dir) == dyn_uq
    assert dyn_uq.exists()

    # 3. SingboxRunner.find_core_binary: stale dynamic (1.14.9 <= bundled 1.14.11) -> cleaned up
    bun_sb = base_dir / "bin" / "sing-box.exe"
    dyn_sb = data_dir / "bin" / "sing-box.exe"
    dyn_sb_bak = data_dir / "bin" / "sing-box.exe.bak"
    bun_sb.write_bytes(b"MZ" + b"\x00" * 70_000)
    dyn_sb.write_bytes(b"MZ" + b"\x00" * 70_000)
    dyn_sb_bak.write_bytes(b"MZ")

    monkeypatch.setattr(sr, "_probe_singbox_version", lambda p: "1.14.9" if Path(p) == dyn_sb else "1.14.11")
    ctx = AppContext(base_dir, data_dir=data_dir)
    runner = sr.SingboxRunner(ctx)
    assert runner.find_core_binary() == bun_sb
    assert not dyn_sb.exists()
    assert not dyn_sb_bak.exists()

    # 4. Newer dynamic sing-box (1.15.0 > bundled 1.14.11) -> preserved & preferred
    dyn_sb.write_bytes(b"MZ" + b"\x00" * 70_000)
    monkeypatch.setattr(sr, "_probe_singbox_version", lambda p: "1.15.0" if Path(p) == dyn_sb else "1.14.11")
    runner.invalidate_core_version_cache()
    assert runner.find_core_binary() == dyn_sb
    assert dyn_sb.exists()


def test_usque_version_scoping_and_core_summary_reconciliation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import modules.updater as upd

    mod, ctx = _make_updater(tmp_path, app_version="1.3.12")
    (ctx.base_dir / "bin").mkdir(parents=True)
    bun_uq = ctx.base_dir / "bin" / "usque.exe"
    bun_uq.write_bytes(b"MZ" + b"\x00" * 64)
    # Stray .usque_version in data_dir/bin must be ignored when bundled binary is active
    (ctx.data_dir / "bin").mkdir(parents=True)
    (ctx.data_dir / "bin" / ".usque_version").write_text("4.2.1", encoding="utf-8")

    monkeypatch.setattr(upd, "find_usque_binary", lambda *_a: bun_uq)
    info_bun = mod._current_usque_info()
    assert info_bun["version"] == "5.0.0"
    assert info_bun["path"] == str(bun_uq)

    # When dynamic binary is active, data_dir/bin/.usque_version is used
    dyn_uq = ctx.data_dir / "bin" / "usque.exe"
    dyn_uq.write_bytes(b"MZ" + b"\x00" * 64)
    (ctx.data_dir / "bin" / ".usque_version").write_text("5.1.0", encoding="utf-8")
    monkeypatch.setattr(upd, "find_usque_binary", lambda *_a: dyn_uq)
    info_dyn = mod._current_usque_info()
    assert info_dyn["version"] == "5.1.0"

    # Reconcile stale core & usque update_available flags against live installed versions
    cfg = mod.store.load()
    cfg["last_check_summary"] = {
        "core": {"current": "1.14.9", "latest": "1.14.11", "update_available": True, "download_url": "https://x/sb.zip"},
        "usque": {"current": "4.2.1", "latest": "5.0.0", "update_available": True, "download_url": "https://x/uq.zip"},
    }
    mod.store.save(cfg)
    monkeypatch.setattr(mod, "_current_core_info", lambda: {"version": "1.14.11", "raw_version": "sing-box version 1.14.11", "path": ""})
    monkeypatch.setattr(mod, "_current_usque_info", lambda: {"version": "5.0.0", "path": str(bun_uq)})

    state = mod.get_state()
    assert state["last_check_summary"]["core"]["current"] == "1.14.11"
    assert state["last_check_summary"]["core"]["update_available"] is False
    assert state["last_check_summary"]["usque"]["current"] == "5.0.0"
    assert state["last_check_summary"]["usque"]["update_available"] is False
    assert mod.get_status()["core_update_available"] is False


def test_update_usque_atomic_swap_and_verification(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import modules.updater as upd

    mod, ctx = _make_updater(tmp_path, app_version="1.3.12")
    new_payload = b"MZ" + b"\x00" * 70_000
    zip_bytes = _make_release_zip({"usque.exe": new_payload})

    monkeypatch.setattr(
        mod,
        "_check_usque_latest",
        lambda: {
            "current": "4.2.1",
            "latest": "5.0.0",
            "update_available": True,
            "asset_name": "usque_5.0.0_windows_amd64.zip",
            "download_url": "https://example.invalid/usque_5.0.0_windows_amd64.zip",
        },
    )
    monkeypatch.setattr(mod, "_fetch_bytes", lambda *_a, **_kw: zip_bytes)

    def _fake_subprocess_run(cmd, **_kw):
        if "--help" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="Usage: usque [command]\n", stderr="")
        if "version" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="usque version: v5.0.0\n",
                stderr="2026/12/25 20:41:12 EET Config file not found\n",
            )
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(upd.subprocess, "run", _fake_subprocess_run)
    monkeypatch.setattr("core.masque_relay.subprocess.run", _fake_subprocess_run)

    res = mod.update_usque()
    assert res["ok"] is True
    assert res["updated"] is True
    assert res["version"] == "5.0.0"

    installed = ctx.data_dir / "bin" / "usque.exe"
    assert installed.exists()
    assert installed.read_bytes() == new_payload
    assert (ctx.data_dir / "bin" / ".usque_version").read_text(encoding="utf-8").strip() == "5.0.0"
    assert not (ctx.data_dir / "bin" / "usque.exe.new").exists()
    assert not (ctx.data_dir / "bin" / "usque.exe.bak").exists()
    assert mod.store.load()["last_check_summary"]["usque"]["update_available"] is False
