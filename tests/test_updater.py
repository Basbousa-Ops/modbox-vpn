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
