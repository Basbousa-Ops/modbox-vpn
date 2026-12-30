"""Black-box acceptance & regression tests for ModBox VPN v1.3.17 helper service & admin prompt fix."""

from __future__ import annotations

import builtins
import ctypes
import errno
import hashlib
import io
import json
import os
import subprocess
import sys
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from ctypes import wintypes
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import core.helper_service as hs
import core.singbox_runner as sr
import modules.kill_switch as ks
import modules.windows_integration as wi
from core.registry import AppContext, DEFAULT_ENGINE_SETTINGS
from core.singbox_runner import SingboxRunner
from modules.updater import UpdaterModule, _resolve_powershell_exe

ROOT = Path(__file__).resolve().parent.parent
ANDROID_GRADLE = ROOT.parent / "modbox-vpn-android" / "app" / "build.gradle.kts"


def _make_release_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# 1. 64-bit Windows SCM SetServiceStatus prototypes & state transitions
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "nt", reason="ctypes.WINFUNCTYPE and wintypes are Windows-specific")
def test_run_helper_service_64bit_set_service_status_and_transitions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("MODBOX_HELPER_CONSOLE", raising=False)
    monkeypatch.setattr(hs.os, "name", "nt")

    recorded_states: list[int] = []
    captured_handler: list[object] = []
    fake_handle = 0x123456789ABCDEF0

    class _FakeSetServiceStatus:
        def __init__(self) -> None:
            self.argtypes = None
            self.restype = None
            self.argtypes_at_call: list[object] = []
            self.handles_passed: list[object] = []

        def __call__(self, h_status: object, st_ptr: object) -> bool:
            self.argtypes_at_call.append(self.argtypes)
            self.handles_passed.append(h_status)
            st = ctypes.cast(st_ptr, ctypes.c_void_p)
            assert st.value is not None
            # SERVICE_STATUS: dwServiceType (4B), dwCurrentState (4B)
            dw_current_state = ctypes.c_uint32.from_address(st.value + ctypes.sizeof(wintypes.DWORD)).value
            recorded_states.append(int(dw_current_state))
            return True

    fake_set_status = _FakeSetServiceStatus()

    class _FakeRegisterHandler:
        def __init__(self) -> None:
            self.argtypes = None
            self.restype = None

        def __call__(self, svc_name: str, handler_proc: object) -> int:
            assert svc_name == hs.SERVICE_NAME
            captured_handler.append(handler_proc)
            return fake_handle

    class _FakeStartDispatcher:
        def __init__(self) -> None:
            self.argtypes = None
            self.restype = None

        def __call__(self, table: object) -> bool:
            entry0 = table[0]  # type: ignore[index]
            assert entry0.lpServiceName == hs.SERVICE_NAME
            # Invoke _service_main(argc, argv)
            entry0.lpServiceProc(1, None)
            return True

    fake_advapi = SimpleNamespace(
        SetServiceStatus=fake_set_status,
        RegisterServiceCtrlHandlerW=_FakeRegisterHandler(),
        StartServiceCtrlDispatcherW=_FakeStartDispatcher(),
    )

    real_windll = hs.ctypes.WinDLL

    def _fake_windll(name: str, **kwargs):
        if str(name).lower() == "advapi32":
            return fake_advapi
        return real_windll(name, **kwargs)

    monkeypatch.setattr(hs.ctypes, "WinDLL", _fake_windll)

    stop_calls = [0]

    def _fake_serve_forever(self) -> None:
        # Simulate SCM sending SERVICE_CONTROL_STOP while running
        assert len(captured_handler) == 1
        captured_handler[0](0x00000001)  # type: ignore[operator]

    def _fake_stop(self) -> None:
        stop_calls[0] += 1
        self._stop_event.set()

    monkeypatch.setattr(hs.HelperPipeServer, "serve_forever", _fake_serve_forever)
    monkeypatch.setattr(hs.HelperPipeServer, "stop", _fake_stop)

    rc = hs.run_helper_service(base_dir=tmp_path)
    assert rc == 0
    assert stop_calls[0] == 1

    # Verify explicit 64-bit ctypes prototypes were set BEFORE first SetServiceStatus call
    assert fake_set_status.argtypes is not None
    assert len(fake_set_status.argtypes) == 2
    assert fake_set_status.argtypes[0] == wintypes.HANDLE
    assert fake_set_status.restype == wintypes.BOOL
    assert all(at is not None and at[0] == wintypes.HANDLE for at in fake_set_status.argtypes_at_call)
    assert all(h == fake_handle for h in fake_set_status.handles_passed)

    # Verify SCM lifecycle: START_PENDING(2) -> RUNNING(4) -> STOP_PENDING(3) -> STOPPED(1)
    assert recorded_states[:4] == [2, 4, 3, 1]
    assert recorded_states[-1] == 1


# ---------------------------------------------------------------------------
# 2. HelperPipeServer.stop() unblocks ConnectNamedPipe & shuts down manager
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "nt", reason="Named pipe Win32 unblock test is Windows-specific")
def test_helper_pipe_server_stop_unblocks_connect_named_pipe_and_shuts_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pipe_name = r"\\.\pipe\ModBoxVPN_TestStopPipe"
    server = hs.HelperPipeServer(tmp_path, pipe_name=pipe_name)
    server.manager = MagicMock()

    calls: list[tuple[str, tuple[object, ...]]] = []
    fake_client_handle = 0xCAFEBABE1234

    class _FakeK32:
        def __init__(self) -> None:
            self.WaitNamedPipeW = MagicMock(
                side_effect=lambda name, t: calls.append(("WaitNamedPipeW", (name, t))) or True
            )
            self.CreateFileW = MagicMock(
                side_effect=lambda *a: calls.append(("CreateFileW", a)) or fake_client_handle
            )
            self.CloseHandle = MagicMock(
                side_effect=lambda h: calls.append(("CloseHandle", (h,))) or True
            )

    fake_k32 = _FakeK32()
    real_windll = hs.ctypes.WinDLL

    def _fake_windll(name: str, **kwargs):
        if str(name).lower() == "kernel32":
            return fake_k32
        return real_windll(name, **kwargs)

    monkeypatch.setattr(hs.ctypes, "WinDLL", _fake_windll)

    server.stop()

    assert server._stop_event.is_set()
    server.manager.shutdown.assert_called_once()
    assert fake_k32.WaitNamedPipeW.argtypes == [wintypes.LPCWSTR, wintypes.DWORD]
    assert fake_k32.WaitNamedPipeW.restype == wintypes.BOOL
    assert fake_k32.CreateFileW.restype == wintypes.HANDLE
    assert fake_k32.CloseHandle.argtypes == [wintypes.HANDLE]
    assert fake_k32.CloseHandle.restype == wintypes.BOOL
    assert [c[0] for c in calls] == ["WaitNamedPipeW", "CreateFileW", "CloseHandle"]
    assert calls[0][1][0] == pipe_name
    assert calls[1][1][0] == pipe_name
    assert calls[2][1][0] == fake_client_handle

    # Invalid handle (-1) must not crash or call CloseHandle(-1)
    server2 = hs.HelperPipeServer(tmp_path, pipe_name=pipe_name)
    server2.manager = MagicMock()
    calls.clear()
    fake_k32.CreateFileW.side_effect = lambda *a: ctypes.c_void_p(-1).value
    server2.stop()
    assert server2._stop_event.is_set()
    server2.manager.shutdown.assert_called_once()
    assert not any(c[0] == "CloseHandle" for c in calls)


@pytest.mark.skipif(os.name != "nt", reason="Named pipe Win32 loop test is Windows-specific")
def test_helper_pipe_server_serve_forever_exits_cleanly_when_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = hs.HelperPipeServer(
        tmp_path,
        pipe_name=r"\\.\pipe\ModBoxVPN_TestLoopExit",
        num_acceptors=1,
    )
    monkeypatch.setattr(server, "_create_pipe_instance", lambda: 0x1111)

    closed: list[int] = []

    def _connect_and_stop(h_pipe: int, _ov: object) -> bool:
        server._stop_event.set()
        return True

    fake_k32 = SimpleNamespace(
        ConnectNamedPipe=MagicMock(side_effect=_connect_and_stop),
        DisconnectNamedPipe=MagicMock(return_value=True),
        CloseHandle=MagicMock(side_effect=lambda h: closed.append(h) or True),
    )

    real_windll = hs.ctypes.WinDLL
    monkeypatch.setattr(
        hs.ctypes,
        "WinDLL",
        lambda name, **kw: fake_k32 if str(name).lower() == "kernel32" else real_windll(name, **kw),
    )

    handled: list[int] = []
    monkeypatch.setattr(server, "_handle_client", lambda h: handled.append(h))

    server.serve_forever()
    assert closed == [0x1111]
    assert handled == []


# ---------------------------------------------------------------------------
# 3. WFP Kill Switch verified binary path enforcement
# ---------------------------------------------------------------------------


def test_helper_apply_kill_switch_enforces_verified_install_singbox_path(tmp_path: Path) -> None:
    base_dir = tmp_path / "ProgramFilesModBox"
    (base_dir / "bin").mkdir(parents=True)
    verified_sb = base_dir / "bin" / "sing-box.exe"
    verified_sb.write_bytes(b"MZ-verified")

    mgr = hs.HelperCoreManager(base_dir, runtime_dir=tmp_path / "rt")
    fake_wfp = MagicMock()
    fake_wfp.arm.return_value = (True, "WFP armed")
    mgr._wfp_session = fake_wfp

    # Even if caller passes a dynamic AppData path, helper MUST ignore it and permit base_dir/bin/sing-box.exe
    spoofed_appdata_sb = str(tmp_path / "LocalAppData" / "ModBox VPN" / "data" / "bin" / "sing-box.exe")
    res = mgr.handle_request(
        {
            "cmd": "apply_kill_switch",
            "action": "enable",
            "params": {
                "core_exe_path": spoofed_appdata_sb,
                "tun_cidr_v4": "172.19.0.1/30",
                "allow_lan": False,
                "extra_permit_v4_ips": ["203.0.113.5"],
                "extra_app_paths": [r"C:\Tools\curl.exe"],
                "usque_exe_paths": [str(base_dir / "bin" / "usque.exe")],
            },
        },
        caller_pid=os.getpid(),
    )

    assert res["ok"] is True
    assert res["armed"] is True
    fake_wfp.arm.assert_called_once_with(
        core_exe_path=str(verified_sb.resolve()),
        tun_cidr_v4="172.19.0.1/30",
        allow_lan=False,
        extra_permit_v4_ips=["203.0.113.5"],
        extra_app_paths=[r"C:\Tools\curl.exe"],
        usque_exe_paths=[str(base_dir / "bin" / "usque.exe")],
    )

    mgr.shutdown()
    fake_wfp.disarm.assert_called_once()


# ---------------------------------------------------------------------------
# 4. HelperCoreManager mDNS pinning, KillSwitch.test_wfp, & SingboxRunner cache
# ---------------------------------------------------------------------------


def test_helper_core_manager_mdns_pinning_and_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hs.os, "name", "nt")
    base_dir = tmp_path / "app"
    (base_dir / "bin").mkdir(parents=True)
    sb = base_dir / "bin" / "sing-box.exe"
    payload = b"MZ-helper-sb"
    sb.write_bytes(payload)
    (base_dir / "bin" / "sing-box.sha256").write_text(
        f"{hashlib.sha256(payload).hexdigest()}  sing-box.exe\n",
        encoding="utf-8",
    )

    mgr = hs.HelperCoreManager(base_dir, runtime_dir=tmp_path / "rt")
    monkeypatch.setattr(mgr, "_cleanup_orphaned_singbox_processes", lambda: [])
    monkeypatch.setattr(mgr, "_start_watchdog_locked", lambda: None)

    pin_calls: list[str] = []
    cleanup_calls: list[int] = []
    monkeypatch.setattr(mgr, "_pin_windows_mdns_routes", lambda iface: pin_calls.append(iface))
    monkeypatch.setattr(mgr, "_cleanup_windows_mdns_routes", lambda: cleanup_calls.append(1))

    fake_proc = MagicMock()
    fake_proc.pid = 54321
    fake_proc.poll.return_value = None
    fake_proc.stdout = None
    monkeypatch.setattr(hs.subprocess, "Popen", lambda *a, **kw: fake_proc)

    cfg = {
        "inbounds": [
            {"type": "tun", "tag": "tun-in", "interface_name": "ModBoxVPN-H", "route_exclude_address": ["224.0.0.0/4"]},
        ],
        "route": {"rules": [{"ip_is_private": True, "outbound": "direct"}]},
    }

    res = mgr.handle_request({"cmd": "start_core", "tun": True, "config": cfg}, caller_pid=os.getpid())
    assert res["ok"] is True
    assert pin_calls == ["ModBoxVPN-H"]

    stop_res = mgr.handle_request({"cmd": "stop_core"}, caller_pid=os.getpid())
    assert stop_res["ok"] is True
    assert len(cleanup_calls) >= 1


def test_kill_switch_test_wfp_and_runner_helper_cache_invalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ks.os, "name", "nt")
    monkeypatch.setattr(ks, "is_windows_admin", lambda: False)

    ctx = AppContext(tmp_path)
    mod = ks.KillSwitchModule(ctx, {"id": "kill_switch"})
    monkeypatch.setattr(mod._helper, "is_available", lambda: True)
    wfp_res = mod.test_wfp()
    assert wfp_res["ok"] is True
    assert "ModBoxVPNHelper" in wfp_res["message"]

    # SingboxRunner.invalidate_helper_cache() immediately clears cached False
    runner = SingboxRunner(ctx)
    avail_state = {"val": False}
    monkeypatch.setattr(sr.os, "name", "nt")
    monkeypatch.setattr(runner._helper, "is_available", lambda: avail_state["val"])

    assert runner.is_helper_available() is False
    avail_state["val"] = True
    runner.invalidate_helper_cache()
    assert runner.is_helper_available() is True


# ---------------------------------------------------------------------------
# 5. install_and_start_helper_service(exe_path)
# ---------------------------------------------------------------------------


def test_install_and_start_helper_service_missing_exe_and_non_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hs.os, "name", "posix")
    ok, msg = hs.install_and_start_helper_service(tmp_path / "ModBoxVPN.exe")
    assert ok is False and "Windows" in msg

    monkeypatch.setattr(hs.os, "name", "nt")
    ok2, msg2 = hs.install_and_start_helper_service(tmp_path / "missing.exe")
    assert ok2 is False and "not found" in msg2.lower()


def test_install_and_start_helper_service_fresh_create_and_existing_reconfig(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hs.os, "name", "nt")
    monkeypatch.setattr(hs.time, "sleep", lambda _s: None)
    exe = tmp_path / "ModBoxVPN.exe"
    exe.write_bytes(b"MZ")

    # Case A: Fresh create (sc query/qc missing -> sc create -> description -> failure -> start -> RUNNING)
    ran_cmds: list[list[str]] = []
    created = [False]
    started = [False]

    def _fake_sc_fresh(cmd: list[str], **_kw) -> subprocess.CompletedProcess[str]:
        ran_cmds.append(list(cmd))
        sub = cmd[1].lower()
        if sub == "create":
            created[0] = True
            return subprocess.CompletedProcess(cmd, 0, stdout="[SC] CreateService SUCCESS\n", stderr="")
        if sub == "start":
            started[0] = True
            return subprocess.CompletedProcess(cmd, 0, stdout="        STATE              : 2  START_PENDING\n", stderr="")
        if sub == "qc":
            if not created[0]:
                return subprocess.CompletedProcess(cmd, 1060, stdout="", stderr="The specified service does not exist")
            return subprocess.CompletedProcess(cmd, 0, stdout=f'        BINARY_PATH_NAME   : "{exe}" --helper-service\n', stderr="")
        if sub == "query":
            if not created[0]:
                return subprocess.CompletedProcess(cmd, 1060, stdout="", stderr="The specified service does not exist")
            if not started[0]:
                return subprocess.CompletedProcess(cmd, 0, stdout="        STATE              : 1  STOPPED\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="        STATE              : 4  RUNNING\n", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="[SC] Success\n", stderr="")

    monkeypatch.setattr(hs.subprocess, "run", _fake_sc_fresh)
    ok, msg = hs.install_and_start_helper_service(exe)
    assert ok is True, msg
    subs = [c[1].lower() for c in ran_cmds]
    assert "create" in subs
    assert "description" in subs
    assert "failure" in subs
    assert "start" in subs
    create_cmd = next(c for c in ran_cmds if c[1].lower() == "create")
    assert any("--helper-service" in part for part in create_cmd)
    failure_cmd = next(c for c in ran_cmds if c[1].lower() == "failure")
    assert any("restart/3000/restart/5000/restart/10000" in part for part in failure_cmd)

    # Case B: Existing service with old binPath -> stop -> wait STOPPED -> config -> start (tolerates 1056)
    ran_cmds.clear()
    stopped_flag = [False]
    started_flag = [False]

    def _fake_sc_existing(cmd: list[str], **_kw) -> subprocess.CompletedProcess[str]:
        ran_cmds.append(list(cmd))
        sub = cmd[1].lower()
        if sub == "qc":
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout='        BINARY_PATH_NAME   : "C:\\OldPath\\ModBoxVPN.exe" --helper-service\n',
                stderr="",
            )
        if sub == "stop":
            stopped_flag[0] = True
            return subprocess.CompletedProcess(cmd, 0, stdout="STOP_PENDING", stderr="")
        if sub == "query":
            if started_flag[0]:
                return subprocess.CompletedProcess(cmd, 0, stdout="        STATE              : 4  RUNNING\n", stderr="")
            if stopped_flag[0]:
                return subprocess.CompletedProcess(cmd, 0, stdout="        STATE              : 1  STOPPED\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="        STATE              : 4  RUNNING\n", stderr="")
        if sub == "start":
            started_flag[0] = True
            # Return 1056 (already running) to verify tolerance
            return subprocess.CompletedProcess(cmd, 1056, stdout="", stderr="already running")
        return subprocess.CompletedProcess(cmd, 0, stdout="[SC] Success\n", stderr="")

    monkeypatch.setattr(hs.subprocess, "run", _fake_sc_existing)
    ok2, msg2 = hs.install_and_start_helper_service(exe)
    assert ok2 is True, msg2
    subs2 = [c[1].lower() for c in ran_cmds]
    assert "stop" in subs2
    assert "config" in subs2
    assert subs2.index("stop") < subs2.index("config") < subs2.index("start")


# ---------------------------------------------------------------------------
# 6. app.py --install-helper-service fast-path CLI
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("install_ok", "expected_rc"), [(True, 0), (False, 1)])
def test_app_cli_install_helper_service_fast_path(
    install_ok: bool, expected_rc: int
) -> None:
    code = (
        "import sys, core.helper_service as hs\n"
        f"hs.install_and_start_helper_service = lambda p: ({install_ok!r}, 'helper msg')\n"
        "sys.argv = ['app.py', '--install-helper-service']\n"
        "import app\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == expected_rc
    if not install_ok:
        assert "helper msg" in proc.stderr


# ---------------------------------------------------------------------------
# 7. WindowsIntegrationModule.install_helper_service & status/settings
# ---------------------------------------------------------------------------


def test_windows_integration_install_helper_service_all_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(wi.os, "name", "nt")
    ctx = AppContext(tmp_path)
    runner_stub = SimpleNamespace(
        is_running=False,
        is_helper_available=lambda: False,
        invalidate_helper_cache=MagicMock(),
    )
    ctx.runner = runner_stub  # type: ignore[assignment]
    mod = wi.WindowsIntegrationModule(ctx, {"id": "windows_integration"})

    assert "win_install_helper_service" in mod.get_api()

    # get_settings & get_status include helper_service_available & portable_mode
    monkeypatch.setattr(wi, "is_admin", lambda: False)
    monkeypatch.setattr(wi, "is_smart_name_resolution_disabled", lambda: False)
    st = mod.get_status()
    gs = mod.get_settings()
    assert st["helper_service_available"] is False and st["portable_mode"] is False
    assert gs["helper_service_available"] is False and gs["portable_mode"] is False

    # 1. Portable mode rejects cleanly
    portable_marker = tmp_path / "portable.txt"
    portable_marker.write_text("portable", encoding="utf-8")
    res_port = mod.install_helper_service()
    assert res_port["ok"] is False
    assert res_port["portable_mode"] is True
    assert "Portable" in res_port["error"]
    portable_marker.unlink()

    # 2. Already running shortcut
    monkeypatch.setattr(wi.HelperClient, "is_available", lambda _self: True)
    res_avail = mod.install_helper_service()
    assert res_avail["ok"] is True
    assert res_avail["helper_service_available"] is True
    runner_stub.invalidate_helper_cache.assert_called()

    # 3. Admin direct install
    runner_stub.invalidate_helper_cache.reset_mock()
    monkeypatch.setattr(wi.HelperClient, "is_available", lambda _self: False)
    monkeypatch.setattr(wi, "is_admin", lambda: True)
    monkeypatch.setattr(wi, "install_and_start_helper_service", lambda _p: (True, "Installed OK"))
    res_adm = mod.install_helper_service()
    assert res_adm["ok"] is True
    assert res_adm["helper_service_available"] is True
    runner_stub.invalidate_helper_cache.assert_called_once()

    # 4. Standard user, non-frozen -> clear error
    monkeypatch.setattr(wi, "is_admin", lambda: False)
    monkeypatch.setattr(wi.sys, "frozen", False, raising=False)
    res_nonfrozen = mod.install_helper_service()
    assert res_nonfrozen["ok"] is False
    assert "ModBoxVPN.exe" in res_nonfrozen["error"]

    # 5. Standard user, frozen -> ShellExecuteW("runas", ..., "--install-helper-service", ...)
    monkeypatch.setattr(wi.sys, "frozen", True, raising=False)
    monkeypatch.setattr(wi.time, "sleep", lambda _s: None)

    fake_shell32 = MagicMock()
    monkeypatch.setattr(wi.ctypes, "windll", SimpleNamespace(shell32=fake_shell32), raising=False)

    # 5a. UAC cancelled (rc <= 32)
    fake_shell32.ShellExecuteW.return_value = 5
    res_cancel = mod.install_helper_service()
    assert res_cancel["ok"] is False
    assert "cancelled" in res_cancel["error"].lower()

    # 5b. UAC accepted -> polling succeeds on 2nd check
    runner_stub.invalidate_helper_cache.reset_mock()
    fake_shell32.ShellExecuteW.return_value = 42
    polls = [0]

    def _poll_becomes_ready(_self) -> bool:
        polls[0] += 1
        return polls[0] >= 2

    monkeypatch.setattr(wi.HelperClient, "is_available", _poll_becomes_ready)
    res_uac_ok = mod.install_helper_service()
    assert res_uac_ok["ok"] is True
    assert res_uac_ok["helper_service_available"] is True
    runner_stub.invalidate_helper_cache.assert_called_once()
    call_args = fake_shell32.ShellExecuteW.call_args[0]
    assert call_args[1] == "runas"
    assert "--install-helper-service" in call_args[3]

    # 5c. UAC accepted -> polling times out cleanly
    t_vals = iter([0.0, 0.5, 13.0])
    monkeypatch.setattr(wi.time, "monotonic", lambda: next(t_vals, 20.0))
    monkeypatch.setattr(wi.HelperClient, "is_available", lambda _self: False)
    res_timeout = mod.install_helper_service()
    assert res_timeout["ok"] is False
    assert "12 seconds" in res_timeout["error"]


# ---------------------------------------------------------------------------
# 8. UpdaterModule._build_windows_apply_script() helper handling & syntax
# ---------------------------------------------------------------------------


def test_windows_apply_script_includes_helper_lifecycle_and_parses_cleanly(tmp_path: Path) -> None:
    stage_root = tmp_path / "stage" / "v1.3.17"
    target_dir = tmp_path / "ProgramFilesModBox"
    stage_root.mkdir(parents=True)
    target_dir.mkdir(parents=True)

    script = UpdaterModule._build_windows_apply_script(
        stage_root=stage_root,
        target_dir=target_dir,
        pid=99999999,
        launch_exe=target_dir / "ModBoxVPN.exe",
        launch_args=[],
        log_path=tmp_path / "startup.log",
    )

    assert "ModBoxVPNHelper" in script
    assert "--helper-service" in script
    assert "sc.exe stop" in script
    assert "sc.exe config" in script
    assert "sc.exe create" in script
    assert "sc.exe description" in script
    assert "sc.exe failure" in script
    assert "restart/3000/restart/5000/restart/10000" in script
    assert "sc.exe start" in script
    assert "explorer.exe" in script
    assert "$HadHelperService" in script

    if os.name == "nt":
        script_path = tmp_path / "apply_update_check.ps1"
        script_path.write_text(script, encoding="utf-8")
        ps_exe = _resolve_powershell_exe()
        parse_cmd = (
            "$err = $null; "
            f"[System.Management.Automation.Language.Parser]::ParseFile('{script_path}', [ref]$null, [ref]$err) | Out-Null; "
            "if ($err.Count -gt 0) { $err | ForEach-Object { Write-Error $_.Message }; exit 1 }"
        )
        chk = subprocess.run([ps_exe, "-NoProfile", "-Command", parse_cmd], capture_output=True, text=True, timeout=15)
        assert chk.returncode == 0, f"PowerShell syntax error: {chk.stderr}"


# ---------------------------------------------------------------------------
# 9. UpdaterModule.update_app() UAC elevation decision & cancel handling
# ---------------------------------------------------------------------------


def test_update_app_elevates_for_non_portable_frozen_install_and_handles_uac_cancel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base_dir = tmp_path / "app"
    data_dir = tmp_path / "data"
    base_dir.mkdir()
    data_dir.mkdir()
    (base_dir / "features.json").write_text(json.dumps({"version": "1.3.15"}), encoding="utf-8")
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

    payload = _make_release_zip({"ModBoxVPN.exe": b"MZ-new", "ui/index.html": b"<html></html>"})
    sha = hashlib.sha256(payload).hexdigest()
    manifest_info = {
        "configured": True,
        "source": "github_manifest",
        "current": "1.3.15",
        "latest": "1.3.17",
        "update_available": True,
        "download_url": "https://github.com/Basbousa-Ops/modbox-vpn/releases/download/v1.3.17/ModBoxVPN-win64-1.3.17.zip",
        "asset_name": "ModBoxVPN-win64-1.3.17.zip",
        "format": "zip",
        "sha256": sha,
    }

    fake_shell32 = SimpleNamespace(
        IsUserAnAdmin=lambda: 0,
        ShellExecuteW=MagicMock(return_value=5),  # UAC cancelled
    )
    monkeypatch.setattr("modules.updater.os.name", "nt")
    monkeypatch.setattr("modules.updater.sys.frozen", True, raising=False)
    monkeypatch.setattr("modules.updater.ctypes.windll", SimpleNamespace(shell32=fake_shell32), raising=False)

    with patch.object(mod, "_check_app_latest", return_value=manifest_info), \
         patch.object(mod, "_fetch_bytes", return_value=payload), \
         patch("modules.updater.subprocess.Popen") as mock_popen:
        res_cancel = mod.update_app()

    assert res_cancel["ok"] is False
    assert "Administrator permission" in res_cancel["error"] or "UAC" in res_cancel["error"]
    mock_popen.assert_not_called()
    bridge.quit_app.assert_not_called()
    assert fake_shell32.ShellExecuteW.call_args[0][1] == "runas"

    # Now UAC accepted (rc > 32)
    fake_shell32.ShellExecuteW.return_value = 42
    fake_timer = MagicMock()
    with patch.object(mod, "_check_app_latest", return_value=manifest_info), \
         patch.object(mod, "_fetch_bytes", return_value=payload), \
         patch("modules.updater.subprocess.Popen") as mock_popen, \
         patch("modules.updater.threading.Timer", return_value=fake_timer) as mock_timer:
        res_ok = mod.update_app()

    assert res_ok["ok"] is True
    assert res_ok["restarting"] is True
    mock_popen.assert_not_called()
    mock_timer.assert_called_once_with(0.8, bridge.quit_app)
    fake_timer.start.assert_called_once()


# ---------------------------------------------------------------------------
# 10. Static UI, i18n parity, Inno Setup & Android version checks
# ---------------------------------------------------------------------------


def test_ui_i18n_installer_and_version_contracts() -> None:
    app_js = (ROOT / "ui" / "app.js").read_text(encoding="utf-8")
    index_html = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
    i18n_js = (ROOT / "ui" / "i18n.js").read_text(encoding="utf-8")
    en_json = json.loads((ROOT / "ui" / "locales" / "en.json").read_text(encoding="utf-8"))
    ar_json = json.loads((ROOT / "ui" / "locales" / "ar.json").read_text(encoding="utf-8"))
    iss_txt = (ROOT / "installer" / "modbox_setup.iss").read_text(encoding="utf-8")

    # Version bumps across UI & installer
    assert 'APP_VERSION = "1.3.18"' in app_js
    assert "v1.3.18" in index_html
    assert '#define MyAppVersion "1.3.18"' in iss_txt

    # UI helper privilege state & dynamic syncing
    for snippet in (
        "helperAvailable:",
        "portableMode:",
        "function hasPrivilegedAccess()",
        "function syncPrivilegeUi()",
        "win_install_helper_service",
        "st.helper_service_available",
        "admin.helper_ok",
        "btn-install-helper",
        "btn-win-install-helper",
    ):
        assert snippet in app_js, f"Missing '{snippet}' in ui/app.js"

    for html_id in (
        'id="admin-banner"',
        'id="admin-banner-text"',
        'id="btn-install-helper"',
        'id="btn-relaunch-admin"',
        'id="btn-win-install-helper"',
        'id="btn-win-relaunch"',
    ):
        assert html_id in index_html, f"Missing '{html_id}' in ui/index.html"

    # EN / AR locale parity and embedded ui/i18n.js sync
    required_admin_keys = (
        "admin.banner",
        "admin.banner_helper",
        "admin.install_helper",
        "admin.relaunch",
        "admin.privileges",
        "admin.ok",
        "admin.helper_ok",
        "admin.user",
        "admin.helper_installed",
        "admin.helper_install_failed",
    )
    for key in required_admin_keys:
        assert key in en_json and isinstance(en_json[key], str) and en_json[key].strip()
        assert key in ar_json and isinstance(ar_json[key], str) and ar_json[key].strip()
        assert f'"{key}"' in i18n_js
    assert set(en_json.keys()) == set(ar_json.keys())

    # Inno Setup failure recovery & CleanupNetworkState stop-before-delete
    assert "failure ModBoxVPNHelper reset= 86400 actions= restart/3000/restart/5000/restart/10000" in iss_txt
    assert 'Parameters: "stop ModBoxVPNHelper"' in iss_txt
    assert 'Parameters: "delete ModBoxVPNHelper"' in iss_txt
    assert iss_txt.index('Parameters: "stop ModBoxVPNHelper"') < iss_txt.index('Parameters: "delete ModBoxVPNHelper"')
    assert "Exec('sc.exe', 'stop ModBoxVPNHelper'" in iss_txt
    assert "Exec('sc.exe', 'delete ModBoxVPNHelper'" in iss_txt
    assert iss_txt.index("Exec('sc.exe', 'stop ModBoxVPNHelper'") < iss_txt.index("Exec('sc.exe', 'delete ModBoxVPNHelper'")

    # Android versionCode 23 / versionName 1.3.17
    if ANDROID_GRADLE.exists():
        gradle_txt = ANDROID_GRADLE.read_text(encoding="utf-8")
        assert "versionCode = 23" in gradle_txt
        assert 'versionName = "1.3.17"' in gradle_txt


# ---------------------------------------------------------------------------
# 11. Concurrent Named Pipe server pool, retry/fast-fail, & _HelperProcAdapter
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "nt", reason="Real Windows Named Pipe concurrency test is Windows-specific")
def test_helper_pipe_server_concurrent_clients_no_pipe_busy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MODBOX_HELPER_DEV", "1")
    pipe_name = rf"\\.\pipe\ModBoxVPN_ConcTest_{os.getpid()}_{threading.get_ident()}"
    server = hs.HelperPipeServer(tmp_path, pipe_name=pipe_name, num_acceptors=4)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    try:
        # Wait briefly until pipe server is accepting connections
        probe = hs.HelperClient(pipe_name=pipe_name, timeout=1.0)
        ready = False
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if probe.ping().get("ok"):
                ready = True
                break
            time.sleep(0.03)
        assert ready, "HelperPipeServer did not become ready in time"

        # 16 concurrent threads firing mixed ping & status requests via HelperClient
        barrier_16 = threading.Barrier(16)

        def _client_worker(idx: int) -> dict[str, object]:
            client = hs.HelperClient(pipe_name=pipe_name, timeout=2.5)
            barrier_16.wait(timeout=5.0)
            if idx % 2 == 0:
                return client.ping()
            return client.status()

        with ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(_client_worker, range(16)))

        assert len(results) == 16
        for res in results:
            assert res.get("ok") is True, f"Concurrent HelperClient request failed: {res}"
            assert not res.get("unavailable"), f"Unexpected unavailable/WinError 231: {res}"

        # Un-serialized concurrent raw pipe opens against the 4-acceptor pool (no WinError 231)
        time.sleep(0.05)
        barrier_4 = threading.Barrier(4)

        def _raw_worker(idx: int) -> dict[str, object]:
            barrier_4.wait(timeout=5.0)
            cmd = b'{"cmd":"ping"}\n' if idx % 2 == 0 else b'{"cmd":"status"}\n'
            with open(pipe_name, "r+b", buffering=0) as pipe:
                pipe.write(cmd)
                line = pipe.readline()
            return json.loads(line.decode("utf-8"))

        with ThreadPoolExecutor(max_workers=4) as raw_pool:
            raw_results = list(raw_pool.map(_raw_worker, range(4)))

        assert len(raw_results) == 4
        for res in raw_results:
            assert res.get("ok") is True, f"Raw concurrent pipe open failed: {res}"
    finally:
        t0 = time.monotonic()
        server.stop()
        server_thread.join(timeout=2.0)
        stop_elapsed = time.monotonic() - t0

    assert not server_thread.is_alive(), "HelperPipeServer did not exit cleanly on stop()"
    assert stop_elapsed < 2.0


@pytest.mark.skipif(os.name != "nt", reason="HelperClient Windows Named Pipe retry test is Windows-specific")
def test_helper_client_retry_pipe_busy_and_fast_fail_not_found(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pipe_name = r"\\.\pipe\ModBoxVPN_MockRetryPipe"
    monkeypatch.setattr(hs.os, "name", "nt")
    monkeypatch.setattr(hs.time, "sleep", lambda _s: None)

    wait_calls: list[tuple[str, int]] = []

    class _FakeWaitNamedPipeW:
        def __init__(self) -> None:
            self.argtypes = None
            self.restype = None

        def __call__(self, name: str, timeout_ms: int) -> bool:
            wait_calls.append((name, int(timeout_ms)))
            return True

    fake_wait = _FakeWaitNamedPipeW()
    fake_k32 = SimpleNamespace(WaitNamedPipeW=fake_wait)
    real_windll = hs.ctypes.WinDLL
    monkeypatch.setattr(
        hs.ctypes,
        "WinDLL",
        lambda name, **kw: fake_k32 if str(name).lower() == "kernel32" else real_windll(name, **kw),
    )

    def _win_oserror(winerror: int, msg: str) -> OSError:
        err = OSError(msg)
        err.winerror = winerror  # type: ignore[attr-defined]
        return err

    class _FakePipeFile:
        def __init__(self, payload: bytes) -> None:
            self._payload = payload
            self.written = bytearray()

        def __enter__(self) -> "_FakePipeFile":
            return self

        def __exit__(self, *_a: object) -> None:
            return None

        def write(self, data: bytes) -> int:
            self.written.extend(data)
            return len(data)

        def readline(self) -> bytes:
            return self._payload

    real_open = builtins.open

    # Case A: WinError 231 twice -> WaitNamedPipeW called twice -> succeeds on 3rd try
    open_attempts = [0]

    def _open_case_a(file: object, *args: object, **kwargs: object):
        if file != pipe_name:
            return real_open(file, *args, **kwargs)  # type: ignore[arg-type]
        open_attempts[0] += 1
        if open_attempts[0] <= 2:
            raise _win_oserror(231, "All pipe instances are busy")
        return _FakePipeFile(b'{"ok": true, "elevated": true}\n')

    monkeypatch.setattr(builtins, "open", _open_case_a)
    client = hs.HelperClient(pipe_name=pipe_name, timeout=2.0)
    res_a = client.ping()
    assert res_a == {"ok": True, "elevated": True}
    assert open_attempts[0] == 3
    assert len(wait_calls) == 2
    assert all(name == pipe_name for name, _ms in wait_calls)
    assert fake_wait.argtypes == [wintypes.LPCWSTR, wintypes.DWORD]
    assert fake_wait.restype == wintypes.BOOL

    # Case B: WinError 2 (ERROR_FILE_NOT_FOUND) -> fast-fail with zero WaitNamedPipeW retries
    wait_calls.clear()
    open_attempts[0] = 0

    def _open_case_b(file: object, *args: object, **kwargs: object):
        if file != pipe_name:
            return real_open(file, *args, **kwargs)  # type: ignore[arg-type]
        open_attempts[0] += 1
        raise _win_oserror(2, "The system cannot find the file specified")

    monkeypatch.setattr(builtins, "open", _open_case_b)
    res_b = client.ping()
    assert res_b["ok"] is False
    assert res_b["unavailable"] is True
    assert open_attempts[0] == 1
    assert wait_calls == []

    # Case C: WinError 231 past timeout -> unavailable=True
    wait_calls.clear()
    open_attempts[0] = 0
    now_clock = [100.0]

    def _fake_monotonic() -> float:
        val = now_clock[0]
        now_clock[0] += 0.25
        return val

    def _open_case_c(file: object, *args: object, **kwargs: object):
        if file != pipe_name:
            return real_open(file, *args, **kwargs)  # type: ignore[arg-type]
        open_attempts[0] += 1
        raise _win_oserror(231, "All pipe instances are busy")

    monkeypatch.setattr(hs.time, "monotonic", _fake_monotonic)
    monkeypatch.setattr(builtins, "open", _open_case_c)
    short_client = hs.HelperClient(pipe_name=pipe_name, timeout=0.6)
    res_c = short_client.ping()
    assert res_c["ok"] is False
    assert res_c["unavailable"] is True
    assert open_attempts[0] >= 2
    assert len(wait_calls) >= 1

    # Case D: Python open() on Windows maps ERROR_PIPE_BUSY to OSError(errno=22, winerror=None)
    monkeypatch.setattr(hs.time, "monotonic", time.monotonic)
    wait_calls.clear()
    open_attempts[0] = 0

    def _open_case_d(file: object, *args: object, **kwargs: object):
        if file != pipe_name:
            return real_open(file, *args, **kwargs)  # type: ignore[arg-type]
        open_attempts[0] += 1
        if open_attempts[0] <= 2:
            raise OSError(errno.EINVAL, "Invalid argument")
        return _FakePipeFile(b'{"ok": true, "elevated": true}\n')

    monkeypatch.setattr(builtins, "open", _open_case_d)
    res_d = client.ping()
    assert res_d == {"ok": True, "elevated": True}
    assert open_attempts[0] == 3
    assert len(wait_calls) == 2


@pytest.mark.skipif(os.name != "nt", reason="Real Windows Named Pipe busy recovery test is Windows-specific")
def test_helper_client_waits_and_recovers_on_real_pipe_busy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MODBOX_HELPER_DEV", "1")
    pipe_name = rf"\\.\pipe\ModBoxVPN_RealBusyTest_{os.getpid()}_{threading.get_ident()}"
    server = hs.HelperPipeServer(tmp_path, pipe_name=pipe_name, num_acceptors=1)

    orig_create = server._create_pipe_instance
    create_count = [0]
    second_create_waiting = threading.Event()
    allow_second_create = threading.Event()

    def _gated_create() -> int:
        create_count[0] += 1
        if create_count[0] == 2:
            second_create_waiting.set()
            allow_second_create.wait(timeout=2.0)
        return orig_create()

    monkeypatch.setattr(server, "_create_pipe_instance", _gated_create)

    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    holder = None
    try:
        # Open the sole pipe instance and hold it busy before a 2nd instance is created
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            try:
                holder = open(pipe_name, "r+b", buffering=0)
                break
            except OSError:
                time.sleep(0.02)
        assert holder is not None, "Failed to open initial pipe instance"
        assert second_create_waiting.wait(timeout=2.0), "Acceptor did not reach 2nd create gate"

        # Verify raw open() genuinely fails immediately with Errno 22 (EINVAL) while sole instance is held
        with pytest.raises(OSError) as exc_info:
            open(pipe_name, "r+b", buffering=0)
        assert exc_info.value.errno == errno.EINVAL

        # Concurrent HelperClient must wait/retry and succeed once holder finishes & pipe cycles
        result_box: list[dict[str, object]] = []
        t_client = threading.Thread(
            target=lambda: result_box.append(hs.HelperClient(pipe_name=pipe_name, timeout=1.5).ping()),
            daemon=True,
        )
        t_client.start()

        time.sleep(0.15)
        holder.write(b'{"cmd":"ping"}\n')
        holder_resp = json.loads(holder.readline().decode("utf-8"))
        assert holder_resp.get("ok") is True
        holder.close()
        holder = None
        allow_second_create.set()

        t_client.join(timeout=3.0)
        assert not t_client.is_alive(), "HelperClient thread hung"
        assert len(result_box) == 1
        assert result_box[0].get("ok") is True, f"HelperClient failed on busy pipe: {result_box[0]}"
        assert result_box[0].get("elevated") is True
    finally:
        allow_second_create.set()
        if holder is not None:
            try:
                holder.close()
            except Exception:
                pass
        server.stop()
        server_thread.join(timeout=2.0)


def test_helper_proc_adapter_resilience_and_instant_wakeup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Case A & B: deterministic monotonic clock for error thresholds and 0.6s TTL cache
    with monkeypatch.context() as m:
        clock = [10.0]
        m.setattr(sr.time, "monotonic", lambda: clock[0])

        helper_a = MagicMock()
        helper_a.status.return_value = {"ok": False, "unavailable": True}
        adapter_a = sr._HelperProcAdapter(pid=1234, helper=helper_a)

        # Errors 1..4 (at t=10, 11, 12, 13 -> span 3.0s < 4.0s and count < 5) must stay alive
        for t in (10.0, 11.0, 12.0, 13.0):
            clock[0] = t
            assert adapter_a.poll() is None

        # 5th error at t=14.0 (span 4.0s >= 4.0s, count 5 >= 5) -> returns -1
        clock[0] = 14.0
        assert adapter_a.poll() == -1
        calls_at_stop = helper_a.status.call_count
        # Subsequent poll returns cached -1 without hitting helper.status() again
        assert adapter_a.poll() == -1
        assert helper_a.status.call_count == calls_at_stop

        # Case B: transient error recovery, 0.6s TTL cache, and authoritative exit code 7
        responses = iter([
            {"ok": False, "unavailable": True},
            {"ok": False, "unavailable": True},
            {"ok": True, "running": True, "pid": 4321},
            {"ok": True, "running": False, "last_exit_code": 7},
        ])
        helper_b = MagicMock()
        helper_b.status.side_effect = lambda: next(responses)
        adapter_b = sr._HelperProcAdapter(pid=4321, helper=helper_b)

        clock[0] = 20.0
        assert adapter_b.poll() is None
        clock[0] = 21.0
        assert adapter_b.poll() is None
        clock[0] = 22.0
        assert adapter_b.poll() is None  # ok=True, running=True -> resets error count, caches t=22.0
        assert helper_b.status.call_count == 3

        # Within 0.6s TTL -> must NOT hit helper_b.status()
        clock[0] = 22.3
        assert adapter_b.poll() is None
        assert helper_b.status.call_count == 3

        # Past 0.6s TTL -> receives authoritative running=False, last_exit_code=7
        clock[0] = 22.7
        assert adapter_b.poll() == 7
        assert helper_b.status.call_count == 4
        assert adapter_b.poll() == 7

    # Case C: wait() uses 1.0s interval and wakes in < 0.25s on terminate()/kill()/mark_stopped()
    for action_name, expected_rc in (("terminate", 0), ("kill", 0), ("mark_stopped", 9)):
        helper_c = MagicMock()
        helper_c.status.return_value = {"ok": True, "running": True, "pid": 5555}
        adapter_c = sr._HelperProcAdapter(pid=5555, helper=helper_c)

        wait_intervals: list[float | None] = []
        orig_wait = adapter_c._stop_wait_event.wait

        def _spy_wait(timeout: float | None = None, _orig=orig_wait, _rec=wait_intervals) -> bool:
            _rec.append(timeout)
            return _orig(timeout=timeout)

        adapter_c._stop_wait_event.wait = _spy_wait  # type: ignore[method-assign]

        result_box: list[int] = []
        t_wait = threading.Thread(target=lambda: result_box.append(adapter_c.wait()), daemon=True)
        t_wait.start()
        time.sleep(0.05)

        t0 = time.monotonic()
        if action_name == "terminate":
            adapter_c.terminate()
        elif action_name == "kill":
            adapter_c.kill()
        else:
            adapter_c.mark_stopped(9)
        t_wait.join(timeout=1.0)
        wakeup_elapsed = time.monotonic() - t0

        assert not t_wait.is_alive(), f"wait() did not wake up on {action_name}()"
        assert wakeup_elapsed < 0.25, f"wait() took too long ({wakeup_elapsed:.3f}s) on {action_name}()"
        assert result_box == [expected_rc]
        assert wait_intervals and wait_intervals[0] == pytest.approx(1.0)


def test_helper_core_manager_exit_log_and_watch_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Part A: HelperCoreManager captures unexpected exit log when rc=42 without false FATAL/ERROR
    mgr = hs.HelperCoreManager(tmp_path, runtime_dir=tmp_path / "rt")
    fake_proc = MagicMock()
    fake_proc.pid = 7777
    fake_proc.stdout = None
    fake_proc.poll.return_value = 42

    with mgr._lock:
        mgr._proc = fake_proc
        mgr._tun_active = True
        mgr._exit_logged = False

    st1 = mgr.handle_request({"cmd": "status"}, caller_pid=os.getpid())
    assert st1["ok"] is True
    assert st1["running"] is False
    assert st1["last_exit_code"] == 42
    assert len(st1["recent_logs"]) == 1
    exit_line = st1["recent_logs"][0]
    assert "42" in exit_line
    assert "FATAL" not in exit_line.upper() and "ERROR" not in exit_line.upper()
    assert st1["last_error"] and "42" in st1["last_error"]

    # Calling status again must not duplicate the synthetic exit log
    st2 = mgr.handle_request({"cmd": "status"}, caller_pid=os.getpid())
    assert len(st2["recent_logs"]) == 1

    # Part B: SingboxRunner._watch_process clears _helper_managed=False & logs recent_logs/last_error
    ctx = AppContext(tmp_path)
    emitted: list[tuple[str, str]] = []
    monkeypatch.setattr(ctx, "emit_log", lambda tag, msg: emitted.append((tag, msg)))

    runner = SingboxRunner(ctx)
    fake_helper = MagicMock()
    fake_helper.status.return_value = {
        "ok": True,
        "running": False,
        "last_exit_code": 42,
        "last_error": "tun adapter init failed",
        "recent_logs": ["starting tun", "FATAL tun adapter init failed"],
    }

    adapter = sr._HelperProcAdapter(pid=8888, helper=fake_helper)
    runner._proc = adapter  # type: ignore[assignment]
    runner._helper = fake_helper
    runner._helper_managed = True
    runner._stopping = False

    runner._watch_process(adapter)  # type: ignore[arg-type]

    assert runner._helper_managed is False
    assert runner._proc is None
    assert runner._last_error is not None
    assert "42" in runner._last_error
    assert "tun adapter init failed" in runner._last_error
    assert any(tag == "CORE" and "starting tun" in msg for tag, msg in emitted)
    assert any(tag == "CORE" and "FATAL tun adapter init failed" in msg for tag, msg in emitted)
    assert any(tag == "ERROR" and "tun adapter init failed" in msg for tag, msg in emitted)
