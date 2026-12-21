"""Unit tests for Milestone 2 (v1.3.5) SingboxRunner & app.py stability fixes."""

from __future__ import annotations

import io
import json
import sys
import threading
import time
import types
from pathlib import Path
from typing import Any

import pytest

import app as app_mod
import core.singbox_runner as sr
from core.registry import AppContext, DEFAULT_ENGINE_SETTINGS
from core.singbox_runner import SingboxRunner


class _FakeProc:
    _next_pid = 50000

    def __init__(self, *, exit_rc: int | None = None) -> None:
        _FakeProc._next_pid += 1
        self.pid = _FakeProc._next_pid
        self.stdout = io.BytesIO(b"")
        self.stdin = io.BytesIO()
        self._exit_event = threading.Event()
        self._rc: int | None = exit_rc
        if exit_rc is not None:
            self._exit_event.set()

    def poll(self) -> int | None:
        return self._rc

    def wait(self, timeout: float | None = None) -> int:
        if not self._exit_event.wait(timeout=timeout):
            raise TimeoutError("FakeProc did not exit in time")
        return self._rc if self._rc is not None else 0

    def terminate(self) -> None:
        self.stop(0)

    def kill(self) -> None:
        self.stop(-9)

    def stop(self, rc: int = 0) -> None:
        if self._rc is None:
            self._rc = rc
        self._exit_event.set()


class _RecordingRegistry:
    def __init__(self) -> None:
        self.events: list[tuple[str, tuple[Any, ...]]] = []

    def dispatch(self, event: str, *args: Any, **kwargs: Any) -> None:
        self.events.append((event, args))


def _trojan_profile() -> dict[str, Any]:
    return {
        "id": "trojan-1",
        "name": "TrojanTest",
        "protocol": "trojan",
        "server": "203.0.113.10",
        "port": 443,
        "outbound": {
            "type": "trojan",
            "tag": "proxy",
            "server": "203.0.113.10",
            "server_port": 443,
            "password": "secret",
            "tls": {"enabled": True, "server_name": "example.com"},
        },
    }


def _make_runner(tmp_path: Path, *, tun_enabled: bool = True) -> tuple[SingboxRunner, list[tuple[str, str]], Path]:
    base_dir = tmp_path / "app"
    data_dir = tmp_path / "data"
    (base_dir / "bin").mkdir(parents=True)
    data_dir.mkdir(parents=True)
    fake_bin = base_dir / "bin" / "sing-box.exe"
    fake_bin.write_bytes(b"MZ")

    ctx = AppContext(base_dir, data_dir=data_dir)
    settings = ctx.settings_store.load()
    engine = dict(DEFAULT_ENGINE_SETTINGS)
    engine["tun_enabled"] = tun_enabled
    settings["engine"] = engine
    ctx.settings_store.save(settings)
    ctx.registry = _RecordingRegistry()  # type: ignore[assignment]

    logs: list[tuple[str, str]] = []
    ctx.add_log_listener(lambda src, msg: logs.append((src, msg)))
    runner = SingboxRunner(ctx)
    ctx.runner = runner
    return runner, logs, fake_bin


def test_begin_shutdown_aborts_wait_without_lock_and_suppresses_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    runner, logs, fake_bin = _make_runner(tmp_path, tun_enabled=True)
    monkeypatch.setattr(runner, "find_core_binary", lambda: fake_bin)
    monkeypatch.setattr(runner, "validate_config", lambda cfg: (True, ""))
    monkeypatch.setattr(runner, "_pick_working_direct_dns", lambda: "udp://1.1.1.1")
    monkeypatch.setattr(sr, "resolve_server_ipv4s", lambda _h: ["203.0.113.10"])
    monkeypatch.setattr(sr, "_graceful_stop_process", lambda proc, timeout=3.5: proc.stop(0))

    wait_entered = threading.Event()
    observed_timeouts: list[float] = []

    def fake_spawn(_core: Path, _payload: bytes) -> _FakeProc:
        return _FakeProc()

    def slow_wait(proc, clash_port, clash_secret, timeout, startup_lines=None, startup_lock=None):
        observed_timeouts.append(timeout)
        wait_entered.set()
        # Simulate real _wait_until_ready polling _stopping_event
        return runner._stopping_event.wait(5.0) is False and False

    monkeypatch.setattr(runner, "_spawn_core", fake_spawn)
    monkeypatch.setattr(runner, "_wait_until_ready", slow_wait)

    result_holder: list[dict[str, Any]] = []
    t = threading.Thread(target=lambda: result_holder.append(runner.connect(_trojan_profile())), daemon=True)
    t.start()

    assert wait_entered.wait(timeout=2.0)
    t0 = time.monotonic()
    # begin_shutdown must work without acquiring _lock (which connect() holds)
    runner.begin_shutdown()
    assert runner._stopping_event.is_set() is True
    t.join(timeout=2.0)
    elapsed = time.monotonic() - t0

    assert not t.is_alive()
    assert elapsed < 1.5
    assert observed_timeouts == [20.0]
    assert result_holder[0]["ok"] is False
    assert not any(src == "ERROR" for src, _ in logs)


@pytest.mark.parametrize("exit_code", [1073807364, -1073807364])
def test_watch_process_treats_console_shutdown_exit_code_as_benign(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exit_code: int
):
    runner, logs, _fake_bin = _make_runner(tmp_path, tun_enabled=False)
    proc = _FakeProc()
    runner._proc = proc  # type: ignore[assignment]
    runner._active_profile = _trojan_profile()
    runner._connected_at = time.time()
    monkeypatch.setattr(runner, "_cleanup_windows_mdns_routes", lambda: None)

    t = threading.Thread(target=runner._watch_process, args=(proc,), daemon=True)
    t.start()
    proc.stop(exit_code)
    t.join(timeout=2.0)

    assert not t.is_alive()
    assert runner.get_status()["last_error"] is None
    assert not any(src == "ERROR" for src, _ in logs)


def test_watch_process_treats_windows_shutting_down_as_benign(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    runner, logs, _fake_bin = _make_runner(tmp_path, tun_enabled=False)
    proc = _FakeProc()
    runner._proc = proc  # type: ignore[assignment]
    runner._active_profile = _trojan_profile()
    monkeypatch.setattr(sr, "_is_windows_shutting_down", lambda: True)
    monkeypatch.setattr(runner, "_cleanup_windows_mdns_routes", lambda: None)

    t = threading.Thread(target=runner._watch_process, args=(proc,), daemon=True)
    t.start()
    proc.stop(1)
    t.join(timeout=2.0)

    assert runner.get_status()["last_error"] is None
    assert not any(src == "ERROR" for src, _ in logs)


def test_wait_until_ready_extends_on_open_interface_warning_and_extracts_warn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    runner, _logs, _fake_bin = _make_runner(tmp_path, tun_enabled=True)

    # 1. _extract_startup_error surfaces WARN when no ERROR/FATAL exists
    lines_warn_only = [
        "INFO[0000] router: started",
        "WARN[0012] open interface take too much time",
    ]
    assert runner._extract_startup_error(lines_warn_only, 1) == "WARN[0012] open interface take too much time"

    # Still prefers FATAL/ERROR over WARN when present
    lines_with_error = [
        "WARN[0005] open interface take too much time",
        "ERROR[0012] inbound/tun: access denied",
    ]
    assert runner._extract_startup_error(lines_with_error, 1) == "ERROR[0012] inbound/tun: access denied"

    # 2. _wait_until_ready extends past initial timeout up to max 30s when warning observed
    mono_now = [0.0]
    monkeypatch.setattr(sr.time, "monotonic", lambda: mono_now[0])
    monkeypatch.setattr(runner._stopping_event, "wait", lambda dt: mono_now.__setitem__(0, mono_now[0] + 5.0) or False)

    calls = [0]

    class _Resp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

    class _Opener:
        def open(self, req, timeout=0.4):
            calls[0] += 1
            # Succeed only after initial 20.0s timeout (during +10s grace window at t=25s)
            if mono_now[0] >= 25.0:
                return _Resp()
            raise OSError("not ready yet")

    monkeypatch.setattr(runner, "_build_loopback_opener", lambda: _Opener())
    proc = _FakeProc()
    startup_lines = ["WARN[0012] open interface take too much time"]
    startup_lock = threading.Lock()

    ok = runner._wait_until_ready(
        proc,  # type: ignore[arg-type]
        19090,
        "secret",
        timeout=20.0,
        startup_lines=startup_lines,
        startup_lock=startup_lock,
    )
    assert ok is True
    assert mono_now[0] >= 25.0


def test_sleep_wake_resilience_across_non_reality_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    runner, logs, fake_bin = _make_runner(tmp_path, tun_enabled=False)
    monkeypatch.setattr(runner, "find_core_binary", lambda: fake_bin)
    monkeypatch.setattr(runner, "validate_config", lambda cfg: (True, ""))
    monkeypatch.setattr(runner, "_pick_working_direct_dns", lambda: "udp://1.1.1.1")
    monkeypatch.setattr(sr, "resolve_server_ipv4s", lambda _h: ["203.0.113.10"])
    monkeypatch.setattr(sr, "_graceful_stop_process", lambda proc, timeout=3.5: proc.stop(0))
    monkeypatch.setattr(runner, "_cleanup_windows_mdns_routes", lambda: None)
    monkeypatch.setattr(runner, "_wait_network_after_resume", lambda timeout=15.0: True)

    spawned: list[_FakeProc] = []

    def fake_spawn(_core: Path, _payload: bytes) -> _FakeProc:
        p = _FakeProc()
        spawned.append(p)
        return p

    monkeypatch.setattr(runner, "_spawn_core", fake_spawn)
    monkeypatch.setattr(runner, "_wait_until_ready", lambda proc, *_a, **_kw: proc.poll() is None)
    monkeypatch.setattr(runner, "_verify_tunnel_connectivity", lambda proc, *_a, **_kw: (True, ""))

    res = runner.connect(_trojan_profile())
    assert res["ok"] is True
    # Sleep-jump monitor must be armed even for non-Reality profile
    assert runner._sleep_monitor_thread is not None
    assert runner._sleep_monitor_thread.is_alive()

    # Simulate suspend -> sing-box dies during standby -> suppress ERROR and defer to clean reconnect
    runner.on_power_suspend()
    assert runner.is_in_wake_grace() is True
    spawned[0].stop(1)
    # Give watcher thread a moment to process exit
    deadline = time.monotonic() + 2.0
    while runner._proc is not None and time.monotonic() < deadline:
        time.sleep(0.02)

    assert runner._power_reconnect_pending is True
    assert runner.get_status()["last_error"] is None
    assert not any(src == "ERROR" for src, _ in logs)

    # Simulate resume -> cleanly reconnects
    resume_res = runner.on_power_resume(wait_timeout=0.1)
    assert resume_res["ok"] is True
    assert resume_res["action"] == "reconnected"
    assert len(spawned) == 2
    assert runner.is_running is True
    runner.disconnect()


def test_sleep_jump_monitor_triggers_on_power_resume_when_wall_clock_jumps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    runner, _logs, _fake_bin = _make_runner(tmp_path, tun_enabled=False)
    runner._sleep_monitor_interval = 0.02
    runner._sleep_jump_threshold = 5.0
    proc = _FakeProc()
    stop_ev = threading.Event()

    mono_val = [100.0]
    wall_val = [1000.0]
    calls = [0]
    resumed = threading.Event()

    def fake_mono():
        mono_val[0] += 0.02
        return mono_val[0]

    def fake_wall():
        calls[0] += 1
        # Second wall read jumps +60s while monotonic only advanced 0.02s -> sleep detected!
        if calls[0] >= 2:
            return wall_val[0] + 60.0
        return wall_val[0]

    monkeypatch.setattr(sr.time, "monotonic", fake_mono)
    monkeypatch.setattr(sr.time, "time", fake_wall)
    monkeypatch.setattr(runner, "on_power_resume", lambda: resumed.set() or {"ok": True})

    t = threading.Thread(target=runner._watch_sleep_jump, args=(proc, stop_ev), daemon=True)
    t.start()
    try:
        assert resumed.wait(timeout=2.0) is True
    finally:
        stop_ev.set()
        proc.stop(0)
        t.join(timeout=2.0)


def test_app_hook_windows_power_events_dispatches_resume_on_daemon_thread(monkeypatch: pytest.MonkeyPatch):
    class _FakePowerModes:
        Suspend = "Suspend"
        Resume = "Resume"

    class _FakeEventSlot:
        def __init__(self) -> None:
            self.handlers: list[Any] = []

        def __iadd__(self, fn):
            self.handlers.append(fn)
            return self

    class _FakeSystemEvents:
        PowerModeChanged = _FakeEventSlot()

    fake_win32 = types.SimpleNamespace(PowerModes=_FakePowerModes, SystemEvents=_FakeSystemEvents)
    fake_ms = types.SimpleNamespace(Win32=fake_win32)
    monkeypatch.setitem(sys.modules, "Microsoft", fake_ms)
    monkeypatch.setitem(sys.modules, "Microsoft.Win32", fake_win32)
    monkeypatch.setattr(app_mod.os, "name", "nt")

    suspend_calls: list[str] = []
    resume_threads: list[tuple[str, bool]] = []
    resume_done = threading.Event()

    def on_suspend():
        suspend_calls.append("suspend")

    def on_resume():
        cur = threading.current_thread()
        resume_threads.append((cur.name, cur.daemon))
        resume_done.set()

    app_mod._hook_windows_power_events(on_suspend, on_resume)
    assert len(_FakeSystemEvents.PowerModeChanged.handlers) == 1
    handler = _FakeSystemEvents.PowerModeChanged.handlers[0]

    handler(None, types.SimpleNamespace(Mode=_FakePowerModes.Suspend))
    assert suspend_calls == ["suspend"]

    handler(None, types.SimpleNamespace(Mode=_FakePowerModes.Resume))
    assert resume_done.wait(timeout=2.0) is True
    assert resume_threads[0][1] is True
    assert resume_threads[0][0] != threading.main_thread().name
