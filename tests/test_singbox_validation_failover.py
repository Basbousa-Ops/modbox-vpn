"""Unit tests for sing-box config validation timeout resilience and failover validation skip."""

from __future__ import annotations

import io
import subprocess
import threading
from pathlib import Path
from typing import Any

import pytest

import core.singbox_runner as sr
from core.registry import AppContext, DEFAULT_ENGINE_SETTINGS
from core.singbox_runner import SingboxRunner


class _FakeProc:
    _next_pid = 60000

    def __init__(self) -> None:
        _FakeProc._next_pid += 1
        self.pid = _FakeProc._next_pid
        self.stdout = io.BytesIO(b"")
        self.stdin = io.BytesIO()
        self._exit_event = threading.Event()
        self._rc: int | None = None

    def poll(self) -> int | None:
        return self._rc

    def wait(self, timeout: float | None = None) -> int:
        if not self._exit_event.wait(timeout=timeout):
            raise TimeoutError("FakeProc did not exit in time")
        return self._rc if self._rc is not None else 0

    def stop(self, rc: int = 0) -> None:
        if self._rc is None:
            self._rc = rc
        self._exit_event.set()


class _RecordingRegistry:
    def __init__(self) -> None:
        self.events: list[tuple[str, tuple[Any, ...]]] = []

    def dispatch(self, event: str, *args: Any, **kwargs: Any) -> None:
        self.events.append((event, args))


def _make_runner(tmp_path: Path, *, tun_enabled: bool = False) -> tuple[SingboxRunner, list[tuple[str, str]], Path]:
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


def _sample_profile(port: int = 443) -> dict[str, Any]:
    return {
        "id": "vless-1",
        "name": "RealityTest",
        "protocol": "vless",
        "server": "203.0.113.10",
        "port": port,
        "outbound": {
            "type": "vless",
            "tag": "proxy",
            "server": "203.0.113.10",
            "server_port": port,
            "uuid": "00000000-0000-0000-0000-000000000001",
        },
    }


def test_validate_config_passes_timeout_25(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner, _logs, fake_bin = _make_runner(tmp_path)
    monkeypatch.setattr(runner, "find_core_binary", lambda: fake_bin)

    captured_kwargs: dict[str, Any] = {}

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured_kwargs.update(kwargs)
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr(sr.subprocess, "run", fake_run)

    ok, msg = runner.validate_config({"log": {"level": "info"}})
    assert ok is True
    assert msg == "ok"
    assert captured_kwargs.get("timeout") == 25


def test_validate_config_timeout_logs_warning_and_proceeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, logs, fake_bin = _make_runner(tmp_path)
    monkeypatch.setattr(runner, "find_core_binary", lambda: fake_bin)

    def raise_timeout(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs.get("timeout", 25))

    monkeypatch.setattr(sr.subprocess, "run", raise_timeout)

    ok, msg = runner.validate_config({"log": {"level": "info"}})
    assert ok is True
    assert msg == "validation timed out; proceeding"
    assert any(level == "WARN" and "timed out" in text.lower() for level, text in logs)


def test_validate_config_nonzero_returncode_returns_false(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _logs, fake_bin = _make_runner(tmp_path)
    monkeypatch.setattr(runner, "find_core_binary", lambda: fake_bin)

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="invalid outbound config")

    monkeypatch.setattr(sr.subprocess, "run", fake_run)

    ok, msg = runner.validate_config({"log": {"level": "info"}})
    assert ok is False
    assert "invalid outbound config" in msg


def test_start_and_verify_instance_default_calls_validate_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _logs, fake_bin = _make_runner(tmp_path, tun_enabled=False)
    validate_called = False

    def fake_validate(_config: dict[str, Any]) -> tuple[bool, str]:
        nonlocal validate_called
        validate_called = True
        return True, "ok"

    fake_proc = _FakeProc()
    monkeypatch.setattr(runner, "validate_config", fake_validate)
    monkeypatch.setattr(sr, "build_singbox_config", lambda **_kwargs: {"log": {"level": "info"}})
    monkeypatch.setattr(runner, "_spawn_core", lambda _core, _payload: fake_proc)
    monkeypatch.setattr(runner, "_wait_until_ready", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(runner, "_verify_tunnel_connectivity", lambda *_args, **_kwargs: (True, ""))

    engine = dict(DEFAULT_ENGINE_SETTINGS, tun_enabled=False)
    ok, proc, cfg, err = runner._start_and_verify_instance(
        core=fake_bin,
        target_profile=_sample_profile(443),
        engine=engine,
        runtime={"tun_enabled": False, "tun_interface_name": "ModBoxVPN"},
        config_inputs={},
        ssh_relay_port=None,
        masque_relay_port=None,
        clash_secret="secret",
        resolved_ips=["203.0.113.10"],
        resolved_host_map={},
        resolved_direct_dns="udp://1.1.1.1",
        all_profiles=[],
        extra_ssh_relay_ports={},
        extra_masque_relay_ports={},
        mixed_port=10808,
        clash_port=9090,
    )

    assert validate_called is True
    assert ok is True
    assert proc is fake_proc
    assert cfg == {"log": {"level": "info"}}
    assert err == ""


def test_start_and_verify_instance_skip_validation_skips_validate_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _logs, fake_bin = _make_runner(tmp_path, tun_enabled=False)
    validate_called = False

    def fail_if_called(_config: dict[str, Any]) -> tuple[bool, str]:
        nonlocal validate_called
        validate_called = True
        return False, "should not be called"

    fake_proc = _FakeProc()
    monkeypatch.setattr(runner, "validate_config", fail_if_called)
    monkeypatch.setattr(sr, "build_singbox_config", lambda **_kwargs: {"log": {"level": "info"}})
    monkeypatch.setattr(runner, "_spawn_core", lambda _core, _payload: fake_proc)
    monkeypatch.setattr(runner, "_wait_until_ready", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(runner, "_verify_tunnel_connectivity", lambda *_args, **_kwargs: (True, ""))

    engine = dict(DEFAULT_ENGINE_SETTINGS, tun_enabled=False)
    ok, proc, cfg, err = runner._start_and_verify_instance(
        core=fake_bin,
        target_profile=_sample_profile(2053),
        engine=engine,
        runtime={"tun_enabled": False, "tun_interface_name": "ModBoxVPN"},
        config_inputs={},
        ssh_relay_port=None,
        masque_relay_port=None,
        clash_secret="secret",
        resolved_ips=["203.0.113.10"],
        resolved_host_map={},
        resolved_direct_dns="udp://1.1.1.1",
        all_profiles=[],
        extra_ssh_relay_ports={},
        extra_masque_relay_ports={},
        mixed_port=10808,
        clash_port=9090,
        skip_validation=True,
    )

    assert validate_called is False
    assert ok is True
    assert proc is fake_proc
    assert cfg == {"log": {"level": "info"}}
    assert err == ""


def test_perform_runtime_failover_passes_skip_validation_true(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _logs, fake_bin = _make_runner(tmp_path, tun_enabled=False)
    old_proc = _FakeProc()
    new_proc = _FakeProc()
    stop_event = threading.Event()
    runner._proc = old_proc  # type: ignore[assignment]
    runner._health_stop_event = stop_event
    runner._runtime = {"active_port": 443}

    observed_kwargs: dict[str, Any] = {}

    def fake_start_and_verify(**kwargs: Any) -> tuple[bool, Any, dict[str, Any], str]:
        observed_kwargs.update(kwargs)
        return True, new_proc, {"log": {"level": "info"}}, ""

    monkeypatch.setattr(sr, "_graceful_stop_process", lambda proc, timeout=3.0: proc.stop(0))
    monkeypatch.setattr(runner, "_cleanup_windows_mdns_routes", lambda: None)
    monkeypatch.setattr(runner, "_start_and_verify_instance", fake_start_and_verify)
    monkeypatch.setattr(runner, "_watch_process", lambda _proc: None)

    fb_profile = _sample_profile(2053)
    fallback_ctx = {
        "alt_port": 2053,
        "fallback_profile": fb_profile,
        "instance_kwargs": {
            "core": fake_bin,
            "engine": dict(DEFAULT_ENGINE_SETTINGS, tun_enabled=False),
            "runtime": {"tun_enabled": False},
            "config_inputs": {},
            "ssh_relay_port": None,
            "masque_relay_port": None,
            "clash_secret": "secret",
            "resolved_ips": ["203.0.113.10"],
            "resolved_host_map": {},
            "resolved_direct_dns": "udp://1.1.1.1",
            "all_profiles": [],
            "extra_ssh_relay_ports": {},
            "extra_masque_relay_ports": {},
            "mixed_port": 10808,
            "clash_port": 9090,
        },
    }

    runner._perform_runtime_failover(old_proc, stop_event, fallback_ctx)  # type: ignore[arg-type]

    assert observed_kwargs.get("skip_validation") is True
    assert observed_kwargs.get("target_profile") == fb_profile
    assert runner._proc is new_proc
    assert runner._runtime.get("active_port") == 2053
    assert runner._runtime.get("failover_active") is True
