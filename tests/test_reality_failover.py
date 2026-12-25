"""Black-box acceptance tests for VLESS Reality automatic failover (443 -> 2053)."""

from __future__ import annotations

import io
import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest

import core.singbox_runner as sr
from core.registry import AppContext, DEFAULT_ENGINE_SETTINGS
from core.singbox_runner import SingboxRunner
from modules.configs import parse_share_uri


class _FakeProc:
    """Minimal subprocess.Popen double for black-box SingboxRunner tests."""

    _next_pid = 40000

    def __init__(self, port: int) -> None:
        _FakeProc._next_pid += 1
        self.pid = _FakeProc._next_pid
        self.port = port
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
        self._lock = threading.Lock()

    def dispatch(self, event: str, *args: Any, **kwargs: Any) -> None:
        with self._lock:
            self.events.append((event, args))

    def count(self, event: str) -> int:
        with self._lock:
            return sum(1 for ev, _ in self.events if ev == event)


def _vless_reality_profile(port: int = 443) -> dict[str, Any]:
    return parse_share_uri(
        f"vless://11111111-2222-3333-4444-555555555555@207.244.199.55:{port}"
        "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=store.epicgames.com"
        "&fp=edge&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1a2b3c&type=tcp#RealityNode"
    )


def _non_reality_443_profile() -> dict[str, Any]:
    return {
        "id": "trojan-443",
        "name": "TrojanNode",
        "protocol": "trojan",
        "server": "207.244.199.55",
        "port": 443,
        "outbound": {
            "type": "trojan",
            "tag": "proxy",
            "server": "207.244.199.55",
            "server_port": 443,
            "password": "secret",
            "tls": {"enabled": True, "server_name": "example.com"},
        },
    }


def _wait_until(predicate, timeout: float = 3.0, step: float = 0.02) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(step)
    return bool(predicate())


def _setup_runner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    enable_failover: bool = True,
    reality_alt_port: int | None = 2053,
):
    base_dir = tmp_path / "app"
    data_dir = tmp_path / "data"
    (base_dir / "bin").mkdir(parents=True)
    data_dir.mkdir(parents=True)
    fake_bin = base_dir / "bin" / "sing-box.exe"
    fake_bin.write_bytes(b"MZ")

    ctx = AppContext(base_dir, data_dir=data_dir)
    settings = ctx.settings_store.load()
    engine = dict(DEFAULT_ENGINE_SETTINGS)
    engine["tun_enabled"] = False
    engine["health_check_interval"] = 0.03
    engine["failover_probe_interval"] = 0.03
    if enable_failover:
        engine["reality_failover_enabled"] = True
        engine["reality_alt_port"] = reality_alt_port
    settings["engine"] = engine
    ctx.settings_store.save(settings)

    registry = _RecordingRegistry()
    ctx.registry = registry  # type: ignore[assignment]

    runner = SingboxRunner(ctx)

    # Speed up watchdog interval regardless of whether it's a module constant or runner attribute.
    for attr in (
        "HEALTH_CHECK_INTERVAL",
        "WATCHDOG_INTERVAL",
        "DEFAULT_HEALTH_CHECK_INTERVAL",
        "FAILOVER_CHECK_INTERVAL",
    ):
        if hasattr(sr, attr):
            monkeypatch.setattr(sr, attr, 0.03)
    for attr in (
        "_health_check_interval",
        "health_check_interval",
        "_watchdog_interval",
        "watchdog_interval",
        "_health_probe_timeout",
        "health_probe_timeout",
    ):
        if hasattr(runner, attr):
            setattr(runner, attr, 0.03)

    spawned_ports: list[int] = []
    spawned_procs: list[_FakeProc] = []

    def fake_spawn(core: Path, payload: bytes) -> _FakeProc:
        cfg = json.loads(payload.decode("utf-8"))
        port = int(cfg["outbounds"][0]["server_port"])
        spawned_ports.append(port)
        proc = _FakeProc(port=port)
        spawned_procs.append(proc)
        return proc

    monkeypatch.setattr(sr, "_graceful_stop_process", lambda proc, timeout=3.5: proc.stop(0))
    monkeypatch.setattr(runner, "find_core_binary", lambda: fake_bin)
    monkeypatch.setattr(runner, "validate_config", lambda cfg: (True, ""))
    monkeypatch.setattr(runner, "_pick_working_direct_dns", lambda: "udp://1.1.1.1")
    monkeypatch.setattr(runner, "_apply_windows_mdns_routes", lambda *_a, **_kw: None)
    monkeypatch.setattr(runner, "_cleanup_windows_mdns_routes", lambda *_a, **_kw: None)
    monkeypatch.setattr(runner, "_spawn_core", fake_spawn)
    monkeypatch.setattr(runner, "_wait_until_ready", lambda proc, *_a, **_kw: proc.poll() is None)

    return runner, registry, spawned_ports, spawned_procs


def test_default_settings_disable_reality_failover(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    assert DEFAULT_ENGINE_SETTINGS["reality_failover_enabled"] is False
    runner, _registry, spawned_ports, _procs = _setup_runner(
        tmp_path, monkeypatch, enable_failover=False
    )
    profile = _vless_reality_profile(port=443)
    monkeypatch.setattr(
        runner,
        "_verify_tunnel_connectivity",
        lambda *_a, **_kw: (False, "port 443 timed out"),
    )

    res = runner.connect(profile)
    assert res["ok"] is False
    assert spawned_ports == [443]
    assert runner.get_status()["connected"] is False


def test_connect_time_failover_443_to_2053(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    runner, registry, spawned_ports, _procs = _setup_runner(tmp_path, monkeypatch)
    profile = _vless_reality_profile(port=443)

    def fake_probe(proc: _FakeProc, _mixed_port: int, *, timeout: float = 6.0) -> tuple[bool, str]:
        if proc.port == 443:
            return False, "port 443 timed out"
        return True, ""

    monkeypatch.setattr(runner, "_verify_tunnel_connectivity", fake_probe)

    try:
        res = runner.connect(profile)
        assert res["ok"] is True, res
        assert spawned_ports == [443, 2053]

        status = runner.get_status()
        assert status["connected"] is True
        assert status["runtime"]["active_port"] == 2053
        assert status["runtime"]["failover_active"] is True

        # Saved user profile must not be mutated in place
        assert profile["port"] == 443
        assert profile["outbound"]["server_port"] == 443
        assert registry.count("on_connected") == 1
        assert registry.count("on_disconnected") == 0
    finally:
        runner.disconnect()


def test_runtime_stall_watchdog_failover_443_to_2053(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    runner, registry, spawned_ports, _procs = _setup_runner(tmp_path, monkeypatch)
    profile = _vless_reality_profile(port=443)
    stalled = threading.Event()

    def fake_probe(proc: _FakeProc, _mixed_port: int, *, timeout: float = 6.0) -> tuple[bool, str]:
        if proc.port == 443 and stalled.is_set():
            return False, "0 B/s stall on 443"
        return True, ""

    monkeypatch.setattr(runner, "_verify_tunnel_connectivity", fake_probe)

    try:
        res = runner.connect(profile)
        assert res["ok"] is True, res
        assert runner.get_status()["runtime"]["active_port"] == 443
        assert runner.get_status()["runtime"]["failover_active"] is False

        # Trigger runtime stall on port 443; 2 consecutive probe failures should trigger failover.
        stalled.set()

        switched = _wait_until(
            lambda: runner.get_status()["runtime"].get("active_port") == 2053,
            timeout=4.0,
        )
        assert switched is True, f"Expected failover to 2053, status={runner.get_status()}"
        assert spawned_ports == [443, 2053]
        assert runner.get_status()["connected"] is True
        assert runner.get_status()["runtime"]["failover_active"] is True
        # Seamless failover must not emit a spurious on_disconnected.
        assert registry.count("on_disconnected") == 0
    finally:
        runner.disconnect()


def test_user_disconnect_cancels_watchdog_no_reconnect(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    runner, _registry, spawned_ports, _procs = _setup_runner(tmp_path, monkeypatch)
    profile = _vless_reality_profile(port=443)
    stalled = threading.Event()

    def fake_probe(proc: _FakeProc, _mixed_port: int, *, timeout: float = 6.0) -> tuple[bool, str]:
        if proc.port == 443 and stalled.is_set():
            return False, "0 B/s stall"
        return True, ""

    monkeypatch.setattr(runner, "_verify_tunnel_connectivity", fake_probe)

    res = runner.connect(profile)
    assert res["ok"] is True

    stalled.set()
    runner.disconnect()
    time.sleep(0.2)

    assert runner.is_running is False
    assert runner.get_status()["connected"] is False
    assert spawned_ports == [443]


def test_runtime_failover_failure_cleans_up_and_disconnects(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    runner, registry, spawned_ports, _procs = _setup_runner(tmp_path, monkeypatch)
    profile = _vless_reality_profile(port=443)
    outage = threading.Event()

    def fake_probe(proc: _FakeProc, _mixed_port: int, *, timeout: float = 6.0) -> tuple[bool, str]:
        if outage.is_set():
            return False, f"total outage on port {proc.port}"
        return True, ""

    monkeypatch.setattr(runner, "_verify_tunnel_connectivity", fake_probe)

    try:
        res = runner.connect(profile)
        assert res["ok"] is True
        assert runner.get_status()["runtime"]["active_port"] == 443

        outage.set()

        disconnected = _wait_until(
            lambda: (not runner.is_running) and registry.count("on_disconnected") >= 1,
            timeout=4.0,
        )
        assert disconnected is True, f"Expected clean disconnect on double failure, status={runner.get_status()}"
        assert spawned_ports == [443, 2053]
        status = runner.get_status()
        assert status["connected"] is False
        assert status["last_error"]
        assert not runner._session_marker_path.exists()
    finally:
        runner.disconnect()


@pytest.mark.parametrize(
    "profile,expected_port",
    [
        (_vless_reality_profile(port=2053), 2053),
        (_non_reality_443_profile(), 443),
    ],
)
def test_non_reality_or_already_alt_port_no_spurious_failover(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    profile: dict[str, Any],
    expected_port: int,
):
    runner, _registry, spawned_ports, _procs = _setup_runner(tmp_path, monkeypatch)
    monkeypatch.setattr(
        runner,
        "_verify_tunnel_connectivity",
        lambda *_a, **_kw: (False, "probe failed"),
    )

    res = runner.connect(profile)
    assert res["ok"] is False
    assert spawned_ports == [expected_port]
    assert runner.get_status()["connected"] is False
