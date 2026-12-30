"""Acceptance and unit tests for Windows Wintun ghost-adapter self-healing & shutdown hygiene."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

import core.helper_service as hs
import core.singbox_runner as sr
from core.config_builder import build_singbox_config
from core.helper_service import HelperCoreManager
from core.registry import AppContext, DEFAULT_ENGINE_SETTINGS
from core.singbox_runner import SingboxRunner

ROOT = Path(__file__).resolve().parent.parent
REAL_SINGBOX_BIN = ROOT / "bin" / "sing-box.exe"

LIVE_GHOST_FATAL = (
    "FATAL[0016] start service: start inbound: start inbound/tun[tun-in]: "
    "configure tun interface: (create adapter: Cannot create a file when that file already exists. "
    "| open existing adapter: Element not found.)"
)
LIVE_GHOST_WARNS = [
    "[CORE] WARN start inbound take too much time to finish!",
    "[CORE] WARN start inbound/tun[tun-in] take too much time to finish!",
    "[CORE] WARN inbound/tun[tun-in]: open interface take too much time to finish!",
    f"[CORE] {LIVE_GHOST_FATAL}",
]


class _FakeProc:
    _next_pid = 71000

    def __init__(
        self,
        *,
        stdout_lines: list[str] | None = None,
        exit_rc: int | None = None,
        auto_exit_on_read: bool = False,
    ) -> None:
        _FakeProc._next_pid += 1
        self.pid = _FakeProc._next_pid
        raw = ("\n".join(stdout_lines) + "\n").encode("utf-8") if stdout_lines else b""
        self.stdout: Any = io.BytesIO(raw)
        self.stdin = io.BytesIO()
        self._exit_event = threading.Event()
        self._rc: int | None = exit_rc
        self._auto_exit_on_read = auto_exit_on_read
        self.terminated = False
        self.killed = False
        if exit_rc is not None:
            self._exit_event.set()

    def poll(self) -> int | None:
        if self._auto_exit_on_read and self._rc is None:
            return 1
        return self._rc

    def wait(self, timeout: float | None = None) -> int:
        if self._auto_exit_on_read and self._rc is None:
            self._rc = 1
            self._exit_event.set()
        if not self._exit_event.wait(timeout=timeout):
            raise subprocess.TimeoutExpired(cmd="sing-box", timeout=timeout or 0)
        return self._rc if self._rc is not None else 0

    def terminate(self) -> None:
        self.terminated = True
        self.stop(0)

    def kill(self) -> None:
        self.killed = True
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


def _sample_vless_profile(port: int = 443) -> dict[str, Any]:
    return {
        "id": "vless-wintun",
        "name": "WintunNode",
        "protocol": "vless",
        "server": "203.0.113.10",
        "port": port,
        "outbound": {
            "type": "vless",
            "tag": "proxy",
            "server": "203.0.113.10",
            "server_port": port,
            "uuid": "00000000-0000-0000-0000-000000000001",
            "tls": {
                "enabled": True,
                "server_name": "ea.com",
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {
                    "enabled": True,
                    "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "short_id": "1a2b3c",
                },
            },
        },
    }


def _make_runner(
    tmp_path: Path,
    *,
    tun_enabled: bool = True,
    tun_interface_name: str = "ModBoxVPN",
) -> tuple[SingboxRunner, list[tuple[str, str]], Path]:
    base_dir = tmp_path / "app"
    data_dir = tmp_path / "data"
    (base_dir / "bin").mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    fake_bin = base_dir / "bin" / "sing-box.exe"
    fake_bin.write_bytes(b"MZ")

    ctx = AppContext(base_dir, data_dir=data_dir)
    settings = ctx.settings_store.load()
    engine = dict(DEFAULT_ENGINE_SETTINGS)
    engine["tun_enabled"] = tun_enabled
    engine["tun_interface_name"] = tun_interface_name
    settings["engine"] = engine
    ctx.settings_store.save(settings)
    ctx.registry = _RecordingRegistry()  # type: ignore[assignment]

    logs: list[tuple[str, str]] = []
    ctx.add_log_listener(lambda src, msg: logs.append((src, msg)))
    runner = SingboxRunner(ctx)
    ctx.runner = runner
    return runner, logs, fake_bin


def _extract_tun_ifname(config: dict[str, Any]) -> str | None:
    for inb in config.get("inbounds") or []:
        if isinstance(inb, dict) and inb.get("type") == "tun":
            return inb.get("interface_name")
    return None


# ---------------------------------------------------------------------------
# 1. _is_wintun_busy_error
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("err_text", "startup_lines"),
    [
        ("Cannot create a file when that file ALREADY EXISTS.", None),
        ("open existing adapter: Element Not Found.", None),
        ("OPEN EXISTING ADAPTER failed", None),
        ("FATAL[0016] configure tun interface: permission denied", None),
        ("create adapter: Access is denied", None),
        ("WARN inbound/tun[tun-in]: Open Interface Take Too Much Time to finish!", None),
        ("sing-box did not become ready in time", None),
        (
            "\x1b[31mFATAL[0016]\x1b[0m \x1b[33mCreate Adapter\x1b[0m failed",
            None,
        ),
        (
            "sing-box exited (code 1).",
            LIVE_GHOST_WARNS,
        ),
        (
            "",
            ["\x1b[33mWARN\x1b[0m inbound/tun[tun-in]: open interface take too much time"],
        ),
    ],
)
def test_is_wintun_busy_error_positive_cases(err_text: str, startup_lines: list[str] | None) -> None:
    assert sr._is_wintun_busy_error(err_text, startup_lines) is True


@pytest.mark.parametrize(
    ("err_text", "startup_lines"),
    [
        ("", None),
        ("", []),
        ("FATAL[0001] parse config: invalid outbound type", ["INFO starting sing-box"]),
        ("ERROR[0002] dial tcp 203.0.113.10:443: connection refused", None),
        ("authentication failed: invalid uuid", ["WARN handshake timeout"]),
    ],
)
def test_is_wintun_busy_error_negative_cases(err_text: str, startup_lines: list[str] | None) -> None:
    assert sr._is_wintun_busy_error(err_text, startup_lines) is False


# ---------------------------------------------------------------------------
# 2. _rotate_tun_interface_name & _apply_tun_interface_name
# ---------------------------------------------------------------------------


def test_rotate_tun_interface_name_sequence_truncation_and_sanitization() -> None:
    assert sr._rotate_tun_interface_name("ModBoxVPN", 0) == "ModBoxVPN"
    assert sr._rotate_tun_interface_name("ModBoxVPN", 1) == "ModBoxVPN-2"
    assert sr._rotate_tun_interface_name("ModBoxVPN", 2) == "ModBoxVPN-3"

    # Blank / whitespace fallback
    assert sr._rotate_tun_interface_name("", 0) == "ModBoxVPN"
    assert sr._rotate_tun_interface_name("   ", 1) == "ModBoxVPN-2"

    # Long name truncation <= 15 chars
    for attempt in (1, 2, 10):
        rotated = sr._rotate_tun_interface_name("VeryLongAdapterNameHere", attempt)
        assert len(rotated) <= 15
        assert rotated.endswith(f"-{attempt + 1}")
        assert not rotated.startswith("-")

    # Trailing '-' / '_' stripped before suffix
    trimmed = sr._rotate_tun_interface_name("CustomAdapter_-", 1)
    assert len(trimmed) <= 15
    assert trimmed == "CustomAdapter-2"

    # Invalid characters stripped; all-invalid falls back to ModBoxVPN
    cleaned = sr._rotate_tun_interface_name("Mod Box/VPN!@#", 1)
    assert cleaned == "ModBoxVPN-2"
    assert sr._rotate_tun_interface_name("!@#$%^&*()", 1) == "ModBoxVPN-2"


def test_apply_tun_interface_name_updates_config_and_runtime() -> None:
    cfg = {
        "inbounds": [
            {"type": "tun", "tag": "tun-in", "interface_name": "ModBoxVPN"},
            {"type": "mixed", "tag": "mixed-in", "listen_port": 12081},
        ]
    }
    runtime = {"tun_enabled": True, "tun_interface_name": "ModBoxVPN"}
    out = sr._apply_tun_interface_name(cfg, runtime, "ModBoxVPN-2")
    assert out is cfg
    assert runtime["tun_interface_name"] == "ModBoxVPN-2"
    assert _extract_tun_ifname(cfg) == "ModBoxVPN-2"


# ---------------------------------------------------------------------------
# 3. Direct elevated TUN retry with live FATAL[0016]
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("failures_before_success", [1, 2])
def test_direct_elevated_tun_retry_rotates_and_succeeds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failures_before_success: int,
) -> None:
    runner, logs, fake_bin = _make_runner(tmp_path, tun_enabled=True)
    monkeypatch.setattr(sr.os, "name", "nt")
    monkeypatch.setattr(sr, "_is_windows_admin", lambda: True)
    monkeypatch.setattr(runner, "find_core_binary", lambda: fake_bin)
    monkeypatch.setattr(runner, "validate_config", lambda _cfg: (True, "ok"))
    monkeypatch.setattr(runner, "_pick_working_direct_dns", lambda: "udp://1.1.1.1")
    monkeypatch.setattr(sr, "resolve_server_ipv4s", lambda _h: ["203.0.113.10"])
    monkeypatch.setattr(sr, "resolve_server_ipv6s", lambda _h: [])
    monkeypatch.setattr(sr, "_graceful_stop_process", lambda proc, timeout=3.5: proc.stop(0))
    monkeypatch.setattr(runner._stopping_event, "wait", lambda _t=None: False)

    orphan_cleanup_calls: list[int] = []
    ghost_cleanup_calls: list[list[str] | None] = []
    mdns_calls: list[str] = []
    marker_calls: list[tuple[bool, str]] = []
    spawned_configs: list[dict[str, Any]] = []

    monkeypatch.setattr(
        runner,
        "_cleanup_orphaned_singbox_processes",
        lambda exclude_pids=None: orphan_cleanup_calls.append(1) or [4242],
    )
    monkeypatch.setattr(
        runner,
        "_cleanup_ghost_wintun_adapters",
        lambda interface_names=None: ghost_cleanup_calls.append(list(interface_names) if interface_names else None) or True,
    )
    monkeypatch.setattr(runner, "_apply_windows_mdns_routes", lambda if_name: mdns_calls.append(if_name))

    orig_write_marker = runner._write_session_marker

    def spy_marker(active: bool, tun_if_name: str = "ModBoxVPN", mdns_routes: Any = None) -> None:
        marker_calls.append((active, tun_if_name))
        orig_write_marker(active, tun_if_name, mdns_routes)

    monkeypatch.setattr(runner, "_write_session_marker", spy_marker)
    monkeypatch.setattr(runner, "_cleanup_windows_mdns_routes", lambda: None)

    attempt_idx = [0]

    def fake_spawn(_core: Path, payload: bytes) -> _FakeProc:
        cfg = json.loads(payload.decode("utf-8"))
        spawned_configs.append(cfg)
        idx = attempt_idx[0]
        attempt_idx[0] += 1
        if idx < failures_before_success:
            return _FakeProc(stdout_lines=list(LIVE_GHOST_WARNS), exit_rc=1)
        return _FakeProc(stdout_lines=["INFO[0000] sing-box started"])

    def fake_wait(
        proc: _FakeProc,
        _clash_port: int,
        _clash_secret: str,
        *,
        timeout: float,
        startup_lines: list[str] | None = None,
        startup_lock: threading.Lock | None = None,
    ) -> bool:
        # Let _read_output finish consuming stdout lines
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            if startup_lines is not None:
                if startup_lock is not None:
                    with startup_lock:
                        has_lines = len(startup_lines) > 0
                else:
                    has_lines = len(startup_lines) > 0
                if has_lines:
                    break
            time.sleep(0.01)
        return proc.poll() is None

    monkeypatch.setattr(runner, "_spawn_core", fake_spawn)
    monkeypatch.setattr(runner, "_wait_until_ready", fake_wait)
    monkeypatch.setattr(runner, "_verify_tunnel_connectivity", lambda _p, _mp, timeout=6.0: (True, ""))

    res = runner.connect(_sample_vless_profile())
    assert res["ok"] is True

    expected_final_if = "ModBoxVPN-2" if failures_before_success == 1 else "ModBoxVPN-3"
    expected_sequence = (
        ["ModBoxVPN", "ModBoxVPN-2"]
        if failures_before_success == 1
        else ["ModBoxVPN", "ModBoxVPN-2", "ModBoxVPN-3"]
    )

    assert [_extract_tun_ifname(c) for c in spawned_configs] == expected_sequence
    assert len(orphan_cleanup_calls) == failures_before_success
    assert ghost_cleanup_calls == [[name] for name in expected_sequence[:-1]]

    assert _extract_tun_ifname(runner._last_config or {}) == expected_final_if
    assert res["status"]["runtime"]["tun_interface_name"] == expected_final_if
    assert mdns_calls == [expected_final_if]
    assert (True, expected_final_if) in marker_calls

    marker_disk = json.loads(runner._session_marker_path.read_text(encoding="utf-8"))
    assert marker_disk["active"] is True
    assert marker_disk["tun_interface"] == expected_final_if

    assert any(
        src == "SYSTEM" and expected_final_if in msg and "rotat" in msg.lower()
        for src, msg in logs
    )

    runner.disconnect()


# ---------------------------------------------------------------------------
# 4. Helper-managed non-elevated TUN retry
# ---------------------------------------------------------------------------


def test_helper_managed_non_elevated_tun_retry_rotates_and_writes_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, logs, fake_bin = _make_runner(tmp_path, tun_enabled=True)
    monkeypatch.setattr(sr.os, "name", "nt")
    monkeypatch.setattr(sr, "_is_windows_admin", lambda: False)
    monkeypatch.setattr(runner, "is_helper_available", lambda: True)
    monkeypatch.setattr(runner, "find_core_binary", lambda: fake_bin)
    monkeypatch.setattr(runner, "validate_config", lambda _cfg: (True, "ok"))
    monkeypatch.setattr(runner, "_pick_working_direct_dns", lambda: "udp://1.1.1.1")
    monkeypatch.setattr(sr, "resolve_server_ipv4s", lambda _h: ["203.0.113.10"])
    monkeypatch.setattr(sr, "resolve_server_ipv6s", lambda _h: [])
    monkeypatch.setattr(runner, "_apply_windows_mdns_routes", lambda _if: None)
    monkeypatch.setattr(runner, "_cleanup_windows_mdns_routes", lambda: None)
    monkeypatch.setattr(runner._stopping_event, "wait", lambda _t=None: False)

    helper_runtime_dir = tmp_path / "helper_rt"

    class _FakeHelperClient:
        def __init__(self) -> None:
            self.start_calls: list[dict[str, Any]] = []
            self.stop_calls = 0
            self._attempt = 0
            self._running_pid: int | None = None

        def start_core(
            self,
            config: dict[str, Any],
            *,
            tun: bool = True,
            cleanup_wintun: bool = False,
        ) -> dict[str, Any]:
            # Exercise real atomic config materialization on helper runtime dir
            hs.materialize_config_atomic(config, runtime_dir=helper_runtime_dir)
            idx = self._attempt
            self._attempt += 1
            self.start_calls.append(
                {
                    "config": json.loads(json.dumps(config)),
                    "tun": tun,
                    "cleanup_wintun": cleanup_wintun,
                }
            )
            self._running_pid = 8800 + idx
            return {"ok": True, "pid": self._running_pid}

        def status(self) -> dict[str, Any]:
            if self._attempt == 1:
                return {
                    "ok": True,
                    "running": False,
                    "pid": None,
                    "last_error": LIVE_GHOST_FATAL,
                    "recent_logs": list(LIVE_GHOST_WARNS),
                    "last_exit_code": 1,
                }
            return {
                "ok": True,
                "running": self._running_pid is not None,
                "pid": self._running_pid,
                "recent_logs": ["INFO[0000] sing-box started"],
                "last_exit_code": None,
            }

        def stop_core(self) -> dict[str, Any]:
            self.stop_calls += 1
            self._running_pid = None
            return {"ok": True}

    fake_helper = _FakeHelperClient()
    runner._helper = fake_helper  # type: ignore[assignment]

    wait_calls = [0]

    def fake_wait(
        _proc: Any,
        _clash_port: int,
        _clash_secret: str,
        *,
        timeout: float,
        startup_lines: list[str] | None = None,
        startup_lock: Any = None,
    ) -> bool:
        idx = wait_calls[0]
        wait_calls[0] += 1
        return idx >= 1

    monkeypatch.setattr(runner, "_wait_until_ready", fake_wait)
    monkeypatch.setattr(runner, "_verify_tunnel_connectivity", lambda _p, _mp, timeout=6.0: (True, ""))

    res = runner.connect(_sample_vless_profile())
    assert res["ok"] is True
    assert len(fake_helper.start_calls) == 2
    assert fake_helper.stop_calls >= 1

    assert _extract_tun_ifname(fake_helper.start_calls[0]["config"]) == "ModBoxVPN"
    assert fake_helper.start_calls[0]["cleanup_wintun"] is False

    assert _extract_tun_ifname(fake_helper.start_calls[1]["config"]) == "ModBoxVPN-2"
    assert fake_helper.start_calls[1]["cleanup_wintun"] is True

    # Materialized config.json on disk reflects rotated interface_name
    disk_cfg = json.loads((helper_runtime_dir / "config.json").read_text(encoding="utf-8"))
    assert _extract_tun_ifname(disk_cfg) == "ModBoxVPN-2"

    assert res["status"]["runtime"]["tun_interface_name"] == "ModBoxVPN-2"
    assert any(src == "SYSTEM" and "ModBoxVPN-2" in msg for src, msg in logs)

    runner.disconnect()


# ---------------------------------------------------------------------------
# 5. Non-TUN / non-Wintun errors do NOT rotate interface names
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tun_enabled", "stderr_line"),
    [
        (False, LIVE_GHOST_FATAL),
        (True, "FATAL[0001] parse config: invalid outbound configuration"),
        (True, "ERROR[0005] dial tcp 203.0.113.10:443: connection refused"),
    ],
)
def test_non_tun_or_non_wintun_error_does_not_rotate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tun_enabled: bool,
    stderr_line: str,
) -> None:
    runner, logs, fake_bin = _make_runner(tmp_path, tun_enabled=tun_enabled)
    monkeypatch.setattr(sr.os, "name", "nt")
    monkeypatch.setattr(sr, "_is_windows_admin", lambda: True)
    monkeypatch.setattr(runner, "find_core_binary", lambda: fake_bin)
    monkeypatch.setattr(runner, "validate_config", lambda _cfg: (True, "ok"))
    monkeypatch.setattr(runner, "_pick_working_direct_dns", lambda: "udp://1.1.1.1")
    monkeypatch.setattr(sr, "resolve_server_ipv4s", lambda _h: ["203.0.113.10"])
    monkeypatch.setattr(sr, "resolve_server_ipv6s", lambda _h: [])
    monkeypatch.setattr(sr, "_graceful_stop_process", lambda proc, timeout=3.5: proc.stop(1))

    spawn_count = [0]

    def fake_spawn(_core: Path, _payload: bytes) -> _FakeProc:
        spawn_count[0] += 1
        return _FakeProc(stdout_lines=[stderr_line], exit_rc=1)

    monkeypatch.setattr(runner, "_spawn_core", fake_spawn)
    monkeypatch.setattr(runner, "_wait_until_ready", lambda *_a, **_kw: False)

    res = runner.connect(_sample_vless_profile())
    assert res["ok"] is False
    assert spawn_count[0] == 1
    assert not any("ModBoxVPN-2" in msg for _src, msg in logs)


# ---------------------------------------------------------------------------
# 6. Orphan sing-box cleanup & scoped ghost Wintun cleanup
# ---------------------------------------------------------------------------


def test_cleanup_orphaned_singbox_processes_targets_only_modbox_orphans(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import psutil

    runner, _logs, fake_bin = _make_runner(tmp_path, tun_enabled=True)
    monkeypatch.setattr(sr.os, "name", "nt")

    modbox_bin_dir = fake_bin.parent
    data_bin_dir = runner.ctx.data_dir / "bin"
    data_bin_dir.mkdir(parents=True, exist_ok=True)

    active_proc = _FakeProc()
    runner._proc = active_proc  # type: ignore[assignment]

    class _PsutilStub:
        def __init__(self, pid: int, name: str, exe: str) -> None:
            self.pid = pid
            self.info = {"pid": pid, "name": name, "exe": exe}
            self.terminated = False
            self.killed = False

        def terminate(self) -> None:
            self.terminated = True

        def wait(self, timeout: float | None = None) -> int:
            return 0

        def kill(self) -> None:
            self.killed = True

    orphan_app = _PsutilStub(1111, "sing-box.exe", str(modbox_bin_dir / "sing-box.exe"))
    orphan_data = _PsutilStub(2222, "sing-box.exe", str(data_bin_dir / "sing-box.exe"))
    excluded_sb = _PsutilStub(3333, "sing-box.exe", str(modbox_bin_dir / "sing-box.exe"))
    active_sb = _PsutilStub(active_proc.pid, "sing-box.exe", str(modbox_bin_dir / "sing-box.exe"))
    foreign_sb = _PsutilStub(4444, "sing-box.exe", r"C:\Program Files\Karing\sing-box.exe")
    usque_proc = _PsutilStub(5555, "usque.exe", str(modbox_bin_dir / "usque.exe"))

    all_stubs = [orphan_app, orphan_data, excluded_sb, active_sb, foreign_sb, usque_proc]
    monkeypatch.setattr(psutil, "process_iter", lambda *_a, **_kw: iter(all_stubs))
    monkeypatch.setattr(
        runner,
        "_run_net_cmd",
        lambda _cmd: subprocess.CompletedProcess([], 0, stdout="", stderr=""),
    )

    killed = runner._cleanup_orphaned_singbox_processes(exclude_pids={3333})
    assert set(killed) == {1111, 2222}
    assert orphan_app.terminated is True
    assert orphan_data.terminated is True
    assert excluded_sb.terminated is False and excluded_sb.killed is False
    assert active_sb.terminated is False and active_sb.killed is False
    assert foreign_sb.terminated is False and foreign_sb.killed is False
    assert usque_proc.terminated is False and usque_proc.killed is False


def test_cleanup_ghost_wintun_adapters_safety_and_scoping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _logs, _fake_bin = _make_runner(tmp_path, tun_enabled=True)
    monkeypatch.setattr(sr.os, "name", "nt")

    # 1. Unprivileged -> immediate safe False no-op without calling pnputil
    monkeypatch.setattr(sr, "_is_windows_admin", lambda: False)
    called_cmds: list[list[str]] = []
    monkeypatch.setattr(
        sr.subprocess,
        "run",
        lambda cmd, **_kw: called_cmds.append(list(cmd)) or subprocess.CompletedProcess(cmd, 0, "", ""),
    )
    assert runner._cleanup_ghost_wintun_adapters(["ModBoxVPN"]) is False
    assert called_cmds == []

    # 2. Admin + pnputil timeout -> safe False no-op
    monkeypatch.setattr(sr, "_is_windows_admin", lambda: True)

    def raise_timeout(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=3.0)

    monkeypatch.setattr(sr.subprocess, "run", raise_timeout)
    assert runner._cleanup_ghost_wintun_adapters(["ModBoxVPN"]) is False

    # 3. Admin + mixed disconnected/active/third-party devices -> removes ONLY ModBoxVPN SWD\Wintun\*
    pnputil_output = "\n".join(
        [
            "Microsoft PnP Utility",
            "",
            r"Instance ID:                SWD\Wintun\{11111111-1111-1111-1111-111111111111}",
            "Device Description:         ModBoxVPN",
            "Class Name:                 Net",
            "Status:                     Disconnected",
            "",
            r"Instance ID:                SWD\Wintun\{B738A021-9842-444C-10B0-A4E3F65AB5B6}",
            "Device Description:         sing-tun Tunnel",
            "Class Name:                 Net",
            "Status:                     Disconnected",
            "",
            r"Instance ID:                SWD\Wintun\{33333333-3333-3333-3333-333333333333}",
            "Device Description:         Karing",
            "Class Name:                 Net",
            "Status:                     Disconnected",
            "",
            r"Instance ID:                SWD\Wintun\{55555555-5555-5555-5555-555555555555}",
            "Device Description:         ModBoxVPN",
            "Class Name:                 Net",
            "Status:                     Started",
            "",
            r"Instance ID:                SWD\MSRRAS\MS_PPPOEMINIPORT",
            "Device Description:         ModBoxVPN",
            "Class Name:                 Net",
            "Status:                     Disconnected",
        ]
    )

    removed_ids: list[str] = []

    def fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        if len(cmd) >= 2 and cmd[0].lower() == "pnputil":
            if "/enum-devices" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=pnputil_output, stderr="")
            if "/remove-device" in cmd:
                removed_ids.append(cmd[2])
                return subprocess.CompletedProcess(cmd, 0, stdout="Device removed successfully.", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(sr.subprocess, "run", fake_run)
    ok = runner._cleanup_ghost_wintun_adapters(["ModBoxVPN"])
    assert ok is True
    assert removed_ids == [r"SWD\Wintun\{11111111-1111-1111-1111-111111111111}"]


# ---------------------------------------------------------------------------
# 7. Shutdown hygiene, failover sync, repair_network() ordering, HelperCoreManager
# ---------------------------------------------------------------------------


def test_graceful_stop_process_skips_attach_console_on_helper_adapter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sr.os, "name", "nt")

    class _MockHelper:
        def __init__(self) -> None:
            self.stopped = False
            self.running = True

        def status(self) -> dict[str, Any]:
            return {"ok": True, "running": self.running, "pid": 9999}

        def stop_core(self) -> dict[str, Any]:
            self.stopped = True
            self.running = False
            return {"ok": True}

    helper = _MockHelper()
    adapter = sr._HelperProcAdapter(9999, helper)  # type: ignore[arg-type]

    subprocess_calls: list[Any] = []
    monkeypatch.setattr(
        sr.subprocess,
        "run",
        lambda *a, **kw: subprocess_calls.append(a) or subprocess.CompletedProcess([], 0),
    )

    sr._graceful_stop_process(adapter, timeout=1.0)  # type: ignore[arg-type]
    assert helper.stopped is True
    assert subprocess_calls == []


def test_disconnect_waits_for_exit_and_joins_reader_thread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _logs, _fake_bin = _make_runner(tmp_path, tun_enabled=True)
    proc = _FakeProc()
    runner._proc = proc  # type: ignore[assignment]
    runner._runtime = {"tun_enabled": True, "tun_interface_name": "ModBoxVPN-2"}

    reader_done = threading.Event()

    def fake_reader() -> None:
        time.sleep(0.08)
        reader_done.set()

    reader = threading.Thread(target=fake_reader, daemon=True)
    reader.start()
    runner._reader_thread = reader

    monkeypatch.setattr(sr, "_graceful_stop_process", lambda p, timeout=3.5: p.stop(0))
    monkeypatch.setattr(runner, "_cleanup_windows_mdns_routes", lambda: None)

    res = runner.disconnect()
    assert res["ok"] is True
    assert proc.poll() is not None
    assert reader_done.is_set()
    assert not reader.is_alive()
    assert runner._reader_thread is None


def test_repair_network_reads_rotated_tun_interface_before_disconnect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _logs, _fake_bin = _make_runner(tmp_path, tun_enabled=True)
    monkeypatch.setattr(sr.os, "name", "nt")
    monkeypatch.setattr(sr, "_is_windows_admin", lambda: True)
    monkeypatch.setattr(runner, "_cleanup_orphaned_binaries", lambda: [])
    monkeypatch.setattr(runner, "_cleanup_stale_nrpt_rules", lambda: True)
    monkeypatch.setattr(runner, "_clear_stale_modbox_system_proxy", lambda: False)
    monkeypatch.setattr(runner, "_revert_smart_dns_on_cleanup", lambda: False)
    monkeypatch.setattr(runner, "_cleanup_windows_mdns_routes", lambda: None)

    runner._runtime = {"tun_enabled": True, "tun_interface_name": "CustomTun-2"}
    runner._write_session_marker(True, "CustomTun-3")

    active_routes = [
        "No       Manual    5    0.0.0.0/1                 31   CustomTun-2",
        "No       Manual    5    128.0.0.0/1               31   CustomTun-2",
        "No       Manual    5    172.19.0.0/30             32   CustomTun-3",
    ]

    deleted_routes: list[tuple[str, str]] = []

    def fake_net_cmd(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        if cmd[:5] == ["netsh", "interface", "ipv4", "show", "route"]:
            header = "\n".join(
                [
                    "Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name",
                    "-------  --------  ---  ------------------------  ---  ------------------------",
                    *active_routes,
                ]
            )
            return subprocess.CompletedProcess(cmd, 0, stdout=header, stderr="")
        if cmd[:5] == ["netsh", "interface", "ipv4", "delete", "route"]:
            prefix = next((c.split("=", 1)[1] for c in cmd if c.startswith("prefix=")), "")
            iface = next((c.split("=", 1)[1] for c in cmd if c.startswith("interface=")), "")
            deleted_routes.append((prefix, iface))
            active_routes[:] = [
                ln for ln in active_routes if not (prefix in ln and f" {iface} " in f" {ln} ")
            ]
            return subprocess.CompletedProcess(cmd, 0, stdout="Ok.\n", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="Ok.\n", stderr="")

    monkeypatch.setattr(runner, "_run_net_cmd", fake_net_cmd)

    res = runner.repair_network()
    assert res["ok"] is True
    assert res["tun_routes_cleaned"] == 3
    assert ("0.0.0.0/1", "31") in deleted_routes
    assert ("128.0.0.0/1", "31") in deleted_routes
    assert ("172.19.0.0/30", "32") in deleted_routes


def test_perform_runtime_failover_syncs_tun_interface_without_double_suffix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _logs, fake_bin = _make_runner(tmp_path, tun_enabled=True)
    monkeypatch.setattr(sr.os, "name", "nt")
    monkeypatch.setattr(sr, "_is_windows_admin", lambda: True)
    monkeypatch.setattr(runner, "validate_config", lambda _cfg: (True, "ok"))
    monkeypatch.setattr(runner, "_apply_windows_mdns_routes", lambda _if: None)
    monkeypatch.setattr(runner, "_cleanup_windows_mdns_routes", lambda: None)
    monkeypatch.setattr(runner, "_cleanup_orphaned_singbox_processes", lambda **_kw: [])
    monkeypatch.setattr(runner, "_cleanup_ghost_wintun_adapters", lambda *_a, **_kw: False)
    monkeypatch.setattr(runner._stopping_event, "wait", lambda _t=None: False)
    monkeypatch.setattr(sr, "_graceful_stop_process", lambda proc, timeout=3.5: proc.stop(0))
    monkeypatch.setattr(runner, "_watch_process", lambda _proc: None)

    old_proc = _FakeProc()
    stop_event = threading.Event()
    runner._proc = old_proc  # type: ignore[assignment]
    runner._health_stop_event = stop_event
    # Simulate an initial connection that had rotated to ModBoxVPN-2
    runtime = {"tun_enabled": True, "tun_interface_name": "ModBoxVPN-2", "active_port": 443}
    runner._runtime = runtime

    engine = dict(DEFAULT_ENGINE_SETTINGS)
    engine["tun_enabled"] = True
    engine["tun_interface_name"] = "ModBoxVPN"

    spawned_ifnames: list[str | None] = []
    attempt = [0]

    def fake_spawn(_core: Path, payload: bytes) -> _FakeProc:
        cfg = json.loads(payload.decode("utf-8"))
        spawned_ifnames.append(_extract_tun_ifname(cfg))
        idx = attempt[0]
        attempt[0] += 1
        if idx == 0:
            return _FakeProc(stdout_lines=[LIVE_GHOST_FATAL], exit_rc=1)
        return _FakeProc(stdout_lines=["INFO[0000] failover started"])

    def fake_wait(proc: _FakeProc, *_a: Any, **_kw: Any) -> bool:
        time.sleep(0.03)
        return proc.poll() is None

    monkeypatch.setattr(runner, "_spawn_core", fake_spawn)
    monkeypatch.setattr(runner, "_wait_until_ready", fake_wait)
    monkeypatch.setattr(runner, "_verify_tunnel_connectivity", lambda _p, _mp, timeout=6.0: (True, ""))

    fallback_ctx = {
        "alt_port": 2053,
        "fallback_profile": _sample_vless_profile(2053),
        "instance_kwargs": {
            "core": fake_bin,
            "engine": engine,
            "runtime": runtime,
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

    assert spawned_ifnames == ["ModBoxVPN", "ModBoxVPN-2"]
    assert not any(name and "-2-2" in name for name in spawned_ifnames)
    assert runner._runtime["tun_interface_name"] == _extract_tun_ifname(runner._last_config or {})
    assert runner._runtime["tun_interface_name"] == "ModBoxVPN-2"
    assert runner._runtime["active_port"] == 2053
    assert runner._runtime["failover_active"] is True

    runner.disconnect()


def test_helper_core_manager_recent_logs_reset_watchdog_and_scoped_pnputil(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import psutil

    base_dir = tmp_path / "app"
    bin_dir = base_dir / "bin"
    bin_dir.mkdir(parents=True)
    sb = bin_dir / "sing-box.exe"
    payload = b"fake-sing-box-for-helper-tests"
    sb.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    (bin_dir / "sing-box.sha256").write_text(f"{digest}  sing-box.exe", encoding="utf-8")

    rt_dir = tmp_path / "helper_rt"
    mgr = HelperCoreManager(base_dir, runtime_dir=rt_dir)
    monkeypatch.setattr(hs.os, "name", "nt")
    monkeypatch.setattr(hs, "_is_pid_alive", lambda _pid: True)
    monkeypatch.setattr(psutil, "process_iter", lambda *_a, **_kw: iter([]))

    pnputil_output = "\n".join(
        [
            r"Instance ID:                SWD\Wintun\{AAAAAAAA-1111-1111-1111-111111111111}",
            "Device Description:         ModBoxVPN",
            "Status:                     Disconnected",
            "",
            r"Instance ID:                SWD\Wintun\{BBBBBBBB-2222-2222-2222-222222222222}",
            "Device Description:         Karing",
            "Status:                     Disconnected",
            "",
            r"Instance ID:                SWD\Wintun\{CCCCCCCC-3333-3333-3333-333333333333}",
            "Device Description:         sing-tun Tunnel",
            "Status:                     Disconnected",
        ]
    )
    removed_ids: list[str] = []

    def fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        if cmd and cmd[0].lower() == "pnputil":
            if "/enum-devices" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=pnputil_output, stderr="")
            if "/remove-device" in cmd:
                removed_ids.append(cmd[2])
                return subprocess.CompletedProcess(cmd, 0, stdout="Removed", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(hs.subprocess, "run", fake_run)

    spawned_procs: list[_FakeProc] = []

    def fake_popen(_cmd: list[str], **_kw: Any) -> _FakeProc:
        idx = len(spawned_procs)
        if idx == 0:
            p = _FakeProc(stdout_lines=list(LIVE_GHOST_WARNS), exit_rc=1)
        else:
            p = _FakeProc(stdout_lines=["INFO[0000] rotated tun started"])
        spawned_procs.append(p)
        return p

    monkeypatch.setattr(hs.subprocess, "Popen", fake_popen)

    cfg_0 = {
        "inbounds": [{"type": "tun", "tag": "tun-in", "interface_name": "ModBoxVPN"}],
        "log": {"level": "info"},
    }
    res_0 = mgr.handle_request({"cmd": "start_core", "config": cfg_0, "tun": True}, caller_pid=1234)
    assert res_0["ok"] is True

    # Status preserves recent_logs & last_exit_code after fast exit
    st_0 = mgr.handle_request({"cmd": "status"}, caller_pid=1234)
    assert st_0["ok"] is True
    assert st_0["running"] is False
    assert st_0["last_exit_code"] == 1
    assert any("already exists" in ln.lower() for ln in st_0["recent_logs"])

    # Simulate watchdog detecting dead proc and clearing _proc while preserving logs/exit code
    time.sleep(1.15)
    st_after_wd = mgr.handle_request({"cmd": "status"}, caller_pid=1234)
    assert st_after_wd["running"] is False
    assert st_after_wd["last_exit_code"] == 1
    assert any("element not found" in ln.lower() for ln in st_after_wd["recent_logs"])

    # Attempt 1 with cleanup_wintun=True resets recent_logs/last_exit_code and scopes pnputil
    cfg_1 = {
        "inbounds": [{"type": "tun", "tag": "tun-in", "interface_name": "ModBoxVPN-2"}],
        "log": {"level": "info"},
    }
    res_1 = mgr.handle_request(
        {"cmd": "start_core", "config": cfg_1, "tun": True, "cleanup_wintun": True},
        caller_pid=1234,
    )
    assert res_1["ok"] is True
    assert removed_ids == [r"SWD\Wintun\{AAAAAAAA-1111-1111-1111-111111111111}"]

    st_1 = mgr.handle_request({"cmd": "status"}, caller_pid=1234)
    assert st_1["running"] is True
    assert st_1["last_exit_code"] is None
    assert not any("already exists" in ln.lower() for ln in st_1["recent_logs"])

    stop_res = mgr.handle_request({"cmd": "stop_core"}, caller_pid=1234)
    assert stop_res["ok"] is True
    assert spawned_procs[1].poll() is not None
    mgr.shutdown()


# ---------------------------------------------------------------------------
# 8. LIVE bin/sing-box.exe check on rotated TUN configs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("rotated_name", ["ModBoxVPN-2", "ModBoxVPN-3"])
def test_live_singbox_check_accepts_rotated_tun_interface_config(
    tmp_path: Path, rotated_name: str
) -> None:
    assert REAL_SINGBOX_BIN.exists(), f"Missing real sing-box.exe at {REAL_SINGBOX_BIN}"

    engine = dict(DEFAULT_ENGINE_SETTINGS)
    engine["tun_enabled"] = True
    engine["tun_interface_name"] = rotated_name

    cfg = build_singbox_config(
        profile=_sample_vless_profile(),
        engine=engine,
        clash_secret="wintun-check-secret",
        resolved_server_ips=["203.0.113.10"],
        resolved_server_hosts={"203.0.113.10": ["203.0.113.10"]},
    )
    assert _extract_tun_ifname(cfg) == rotated_name

    cfg_path = tmp_path / f"rotated_{rotated_name}.json"
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

    res = subprocess.run(
        [str(REAL_SINGBOX_BIN), "check", "-c", str(cfg_path)],
        capture_output=True,
        text=True,
        timeout=25,
    )
    assert res.returncode == 0, (
        f"sing-box check failed for {rotated_name}: stdout={res.stdout!r}, stderr={res.stderr!r}"
    )


# ---------------------------------------------------------------------------
# 9. Crash reporter suppression during Wintun self-healing recovery
# ---------------------------------------------------------------------------


def _attach_live_logs_spy(
    runner: SingboxRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Any, list[dict[str, Any]]]:
    import core.crash_reporter as cr
    import modules.live_logs as ll

    live_logs = ll.LiveLogsModule(runner.ctx, {})
    live_logs.on_start()

    uploaded: list[dict[str, Any]] = []
    reporter = cr.CrashReporter(
        data_dir=tmp_path / "crash_data",
        ingest_url="https://example.invalid/ingest",
        ingest_key="test-ingest-key",
    )

    def fake_upload_bytes(payload_bytes: bytes) -> bool:
        uploaded.append(json.loads(payload_bytes.decode("utf-8")))
        return True

    monkeypatch.setattr(reporter, "_upload_bytes", fake_upload_bytes)
    monkeypatch.setattr(
        ll,
        "report_error",
        lambda *, summary, stacktrace="", recent_logs=None: reporter.report_error(
            summary=summary,
            stacktrace=stacktrace,
            recent_logs=recent_logs,
            upload_async=False,
        ),
    )
    return live_logs, uploaded


def test_wintun_recovery_suppresses_crash_report_on_attempt1_direct_spawn_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _logs, fake_bin = _make_runner(tmp_path, tun_enabled=True)
    live_logs, uploaded = _attach_live_logs_spy(runner, tmp_path, monkeypatch)

    monkeypatch.setattr(sr.os, "name", "nt")
    monkeypatch.setattr(sr, "_is_windows_admin", lambda: True)
    monkeypatch.setattr(runner, "find_core_binary", lambda: fake_bin)
    monkeypatch.setattr(runner, "validate_config", lambda _cfg: (True, "ok"))
    monkeypatch.setattr(runner, "_pick_working_direct_dns", lambda: "udp://1.1.1.1")
    monkeypatch.setattr(sr, "resolve_server_ipv4s", lambda _h: ["203.0.113.10"])
    monkeypatch.setattr(sr, "resolve_server_ipv6s", lambda _h: [])
    monkeypatch.setattr(sr, "_graceful_stop_process", lambda proc, timeout=3.5: proc.stop(0))
    monkeypatch.setattr(runner._stopping_event, "wait", lambda _t=None: False)
    monkeypatch.setattr(runner, "_cleanup_orphaned_singbox_processes", lambda exclude_pids=None: [])
    monkeypatch.setattr(runner, "_cleanup_ghost_wintun_adapters", lambda interface_names=None: True)
    monkeypatch.setattr(runner, "_apply_windows_mdns_routes", lambda _if: None)
    monkeypatch.setattr(runner, "_cleanup_windows_mdns_routes", lambda: None)
    monkeypatch.setattr(runner, "_watch_process", lambda _proc: None)
    monkeypatch.setattr(runner, "_verify_tunnel_connectivity", lambda _p, _mp, timeout=6.0: (True, ""))

    attempt_idx = [0]

    def fake_spawn(_core: Path, _payload: bytes) -> _FakeProc:
        idx = attempt_idx[0]
        attempt_idx[0] += 1
        if idx == 0:
            return _FakeProc(stdout_lines=[LIVE_GHOST_FATAL], exit_rc=1)
        return _FakeProc(stdout_lines=["INFO[0000] sing-box started"])

    def fake_wait(proc: _FakeProc, *_a: Any, **_kw: Any) -> bool:
        time.sleep(0.03)
        return proc.poll() is None

    monkeypatch.setattr(runner, "_spawn_core", fake_spawn)
    monkeypatch.setattr(runner, "_wait_until_ready", fake_wait)

    res = runner.connect(_sample_vless_profile())
    assert res["ok"] is True
    assert uploaded == []
    assert runner.is_in_wintun_recovery() is False

    err_entries = live_logs.get_logs(category="Errors")["entries"]
    assert any("already exists" in e["message"].lower() for e in err_entries)

    runner.disconnect()


def test_wintun_recovery_suppresses_crash_report_on_attempt1_helper_managed_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _logs, fake_bin = _make_runner(tmp_path, tun_enabled=True)
    live_logs, uploaded = _attach_live_logs_spy(runner, tmp_path, monkeypatch)

    monkeypatch.setattr(sr.os, "name", "nt")
    monkeypatch.setattr(sr, "_is_windows_admin", lambda: False)
    monkeypatch.setattr(runner, "find_core_binary", lambda: fake_bin)
    monkeypatch.setattr(runner, "validate_config", lambda _cfg: (True, "ok"))
    monkeypatch.setattr(runner, "_pick_working_direct_dns", lambda: "udp://1.1.1.1")
    monkeypatch.setattr(sr, "resolve_server_ipv4s", lambda _h: ["203.0.113.10"])
    monkeypatch.setattr(sr, "resolve_server_ipv6s", lambda _h: [])
    monkeypatch.setattr(runner._stopping_event, "wait", lambda _t=None: False)
    monkeypatch.setattr(runner, "is_helper_available", lambda: True)
    monkeypatch.setattr(runner, "_apply_windows_mdns_routes", lambda _if: None)
    monkeypatch.setattr(runner, "_cleanup_windows_mdns_routes", lambda: None)
    monkeypatch.setattr(runner, "_watch_process", lambda _proc: None)
    monkeypatch.setattr(runner, "_verify_tunnel_connectivity", lambda _p, _mp, timeout=6.0: (True, ""))

    class _FakeHelper:
        def __init__(self) -> None:
            self.starts = 0

        def start_core(self, _cfg: dict[str, Any], tun: bool = True, cleanup_wintun: bool = False) -> dict[str, Any]:
            self.starts += 1
            return {"ok": True, "pid": 88000 + self.starts}

        def status(self) -> dict[str, Any]:
            if self.starts == 1:
                return {
                    "ok": True,
                    "running": False,
                    "pid": 88001,
                    "last_exit_code": 1,
                    "recent_logs": [LIVE_GHOST_FATAL],
                }
            return {
                "ok": True,
                "running": True,
                "pid": 88002,
                "last_exit_code": None,
                "recent_logs": ["INFO[0000] helper sing-box started"],
            }

        def stop_core(self) -> dict[str, Any]:
            return {"ok": True}

    runner._helper = _FakeHelper()  # type: ignore[assignment]
    monkeypatch.setattr(
        runner,
        "_wait_until_ready",
        lambda proc, *_a, **_kw: proc.poll() is None,
    )

    res = runner.connect(_sample_vless_profile())
    assert res["ok"] is True
    assert uploaded == []
    assert runner.is_in_wintun_recovery() is False

    err_entries = live_logs.get_logs(category="Errors")["entries"]
    assert any("already exists" in e["message"].lower() for e in err_entries)

    runner.disconnect()


def test_wintun_recovery_reports_once_when_all_attempts_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _logs, fake_bin = _make_runner(tmp_path, tun_enabled=True)
    _live_logs, uploaded = _attach_live_logs_spy(runner, tmp_path, monkeypatch)

    monkeypatch.setattr(sr.os, "name", "nt")
    monkeypatch.setattr(sr, "_is_windows_admin", lambda: True)
    monkeypatch.setattr(runner, "find_core_binary", lambda: fake_bin)
    monkeypatch.setattr(runner, "validate_config", lambda _cfg: (True, "ok"))
    monkeypatch.setattr(runner, "_pick_working_direct_dns", lambda: "udp://1.1.1.1")
    monkeypatch.setattr(sr, "resolve_server_ipv4s", lambda _h: ["203.0.113.10"])
    monkeypatch.setattr(sr, "resolve_server_ipv6s", lambda _h: [])
    monkeypatch.setattr(sr, "_graceful_stop_process", lambda proc, timeout=3.5: proc.stop(0))
    monkeypatch.setattr(runner._stopping_event, "wait", lambda _t=None: False)
    monkeypatch.setattr(runner, "_cleanup_orphaned_singbox_processes", lambda exclude_pids=None: [])
    monkeypatch.setattr(runner, "_cleanup_ghost_wintun_adapters", lambda interface_names=None: False)
    monkeypatch.setattr(runner, "_cleanup_windows_mdns_routes", lambda: None)

    def fake_spawn(_core: Path, _payload: bytes) -> _FakeProc:
        return _FakeProc(stdout_lines=[LIVE_GHOST_FATAL], exit_rc=1)

    def fake_wait(proc: _FakeProc, *_a: Any, **_kw: Any) -> bool:
        time.sleep(0.03)
        return proc.poll() is None

    monkeypatch.setattr(runner, "_spawn_core", fake_spawn)
    monkeypatch.setattr(runner, "_wait_until_ready", fake_wait)

    res = runner.connect(_sample_vless_profile())
    assert res["ok"] is False
    assert runner.is_in_wintun_recovery() is False
    assert len(uploaded) == 1
    assert "already exists" in uploaded[0]["summary"].lower()
    assert uploaded[0]["recent_logs"]


def test_non_wintun_fatal_reports_normally_even_during_wintun_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _logs, _fake_bin = _make_runner(tmp_path, tun_enabled=True)
    _live_logs, uploaded = _attach_live_logs_spy(runner, tmp_path, monkeypatch)

    runner._set_wintun_recovery_active(True)
    try:
        assert runner.is_in_wintun_recovery() is True
        runner.ctx.emit_log("CORE", "FATAL[0001] parse config: invalid outbound type")
    finally:
        runner._set_wintun_recovery_active(False)

    assert len(uploaded) == 1
    assert "invalid outbound type" in uploaded[0]["summary"].lower()

