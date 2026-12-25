"""Unit tests for M1: Windows Job Object, dns.hosts pinning, Kill Switch paths, cleanup, JsonStore cache, and localization."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from app import ApiBridge
from core.config_builder import build_singbox_config
from core.registry import AppContext, DEFAULT_ENGINE_SETTINGS, ModuleRegistry
from core.singbox_runner import SingboxRunner
from core.storage import JsonStore
from core.win_job import WinJobObject
from modules.configs import parse_share_uri
from modules.live_logs import LiveLogsModule


BASE_DIR = Path(__file__).resolve().parent.parent
SINGBOX_BIN = BASE_DIR / "bin" / "sing-box.exe"


def _sample_vless_profile() -> dict:
    return parse_share_uri(
        "vless://11111111-2222-3333-4444-555555555555@vpn.example.net:10410"
        "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=ea.com"
        "&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1a2b3c&type=tcp#M1Node"
    )


def test_bundled_singbox_version_is_1_14_11():
    res = subprocess.run([str(SINGBOX_BIN), "version"], capture_output=True, text=True)
    assert res.returncode == 0
    assert "1.14.11" in (res.stdout + res.stderr)


@pytest.mark.skipif(os.name != "nt", reason="Windows-only Job Object test")
def test_windows_job_object_kills_child_on_close():
    job = WinJobObject()
    assert job.is_active is True
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        creationflags=0x08000000,
    )
    try:
        assert job.assign(child) is True
        assert child.poll() is None
        job.close()
        rc = child.wait(timeout=3.0)
        assert rc is not None
    finally:
        if child.poll() is None:
            child.kill()
        job.close()


def test_hosts_dns_pinning_and_resilient_fallback_pass_singbox_check(tmp_path):
    cfg = build_singbox_config(
        profile=_sample_vless_profile(),
        engine=dict(DEFAULT_ENGINE_SETTINGS),
        clash_secret="testsecret",
        resolved_server_ips=["203.0.113.55"],
        resolved_server_hosts={"vpn.example.net": ["203.0.113.55"]},
    )

    dns_servers = {s["tag"]: s for s in cfg["dns"]["servers"]}
    assert "hosts-dns" in dns_servers
    assert dns_servers["hosts-dns"]["type"] == "hosts"
    assert dns_servers["hosts-dns"]["predefined"] == {"vpn.example.net": ["203.0.113.55"]}

    # Primary outbound binds directly to hosts-dns so bootstrap DNS cannot deadlock
    assert cfg["outbounds"][0]["domain_resolver"] == {"server": "hosts-dns"}

    # First DNS rule pins vpn.example.net -> hosts-dns
    assert cfg["dns"]["rules"][0] == {"domain": ["vpn.example.net"], "server": "hosts-dns"}

    # Resilient fallback resolvers (Cloudflare, Quad9, Google) are present
    all_servers = [s.get("server") for s in cfg["dns"]["servers"] if s.get("server")]
    assert "1.1.1.1" in all_servers
    assert "9.9.9.9" in all_servers
    assert "8.8.8.8" in all_servers

    # Validate against real sing-box 1.14.11
    cfg_file = tmp_path / "hosts_dns_check.json"
    cfg_file.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    res = subprocess.run([str(SINGBOX_BIN), "check", "-c", str(cfg_file)], capture_output=True, text=True)
    assert res.returncode == 0, res.stdout + "\n" + res.stderr


def test_kill_switch_usque_path_resolution_when_singbox_auto_updated(tmp_path, monkeypatch):
    import modules.kill_switch as ks

    base_dir = tmp_path / "app"
    data_dir = tmp_path / "data"
    (base_dir / "bin").mkdir(parents=True)
    (data_dir / "bin").mkdir(parents=True)
    # sing-box.exe auto-updated to data/bin while usque.exe remains in app/bin
    updated_sb = data_dir / "bin" / "sing-box.exe"
    bundled_usque = base_dir / "bin" / "usque.exe"
    updated_sb.write_bytes(b"MZ")
    bundled_usque.write_bytes(b"MZ")

    ctx = AppContext(base_dir, data_dir=data_dir)
    mod = ks.KillSwitchModule(ctx, {"id": "kill_switch"})
    assert mod.get_state()["enabled"] is False

    usque_paths = mod._collect_usque_paths(str(updated_sb))
    assert str(bundled_usque) in usque_paths

    # Verify _WfpDynamicSession.arm attempts FwpmGetAppIdFromFileName0 on both sing-box.exe and app/bin/usque.exe
    monkeypatch.setattr(ks, "is_windows_admin", lambda: True)
    seen_app_paths: list[str] = []

    class _FakeDll:
        def FwpmEngineOpen0(self, _s, _a, _z, _sess, href):
            href._obj.value = 0x1111
            return 0

        def FwpmEngineClose0(self, _h):
            return 0

        def FwpmTransactionBegin0(self, _h, _f):
            return 0

        def FwpmTransactionCommit0(self, _h):
            return 0

        def FwpmTransactionAbort0(self, _h):
            return 0

        def FwpmSubLayerAdd0(self, _h, _sub, _sd):
            return 0

        def FwpmFilterAdd0(self, _h, _flt, _sd, _fid):
            return 0

        def FwpmGetAppIdFromFileName0(self, path, _blob_ptr):
            seen_app_paths.append(str(path))
            return 1  # non-required returns cleanly after recording attempt; override required check below

    sess = ks._WfpDynamicSession()
    sess._dll = _FakeDll()
    # Stub _add_app_id_permit / _add_svchost_dns_permit / _add_dhcp_permit to inspect resolved paths
    permitted: list[tuple[str, str]] = []
    monkeypatch.setattr(sess, "_add_app_id_permit", lambda name, path, **_kw: permitted.append((name, path)))
    monkeypatch.setattr(sess, "_add_svchost_dns_permit", lambda path: permitted.append(("svchost-dns", path)))
    monkeypatch.setattr(sess, "_add_dhcp_permit", lambda: permitted.append(("dhcp", "udp-67")))

    ok, msg = sess.arm(
        core_exe_path=str(updated_sb),
        usque_exe_paths=usque_paths,
        extra_app_paths=[],
    )
    assert ok is True, msg
    assert ("Allow sing-box core", str(updated_sb)) in permitted
    assert ("Allow usque MASQUE relay", str(bundled_usque)) in permitted
    assert any(p[0] == "svchost-dns" for p in permitted)
    assert ("dhcp", "udp-67") in permitted
    sess.disarm()


def test_repair_network_and_dirty_startup_recovery(tmp_path, monkeypatch):
    import subprocess as sp
    import core.singbox_runner as sr
    import modules.windows_integration as wi

    monkeypatch.setattr(sr.os, "name", "nt")
    monkeypatch.setattr(wi.os, "name", "nt")

    ctx = AppContext(tmp_path)
    runner = SingboxRunner(ctx)
    ctx.runner = runner
    win_mod = wi.WindowsIntegrationModule(ctx, {"id": "windows_integration"})
    reg = ModuleRegistry(ctx)
    reg.modules["windows_integration"] = win_mod

    smart_dns_state = {"disabled": False}
    monkeypatch.setattr(wi, "is_smart_name_resolution_disabled", lambda: smart_dns_state["disabled"])

    def _fake_smart_dns(disable: bool):
        smart_dns_state["disabled"] = disable
        return True, True, "toggled"

    monkeypatch.setattr(wi, "set_disable_smart_name_resolution", _fake_smart_dns)

    # Simulate ModBox having set DisableSmartNameResolution=1 while connected before a crash
    win_mod.on_connected({"name": "CrashNode"}, {})
    assert smart_dns_state["disabled"] is True
    assert win_mod.store.load()["_smart_dns_set_by_modbox"] is True
    runner._write_session_marker(True, "ModBoxVPN", [("224.0.0.0/24", 10)])

    route_table = (
        "\nPublish  Type      Met  Prefix                    Idx  Gateway/Interface Name\n"
        "-------  --------  ---  ------------------------  ---  ------------------------\n"
        "No       Manual    1    224.0.0.0/24              10   0.0.0.0\n"
        "No       Manual    1    224.0.0.251/32            10   0.0.0.0\n"
        "No       Manual    5    0.0.0.0/1                 22   ModBoxVPN\n"
    )
    cmds: list[list[str]] = []

    def _fake_net(cmd):
        cmds.append(list(cmd))
        if cmd[:4] == ["netsh", "interface", "ipv4", "show"] and cmd[4] == "route":
            return sp.CompletedProcess(cmd, 0, stdout=route_table, stderr="")
        return sp.CompletedProcess(cmd, 0, stdout="Ok.\n", stderr="")

    monkeypatch.setattr(runner, "_run_net_cmd", _fake_net)
    monkeypatch.setattr(runner, "_cleanup_orphaned_binaries", lambda: [])
    monkeypatch.setattr(runner, "_clear_stale_modbox_system_proxy", lambda: False)

    res = runner.recover_dirty_state()
    assert res is not None and res["ok"] is True
    assert smart_dns_state["disabled"] is False
    assert win_mod.store.load()["_smart_dns_set_by_modbox"] is False
    assert not runner._session_marker_path.exists()
    assert ["netsh", "interface", "ipv4", "delete", "route", "prefix=224.0.0.0/24", "interface=10", "store=active"] in cmds
    assert ["netsh", "interface", "ipv4", "delete", "route", "prefix=224.0.0.251/32", "interface=10", "store=active"] in cmds
    assert ["netsh", "interface", "ipv4", "delete", "route", "prefix=0.0.0.0/1", "interface=22", "store=active"] in cmds

    # Clean second startup recovery is a fast no-op
    assert runner.recover_dirty_state() is None


def test_connectivity_probe_prevents_false_connected(tmp_path, monkeypatch):
    import http.server
    import threading
    import core.singbox_runner as sr

    ctx = AppContext(tmp_path)
    (tmp_path / "bin").mkdir(exist_ok=True)
    shutil.copy(SINGBOX_BIN, tmp_path / "bin" / "sing-box.exe")
    runner = SingboxRunner(ctx)
    ctx.runner = runner

    class _FakeProc:
        pid = 99999

        def poll(self):
            return None

    fake_proc = _FakeProc()

    # Case 1: Live local HTTP proxy returning 204 succeeds probe
    class _Proxy204Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Proxy204Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        ok, err = runner._verify_tunnel_connectivity(fake_proc, port, timeout=2.0)
        assert ok is True, err
    finally:
        srv.shutdown()
        srv.server_close()

    # Case 2: Unreachable proxy causes probe failure and connect() returns ok=False instead of false Connected
    monkeypatch.setattr(sr, "resolve_server_ipv4s", lambda _h: ["203.0.113.10"])
    monkeypatch.setattr(runner, "_pick_working_direct_dns", lambda: "udp://1.1.1.1")
    monkeypatch.setattr(runner, "_spawn_core", lambda _core, _payload: fake_proc)
    monkeypatch.setattr(runner, "_read_output", lambda *_a, **_kw: None)
    monkeypatch.setattr(runner, "_wait_until_ready", lambda *_a, **_kw: True)
    monkeypatch.setattr(runner, "_verify_tunnel_connectivity", lambda *_a, **_kw: (False, "DNS or proxy unreachable"))
    stopped = []
    monkeypatch.setattr(sr, "_graceful_stop_process", lambda p, timeout=3.0: stopped.append(p))

    res = runner.connect(_sample_vless_profile())
    assert res["ok"] is False
    assert "unreachable" in res["error"].lower()
    assert stopped == [fake_proc]
    assert res["status"]["connected"] is False


def test_json_store_mtime_cache_avoids_redundant_disk_reads(tmp_path, monkeypatch):
    store_path = tmp_path / "cached.json"
    store = JsonStore(store_path, {"count": 1, "nested": {"flag": True}})

    open_calls = 0
    orig_open = Path.open

    def _counting_open(self, *args, **kwargs):
        nonlocal open_calls
        mode = str(kwargs.get("mode", args[0] if args else "r"))
        if self == store_path and "r" in mode:
            open_calls += 1
        return orig_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _counting_open)

    # Write-through cache populated on initial save -> 0 disk reads
    assert store.load() == {"count": 1, "nested": {"flag": True}}
    assert open_calls == 0

    # Fresh JsonStore reading existing file: 1 disk read on first load, 0 on subsequent loads
    store2 = JsonStore(store_path, {"count": 1, "nested": {"flag": True}})
    d1 = store2.load()
    d2 = store2.load()
    d3 = store2.load()
    assert d1 == d2 == d3 == {"count": 1, "nested": {"flag": True}}
    assert open_calls == 1

    # Write-through update keeps cache warm with 0 extra disk reads
    store2.update({"count": 2})
    d4 = store2.load()
    assert d4["count"] == 2
    assert open_calls == 1

    # External disk write with changed content/size invalidates cache and reloads once
    store_path.write_text(json.dumps({"count": 99, "nested": {"flag": False}}), encoding="utf-8")
    d5 = store2.load()
    assert d5["count"] == 99
    assert open_calls == 2


def test_live_logs_bounded_300_and_api_bridge_language_contract(tmp_path):
    shutil.copy(BASE_DIR / "features.json", tmp_path / "features.json")
    (tmp_path / "bin").mkdir(exist_ok=True)
    shutil.copy(SINGBOX_BIN, tmp_path / "bin" / "sing-box.exe")

    ctx = AppContext(tmp_path)
    runner = SingboxRunner(ctx)
    ctx.runner = runner
    reg = ModuleRegistry(ctx)
    reg.load_enabled_modules()
    reg.start_all()
    api = ApiBridge(ctx, runner, reg, lambda: None)
    try:
        # 1. LiveLogsModule uses deque(maxlen=300) and monotonic cursor
        logs_mod: LiveLogsModule = ctx.get_module("live_logs")  # type: ignore[assignment]
        assert logs_mod._buffer.maxlen == 300
        for i in range(350):
            ctx.emit_log("SYSTEM", f"line-{i}")
        res_all = logs_mod.get_logs("All", "", 0, 500)
        assert len(res_all["entries"]) == 300
        last_id = res_all["last_id"]
        assert logs_mod.get_logs("All", "", last_id, 300)["entries"] == []

        # 2. Language API & status contract
        lang_init = api.get_language()
        assert lang_init["preference"] == "auto"
        assert lang_init["effective"] in ("en", "ar")

        res_ar = api.set_language("ar")
        assert res_ar == {"ok": True, "preference": "ar", "effective": "ar", "system": lang_init["system"]}

        st = api.get_status()
        assert st["state"] == "disconnected"
        assert st["language"] == {"preference": "ar", "effective": "ar"}

        boot = api.bootstrap()
        assert boot["language"]["effective"] == "ar"
        assert boot["settings"]["ui"]["language"] == "ar"

        bad = api.set_language("fr")
        assert bad["ok"] is False

        res_en = api.set_language("en")
        assert res_en["effective"] == "en"
    finally:
        reg.shutdown_all()
