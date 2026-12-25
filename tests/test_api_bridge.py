"""End-to-end tests of ApiBridge covering every UI-facing endpoint and module interaction."""

import shutil
from pathlib import Path

from app import ApiBridge
from core.registry import AppContext, ModuleRegistry
from core.singbox_runner import SingboxRunner


def test_full_api_bridge_workflow(tmp_path):
    root = Path(__file__).resolve().parent.parent
    shutil.copy(root / "features.json", tmp_path / "features.json")
    (tmp_path / "bin").mkdir(exist_ok=True)
    shutil.copy(root / "bin" / "sing-box.exe", tmp_path / "bin" / "sing-box.exe")

    ctx = AppContext(tmp_path)
    runner = SingboxRunner(ctx)
    ctx.runner = runner
    reg = ModuleRegistry(ctx)
    reg.load_enabled_modules()
    reg.start_all()
    api = ApiBridge(ctx, runner, reg, lambda: None)

    try:
        boot = api.bootstrap()
        assert boot["app_name"] == "ModBox VPN"
        assert "sing-box" in boot["core_version"].lower()
        assert len(boot["modules"]) == 13
        assert all(m["loaded"] for m in boot["modules"])

        # Import a VLESS REALITY link via JS API
        uri = (
            "vless://11111111-2222-3333-4444-555555555555@example.com:10410"
            "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=ea.com"
            "&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1a2b3c&type=tcp#BridgeNode"
        )
        imp = api.call_api("configs_import_text", [uri])
        assert imp["ok"] is True and imp["added"] == 1

        # Add website + app split-tunneling rules
        wres = api.call_api("split_add_website", ["https://www.youtube.com/watch?v=1", "auto", "direct"])
        assert wres["ok"] is True
        ares = api.call_api("split_add_app", ["steam.exe", "Steam", "direct"])
        assert ares["ok"] is True
        assert api.call_api("split_set_mode", ["bypass"])["ok"] is True

        # Add bandwidth limiter rule
        lres = api.call_api("limiter_add_rule", ["chrome.exe", 10, "Mbps"])
        assert lres["ok"] is True

        # Verify preview JSON redacts secrets AND includes website bypass rule
        prev = api.get_generated_config()
        assert prev["ok"] is True
        assert prev["config"]["outbounds"][0]["uuid"] == "***REDACTED***"
        assert any(
            "youtube.com" in (r.get("domain_suffix") or [])
            for r in prev["config"]["route"]["rules"]
        )

        # Run REAL `sing-box.exe check` via API!
        chk = api.validate_current_config()
        assert chk["ok"] is True, chk

        # Verify live logs, LAN state, Kill Switch probe, Running apps list, Engine settings save/reset
        logs = api.call_api("logs_get", ["All", "", 0, 50])
        assert logs["ok"] is True and len(logs["entries"]) >= 1
        assert "lan_ips" in api.call_api("lan_get")
        ks = api.call_api("killswitch_get")
        assert "armed" in ks
        procs = api.call_api("split_list_running_apps")
        assert isinstance(procs, list) and len(procs) > 0

        save_eng = api.save_engine_settings({"tun_mtu": 1420})
        assert save_eng["ok"] is True and save_eng["settings"]["engine"]["tun_mtu"] == 1420
        reset_eng = api.reset_engine_defaults()
        assert reset_eng["ok"] is True and reset_eng["settings"]["engine"]["tun_mtu"] == 1400

        # Verify bootstrap status already includes rich Dashboard fields (no 1.2s flash)
        assert "split_mode" in boot["status"]
        assert "kill_switch_armed" in boot["status"]
        assert "lan_running" in boot["status"]
        assert "speed" in boot["status"]
        assert "is_admin" in boot["status"]

        # Hot-disable a module and verify its API cleanly reports unavailable
        off = api.set_module_enabled("lan_proxy", False)
        assert off["ok"] is True
        missing = api.call_api("lan_get")
        assert missing["ok"] is False
    finally:
        reg.shutdown_all()


def test_pywebview_js_api_introspection_does_not_leak_internals(tmp_path):
    """Regression test: pywebview's inject_pywebview() must NOT walk ctx/window/native.

    Previously ApiBridge exposed public `self.ctx`, `self.runner`, `self.registry`
    which let pywebview recurse into `ctx.window.native` (live WinForms Form),
    deadlocking the WinForms UI thread + exploding on .NET Enum/ValueType boxing.
    """
    import json
    import re
    import threading
    import time
    from webview.event import Event, EventContainer
    from webview.util import inject_pywebview

    root = Path(__file__).resolve().parent.parent
    shutil.copy(root / "features.json", tmp_path / "features.json")
    (tmp_path / "bin").mkdir(exist_ok=True)
    shutil.copy(root / "bin" / "sing-box.exe", tmp_path / "bin" / "sing-box.exe")

    ctx = AppContext(tmp_path)
    runner = SingboxRunner(ctx)
    ctx.runner = runner
    reg = ModuleRegistry(ctx)
    reg.load_enabled_modules()
    reg.start_all()
    api = ApiBridge(ctx, runner, reg, lambda: None)

    native_accessed = []

    class ExplosiveFakeWinFormsForm:
        """Simulates WinForms BrowserForm + boxed .NET Enum infinite recursion."""

        def __dir__(self):
            return ["AccessibilityObject", "ModifierKeys", "CreateParams", "Handle"]

        def __getattr__(self, name):
            native_accessed.append(name)
            # Return a fresh object every time (like pythonnet boxed .NET Enum/Rectangle)
            return ExplosiveFakeWinFormsForm()

    ran_scripts: list[str] = []

    class FakeWindow:
        uid = "master"
        js_api_endpoint = None
        text_select = False
        zoomable = False
        draggable = False
        easy_drag = True
        frameless = False

        def __init__(self, js_api):
            self._js_api = js_api
            self._functions = {}
            self._expose_lock = threading.Lock()
            self.state = {}
            self.native = ExplosiveFakeWinFormsForm()
            self.events = EventContainer()
            self.events.before_load = Event(self, True)
            self.events._pywebviewready = Event(self)
            self.events.loaded = Event(self)

        def run_js(self, script: str):
            ran_scripts.append(script)

    fake_win = FakeWindow(api)
    ctx.window = fake_win
    # Also wire a cycle just like real pywebview Window <-> BrowserForm
    fake_win.self_ref = fake_win

    try:
        t0 = time.perf_counter()
        inject_pywebview("edgechromium", fake_win)
        assert fake_win.events.loaded.wait(timeout=1.0), "inject_pywebview hung!"
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.25, f"inject_pywebview took too long: {elapsed:.3f}s"
        assert native_accessed == [], f"Introspection leaked into window.native: {native_accessed}"

        # Extract the JSON func_list injected into finish.js
        finish_call = ran_scripts[-1]
        m = re.search(r"_createApi\(JSON\.parse\('(.+)'\)\)", finish_call)
        assert m, f"finish.js _createApi call missing in: {finish_call[:200]}"
        func_list = json.loads(m.group(1))
        func_names = {entry["func"] for entry in func_list}

        # Every exposed function must be a direct top-level method on ApiBridge
        assert all("." not in name for name in func_names), (
            f"Leaked nested internal attributes into pywebview API: "
            f"{sorted(n for n in func_names if '.' in n)[:10]}"
        )
        expected = {
            "bootstrap",
            "call_api",
            "get_status",
            "get_language",
            "set_language",
            "connect",
            "disconnect",
            "repair_network",
            "warp_generate_masque",
            "reconnect",
            "get_settings",
            "save_engine_settings",
            "reset_engine_defaults",
            "save_ui_settings",
            "get_generated_config",
            "validate_current_config",
            "list_modules",
            "set_module_enabled",
            "quit_app",
        }
        assert func_names == expected

        # Verify defensive _serializable = False guard on AppContext, ModuleRegistry, SingboxRunner
        assert getattr(ctx, "_serializable", True) is False
        assert getattr(reg, "_serializable", True) is False
        assert getattr(runner, "_serializable", True) is False

        # Verify SingboxRunner.get_core_version() caches after first call
        v1 = runner.get_core_version()
        t_cache0 = time.perf_counter()
        v2 = runner.get_core_version()
        t_cache = time.perf_counter() - t_cache0
        assert v1 == v2 and "sing-box" in v1.lower()
        assert t_cache < 0.02, f"Cached get_core_version() too slow: {t_cache:.3f}s"
    finally:
        reg.shutdown_all()


def test_runner_readiness_port_check_and_wfp_constants(tmp_path):
    """Regression tests for reconnect readiness, Windows port exclusivity, and WFP data type IDs."""
    import socket
    from core.singbox_runner import is_port_free
    import modules.kill_switch as ks

    ctx = AppContext(tmp_path)
    runner = SingboxRunner(ctx)

    # 1. _wait_until_ready MUST return False on timeout even if the process is still alive
    class _HungProc:
        def poll(self):
            return None

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen(1)
        busy_port = occupied.getsockname()[1]
        # Windows SO_EXCLUSIVEADDRUSE must report an occupied port as NOT free
        assert is_port_free(busy_port) is False

    # Use an unused port with no HTTP server so Clash API /version fails and times out
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        unused_port = s.getsockname()[1]
    assert runner._wait_until_ready(_HungProc(), unused_port, "secret", timeout=0.35) is False

    # 2. Verify Windows SDK fwptypes.h FWP_DATA_TYPE enum constants
    assert ks.FWP_BYTE_BLOB_TYPE == 12
    assert ks.FWP_V4_ADDR_MASK == 0x100
    assert ks.FWP_V6_ADDR_MASK == 0x101


def test_windows_integration_auto_applies_disable_smart_name_resolution(tmp_path, monkeypatch):
    """Verify WindowsIntegrationModule scopes DisableSmartNameResolution=1 strictly to connected sessions and reverts on disconnect."""
    import modules.windows_integration as wi

    calls: list[bool] = []
    state = {"disabled": False}

    monkeypatch.setattr(wi, "is_smart_name_resolution_disabled", lambda: state["disabled"])

    def _fake_set(disable: bool):
        calls.append(disable)
        state["disabled"] = disable
        msg = (
            "Applied DisableSmartNameResolution=1 (DNS leak protection)."
            if disable
            else "Reverted DisableSmartNameResolution to Windows default."
        )
        return True, True, msg

    monkeypatch.setattr(wi, "set_disable_smart_name_resolution", _fake_set)

    ctx = AppContext(tmp_path)
    mod = wi.WindowsIntegrationModule(ctx, {"id": "windows_integration"})
    # on_start must NOT force DisableSmartNameResolution=1 while disconnected
    mod.on_start()
    assert calls == []
    assert state["disabled"] is False

    # Connecting applies DisableSmartNameResolution=1
    mod.on_connected({"name": "Test"}, {})
    assert calls == [True]
    assert state["disabled"] is True

    # Calling on_connected again when already applied must be a no-op
    mod.on_connected({"name": "Test"}, {})
    assert calls == [True]

    # Disconnecting reverts DisableSmartNameResolution back to Windows default
    mod.on_disconnected()
    assert calls == [True, False]
    assert state["disabled"] is False


def test_vless_tls_mismatched_sni_sets_insecure_automatically():
    """SNI-spoofed TLS links (sni != server) must auto-enable tls.insecure unless explicitly disabled."""
    from core.config_builder import build_singbox_config
    from core.registry import DEFAULT_ENGINE_SETTINGS
    from modules.configs import parse_share_uri

    spoofed = parse_share_uri(
        "vless://11111111-2222-3333-4444-555555555555@node.example.net:38853"
        "?encryption=none&security=tls&sni=ea.com&fp=android&alpn=h3%2Ch2%2Chttp%2F1.1&type=tcp#SpoofSNI"
    )
    assert spoofed["outbound"]["tls"]["insecure"] is True

    # Explicit allowInsecure=0 must be respected
    strict = parse_share_uri(
        "vless://11111111-2222-3333-4444-555555555555@node.example.net:38853"
        "?encryption=none&security=tls&sni=ea.com&allowInsecure=0&type=tcp#Strict"
    )
    assert strict["outbound"]["tls"]["insecure"] is False

    # Matching SNI keeps default cert verification unless engine allow_insecure_tls is enabled
    matching = parse_share_uri(
        "vless://11111111-2222-3333-4444-555555555555@node.example.net:443"
        "?encryption=none&security=tls&sni=node.example.net&type=tcp#Matching"
    )
    assert "insecure" not in matching["outbound"]["tls"]

    # Legacy already-imported profile missing tls.insecure still gets auto-fixed by build_singbox_config
    legacy_profile = {
        "name": "Legacy",
        "protocol": "vless",
        "server": "node.example.net",
        "port": 38853,
        "outbound": {
            "type": "vless",
            "server": "node.example.net",
            "server_port": 38853,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": {"enabled": True, "server_name": "ea.com"},
        },
    }
    cfg = build_singbox_config(legacy_profile, dict(DEFAULT_ENGINE_SETTINGS), resolved_server_ips=["1.2.3.4"])
    assert cfg["outbounds"][0]["tls"]["insecure"] is True


def test_geosite_rule_set_direct_bypass_passes_singbox_check(tmp_path):
    """Verify geosite:youtube -> direct generates valid sing-box 1.14 rule_set & passes check."""
    import json
    import subprocess

    root = Path(__file__).resolve().parent.parent
    shutil.copy(root / "features.json", tmp_path / "features.json")
    (tmp_path / "bin").mkdir(exist_ok=True)
    singbox_bin = tmp_path / "bin" / "sing-box.exe"
    shutil.copy(root / "bin" / "sing-box.exe", singbox_bin)

    # Compile a minimal neutral geosite-youtube.srs offline (zero porn .srs in repo)
    assert not (root / "data" / "rule_sets" / "geosite-category-porn.srs").exists()
    srs_dir = tmp_path / "data" / "rule_sets"
    srs_dir.mkdir(parents=True, exist_ok=True)
    src_json = tmp_path / "geosite-youtube.json"
    src_json.write_text(
        json.dumps({"version": 2, "rules": [{"domain_suffix": ["youtube.com"]}]}),
        encoding="utf-8",
    )
    srs_dst = srs_dir / "geosite-youtube.srs"
    comp = subprocess.run(
        [str(singbox_bin), "rule-set", "compile", "-o", str(srs_dst), str(src_json)],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert comp.returncode == 0, comp.stdout + "\n" + comp.stderr
    assert srs_dst.exists() and srs_dst.stat().st_size > 8

    ctx = AppContext(tmp_path)
    runner = SingboxRunner(ctx)
    ctx.runner = runner
    reg = ModuleRegistry(ctx)
    reg.load_enabled_modules()
    reg.start_all()
    api = ApiBridge(ctx, runner, reg, lambda: None)
    try:
        uri = (
            "vless://11111111-2222-3333-4444-555555555555@example.com:10410"
            "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=ea.com"
            "&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1a2b3c&type=tcp#GeoTest"
        )
        assert api.call_api("configs_import_text", [uri])["ok"] is True
        wres = api.call_api("split_add_website", ["geosite:youtube", "auto", "direct"])
        assert wres["ok"] is True
        prev = api.get_generated_config()
        assert prev["ok"] is True
        cfg = prev["config"]
        assert any(rs["tag"] == "geosite-youtube" for rs in cfg["route"].get("rule_set", []))
        assert any(
            "geosite-youtube" in (r.get("rule_set") or []) and r.get("outbound") == "direct"
            for r in cfg["route"]["rules"]
        )
        assert any(
            "geosite-youtube" in (r.get("rule_set") or []) and r.get("server") == "direct-dns"
            for r in cfg["dns"]["rules"]
        )
        chk = api.validate_current_config()
        assert chk["ok"] is True, chk
    finally:
        reg.shutdown_all()


def test_updater_semver_check_and_ruleset_refresh(tmp_path, monkeypatch):
    """Verify UpdaterModule semver comparison, upstream check, and atomic .srs refresh."""
    import modules.updater as upd

    assert upd.parse_semver("sing-box version 1.14.4") == (1, 14, 4)
    assert upd.is_newer_version("1.15.0", "1.14.4") is True
    assert upd.is_newer_version("1.14.4", "1.14.4") is False
    assert upd.is_newer_version("0.14.2", "0.14.1") is True

    ctx = AppContext(tmp_path)
    runner = SingboxRunner(ctx)
    ctx.runner = runner
    mod = upd.UpdaterModule(ctx, {"id": "updater"})

    # Seed a cached .srs file
    rs_file = tmp_path / "data" / "rule_sets" / "geosite-youtube.srs"
    rs_file.parent.mkdir(parents=True, exist_ok=True)
    rs_file.write_bytes(b"SRS\x01oldpayload")

    monkeypatch.setattr(
        mod,
        "_fetch_json",
        lambda url, timeout=15.0: {
            "tag_name": "v9.9.9",
            "html_url": "https://github.com/SagerNet/sing-box/releases/tag/v9.9.9",
            "assets": [{"name": "sing-box-9.9.9-windows-amd64.zip", "browser_download_url": "https://example.invalid/sb.zip"}],
        },
    )

    def _fake_bytes(url, timeout=25.0, headers=None):
        if "wintun.net" in url:
            return b'<a href="builds/wintun-0.14.2.zip">wintun</a>'
        if url.endswith("geosite-youtube.srs"):
            return b"SRS\x01newpayload"
        return b""

    monkeypatch.setattr(mod, "_fetch_bytes", _fake_bytes)
    monkeypatch.setattr(mod, "_current_core_info", lambda: {"version": "1.14.4", "raw_version": "sing-box version 1.14.4", "path": ""})
    monkeypatch.setattr(mod, "_current_wintun_info", lambda: {"version": "0.14.1", "path": ""})

    chk = mod.check_now()
    assert chk["ok"] is True
    assert chk["summary"]["core"]["update_available"] is True
    assert chk["summary"]["core"]["latest"] == "9.9.9"
    assert chk["summary"]["wintun"]["update_available"] is True
    assert chk["summary"]["wintun"]["latest"] == "0.14.2"

    ref = mod.update_rulesets()
    assert ref["ok"] is True and ref["updated_count"] == 1
    assert rs_file.read_bytes() == b"SRS\x01newpayload"


def test_app_context_merges_new_bundled_modules_into_existing_user_features(tmp_path):
    """Upgrading an installed build must add new modules without clobbering user toggles."""
    import json

    install_dir = tmp_path / "install"
    user_dir = tmp_path / "user"
    install_dir.mkdir()
    user_dir.mkdir()

    bundled = {
        "app_name": "ModBox VPN",
        "version": "1.1.0",
        "modules": [
            {"id": "configs", "enabled": True, "class": "modules.configs.ConfigsModule"},
            {"id": "updater", "enabled": True, "class": "modules.updater.UpdaterModule"},
        ],
    }
    existing_user = {
        "app_name": "ModBox VPN",
        "version": "1.0.0",
        "modules": [
            {"id": "configs", "enabled": False, "class": "modules.configs.ConfigsModule"},
        ],
    }
    (install_dir / "features.json").write_text(json.dumps(bundled), encoding="utf-8")
    user_features = user_dir / "features.json"
    user_features.write_text(json.dumps(existing_user), encoding="utf-8")

    AppContext(install_dir, data_dir=user_dir / "data", features_path=user_features)
    merged = json.loads(user_features.read_text(encoding="utf-8"))
    by_id = {m["id"]: m for m in merged["modules"]}
    assert merged["version"] == "1.1.0"
    assert set(by_id) == {"configs", "updater"}
    assert by_id["configs"]["enabled"] is False
    assert by_id["updater"]["enabled"] is True


def test_autostart_task_xml_and_startup_autoconnect_retry(tmp_path, monkeypatch):
    """Verify XML task builder avoids battery/72h traps and startup auto-connect retries transient failure."""
    import threading
    import app as app_mod
    from modules.windows_integration import WindowsIntegrationModule

    xml = WindowsIntegrationModule._build_autostart_task_xml(
        command=r"C:\Program Files\ModBox VPN\ModBoxVPN.exe",
        arguments="--minimized",
        working_dir=r"C:\Program Files\ModBox VPN",
        run_highest=True,
    )
    assert "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>" in xml
    assert "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>" in xml
    assert "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>" in xml
    assert "<Delay>PT3S</Delay>" in xml
    assert "<RunLevel>HighestAvailable</RunLevel>" in xml
    assert r"<WorkingDirectory>C:\Program Files\ModBox VPN</WorkingDirectory>" in xml

    # Test auto-connect retries transient failure then succeeds
    ctx = AppContext(tmp_path)
    runner = SingboxRunner(ctx)
    ctx.runner = runner
    reg = ModuleRegistry(ctx)

    class _FakeConfigs:
        def get_profile(self, _pid=None):
            return {"id": "p1", "name": "TestNode", "server": "1.2.3.4", "port": 443}

    reg.modules["configs"] = _FakeConfigs()
    attempts = {"n": 0}

    class _FakeApi:
        def connect(self):
            attempts["n"] += 1
            if attempts["n"] < 3:
                return {"ok": False, "error": "transient boot error"}
            return {"ok": True}

    monkeypatch.setattr(app_mod, "_wait_for_network_ready", lambda *a, **kw: True)
    ok = app_mod._run_startup_auto_connect(
        _FakeApi(),
        ctx,
        threading.Event(),
        threading.Event(),
        retry_delays=(0.01, 0.01, 0.01),
        net_wait_timeout=0.1,
    )
    assert ok is True
    assert attempts["n"] == 3


def test_windows_mdns_route_pinning_and_cleanup(tmp_path, monkeypatch):
    """Verify physical LAN discovery, mDNS route pinning fallbacks, and cleanup on disconnect/exit."""
    import subprocess
    import core.singbox_runner as sr

    monkeypatch.setattr(sr.os, "name", "nt")

    ctx = AppContext(tmp_path)
    logs: list[tuple[str, str]] = []
    ctx.add_log_listener(lambda cat, msg: logs.append((cat, msg)))
    runner = SingboxRunner(ctx)

    iface_out = (
        "\nIdx     Met         MTU          State                Name\n"
        "---  ----------  ----------  ------------  ---------------------------\n"
        "  1          75  4294967295  connected     Loopback Pseudo-Interface 1\n"
        " 22           5        1400  connected     ModBoxVPN\n"
        " 15          35        1500  connected     Wi-Fi\n"
        " 10          25        1500  connected     Ethernet\n"
    )
    route_out = (
        "\nPublish  Type      Met  Prefix                    Idx  Gateway/Interface Name\n"
        "-------  --------  ---  ------------------------  ---  ------------------------\n"
        "No       Manual    0    0.0.0.0/0                  22  ModBoxVPN\n"
        "No       Manual    0    0.0.0.0/0                  15  192.168.2.1\n"
        "No       Manual    0    0.0.0.0/0                  10  192.168.1.1\n"
    )

    cmds: list[list[str]] = []

    def _fake_run(cmd, **kwargs):
        cmds.append(list(cmd))
        assert kwargs.get("creationflags") == sr.CREATE_NO_WINDOW
        if cmd[:4] == ["netsh", "interface", "ipv4", "show"]:
            stdout = iface_out if cmd[4] == "interfaces" else route_out
            return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")
        # For 224.0.0.0/24: add fails -> set succeeds
        if cmd[:4] == ["netsh", "interface", "ipv4", "add"] and "prefix=224.0.0.0/24" in cmd:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="already exists")
        # For 224.0.0.251/32: both netsh add and set fail -> route.exe ADD succeeds
        if cmd[:3] == ["netsh", "interface", "ipv4"] and "prefix=224.0.0.251/32" in cmd and cmd[3] in ("add", "set"):
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="invalid parameter")
        return subprocess.CompletedProcess(cmd, 0, stdout="Ok.\n", stderr="")

    monkeypatch.setattr(sr.subprocess, "run", _fake_run)

    runner._apply_windows_mdns_routes("ModBoxVPN")
    assert runner._mdns_routes == [("224.0.0.0/24", 10), ("224.0.0.251/32", 10)]
    assert [
        "netsh", "interface", "ipv4", "set", "route",
        "prefix=224.0.0.0/24", "interface=10", "nexthop=0.0.0.0", "metric=1", "store=active",
    ] in cmds
    assert [
        "route.exe", "ADD", "224.0.0.251", "MASK", "255.255.255.255", "0.0.0.0", "METRIC", "1", "IF", "10",
    ] in cmds
    assert any(
        cat == "SYSTEM" and "Pinned local mDNS (224.0.0.0/24, 224.0.0.251/32) to physical LAN interface #10." in msg
        for cat, msg in logs
    )

    cmds.clear()
    runner.disconnect()
    assert runner._mdns_routes == []
    assert cmds == [
        ["netsh", "interface", "ipv4", "delete", "route", "prefix=224.0.0.0/24", "interface=10", "store=active"],
        ["netsh", "interface", "ipv4", "delete", "route", "prefix=224.0.0.251/32", "interface=10", "store=active"],
    ]

    # Also verify unexpected exit cleanup in _watch_process
    class _FakeProc:
        def wait(self):
            return 1

    fake_proc = _FakeProc()
    runner._stopping = False
    runner._proc = fake_proc
    runner._mdns_routes = [("224.0.0.0/24", 10)]
    cmds.clear()
    runner._watch_process(fake_proc)
    assert runner._mdns_routes == []
    assert cmds == [
        ["netsh", "interface", "ipv4", "delete", "route", "prefix=224.0.0.0/24", "interface=10", "store=active"],
    ]


def test_defaults_ui_cleanup_and_safe_out_of_box_config():
    """Verify Kill Switch defaults OFF while Allow Insecure, strict_route, and auto_route default ON."""
    import modules.kill_switch as ks
    from core.registry import DEFAULT_ENGINE_SETTINGS, DEFAULT_UI_SETTINGS

    assert DEFAULT_ENGINE_SETTINGS["allow_insecure_tls"] is True
    assert DEFAULT_ENGINE_SETTINGS["tun_strict_route"] is True
    assert DEFAULT_ENGINE_SETTINGS["tun_auto_route"] is True
    assert DEFAULT_UI_SETTINGS["language"] == "auto"
    assert ks.DEFAULT_KS_DATA["enabled"] is False


def test_engine_settings_auto_route_enforcement_reset_and_v1310_migration(tmp_path):
    """Verify save_engine_settings, reset_engine_defaults, and one-time migrate_settings_v1310."""
    import json
    from core.registry import DEFAULT_SETTINGS, migrate_settings_v1310
    from core.storage import JsonStore

    root = Path(__file__).resolve().parent.parent
    shutil.copy(root / "features.json", tmp_path / "features.json")

    ctx = AppContext(tmp_path)
    runner = SingboxRunner(ctx)
    ctx.runner = runner
    reg = ModuleRegistry(ctx)
    reg.load_enabled_modules()
    api = ApiBridge(ctx, runner, reg, lambda: None)

    try:
        # 1. save_engine_settings forces tun_auto_route=True while honoring strict_route=False & allow_insecure_tls=False
        saved = api.save_engine_settings(
            {"tun_auto_route": False, "tun_strict_route": False, "allow_insecure_tls": False}
        )
        assert saved["ok"] is True
        eng = saved["settings"]["engine"]
        assert eng["tun_auto_route"] is True
        assert eng["tun_strict_route"] is False
        assert eng["allow_insecure_tls"] is False

        # 2. reset_engine_defaults restores all three to True and keeps settings_migration_v1310=True
        reset = api.reset_engine_defaults()
        assert reset["ok"] is True
        assert reset["settings"]["engine"]["tun_auto_route"] is True
        assert reset["settings"]["engine"]["tun_strict_route"] is True
        assert reset["settings"]["engine"]["allow_insecure_tls"] is True
        assert reset["settings"]["settings_migration_v1310"] is True
    finally:
        reg.shutdown_all()

    # 3. migrate_settings_v1310 upgrades legacy v1.3.9 settings once, handles corrupted non-dict engine,
    #    and never overwrites subsequent user toggles to False.
    legacy_path = tmp_path / "legacy_settings.json"
    legacy_path.write_text(
        json.dumps(
            {
                "engine": {
                    "tun_auto_route": False,
                    "tun_strict_route": False,
                    "allow_insecure_tls": False,
                    "tun_mtu": 1390,
                }
            }
        ),
        encoding="utf-8",
    )
    legacy_store = JsonStore(legacy_path, DEFAULT_SETTINGS)
    migrate_settings_v1310(legacy_store)
    migrated = legacy_store.load()
    assert migrated["settings_migration_v1310"] is True
    assert migrated["engine"]["tun_auto_route"] is True
    assert migrated["engine"]["tun_strict_route"] is True
    assert migrated["engine"]["allow_insecure_tls"] is True
    assert migrated["engine"]["tun_mtu"] == 1390

    # Simulate user toggling strict_route and allow_insecure_tls to False after migration
    legacy_store.update({"engine": {"tun_strict_route": False, "allow_insecure_tls": False}})
    migrate_settings_v1310(legacy_store)
    after_second = legacy_store.load()
    assert after_second["engine"]["tun_strict_route"] is False
    assert after_second["engine"]["allow_insecure_tls"] is False

    # Corrupted non-dict engine recovery
    corrupt_path = tmp_path / "corrupt_settings.json"
    corrupt_path.write_text(json.dumps({"engine": "broken-string"}), encoding="utf-8")
    corrupt_store = JsonStore(corrupt_path, DEFAULT_SETTINGS)
    migrate_settings_v1310(corrupt_store)
    repaired = corrupt_store.load()
    assert repaired["settings_migration_v1310"] is True
    assert isinstance(repaired["engine"], dict)
    assert repaired["engine"]["tun_auto_route"] is True
    assert repaired["engine"]["tun_strict_route"] is True
    assert repaired["engine"]["allow_insecure_tls"] is True


def test_v1310_ui_and_js_contracts():
    """Verify Exit IP dismiss button, ChatGPT dedup, strict-route/insecure UI, and removal of Wi-Fi/Hotkeys."""
    root = Path(__file__).resolve().parent.parent
    app_js = (root / "ui" / "app.js").read_text(encoding="utf-8")
    index_html = (root / "ui" / "index.html").read_text(encoding="utf-8")
    styles_css = (root / "ui" / "styles.css").read_text(encoding="utf-8")
    i18n_js = (root / "ui" / "i18n.js").read_text(encoding="utf-8")

    # Dismissible Exit IP box + stale-probe guard
    assert "btn-dash-health-close" in app_js
    assert "warpHealthSeq" in app_js
    assert ".warp-health-close" in styles_css

    # ChatGPT deduplication: no c.chatgpt pill emitted inside the ip_quality loop
    assert "c.chatgpt" not in app_js

    # Strict route toggle exists without an auto-route disable toggle
    assert 'id="eng-strict-route"' in index_html
    assert "eng-auto-route" not in index_html
    assert "eng-auto-route" not in app_js

    # Allow insecure description says (on by default) and not (off by default)
    assert "(on by default)" in index_html
    assert "(on by default)" in i18n_js
    assert "(off by default)" not in index_html
    assert "(off by default)" not in i18n_js

    # Removed Wi-Fi Auto-Bypass and Hotkeys references
    for removed_ref in ("win-wifi-section", "win-hotkeys-section", "renderWifiSettings", "renderHotkeysSettings"):
        assert removed_ref not in index_html
        assert removed_ref not in app_js


def test_api_bridge_get_status_includes_updater(tmp_path):
    root = Path(__file__).resolve().parent.parent
    shutil.copy(root / "features.json", tmp_path / "features.json")
    (tmp_path / "bin").mkdir(exist_ok=True)
    shutil.copy(root / "bin" / "sing-box.exe", tmp_path / "bin" / "sing-box.exe")

    ctx = AppContext(tmp_path)
    runner = SingboxRunner(ctx)
    ctx.runner = runner
    reg = ModuleRegistry(ctx)
    reg.load_enabled_modules()
    api = ApiBridge(ctx, runner, reg, lambda: None)

    st = api.get_status()
    assert "updater" in st
    assert isinstance(st["updater"], dict)
    assert st["updater"]["enabled"] is True
    assert "app_update_available" in st["updater"]
    assert "app_update_latest" in st["updater"]

