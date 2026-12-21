"""Tests for sing-box 1.14 config generation AND real `bin/sing-box.exe check` validation."""

from pathlib import Path
import ipaddress
import json
import subprocess

import pytest

from core.config_builder import (
    build_singbox_config,
    extract_referenced_split_profile_ids,
    split_outbound_tag,
)
from core.registry import AppContext, DEFAULT_ENGINE_SETTINGS
from core.singbox_runner import SingboxRunner
from modules.configs import parse_share_uri
from modules.split_tunnel import SplitTunnelModule, normalize_website_input


BASE_DIR = Path(__file__).resolve().parent.parent
SINGBOX_BIN = BASE_DIR / "bin" / "sing-box.exe"


def _singbox_check(tmp_path: Path, cfg: dict) -> None:
    assert SINGBOX_BIN.exists(), f"Missing {SINGBOX_BIN}"
    cfg_file = tmp_path / "test_config.json"
    cfg_file.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    res = subprocess.run([str(SINGBOX_BIN), "check", "-c", str(cfg_file)], capture_output=True, text=True)
    assert res.returncode == 0, f"sing-box check failed:\n{res.stdout}\n{res.stderr}\nConfig:\n{json.dumps(cfg, indent=2)}"


def _sample_vless_profile() -> dict:
    return parse_share_uri(
        "vless://11111111-2222-3333-4444-555555555555@example.com:10410"
        "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=ea.com"
        "&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1a2b3c&type=tcp#TestVLESS"
    )


def test_housevpn_fast_defaults_pass_singbox_check(tmp_path):
    cfg = build_singbox_config(
        profile=_sample_vless_profile(),
        engine=dict(DEFAULT_ENGINE_SETTINGS),
        clash_secret="testsecret",
        resolved_server_ips=["203.0.113.10"],
    )
    # Verify House VPN fast defaults are faithfully emitted
    tun = cfg["inbounds"][0]
    assert tun["type"] == "tun"
    assert tun["stack"] == "mixed"
    assert tun["mtu"] == 1400
    assert tun["endpoint_independent_nat"] is True
    excludes = tun["route_exclude_address"]
    for expected in (
        "203.0.113.10/32",
        "192.168.0.0/16",
        "10.0.0.0/8",
        "169.254.0.0/16",
        "127.0.0.0/8",
        "224.0.0.0/4",
        "255.255.255.255/32",
    ):
        assert expected in excludes
    exclude_nets = [ipaddress.ip_network(c) for c in excludes]
    assert not any(ipaddress.ip_address("172.19.0.1") in net for net in exclude_nets)
    assert any(ipaddress.ip_address("172.16.0.1") in net for net in exclude_nets)
    assert any(ipaddress.ip_address("172.31.255.1") in net for net in exclude_nets)
    assert cfg["dns"]["strategy"] == "ipv4_only"
    assert {"network": "udp", "port": 443, "protocol": "quic", "action": "reject"} in cfg["route"]["rules"]
    assert {"ip_version": 6, "action": "reject"} in cfg["route"]["rules"]

    _singbox_check(tmp_path, cfg)


def test_bypass_lan_off_and_ipv6_mdns_exclusions(tmp_path):
    eng_no_lan = dict(DEFAULT_ENGINE_SETTINGS)
    eng_no_lan["bypass_lan"] = False
    cfg_no_lan = build_singbox_config(
        profile=_sample_vless_profile(),
        engine=eng_no_lan,
        clash_secret="testsecret",
        resolved_server_ips=["203.0.113.10"],
    )
    assert cfg_no_lan["inbounds"][0]["route_exclude_address"] == ["203.0.113.10/32"]
    _singbox_check(tmp_path, cfg_no_lan)

    eng_v6 = dict(DEFAULT_ENGINE_SETTINGS)
    eng_v6["bypass_lan"] = True
    eng_v6["block_ipv6"] = False
    cfg_v6 = build_singbox_config(
        profile=_sample_vless_profile(),
        engine=eng_v6,
        clash_secret="testsecret",
        resolved_server_ips=["203.0.113.10"],
    )
    excludes_v6 = cfg_v6["inbounds"][0]["route_exclude_address"]
    assert "fe80::/10" in excludes_v6
    assert "ff00::/8" in excludes_v6
    _singbox_check(tmp_path, cfg_v6)


def test_kill_switch_allow_lan_permits_mdns(monkeypatch):
    import modules.kill_switch as ks

    monkeypatch.setattr(ks, "is_windows_admin", lambda: True)

    class _FakeWfpDll:
        def FwpmEngineOpen0(self, _srv, _authn, _authz, _sess, handle_ref):
            handle_ref._obj.value = 0x1234
            return 0

        def FwpmEngineClose0(self, _handle):
            return 0

        def FwpmTransactionBegin0(self, _handle, _flags):
            return 0

        def FwpmTransactionCommit0(self, _handle):
            return 0

        def FwpmTransactionAbort0(self, _handle):
            return 0

        def FwpmSubLayerAdd0(self, _handle, _sublayer, _sd):
            return 0

        def FwpmFilterAdd0(self, _handle, _flt, _sd, _fid):
            return 0

    sess = ks._WfpDynamicSession()
    sess._dll = _FakeWfpDll()

    v4_calls: list[tuple[str, int]] = []
    v6_calls: list[tuple[str, int]] = []
    orig_v4 = sess._add_v4_cidr_filter
    orig_v6 = sess._add_v6_cidr_filter

    def _spy_v4(name, field_key, cidr, action, weight):
        v4_calls.append((cidr, action))
        return orig_v4(name, field_key, cidr, action, weight)

    def _spy_v6(name, field_key, cidr, action, weight):
        v6_calls.append((cidr, action))
        return orig_v6(name, field_key, cidr, action, weight)

    monkeypatch.setattr(sess, "_add_v4_cidr_filter", _spy_v4)
    monkeypatch.setattr(sess, "_add_v6_cidr_filter", _spy_v6)

    ok, msg = sess.arm(core_exe_path="", tun_cidr_v4="172.19.0.1/30", allow_lan=True)
    try:
        assert ok is True, msg
        assert ("224.0.0.0/4", ks.FWP_ACTION_PERMIT) in v4_calls
        assert ("fe80::/10", ks.FWP_ACTION_PERMIT) in v6_calls
        assert ("ff02::/16", ks.FWP_ACTION_PERMIT) in v6_calls
    finally:
        sess.disarm()


def test_app_and_website_split_tunnel_bypass_and_proxy_only(tmp_path):
    split_bypass = {
        "mode": "bypass",
        "apps": [
            {"id": "1", "name": "Steam", "exe": "steam.exe", "action": "mode", "enabled": True},
            {"id": "2", "name": "Discord", "exe": "Discord.exe", "action": "proxy", "enabled": True},
        ],
        "websites": [
            {"id": "w1", "value": "bank.local.eg", "match_type": "domain_suffix", "action": "mode", "enabled": True},
            {"id": "w2", "value": "ads.badsite.com", "match_type": "domain", "action": "block", "enabled": True},
            {"id": "w3", "value": "198.51.100.0/24", "match_type": "ip_cidr", "action": "direct", "enabled": True},
        ],
    }
    cfg_bypass = build_singbox_config(
        profile=_sample_vless_profile(),
        engine=dict(DEFAULT_ENGINE_SETTINGS),
        split_tunnel=split_bypass,
        resolved_server_ips=["203.0.113.10"],
    )
    assert cfg_bypass["route"]["final"] == "proxy-out"
    # Bypassed website gets direct-dns rule too
    assert any(r.get("server") == "direct-dns" and "bank.local.eg" in (r.get("domain_suffix") or []) for r in cfg_bypass["dns"]["rules"])
    # Block website emits reject rule
    assert any(r.get("action") == "reject" and "ads.badsite.com" in (r.get("domain") or []) for r in cfg_bypass["route"]["rules"])
    # Bypass app emits direct process_name rule
    assert any(r.get("outbound") == "direct" and "steam.exe" in (r.get("process_name") or []) for r in cfg_bypass["route"]["rules"])
    _singbox_check(tmp_path, cfg_bypass)

    # Now test proxy_only mode
    split_proxy_only = dict(split_bypass, mode="proxy_only")
    cfg_po = build_singbox_config(
        profile=_sample_vless_profile(),
        engine=dict(DEFAULT_ENGINE_SETTINGS),
        split_tunnel=split_proxy_only,
        resolved_server_ips=["203.0.113.10"],
    )
    assert cfg_po["route"]["final"] == "direct"
    assert cfg_po["dns"]["final"] == "direct-dns"
    _singbox_check(tmp_path, cfg_po)


def test_bandwidth_limiter_relay_passes_singbox_check(tmp_path):
    cfg = build_singbox_config(
        profile=_sample_vless_profile(),
        engine=dict(DEFAULT_ENGINE_SETTINGS),
        limiter_relays=[{"exe": "chrome.exe", "port": 39999}],
        resolved_server_ips=["203.0.113.10"],
    )
    assert any(ob["tag"] == "throttle-0" and ob["type"] == "socks" and ob["server_port"] == 39999 for ob in cfg["outbounds"])
    assert any(r.get("outbound") == "throttle-0" and r.get("process_name") == ["chrome.exe"] for r in cfg["route"]["rules"])
    _singbox_check(tmp_path, cfg)


def test_global_speed_cap_and_utls_override_pass_singbox_check(tmp_path):
    eng = dict(DEFAULT_ENGINE_SETTINGS)
    eng["utls_fingerprint_override"] = "edge"
    cfg = build_singbox_config(
        profile=_sample_vless_profile(),
        engine=eng,
        limiter_relays=[{"exe": "chrome.exe", "port": 39999}],
        global_limiter_relay={"port": 39998, "down_rate": 25.0, "up_rate": 25.0, "unit": "Mbps"},
        resolved_server_ips=["203.0.113.10"],
    )
    assert cfg["outbounds"][0]["tls"]["utls"]["fingerprint"] == "edge"
    assert any(ob["tag"] == "throttle-global" and ob["server_port"] == 39998 for ob in cfg["outbounds"])
    assert any(
        r.get("outbound") == "throttle-global" and r.get("inbound") == ["tun-in"] and r.get("network") == "tcp"
        for r in cfg["route"]["rules"]
    )
    _singbox_check(tmp_path, cfg)

    # Guard: 'android' override must never overwrite a REALITY profile (sing-box REALITY fails nil ecdheKey)
    eng_and = dict(DEFAULT_ENGINE_SETTINGS)
    eng_and["utls_fingerprint_override"] = "android"
    cfg_and = build_singbox_config(
        profile=_sample_vless_profile(),
        engine=eng_and,
        resolved_server_ips=["203.0.113.10"],
    )
    assert cfg_and["outbounds"][0]["tls"]["utls"]["fingerprint"] == "chrome"
    _singbox_check(tmp_path, cfg_and)

    # Verify proxy_only mode routes selected apps/sites TCP through throttle-global without overriding final=direct
    cfg_po = build_singbox_config(
        profile=_sample_vless_profile(),
        engine=eng,
        split_tunnel={
            "mode": "proxy_only",
            "apps": [{"id": "1", "name": "IDM", "exe": "IDMan.exe", "action": "mode", "enabled": True}],
            "websites": [{"id": "w1", "value": "example.org", "match_type": "domain_suffix", "action": "mode", "enabled": True}],
        },
        global_limiter_relay={"port": 39998},
        resolved_server_ips=["203.0.113.10"],
    )
    assert cfg_po["route"]["final"] == "direct"
    assert any(r.get("outbound") == "throttle-global" and r.get("process_name") == ["IDMan.exe"] for r in cfg_po["route"]["rules"])
    _singbox_check(tmp_path, cfg_po)


@pytest.mark.parametrize(
    "uri",
    [
        "trojan://secretpass@tr.example.com:443?sni=tr.example.com&fp=chrome#TR",
        "hy2://mypw@hy.example.com:8443?sni=hy.example.com&obfs=salamander&obfs-password=opw#HY2",
        "tuic://11111111-2222-3333-4444-555555555555:tpw@t.example.com:443?alpn=h3#TUIC",
        "ss://YWVzLTI1Ni1nY206bXlwYXNz@ss.example.com:8388#SS",
        "wg://YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=@wg.example.com:51820?publickey=YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=&address=10.66.66.2/32#WG",
    ],
)
def test_all_protocols_pass_singbox_check(tmp_path, uri):
    prof = parse_share_uri(uri)
    cfg = build_singbox_config(
        profile=prof,
        engine=dict(DEFAULT_ENGINE_SETTINGS),
        resolved_server_ips=["203.0.113.10"],
    )
    _singbox_check(tmp_path, cfg)


def test_ssh_with_proxy_configs_pass_singbox_check(tmp_path):
    # 1. SSH over HTTPS proxy with custom Host header + spoofed SNI + uTLS override
    ssh_http_prof = parse_share_uri(
        "ssh://myuser:mypass@203.0.113.50:22"
        "?proxy=https://puser:ppass@proxy.example.com:443&sni=ea.com&host=ea.com&fp=chrome#SSH-HTTPS"
    )
    eng = dict(DEFAULT_ENGINE_SETTINGS)
    eng["utls_fingerprint_override"] = "edge"
    cfg_http = build_singbox_config(
        profile=ssh_http_prof,
        engine=eng,
        resolved_server_ips=["203.0.113.50", "198.51.100.10"],
    )
    ob_ssh = cfg_http["outbounds"][0]
    ob_px = cfg_http["outbounds"][1]
    assert ob_ssh["type"] == "ssh"
    assert "_proxy" not in ob_ssh
    assert ob_ssh["detour"] == "ssh-proxy"
    assert ob_px["type"] == "http"
    assert ob_px["tag"] == "ssh-proxy"
    assert ob_px["headers"] == {"Host": "ea.com"}
    assert ob_px["tls"]["server_name"] == "ea.com"
    assert ob_px["tls"]["insecure"] is True
    assert ob_px["tls"]["utls"]["fingerprint"] == "edge"
    assert "203.0.113.50/32" in cfg_http["inbounds"][0]["route_exclude_address"]
    assert "198.51.100.10/32" in cfg_http["inbounds"][0]["route_exclude_address"]
    _singbox_check(tmp_path, cfg_http)

    # 2. SSH over SOCKS5 proxy
    ssh_socks_prof = parse_share_uri(
        "ssh://root:pw@203.0.113.51:22?proxy=socks5://su:sp@socks.example.com:1080#SSH-SOCKS5"
    )
    cfg_socks = build_singbox_config(
        profile=ssh_socks_prof,
        engine=dict(DEFAULT_ENGINE_SETTINGS),
        resolved_server_ips=["203.0.113.51"],
    )
    assert cfg_socks["outbounds"][0]["detour"] == "ssh-proxy"
    assert cfg_socks["outbounds"][1]["type"] == "socks"
    assert cfg_socks["outbounds"][1]["version"] == "5"
    _singbox_check(tmp_path, cfg_socks)

    # 3. SSH over local Payload / WS relay
    ssh_payload_prof = parse_share_uri(
        "ssh://root:pw@203.0.113.52:22?proxyMode=payload&proxyHost=cdn.example.com&proxyPort=443&tls=1&sni=ea.com"
        "&payload=GET%20%2F%20HTTP%2F1.1%5Bcrlf%5DHost%3A%20%5Bsni%5D%5Bcrlf%5DUpgrade%3A%20websocket%5Bcrlf%5D%5Bcrlf%5D#SSH-WS"
    )
    cfg_pl = build_singbox_config(
        profile=ssh_payload_prof,
        engine=dict(DEFAULT_ENGINE_SETTINGS),
        ssh_payload_relay_port=45678,
        resolved_server_ips=["203.0.113.52", "198.51.100.20"],
    )
    assert cfg_pl["outbounds"][0]["server"] == "127.0.0.1"
    assert cfg_pl["outbounds"][0]["server_port"] == 45678
    assert cfg_pl["outbounds"][0]["tcp_keep_alive"] == "30s"
    assert cfg_pl["outbounds"][0]["tcp_keep_alive_interval"] == "15s"
    assert "_proxy" not in cfg_pl["outbounds"][0]
    rules = cfg_pl["route"]["rules"]
    hijack_idx = next(i for i, r in enumerate(rules) if r.get("port") == 53 and r.get("action") == "hijack-dns")
    udp_reject_idx = next(
        i for i, r in enumerate(rules) if r == {"network": "udp", "action": "reject"}
    )
    assert udp_reject_idx > hijack_idx
    _singbox_check(tmp_path, cfg_pl)


def test_ssh_payload_relay_retries_5xx_and_post_101_silent_eof():
    import socket as _sock
    import threading as _th
    from core.ssh_payload_relay import SshPayloadRelay

    attempts: list[int] = []
    srv = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    mock_port = srv.getsockname()[1]

    def _serve():
        for step in range(3):
            conn, _ = srv.accept()
            attempts.append(step)
            try:
                conn.settimeout(3.0)
                conn.recv(4096)
                if step == 0:
                    # Simulate Cloudflare/nginx transient 500
                    conn.sendall(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
                elif step == 1:
                    # Simulate Dropbear/nginx 101 followed by silent EOF after client SSH banner
                    conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
                    conn.recv(256)
                else:
                    # Attempt 3 succeeds with 101 + SSH server banner + echo
                    conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
                    banner = conn.recv(256)
                    assert banner.startswith(b"SSH-2.0-")
                    conn.sendall(b"SSH-2.0-OpenSSH_8.2p1\r\n")
                    echo = conn.recv(64)
                    if echo:
                        conn.sendall(b"OK:" + echo)
            finally:
                conn.close()

    t = _th.Thread(target=_serve, daemon=True)
    t.start()

    relay = SshPayloadRelay(
        proxy_host="127.0.0.1",
        proxy_port=mock_port,
        target_host="gr2.vpnjantit.com",
        target_port=2086,
        payload="GET / HTTP/1.1[crlf]Host: gr2.vpnjz.com[crlf]Connection: Upgrade[crlf]Upgrade: websocket[crlf][crlf]",
        use_tls=False,
        connect_host="127.0.0.1",
    )
    rport = relay.start()
    try:
        with _sock.create_connection(("127.0.0.1", rport), timeout=5) as c:
            c.settimeout(5)
            c.sendall(b"SSH-2.0-OpenSSH_7.4\r\n")
            srv_banner = c.recv(256)
            assert srv_banner == b"SSH-2.0-OpenSSH_8.2p1\r\n"
            c.sendall(b"PING")
            assert c.recv(64) == b"OK:PING"
        assert attempts == [0, 1, 2]
    finally:
        relay.stop()
        srv.close()
        t.join(timeout=2)


def test_website_input_normalizer():
    assert normalize_website_input("https://www.youtube.com/watch?v=123") == ("youtube.com", "domain_suffix")
    assert normalize_website_input("*.netflix.com") == ("netflix.com", "domain_suffix")
    assert normalize_website_input("full:api.bank.eg") == ("api.bank.eg", "domain")
    assert normalize_website_input("keyword:tracker") == ("tracker", "domain_keyword")
    assert normalize_website_input("1.1.1.1") == ("1.1.1.1/32", "ip_cidr")
    assert normalize_website_input("198.51.100.0/24") == ("198.51.100.0/24", "ip_cidr")


def test_split_tunnel_helpers_and_collision_free_tags():
    split = {
        "mode": "global",
        "apps": [
            {"id": "a1", "exe": "discord.exe", "action": "profile", "target_profile_id": "cfg-b", "enabled": True},
            {"id": "a2", "exe": "steam.exe", "action": "profile:cfg-c", "target_profile_id": "", "enabled": True},
            {"id": "a3", "exe": "off.exe", "action": "profile", "target_profile_id": "cfg-off", "enabled": False},
            {"id": "a4", "exe": "primary.exe", "action": "profile", "target_profile_id": "cfg-primary", "enabled": True},
        ],
        "websites": [
            {"id": "w1", "value": "youtube.com", "match_type": "domain_suffix", "action": "profile", "target_profile_id": "cfg-b", "enabled": True},
            {"id": "w2", "value": "openai.com", "match_type": "domain_suffix", "action": "profile:cfg-d", "target_profile_id": "", "enabled": True},
            {"id": "w3", "value": "direct.com", "match_type": "domain_suffix", "action": "direct", "target_profile_id": "cfg-ignored", "enabled": True},
        ],
    }
    refs = extract_referenced_split_profile_ids(split, primary_profile_id="cfg-primary")
    assert refs == ["cfg-b", "cfg-c", "cfg-d"]

    tag_b = split_outbound_tag("cfg-b")
    assert tag_b == "split-out-cfg-b"
    assert len(tag_b) <= 40

    # Collision resistance & max length safety
    t_slash = split_outbound_tag("group/node")
    t_under = split_outbound_tag("group_node")
    t_qmark = split_outbound_tag("group?node")
    assert len({t_slash, t_under, t_qmark}) == 3
    for t in (t_slash, t_under, t_qmark):
        assert len(t) <= 40

    long_1 = split_outbound_tag("x" * 50 + "1")
    long_2 = split_outbound_tag("x" * 50 + "2")
    assert long_1 != long_2
    assert len(long_1) <= 40
    assert len(long_2) <= 40


def test_split_tunnel_multi_config_routing_passes_singbox_check(tmp_path):
    primary = _sample_vless_profile()
    primary["id"] = "prof-primary"

    # Config B: VLESS with spoofed SNI
    cfg_b = parse_share_uri(
        "vless://22222222-3333-4444-5555-666666666666@b.example.com:443"
        "?encryption=none&security=tls&sni=spoof.sni.test&type=ws&path=%2Fws#ConfigB-VLESS"
    )
    cfg_b["id"] = "cfg-vless-b"

    # Config C: SSH-Payload
    cfg_c = parse_share_uri(
        "ssh://root:secretpw@203.0.113.52:22?proxyMode=payload&proxyHost=cdn-c.example.com&proxyPort=443&tls=1&sni=ea.com"
        "&payload=GET%20%2F%20HTTP%2F1.1%5Bcrlf%5DHost%3A%20%5Bsni%5D%5Bcrlf%5DUpgrade%3A%20websocket%5Bcrlf%5D%5Bcrlf%5D#ConfigC-SSH"
    )
    cfg_c["id"] = "cfg-ssh-c"

    # Config D: WireGuard endpoint
    cfg_d = parse_share_uri(
        "wg://YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=@wg-d.example.com:51820"
        "?publickey=YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=&address=10.66.66.2/32#ConfigD-WG"
    )
    cfg_d["id"] = "cfg-wg-d"

    # Config E: SSH over HTTPS proxy (tests unique ssh-proxy-<sanitized> detour tag + SSH app UDP reject)
    cfg_e = parse_share_uri(
        "ssh://user2:pw2@ssh-e.example.com:22?proxy=https://puser:ppass@px-e.example.com:443&sni=ea.com#ConfigE-SSH-HTTP"
    )
    cfg_e["id"] = "cfg-ssh-e"

    split = {
        "mode": "global",
        "apps": [
            {"id": "a-block", "name": "Telemetry", "exe": "telemetry.exe", "action": "block", "target_profile_id": "", "enabled": True},
            {"id": "a-direct", "name": "Steam", "exe": "steam.exe", "action": "direct", "target_profile_id": "", "enabled": True},
            {"id": "a-b", "name": "Discord", "exe": "discord.exe", "action": "profile", "target_profile_id": "cfg-vless-b", "enabled": True},
            {"id": "a-e", "name": "Curl", "exe": "curl.exe", "action": "profile:cfg-ssh-e", "target_profile_id": "", "enabled": True},
            {"id": "a-deleted", "name": "Ghost", "exe": "ghost.exe", "action": "profile", "target_profile_id": "deleted-cfg", "enabled": True},
        ],
        "websites": [
            {"id": "w-direct", "value": "local.bank.eg", "match_type": "domain_suffix", "action": "direct", "target_profile_id": "", "enabled": True},
            {"id": "w-yt", "value": "youtube.com", "match_type": "domain_suffix", "action": "profile", "target_profile_id": "cfg-ssh-c", "enabled": True},
            {"id": "w-yt-rs", "value": "geosite:youtube", "match_type": "rule_set", "action": "profile", "target_profile_id": "cfg-ssh-c", "enabled": True},
            {"id": "w-wg", "value": "openai.com", "match_type": "domain_suffix", "action": "profile", "target_profile_id": "cfg-wg-d", "enabled": True},
            {"id": "w-prim", "value": "primary-only.org", "match_type": "domain_suffix", "action": "profile", "target_profile_id": "prof-primary", "enabled": True},
            {"id": "w-del", "value": "deleted-target.com", "match_type": "domain_suffix", "action": "profile", "target_profile_id": "deleted-cfg", "enabled": True},
            {"id": "w-del-rs", "value": "geosite:netflix", "match_type": "rule_set", "action": "profile", "target_profile_id": "deleted-cfg", "enabled": True},
        ],
    }

    eng = dict(DEFAULT_ENGINE_SETTINGS)
    # Use udp:// remote_dns to verify SSH target DNS server automatically upgrades udp -> tcp
    eng["remote_dns"] = "udp://8.8.8.8"

    cfg = build_singbox_config(
        profile=primary,
        engine=eng,
        split_tunnel=split,
        limiter_relays=[{"exe": "chrome.exe", "port": 39999}],
        global_limiter_relay={"port": 39998},
        extra_profiles=[primary, cfg_b, cfg_c, cfg_d, cfg_e],
        extra_ssh_relay_ports={"cfg-ssh-c": 46789},
        resolved_server_ips=["203.0.113.10", "198.51.100.20", "198.51.100.30", "198.51.100.40"],
    )

    # 1. Verify outbounds & endpoints
    ob_by_tag = {ob["tag"]: ob for ob in cfg["outbounds"]}
    assert "proxy-out" in ob_by_tag
    assert "split-out-cfg-vless-b" in ob_by_tag
    assert ob_by_tag["split-out-cfg-vless-b"]["domain_resolver"] == {"server": "direct-dns"}
    assert ob_by_tag["split-out-cfg-vless-b"]["tls"]["insecure"] is True

    assert "split-out-cfg-ssh-c" in ob_by_tag
    ob_c = ob_by_tag["split-out-cfg-ssh-c"]
    assert ob_c["type"] == "ssh"
    assert ob_c["server"] == "127.0.0.1"
    assert ob_c["server_port"] == 46789
    assert ob_c["tcp_keep_alive"] == "30s"
    assert ob_c["tcp_keep_alive_interval"] == "15s"
    assert "_proxy" not in ob_c

    assert "split-out-cfg-ssh-e" in ob_by_tag
    assert ob_by_tag["split-out-cfg-ssh-e"]["detour"] == "ssh-proxy-cfg-ssh-e"
    assert "ssh-proxy-cfg-ssh-e" in ob_by_tag
    assert ob_by_tag["ssh-proxy-cfg-ssh-e"]["type"] == "http"

    # No duplicate outbound for primary, and no outbound for deleted profile
    assert "split-out-prof-primary" not in ob_by_tag
    assert "split-out-deleted-cfg" not in ob_by_tag

    # WireGuard target placed in top-level endpoints without domain_resolver
    ep_by_tag = {ep["tag"]: ep for ep in cfg.get("endpoints", [])}
    assert "split-out-cfg-wg-d" in ep_by_tag
    assert ep_by_tag["split-out-cfg-wg-d"]["type"] == "wireguard"
    assert "domain_resolver" not in ep_by_tag["split-out-cfg-wg-d"]

    # 2. Verify DNS servers & rules
    dns_by_tag = {s["tag"]: s for s in cfg["dns"]["servers"]}
    assert "remote-dns-cfg-ssh-c" in dns_by_tag
    assert dns_by_tag["remote-dns-cfg-ssh-c"]["detour"] == "split-out-cfg-ssh-c"
    assert dns_by_tag["remote-dns-cfg-ssh-c"]["type"] == "tcp"  # Upgraded from udp for TCP-only SSH!

    assert "remote-dns-cfg-wg-d" in dns_by_tag
    assert dns_by_tag["remote-dns-cfg-wg-d"]["detour"] == "split-out-cfg-wg-d"
    assert dns_by_tag["remote-dns-cfg-wg-d"]["type"] == "udp"

    # App-only target, primary target, and deleted target do not create redundant DNS servers
    assert "remote-dns-cfg-vless-b" not in dns_by_tag
    assert "remote-dns-prof-primary" not in dns_by_tag
    assert "remote-dns-deleted-cfg" not in dns_by_tag

    dns_rules = cfg["dns"]["rules"]
    direct_host_rule = next(r for r in dns_rules if r.get("server") == "direct-dns" and "domain" in r)
    for expected_host in (
        "example.com",
        "b.example.com",
        "cdn-c.example.com",
        "wg-d.example.com",
        "ssh-e.example.com",
        "px-e.example.com",
    ):
        assert expected_host in direct_host_rule["domain"]

    assert any(
        r.get("server") == "remote-dns-cfg-ssh-c" and r.get("domain_suffix") == ["youtube.com"]
        for r in dns_rules
    )
    assert any(
        r.get("server") == "remote-dns-cfg-ssh-c" and r.get("rule_set") == ["geosite-youtube"]
        for r in dns_rules
    )
    assert any(
        r.get("server") == "remote-dns-cfg-wg-d" and r.get("domain_suffix") == ["openai.com"]
        for r in dns_rules
    )

    # 3. Verify TUN route_exclude_address includes primary + extra server IPs (including IP literal 203.0.113.52)
    excludes = cfg["inbounds"][0]["route_exclude_address"]
    for expected_cidr in (
        "203.0.113.10/32",
        "203.0.113.52/32",
        "198.51.100.20/32",
        "198.51.100.30/32",
        "198.51.100.40/32",
    ):
        assert expected_cidr in excludes

    # 4. Verify route.rule_set registers geosite-youtube for profile-routed website (and skips deleted profile's rule_set)
    rs_tags = [rs["tag"] for rs in cfg["route"].get("rule_set", [])]
    assert "geosite-youtube" in rs_tags
    assert "geosite-netflix" not in rs_tags

    # 5. Verify route rules & strict ordering
    rules = cfg["route"]["rules"]
    idx_block_app = next(
        i for i, r in enumerate(rules) if r == {"process_name": ["telemetry.exe"], "action": "reject"}
    )
    idx_direct_app = next(
        i for i, r in enumerate(rules) if r == {"process_name": ["steam.exe"], "outbound": "direct"}
    )
    idx_direct_web = next(
        i for i, r in enumerate(rules) if r.get("outbound") == "direct" and r.get("domain_suffix") == ["local.bank.eg"]
    )
    idx_yt_udp_reject = next(
        i
        for i, r in enumerate(rules)
        if r == {"domain_suffix": ["youtube.com"], "network": "udp", "action": "reject"}
    )
    idx_yt_rs_udp_reject = next(
        i
        for i, r in enumerate(rules)
        if r == {"rule_set": ["geosite-youtube"], "network": "udp", "action": "reject"}
    )
    idx_yt_route = next(
        i
        for i, r in enumerate(rules)
        if r == {"domain_suffix": ["youtube.com"], "outbound": "split-out-cfg-ssh-c"}
    )
    idx_yt_rs_route = next(
        i
        for i, r in enumerate(rules)
        if r == {"rule_set": ["geosite-youtube"], "outbound": "split-out-cfg-ssh-c"}
    )
    idx_wg_route = next(
        i
        for i, r in enumerate(rules)
        if r == {"domain_suffix": ["openai.com"], "outbound": "split-out-cfg-wg-d"}
    )
    idx_prim_route = next(
        i
        for i, r in enumerate(rules)
        if r == {"domain_suffix": ["primary-only.org"], "outbound": "proxy-out"}
    )
    idx_discord = next(
        i
        for i, r in enumerate(rules)
        if r == {"process_name": ["discord.exe"], "outbound": "split-out-cfg-vless-b"}
    )
    idx_curl_udp_reject = next(
        i
        for i, r in enumerate(rules)
        if r == {"network": "udp", "process_name": ["curl.exe"], "action": "reject"}
    )
    idx_curl_route = next(
        i
        for i, r in enumerate(rules)
        if r == {"process_name": ["curl.exe"], "outbound": "split-out-cfg-ssh-e"}
    )
    idx_app_limiter = next(i for i, r in enumerate(rules) if r.get("outbound") == "throttle-0")
    idx_global_limiter = next(i for i, r in enumerate(rules) if r.get("outbound") == "throttle-global")

    assert idx_block_app < idx_direct_app < idx_direct_web
    assert idx_direct_web < idx_yt_udp_reject < idx_yt_route
    assert idx_direct_web < idx_yt_rs_udp_reject < idx_yt_rs_route
    assert idx_direct_web < idx_wg_route
    assert idx_direct_web < idx_prim_route
    assert idx_direct_web < idx_discord
    assert idx_direct_web < idx_curl_udp_reject < idx_curl_route
    for prof_idx in (idx_yt_route, idx_yt_rs_route, idx_wg_route, idx_prim_route, idx_discord, idx_curl_route):
        assert prof_idx < idx_app_limiter < idx_global_limiter

    # Deleted profile rules must be gracefully omitted
    assert not any("ghost.exe" in (r.get("process_name") or []) for r in rules)
    assert not any("deleted-target.com" in (r.get("domain_suffix") or []) for r in rules)

    _singbox_check(tmp_path, cfg)


def test_split_tunnel_primary_ssh_with_extra_wg_app_allows_udp_to_wg(tmp_path):
    primary_ssh = parse_share_uri("ssh://root:pw@203.0.113.51:22#PrimarySSH")
    primary_ssh["id"] = "ssh-prim"

    cfg_wg = parse_share_uri(
        "wg://YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=@wg.example.com:51820"
        "?publickey=YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=&address=10.66.66.2/32#WG"
    )
    cfg_wg["id"] = "wg-extra"

    split = {
        "mode": "global",
        "apps": [
            {"id": "1", "name": "Discord", "exe": "discord.exe", "action": "profile", "target_profile_id": "wg-extra", "enabled": True}
        ],
        "websites": [],
    }
    cfg = build_singbox_config(
        profile=primary_ssh,
        engine=dict(DEFAULT_ENGINE_SETTINGS),
        split_tunnel=split,
        extra_profiles=[cfg_wg],
        resolved_server_ips=["203.0.113.51", "198.51.100.88"],
    )
    rules = cfg["route"]["rules"]
    idx_discord = next(
        i for i, r in enumerate(rules) if r == {"process_name": ["discord.exe"], "outbound": "split-out-wg-extra"}
    )
    idx_global_udp_reject = next(
        i for i, r in enumerate(rules) if r == {"network": "udp", "action": "reject"}
    )
    assert idx_discord < idx_global_udp_reject
    _singbox_check(tmp_path, cfg)


def test_split_tunnel_module_crud_and_profile_shorthand(tmp_path):
    ctx = AppContext(BASE_DIR, data_dir=tmp_path / "data", features_path=tmp_path / "features.json")
    # Seed legacy split_tunnel.json without target_profile_id to verify backward compatibility
    legacy_file = ctx.data_dir / "split_tunnel.json"
    legacy_file.write_text(
        json.dumps(
            {
                "mode": "global",
                "apps": [{"id": "leg1", "name": "LegacyApp", "exe": "legacy.exe", "action": "direct", "enabled": True}],
                "websites": [{"id": "legw1", "value": "legacy.com", "match_type": "domain_suffix", "action": "proxy", "note": "", "enabled": True}],
            }
        ),
        encoding="utf-8",
    )

    mod = SplitTunnelModule(ctx, {"id": "split_tunnel", "enabled": True})
    loaded = mod.get_config()
    assert loaded["apps"][0]["target_profile_id"] == ""
    assert loaded["websites"][0]["target_profile_id"] == ""

    # 1. App CRUD with block, profile, profile:<id>, and validation
    err_res = mod.add_app("discord.exe", "Discord", action="profile", target_profile_id="")
    assert err_res == {"ok": False, "error": "Select a target server config."}
    err_res2 = mod.add_app("discord.exe", "Discord", action="profile:")
    assert err_res2 == {"ok": False, "error": "Select a target server config."}

    ok_app = mod.add_app("discord.exe", "Discord", action="profile", target_profile_id="cfg-B")
    assert ok_app["ok"] is True
    discord_item = next(a for a in ok_app["data"]["apps"] if a["exe"] == "discord.exe")
    assert discord_item["action"] == "profile"
    assert discord_item["target_profile_id"] == "cfg-B"

    # Shorthand action="profile:<id>" on add_app & update_app_action
    ok_app_short = mod.add_app("curl.exe", "Curl", action="profile:cfg-C")
    assert ok_app_short["ok"] is True
    curl_item = next(a for a in ok_app_short["data"]["apps"] if a["exe"] == "curl.exe")
    assert curl_item["action"] == "profile"
    assert curl_item["target_profile_id"] == "cfg-C"

    assert mod.update_app_action(discord_item["id"], "profile", "") == {
        "ok": False,
        "error": "Select a target server config.",
    }
    assert mod.update_app_action(discord_item["id"], "invalid_action") == {
        "ok": False,
        "error": "Invalid action.",
    }

    upd_short = mod.update_app_action(discord_item["id"], "profile:cfg-D")
    assert upd_short["ok"] is True
    discord_item = next(a for a in upd_short["data"]["apps"] if a["id"] == discord_item["id"])
    assert discord_item["action"] == "profile"
    assert discord_item["target_profile_id"] == "cfg-D"

    # Switching away from 'profile' clears target_profile_id
    upd_block = mod.update_app_action(discord_item["id"], "block", target_profile_id="leftover")
    assert upd_block["ok"] is True
    discord_item = next(a for a in upd_block["data"]["apps"] if a["id"] == discord_item["id"])
    assert discord_item["action"] == "block"
    assert discord_item["target_profile_id"] == ""

    # 2. Website CRUD with profile, profile:<id>, block, and clearing target_profile_id
    assert mod.add_website("youtube.com", action="profile", target_profile_id="") == {
        "ok": False,
        "error": "Select a target server config.",
    }
    ok_web = mod.add_website("youtube.com", action="profile", note="YT", target_profile_id="cfg-C")
    assert ok_web["ok"] is True
    yt_item = next(w for w in ok_web["data"]["websites"] if w["value"] == "youtube.com")
    assert yt_item["action"] == "profile"
    assert yt_item["target_profile_id"] == "cfg-C"

    ok_web_short = mod.add_website("openai.com", action="profile:cfg-D")
    assert ok_web_short["ok"] is True
    oa_item = next(w for w in ok_web_short["data"]["websites"] if w["value"] == "openai.com")
    assert oa_item["action"] == "profile"
    assert oa_item["target_profile_id"] == "cfg-D"

    assert mod.update_website_action(yt_item["id"], "profile") == {
        "ok": False,
        "error": "Select a target server config.",
    }
    assert mod.update_website_action(yt_item["id"], "bogus") == {
        "ok": False,
        "error": "Invalid action.",
    }

    upd_web_short = mod.update_website_action(yt_item["id"], "profile:cfg-B")
    assert upd_web_short["ok"] is True
    yt_item = next(w for w in upd_web_short["data"]["websites"] if w["id"] == yt_item["id"])
    assert yt_item["action"] == "profile"
    assert yt_item["target_profile_id"] == "cfg-B"

    upd_web_direct = mod.update_website_action(yt_item["id"], "direct", target_profile_id="cfg-B")
    assert upd_web_direct["ok"] is True
    yt_item = next(w for w in upd_web_direct["data"]["websites"] if w["id"] == yt_item["id"])
    assert yt_item["action"] == "direct"
    assert yt_item["target_profile_id"] == ""

    api = mod.get_api()
    for expected_key in (
        "split_get",
        "split_set_mode",
        "split_add_app",
        "split_toggle_app",
        "split_update_app_action",
        "split_remove_app",
        "split_add_website",
        "split_toggle_website",
        "split_update_website_action",
        "split_remove_website",
        "split_list_running_apps",
    ):
        assert expected_key in api


def test_singbox_runner_extra_ssh_relays_and_secret_redaction(tmp_path, monkeypatch):
    import core.singbox_runner as sr

    ctx = AppContext(BASE_DIR, data_dir=tmp_path / "data", features_path=tmp_path / "features.json")
    runner = SingboxRunner(ctx)
    ctx.runner = runner

    started_relays: list[object] = []
    stopped_relays: list[object] = []

    class _FakeRelay:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self.port = 47000 + len(started_relays) + 1

        def start(self) -> int:
            started_relays.append(self)
            return self.port

        def stop(self) -> None:
            stopped_relays.append(self)

    monkeypatch.setattr(sr, "SshPayloadRelay", _FakeRelay)
    monkeypatch.setattr(
        sr,
        "resolve_server_ipv4s",
        lambda host: {
            "example.com": ["203.0.113.10"],
            "cdn-extra.example.com": ["198.51.100.99"],
            "203.0.113.52": ["203.0.113.52"],
        }.get(host, ["198.51.100.1"]),
    )

    primary = _sample_vless_profile()
    primary["id"] = "prim-1"

    extra_ssh = parse_share_uri(
        "ssh://root:topsecret@203.0.113.52:22?proxyMode=payload&proxyHost=cdn-extra.example.com&proxyPort=443&tls=1&sni=ea.com"
        "&payload=GET%20%2F%20HTTP%2F1.1%5Bcrlf%5D%5Bcrlf%5D#ExtraSSH"
    )
    extra_ssh["id"] = "extra-ssh-1"

    extra_wg = parse_share_uri(
        "wg://YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=@wg.example.com:51820"
        "?publickey=YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=&address=10.66.66.2/32#ExtraWG"
    )
    extra_wg["id"] = "extra-wg-1"

    split_data = {
        "mode": "global",
        "apps": [{"id": "a1", "exe": "discord.exe", "action": "profile", "target_profile_id": "extra-ssh-1", "enabled": True}],
        "websites": [{"id": "w1", "value": "openai.com", "match_type": "domain_suffix", "action": "profile", "target_profile_id": "extra-wg-1", "enabled": True}],
    }

    class _FakeRegistry:
        def __init__(self):
            self.modules = {
                "split_tunnel": type("M", (), {"get_config": lambda self: split_data})(),
                "configs": type("C", (), {"list_profiles": lambda self: {"profiles": [primary, extra_ssh, extra_wg]}})(),
            }

        def dispatch(self, hook, *args):
            if hook == "contribute_config":
                args[0]["split_tunnel"] = split_data

    ctx.registry = _FakeRegistry()

    # Stop right after validate_config by making _spawn_core raise so we don't spawn a real TUN process
    def _abort_spawn(_core, _payload):
        raise RuntimeError("stop-before-spawn")

    monkeypatch.setattr(runner, "_spawn_core", _abort_spawn)

    res = runner.connect(primary)
    assert res["ok"] is False
    assert "stop-before-spawn" in res["error"]

    # Extra SSH payload relay was started and then cleanly stopped on failure
    assert len(started_relays) == 1
    assert len(stopped_relays) == 1
    assert runner._extra_ssh_relays == []

    # Verify _last_config was validated by real sing-box.exe check and redacts secrets across ALL outbounds & endpoints
    redacted = runner.get_last_config(redact=True)
    assert redacted is not None
    ob_map = {ob["tag"]: ob for ob in redacted["outbounds"]}
    assert ob_map["proxy-out"]["uuid"] == "***REDACTED***"
    assert ob_map["split-out-extra-ssh-1"]["password"] == "***REDACTED***"
    assert ob_map["split-out-extra-ssh-1"]["server"] == "127.0.0.1"
    assert ob_map["split-out-extra-ssh-1"]["server_port"] == 47001
    ep_map = {ep["tag"]: ep for ep in redacted["endpoints"]}
    assert ep_map["split-out-extra-wg-1"]["private_key"] == "***REDACTED***"


def _sample_warp_data(endpoint_v4: str = "162.159.192.6") -> dict:
    from core.warp_generator import generate_wg_keypair

    priv_b64, _pub_b64 = generate_wg_keypair()
    return {
        "private_key": priv_b64,
        "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
        "v4": "172.16.0.2",
        "v6": "2606:4700:110:8a36:1111:2222:3333:4444",
        "endpoint_v4": endpoint_v4,
        "reserved": [12, 34, 56],
        "account_id": "acct-test-1",
    }


def _sample_warp_profile(
    profile_id: str = "warp-1",
    *,
    detour_profile_id: str = "__active__",
    endpoint_v4: str = "162.159.192.6",
    port: int = 2408,
    mtu: int = 1280,
) -> dict:
    from core.warp_generator import build_warp_outbound

    ob = build_warp_outbound(
        _sample_warp_data(endpoint_v4=endpoint_v4),
        detour_profile_id=detour_profile_id,
        port=port,
        mtu=mtu,
        endpoint_override=endpoint_v4,
    )
    return {
        "id": profile_id,
        "name": "Cloudflare WARP (Chained)",
        "protocol": "wireguard",
        "server": endpoint_v4,
        "port": port,
        "security": "noise",
        "network": "udp",
        "raw_uri": "",
        "outbound": ob,
    }


def test_warp_x25519_rfc7748_vector_and_outbound_builder():
    import base64
    from core.warp_generator import (
        CLEAN_WARP_ENDPOINTS,
        DEFAULT_WARP_ENDPOINT,
        RESTRICTED_GOOGLE_REGIONS,
        build_warp_outbound,
        generate_wg_keypair,
        x25519,
        x25519_public_key,
    )

    assert DEFAULT_WARP_ENDPOINT == "188.114.97.3"
    assert "188.114.97.3" in CLEAN_WARP_ENDPOINTS
    assert "RU" in RESTRICTED_GOOGLE_REGIONS

    # RFC 7748 Section 6.1 test vectors
    alice_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    alice_pub_expected = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    bob_priv = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    bob_pub_expected = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    shared_expected = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

    assert x25519_public_key(alice_priv) == alice_pub_expected
    assert x25519_public_key(bob_priv) == bob_pub_expected
    assert x25519(alice_priv, bob_pub_expected) == shared_expected
    assert x25519(bob_priv, alice_pub_expected) == shared_expected

    priv_b64, pub_b64 = generate_wg_keypair()
    priv_raw = base64.b64decode(priv_b64)
    pub_raw = base64.b64decode(pub_b64)
    assert len(priv_raw) == 32
    assert len(pub_raw) == 32
    assert x25519_public_key(priv_raw) == pub_raw

    # Default prefer_clean_endpoint=True automatically replaces poisoned 162.159.192.x -> 188.114.97.3
    ob = build_warp_outbound(_sample_warp_data("162.159.192.3"), detour_profile_id="__active__", port=2408, mtu=1280)
    assert ob["type"] == "wireguard"
    assert ob["address"] == ["172.16.0.2/32", "2606:4700:110:8a36:1111:2222:3333:4444/128"]
    assert ob["mtu"] == 1280
    assert ob["workers"] == 4
    assert ob["udp_timeout"] == "5m"
    assert ob["_warp"] is True
    assert ob["_chain"] == {"detour_profile_id": "__active__"}
    assert len(ob["peers"]) == 1
    peer = ob["peers"][0]
    assert peer["address"] == "188.114.97.3"
    assert peer["port"] == 2408
    assert peer["allowed_ips"] == ["0.0.0.0/0", "::/0"]
    assert peer["reserved"] == [12, 34, 56]
    assert peer["persistent_keepalive_interval"] == 25

    # Explicit endpoint_override always wins (including custom 188.114.99.3 or explicit 162.159.192.1)
    ob_override = build_warp_outbound(
        _sample_warp_data("162.159.192.3"),
        endpoint_override="188.114.99.3",
    )
    assert ob_override["peers"][0]["address"] == "188.114.99.3"

    ob_explicit_legacy = build_warp_outbound(
        _sample_warp_data("162.159.192.3"),
        endpoint_override="162.159.192.1",
    )
    assert ob_explicit_legacy["peers"][0]["address"] == "162.159.192.1"

    ob_no_clean = build_warp_outbound(
        _sample_warp_data("162.159.192.3"),
        prefer_clean_endpoint=False,
    )
    assert ob_no_clean["peers"][0]["address"] == "162.159.192.3"

    # Direct WARP omits _chain
    ob_direct = build_warp_outbound(_sample_warp_data(), detour_profile_id="", port=500)
    assert "_chain" not in ob_direct
    assert ob_direct["peers"][0]["port"] == 500
    assert ob_direct["peers"][0]["address"] == "188.114.97.3"


def test_warp_register_account_sends_post_and_immediate_patch(monkeypatch):
    import base64
    import core.warp_generator as wg

    calls: list[tuple[str, str, dict, dict]] = []
    client_id_b64 = base64.b64encode(bytes([101, 202, 55])).decode("ascii")

    def _fake_http(url, *, method, payload, headers, timeout):
        calls.append((method, url, payload, headers))
        if method == "POST":
            return {
                "id": "cf-acc-999",
                "token": "tok-secret-abc",
                "warp_enabled": False,
                "config": {
                    "client_id": client_id_b64,
                    "interface": {"addresses": {"v4": "172.16.0.9", "v6": "2606:4700::9"}},
                    "peers": [
                        {
                            "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                            "endpoint": {"v4": "162.159.192.6:0"},
                        }
                    ],
                },
            }
        assert method == "PATCH"
        assert headers.get("Authorization") == "Bearer tok-secret-abc"
        assert payload == {"warp_enabled": True}
        return {
            "id": "cf-acc-999",
            "warp_enabled": True,
            "config": {
                "client_id": client_id_b64,
                "interface": {"addresses": {"v4": "172.16.0.9", "v6": "2606:4700::9"}},
                "peers": [
                    {
                        "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                        "endpoint": {"v4": "162.159.192.6:0"},
                    }
                ],
            },
        }

    monkeypatch.setattr(wg, "_http_json_request", _fake_http)
    res = wg.register_warp_account(timeout=5.0)
    assert len(calls) == 2
    assert calls[0][0] == "POST" and calls[0][1].endswith("/v0a2158/reg")
    assert calls[0][3]["User-Agent"] == "okhttp/3.12.1"
    assert calls[0][3]["CF-Client-Version"] == "a-6.11-2223"
    assert calls[1][0] == "PATCH" and calls[1][1].endswith("/v0a2158/reg/cf-acc-999")
    assert res["endpoint_v4"] == "162.159.192.6"
    assert res["v4"] == "172.16.0.9"
    assert res["v6"] == "2606:4700::9"
    assert res["reserved"] == [101, 202, 55]
    assert res["account_id"] == "cf-acc-999"
    assert res["warp_enabled"] is True
















def test_score_warp_probe_prefers_clean_fra_over_faster_ru_prg():
    from core.warp_generator import score_warp_probe

    fra_clean = {
        "ok": True,
        "endpoint_ip": "188.114.97.3",
        "exit_ip": "104.28.10.20",
        "colo": "FRA",
        "loc": "DE",
        "warp": "on",
        "google_gl": "US",
        "gemini_status": "captcha",
        "chatgpt_status": "clean",
        "ping_ms": 140,
        "is_clean": True,
    }
    prg_ru_fast = {
        "ok": True,
        "endpoint_ip": "162.159.192.1",
        "exit_ip": "104.28.99.99",
        "colo": "PRG",
        "loc": "CZ",
        "warp": "on",
        "google_gl": "RU",
        "gemini_status": "geo_blocked",
        "chatgpt_status": "clean",
        "ping_ms": 35,
        "is_clean": False,
    }
    fra_faster = dict(fra_clean, endpoint_ip="188.114.99.3", ping_ms=95)
    fra_gem_clean = dict(fra_clean, endpoint_ip="188.114.96.3", gemini_status="clean", ping_ms=160)
    broken = {"ok": False, "warp": "off", "exit_ip": "", "ping_ms": -1}

    assert score_warp_probe(fra_clean) > score_warp_probe(prg_ru_fast)
    assert score_warp_probe(fra_faster) > score_warp_probe(fra_clean)
    assert score_warp_probe(fra_gem_clean) > score_warp_probe(fra_faster)
    assert score_warp_probe(prg_ru_fast) > score_warp_probe(broken)


def test_configs_optimize_warp_and_check_chain_health_api(tmp_path, monkeypatch):
    import core.warp_generator as wg
    from modules.configs import ConfigsModule

    monkeypatch.setattr(wg, "register_warp_account", lambda timeout=12.0: _sample_warp_data("162.159.192.6"))

    ctx = AppContext(BASE_DIR, data_dir=tmp_path / "data", features_path=tmp_path / "features.json")
    mod = ConfigsModule(ctx, {"id": "configs", "enabled": True})
    api = mod.get_api()
    assert "configs_optimize_warp" in api
    assert "configs_check_chain_health" in api

    # Import primary VLESS
    imp = mod.import_text(
        "vless://11111111-2222-3333-4444-555555555555@example.com:10410"
        "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=ea.com"
        "&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1a2b3c&type=tcp#PrimaryVLESS"
    )
    assert imp["ok"] is True

    # Default generation auto-upgrades 162.159.192.6 -> 188.114.97.3
    gen_default = mod.generate_warp_profile(name="Auto Clean WARP", detour_profile_id="__active__", port=2408)
    assert gen_default["ok"] is True
    assert gen_default["profile"]["server"] == "188.114.97.3"
    assert gen_default["profile"]["outbound"]["peers"][0]["address"] == "188.114.97.3"

    # Explicit endpoint_ip override is preserved
    gen_custom = mod.generate_warp_profile(
        name="Custom WARP",
        detour_profile_id="__active__",
        port=2408,
        endpoint_ip="188.114.99.3",
    )
    assert gen_custom["ok"] is True
    assert gen_custom["profile"]["server"] == "188.114.99.3"
    assert gen_custom["profile"]["outbound"]["peers"][0]["address"] == "188.114.99.3"

    # Disconnected check_chain_health returns clean message
    disconn = mod.check_chain_health()
    assert disconn["ok"] is False
    assert "Connect to a VPN profile first" in disconn["error"]

    # Connected check_chain_health probes live runner mixed_port
    probed_ports: list[int] = []

    def _fake_health(port: int, timeout: float = 7.0):
        probed_ports.append(port)
        return {
            "ok": True,
            "exit_ip": "104.28.10.20",
            "colo": "FRA",
            "loc": "DE",
            "warp": "on",
            "google_gl": "US",
            "gemini_status": "clean",
            "chatgpt_status": "clean",
            "ping_ms": 88,
            "is_clean": True,
            "summary": "CLEAN: FRA (104.28.10.20)",
        }

    monkeypatch.setattr(wg, "check_chain_health_via_proxy", _fake_health)

    class _FakeRunner:
        is_running = True

        def find_core_binary(self):
            return SINGBOX_BIN

        def get_status(self):
            return {"connected": True, "runtime": {"mixed_port": 12345}}

    ctx.runner = _FakeRunner()
    live_health = mod.check_chain_health()
    assert live_health["ok"] is True
    assert live_health["is_clean"] is True
    assert live_health["colo"] == "FRA"
    assert probed_ports == [12345]

    # optimize_warp_profile updates stored WARP server & peer address to winning clean IP
    def _fake_optimize(singbox_bin, primary_prof, warp_prof, engine, candidates=None, port=2408):
        return {
            "ok": True,
            "best": {
                "ok": True,
                "endpoint_ip": "188.114.96.3",
                "port": port,
                "exit_ip": "104.28.22.33",
                "colo": "FRA",
                "loc": "DE",
                "warp": "on",
                "google_gl": "US",
                "gemini_status": "captcha",
                "chatgpt_status": "clean",
                "ping_ms": 74,
                "is_clean": True,
                "summary": "CLEAN: FRA (104.28.22.33)",
            },
            "candidates": [],
        }

    monkeypatch.setattr(wg, "optimize_warp_endpoints", _fake_optimize)
    opt = mod.optimize_warp_profile(profile_id=gen_default["profile"]["id"])
    assert opt["ok"] is True
    assert opt["best"]["endpoint_ip"] == "188.114.96.3"
    assert opt["profile"]["server"] == "188.114.96.3"
    assert opt["profile"]["outbound"]["peers"][0]["address"] == "188.114.96.3"
    assert opt["reconnect_required"] is True

    # Persisted to profiles.json
    reloaded = mod.get_profile(gen_default["profile"]["id"])
    assert reloaded is not None
    assert reloaded["server"] == "188.114.96.3"
    assert reloaded["outbound"]["peers"][0]["address"] == "188.114.96.3"


def _singbox_check_all_cores(tmp_path: Path, cfg: dict) -> None:
    import os

    _singbox_check(tmp_path, cfg)
    local_app = Path(os.environ.get("LOCALAPPDATA") or "")
    runtime_bin = local_app / "ModBox VPN" / "data" / "bin" / "sing-box.exe"
    if runtime_bin.exists() and runtime_bin.is_file():
        cfg_file = tmp_path / "test_config_runtime.json"
        cfg_file.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        res = subprocess.run([str(runtime_bin), "check", "-c", str(cfg_file)], capture_output=True, text=True)
        assert res.returncode == 0, (
            f"Runtime sing-box ({runtime_bin}) check failed:\n{res.stdout}\n{res.stderr}"
        )


def test_scoped_vless_reality_xudp_and_locked_defaults(tmp_path):
    assert DEFAULT_ENGINE_SETTINGS["tun_stack"] == "mixed"
    assert DEFAULT_ENGINE_SETTINGS["gaming_udp_fastpath"] == "off"
    assert DEFAULT_ENGINE_SETTINGS["vless_reality_xudp"] is True

    # 1. VLESS Reality + xtls-rprx-vision + TCP gets scoped packet_encoding="xudp" automatically
    vless_reality = _sample_vless_profile()
    assert "packet_encoding" not in vless_reality["outbound"]
    cfg_default = build_singbox_config(
        profile=vless_reality,
        engine=dict(DEFAULT_ENGINE_SETTINGS),
        resolved_server_ips=["203.0.113.10"],
    )
    assert cfg_default["outbounds"][0]["packet_encoding"] == "xudp"
    _singbox_check_all_cores(tmp_path, cfg_default)

    # 2. Engine toggle vless_reality_xudp=False disables auto xudp
    eng_off = dict(DEFAULT_ENGINE_SETTINGS, vless_reality_xudp=False)
    cfg_off = build_singbox_config(
        profile=vless_reality,
        engine=eng_off,
        resolved_server_ips=["203.0.113.10"],
    )
    assert "packet_encoding" not in cfg_off["outbounds"][0]
    _singbox_check_all_cores(tmp_path, cfg_off)

    # 3. Explicit per-profile packet_encoding is never overwritten
    vless_explicit = parse_share_uri(
        "vless://11111111-2222-3333-4444-555555555555@example.com:10410"
        "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=ea.com"
        "&fp=edge&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1a2b3c&type=tcp&packetEncoding=packetaddr#ExplicitPkt"
    )
    assert vless_explicit["outbound"]["packet_encoding"] == "packetaddr"
    cfg_explicit = build_singbox_config(
        profile=vless_explicit,
        engine=dict(DEFAULT_ENGINE_SETTINGS),
        resolved_server_ips=["203.0.113.10"],
    )
    assert cfg_explicit["outbounds"][0]["packet_encoding"] == "packetaddr"
    _singbox_check_all_cores(tmp_path, cfg_explicit)

    # 4. VLESS WS+TLS (CDN) and VLESS TCP+TLS without xtls-rprx-vision/Reality must NOT get xudp forced
    vless_ws_cdn = parse_share_uri(
        "vless://12121212-1212-1212-1212-121212121212@www.nagwa.com:443"
        "?encryption=none&security=tls&sni=nagwa.elhadary.cfd&fp=edge&type=ws&host=nagwa.elhadary.cfd&path=%2Fws#CDN"
    )
    vless_tcp_tls = parse_share_uri(
        "vless://22222222-2222-3333-4444-555555555555@tcp.example.com:2053"
        "?encryption=none&security=tls&sni=www.speedtest.net&fp=edge&type=tcp#TCPTLS"
    )
    for prof in (vless_ws_cdn, vless_tcp_tls):
        cfg_other = build_singbox_config(
            profile=prof,
            engine=dict(DEFAULT_ENGINE_SETTINGS),
            resolved_server_ips=["203.0.113.10"],
        )
        assert "packet_encoding" not in cfg_other["outbounds"][0]
        _singbox_check_all_cores(tmp_path, cfg_other)


def test_limiter_dedicated_inbound_fast_path_passes_singbox_check(tmp_path):
    cfg = build_singbox_config(
        profile=_sample_vless_profile(),
        engine=dict(DEFAULT_ENGINE_SETTINGS),
        limiter_relays=[{"exe": "chrome.exe", "port": 39999, "upstream_port": 39997}],
        global_limiter_relay={
            "port": 39998,
            "upstream_port": 39997,
            "down_rate": 29.6,
            "up_rate": 29.6,
            "unit": "Mbps",
        },
        resolved_server_ips=["203.0.113.10"],
    )
    inbounds_by_tag = {ib["tag"]: ib for ib in cfg["inbounds"]}
    assert "limiter-in" in inbounds_by_tag
    assert inbounds_by_tag["limiter-in"]["type"] == "socks"
    assert inbounds_by_tag["limiter-in"]["listen"] == "127.0.0.1"
    assert inbounds_by_tag["limiter-in"]["listen_port"] == 39997

    rules = cfg["route"]["rules"]
    assert rules[0] == {"inbound": ["limiter-in"], "outbound": "proxy-out"}
    assert any(
        r.get("outbound") == "throttle-global" and r.get("inbound") == ["tun-in"] and r.get("network") == "tcp"
        for r in rules
    )
    _singbox_check_all_cores(tmp_path, cfg)


def test_tun_auto_route_always_true_and_strict_insecure_defaults(tmp_path):
    """TUN auto_route must always be True even if False is passed, and strict_route & tls.insecure default ON."""
    matching_tls_profile = parse_share_uri(
        "vless://11111111-2222-3333-4444-555555555555@node.example.net:443"
        "?encryption=none&security=tls&sni=node.example.net&type=tcp#MatchingTLS"
    )
    eng_unset = dict(DEFAULT_ENGINE_SETTINGS)
    eng_unset["tun_auto_route"] = False
    eng_unset.pop("tun_strict_route", None)
    eng_unset.pop("allow_insecure_tls", None)

    cfg = build_singbox_config(
        profile=matching_tls_profile,
        engine=eng_unset,
        resolved_server_ips=["203.0.113.10"],
    )
    tun = cfg["inbounds"][0]
    assert tun["type"] == "tun"
    assert tun["auto_route"] is True
    assert tun["strict_route"] is True
    assert cfg["outbounds"][0]["tls"]["insecure"] is True
    _singbox_check(tmp_path, cfg)
