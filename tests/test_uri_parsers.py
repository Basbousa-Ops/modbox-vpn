"""Tests for universal share URI parsers, Base64 subscriptions, and JSON import."""

import base64
import json

import pytest

from modules.configs import parse_import_text, parse_share_uri


def test_parse_vless_reality_vision():
    uri = (
        "vless://11111111-2222-3333-4444-555555555555@example.com:10410"
        "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=ea.com"
        "&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1a2b3c&type=tcp#My-Reality"
    )
    p = parse_share_uri(uri)
    assert p["name"] == "My-Reality"
    assert p["protocol"] == "vless"
    assert p["server"] == "example.com"
    assert p["port"] == 10410
    ob = p["outbound"]
    assert ob["type"] == "vless"
    assert ob["flow"] == "xtls-rprx-vision"
    assert ob["tls"]["enabled"] is True
    assert ob["tls"]["server_name"] == "ea.com"
    assert ob["tls"]["utls"] == {"enabled": True, "fingerprint": "chrome"}
    assert ob["tls"]["reality"] == {
        "enabled": True,
        "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "short_id": "1a2b3c",
    }


def test_parse_vmess_ws_tls():
    raw = {
        "v": "2",
        "ps": "VMess WS Node",
        "add": "vm.example.net",
        "port": "443",
        "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "aid": "0",
        "net": "ws",
        "type": "none",
        "host": "cdn.example.net",
        "path": "/ws",
        "tls": "tls",
        "sni": "cdn.example.net",
    }
    b64 = base64.b64encode(json.dumps(raw).encode()).decode()
    p = parse_share_uri(f"vmess://{b64}")
    assert p["protocol"] == "vmess"
    assert p["name"] == "VMess WS Node"
    assert p["outbound"]["transport"] == {"type": "ws", "path": "/ws", "headers": {"Host": "cdn.example.net"}}
    assert p["outbound"]["tls"]["server_name"] == "cdn.example.net"


def test_parse_trojan_grpc():
    uri = "trojan://secretpass@tr.example.com:443?type=grpc&serviceName=mygrpc&sni=tr.example.com&fp=firefox#Trojan-GRPC"
    p = parse_share_uri(uri)
    assert p["protocol"] == "trojan"
    assert p["outbound"]["password"] == "secretpass"
    assert p["outbound"]["transport"] == {"type": "grpc", "service_name": "mygrpc"}
    assert p["outbound"]["tls"]["utls"]["fingerprint"] == "firefox"


def test_parse_ss_sip002_and_legacy():
    creds = base64.b64encode(b"aes-256-gcm:mypassword").decode()
    p1 = parse_share_uri(f"ss://{creds}@ss.example.com:8388#SS-SIP")
    assert p1["outbound"]["method"] == "aes-256-gcm"
    assert p1["outbound"]["password"] == "mypassword"
    assert p1["outbound"]["server_port"] == 8388

    legacy = base64.b64encode(b"chacha20-ietf-poly1305:pw2@ss2.example.com:9000").decode()
    p2 = parse_share_uri(f"ss://{legacy}#SS-Legacy")
    assert p2["outbound"]["method"] == "chacha20-ietf-poly1305"
    assert p2["outbound"]["server"] == "ss2.example.com"


def test_parse_hysteria2_and_tuic_and_wireguard():
    hy2 = parse_share_uri("hy2://mypw@hy.example.com:8443?sni=hy.example.com&obfs=salamander&obfs-password=obfspw#HY2")
    assert hy2["outbound"]["type"] == "hysteria2"
    assert hy2["outbound"]["obfs"] == {"type": "salamander", "password": "obfspw"}

    tuic = parse_share_uri("tuic://11111111-2222-3333-4444-555555555555:tuicpw@t.example.com:443?congestion_control=bbr&alpn=h3#TUIC")
    assert tuic["outbound"]["type"] == "tuic"
    assert tuic["outbound"]["congestion_control"] == "bbr"

    wg = parse_share_uri(
        "wg://PRIVKEY123456789012345678901234567890123456=@wg.example.com:51820"
        "?publickey=PUBKEY123456789012345678901234567890123456=&address=10.66.66.2/32&mtu=1400#WG"
    )
    assert wg["outbound"]["type"] == "wireguard"
    assert wg["outbound"]["peers"][0]["address"] == "wg.example.com"


def test_parse_base64_subscription_and_json():
    lines = "\n".join(
        [
            "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls#NodeA",
            "trojan://pw@b.example.com:443#NodeB",
        ]
    )
    blob = base64.b64encode(lines.encode()).decode()
    profs, errs = parse_import_text(blob)
    assert len(profs) == 2
    assert not errs

    raw_json = json.dumps({"type": "vless", "tag": "ManualJSON", "server": "c.example.com", "server_port": 443, "uuid": "11111111-2222-3333-4444-555555555555"})
    profs2, errs2 = parse_import_text(raw_json)
    assert len(profs2) == 1
    assert profs2[0]["name"] == "ManualJSON"
    assert not errs2


def test_manual_gui_editor_all_protocols_pass_singbox_check(tmp_path):
    import subprocess
    from pathlib import Path
    from core.config_builder import build_singbox_config
    from core.registry import AppContext, DEFAULT_ENGINE_SETTINGS
    from modules.configs import ConfigsModule

    singbox_bin = Path(__file__).resolve().parent.parent / "bin" / "sing-box.exe"
    ctx = AppContext(tmp_path)
    mod = ConfigsModule(ctx, {"id": "configs", "name": "Configs"})

    payloads = [
        {
            "name": "VLESS-Full",
            "protocol": "vless",
            "server": "1.2.3.4",
            "port": 10410,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "flow": "xtls-rprx-vision",
            "packet_encoding": "xudp",
            "security": "reality",
            "sni": "ea.com",
            "fingerprint": "edge",
            "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "short_id": "1a2b",
            "network": "tcp",
            "tcp_fast_open": True,
        },
        {
            "name": "VMess-WS-Mux",
            "protocol": "vmess",
            "server": "vm.example.com",
            "port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "cipher": "aes-128-gcm",
            "alter_id": 0,
            "global_padding": True,
            "authenticated_length": True,
            "network": "ws",
            "ws_host": "cdn.example.com",
            "path": "/ws",
            "max_early_data": 2048,
            "headers": "User-Agent: ModBox/1.0",
            "security": "tls",
            "sni": "cdn.example.com",
            "alpn": "http/1.1",
            "fingerprint": "firefox",
            "allow_insecure": True,
            "mux_enabled": True,
            "mux_protocol": "h2mux",
            "mux_max_connections": 4,
            "mux_min_streams": 4,
            "mux_padding": True,
        },
        {
            "name": "Trojan-gRPC",
            "protocol": "trojan",
            "server": "tr.example.com",
            "port": 443,
            "password": "secret123",
            "network": "grpc",
            "grpc_service_name": "mygrpc",
            "grpc_idle_timeout": "15s",
            "grpc_ping_timeout": "15s",
            "grpc_permit_without_stream": True,
            "security": "tls",
            "sni": "tr.example.com",
            "fingerprint": "safari",
        },
        {
            "name": "SS-UoT",
            "protocol": "shadowsocks",
            "server": "ss.example.com",
            "port": 8388,
            "cipher": "aes-256-gcm",
            "password": "sspass",
            "udp_over_tcp": True,
        },
        {
            "name": "HY2-Obfs",
            "protocol": "hysteria2",
            "server": "hy.example.com",
            "port": 8443,
            "password": "hypw",
            "up_mbps": 50,
            "down_mbps": 100,
            "obfs_type": "salamander",
            "obfs_password": "obfspw",
            "server_ports": "20000:50000",
            "hop_interval": "30s",
            "sni": "hy.example.com",
            "allow_insecure": True,
        },
        {
            "name": "TUIC-Full",
            "protocol": "tuic",
            "server": "tuic.example.com",
            "port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "password": "tpw",
            "congestion_control": "bbr",
            "udp_relay_mode": "native",
            "zero_rtt_handshake": True,
            "heartbeat": "10s",
            "sni": "tuic.example.com",
            "alpn": "h3",
        },
        {
            "name": "WG-Full",
            "protocol": "wireguard",
            "server": "wg.example.com",
            "port": 51820,
            "wg_addresses": "10.66.66.2/32",
            "wg_private_key": "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=",
            "wg_public_key": "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=",
            "wg_reserved": "1,2,3",
            "wg_mtu": 1400,
        },
        {
            "name": "SSH-HTTP-Proxy",
            "protocol": "ssh",
            "server": "ssh.example.com",
            "port": 22,
            "ssh_user": "root",
            "ssh_password": "sshpassword",
            "ssh_client_version": "SSH-2.0-OpenSSH_9.6",
            "ssh_proxy_mode": "http",
            "ssh_proxy_host": "cdn.example.com",
            "ssh_proxy_port": 443,
            "ssh_proxy_username": "puser",
            "ssh_proxy_password": "ppass",
            "ssh_proxy_headers": "Host: ea.com\nX-Online-Host: ea.com",
            "ssh_proxy_tls": True,
            "ssh_proxy_sni": "ea.com",
            "ssh_proxy_fingerprint": "edge",
            "ssh_proxy_allow_insecure": True,
        },
        {
            "name": "SSH-Payload-WS",
            "protocol": "ssh",
            "server": "ssh.example.com",
            "port": 22,
            "ssh_user": "ubuntu",
            "ssh_password": "pw",
            "ssh_proxy_mode": "payload",
            "ssh_proxy_host": "ws.example.com",
            "ssh_proxy_port": 80,
            "ssh_proxy_payload": "GET / HTTP/1.1[crlf]Host: ea.com[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]",
        },
    ]

    for idx, pl in enumerate(payloads):
        res = mod.save_manual_profile(pl)
        assert res["ok"] is True, f"{pl['name']} failed: {res}"
        cfg = build_singbox_config(
            profile=res["profile"],
            engine=dict(DEFAULT_ENGINE_SETTINGS),
            resolved_server_ips=["203.0.113.10"],
        )
        cfg_file = tmp_path / f"gui_{idx}.json"
        cfg_file.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        chk = subprocess.run([str(singbox_bin), "check", "-c", str(cfg_file)], capture_output=True, text=True)
        assert chk.returncode == 0, f"{pl['name']} sing-box check failed:\n{chk.stdout}\n{chk.stderr}"

    # Also test editing an existing profile in place via GUI form
    first = mod.list_profiles()["profiles"][0]
    edit_pl = dict(payloads[0], id=first["id"], fingerprint="firefox", sni="store.steampowered.com")
    upd = mod.save_manual_profile(edit_pl)
    assert upd["ok"] is True
    assert upd["profile"]["outbound"]["tls"]["utls"]["fingerprint"] == "firefox"
    assert upd["profile"]["outbound"]["tls"]["server_name"] == "store.steampowered.com"
