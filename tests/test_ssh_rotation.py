"""Tests for Multi-Host SSH Payload Auto-Rotation, Quota Persistence, Failover & Bypass Routing."""

from __future__ import annotations

import json
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

from core.config_builder import (
    _extract_server_endpoints,
    build_singbox_config,
    extract_profile_endpoints,
)
from core.registry import AppContext, DEFAULT_ENGINE_SETTINGS
from core.singbox_runner import SingboxRunner
from core.ssh_payload_relay import QuotaTracker, SshPayloadRelay
from modules.configs import ConfigsModule, export_profile_uri, parse_ssh_uri


BASE_DIR = Path(__file__).resolve().parent.parent
SINGBOX_BIN = BASE_DIR / "bin" / "sing-box.exe"


def _recv_until(sock: socket.socket, marker: bytes, timeout: float = 3.0) -> bytes:
    sock.settimeout(timeout)
    buf = b""
    while marker not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


# ---------------------------------------------------------------------------
# 1. URI Parsing, Export Round-Trip & Manual Builder
# ---------------------------------------------------------------------------


def test_single_host_ssh_uri_backwards_compat():
    uri = (
        "ssh://user1:pass1@198.51.100.10:22"
        "?proxyMode=payload&proxyHost=cdn.example.com&proxyPort=80"
        "&sni=cdn.example.com.site.tld"
        "&payload=GET%20%2F%20HTTP%2F1.1%5Bcrlf%5DHost%3A%20%5Bsni%5D%5Bcrlf%5DUpgrade%3A%20websocket%5Bcrlf%5D%5Bcrlf%5D"
        "#SingleSSH"
    )
    prof = parse_ssh_uri(uri)
    assert prof["protocol"] == "ssh"
    assert prof["server"] == "198.51.100.10"
    assert prof["port"] == 22
    px = prof["outbound"]["_proxy"]
    assert px["mode"] == "payload"
    assert px["host"] == "cdn.example.com"
    assert px["port"] == 80
    assert px["sni"] == "cdn.example.com.site.tld"
    assert "tls" not in px
    assert "hosts" not in px
    assert "host_daily_mb" not in px


def test_multi_host_ssh_uri_parse_and_round_trip():
    uri = (
        "ssh://voda:secret@203.0.113.50:22"
        "?proxyMode=payload"
        "&proxyHost=www.speedtest.net,www.nagwa.com"
        "&proxyPort=80"
        "&sni=www.speedtest.net.elhadary.cfd,www.nagwa.com.elhadary.cfd"
        "&hostDailyMb=92"
        "&strictQuota=1"
        "&host=custom.host.hdr"
        "&payload=GET%20%2F%20HTTP%2F1.1%5Bcrlf%5DHost%3A%20%5Bsni%5D%5Bcrlf%5DUpgrade%3A%20websocket%5Bcrlf%5D%5Bcrlf%5D"
        "#Vodafone-Rotate"
    )
    prof = parse_ssh_uri(uri)
    px = prof["outbound"]["_proxy"]
    assert px["mode"] == "payload"
    assert px["host"] == "www.speedtest.net"
    assert px["port"] == 80
    assert px["sni"] == "www.speedtest.net.elhadary.cfd"
    assert px["hosts"] == [
        {"host": "www.speedtest.net", "sni": "www.speedtest.net.elhadary.cfd"},
        {"host": "www.nagwa.com", "sni": "www.nagwa.com.elhadary.cfd"},
    ]
    assert px["host_daily_mb"] == 92.0
    assert px["strict_daily_quota"] is True
    assert px["headers"] == {"Host": "custom.host.hdr"}

    exported = export_profile_uri(prof)
    reimported = parse_ssh_uri(exported)
    assert reimported["name"] == prof["name"]
    assert reimported["server"] == prof["server"]
    assert reimported["port"] == prof["port"]
    assert reimported["outbound"]["user"] == "voda"
    assert reimported["outbound"]["password"] == "secret"
    assert reimported["outbound"]["_proxy"] == px


def test_ssh_uri_edge_cases_sni_broadcast_ports_and_trailing_empty_sni():
    # Single SNI broadcast across multiple hosts + per-host :port + omitted proxyPort
    uri1 = (
        "ssh://u:p@1.2.3.4:22?proxyMode=payload"
        "&proxyHost=a.example.com:8880,b.example.com:8080,[2001:db8::1]:8443"
        "&sni=shared.elhadary.cfd"
        "&hostDailyMb=50.5"
        "#PortsTest"
    )
    p1 = parse_ssh_uri(uri1)
    px1 = p1["outbound"]["_proxy"]
    assert px1["port"] == 8880  # inherited from entries[0].port
    assert px1["sni"] == "shared.elhadary.cfd"
    assert px1["strict_daily_quota"] is True  # defaults to True when hostDailyMb > 0
    assert px1["hosts"] == [
        {"host": "a.example.com", "sni": "shared.elhadary.cfd"},
        {"host": "b.example.com", "sni": "shared.elhadary.cfd", "port": 8080},
        {"host": "2001:db8::1", "sni": "shared.elhadary.cfd", "port": 8443},
    ]

    # Export should collapse identical SNIs to a single sni=... and preserve ports
    exp1 = export_profile_uri(p1)
    assert "sni=shared.elhadary.cfd" in exp1
    assert "shared.elhadary.cfd%2Cshared.elhadary.cfd" not in exp1
    re1 = parse_ssh_uri(exp1)
    assert re1["outbound"]["_proxy"] == px1

    # Trailing empty SNI + explicit strictQuota=0 + NaN clamping
    uri2 = (
        "ssh://u:p@1.2.3.4:22?proxyMode=payload&proxyPort=80"
        "&proxyHost=h1.example.com,h2.example.com"
        "&sni=s1.example.com,"
        "&hostDailyMb=92&strictQuota=0"
    )
    p2 = parse_ssh_uri(uri2)
    px2 = p2["outbound"]["_proxy"]
    assert px2["hosts"] == [
        {"host": "h1.example.com", "sni": "s1.example.com"},
        {"host": "h2.example.com", "sni": ""},
    ]
    assert px2["strict_daily_quota"] is False
    exp2 = export_profile_uri(p2)
    re2 = parse_ssh_uri(exp2)
    assert re2["outbound"]["_proxy"]["hosts"] == px2["hosts"]
    assert re2["outbound"]["_proxy"]["strict_daily_quota"] is False

    # Invalid / negative / NaN hostDailyMb clamps to 0.0 and strict defaults to False
    p3 = parse_ssh_uri("ssh://u:p@1.2.3.4:22?proxyMode=payload&proxyHost=h1.com&hostDailyMb=nan")
    assert "host_daily_mb" not in p3["outbound"]["_proxy"]
    assert p3["outbound"]["_proxy"].get("strict_daily_quota", False) is False


def test_configs_module_manual_save_and_export_api(tmp_path):
    ctx = AppContext(BASE_DIR, data_dir=tmp_path / "data", features_path=tmp_path / "features.json")
    mod = ConfigsModule(ctx, {"id": "configs", "name": "Configs"})
    api = mod.get_api()
    assert "configs_export_uri" in api

    res = mod.save_manual_profile(
        {
            "name": "Manual-Multi-SSH",
            "protocol": "ssh",
            "server": "203.0.113.50",
            "port": 22,
            "ssh_user": "root",
            "ssh_password": "pw",
            "ssh_proxy_mode": "payload",
            "ssh_proxy_host": "www.speedtest.net,www.nagwa.com:8080",
            "ssh_proxy_port": 80,
            "ssh_proxy_tls": False,  # SNI MUST still be saved in payload mode!
            "ssh_proxy_sni": "www.speedtest.net.elhadary.cfd,www.nagwa.com.elhadary.cfd",
            "ssh_proxy_payload": "GET / HTTP/1.1[crlf]Host: [sni][crlf]Upgrade: websocket[crlf][crlf]",
            "ssh_proxy_daily_mb": 92,
            "ssh_proxy_strict_quota": True,
        }
    )
    assert res["ok"] is True
    prof = res["profile"]
    px = prof["outbound"]["_proxy"]
    assert px["host"] == "www.speedtest.net"
    assert px["port"] == 80
    assert px["sni"] == "www.speedtest.net.elhadary.cfd"
    assert "tls" not in px
    assert px["hosts"] == [
        {"host": "www.speedtest.net", "sni": "www.speedtest.net.elhadary.cfd"},
        {"host": "www.nagwa.com", "sni": "www.nagwa.com.elhadary.cfd", "port": 8080},
    ]
    assert px["host_daily_mb"] == 92.0
    assert px["strict_daily_quota"] is True

    exp_res = api["configs_export_uri"](prof["id"])
    assert exp_res["ok"] is True
    re = parse_ssh_uri(exp_res["uri"])
    assert re["outbound"]["_proxy"] == px

    # Non-SSH fallback returns raw_uri
    vless_res = mod.import_text(
        "vless://11111111-2222-3333-4444-555555555555@v.example.com:443?security=tls#V1"
    )
    assert vless_res["ok"] is True
    vless_id = vless_res["data"]["profiles"][-1]["id"]
    v_exp = mod.export_profile_uri(vless_id)
    assert v_exp["ok"] is True
    assert v_exp["uri"].startswith("vless://")


# ---------------------------------------------------------------------------
# 2. ConfigBuilder & SingboxRunner All-Hosts Bypass / Resolution
# ---------------------------------------------------------------------------


def test_config_builder_includes_all_rotation_hosts_and_strips_proxy(tmp_path):
    prof = parse_ssh_uri(
        "ssh://u:p@203.0.113.50:22?proxyMode=payload"
        "&proxyHost=www.speedtest.net:80,www.nagwa.com:8080"
        "&sni=s1.elhadary.cfd,s2.elhadary.cfd"
        "&hostDailyMb=92&strictQuota=1"
        "&payload=GET%20%2F%20HTTP%2F1.1%5Bcrlf%5DHost%3A%20%5Bsni%5D%5Bcrlf%5D%5Bcrlf%5D"
        "#MultiBypass"
    )

    # Also test string entries & IPv6 with :port directly in _extract_server_endpoints
    raw_hosts, raw_ports = _extract_server_endpoints(
        {
            "type": "ssh",
            "server": "203.0.113.50",
            "server_port": 22,
            "_proxy": {
                "mode": "payload",
                "host": "www.speedtest.net",
                "port": 80,
                "hosts": [
                    {"host": "www.speedtest.net", "sni": "s1"},
                    "www.nagwa.com:8080",
                    "[2001:db8::1]:8443",
                    "2001:db8::2",
                ],
            },
        }
    )
    assert "www.speedtest.net" in raw_hosts
    assert "www.nagwa.com" in raw_hosts
    assert "2001:db8::1" in raw_hosts
    assert "2001:db8::2" in raw_hosts
    assert 80 in raw_ports and 8080 in raw_ports and 8443 in raw_ports

    ep_hosts, ep_ports = extract_profile_endpoints(prof)
    assert "www.speedtest.net" in ep_hosts
    assert "www.nagwa.com" in ep_hosts
    assert "203.0.113.50" in ep_hosts
    assert 80 in ep_ports and 8080 in ep_ports

    cfg = build_singbox_config(
        profile=prof,
        engine=dict(DEFAULT_ENGINE_SETTINGS),
        ssh_payload_relay_port=45001,
        resolved_server_ips=["203.0.113.50", "198.51.100.11", "198.51.100.22"],
        resolved_server_hosts={
            "www.speedtest.net": ["198.51.100.11"],
            "www.nagwa.com": ["198.51.100.22"],
        },
    )

    ssh_ob = cfg["outbounds"][0]
    assert "_proxy" not in ssh_ob
    assert ssh_ob["server"] == "127.0.0.1"
    assert ssh_ob["server_port"] == 45001

    excludes = cfg["inbounds"][0]["route_exclude_address"]
    assert "198.51.100.11/32" in excludes
    assert "198.51.100.22/32" in excludes
    assert "203.0.113.50/32" in excludes

    direct_srv_rule = next(
        r for r in cfg["route"]["rules"]
        if r.get("outbound") == "direct" and "ip_cidr" in r and "port" in r
    )
    assert "198.51.100.11/32" in direct_srv_rule["ip_cidr"]
    assert "198.51.100.22/32" in direct_srv_rule["ip_cidr"]
    assert 80 in direct_srv_rule["port"]
    assert 8080 in direct_srv_rule["port"]

    hosts_dns = next(s for s in cfg["dns"]["servers"] if s["tag"] == "hosts-dns")
    assert hosts_dns["predefined"]["www.speedtest.net"] == ["198.51.100.11"]
    assert hosts_dns["predefined"]["www.nagwa.com"] == ["198.51.100.22"]

    direct_dns_rule = next(
        r for r in cfg["dns"]["rules"]
        if r.get("server") == "direct-dns" and "domain" in r
    )
    assert "www.speedtest.net" in direct_dns_rule["domain"]
    assert "www.nagwa.com" in direct_dns_rule["domain"]

    if SINGBOX_BIN.exists():
        cfg_file = tmp_path / "rot_cfg.json"
        cfg_file.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        chk = subprocess.run([str(SINGBOX_BIN), "check", "-c", str(cfg_file)], capture_output=True, text=True)
        assert chk.returncode == 0, f"{chk.stdout}\n{chk.stderr}"


def test_singbox_runner_wires_multi_host_relay_and_pre_resolved_ips(tmp_path, monkeypatch):
    import core.singbox_runner as sr

    monkeypatch.setattr(
        sr,
        "resolve_server_ipv4s",
        lambda h: {"www.speedtest.net": ["198.51.100.11"], "www.nagwa.com": ["198.51.100.22"]}.get(h, []),
    )

    ctx = AppContext(BASE_DIR, data_dir=tmp_path / "data", features_path=tmp_path / "features.json")
    runner = SingboxRunner(ctx)
    prof = parse_ssh_uri(
        "ssh://u:p@203.0.113.50:22?proxyMode=payload&proxyPort=80"
        "&proxyHost=www.speedtest.net,www.nagwa.com"
        "&sni=s1.elhadary.cfd,s2.elhadary.cfd"
        "&hostDailyMb=92&strictQuota=1"
        "&payload=GET%20%2F%20HTTP%2F1.1%5Bcrlf%5DHost%3A%20%5Bsni%5D%5Bcrlf%5D%5Bcrlf%5D"
    )
    prof["id"] = "prof-voda-1"

    started = runner._start_ssh_payload_relay_for_profile(prof)
    assert started is not None
    relay, port, relay_ips = started
    try:
        assert port > 0
        assert "198.51.100.11" in relay_ips
        assert "198.51.100.22" in relay_ips
        assert relay.host_daily_mb == 92.0
        assert relay.strict_daily_quota is True
        assert relay.profile_key == "prof-voda-1"
        assert relay._tracker.quota_file == ctx.data_dir / "ssh_host_quota.json"
        assert relay._cached_targets_by_host["www.speedtest.net"] == ["198.51.100.11"]
        assert relay._cached_targets_by_host["www.nagwa.com"] == ["198.51.100.22"]
    finally:
        relay.stop()


# ---------------------------------------------------------------------------
# 3. Persistent Daily Quota & Midnight Rollover & Concurrent Multi-Relay Merge
# ---------------------------------------------------------------------------


def test_quota_tracker_persistence_midnight_rollover_and_concurrent_merge(tmp_path):
    quota_path = tmp_path / "ssh_host_quota.json"
    day = ["2026-12-25"]
    mono = [100.0]

    # Small writes (<512 KB, <5s) stay buffered until force flush or threshold
    t1 = QuotaTracker(quota_path, "prof-a", date_fn=lambda: day[0], monotonic_fn=lambda: mono[0])
    t1.add_bytes("h1", 1024)
    assert not quota_path.exists()

    # Crossing >= 512 KB triggers immediate atomic flush
    t1.add_bytes("h1", 512 * 1024)
    assert quota_path.exists()

    # Second relay sharing the same file merges only its own profile_key
    t2 = QuotaTracker(quota_path, "prof-b", date_fn=lambda: day[0], monotonic_fn=lambda: mono[0])
    t2.add_bytes("h2", 2048)
    t2.flush(force=True)

    raw = json.loads(quota_path.read_text(encoding="utf-8"))
    assert raw["version"] == 1
    assert raw["date"] == "2026-12-25"
    assert raw["profiles"]["prof-a"]["h1"] == 1024 + 512 * 1024
    assert raw["profiles"]["prof-b"]["h2"] == 2048

    # Restarting tracker on the same day restores usage
    t1_reloaded = QuotaTracker(quota_path, "prof-a", date_fn=lambda: day[0], monotonic_fn=lambda: mono[0])
    assert t1_reloaded.get_bytes("h1") == 1024 + 512 * 1024

    # Midnight rollover resets counters & updates on-disk date
    day[0] = "2026-12-26"
    assert t1_reloaded.get_bytes("h1") == 0
    raw_next = json.loads(quota_path.read_text(encoding="utf-8"))
    assert raw_next["date"] == "2026-12-26"
    assert raw_next["profiles"] == {}


# ---------------------------------------------------------------------------
# 4. Mid-Stream TX+RX Quota-Triggered Rotation
# ---------------------------------------------------------------------------


def _start_mock_ws_ssh_server(tag: bytes, seen_payloads: list[bytes], *, fail_mode: str = ""):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    port = srv.getsockname()[1]
    stop_ev = threading.Event()
    conns: list[socket.socket] = []

    def _handle_conn(conn: socket.socket) -> None:
        try:
            conn.settimeout(3.0)
            if fail_mode == "drop_on_connect":
                return
            req = _recv_until(conn, b"\r\n\r\n", timeout=3.0)
            seen_payloads.append(req)
            if fail_mode == "http_502":
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                return
            conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
            banner = conn.recv(256)
            if not banner:
                return
            conn.sendall(b"SSH-2.0-" + tag + b"\r\n")
            if fail_mode == "stall_after_banner":
                # Keep socket open without sending any RX bytes until closed
                while not stop_ev.is_set():
                    try:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                return
            while not stop_ev.is_set():
                try:
                    data = conn.recv(32768)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not data:
                    break
                conn.sendall(tag + b":" + data)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _accept_loop() -> None:
        srv.settimeout(0.2)
        while not stop_ev.is_set():
            try:
                conn, _ = srv.accept()
                conns.append(conn)
                threading.Thread(target=_handle_conn, args=(conn,), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                break

    t = threading.Thread(target=_accept_loop, daemon=True)
    t.start()

    def _close() -> None:
        stop_ev.set()
        try:
            srv.close()
        except Exception:
            pass
        for c in conns:
            try:
                c.close()
            except Exception:
                pass
        t.join(timeout=2.0)

    return port, _close


def test_midstream_tx_rx_quota_rotation_and_persistence(tmp_path):
    seen_1: list[bytes] = []
    seen_2: list[bytes] = []
    port1, close1 = _start_mock_ws_ssh_server(b"H1", seen_1)
    port2, close2 = _start_mock_ws_ssh_server(b"H2", seen_2)

    quota_file = tmp_path / "ssh_host_quota.json"
    logs: list[str] = []
    # ~10 KB quota per host
    limit_mb = 10240 / (1024 * 1024)

    relay = SshPayloadRelay(
        proxy_host="host1.test",
        proxy_port=port1,
        target_host="ssh.elhadary.cfd",
        target_port=22,
        payload="GET / HTTP/1.1[crlf]Host: [sni][crlf]Upgrade: websocket[crlf][crlf]",
        sni="sni1.elhadary.cfd",
        hosts=[
            {"host": "host1.test", "sni": "sni1.elhadary.cfd", "port": port1},
            {"host": "host2.test", "sni": "sni2.elhadary.cfd", "port": port2},
        ],
        resolved_hosts={"host1.test": ["127.0.0.1"], "host2.test": ["127.0.0.1"]},
        host_daily_mb=limit_mb,
        strict_daily_quota=True,
        quota_file=quota_file,
        profile_id="rot-test",
        log_callback=logs.append,
    )
    rport = relay.start()
    try:
        # Connection 1: goes to host1, then crosses 10 KB TX+RX and aborts immediately
        with socket.create_connection(("127.0.0.1", rport), timeout=3.0) as c:
            c.settimeout(3.0)
            c.sendall(b"SSH-2.0-Client\r\n")
            banner = _recv_until(c, b"\r\n")
            assert banner == b"SSH-2.0-H1\r\n"

            t0 = time.monotonic()
            c.sendall(b"X" * 12000)
            # Relay must abort both sockets immediately (<0.5s) once quota is crossed
            while True:
                try:
                    chunk = c.recv(4096)
                    if not chunk:
                        break
                except (ConnectionResetError, OSError):
                    break
            assert (time.monotonic() - t0) < 0.8

        assert any(
            "[SSH-Rotate] Host host1.test reached daily limit" in ln and "switching to host2.test" in ln
            for ln in logs
        )
        assert quota_file.exists()

        # Connection 2: automatically routes to host2 with host2's SNI!
        with socket.create_connection(("127.0.0.1", rport), timeout=3.0) as c2:
            c2.settimeout(3.0)
            c2.sendall(b"SSH-2.0-Client\r\n")
            banner2 = _recv_until(c2, b"\r\n")
            assert banner2 == b"SSH-2.0-H2\r\n"
            c2.sendall(b"HELLO")
            echo2 = c2.recv(64)
            assert echo2 == b"H2:HELLO"

        assert any(b"Host: sni1.elhadary.cfd" in p for p in seen_1)
        assert any(b"Host: sni2.elhadary.cfd" in p for p in seen_2)
    finally:
        relay.stop()
        close1()
        close2()


# ---------------------------------------------------------------------------
# 5. Handshake Failover & Cooldown
# ---------------------------------------------------------------------------


def test_handshake_failover_and_cooldown(tmp_path):
    seen_1: list[bytes] = []
    seen_2: list[bytes] = []
    port1, close1 = _start_mock_ws_ssh_server(b"H1", seen_1, fail_mode="http_502")
    port2, close2 = _start_mock_ws_ssh_server(b"H2", seen_2)

    logs: list[str] = []
    mono = [1000.0]

    relay = SshPayloadRelay(
        proxy_host="host1.test",
        proxy_port=port1,
        target_host="ssh.elhadary.cfd",
        target_port=22,
        payload="GET / HTTP/1.1[crlf]Host: [sni][crlf][crlf]",
        hosts=[
            {"host": "host1.test", "sni": "s1.test", "port": port1},
            {"host": "host2.test", "sni": "s2.test", "port": port2},
        ],
        resolved_hosts={"host1.test": ["127.0.0.1"], "host2.test": ["127.0.0.1"]},
        cooldown_s=60.0,
        monotonic_fn=lambda: mono[0],
        log_callback=logs.append,
    )
    rport = relay.start()
    try:
        # Single connection attempt fails on host1 and immediately succeeds via host2
        with socket.create_connection(("127.0.0.1", rport), timeout=3.0) as c:
            c.settimeout(3.0)
            c.sendall(b"SSH-2.0-Client\r\n")
            assert _recv_until(c, b"\r\n") == b"SSH-2.0-H2\r\n"
            c.sendall(b"PING")
            assert c.recv(64) == b"H2:PING"

        assert len(seen_1) == 1
        assert len(seen_2) == 1
        assert any(
            "[SSH-Rotate] Host host1.test handshake failed" in ln and "failing over to host2.test" in ln
            for ln in logs
        )

        # While host1 is in cooldown, next connection skips host1 completely
        with socket.create_connection(("127.0.0.1", rport), timeout=3.0) as c2:
            c2.settimeout(3.0)
            c2.sendall(b"SSH-2.0-Client\r\n")
            assert _recv_until(c2, b"\r\n") == b"SSH-2.0-H2\r\n"
        assert len(seen_1) == 1
        assert len(seen_2) == 2
    finally:
        relay.stop()
        close1()
        close2()


# ---------------------------------------------------------------------------
# 6. Zero-Bundle Active-TX / 0-RX Stall Failover vs Idle 0-TX Survival
# ---------------------------------------------------------------------------


def test_stall_detection_kills_active_tx_0_rx_and_preserves_idle_0_tx():
    seen_1: list[bytes] = []
    seen_2: list[bytes] = []
    port1, close1 = _start_mock_ws_ssh_server(b"H1", seen_1, fail_mode="stall_after_banner")
    port2, close2 = _start_mock_ws_ssh_server(b"H2", seen_2)

    logs: list[str] = []
    relay = SshPayloadRelay(
        proxy_host="host1.test",
        proxy_port=port1,
        target_host="ssh.elhadary.cfd",
        target_port=22,
        payload="GET / HTTP/1.1[crlf]Host: [sni][crlf][crlf]",
        hosts=[
            {"host": "host1.test", "sni": "s1.test", "port": port1},
            {"host": "host2.test", "sni": "s2.test", "port": port2},
        ],
        resolved_hosts={"host1.test": ["127.0.0.1"], "host2.test": ["127.0.0.1"]},
        stall_timeout_s=0.35,
        cooldown_s=60.0,
        log_callback=logs.append,
    )
    rport = relay.start()
    try:
        with socket.create_connection(("127.0.0.1", rport), timeout=3.0) as c:
            c.settimeout(3.0)
            c.sendall(b"SSH-2.0-Client\r\n")
            assert _recv_until(c, b"\r\n") == b"SSH-2.0-H1\r\n"

            # Idle 0-TX for > stall_timeout_s (0.55s > 0.35s) MUST NOT be killed
            time.sleep(0.55)
            assert not any("stalled (0 RX after TX)" in ln for ln in logs)

            # Now send active TX while host1 drops RX -> stall watchdog fires and aborts socket!
            c.sendall(b"ACTIVE_PAYLOAD_NO_REPLY")
            c.settimeout(2.0)
            eof_hit = False
            try:
                while True:
                    d = c.recv(4096)
                    if not d:
                        eof_hit = True
                        break
            except (ConnectionResetError, OSError):
                eof_hit = True
            assert eof_hit is True

        assert any(
            "[SSH-Rotate] Host host1.test stalled (0 RX after TX) -> switching to host2.test" in ln
            for ln in logs
        )

        # Next connection rotates to host2 because host1 is in cooldown
        with socket.create_connection(("127.0.0.1", rport), timeout=3.0) as c2:
            c2.settimeout(3.0)
            c2.sendall(b"SSH-2.0-Client\r\n")
            assert _recv_until(c2, b"\r\n") == b"SSH-2.0-H2\r\n"
            c2.sendall(b"OK")
            assert c2.recv(64) == b"H2:OK"
    finally:
        relay.stop()
        close1()
        close2()


# ---------------------------------------------------------------------------
# 7. Strict-Quota Bundle Protection
# ---------------------------------------------------------------------------


def test_strict_quota_bundle_protection_blocks_upstream_sockets(tmp_path):
    upstream_hits: list[bytes] = []
    port1, close1 = _start_mock_ws_ssh_server(b"H1", upstream_hits)
    port2, close2 = _start_mock_ws_ssh_server(b"H2", upstream_hits)

    quota_file = tmp_path / "ssh_host_quota.json"
    today = "2026-12-25"
    limit_bytes = 2048
    limit_mb = limit_bytes / (1024 * 1024)

    # Pre-seed both hosts at daily limit
    quota_file.write_text(
        json.dumps(
            {
                "version": 1,
                "date": today,
                "profiles": {
                    "strict-prof": {
                        "host1.test": limit_bytes,
                        "host2.test": limit_bytes + 50,
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    logs: list[str] = []
    mono = [500.0]
    relay = SshPayloadRelay(
        proxy_host="host1.test",
        proxy_port=port1,
        target_host="ssh.elhadary.cfd",
        target_port=22,
        payload="GET / HTTP/1.1[crlf]Host: [sni][crlf][crlf]",
        hosts=[
            {"host": "host1.test", "sni": "s1.test", "port": port1},
            {"host": "host2.test", "sni": "s2.test", "port": port2},
        ],
        resolved_hosts={"host1.test": ["127.0.0.1"], "host2.test": ["127.0.0.1"]},
        host_daily_mb=limit_mb,
        strict_daily_quota=True,
        quota_file=quota_file,
        profile_id="strict-prof",
        date_fn=lambda: today,
        monotonic_fn=lambda: mono[0],
        log_callback=logs.append,
    )
    rport = relay.start()
    try:
        for _ in range(3):
            with socket.create_connection(("127.0.0.1", rport), timeout=2.0) as c:
                c.settimeout(2.0)
                try:
                    c.sendall(b"SSH-2.0-Client\r\n")
                except OSError:
                    pass
                data = b""
                try:
                    data = c.recv(256)
                except OSError:
                    pass
                assert data == b""

        # Zero upstream connections opened
        assert upstream_hits == []
        # Rate-limited log emitted once within 15s window
        block_msgs = [
            ln
            for ln in logs
            if ln == "All SSH rotation hosts reached their daily quota today — paused until midnight to protect your main bundle"
        ]
        assert len(block_msgs) == 1

        # After 16s, rate limiter allows another log emission
        mono[0] += 16.0
        with socket.create_connection(("127.0.0.1", rport), timeout=2.0) as c:
            c.settimeout(2.0)
            try:
                assert c.recv(256) == b""
            except OSError:
                pass
        block_msgs_2 = [
            ln
            for ln in logs
            if ln == "All SSH rotation hosts reached their daily quota today — paused until midnight to protect your main bundle"
        ]
        assert len(block_msgs_2) == 2
    finally:
        relay.stop()
        close1()
        close2()


# ---------------------------------------------------------------------------
# 8. Regression Tests (Gate 2 Repairs)
# ---------------------------------------------------------------------------


def test_non_strict_quota_wrap_around_pipes_without_aborting(tmp_path):
    seen_1: list[bytes] = []
    seen_2: list[bytes] = []
    port1, close1 = _start_mock_ws_ssh_server(b"H1", seen_1)
    port2, close2 = _start_mock_ws_ssh_server(b"H2", seen_2)

    quota_file = tmp_path / "ssh_host_quota.json"
    today = "2026-12-25"
    limit_bytes = 1024
    limit_mb = limit_bytes / (1024 * 1024)

    # Both hosts already exceed limit; host2 has less usage so wrap-around picks host2
    quota_file.write_text(
        json.dumps(
            {
                "version": 1,
                "date": today,
                "profiles": {
                    "nonstrict-prof": {
                        "host1.test": limit_bytes + 500,
                        "host2.test": limit_bytes + 100,
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    logs: list[str] = []
    relay = SshPayloadRelay(
        proxy_host="host1.test",
        proxy_port=port1,
        target_host="ssh.elhadary.cfd",
        target_port=22,
        payload="GET / HTTP/1.1[crlf]Host: [sni][crlf][crlf]",
        hosts=[
            {"host": "host1.test", "sni": "s1.test", "port": port1},
            {"host": "host2.test", "sni": "s2.test", "port": port2},
        ],
        resolved_hosts={"host1.test": ["127.0.0.1"], "host2.test": ["127.0.0.1"]},
        host_daily_mb=limit_mb,
        strict_daily_quota=False,
        quota_file=quota_file,
        profile_id="nonstrict-prof",
        date_fn=lambda: today,
        log_callback=logs.append,
    )
    rport = relay.start()
    try:
        with socket.create_connection(("127.0.0.1", rport), timeout=3.0) as c:
            c.settimeout(3.0)
            c.sendall(b"SSH-2.0-Client\r\n")
            assert _recv_until(c, b"\r\n") == b"SSH-2.0-H2\r\n"

            # Multiple writes exceeding quota must NOT abort the tunnel
            c.sendall(b"FIRST_CHUNK_" + b"A" * 2048)
            echo1 = c.recv(4096)
            assert echo1.startswith(b"H2:FIRST_CHUNK_")

            c.sendall(b"SECOND_CHUNK_" + b"B" * 2048)
            echo2 = c.recv(4096)
            assert echo2.startswith(b"H2:SECOND_CHUNK_")

        assert not any("paused until midnight" in ln for ln in logs)
    finally:
        relay.stop()
        close1()
        close2()

    saved = json.loads(quota_file.read_text(encoding="utf-8"))
    assert saved["profiles"]["nonstrict-prof"]["host2.test"] > limit_bytes + 100 + 4096


def test_quota_tracker_concurrent_flush_on_same_tracker_preserves_latest(tmp_path):
    quota_file = tmp_path / "ssh_host_quota.json"
    tracker = QuotaTracker(quota_file, "race-prof", date_fn=lambda: "2026-12-25")

    workers = 8
    iters = 50
    chunk = 100
    errors: list[BaseException] = []
    barrier = threading.Barrier(workers)

    def _worker() -> None:
        try:
            barrier.wait(timeout=3.0)
            for _ in range(iters):
                tracker.add_bytes("h1", chunk)
                tracker.flush(force=True)
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)

    assert not errors
    tracker.flush(force=True)
    expected = workers * iters * chunk
    assert tracker.get_bytes("h1") == expected
    disk = json.loads(quota_file.read_text(encoding="utf-8"))
    assert disk["profiles"]["race-prof"]["h1"] == expected


def test_parse_ssh_uri_proxy_mode_none_and_omitted_proxy_mode_parity():
    # proxyMode=none must NOT emit _proxy even when tls=1 is present
    p_none = parse_ssh_uri("ssh://u:p@1.2.3.4:22?proxyMode=none&tls=1#DirectSSH")
    assert "_proxy" not in p_none["outbound"]

    # Omitted proxyMode with non-empty proxyHost must infer proxyMode="payload"
    p_inferred = parse_ssh_uri("ssh://u:p@1.2.3.4:22?proxyHost=a.com,b.com#InferredPayload")
    px = p_inferred["outbound"]["_proxy"]
    assert px["mode"] == "payload"
    assert px["host"] == "a.com"
    assert px["hosts"] == [
        {"host": "a.com", "sni": ""},
        {"host": "b.com", "sni": ""},
    ]

