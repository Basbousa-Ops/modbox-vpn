"""Unit tests for native Cloudflare WARP MASQUE (usque.exe), WARP In-Tunnel IPv6, and CleanIP WARP grading."""

from __future__ import annotations

import json
from unittest.mock import patch

from core.config_builder import (
    build_singbox_config,
    extract_all_needed_profile_ids,
    is_masque_profile,
    is_warp_profile,
)
from core.registry import DEFAULT_ENGINE_SETTINGS
from core.warp_generator import check_chain_health_via_proxy


def _sample_masque_profile(endpoint_v4: str = "162.159.198.2") -> dict:
    return {
        "id": "masque-direct-1",
        "name": "Cloudflare WARP MASQUE (Direct)",
        "protocol": "masque",
        "server": endpoint_v4,
        "port": 443,
        "outbound": {
            "type": "socks",
            "server": "127.0.0.1",
            "server_port": 10808,
            "version": "5",
            "_warp": True,
            "_warp_masque": {
                "enabled": True,
                "config_path": "C:/temp/masque_test.json",
                "endpoint_v4": endpoint_v4,
                "connect_port": 443,
            },
        },
    }


def _sample_warp_wg_profile() -> dict:
    return {
        "id": "warp-wg-1",
        "name": "Cloudflare WARP (Chained)",
        "protocol": "wireguard",
        "server": "188.114.97.3",
        "port": 2408,
        "outbound": {
            "type": "wireguard",
            "address": ["172.16.0.2/32", "2606:4700:110::1234/128"],
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "mtu": 1280,
            "peers": [
                {
                    "address": "188.114.97.3",
                    "port": 2408,
                    "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                    "allowed_ips": ["0.0.0.0/0", "::/0"],
                }
            ],
            "_warp": True,
        },
    }


def _sample_vless_profile() -> dict:
    return {
        "id": "vless-1",
        "name": "Ps-reality::elhadary.",
        "protocol": "vless",
        "server": "203.0.113.10",
        "port": 443,
        "outbound": {
            "type": "vless",
            "server": "203.0.113.10",
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
        },
    }




def test_masque_config_build_loop_prevention_and_socks_port():
    prof = _sample_masque_profile("162.159.198.2")
    assert is_masque_profile(prof) is True
    assert is_warp_profile(prof) is True

    _extra_ids, direct_hosts = extract_all_needed_profile_ids(prof, dict(DEFAULT_ENGINE_SETTINGS))
    for expected_ip in ("162.159.198.1", "162.159.198.2", "162.159.199.1", "162.159.199.2"):
        assert expected_ip in direct_hosts

    cfg = build_singbox_config(
        profile=prof,
        engine=dict(DEFAULT_ENGINE_SETTINGS),
        masque_relay_port=15432,
        split_tunnel={
            "mode": "global",
            "apps": [],
            "websites": [{"value": "bassthalk.com", "match_type": "domain_suffix", "action": "direct", "enabled": True}],
        },
    )

    proxy_ob = next(ob for ob in cfg["outbounds"] if ob["tag"] == "proxy-out")
    assert proxy_ob["type"] == "socks"
    assert proxy_ob["server"] == "127.0.0.1"
    assert proxy_ob["server_port"] == 15432
    assert proxy_ob["version"] == "5"
    assert "_warp_masque" not in proxy_ob
    assert "_warp" not in proxy_ob

    rules = cfg["route"]["rules"]
    usque_idx = next(
        i for i, r in enumerate(rules)
        if r.get("process_name") == ["usque.exe"] and r.get("outbound") == "direct"
    )
    quic_idx = next(
        i for i, r in enumerate(rules)
        if r.get("network") == "udp" and r.get("port") == 443 and r.get("action") == "reject"
    )
    assert usque_idx < quic_idx

    tun_in = next(ib for ib in cfg["inbounds"] if ib["tag"] == "tun-in")
    excludes = tun_in.get("route_exclude_address") or []
    for cidr in ("162.159.198.1/32", "162.159.198.2/32", "162.159.199.1/32", "162.159.199.2/32"):
        assert cidr in excludes
    assert "fdfe:dcba:9876::1/126" in tun_in["address"]

    assert cfg["dns"]["strategy"] == "prefer_ipv6"
    direct_dns_rules = [r for r in cfg["dns"]["rules"] if r.get("server") == "direct-dns"]
    assert any(r.get("strategy") == "ipv4_only" for r in direct_dns_rules)
    assert not any(r.get("ip_version") == 6 and r.get("action") == "reject" for r in rules)




def test_non_warp_profile_preserves_ipv6_block():
    vless = _sample_vless_profile()
    engine = dict(DEFAULT_ENGINE_SETTINGS)
    engine["warp_chain_enabled"] = False
    engine["block_ipv6"] = True
    engine["warp_prefer_ipv6"] = True

    cfg = build_singbox_config(profile=vless, engine=engine)
    tun_in = next(ib for ib in cfg["inbounds"] if ib["tag"] == "tun-in")
    assert "fdfe:dcba:9876::1/126" not in tun_in["address"]
    assert cfg["dns"]["strategy"] == "ipv4_only"
    assert any(r.get("ip_version") == 6 and r.get("action") == "reject" for r in cfg["route"]["rules"])


def test_cleanip_warp_ipv6_grading():
    def fake_probe(_opener, url, **_kw):
        if "cdn-cgi/trace" in url:
            return 200, {}, "ip=104.28.245.1\ncolo=MRS\nloc=EG\nwarp=on\n"
        if url == "https://api.ipify.org":
            return 200, {}, "104.28.245.1"
        if url == "https://api64.ipify.org":
            return 200, {}, "2a09:bac1:2220:10::3b6:6"
        if "ip-api.com" in url:
            return 200, {}, json.dumps({
                "status": "success",
                "country": "Egypt",
                "countryCode": "EG",
                "isp": "Cloudflare, Inc.",
                "org": "Cloudflare Warp",
                "as": "AS13335 Cloudflare, Inc.",
                "hosting": False,
                "proxy": True,
                "mobile": False,
                "query": "104.28.245.1",
            })
        if "youtube.com" in url:
            return 200, {}, '"INNERTUBE_CONTEXT_GL":"EG"'
        if "gemini.google.com" in url:
            return 200, {}, "<html>Gemini</html>"
        if "chatgpt.com" in url:
            return 200, {}, "<html>ChatGPT</html>"
        return 404, {}, ""

    with patch("core.warp_generator._probe_http_response", side_effect=fake_probe):
        res = check_chain_health_via_proxy(12081)

    assert res["ok"] is True
    assert res["is_clean"] is True
    assert res["purity_grade"] == "Clean WARP (IPv6)"
    assert res["exit_ipv4"] == "104.28.245.1"
    assert res["exit_ipv6"] == "2a09:bac1:2220:10::3b6:6"




def test_loopback_opener_bypasses_system_proxy_and_nonblocking_status_and_repair(tmp_path):
    import threading
    import urllib.request
    from core.registry import AppContext
    from core.singbox_runner import SingboxRunner

    ctx = AppContext(tmp_path)
    runner = SingboxRunner(ctx)

    opener = runner._build_loopback_opener()
    proxy_handlers = [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert all(h.proxies == {} for h in proxy_handlers)

    # Non-blocking get_status while _lock is held by another thread
    acquired = threading.Event()
    release = threading.Event()

    def hold_lock():
        with runner._lock:
            acquired.set()
            release.wait(timeout=2.0)

    t = threading.Thread(target=hold_lock, daemon=True)
    t.start()
    assert acquired.wait(timeout=1.0)
    try:
        st = runner.get_status()
        assert st["connected"] is False
        assert "connecting" in st
    finally:
        release.set()
        t.join(timeout=1.0)

    with patch.object(runner, "_cleanup_orphaned_binaries", return_value=[]), \
         patch.object(runner, "_cleanup_stale_nrpt_rules", return_value=True), \
         patch.object(runner, "_clear_stale_modbox_system_proxy", return_value=False), \
         patch.object(runner, "_run_net_cmd") as mock_net:
        mock_net.return_value.returncode = 0
        res = runner.repair_network()
        assert res["ok"] is True
        assert res["nrpt_cleaned"] is True
        assert res["dns_flushed"] is True








def test_gemini_task_supported_regions_grading_and_scoring():
    from core.warp_generator import GEMINI_TASK_SUPPORTED_REGIONS, check_chain_health_via_proxy, score_warp_probe

    assert {"US", "CA", "JP", "KR", "AU", "IN"}.issubset(GEMINI_TASK_SUPPORTED_REGIONS)

    def _run_probe_for_gl(gl: str, gem_code: int = 200):
        def fake_probe(_opener, url, **_kwargs):
            if "cdn-cgi/trace" in url:
                return 200, {}, "ip=104.28.197.9\ncol=FRA\nloc=US\nwarp=on\n"
            if "ipify" in url:
                return 200, {}, "104.28.197.9"
            if "ip-api.com" in url:
                return 200, {}, '{"status":"success","country":"United States","countryCode":"US","isp":"Cloudflare","org":"Cloudflare","as":"AS13335","hosting":false,"proxy":false,"mobile":false,"query":"104.28.197.9"}'
            if "youtube.com" in url:
                return 200, {}, f'{{"INNERTUBE_CONTEXT_GL":"{gl}"}}'
            if "gemini.google.com" in url:
                return gem_code, {}, "<html>Gemini</html>"
            if "chatgpt.com" in url:
                return 200, {}, "<html>ChatGPT</html>"
            return 404, {}, ""

        with patch("core.warp_generator._probe_http_response", side_effect=fake_probe):
            return check_chain_health_via_proxy(12081)

    assert _run_probe_for_gl("US")["gemini_task_status"] == "ready"
    assert _run_probe_for_gl("EG")["gemini_task_status"] == "limited_region"
    assert _run_probe_for_gl("DE")["gemini_task_status"] == "eea_excluded"
    assert _run_probe_for_gl("RU")["gemini_task_status"] == "blocked"

    base = {"ok": True, "exit_ip": "104.28.197.9", "warp": "on", "colo": "FRA", "gemini_status": "clean", "chatgpt_status": "clean", "ping_ms": 100}
    assert score_warp_probe({**base, "google_gl": "US"}) > score_warp_probe({**base, "google_gl": "CA"})
    assert score_warp_probe({**base, "google_gl": "CA"}) > score_warp_probe({**base, "google_gl": "EG"})
    assert score_warp_probe({**base, "google_gl": "EG"}) > score_warp_probe({**base, "google_gl": "DE"})
