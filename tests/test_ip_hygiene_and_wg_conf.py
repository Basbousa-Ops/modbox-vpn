"""Tests for WireGuard .conf import, strict IP/DNS/Leak hygiene, and DRM/VdoCipher preset."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from core.config_builder import build_singbox_config, get_wg_dns
from core.registry import AppContext, DEFAULT_ENGINE_SETTINGS
from modules.configs import ConfigsModule, parse_import_text, parse_wireguard_conf
from modules.split_tunnel import SplitTunnelModule


PROTON_WG_CONF = """
# Proton VPN NL-FREE#1
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.2.0.2/32
DNS = 10.2.0.1
MTU = 1420

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 185.159.157.1:51820
PersistentKeepalive = 25
"""


def _vless_primary() -> dict:
    return {
        "id": "primary-vless",
        "name": "Entry VLESS",
        "protocol": "vless",
        "server": "1.2.3.4",
        "port": 443,
        "outbound": {
            "type": "vless",
            "server": "1.2.3.4",
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
            "tls": {"enabled": True, "server_name": "example.com"},
        },
    }


def test_parse_wireguard_conf_preserves_wg_dns_and_psk():
    item = parse_wireguard_conf(PROTON_WG_CONF)
    assert item["protocol"] == "wireguard"
    assert item["name"] == "Proton VPN NL-FREE#1"
    assert item["server"] == "185.159.157.1"
    assert item["port"] == 51820
    ob = item["outbound"]
    assert ob["_wg_dns"] == "10.2.0.1"
    assert ob["address"] == ["10.2.0.2/32"]
    assert ob["mtu"] == 1420
    assert ob["peers"][0]["pre_shared_key"] == "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="
    assert get_wg_dns(item) == "10.2.0.1"

    parsed, errs = parse_import_text(PROTON_WG_CONF)
    assert not errs
    assert len(parsed) == 1
    assert parsed[0]["outbound"]["_wg_dns"] == "10.2.0.1"






def test_drm_vdocipher_bypass_preset(tmp_path: Path):
    ctx = AppContext(tmp_path)
    mod = SplitTunnelModule(ctx, {"id": "split_tunnel", "enabled": True})
    res = mod.apply_drm_bypass_preset()
    assert res["ok"] is True
    websites = res["data"]["websites"]
    vals = {(w["value"], w["action"], w["match_type"]) for w in websites}
    assert ("bassthalk.com", "direct", "domain_suffix") in vals
    assert ("vdocipher.com", "direct", "domain_suffix") in vals
