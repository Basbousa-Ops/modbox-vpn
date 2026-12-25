"""Pure sing-box 1.14.x configuration builder for ModBox VPN.

Produces clean, validated sing-box JSON using House VPN's verified high-throughput defaults
(TUN mixed stack, MTU 1400, QUIC UDP/443 block, IPv4-only DNS via 8.8.8.8 DoH, IPv6 reject,
endpoint_independent_nat) while layering on universal outbound profiles, App + Website split
tunneling, and per-app bandwidth limiter relays.
"""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import re
import socket
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


MASQUE_DIRECT_HOSTS: tuple[str, ...] = (
    "162.159.198.1",
    "162.159.198.2",
    "162.159.199.1",
    "162.159.199.2",
)
MASQUE_TUN_EXCLUDE_CIDRS: tuple[str, ...] = (
    "162.159.198.1/32",
    "162.159.198.2/32",
    "162.159.199.1/32",
    "162.159.199.2/32",
    "162.159.198.0/24",
    "2606:4700:103::/48",
)

LAN_CIDRS = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
]

WARP_CLEAN_GOOGLE_AI_DOMAINS: tuple[str, ...] = (
    "gemini.google.com",
    "bard.google.com",
    "aistudio.google.com",
    "makersuite.google.com",
    "notebooklm.google.com",
    "antigravity.google",
    "labs.google",
    "deepmind.google",
    "ai.google",
    "ai.google.dev",
    "jules.google",
    "jules.google.com",
    "opal.google",
    "mariner.google",
    "flow.google",
    "idx.google.com",
    "generativelanguage.googleapis.com",
    "alkalimakersuite-pa.clients6.google.com",
    "aisandbox-pa.googleapis.com",
    "proactivebackend-pa.googleapis.com",
    "waa-pa.clients6.google.com",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.sandbox.googleapis.com",
    "autopush-cloudcode-pa.sandbox.googleapis.com",
    "accounts.google.com",
    "myaccount.google.com",
    "ogs.google.com",
    "play.google.com",
    "clients6.google.com",
)

WARP_CLEAN_GOOGLE_ALL_SUFFIXES: tuple[str, ...] = (
    "google",
    "goog",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "google.dev",
    "google.ai",
    "g.co",
    "withgoogle.com",
    "youtube.com",
    "googlevideo.com",
    "youtu.be",
    "ytimg.com",
    "ggpht.com",
    "gvt1.com",
    "gvt2.com",
    "gvt3.com",
    "1e100.net",
    "gmail.com",
    "googlemail.com",
    "googlesource.com",
    "android.com",
    "chrome.com",
    "chromium.org",
    "firebaseio.com",
    "firebaseapp.com",
    "web.dev",
    "google.co.uk",
    "google.de",
    "google.com.eg",
    "google.ca",
    "google.fr",
    "recaptcha.net",
    "googleadservices.com",
    "googletagmanager.com",
    "google-analytics.com",
    "doubleclick.net",
    "kaggle.com",
    "tensorflow.org",
)


def _build_tun_route_exclude_addresses(
    server_cidrs: list[str],
    *,
    bypass_lan: bool,
    tun_address: str,
    block_ipv6: bool,
) -> list[str]:
    """Build sing-box TUN route_exclude_address list without excluding the TUN subnet itself."""
    candidates: list[str] = list(server_cidrs)
    if bypass_lan:
        candidates.extend(
            [
                "10.0.0.0/8",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "192.168.0.0/16",
                "224.0.0.0/4",
                "255.255.255.255/32",
            ]
        )
        rfc1918_172 = ipaddress.IPv4Network("172.16.0.0/12")
        try:
            tun_net = ipaddress.IPv4Network(tun_address, strict=False)
        except ValueError:
            tun_net = None
        if tun_net is not None and tun_net.subnet_of(rfc1918_172):
            if tun_net != rfc1918_172:
                candidates.extend(str(n) for n in rfc1918_172.address_exclude(tun_net))
        else:
            candidates.append("172.16.0.0/12")
        if not block_ipv6:
            candidates.extend(["fe80::/10", "ff00::/8"])

    deduped: list[str] = []
    seen: set[str] = set()
    for cidr in candidates:
        c = (cidr or "").strip()
        if c and c not in seen:
            seen.add(c)
            deduped.append(c)
    return deduped


def is_ip_literal(host: str) -> bool:
    if not host:
        return False
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def resolve_server_ipv4s(host: str) -> list[str]:
    """Resolve a proxy server hostname to IPv4 addresses before TUN routes come up."""
    if not host:
        return []
    cleaned = host.strip("[]")
    if is_ip_literal(cleaned):
        ip = ipaddress.ip_address(cleaned)
        return [str(ip)] if ip.version == 4 else []
    ips: list[str] = []
    try:
        infos = socket.getaddrinfo(cleaned, None, socket.AF_INET, socket.SOCK_STREAM)
        for info in infos:
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    return ips


def resolve_server_ipv6s(host: str) -> list[str]:
    """Resolve a proxy server hostname to IPv6 addresses before TUN routes come up."""
    if not host:
        return []
    cleaned = host.strip("[]")
    if is_ip_literal(cleaned):
        ip = ipaddress.ip_address(cleaned)
        return [str(ip)] if ip.version == 6 else []
    ips: list[str] = []
    try:
        infos = socket.getaddrinfo(cleaned, None, socket.AF_INET6, socket.SOCK_STREAM)
        for info in infos:
            ip = info[4][0].split("%", 1)[0]
            if ip and ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    return ips


def _split_dns_candidates(raw_spec: str, defaults: tuple[str, ...]) -> list[str]:
    items = [part.strip() for part in str(raw_spec or "").split(",") if part.strip()]
    if not items:
        return list(defaults)
    return items


def parse_dns_server(
    url_or_ip: str,
    tag: str,
    *,
    detour: str | None = None,
    default_type: str = "udp",
    domain_resolver: str | None = None,
) -> dict[str, Any]:
    """Convert a user-friendly DNS string into a sing-box 1.12+/1.14 typed DNS server object.

    Accepted formats:
      - local / system             -> type: local
      - dhcp / dhcp://auto         -> type: dhcp
      - https://1.1.1.1/dns-query  -> type: https, server: 1.1.1.1, path: /dns-query
      - https://dns.google/dns-query -> type: https, server: dns.google, path: /dns-query, domain_resolver: ...
      - tls://1.1.1.1              -> type: tls, server: 1.1.1.1
      - tcp://1.1.1.1              -> type: tcp, server: 1.1.1.1
      - udp://1.1.1.1 or 1.1.1.1   -> type: <default_type>, server: 1.1.1.1
    """
    raw = (url_or_ip or "").strip()
    if not raw:
        raw = "1.1.1.1"
    low = raw.lower()
    if low in ("local", "system", "local://", "auto"):
        entry: dict[str, Any] = {"tag": tag, "type": "local"}
        if detour:
            entry["detour"] = detour
        return entry
    if low in ("dhcp", "dhcp://auto", "dhcp://"):
        entry = {"tag": tag, "type": "dhcp"}
        if detour:
            entry["detour"] = detour
        return entry

    entry = {"tag": tag}
    if "://" in raw:
        parsed = urlparse(raw)
        scheme = (parsed.scheme or default_type).lower()
        host = parsed.hostname or "1.1.1.1"
        port = parsed.port
        if scheme in ("https", "h3"):
            entry["type"] = scheme
            entry["server"] = host
            entry["path"] = parsed.path or "/dns-query"
            if port and port != 443:
                entry["server_port"] = port
        elif scheme in ("tls", "quic"):
            entry["type"] = scheme
            entry["server"] = host
            if port and port != 853:
                entry["server_port"] = port
        elif scheme in ("tcp", "udp"):
            entry["type"] = scheme
            entry["server"] = host
            if port and port != 53:
                entry["server_port"] = port
        else:
            entry["type"] = default_type
            entry["server"] = host
    else:
        host = raw.strip("[]")
        port = None
        if ":" in host and not is_ip_literal(host):
            parts = host.rsplit(":", 1)
            if parts[1].isdigit():
                host, port = parts[0], int(parts[1])
        entry["type"] = default_type
        entry["server"] = host
        if port and port != 53:
            entry["server_port"] = port

    if detour:
        entry["detour"] = detour

    # sing-box 1.14 requires domain_resolver when server is a hostname (not an IP literal)
    if entry.get("server") and not is_ip_literal(entry["server"]) and domain_resolver and tag != domain_resolver:
        entry["domain_resolver"] = domain_resolver

    return entry


def _rule_set_tag_and_url(value: str) -> tuple[str, str] | None:
    low = (value or "").strip().lower()
    if low.startswith("geosite:"):
        name = low.split(":", 1)[1].strip()
        if name:
            tag = f"geosite-{name}"
            return tag, f"https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/{tag}.srs"
    if low.startswith("geoip:"):
        name = low.split(":", 1)[1].strip()
        if name:
            tag = f"geoip-{name}"
            return tag, f"https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/{tag}.srs"
    if low.startswith("geosite-"):
        tag = low.removesuffix(".srs")
        return tag, f"https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/{tag}.srs"
    if low.startswith("geoip-"):
        tag = low.removesuffix(".srs")
        return tag, f"https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/{tag}.srs"
    return None


def _build_domain_match_fields(websites: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Group enabled website rules into sing-box domain/ip/rule_set match keys."""
    grouped: dict[str, list[str]] = {
        "domain": [],
        "domain_suffix": [],
        "domain_keyword": [],
        "ip_cidr": [],
        "rule_set": [],
    }
    for item in websites:
        if not item.get("enabled", True):
            continue
        match_type = (item.get("match_type") or "domain_suffix").strip()
        value = (item.get("value") or "").strip()
        if not value:
            continue
        if match_type == "rule_set" or value.lower().startswith(("geosite:", "geoip:")):
            rs = _rule_set_tag_and_url(value)
            if rs and rs[0] not in grouped["rule_set"]:
                grouped["rule_set"].append(rs[0])
        elif match_type == "ip_cidr":
            if "/" not in value:
                try:
                    ip_obj = ipaddress.ip_address(value)
                    value = f"{ip_obj}/32" if ip_obj.version == 4 else f"{ip_obj}/128"
                except ValueError:
                    continue
            if value not in grouped["ip_cidr"]:
                grouped["ip_cidr"].append(value)
        elif match_type in grouped:
            low = value.lower().lstrip(".")
            if low and low not in grouped[match_type]:
                grouped[match_type].append(low)
    return {k: v for k, v in grouped.items() if v}


def _collect_rule_set_defs(
    websites: list[dict[str, Any]],
    rule_sets_dir: str | Path | None,
    download_detour: str,
) -> list[dict[str, Any]]:
    """Build sing-box 1.14 route.rule_set definitions (prefer local cached .srs, fallback remote)."""
    defs: list[dict[str, Any]] = []
    seen: set[str] = set()
    base_dir = Path(rule_sets_dir) if rule_sets_dir else None
    for item in websites:
        if not item.get("enabled", True):
            continue
        match_type = (item.get("match_type") or "").strip()
        value = (item.get("value") or "").strip()
        if match_type != "rule_set" and not value.lower().startswith(("geosite:", "geoip:")):
            continue
        rs = _rule_set_tag_and_url(value)
        if not rs or rs[0] in seen:
            continue
        tag, url = rs
        seen.add(tag)
        local_file = (base_dir / f"{tag}.srs") if base_dir else None
        if local_file and local_file.exists() and local_file.is_file():
            defs.append(
                {
                    "tag": tag,
                    "type": "local",
                    "format": "binary",
                    "path": str(local_file),
                }
            )
        else:
            defs.append(
                {
                    "tag": tag,
                    "type": "remote",
                    "format": "binary",
                    "url": url,
                    "download_detour": download_detour,
                }
            )
    return defs


def _emit_website_route_rules(
    websites: list[dict[str, Any]],
    *,
    outbound: str | None = None,
    action: str | None = None,
    extra: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    grouped = _build_domain_match_fields(websites)
    rules: list[dict[str, Any]] = []
    # Emit domain, ip_cidr, and rule_set as separate rules so sing-box OR-matches cleanly
    domain_part = {k: v for k, v in grouped.items() if k not in ("ip_cidr", "rule_set")}
    if domain_part:
        rule: dict[str, Any] = dict(domain_part)
        if extra:
            rule.update(extra)
        if action:
            rule["action"] = action
        elif outbound:
            rule["outbound"] = outbound
        rules.append(rule)
    if "ip_cidr" in grouped:
        rule = {"ip_cidr": grouped["ip_cidr"]}
        if extra:
            rule.update(extra)
        if action:
            rule["action"] = action
        elif outbound:
            rule["outbound"] = outbound
        rules.append(rule)
    if "rule_set" in grouped:
        rule = {"rule_set": grouped["rule_set"]}
        if extra:
            rule.update(extra)
        if action:
            rule["action"] = action
        elif outbound:
            rule["outbound"] = outbound
        rules.append(rule)
    return rules


def _emit_website_dns_rules(websites: list[dict[str, Any]], server_tag: str) -> list[dict[str, Any]]:
    grouped = _build_domain_match_fields(websites)
    rules: list[dict[str, Any]] = []
    domain_part = {k: v for k, v in grouped.items() if k not in ("ip_cidr", "rule_set")}
    if domain_part:
        rule: dict[str, Any] = dict(domain_part)
        rule["server"] = server_tag
        rules.append(rule)
    geosite_sets = [t for t in grouped.get("rule_set", []) if t.startswith("geosite-")]
    if geosite_sets:
        rules.append({"rule_set": geosite_sets, "server": server_tag})
    return rules


def _split_host_port_for_endpoint(spec: str) -> tuple[str, int | None]:
    """Extract pure host/IP and optional port from 'host', 'host:port', '[ipv6]:port', or bare IPv6."""
    raw = (spec or "").strip()
    if not raw:
        return "", None
    if raw.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", raw)
        if m:
            p = int(m.group(2)) if m.group(2) else None
            return m.group(1).strip(), p
        return raw.strip("[]"), None
    if raw.count(":") == 1:
        h_part, p_part = raw.rsplit(":", 1)
        if p_part.isdigit():
            return h_part.strip(), int(p_part)
    return raw, None


def _extract_server_endpoints(outbound: dict[str, Any]) -> tuple[list[str], list[int]]:
    """Extract server host(s) and port(s) from any sing-box outbound/endpoint object."""
    hosts: list[str] = []
    ports: list[int] = []
    if outbound.get("server"):
        hosts.append(str(outbound["server"]))
    if outbound.get("server_port"):
        try:
            ports.append(int(outbound["server_port"]))
        except (TypeError, ValueError):
            pass
    # WireGuard 1.14 endpoint format uses peers[]
    for peer in outbound.get("peers", []) or []:
        if peer.get("address"):
            hosts.append(str(peer["address"]))
        if peer.get("port"):
            try:
                ports.append(int(peer["port"]))
            except (TypeError, ValueError):
                pass
    # Embedded SSH proxy metadata (HTTP/HTTPS, SOCKS, or Payload relay target)
    proxy_cfg = outbound.get("_proxy")
    if isinstance(proxy_cfg, dict) and (proxy_cfg.get("mode") or "none").lower() != "none":
        p_host, p_host_port = _split_host_port_for_endpoint(str(proxy_cfg.get("host") or ""))
        if p_host and p_host not in hosts:
            hosts.append(p_host)
        for cand_port in (proxy_cfg.get("port"), p_host_port):
            if cand_port is not None:
                try:
                    p_port = int(cand_port)
                    if 1 <= p_port <= 65535 and p_port not in ports:
                        ports.append(p_port)
                except (TypeError, ValueError):
                    pass
        for item in proxy_cfg.get("hosts") or []:
            h_raw = ""
            p_raw = None
            if isinstance(item, dict):
                h_raw = str(item.get("host") or "").strip()
                p_raw = item.get("port")
            elif isinstance(item, str):
                h_raw = item.strip()
            if not h_raw:
                continue
            h_clean, parsed_port = _split_host_port_for_endpoint(h_raw)
            if h_clean and h_clean not in hosts:
                hosts.append(h_clean)
            for cand_port in (p_raw, parsed_port):
                if cand_port is not None:
                    try:
                        p_int = int(cand_port)
                        if 1 <= p_int <= 65535 and p_int not in ports:
                            ports.append(p_int)
                    except (TypeError, ValueError):
                        pass
    # Native Cloudflare WARP MASQUE (usque.exe) metadata
    masque_cfg = outbound.get("_warp_masque")
    if isinstance(masque_cfg, dict) and masque_cfg.get("enabled"):
        ep_v4 = str(masque_cfg.get("endpoint_v4") or "").strip()
        if ep_v4 and ep_v4 not in hosts:
            hosts.append(ep_v4)
        for mh in MASQUE_DIRECT_HOSTS:
            if mh not in hosts:
                hosts.append(mh)
        try:
            m_port = int(masque_cfg.get("connect_port") or 443)
            if m_port not in ports:
                ports.append(m_port)
        except (TypeError, ValueError):
            if 443 not in ports:
                ports.append(443)
    return hosts, ports


def extract_profile_endpoints(profile: dict[str, Any]) -> tuple[list[str], list[int]]:
    """Extract all upstream hosts and ports (including SSH proxy host) for a profile."""
    ob = profile.get("outbound") or {}
    hosts, ports = _extract_server_endpoints(ob)
    srv = str(profile.get("server") or "").strip()
    if srv and srv not in hosts:
        hosts.append(srv)
    return hosts, ports


def _apply_tls_engine_policies(tls_obj: dict[str, Any], server_host: str, engine: dict[str, Any]) -> None:
    if not isinstance(tls_obj, dict) or not tls_obj.get("enabled"):
        return
    is_reality = bool((tls_obj.get("reality") or {}).get("enabled"))
    if not is_reality:
        if engine.get("allow_insecure_tls", True):
            tls_obj["insecure"] = True
        elif "insecure" not in tls_obj:
            sni_val = str(tls_obj.get("server_name") or "").lower().strip(".")
            srv_val = str(server_host or "").lower().strip(".")
            if sni_val and srv_val and sni_val != srv_val:
                tls_obj["insecure"] = True
    fp_override = str(engine.get("utls_fingerprint_override") or "").strip().lower()
    if fp_override and not (is_reality and fp_override == "android"):
        tls_obj["utls"] = {"enabled": True, "fingerprint": fp_override}


def _sanitize_profile_id(profile_id: str) -> str:
    """Return a deterministic, collision-free, sing-box-safe tag suffix (max 28 chars)."""
    raw = str(profile_id or "").strip()
    digest = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:8]
    clean = re.sub(r"[^A-Za-z0-9_-]+", "_", raw).strip("_-")
    if clean and clean == raw and len(clean) <= 28:
        return clean
    prefix = clean[:18]
    return f"{prefix}_{digest}" if prefix else digest


MAX_CHAIN_DEPTH = 3
ACTIVE_CHAIN_DETOUR_ID = "__active__"


def split_outbound_tag(profile_id: str) -> str:
    """Return a deterministic safe sing-box tag for a split-tunnel target profile."""
    return f"split-out-{_sanitize_profile_id(profile_id)}"


def chain_hop_tag(profile_id: str) -> str:
    """Return a deterministic safe sing-box tag for a proxy-chaining detour hop."""
    return f"chain-hop-{_sanitize_profile_id(profile_id)}"


def is_masque_profile(profile: dict[str, Any] | None) -> bool:
    """Return True if a profile uses the native Cloudflare WARP MASQUE (usque.exe) relay."""
    if not isinstance(profile, dict):
        return False
    ob = profile.get("outbound") or {}
    if not isinstance(ob, dict):
        return False
    masque_cfg = ob.get("_warp_masque")
    return isinstance(masque_cfg, dict) and bool(masque_cfg.get("enabled"))


def is_warp_profile(profile: dict[str, Any] | None) -> bool:
    """Return True if a profile represents a Cloudflare WARP WireGuard or MASQUE endpoint."""
    if not isinstance(profile, dict):
        return False
    if is_masque_profile(profile):
        return True
    ob = profile.get("outbound") or {}
    if not isinstance(ob, dict):
        return False
    if "_warp" in ob:
        return bool(ob.get("_warp"))
    return (
        str(ob.get("type") or "").lower() == "wireguard"
        and "warp" in str(profile.get("name") or "").lower()
    )


def get_wg_dns(profile: dict[str, Any] | None) -> str:
    """Extract optional valid IPv4 literal from outbound._wg_dns on a WireGuard profile."""
    if not isinstance(profile, dict):
        return ""
    ob = profile.get("outbound") or {}
    if not isinstance(ob, dict):
        return ""
    raw = str(ob.get("_wg_dns") or "").strip()
    if not raw:
        return ""
    try:
        ip_obj = ipaddress.ip_address(raw)
        return str(ip_obj) if ip_obj.version == 4 else ""
    except ValueError:
        return ""


def get_chain_detour_id(profile: dict[str, Any] | None) -> str:
    """Extract optional outbound._chain.detour_profile_id from a saved profile."""
    if not isinstance(profile, dict):
        return ""
    ob = profile.get("outbound") or {}
    if not isinstance(ob, dict):
        return ""
    chain = ob.get("_chain")
    if isinstance(chain, dict):
        return str(chain.get("detour_profile_id") or "").strip()
    return ""


def _is_ssh_payload_profile(profile: dict[str, Any] | None) -> bool:
    if not isinstance(profile, dict):
        return False
    ob = profile.get("outbound") or {}
    if not isinstance(ob, dict) or str(ob.get("type") or "").lower() != "ssh":
        return False
    px = ob.get("_proxy")
    return isinstance(px, dict) and str(px.get("mode") or "").strip().lower() == "payload"


def _has_valid_outbound(profile: dict[str, Any] | None) -> bool:
    if not isinstance(profile, dict):
        return False
    ob = profile.get("outbound")
    return isinstance(ob, dict) and bool(ob.get("type"))


def resolve_global_warp_profile(
    primary_profile: dict[str, Any],
    engine: dict[str, Any],
    extra_profiles: list[dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Resolve the target Cloudflare WARP profile when global warp_chain_enabled is True."""
    if not bool((engine or {}).get("warp_chain_enabled", False)):
        return None
    primary_id = str(primary_profile.get("id") or "").strip()
    candidates: list[dict[str, Any]] = []
    for ep in extra_profiles or []:
        if not _has_valid_outbound(ep):
            continue
        ep_id = str(ep.get("id") or "").strip()
        if ep is primary_profile or (primary_id and ep_id == primary_id):
            continue
        candidates.append(ep)

    wanted_id = str((engine or {}).get("warp_profile_id") or "").strip()
    if wanted_id:
        if primary_id and wanted_id == primary_id:
            return None
        for cand in candidates:
            if str(cand.get("id") or "").strip() == wanted_id:
                return cand

    # Auto-select: prefer chainable WireGuard WARP (`_warp == True`, not local MASQUE relay),
    # then other WireGuard WARP profiles, and only fall back to MASQUE if no WireGuard WARP exists.
    for cand in candidates:
        ob = cand.get("outbound") or {}
        if isinstance(ob, dict) and bool(ob.get("_warp")) and not is_masque_profile(cand):
            return cand
    for cand in candidates:
        if is_warp_profile(cand) and not is_masque_profile(cand):
            return cand
    for cand in candidates:
        if is_warp_profile(cand):
            return cand
    return None


def _resolve_profile_graph(
    primary_profile: dict[str, Any],
    engine: dict[str, Any],
    split_tunnel: dict[str, Any] | None = None,
    extra_profiles: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Resolve the active outbound & split-tunnel graph (direct profiles only, no chaining)."""
    primary_id = str(primary_profile.get("id") or "").strip()
    primary_key = primary_id or "__primary__"

    profile_map: dict[str, dict[str, Any]] = {}
    for ep in extra_profiles or []:
        if isinstance(ep, dict):
            ep_id = str(ep.get("id") or "").strip()
            if ep_id and ep_id not in profile_map:
                profile_map[ep_id] = ep

    global_warp_active = False
    global_warp_id = ""
    global_warp_key = ""

    nodes_order: list[dict[str, Any]] = []
    nodes_by_key: dict[str, dict[str, Any]] = {}

    def _register_node(
        *,
        key: str,
        profile_id: str,
        prof: dict[str, Any],
        tag: str,
        role: str,
        is_primary_profile: bool,
        is_proxy_out: bool,
        ssh_detour_tag: str,
        detour_tag: str | None = None,
        detour_key: str | None = None,
    ) -> dict[str, Any]:
        node = {
            "key": key,
            "profile_id": profile_id,
            "profile": prof,
            "tag": tag,
            "role": role,
            "is_primary_profile": is_primary_profile,
            "is_proxy_out": is_proxy_out,
            "is_warp": is_warp_profile(prof),
            "ssh_detour_tag": ssh_detour_tag,
            "detour_tag": detour_tag,
            "detour_key": detour_key,
        }
        nodes_order.append(node)
        nodes_by_key[key] = node
        return node

    # 1. Primary outbound node
    primary_node = _register_node(
        key=primary_key,
        profile_id=primary_id,
        prof=primary_profile,
        tag="proxy-out",
        role="primary",
        is_primary_profile=True,
        is_proxy_out=True,
        ssh_detour_tag="ssh-proxy",
    )
    proxy_node = primary_node

    # 2. Split-tunnel referenced profiles
    split_pids = extract_referenced_split_profile_ids(split_tunnel, primary_profile_id=None)
    for pid in split_pids:
        if primary_id and pid == primary_id:
            continue
        if pid in nodes_by_key:
            continue
        target_prof = profile_map.get(pid)
        if not _has_valid_outbound(target_prof):
            continue
        assert target_prof is not None
        san = _sanitize_profile_id(pid)
        _register_node(
            key=pid,
            profile_id=pid,
            prof=target_prof,
            tag=split_outbound_tag(pid),
            role="split",
            is_primary_profile=False,
            is_proxy_out=False,
            ssh_detour_tag=f"ssh-proxy-{san}",
        )

    # 3. Collect extra profile IDs & outermost direct hop hosts
    extra_profile_ids: list[str] = []
    direct_outer_hosts: list[str] = []
    for node in nodes_order:
        pid = node["profile_id"]
        if pid and not node["is_primary_profile"] and pid not in extra_profile_ids:
            extra_profile_ids.append(pid)
        if node["detour_tag"] is None:
            hosts, _ports = extract_profile_endpoints(node["profile"])
            _merge_unique(direct_outer_hosts, hosts)

    return {
        "nodes_order": nodes_order,
        "nodes_by_key": nodes_by_key,
        "proxy_node": proxy_node,
        "primary_node": primary_node,
        "global_warp_active": global_warp_active,
        "global_warp_id": global_warp_id,
        "global_warp_key": global_warp_key,
        "primary_id": primary_id,
        "primary_key": primary_key,
        "extra_profile_ids": extra_profile_ids,
        "direct_outer_hosts": direct_outer_hosts,
    }


def extract_all_needed_profile_ids(
    primary_profile: dict[str, Any],
    engine: dict[str, Any],
    split_tunnel: dict[str, Any] | None = None,
    all_profiles: list[dict[str, Any]] | None = None,
) -> tuple[list[str], list[str]]:
    """Return (extra_profile_ids, direct_outer_hosts) for the active connection graph.

    - extra_profile_ids: every non-primary profile needed (global WARP, split targets,
      and recursive _chain.detour_profile_id hops up to MAX_CHAIN_DEPTH with cycle guards).
    - direct_outer_hosts: ONLY outermost direct hops' hosts (hops with NO proxy detour),
      used for TUN route_exclude_address and WFP Kill Switch exclusions.
    """
    graph = _resolve_profile_graph(
        primary_profile,
        engine or {},
        split_tunnel=split_tunnel,
        extra_profiles=all_profiles,
    )
    return graph["extra_profile_ids"], graph["direct_outer_hosts"]


def _parse_split_rule_action(item: dict[str, Any]) -> tuple[str, str]:
    """Parse a split-tunnel app/website rule's action & target_profile_id (supports 'profile:<id>')."""
    raw_action = str(item.get("action") or "mode").strip()
    target_id = str(item.get("target_profile_id") or "").strip()
    if raw_action.lower().startswith("profile:"):
        parsed_id = raw_action.split(":", 1)[1].strip()
        return "profile", parsed_id or target_id
    act = raw_action.lower()
    return act, (target_id if act == "profile" else "")


def extract_referenced_split_profile_ids(
    split_tunnel: dict[str, Any] | None,
    primary_profile_id: str | None = None,
) -> list[str]:
    """Return deduplicated target_profile_id list from enabled apps & websites with action=='profile'."""
    if not isinstance(split_tunnel, dict):
        return []
    primary_id = str(primary_profile_id or "").strip()
    seen: set[str] = set()
    result: list[str] = []
    for section in ("apps", "websites"):
        for item in split_tunnel.get(section) or []:
            if not isinstance(item, dict) or not item.get("enabled", True):
                continue
            act, pid = _parse_split_rule_action(item)
            if act == "profile" and pid and pid != primary_id and pid not in seen:
                seen.add(pid)
                result.append(pid)
    return result


def _merge_unique(dst: list[Any], items: list[Any]) -> None:
    for item in items:
        if item not in dst:
            dst.append(item)


def _build_ssh_proxy_detour(
    proxy_cfg: dict[str, Any],
    engine: dict[str, Any],
    *,
    tag: str = "ssh-proxy",
) -> dict[str, Any] | None:
    """Build a sing-box http/socks detour outbound for an SSH-via-proxy profile."""
    mode = str(proxy_cfg.get("mode") or "none").strip().lower()
    host = str(proxy_cfg.get("host") or "").strip()
    if mode not in ("http", "socks") or not host:
        return None
    if mode == "http":
        port = int(proxy_cfg.get("port") or (443 if proxy_cfg.get("tls") else 8080))
        detour_ob: dict[str, Any] = {
            "type": "http",
            "tag": tag,
            "server": host,
            "server_port": port,
            "domain_resolver": {"server": "direct-dns"},
        }
        user = str(proxy_cfg.get("username") or "").strip()
        pw = str(proxy_cfg.get("password") or "")
        if user:
            detour_ob["username"] = user
        if pw:
            detour_ob["password"] = pw
        path = str(proxy_cfg.get("path") or "").strip()
        if path:
            detour_ob["path"] = path
        headers = proxy_cfg.get("headers")
        if isinstance(headers, dict) and headers:
            clean_hdrs = {str(k).strip(): str(v).strip() for k, v in headers.items() if str(k).strip()}
            if clean_hdrs:
                detour_ob["headers"] = clean_hdrs
        if proxy_cfg.get("tls"):
            sni = str(proxy_cfg.get("sni") or host).strip()
            tls_obj: dict[str, Any] = {"enabled": True, "server_name": sni}
            if proxy_cfg.get("allow_insecure") is True:
                tls_obj["insecure"] = True
            elif proxy_cfg.get("allow_insecure") is False:
                if sni.lower().strip(".") != host.lower().strip("."):
                    tls_obj["insecure"] = False
            fp = str(proxy_cfg.get("fingerprint") or "").strip()
            if fp:
                tls_obj["utls"] = {"enabled": True, "fingerprint": fp}
            _apply_tls_engine_policies(tls_obj, host, engine)
            detour_ob["tls"] = tls_obj
        return detour_ob

    # SOCKS5 / SOCKS4a
    port = int(proxy_cfg.get("port") or 1080)
    ver = str(proxy_cfg.get("version") or "5").strip()
    if ver not in ("4", "4a", "5"):
        ver = "5"
    detour_ob = {
        "type": "socks",
        "tag": tag,
        "server": host,
        "server_port": port,
        "version": ver,
        "domain_resolver": {"server": "direct-dns"},
    }
    user = str(proxy_cfg.get("username") or "").strip()
    pw = str(proxy_cfg.get("password") or "")
    if user:
        detour_ob["username"] = user
    if pw:
        detour_ob["password"] = pw
    return detour_ob


def _prepare_profile_outbound(
    profile: dict[str, Any],
    engine: dict[str, Any],
    *,
    tag: str,
    ssh_detour_tag: str,
    ssh_payload_relay_port: int | None = None,
    masque_relay_port: int | None = None,
) -> tuple[dict[str, Any], dict[str, Any] | None, list[str], list[int], bool, bool]:
    """Process a profile outbound identically for primary and split-tunnel extra targets.

    Returns (outbound, ssh_detour_outbound, hosts, ports, is_wireguard, is_ssh).
    """
    outbound_raw = copy.deepcopy(profile.get("outbound") or {})
    if not isinstance(outbound_raw, dict) or not outbound_raw.get("type"):
        raise ValueError("Selected profile does not contain a valid sing-box outbound.")

    masque_cfg = outbound_raw.get("_warp_masque")
    is_masque = isinstance(masque_cfg, dict) and bool(masque_cfg.get("enabled"))
    is_wireguard = (outbound_raw.get("type") == "wireguard") and not is_masque
    is_ssh = (outbound_raw.get("type") == "ssh") and not is_masque
    outbound_raw["tag"] = tag

    # Extract all real upstream endpoints BEFORE rewriting SSH/MASQUE server to localhost relay
    hosts, ports = _extract_server_endpoints(outbound_raw)
    top_srv = str(profile.get("server") or "").strip()
    if top_srv and top_srv not in hosts:
        hosts.append(top_srv)

    # Strip internal ModBox metadata before emitting sing-box JSON
    outbound_raw.pop("_warp", None)
    outbound_raw.pop("_warp_masque", None)
    outbound_raw.pop("_chain", None)
    outbound_raw.pop("_wg_dns", None)
    ssh_proxy_cfg = outbound_raw.pop("_proxy", None)

    if is_masque:
        listen_port = int(masque_relay_port or outbound_raw.get("server_port") or 10808)
        socks_ob: dict[str, Any] = {
            "type": "socks",
            "tag": tag,
            "server": "127.0.0.1",
            "server_port": listen_port,
            "version": "5",
        }
        return socks_ob, None, hosts, ports, False, False
    ssh_detour_outbound: dict[str, Any] | None = None
    if is_ssh:
        outbound_raw.setdefault("tcp_keep_alive", "30s")
        outbound_raw.setdefault("tcp_keep_alive_interval", "15s")
    if is_ssh and isinstance(ssh_proxy_cfg, dict):
        p_mode = str(ssh_proxy_cfg.get("mode") or "none").strip().lower()
        if p_mode in ("http", "socks"):
            ssh_detour_outbound = _build_ssh_proxy_detour(
                ssh_proxy_cfg, engine, tag=ssh_detour_tag
            )
            if ssh_detour_outbound:
                outbound_raw["detour"] = ssh_detour_outbound["tag"]
        elif p_mode == "payload" and ssh_payload_relay_port:
            outbound_raw["server"] = "127.0.0.1"
            outbound_raw["server_port"] = int(ssh_payload_relay_port)
            outbound_raw.pop("detour", None)

    # Handle spoofed-SNI TLS profiles (including already-imported ones), global allow_insecure_tls,
    # and optional global uTLS fingerprint override
    ob_tls = outbound_raw.get("tls")
    if isinstance(ob_tls, dict):
        _apply_tls_engine_policies(ob_tls, str(outbound_raw.get("server") or ""), engine)

    # Scoped XUDP for VLESS Reality/TCP with xtls-rprx-vision (cone-NAT UDP socket reuse
    # without touching vless_ws_cdn or explicit per-profile packet_encoding settings).
    if (
        str(outbound_raw.get("type") or "").lower() == "vless"
        and not str(outbound_raw.get("packet_encoding") or "").strip()
        and bool(engine.get("vless_reality_xudp", True))
    ):
        flow_val = str(outbound_raw.get("flow") or "").strip().lower()
        is_reality_tls = isinstance(ob_tls, dict) and bool((ob_tls.get("reality") or {}).get("enabled"))
        tr_type = str((outbound_raw.get("transport") or {}).get("type") or "tcp").strip().lower()
        mux_enabled = bool((outbound_raw.get("multiplex") or {}).get("enabled"))
        if flow_val == "xtls-rprx-vision" and is_reality_tls and tr_type in ("tcp", "raw", "") and not mux_enabled:
            outbound_raw["packet_encoding"] = "xudp"

    return outbound_raw, ssh_detour_outbound, hosts, ports, is_wireguard, is_ssh


def _apply_chained_wireguard_optimizations(
    ob: dict[str, Any],
    engine: dict[str, Any],
    *,
    keep_ipv6: bool = False,
) -> None:
    """Apply verified low-latency defaults to any chained WireGuard endpoint."""
    try:
        cur_mtu = int(ob.get("mtu") or 1280)
    except (TypeError, ValueError):
        cur_mtu = 1280
    ob["mtu"] = min(cur_mtu, 1280)

    if not ob.get("workers"):
        ob["workers"] = 4
    if not ob.get("udp_timeout"):
        ob["udp_timeout"] = "5m"

    for peer in ob.get("peers") or []:
        if isinstance(peer, dict) and not peer.get("persistent_keepalive_interval"):
            peer["persistent_keepalive_interval"] = 25

    if engine.get("block_ipv6", True) and not keep_ipv6 and isinstance(ob.get("address"), list):
        v4_addrs: list[str] = []
        for addr in ob["address"]:
            s = str(addr).strip()
            try:
                net = ipaddress.ip_network(s, strict=False)
                if net.version == 4:
                    v4_addrs.append(s)
            except ValueError:
                continue
        if v4_addrs:
            ob["address"] = v4_addrs


def build_singbox_config(
    profile: dict[str, Any],
    engine: dict[str, Any],
    *,
    split_tunnel: dict[str, Any] | None = None,
    limiter_relays: list[dict[str, Any]] | None = None,
    global_limiter_relay: dict[str, Any] | None = None,
    ssh_payload_relay_port: int | None = None,
    masque_relay_port: int | None = None,
    clash_secret: str = "",
    resolved_server_ips: list[str] | None = None,
    resolved_server_hosts: dict[str, list[str]] | None = None,
    resolved_direct_dns: str | None = None,
    resolved_remote_dns: str | None = None,
    extra_profiles: list[dict[str, Any]] | None = None,
    extra_ssh_relay_ports: dict[str, int] | None = None,
    extra_masque_relay_ports: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Build a complete sing-box 1.14.x configuration dict."""
    if not _has_valid_outbound(profile):
        raise ValueError("Selected profile does not contain a valid sing-box outbound.")

    proxy_tag = "proxy-out"
    split = split_tunnel or {}
    split_mode = (split.get("mode") or "global").lower()
    split_apps = [a for a in (split.get("apps") or []) if a.get("enabled", True)]
    split_websites = [w for w in (split.get("websites") or []) if w.get("enabled", True)]
    extra_relay_ports_map = extra_ssh_relay_ports or {}
    extra_masque_ports_map = extra_masque_relay_ports or {}

    # Resolve the full active profile graph (primary, optional global WARP chain,
    # split-tunnel targets, and recursive _chain.detour_profile_id hops with cycle guards).
    graph = _resolve_profile_graph(
        profile,
        engine,
        split_tunnel=split,
        extra_profiles=extra_profiles,
    )
    nodes_order = graph["nodes_order"]
    nodes_by_key = graph["nodes_by_key"]
    proxy_node = graph["proxy_node"]
    primary_node = graph["primary_node"]
    primary_id = graph["primary_id"]
    primary_key = graph["primary_key"]
    global_warp_active = graph["global_warp_active"]
    global_warp_id = graph["global_warp_id"]
    global_warp_key = graph["global_warp_key"]

    warp_clean_mode = str(engine.get("warp_clean_mode") or "google_ai").strip().lower()
    if warp_clean_mode not in ("google_ai", "google_all", "off"):
        warp_clean_mode = "google_ai"

    warp_prefer_ipv6 = bool(engine.get("warp_prefer_ipv6", True))
    warp_ipv6_active = warp_prefer_ipv6 and bool(proxy_node["is_warp"])
    has_masque = any(is_masque_profile(n["profile"]) for n in nodes_order)

    prepared_by_key: dict[str, dict[str, Any]] = {}
    for node in nodes_order:
        pid = node["profile_id"]
        if node["is_primary_profile"]:
            relay_port = (
                ssh_payload_relay_port
                if ssh_payload_relay_port is not None
                else extra_relay_ports_map.get(pid)
            )
            m_port = (
                masque_relay_port
                if masque_relay_port is not None
                else extra_masque_ports_map.get(pid)
            )
        else:
            relay_port = extra_relay_ports_map.get(pid)
            m_port = extra_masque_ports_map.get(pid)

        ob, ssh_detour_ob, hosts, ports, node_is_wg, node_is_ssh = _prepare_profile_outbound(
            node["profile"],
            engine,
            tag=node["tag"],
            ssh_detour_tag=node["ssh_detour_tag"],
            ssh_payload_relay_port=relay_port,
            masque_relay_port=m_port,
        )
        prepared_by_key[node["key"]] = {
            "ob": ob,
            "ssh_detour_ob": ssh_detour_ob,
            "hosts": hosts,
            "ports": ports,
            "is_wireguard": node_is_wg,
            "is_ssh": node_is_ssh,
        }



    # Collect ONLY outermost direct hops' endpoints for TUN exclusions & direct-dns host rules
    server_hosts: list[str] = []
    server_ports: list[int] = []
    profile_outbounds: list[dict[str, Any]] = []
    profile_endpoints: list[dict[str, Any]] = []

    for node in nodes_order:
        prep = prepared_by_key[node["key"]]
        ob = prep["ob"]
        ssh_detour_ob = prep["ssh_detour_ob"]

        if node["detour_tag"] is None:
            _merge_unique(server_hosts, prep["hosts"])
            _merge_unique(server_ports, prep["ports"])

        if prep["is_wireguard"]:
            # sing-box 1.11+/1.14 uses top-level endpoints for WireGuard (no domain_resolver)
            ob.pop("domain_resolver", None)
            profile_endpoints.append(ob)
        else:
            ob["domain_resolver"] = {"server": "direct-dns"}
            profile_outbounds.append(ob)
            if ssh_detour_ob is not None:
                profile_outbounds.append(ssh_detour_ob)

    is_ssh = prepared_by_key[proxy_node["key"]]["is_ssh"]

    def _resolve_split_target(pid: str) -> dict[str, Any] | None:
        if not pid:
            return None
        node: dict[str, Any] | None = None
        if primary_id and pid == primary_id:
            node = nodes_by_key.get(primary_key)
        elif global_warp_active and global_warp_id and pid == global_warp_id:
            node = nodes_by_key.get(global_warp_key)
        else:
            node = nodes_by_key.get(pid)
        if node is None:
            return None
        prep = prepared_by_key[node["key"]]
        uses_main_dns = bool(node["is_proxy_out"])
        sanitized = "" if uses_main_dns else _sanitize_profile_id(pid)
        return {
            "tag": node["tag"],
            "sanitized": sanitized,
            "dns_tag": "remote-dns" if uses_main_dns else f"remote-dns-{sanitized}",
            "is_ssh": prep["is_ssh"],
            "is_warp": node["is_warp"],
            "is_masque": is_masque_profile(node["profile"]),
            "wg_dns": get_wg_dns(node["profile"]),
            "is_primary": uses_main_dns,
        }

    # Group profile-routed apps and websites by resolved target profile ID (preserving first-seen order)
    profile_apps_by_pid: dict[str, list[str]] = {}
    for app in split_apps:
        exe = app.get("exe")
        if not exe:
            continue
        act, pid = _parse_split_rule_action(app)
        if act == "profile" and _resolve_split_target(pid) is not None:
            profile_apps_by_pid.setdefault(pid, []).append(exe)

    profile_websites_by_pid: dict[str, list[dict[str, Any]]] = {}
    for w in split_websites:
        act, pid = _parse_split_rule_action(w)
        if act == "profile" and _resolve_split_target(pid) is not None:
            profile_websites_by_pid.setdefault(pid, []).append(w)

    hosts_predefined: dict[str, list[str]] = {}
    if isinstance(resolved_server_hosts, dict):
        for host_key, host_ips in resolved_server_hosts.items():
            h_clean = str(host_key or "").strip().strip("[]")
            if h_clean and not is_ip_literal(h_clean):
                clean_list = [str(x).strip() for x in (host_ips or []) if str(x).strip() and is_ip_literal(str(x).strip())]
                if clean_list:
                    hosts_predefined[h_clean] = clean_list

    effective_resolved_ips: list[str] = []
    if resolved_server_ips is None:
        for h in server_hosts:
            h_clean = (h or "").strip("[]")
            if not h_clean:
                continue
            if is_ip_literal(h_clean):
                ip_obj = ipaddress.ip_address(h_clean)
                if ip_obj.version == 4 and not ip_obj.is_loopback and str(ip_obj) not in effective_resolved_ips:
                    effective_resolved_ips.append(str(ip_obj))
            else:
                ips_v4 = hosts_predefined.get(h_clean) or resolve_server_ipv4s(h_clean)
                ips_v6 = resolve_server_ipv6s(h_clean) if (not bool(engine.get("block_ipv6", True)) or warp_ipv6_active) else []
                combined = list(dict.fromkeys([*ips_v4, *ips_v6]))
                if combined and h_clean not in hosts_predefined:
                    hosts_predefined[h_clean] = combined
                for ip in ips_v4:
                    if ip not in effective_resolved_ips:
                        effective_resolved_ips.append(ip)
    else:
        for ip in resolved_server_ips:
            s = (ip or "").strip()
            if s and s not in effective_resolved_ips:
                effective_resolved_ips.append(s)
        for h in server_hosts:
            cleaned = (h or "").strip("[]")
            if is_ip_literal(cleaned):
                ip_obj = ipaddress.ip_address(cleaned)
                if ip_obj.version == 4 and not ip_obj.is_loopback and str(ip_obj) not in effective_resolved_ips:
                    effective_resolved_ips.append(str(ip_obj))
        for host_ips in hosts_predefined.values():
            for ip in host_ips:
                try:
                    ip_obj = ipaddress.ip_address(ip)
                    if ip_obj.version == 4 and not ip_obj.is_loopback and str(ip_obj) not in effective_resolved_ips:
                        effective_resolved_ips.append(str(ip_obj))
                except ValueError:
                    pass

    # If any proxy outbound's server was pre-resolved into hosts-dns, bind its domain_resolver
    # to hosts-dns so sing-box resolves the proxy endpoint immediately without bootstrap DNS.
    if hosts_predefined:
        for ob in profile_outbounds:
            srv = str(ob.get("server") or "").strip().strip("[]")
            if srv and srv in hosts_predefined:
                ob["domain_resolver"] = {"server": "hosts-dns"}

    server_cidrs = [f"{ip}/32" for ip in effective_resolved_ips if is_ip_literal(ip)]
    if has_masque:
        for m_cidr in MASQUE_TUN_EXCLUDE_CIDRS:
            if m_cidr not in server_cidrs:
                server_cidrs.append(m_cidr)

    # --- DNS ---
    is_chained_exit = bool(global_warp_active or proxy_node.get("detour_tag"))
    clean_leak_guard = bool(engine.get("clean_leak_guard", True if is_chained_exit else False))
    dns_strategy = (engine.get("dns_strategy") or "ipv4_only").strip()
    if warp_ipv6_active:
        dns_strategy = "prefer_ipv6"
    elif clean_leak_guard and (not dns_strategy or dns_strategy == "auto"):
        dns_strategy = "ipv4_only"

    direct_candidates = _split_dns_candidates(
        resolved_direct_dns if resolved_direct_dns is not None else str(engine.get("direct_dns", "auto") or "auto"),
        ("auto", "https://1.1.1.1/dns-query", "https://9.9.9.9/dns-query", "udp://8.8.8.8"),
    )
    direct_primary_spec = direct_candidates[0]
    direct_dns_entry = parse_dns_server(
        direct_primary_spec,
        tag="direct-dns",
        default_type="udp",
    )

    remote_candidates = _split_dns_candidates(
        resolved_remote_dns if resolved_remote_dns is not None else str(engine.get("remote_dns", "https://1.1.1.1/dns-query") or "https://1.1.1.1/dns-query"),
        ("https://1.1.1.1/dns-query", "https://9.9.9.9/dns-query", "https://8.8.8.8/dns-query"),
    )
    remote_primary_spec = remote_candidates[0]

    proxy_wg_dns = get_wg_dns(proxy_node["profile"]) or ("1.1.1.1" if proxy_node["is_warp"] else "")
    proxy_is_masque = is_masque_profile(proxy_node["profile"])
    if proxy_wg_dns:
        # Route DNS through the exit hop using the tunnel's own DNS (10.2.0.1 Proton, 1.1.1.1 WARP).
        # usque MASQUE SOCKS5 does not relay UDP ASSOCIATE and drops persistent TCP-53 connections;
        # DoH (HTTPS/H2 to 1.1.1.1/dns-query) multiplexes cleanly over MASQUE with sub-second RTT.
        if proxy_is_masque:
            remote_dns_entry: dict[str, Any] = {
                "tag": "remote-dns",
                "type": "https",
                "server": proxy_wg_dns,
                "path": "/dns-query",
                "detour": proxy_tag,
            }
        else:
            remote_dns_entry = {
                "tag": "remote-dns",
                "type": "udp",
                "server": proxy_wg_dns,
                "detour": proxy_tag,
            }
    else:
        remote_dns_entry = parse_dns_server(
            remote_primary_spec,
            tag="remote-dns",
            detour=proxy_tag,
            default_type="https",
            domain_resolver="direct-dns",
        )

    dns_servers: list[dict[str, Any]] = []
    if hosts_predefined:
        dns_servers.append(
            {
                "tag": "hosts-dns",
                "type": "hosts",
                "predefined": hosts_predefined,
            }
        )
    dns_servers.extend([remote_dns_entry, direct_dns_entry])

    # Resilient multi-resolver fallback entries (Cloudflare, Quad9, Google, local)
    seen_direct_keys = {(direct_dns_entry.get("type"), direct_dns_entry.get("server"))}
    direct_fallbacks = list(direct_candidates[1:]) + [
        "https://1.1.1.1/dns-query",
        "https://9.9.9.9/dns-query",
        "udp://8.8.8.8",
        "local",
    ]
    for idx, fb_spec in enumerate(direct_fallbacks, start=1):
        fb_entry = parse_dns_server(fb_spec, tag=f"direct-dns-fallback-{idx}", default_type="udp")
        key = (fb_entry.get("type"), fb_entry.get("server"))
        if key not in seen_direct_keys:
            seen_direct_keys.add(key)
            if fb_entry.get("server") and not is_ip_literal(fb_entry["server"]):
                fb_entry["domain_resolver"] = "bootstrap-dns"
            dns_servers.append(fb_entry)

    if not proxy_wg_dns:
        seen_remote_keys = {(remote_dns_entry.get("type"), remote_dns_entry.get("server"))}
        remote_fallbacks = list(remote_candidates[1:]) + [
            "https://1.1.1.1/dns-query",
            "https://9.9.9.9/dns-query",
            "https://8.8.8.8/dns-query",
        ]
        for idx, fb_spec in enumerate(remote_fallbacks, start=1):
            fb_entry = parse_dns_server(
                fb_spec,
                tag=f"remote-dns-fallback-{idx}",
                detour=proxy_tag,
                default_type="https",
                domain_resolver="direct-dns",
            )
            key = (fb_entry.get("type"), fb_entry.get("server"))
            if key not in seen_remote_keys:
                seen_remote_keys.add(key)
                dns_servers.append(fb_entry)

    # If direct-dns (or a fallback) uses a hostname, ensure literal IP bootstrap server exists
    needs_bootstrap = any(
        s.get("tag", "").startswith("direct-dns")
        and s.get("server")
        and not is_ip_literal(s["server"])
        for s in dns_servers
    )
    if needs_bootstrap:
        dns_servers.append({"tag": "bootstrap-dns", "type": "udp", "server": "1.1.1.1"})
        if direct_dns_entry.get("server") and not is_ip_literal(direct_dns_entry["server"]):
            direct_dns_entry["domain_resolver"] = "bootstrap-dns"

    dns_rules: list[dict[str, Any]] = []
    # Pin pre-resolved server hostnames via hosts-dns before falling back to direct-dns
    if hosts_predefined:
        pinned_rule: dict[str, Any] = {"domain": list(hosts_predefined.keys()), "server": "hosts-dns"}
        if warp_ipv6_active:
            pinned_rule["strategy"] = "ipv4_only"
        dns_rules.append(pinned_rule)

    # Always resolve outermost direct proxy servers' own hostnames via direct-dns (fallback if not pinned)
    non_ip_server_hosts = [h for h in server_hosts if not is_ip_literal(h)]
    if non_ip_server_hosts:
        srv_dns_rule: dict[str, Any] = {"domain": non_ip_server_hosts, "server": "direct-dns"}
        if warp_ipv6_active:
            srv_dns_rule["strategy"] = "ipv4_only"
        dns_rules.append(srv_dns_rule)

    # Websites that go direct should resolve via direct-dns so local CDNs work cleanly
    direct_websites_for_dns: list[dict[str, Any]] = []
    for w in split_websites:
        w_action, _w_pid = _parse_split_rule_action(w)
        if w_action == "direct" or (w_action == "mode" and split_mode == "bypass"):
            direct_websites_for_dns.append(w)
    if direct_websites_for_dns:
        for dr in _emit_website_dns_rules(direct_websites_for_dns, "direct-dns"):
            if warp_ipv6_active:
                dr["strategy"] = "ipv4_only"
            dns_rules.append(dr)

    # Per-target remote DNS servers & DNS rules for websites routed to another config
    added_target_dns_tags: set[str] = set()
    for pid, target_websites in profile_websites_by_pid.items():
        t_info = _resolve_split_target(pid)
        if not t_info:
            continue
        t_dns_tag = t_info["dns_tag"]
        target_dns_rules = _emit_website_dns_rules(target_websites, t_dns_tag)
        if not target_dns_rules:
            continue
        if not t_info["is_primary"] and t_dns_tag not in added_target_dns_tags:
            t_wg_dns = str(t_info.get("wg_dns") or "").strip() or ("1.1.1.1" if t_info["is_warp"] else "")
            if t_wg_dns:
                if t_info.get("is_masque"):
                    target_dns_entry: dict[str, Any] = {
                        "tag": t_dns_tag,
                        "type": "https",
                        "server": t_wg_dns,
                        "path": "/dns-query",
                        "detour": t_info["tag"],
                    }
                else:
                    target_dns_entry = {
                        "tag": t_dns_tag,
                        "type": "udp",
                        "server": t_wg_dns,
                        "detour": t_info["tag"],
                    }
            else:
                target_dns_entry = parse_dns_server(
                    remote_primary_spec,
                    tag=t_dns_tag,
                    detour=t_info["tag"],
                    default_type="https",
                    domain_resolver="direct-dns",
                )
                if t_info["is_ssh"]:
                    if target_dns_entry.get("type") == "udp":
                        target_dns_entry["type"] = "tcp"
                    elif target_dns_entry.get("type") == "h3":
                        target_dns_entry["type"] = "https"
                    elif target_dns_entry.get("type") == "quic":
                        target_dns_entry["type"] = "tls"
            dns_servers.append(target_dns_entry)
            added_target_dns_tags.add(t_dns_tag)
        if warp_ipv6_active and not t_info.get("is_warp"):
            for tr in target_dns_rules:
                tr["strategy"] = "ipv4_only"
        dns_rules.extend(target_dns_rules)

    if warp_ipv6_active and not is_masque_profile(proxy_node["profile"]):
        # WireGuard WARP EU IPv6 (2a09:bac5:...) is often geo-mapped by Google to RU,
        # whereas WARP IPv4 (104.28.x.x) maps to US. Keep IPv4-only for Google.
        dns_rules.append(
            {
                "domain_suffix": list(WARP_CLEAN_GOOGLE_ALL_SUFFIXES),
                "server": "remote-dns",
                "strategy": "ipv4_only",
            }
        )

    # In proxy_only mode, default DNS should be direct-dns except for proxied websites
    if split_mode == "proxy_only":
        proxy_websites_for_dns = [
            w for w in split_websites if _parse_split_rule_action(w)[0] in ("mode", "proxy")
        ]
        if proxy_websites_for_dns:
            dns_rules.extend(_emit_website_dns_rules(proxy_websites_for_dns, "remote-dns"))
        dns_final = "direct-dns"
    else:
        dns_final = "remote-dns"

    dns_block: dict[str, Any] = {
        "cache_capacity": int(engine.get("dns_cache_capacity", 2048)),
        "servers": dns_servers,
        "rules": dns_rules,
        "final": dns_final,
    }
    if dns_strategy and dns_strategy != "auto":
        dns_block["strategy"] = dns_strategy

    # --- Inbounds ---
    inbounds: list[dict[str, Any]] = []
    tun_enabled = bool(engine.get("tun_enabled", True))
    if tun_enabled:
        tun_primary_v4 = engine.get("tun_address") or "172.19.0.1/30"
        block_ipv6 = bool(engine.get("block_ipv6", True))
        bypass_lan = bool(engine.get("bypass_lan", True))
        tun_addresses = [tun_primary_v4]
        tun_v6_addr = engine.get("tun_ipv6_address") or "fdfe:dcba:9876::1/126"
        if (not block_ipv6 or warp_ipv6_active) and tun_v6_addr:
            tun_addresses.append(tun_v6_addr)
        tun_inbound: dict[str, Any] = {
            "type": "tun",
            "tag": "tun-in",
            "interface_name": engine.get("tun_interface_name") or "ModBoxVPN",
            "address": tun_addresses,
            "mtu": int(engine.get("tun_mtu", 1400)),
            "auto_route": True,
            "strict_route": bool(engine.get("tun_strict_route", True)),
            "endpoint_independent_nat": bool(engine.get("tun_endpoint_independent_nat", True)),
            "stack": engine.get("tun_stack") or "mixed",
        }
        route_exclude = _build_tun_route_exclude_addresses(
            server_cidrs,
            bypass_lan=bypass_lan,
            tun_address=tun_primary_v4,
            block_ipv6=block_ipv6 and not warp_ipv6_active,
        )
        if route_exclude:
            tun_inbound["route_exclude_address"] = route_exclude
        inbounds.append(tun_inbound)

    mixed_port = int(engine.get("mixed_port", 12081))
    inbounds.append(
        {
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": mixed_port,
        }
    )

    # Dedicated internal SOCKS5 inbound for bandwidth limiter relays when TUN is active
    # so throttled TCP traffic bypasses mixed-in protocol sniffing & duplicate route-rule walks.
    active_relays = [r for r in (limiter_relays or []) if r.get("port") and r.get("exe")]
    limiter_in_port: int | None = None
    if tun_enabled:
        raw_up = (global_limiter_relay or {}).get("upstream_port") if isinstance(global_limiter_relay, dict) else None
        if not raw_up:
            for r in active_relays:
                if r.get("upstream_port"):
                    raw_up = r.get("upstream_port")
                    break
        if raw_up:
            try:
                cand_port = int(raw_up)
                if cand_port > 0 and cand_port != mixed_port:
                    limiter_in_port = cand_port
            except (TypeError, ValueError):
                limiter_in_port = None

    if limiter_in_port is not None:
        inbounds.append(
            {
                "type": "socks",
                "tag": "limiter-in",
                "listen": "127.0.0.1",
                "listen_port": limiter_in_port,
            }
        )

    # --- Outbounds & Endpoints ---
    outbounds: list[dict[str, Any]] = list(profile_outbounds)
    endpoints: list[dict[str, Any]] = list(profile_endpoints)

    outbounds.append({"type": "direct", "tag": "direct"})

    # Global tunnel speed-cap relay (local SOCKS5 relay -> limiter-in/mixed-in -> proxy-out)
    global_relay_tag: str | None = None
    if tun_enabled and isinstance(global_limiter_relay, dict) and global_limiter_relay.get("port"):
        global_relay_tag = "throttle-global"
        outbounds.append(
            {
                "type": "socks",
                "tag": global_relay_tag,
                "server": "127.0.0.1",
                "server_port": int(global_limiter_relay["port"]),
                "version": "5",
            }
        )

    # Per-app bandwidth limiter relays (each is a local SOCKS5 relay -> global relay or limiter-in/mixed-in -> proxy-out)
    for idx, relay in enumerate(active_relays):
        tag = f"throttle-{idx}"
        relay["tag"] = tag
        outbounds.append(
            {
                "type": "socks",
                "tag": tag,
                "server": "127.0.0.1",
                "server_port": int(relay["port"]),
                "version": "5",
            }
        )

    # --- Route Rules ---
    rules: list[dict[str, Any]] = []
    if limiter_in_port is not None:
        # Traffic from limiter-in was already filtered & sniffed on tun-in; fast-path straight to proxy-out
        rules.append({"inbound": ["limiter-in"], "outbound": proxy_tag})
    rules.append({"port": 53, "action": "hijack-dns"})
    if bool(engine.get("protocol_sniffer", True)):
        sniff_rule: dict[str, Any] = {"action": "sniff"}
        if bool(engine.get("sniff_override_destination", False)):
            sniff_rule["override_destination"] = True
        rules.append(sniff_rule)
    rules.append({"protocol": "dns", "action": "hijack-dns"})

    if has_masque:
        # Always bypass TUN & QUIC block for usque.exe and MASQUE endpoints so UDP/443 never loops
        rules.append({"process_name": ["usque.exe"], "outbound": "direct"})
        rules.append({"ip_cidr": list(MASQUE_TUN_EXCLUDE_CIDRS), "outbound": "direct"})

    if engine.get("block_quic_udp443", True):
        # Match QUIC protocol specifically so WhatsApp/VoIP SRTP/TURN calls on UDP 443 still work
        rules.append({"network": "udp", "port": 443, "protocol": "quic", "action": "reject"})

    if tun_enabled:
        # Reject DoT / DoQ (port 853) so OS/browser stub resolvers cannot bypass hijacked DNS
        rules.append({"port": 853, "action": "reject"})

    if clean_leak_guard and not tun_enabled:
        # In non-TUN proxy mode only, block stray WebRTC STUN UDP that could bypass HTTP proxy.
        # In TUN mode all UDP already exits through the VPN tunnel, so allow 3478/19302 for WhatsApp/VoIP calls!
        rules.append({"network": "udp", "port": [3478, 3479, 5349, 19302], "action": "reject"})

    if server_cidrs:
        srv_rule: dict[str, Any] = {"ip_cidr": server_cidrs, "outbound": "direct"}
        if server_ports:
            srv_rule["port"] = server_ports
        rules.append(srv_rule)

    if engine.get("bypass_lan", True):
        rules.append({"ip_cidr": LAN_CIDRS, "outbound": "direct"})

    if (engine.get("block_ipv6", True) or clean_leak_guard) and not warp_ipv6_active:
        rules.append({"ip_version": 6, "action": "reject"})

    # Explicit per-app & per-website BLOCK rules always take precedence
    block_apps = sorted(
        {
            a["exe"]
            for a in split_apps
            if a.get("exe") and _parse_split_rule_action(a)[0] == "block"
        }
    )
    if block_apps:
        rules.append({"process_name": block_apps, "action": "reject"})

    block_websites = [w for w in split_websites if _parse_split_rule_action(w)[0] == "block"]
    if block_websites:
        rules.extend(_emit_website_route_rules(block_websites, action="reject"))

    # Explicit per-app/per-website DIRECT overrides (works in ALL modes, including Global!)
    direct_apps = [
        a["exe"]
        for a in split_apps
        if a.get("exe")
        and (
            _parse_split_rule_action(a)[0] == "direct"
            or (_parse_split_rule_action(a)[0] == "mode" and split_mode == "bypass")
        )
    ]
    if direct_apps:
        rules.append({"process_name": sorted(set(direct_apps)), "outbound": "direct"})

    direct_websites = [
        w
        for w in split_websites
        if _parse_split_rule_action(w)[0] == "direct"
        or (_parse_split_rule_action(w)[0] == "mode" and split_mode == "bypass")
    ]
    if direct_websites:
        rules.extend(_emit_website_route_rules(direct_websites, outbound="direct"))

    # Explicit per-website & per-app PROFILE (multi-config) overrides
    # Placed AFTER direct rules and BEFORE primary SSH UDP reject, bandwidth limiters & proxy catch-alls
    for pid, target_websites in profile_websites_by_pid.items():
        t_info = _resolve_split_target(pid)
        if not t_info:
            continue
        if t_info["is_ssh"]:
            rules.extend(
                _emit_website_route_rules(
                    target_websites,
                    action="reject",
                    extra={"network": "udp"},
                )
            )
        rules.extend(_emit_website_route_rules(target_websites, outbound=t_info["tag"]))

    for pid, target_apps in profile_apps_by_pid.items():
        t_info = _resolve_split_target(pid)
        if not t_info:
            continue
        sorted_target_apps = sorted(set(target_apps))
        if t_info["is_ssh"]:
            rules.append(
                {
                    "network": "udp",
                    "process_name": sorted_target_apps,
                    "action": "reject",
                }
            )
        rules.append({"process_name": sorted_target_apps, "outbound": t_info["tag"]})

    # Gaming Low-Ping UDP Fast-Path (placed after DNS/QUIC/DoT/STUN/LAN/split rules, before catch-all)
    gaming_udp_fastpath = str(engine.get("gaming_udp_fastpath") or "off").strip().lower()
    if gaming_udp_fastpath == "direct":
        rules.append({"network": "udp", "outbound": "direct"})

    if is_ssh and split_mode != "proxy_only":
        # SSH outbound only carries TCP; reject remaining non-DNS/non-LAN UDP cleanly
        # so YouTube/Chrome never stall waiting on unsupported UDP streams.
        rules.append({"network": "udp", "action": "reject"})

    # Per-app Bandwidth Limiter rules (only on tun-in so mixed-in never loops!)
    for relay in active_relays:
        relay_rule: dict[str, Any] = {
            "process_name": [relay["exe"]],
            "outbound": relay["tag"],
        }
        if tun_enabled:
            relay_rule["inbound"] = ["tun-in"]
        rules.append(relay_rule)

    # Explicit per-app/per-website PROXY overrides (or selected items in proxy_only mode)
    proxy_apps = [
        a["exe"]
        for a in split_apps
        if a.get("exe")
        and (
            _parse_split_rule_action(a)[0] == "proxy"
            or (_parse_split_rule_action(a)[0] == "mode" and split_mode == "proxy_only")
        )
    ]
    if proxy_apps:
        sorted_proxy_apps = sorted(set(proxy_apps))
        if global_relay_tag:
            rules.append(
                {
                    "inbound": ["tun-in"],
                    "network": "tcp",
                    "process_name": sorted_proxy_apps,
                    "outbound": global_relay_tag,
                }
            )
        rules.append({"process_name": sorted_proxy_apps, "outbound": proxy_tag})

    proxy_websites = [
        w
        for w in split_websites
        if _parse_split_rule_action(w)[0] == "proxy"
        or (_parse_split_rule_action(w)[0] == "mode" and split_mode == "proxy_only")
    ]
    if proxy_websites:
        if global_relay_tag:
            rules.extend(
                _emit_website_route_rules(
                    proxy_websites,
                    outbound=global_relay_tag,
                    extra={"inbound": ["tun-in"], "network": "tcp"},
                )
            )
        rules.extend(_emit_website_route_rules(proxy_websites, outbound=proxy_tag))

    if global_relay_tag and split_mode != "proxy_only":
        # Cap all remaining VPN-bound TCP traffic from TUN through the global speed-cap relay;
        # UDP (games/VoIP) continues directly via proxy-out with zero added latency.
        rules.append({"inbound": ["tun-in"], "network": "tcp", "outbound": global_relay_tag})

    if tun_enabled:
        # Traffic arriving on local mixed-in (LAN Proxy + Bandwidth Limiter relays + live health probe)
        # respects explicit website rules & Clean-Exit Guard above, never matches tun-in limiters,
        # and exits proxy-out even in proxy_only split mode.
        rules.append({"inbound": ["mixed-in"], "outbound": proxy_tag})

    route_final = "direct" if split_mode == "proxy_only" else proxy_tag

    active_websites_for_rule_sets = [
        w
        for w in split_websites
        if _parse_split_rule_action(w)[0] != "profile"
        or _resolve_split_target(_parse_split_rule_action(w)[1]) is not None
    ]
    rule_set_defs = _collect_rule_set_defs(
        active_websites_for_rule_sets,
        split.get("rule_sets_dir"),
        download_detour=proxy_tag,
    )

    route_block: dict[str, Any] = {
        "find_process": True,
        "auto_detect_interface": True,
        "default_domain_resolver": {"server": "direct-dns"},
        "rules": rules,
        "final": route_final,
    }
    if rule_set_defs:
        route_block["rule_set"] = rule_set_defs

    clash_port = int(engine.get("clash_api_port", 19090))
    clash_api: dict[str, Any] = {"external_controller": f"127.0.0.1:{clash_port}"}
    if clash_secret:
        clash_api["secret"] = clash_secret

    config: dict[str, Any] = {
        "log": {
            "level": engine.get("log_level", "info"),
            "timestamp": True,
        },
        "dns": dns_block,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route_block,
        "experimental": {
            "clash_api": clash_api,
        },
    }
    if endpoints:
        config["endpoints"] = endpoints

    return config
