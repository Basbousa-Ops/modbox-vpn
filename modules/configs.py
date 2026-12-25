"""Universal Proxy Config Importer & Server Manager module.

Supports:
  - Share URIs: vless://, vmess://, trojan://, ss://, hysteria2://, hy2://, tuic://, wg://, wireguard://, ssh://
  - Subscription URLs (Base64 or plain multi-line share URIs)
  - Manual VLESS/VMess/Trojan/SS/Hysteria2/TUIC/WireGuard/SSH (+ Proxy/Payload) GUI creation & editing
  - Raw sing-box outbound/endpoint JSON import & editing
  - Concurrent TCP latency ping testing
"""

from __future__ import annotations

import base64
import concurrent.futures
import ipaddress
import json
import math
import re
import socket
import time
import urllib.parse
import urllib.request
import uuid
from typing import Any

from core.config_builder import is_warp_profile
from core.storage import JsonStore
import core.warp_generator as _warp_gen
from core.warp_generator import (
    DEFAULT_WARP_ENDPOINT,
    build_warp_outbound,
    check_chain_health_via_proxy,
    optimize_warp_endpoints,
    register_warp_account,
)
from modules.base import BaseModule

_ORIG_REGISTER_WARP_ACCOUNT = register_warp_account
_ORIG_OPTIMIZE_WARP_ENDPOINTS = optimize_warp_endpoints
_ORIG_CHECK_CHAIN_HEALTH = check_chain_health_via_proxy


DEFAULT_PROFILES_DATA: dict[str, Any] = {
    "selected_id": None,
    "profiles": [],
    "subscriptions": [],
}


def _b64_decode_padded(text: str) -> bytes:
    cleaned = text.strip().replace("-", "+").replace("_", "/")
    pad = (-len(cleaned)) % 4
    return base64.b64decode(cleaned + ("=" * pad))


def _bool_param(val: str | None) -> bool:
    return (val or "").strip().lower() in ("1", "true", "yes", "on")


def _build_transport(net: str, params: dict[str, str], host: str = "", path: str = "") -> dict[str, Any] | None:
    net = (net or "tcp").lower()
    if net in ("tcp", "raw", "none", ""):
        header_type = (params.get("headerType") or params.get("type") or "").lower()
        if header_type == "http":
            t: dict[str, Any] = {"type": "http"}
            if host:
                t["host"] = [h.strip() for h in host.split(",") if h.strip()]
            if path:
                t["path"] = path
            return t
        return None
    if net == "ws":
        t = {"type": "ws", "path": path or "/"}
        if host:
            t["headers"] = {"Host": host}
        if params.get("ed") and params["ed"].isdigit():
            t["max_early_data"] = int(params["ed"])
            t["early_data_header_name"] = "Sec-WebSocket-Protocol"
        return t
    if net == "grpc":
        svc = params.get("serviceName") or path or ""
        t = {"type": "grpc"}
        if svc:
            t["service_name"] = svc
        return t
    if net == "httpupgrade":
        t = {"type": "httpupgrade", "path": path or "/"}
        if host:
            t["host"] = host
        return t
    if net in ("h2", "http"):
        t = {"type": "http", "path": path or "/"}
        if host:
            t["host"] = [h.strip() for h in host.split(",") if h.strip()]
        return t
    return None


def _build_tls(
    security: str,
    params: dict[str, str],
    default_sni: str = "",
) -> dict[str, Any] | None:
    sec = (security or "").lower()
    if sec not in ("tls", "reality", "xtls"):
        return None
    tls: dict[str, Any] = {"enabled": True}
    sni = params.get("sni") or params.get("peer") or params.get("servername") or default_sni
    if sni:
        tls["server_name"] = sni
    raw_insecure = params.get("allowInsecure")
    if raw_insecure is None or raw_insecure == "":
        raw_insecure = params.get("insecure")
    if sec != "reality":
        if raw_insecure is not None and str(raw_insecure).strip() != "":
            if _bool_param(str(raw_insecure)):
                tls["insecure"] = True
            else:
                tls["insecure"] = False
        elif sni and default_sni and sni.lower().strip(".") != default_sni.lower().strip("."):
            # Spoofed SNI (e.g. sni=ea.com on a custom server) cannot match the server's x509 CN/SAN
            tls["insecure"] = True
    alpn_raw = params.get("alpn") or ""
    if alpn_raw and sec != "reality":
        alpn_list = [a.strip() for a in urllib.parse.unquote(alpn_raw).split(",") if a.strip()]
        if alpn_list:
            tls["alpn"] = alpn_list
    fp = params.get("fp") or params.get("fingerprint") or ("edge" if sec == "reality" else "")
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    if sec == "reality":
        pbk = params.get("pbk") or params.get("publicKey") or ""
        sid = params.get("sid") or params.get("shortId") or ""
        reality: dict[str, Any] = {"enabled": True, "public_key": pbk}
        if sid:
            reality["short_id"] = sid
        tls["reality"] = reality
    return tls


def parse_vless_uri(uri: str) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(uri.strip())
    if parsed.scheme.lower() != "vless":
        raise ValueError("Not a vless:// URI")
    user_id = urllib.parse.unquote(parsed.username or "")
    host = parsed.hostname or ""
    port = parsed.port or 443
    if not user_id or not host:
        raise ValueError("VLESS URI missing UUID or host")
    params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    name = urllib.parse.unquote(parsed.fragment or "") or f"VLESS {host}:{port}"

    outbound: dict[str, Any] = {
        "type": "vless",
        "server": host,
        "server_port": int(port),
        "uuid": user_id,
    }
    flow = (params.get("flow") or "").strip()
    if flow:
        outbound["flow"] = flow
    pkt = (params.get("packetEncoding") or params.get("packet_encoding") or "").strip()
    if pkt:
        outbound["packet_encoding"] = pkt

    security = params.get("security") or ""
    tls = _build_tls(security, params, default_sni=host)
    if tls:
        outbound["tls"] = tls

    net = params.get("type") or params.get("net") or "tcp"
    tr = _build_transport(
        net,
        params,
        host=urllib.parse.unquote(params.get("host") or ""),
        path=urllib.parse.unquote(params.get("path") or ""),
    )
    if tr:
        outbound["transport"] = tr

    return {
        "name": name,
        "protocol": "vless",
        "server": host,
        "port": int(port),
        "security": security or "none",
        "network": net,
        "raw_uri": uri.strip(),
        "outbound": outbound,
    }


def parse_vmess_uri(uri: str) -> dict[str, Any]:
    raw = uri.strip()
    if not raw.lower().startswith("vmess://"):
        raise ValueError("Not a vmess:// URI")
    body = raw[8:]
    data = json.loads(_b64_decode_padded(body).decode("utf-8"))
    host = str(data.get("add") or "")
    port = int(data.get("port") or 443)
    user_id = str(data.get("id") or "")
    if not host or not user_id:
        raise ValueError("VMess JSON missing add or id")
    name = str(data.get("ps") or f"VMess {host}:{port}")
    alter_id = int(data.get("aid") or 0)
    scy = str(data.get("scy") or data.get("security") or "auto")
    net = str(data.get("net") or "tcp")
    tls_flag = str(data.get("tls") or "")

    outbound: dict[str, Any] = {
        "type": "vmess",
        "server": host,
        "server_port": port,
        "uuid": user_id,
        "alter_id": alter_id,
        "security": scy,
    }
    params = {
        "sni": str(data.get("sni") or data.get("host") or ""),
        "alpn": str(data.get("alpn") or ""),
        "fp": str(data.get("fp") or ""),
        "headerType": str(data.get("type") or ""),
        "serviceName": str(data.get("path") or ""),
    }
    if tls_flag.lower() == "tls":
        tls = _build_tls("tls", params, default_sni=host)
        if tls:
            outbound["tls"] = tls
    tr = _build_transport(net, params, host=str(data.get("host") or ""), path=str(data.get("path") or ""))
    if tr:
        outbound["transport"] = tr

    return {
        "name": name,
        "protocol": "vmess",
        "server": host,
        "port": port,
        "security": tls_flag or "none",
        "network": net,
        "raw_uri": raw,
        "outbound": outbound,
    }


def parse_trojan_uri(uri: str) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(uri.strip())
    if parsed.scheme.lower() != "trojan":
        raise ValueError("Not a trojan:// URI")
    password = urllib.parse.unquote(parsed.username or "")
    host = parsed.hostname or ""
    port = parsed.port or 443
    if not password or not host:
        raise ValueError("Trojan URI missing password or host")
    params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    name = urllib.parse.unquote(parsed.fragment or "") or f"Trojan {host}:{port}"

    outbound: dict[str, Any] = {
        "type": "trojan",
        "server": host,
        "server_port": int(port),
        "password": password,
    }
    security = params.get("security") or "tls"
    tls = _build_tls(security, params, default_sni=host)
    if tls:
        outbound["tls"] = tls

    net = params.get("type") or "tcp"
    tr = _build_transport(
        net,
        params,
        host=urllib.parse.unquote(params.get("host") or ""),
        path=urllib.parse.unquote(params.get("path") or ""),
    )
    if tr:
        outbound["transport"] = tr

    return {
        "name": name,
        "protocol": "trojan",
        "server": host,
        "port": int(port),
        "security": security,
        "network": net,
        "raw_uri": uri.strip(),
        "outbound": outbound,
    }


def parse_ss_uri(uri: str) -> dict[str, Any]:
    raw = uri.strip()
    if not raw.lower().startswith("ss://"):
        raise ValueError("Not a ss:// URI")
    fragment = ""
    main = raw[5:]
    if "#" in main:
        main, frag = main.split("#", 1)
        fragment = urllib.parse.unquote(frag)
    if "?" in main:
        main, _ = main.split("?", 1)

    if "@" in main:
        userinfo, hostport = main.rsplit("@", 1)
        if ":" not in userinfo:
            userinfo = _b64_decode_padded(userinfo).decode("utf-8")
        method, password = userinfo.split(":", 1)
        method = urllib.parse.unquote(method)
        password = urllib.parse.unquote(password)
    else:
        decoded = _b64_decode_padded(main).decode("utf-8")
        userinfo, hostport = decoded.rsplit("@", 1)
        method, password = userinfo.split(":", 1)

    parsed_hp = urllib.parse.urlparse(f"//{hostport}")
    host = parsed_hp.hostname or ""
    port = parsed_hp.port or 8388
    if not host or not method:
        raise ValueError("Shadowsocks URI missing host or method")
    name = fragment or f"SS {host}:{port}"

    outbound = {
        "type": "shadowsocks",
        "server": host,
        "server_port": int(port),
        "method": method,
        "password": password,
    }
    return {
        "name": name,
        "protocol": "shadowsocks",
        "server": host,
        "port": int(port),
        "security": method,
        "network": "tcp",
        "raw_uri": raw,
        "outbound": outbound,
    }


def parse_hysteria2_uri(uri: str) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(uri.strip())
    if parsed.scheme.lower() not in ("hysteria2", "hy2"):
        raise ValueError("Not a hysteria2:// or hy2:// URI")
    password = urllib.parse.unquote(parsed.username or "")
    if parsed.password:
        password = f"{password}:{urllib.parse.unquote(parsed.password)}"
    host = parsed.hostname or ""
    port = parsed.port or 443
    if not host or not password:
        raise ValueError("Hysteria2 URI missing host or password")
    params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    name = urllib.parse.unquote(parsed.fragment or "") or f"Hysteria2 {host}:{port}"

    tls: dict[str, Any] = {"enabled": True, "server_name": params.get("sni") or host}
    if _bool_param(params.get("insecure") or params.get("allowInsecure")):
        tls["insecure"] = True

    outbound: dict[str, Any] = {
        "type": "hysteria2",
        "server": host,
        "server_port": int(port),
        "password": password,
        "tls": tls,
    }
    obfs = params.get("obfs") or ""
    if obfs and obfs.lower() != "none":
        outbound["obfs"] = {
            "type": obfs,
            "password": params.get("obfs-password") or "",
        }

    return {
        "name": name,
        "protocol": "hysteria2",
        "server": host,
        "port": int(port),
        "security": "tls",
        "network": "udp",
        "raw_uri": uri.strip(),
        "outbound": outbound,
    }


def parse_tuic_uri(uri: str) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(uri.strip())
    if parsed.scheme.lower() != "tuic":
        raise ValueError("Not a tuic:// URI")
    user_id = urllib.parse.unquote(parsed.username or "")
    password = urllib.parse.unquote(parsed.password or "")
    host = parsed.hostname or ""
    port = parsed.port or 443
    if not host or not user_id:
        raise ValueError("TUIC URI missing host or UUID")
    params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    name = urllib.parse.unquote(parsed.fragment or "") or f"TUIC {host}:{port}"

    tls: dict[str, Any] = {"enabled": True, "server_name": params.get("sni") or host}
    if _bool_param(params.get("allow_insecure") or params.get("insecure")):
        tls["insecure"] = True
    alpn = params.get("alpn") or "h3"
    tls["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]

    outbound: dict[str, Any] = {
        "type": "tuic",
        "server": host,
        "server_port": int(port),
        "uuid": user_id,
        "password": password,
        "congestion_control": params.get("congestion_control") or "bbr",
        "udp_relay_mode": params.get("udp_relay_mode") or "native",
        "tls": tls,
    }
    return {
        "name": name,
        "protocol": "tuic",
        "server": host,
        "port": int(port),
        "security": "tls",
        "network": "udp",
        "raw_uri": uri.strip(),
        "outbound": outbound,
    }


def parse_wireguard_uri(uri: str) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(uri.strip())
    if parsed.scheme.lower() not in ("wg", "wireguard"):
        raise ValueError("Not a wireguard:// URI")
    priv_key = urllib.parse.unquote(parsed.username or "")
    host = parsed.hostname or ""
    port = parsed.port or 51820
    params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    name = urllib.parse.unquote(parsed.fragment or "") or f"WireGuard {host}:{port}"
    pub_key = urllib.parse.unquote(params.get("publickey") or params.get("public_key") or "")
    addr_raw = urllib.parse.unquote(params.get("address") or "10.0.0.2/32")
    addresses = [a.strip() for a in addr_raw.split(",") if a.strip()]
    if not host or not priv_key or not pub_key:
        raise ValueError("WireGuard URI missing host, private key, or publickey")

    peer: dict[str, Any] = {
        "address": host,
        "port": int(port),
        "public_key": pub_key,
        "allowed_ips": ["0.0.0.0/0", "::/0"],
    }
    if params.get("presharedkey"):
        peer["pre_shared_key"] = urllib.parse.unquote(params["presharedkey"])
    if params.get("reserved"):
        parts = [int(x.strip()) for x in params["reserved"].split(",") if x.strip().isdigit()]
        if len(parts) == 3:
            peer["reserved"] = parts

    endpoint: dict[str, Any] = {
        "type": "wireguard",
        "address": addresses,
        "private_key": priv_key,
        "mtu": int(params.get("mtu") or 1400),
        "peers": [peer],
    }
    return {
        "name": name,
        "protocol": "wireguard",
        "server": host,
        "port": int(port),
        "security": "noise",
        "network": "udp",
        "raw_uri": uri.strip(),
        "outbound": endpoint,
    }


def _describe_ssh_security_network(ob: dict[str, Any]) -> tuple[str, str]:
    proxy_cfg = ob.get("_proxy") if isinstance(ob.get("_proxy"), dict) else None
    if proxy_cfg:
        pmode = str(proxy_cfg.get("mode") or "none").lower()
        if pmode == "http":
            return ("https-proxy" if proxy_cfg.get("tls") else "http-proxy"), "proxy"
        if pmode == "socks":
            return f"socks{proxy_cfg.get('version') or '5'}", "proxy"
        if pmode == "payload":
            return ("tls+payload" if proxy_cfg.get("tls") else "http-payload"), "payload"
    return ("ssh-key" if ob.get("private_key") else "ssh"), "tcp"


def _split_ssh_host_port(spec: str) -> tuple[str, int | None]:
    raw = (spec or "").strip()
    if not raw:
        return "", None
    if raw.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", raw)
        if m:
            h = m.group(1).strip()
            p = int(m.group(2)) if m.group(2) else None
            if p is not None and not (1 <= p <= 65535):
                p = None
            return h, p
        return raw.strip("[]"), None
    if raw.count(":") == 1:
        h_part, p_part = raw.rsplit(":", 1)
        if p_part.isdigit():
            p = int(p_part)
            if 1 <= p <= 65535:
                return h_part.strip(), p
            return h_part.strip(), None
    return raw, None


def _parse_ssh_host_entries(
    raw_hosts: str,
    raw_sni: str,
    *,
    include_sni: bool = True,
) -> list[dict[str, Any]]:
    segments = [seg.strip() for seg in (raw_hosts or "").split(",") if seg.strip()]
    entries: list[dict[str, Any]] = []
    for seg in segments:
        h, p = _split_ssh_host_port(seg)
        if h:
            entry: dict[str, Any] = {"host": h, "sni": ""}
            if p is not None:
                entry["port"] = p
            entries.append(entry)

    if include_sni and entries:
        sni_text = str(raw_sni or "")
        if sni_text.strip():
            snis = [s.strip() for s in sni_text.split(",")]
            if len(snis) == 1:
                for e in entries:
                    e["sni"] = snis[0]
            else:
                for i, e in enumerate(entries):
                    e["sni"] = snis[i] if i < len(snis) else ""
    return entries


def _parse_daily_mb(raw_val: Any) -> float:
    if raw_val in (None, ""):
        return 0.0
    try:
        v = float(raw_val)
        if not math.isfinite(v) or v <= 0.0:
            return 0.0
        return v
    except (TypeError, ValueError):
        return 0.0


def _apply_ssh_proxy_hosts_and_quota(
    proxy_cfg: dict[str, Any],
    entries: list[dict[str, Any]],
    p_port: int,
    *,
    include_sni: bool,
    host_daily_mb: float,
    strict_quota: bool,
    strict_explicit: bool,
) -> None:
    proxy_cfg["host"] = entries[0]["host"]
    proxy_cfg["port"] = p_port
    if include_sni:
        primary_sni = next((e["sni"] for e in entries if e["sni"]), "")
        if primary_sni:
            proxy_cfg["sni"] = primary_sni
        else:
            proxy_cfg.pop("sni", None)

    hosts_list: list[dict[str, Any]] = []
    for e in entries:
        item: dict[str, Any] = {"host": e["host"], "sni": e["sni"] if include_sni else ""}
        if e.get("port") is not None and int(e["port"]) != p_port:
            item["port"] = int(e["port"])
        hosts_list.append(item)

    if len(hosts_list) > 1 or host_daily_mb > 0.0 or any("port" in item for item in hosts_list):
        proxy_cfg["hosts"] = hosts_list
    if host_daily_mb > 0.0:
        proxy_cfg["host_daily_mb"] = host_daily_mb
        proxy_cfg["strict_daily_quota"] = strict_quota
    elif strict_explicit:
        proxy_cfg["strict_daily_quota"] = strict_quota


def parse_ssh_uri(uri: str) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(uri.strip())
    if parsed.scheme.lower() != "ssh":
        raise ValueError("Not an ssh:// URI")
    host = parsed.hostname or ""
    port = parsed.port or 22
    if not host:
        raise ValueError("SSH URI missing host")

    user = urllib.parse.unquote(parsed.username or "")
    password = urllib.parse.unquote(parsed.password or "")
    params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    if not user:
        user = (params.get("user") or params.get("username") or "").strip()
    if not password and params.get("password"):
        password = params["password"]
    name = urllib.parse.unquote(parsed.fragment or "") or f"SSH {host}:{port}"

    outbound: dict[str, Any] = {
        "type": "ssh",
        "server": host,
        "server_port": int(port),
    }
    if user:
        outbound["user"] = user
    if password:
        outbound["password"] = password
    if params.get("privateKey") or params.get("private_key"):
        outbound["private_key"] = params.get("privateKey") or params.get("private_key")
    if params.get("passphrase") or params.get("private_key_passphrase"):
        outbound["private_key_passphrase"] = params.get("passphrase") or params.get("private_key_passphrase")
    if params.get("hostKey") or params.get("host_key"):
        hk = params.get("hostKey") or params.get("host_key") or ""
        hk_list = [x.strip() for x in hk.splitlines() if x.strip()]
        if hk_list:
            outbound["host_key"] = hk_list
    if params.get("clientVersion") or params.get("client_version"):
        outbound["client_version"] = (params.get("clientVersion") or params.get("client_version") or "").strip()

    # Optional proxy configuration via ?proxy=http://user:pass@host:port or ?proxyMode=http|socks|payload&...
    proxy_url = (params.get("proxy") or "").strip()
    proxy_mode = (params.get("proxyMode") or params.get("proxy_mode") or "").strip().lower()
    payload_str = params.get("payload") or ""
    raw_proxy_host_param = (params.get("proxyHost") or params.get("proxy_host") or "").strip()

    if proxy_mode == "none":
        pass
    elif proxy_url and "://" in proxy_url:
        pu = urllib.parse.urlparse(proxy_url)
        pscheme = (pu.scheme or "").lower()
        p_host = pu.hostname or ""
        if p_host:
            if pscheme in ("http", "https"):
                proxy_cfg: dict[str, Any] = {
                    "mode": "http",
                    "host": p_host,
                    "port": pu.port or (443 if pscheme == "https" else 8080),
                    "tls": pscheme == "https" or _bool_param(params.get("tls")),
                }
                if pu.username:
                    proxy_cfg["username"] = urllib.parse.unquote(pu.username)
                if pu.password:
                    proxy_cfg["password"] = urllib.parse.unquote(pu.password)
                if pu.path and pu.path != "/":
                    proxy_cfg["path"] = pu.path
                if params.get("sni"):
                    proxy_cfg["sni"] = params["sni"]
                if params.get("fp") or params.get("fingerprint"):
                    proxy_cfg["fingerprint"] = params.get("fp") or params.get("fingerprint")
                if _bool_param(params.get("allowInsecure") or params.get("insecure")):
                    proxy_cfg["allow_insecure"] = True
                if params.get("host"):
                    proxy_cfg["headers"] = {"Host": params["host"]}
                outbound["_proxy"] = proxy_cfg
            elif pscheme in ("socks", "socks5", "socks4", "socks4a"):
                ver = "4a" if pscheme == "socks4a" else ("4" if pscheme == "socks4" else "5")
                proxy_cfg = {
                    "mode": "socks",
                    "host": p_host,
                    "port": pu.port or 1080,
                    "version": ver,
                }
                if pu.username:
                    proxy_cfg["username"] = urllib.parse.unquote(pu.username)
                if pu.password:
                    proxy_cfg["password"] = urllib.parse.unquote(pu.password)
                outbound["_proxy"] = proxy_cfg
    elif (
        proxy_mode in ("http", "socks", "payload")
        or (not proxy_mode and (payload_str or _bool_param(params.get("tls")) or raw_proxy_host_param))
    ):
        if not proxy_mode:
            proxy_mode = "payload"
        raw_proxy_host = raw_proxy_host_param or host
        raw_sni = (params.get("sni") or "").strip()
        include_sni = proxy_mode in ("http", "payload")
        entries = _parse_ssh_host_entries(raw_proxy_host, raw_sni, include_sni=include_sni)
        if not entries:
            entries = [{"host": host, "sni": raw_sni if include_sni else ""}]

        use_tls = _bool_param(params.get("tls") or params.get("ssl"))
        default_pport = 1080 if proxy_mode == "socks" else (443 if use_tls else 8080)
        raw_pport = (params.get("proxyPort") or params.get("proxy_port") or "").strip()
        if raw_pport and raw_pport.isdigit() and 1 <= int(raw_pport) <= 65535:
            p_port = int(raw_pport)
        else:
            p_port = int(entries[0].get("port") or default_pport)

        raw_mb = params.get("hostDailyMb") if params.get("hostDailyMb") is not None else params.get("host_daily_mb")
        host_daily_mb = _parse_daily_mb(raw_mb)
        raw_strict = next(
            (
                params.get(k)
                for k in ("strictQuota", "strict_quota", "strict_daily_quota")
                if params.get(k) is not None and str(params.get(k)).strip() != ""
            ),
            None,
        )
        strict_explicit = raw_strict is not None
        strict_quota = _bool_param(str(raw_strict)) if strict_explicit else bool(host_daily_mb > 0.0)

        proxy_cfg = {
            "mode": proxy_mode,
            "host": entries[0]["host"],
            "port": p_port,
        }
        if params.get("proxyUser") or params.get("proxy_user"):
            proxy_cfg["username"] = params.get("proxyUser") or params.get("proxy_user")
        if params.get("proxyPass") or params.get("proxy_pass"):
            proxy_cfg["password"] = params.get("proxyPass") or params.get("proxy_pass")
        if proxy_mode == "socks":
            proxy_cfg["version"] = (params.get("socksVersion") or "5").strip()
        if proxy_mode in ("http", "payload"):
            if use_tls:
                proxy_cfg["tls"] = True
            if params.get("fp") or params.get("fingerprint"):
                proxy_cfg["fingerprint"] = (params.get("fp") or params.get("fingerprint") or "").strip()
            if _bool_param(params.get("allowInsecure") or params.get("insecure")):
                proxy_cfg["allow_insecure"] = True
            if params.get("host"):
                proxy_cfg["headers"] = {"Host": params["host"].strip()}
            if params.get("path"):
                proxy_cfg["path"] = params["path"].strip()
        if proxy_mode == "payload" and payload_str:
            proxy_cfg["payload"] = payload_str

        _apply_ssh_proxy_hosts_and_quota(
            proxy_cfg,
            entries,
            p_port,
            include_sni=include_sni,
            host_daily_mb=host_daily_mb,
            strict_quota=strict_quota,
            strict_explicit=strict_explicit,
        )
        outbound["_proxy"] = proxy_cfg

    sec, net = _describe_ssh_security_network(outbound)
    return {
        "name": name,
        "protocol": "ssh",
        "server": host,
        "port": int(port),
        "security": sec,
        "network": net,
        "raw_uri": uri.strip(),
        "outbound": outbound,
    }


def export_profile_uri(profile: dict[str, Any]) -> str:
    """Export a saved profile back to a share URI (supporting multi-host SSH rotation round-trip)."""
    if not isinstance(profile, dict):
        return ""
    outbound = profile.get("outbound") or {}
    if not isinstance(outbound, dict):
        outbound = {}
    proto = str(profile.get("protocol") or outbound.get("type") or "").strip().lower()
    if proto != "ssh":
        return str(profile.get("raw_uri") or "").strip()

    server = str(outbound.get("server") or profile.get("server") or "").strip()
    if not server:
        return str(profile.get("raw_uri") or "").strip()
    port = int(outbound.get("server_port") or profile.get("port") or 22)
    user = str(outbound.get("user") or "").strip()
    password = str(outbound.get("password") or "")

    host_part = f"[{server}]" if (":" in server and not server.startswith("[")) else server
    if user and password:
        auth_part = f"{urllib.parse.quote(user, safe='')}:{urllib.parse.quote(password, safe='')}@"
    elif user:
        auth_part = f"{urllib.parse.quote(user, safe='')}@"
    else:
        auth_part = ""

    params: list[tuple[str, str]] = []
    proxy = outbound.get("_proxy")
    if isinstance(proxy, dict):
        p_mode = str(proxy.get("mode") or "none").strip().lower()
        if p_mode != "none":
            use_tls = bool(proxy.get("tls", False))
            default_pport = 1080 if p_mode == "socks" else (443 if use_tls else 8080)
            p_port = int(proxy.get("port") or default_pport)
            params.append(("proxyMode", p_mode))
            params.append(("proxyPort", str(p_port)))

            raw_hosts = proxy.get("hosts")
            norm_entries: list[tuple[str, str, int | None]] = []
            if isinstance(raw_hosts, list) and raw_hosts:
                for item in raw_hosts:
                    if isinstance(item, dict):
                        eh = str(item.get("host") or "").strip()
                        es = str(item.get("sni") or "").strip()
                        ep_raw = item.get("port")
                        ep = int(ep_raw) if ep_raw not in (None, "", 0) else None
                    elif isinstance(item, str):
                        eh, ep = _split_ssh_host_port(item)
                        es = ""
                    else:
                        continue
                    if eh:
                        norm_entries.append((eh, es, ep))
            if not norm_entries:
                fallback_h = str(proxy.get("host") or server).strip()
                fallback_s = str(proxy.get("sni") or "").strip()
                if fallback_h:
                    norm_entries.append((fallback_h, fallback_s, None))

            host_tokens: list[str] = []
            all_snis: list[str] = []
            for eh, es, ep in norm_entries:
                h_fmt = f"[{eh}]" if (":" in eh and not eh.startswith("[")) else eh
                if ep is not None and ep != p_port:
                    host_tokens.append(f"{h_fmt}:{ep}")
                else:
                    host_tokens.append(h_fmt)
                all_snis.append(es)
            if host_tokens:
                params.append(("proxyHost", ",".join(host_tokens)))

            if any(s != "" for s in all_snis):
                if len(set(all_snis)) == 1 and all_snis[0] != "":
                    params.append(("sni", all_snis[0]))
                else:
                    params.append(("sni", ",".join(all_snis)))

            if use_tls:
                params.append(("tls", "1"))
            if "allow_insecure" in proxy:
                if proxy.get("allow_insecure"):
                    params.append(("allowInsecure", "1"))
                elif use_tls:
                    params.append(("allowInsecure", "0"))

            daily_mb = _parse_daily_mb(proxy.get("host_daily_mb"))
            if daily_mb > 0.0:
                mb_str = str(int(daily_mb)) if daily_mb.is_integer() else f"{daily_mb:g}"
                params.append(("hostDailyMb", mb_str))
                strict_q = bool(proxy.get("strict_daily_quota", True))
                params.append(("strictQuota", "1" if strict_q else "0"))
            elif "strict_daily_quota" in proxy:
                params.append(("strictQuota", "1" if proxy.get("strict_daily_quota") else "0"))

            payload_val = str(proxy.get("payload") or "")
            if payload_val:
                params.append(("payload", payload_val))

            hdrs = proxy.get("headers")
            if isinstance(hdrs, dict):
                host_hdr = next(
                    (
                        str(v).strip()
                        for k, v in hdrs.items()
                        if str(k).strip().lower() == "host" and str(v).strip()
                    ),
                    "",
                )
                if host_hdr:
                    params.append(("host", host_hdr))

            if proxy.get("username"):
                params.append(("proxyUser", str(proxy["username"])))
            if proxy.get("password"):
                params.append(("proxyPass", str(proxy["password"])))
            if proxy.get("path"):
                params.append(("path", str(proxy["path"])))
            if proxy.get("fingerprint"):
                params.append(("fp", str(proxy["fingerprint"])))
            if p_mode == "socks" and proxy.get("version"):
                params.append(("socksVersion", str(proxy["version"])))

    if outbound.get("private_key"):
        params.append(("privateKey", str(outbound["private_key"])))
    if outbound.get("private_key_passphrase"):
        params.append(("passphrase", str(outbound["private_key_passphrase"])))
    if outbound.get("host_key"):
        hk = outbound["host_key"]
        hk_str = "\n".join(str(x) for x in hk) if isinstance(hk, list) else str(hk)
        if hk_str.strip():
            params.append(("hostKey", hk_str))
    if outbound.get("client_version"):
        params.append(("clientVersion", str(outbound["client_version"])))

    query = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
    base = f"ssh://{auth_part}{host_part}:{port}"
    if query:
        base += f"?{query}"
    prof_name = str(profile.get("name") or "").strip()
    if prof_name:
        base += f"#{urllib.parse.quote(prof_name, safe='')}"
    return base


def parse_share_uri(uri: str) -> dict[str, Any]:
    u = uri.strip()
    low = u.lower()
    if low.startswith("vless://"):
        return parse_vless_uri(u)
    if low.startswith("vmess://"):
        return parse_vmess_uri(u)
    if low.startswith("trojan://"):
        return parse_trojan_uri(u)
    if low.startswith("ss://"):
        return parse_ss_uri(u)
    if low.startswith(("hysteria2://", "hy2://")):
        return parse_hysteria2_uri(u)
    if low.startswith("tuic://"):
        return parse_tuic_uri(u)
    if low.startswith(("wg://", "wireguard://")):
        return parse_wireguard_uri(u)
    if low.startswith("ssh://"):
        return parse_ssh_uri(u)
    raise ValueError(f"Unsupported URI scheme: {u.split('://', 1)[0]}")


def _is_wireguard_conf_text(text: str) -> bool:
    low = (text or "").lower()
    return "[interface]" in low and "[peer]" in low


def parse_wireguard_conf(raw_text: str, name: str = "") -> dict[str, Any]:
    """Parse a standard WireGuard .conf INI file (Proton VPN, Windscribe, Mullvad, etc.)."""
    text = (raw_text or "").strip()
    if not text:
        raise ValueError("WireGuard .conf content is empty.")

    section = ""
    iface: dict[str, str] = {}
    peer_kv: dict[str, str] = {}
    comment_name = ""

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#") or line.startswith(";"):
            if not comment_name and not section:
                cand = line.lstrip("#; ").strip()
                if cand and len(cand) <= 64 and not cand.lower().startswith(("generated", "created", "key")):
                    comment_name = cand
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip().lower()
        val = v.strip()
        if section == "interface":
            iface[key] = val
        elif section == "peer" and key not in peer_kv:
            peer_kv[key] = val

    priv_key = (iface.get("privatekey") or "").strip()
    pub_key = (peer_kv.get("publickey") or "").strip()
    endpoint_raw = (peer_kv.get("endpoint") or "").strip()
    addr_raw = (iface.get("address") or "").strip()
    if not priv_key or not pub_key or not endpoint_raw:
        raise ValueError("WireGuard .conf requires [Interface] PrivateKey and [Peer] PublicKey & Endpoint.")

    # Parse Endpoint (host:port or [ipv6]:port)
    ep_host = ""
    ep_port = 51820
    if endpoint_raw.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", endpoint_raw)
        if not m:
            raise ValueError(f"Invalid WireGuard IPv6 Endpoint: {endpoint_raw}")
        ep_host = m.group(1).strip()
        if m.group(2):
            ep_port = int(m.group(2))
    elif ":" in endpoint_raw:
        h_part, p_part = endpoint_raw.rsplit(":", 1)
        ep_host = h_part.strip()
        if not p_part.isdigit():
            raise ValueError(f"Invalid WireGuard Endpoint port: {endpoint_raw}")
        ep_port = int(p_part)
    else:
        ep_host = endpoint_raw
    if not ep_host or ep_port < 1 or ep_port > 65535:
        raise ValueError(f"Invalid WireGuard Endpoint: {endpoint_raw}")

    # Parse Address (comma-separated CIDRs; append /32 or /128 if bare IP)
    addresses: list[str] = []
    for tok in [t.strip() for t in addr_raw.split(",") if t.strip()]:
        if "/" in tok:
            addresses.append(tok)
        else:
            try:
                ip_obj = ipaddress.ip_address(tok)
                addresses.append(f"{ip_obj}/32" if ip_obj.version == 4 else f"{ip_obj}/128")
            except ValueError:
                continue
    if not addresses:
        addresses = ["10.2.0.2/32"]

    # Parse optional in-tunnel DNS (keep first valid IPv4 literal in outbound._wg_dns)
    wg_dns = ""
    dns_raw = (iface.get("dns") or "").strip()
    for tok in [t.strip() for t in dns_raw.split(",") if t.strip()]:
        try:
            ip_obj = ipaddress.ip_address(tok)
            if ip_obj.version == 4:
                wg_dns = str(ip_obj)
                break
        except ValueError:
            continue

    # Parse optional MTU (clamp 576..1500, default 1280)
    mtu_val = 1280
    if iface.get("mtu"):
        try:
            mtu_val = max(576, min(int(iface["mtu"]), 1500))
        except ValueError:
            mtu_val = 1280

    # Parse optional AllowedIPs
    allowed_raw = (peer_kv.get("allowedips") or "").strip()
    allowed_ips = [t.strip() for t in allowed_raw.split(",") if t.strip()] if allowed_raw else ["0.0.0.0/0", "::/0"]

    # Parse optional PersistentKeepalive (default 25)
    keepalive = 25
    if peer_kv.get("persistentkeepalive"):
        try:
            ka = int(peer_kv["persistentkeepalive"])
            if ka > 0:
                keepalive = ka
        except ValueError:
            keepalive = 25

    peer_obj: dict[str, Any] = {
        "address": ep_host,
        "port": ep_port,
        "public_key": pub_key,
        "allowed_ips": allowed_ips,
        "persistent_keepalive_interval": keepalive,
    }
    psk = (peer_kv.get("presharedkey") or "").strip()
    if psk:
        peer_obj["pre_shared_key"] = psk

    outbound: dict[str, Any] = {
        "type": "wireguard",
        "address": addresses,
        "private_key": priv_key,
        "mtu": mtu_val,
        "workers": 4,
        "udp_timeout": "5m",
        "peers": [peer_obj],
    }
    if wg_dns:
        outbound["_wg_dns"] = wg_dns

    prof_name = (name or "").strip() or comment_name or f"WireGuard {ep_host}:{ep_port}"
    return {
        "name": prof_name,
        "protocol": "wireguard",
        "server": ep_host,
        "port": ep_port,
        "security": "noise",
        "network": "udp",
        "raw_uri": "",
        "outbound": outbound,
    }


def parse_import_text(raw_text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse raw user text: WireGuard .conf, single/multi share URIs, Base64 subscription blob, or sing-box JSON."""
    text = (raw_text or "").strip()
    if not text:
        return [], ["Empty input."]

    # 0. Try standard WireGuard .conf INI format
    if _is_wireguard_conf_text(text):
        try:
            return [parse_wireguard_conf(text)], []
        except Exception as exc:
            return [], [f"Invalid WireGuard .conf: {exc}"]

    # 1. Try JSON (single outbound dict, list of outbounds, or full sing-box config with outbounds[])
    if text.startswith("{") or text.startswith("["):
        try:
            obj = json.loads(text)
            return _parse_json_import(obj)
        except json.JSONDecodeError as exc:
            return [], [f"Invalid JSON: {exc}"]

    # 2. If no known scheme is present, try Base64-decoding (standard subscription payload)
    schemes = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://", "wg://", "wireguard://", "ssh://")
    if not any(s in text.lower() for s in schemes):
        try:
            decoded = _b64_decode_padded(text).decode("utf-8", errors="ignore").strip()
            if any(s in decoded.lower() for s in schemes):
                text = decoded
        except Exception:
            pass

    parsed_profiles: list[dict[str, Any]] = []
    errors: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            parsed_profiles.append(parse_share_uri(line))
        except Exception as exc:
            errors.append(f"{line[:48]}... -> {exc}")
    return parsed_profiles, errors


def _parse_json_import(obj: Any) -> tuple[list[dict[str, Any]], list[str]]:
    skip_types = {"direct", "block", "dns", "selector", "urltest"}
    items: list[dict[str, Any]] = []
    if isinstance(obj, dict):
        if "outbounds" in obj or "endpoints" in obj:
            for ob in obj.get("outbounds", []) or []:
                if isinstance(ob, dict) and ob.get("type") not in skip_types:
                    items.append(ob)
            for ep in obj.get("endpoints", []) or []:
                if isinstance(ep, dict) and ep.get("type"):
                    items.append(ep)
        elif obj.get("type"):
            items.append(obj)
    elif isinstance(obj, list):
        for el in obj:
            if isinstance(el, dict) and el.get("type") not in skip_types:
                items.append(el)

    profiles: list[dict[str, Any]] = []
    errors: list[str] = []
    by_tag = {str(ob.get("tag")): ob for ob in items if ob.get("tag")}
    consumed_detour_tags: set[str] = set()
    for ob in items:
        if str(ob.get("type") or "").lower() == "ssh" and ob.get("detour"):
            det = by_tag.get(str(ob["detour"]))
            if det and str(det.get("type") or "").lower() in ("http", "socks"):
                consumed_detour_tags.add(str(ob["detour"]))

    for idx, ob in enumerate(items):
        ptype = str(ob.get("type") or "")
        if not ptype:
            errors.append(f"Item #{idx + 1} missing 'type'.")
            continue
        if ob.get("tag") and str(ob["tag"]) in consumed_detour_tags:
            continue
        if ptype.lower() == "ssh" and ob.get("detour") and "_proxy" not in ob:
            det = by_tag.get(str(ob["detour"]))
            if det and str(det.get("type") or "").lower() in ("http", "socks"):
                ob = dict(ob)
                d_type = str(det["type"]).lower()
                p_cfg: dict[str, Any] = {
                    "mode": d_type,
                    "host": str(det.get("server") or ""),
                    "port": int(det.get("server_port") or (443 if d_type == "http" else 1080)),
                }
                if det.get("username"):
                    p_cfg["username"] = det["username"]
                if det.get("password"):
                    p_cfg["password"] = det["password"]
                if d_type == "http":
                    if det.get("path"):
                        p_cfg["path"] = det["path"]
                    if isinstance(det.get("headers"), dict):
                        p_cfg["headers"] = det["headers"]
                    d_tls = det.get("tls") or {}
                    if isinstance(d_tls, dict) and d_tls.get("enabled"):
                        p_cfg["tls"] = True
                        if d_tls.get("server_name"):
                            p_cfg["sni"] = d_tls["server_name"]
                        if "insecure" in d_tls:
                            p_cfg["allow_insecure"] = bool(d_tls["insecure"])
                        utls = d_tls.get("utls") or {}
                        if isinstance(utls, dict) and utls.get("fingerprint"):
                            p_cfg["fingerprint"] = utls["fingerprint"]
                else:
                    p_cfg["version"] = str(det.get("version") or "5")
                ob["_proxy"] = p_cfg
                ob.pop("detour", None)
        server = str(ob.get("server") or "")
        port = int(ob.get("server_port") or 0)
        if ptype == "wireguard" and ob.get("peers"):
            server = str(ob["peers"][0].get("address") or "")
            port = int(ob["peers"][0].get("port") or 51820)
        name = str(ob.get("tag") or f"{ptype.upper()} {server}:{port}")
        if ptype.lower() == "ssh":
            sec, net = _describe_ssh_security_network(ob)
        else:
            tls = ob.get("tls") or {}
            sec = "reality" if (tls.get("reality") or {}).get("enabled") else ("tls" if tls.get("enabled") else "none")
            net = (ob.get("transport") or {}).get("type") or ("udp" if ptype in ("hysteria2", "tuic", "wireguard") else "tcp")
        profiles.append(
            {
                "name": name,
                "protocol": ptype,
                "server": server,
                "port": port,
                "security": sec,
                "network": net,
                "raw_uri": "",
                "outbound": ob,
            }
        )
    if not profiles and not errors:
        errors.append("No proxy outbounds found in JSON.")
    return profiles, errors


def tcp_ping(host: str, port: int, timeout: float = 2.5) -> int | None:
    if not host or not port:
        return None
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return max(1, int((time.perf_counter() - t0) * 1000))
    except OSError:
        return None


class ConfigsModule(BaseModule):
    """Universal server/config importer, subscription sync, manual editor, and ping tester."""

    module_id = "configs"
    display_name = "Servers & Configs"

    def __init__(self, ctx, manifest_entry):
        super().__init__(ctx, manifest_entry)
        self.store = JsonStore(ctx.data_dir / "profiles.json", DEFAULT_PROFILES_DATA)

    def get_status(self) -> dict[str, Any]:
        data = self.store.load()
        return {
            "enabled": True,
            "count": len(data.get("profiles", [])),
            "selected_id": data.get("selected_id"),
            "subscriptions": len(data.get("subscriptions", [])),
        }

    @staticmethod
    def _enrich_profile_summary(prof: dict[str, Any]) -> dict[str, Any]:
        ob = prof.get("outbound") or {}
        if isinstance(ob, dict):
            if "_warp" in ob:
                is_warp = bool(ob.get("_warp"))
            else:
                is_warp = (
                    str(ob.get("type") or "").lower() == "wireguard"
                    and "warp" in str(prof.get("name") or "").lower()
                )
            chain = ob.get("_chain")
            detour_id = str(chain.get("detour_profile_id") or "").strip() if isinstance(chain, dict) else ""
        else:
            is_warp = False
            detour_id = ""
        prof["is_warp"] = is_warp
        prof["detour_profile_id"] = detour_id
        return prof

    @classmethod
    def _enrich_profiles_data(cls, data: dict[str, Any]) -> dict[str, Any]:
        for p in data.get("profiles", []):
            if isinstance(p, dict):
                cls._enrich_profile_summary(p)
        return data

    def list_profiles(self) -> dict[str, Any]:
        return self._enrich_profiles_data(self.store.load())

    def get_profile(self, profile_id: str | None = None) -> dict[str, Any] | None:
        data = self.store.load()
        pid = profile_id or data.get("selected_id")
        for p in data.get("profiles", []):
            if p.get("id") == pid:
                return self._enrich_profile_summary(p)
        return None

    def select_profile(self, profile_id: str) -> dict[str, Any]:
        data = self.store.load()
        if not any(p.get("id") == profile_id for p in data["profiles"]):
            return {"ok": False, "error": "Profile not found."}
        data["selected_id"] = profile_id
        self.store.save(data)
        return {"ok": True, "selected_id": profile_id}

    def import_wireguard_conf(
        self,
        conf_text: str,
        name: str = "",
        chain_over_active: bool = False,
    ) -> dict[str, Any]:
        """Import a standard WireGuard .conf file and optionally 1-click chain it over the active VPN."""
        try:
            item = parse_wireguard_conf(conf_text, name=name)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

        ob = item["outbound"]

        data = self.store.load()
        now = int(time.time())
        prof = {
            "id": uuid.uuid4().hex[:12],
            "name": item["name"],
            "protocol": "wireguard",
            "server": item["server"],
            "port": item["port"],
            "security": item.get("security", "noise"),
            "network": item.get("network", "udp"),
            "raw_uri": "",
            "outbound": ob,
            "subscription_id": None,
            "latency_ms": None,
            "created_at": now,
        }
        data["profiles"].append(prof)
        if not data.get("selected_id"):
            data["selected_id"] = prof["id"]
        self.store.save(data)

        chained = False

        wg_dns = ob.get("_wg_dns") or ""
        dns_note = f", DNS={wg_dns}" if wg_dns else ""
        chain_note = " (chained over active VPN)" if chained else ""
        self.ctx.emit_log("SYSTEM", f"Imported WireGuard .conf '{prof['name']}'{dns_note}{chain_note}.")
        runner = self.ctx.runner
        return {
            "ok": True,
            "profile": self._enrich_profile_summary(dict(prof)),
            "chained": chained,
            "wg_dns": wg_dns,
            "reconnect_required": bool(runner and runner.is_running),
            "data": self.list_profiles(),
        }

    def import_text(self, text: str, subscription_id: str | None = None) -> dict[str, Any]:
        parsed, errors = parse_import_text(text)
        if not parsed:
            return {"ok": False, "added": 0, "errors": errors or ["No valid configs found."]}
        data = self.store.load()
        added = []
        now = int(time.time())
        for item in parsed:
            prof = {
                "id": uuid.uuid4().hex[:12],
                "name": item["name"],
                "protocol": item["protocol"],
                "server": item["server"],
                "port": item["port"],
                "security": item.get("security", "none"),
                "network": item.get("network", "tcp"),
                "raw_uri": item.get("raw_uri", ""),
                "outbound": item["outbound"],
                "subscription_id": subscription_id,
                "latency_ms": None,
                "created_at": now,
            }
            data["profiles"].append(prof)
            added.append(prof)
        if not data.get("selected_id") and data["profiles"]:
            data["selected_id"] = data["profiles"][0]["id"]
        self.store.save(data)
        self.ctx.emit_log("SYSTEM", f"Imported {len(added)} server config(s).")
        return {"ok": True, "added": len(added), "errors": errors, "data": self.list_profiles()}

    @staticmethod
    def _parse_headers(raw: Any) -> dict[str, str]:
        if isinstance(raw, dict):
            return {str(k).strip(): str(v).strip() for k, v in raw.items() if str(k).strip()}
        text = str(raw or "").strip()
        if not text:
            return {}
        if text.startswith("{"):
            try:
                obj = json.loads(text)
                if isinstance(obj, dict):
                    return {str(k).strip(): str(v).strip() for k, v in obj.items() if str(k).strip()}
            except json.JSONDecodeError:
                pass
        out: dict[str, str] = {}
        for line in text.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip():
                    out[k.strip()] = v.strip()
        return out

    @staticmethod
    def _build_manual_outbound(payload: dict[str, Any]) -> tuple[dict[str, Any], str, str, int, str, str]:
        """Build a complete sing-box 1.14 outbound/endpoint dict from v2rayN-style GUI fields."""
        proto = (payload.get("protocol") or "vless").strip().lower()
        server = (payload.get("server") or "").strip()
        port = int(payload.get("port") or (51820 if proto == "wireguard" else (22 if proto == "ssh" else 443)))
        if not server:
            raise ValueError("Server address is required.")
        if port < 1 or port > 65535:
            raise ValueError("Port must be between 1 and 65535.")

        security = (payload.get("security") or "none").strip().lower()
        network = (payload.get("network") or "tcp").strip().lower()
        if proto in ("hysteria2", "tuic"):
            security = "tls"
            network = "udp"
        elif proto == "wireguard":
            security = "noise"
            network = "udp"
        elif proto == "ssh":
            security = "ssh"
            network = "tcp"

        outbound: dict[str, Any]
        if proto == "vless":
            uid = (payload.get("uuid") or "").strip()
            if not uid:
                raise ValueError("VLESS UUID is required.")
            outbound = {"type": "vless", "server": server, "server_port": port, "uuid": uid}
            flow = (payload.get("flow") or "").strip()
            if flow:
                outbound["flow"] = flow
            pkt = (payload.get("packet_encoding") or "").strip()
            if pkt:
                outbound["packet_encoding"] = pkt
        elif proto == "vmess":
            uid = (payload.get("uuid") or "").strip()
            if not uid:
                raise ValueError("VMess UUID is required.")
            outbound = {
                "type": "vmess",
                "server": server,
                "server_port": port,
                "uuid": uid,
                "alter_id": int(payload.get("alter_id") or 0),
                "security": (payload.get("cipher") or "auto").strip(),
            }
            pkt = (payload.get("packet_encoding") or "").strip()
            if pkt:
                outbound["packet_encoding"] = pkt
            if payload.get("global_padding"):
                outbound["global_padding"] = True
            if payload.get("authenticated_length"):
                outbound["authenticated_length"] = True
        elif proto == "trojan":
            pw = (payload.get("password") or payload.get("uuid") or "").strip()
            if not pw:
                raise ValueError("Trojan password is required.")
            outbound = {"type": "trojan", "server": server, "server_port": port, "password": pw}
        elif proto == "shadowsocks":
            method = (payload.get("cipher") or "aes-256-gcm").strip()
            pw = (payload.get("password") or payload.get("uuid") or "").strip()
            outbound = {
                "type": "shadowsocks",
                "server": server,
                "server_port": port,
                "method": method,
                "password": pw,
            }
            plugin = (payload.get("plugin") or "").strip()
            if plugin:
                outbound["plugin"] = plugin
                plugin_opts = (payload.get("plugin_opts") or "").strip()
                if plugin_opts:
                    outbound["plugin_opts"] = plugin_opts
            if payload.get("udp_over_tcp"):
                outbound["udp_over_tcp"] = True
            security = method
            network = "tcp"
        elif proto == "hysteria2":
            pw = (payload.get("password") or payload.get("uuid") or "").strip()
            if not pw:
                raise ValueError("Hysteria2 password is required.")
            outbound = {"type": "hysteria2", "server": server, "server_port": port, "password": pw}
            if payload.get("up_mbps"):
                up_val = int(payload["up_mbps"])
                if up_val > 0:
                    outbound["up_mbps"] = up_val
            if payload.get("down_mbps"):
                down_val = int(payload["down_mbps"])
                if down_val > 0:
                    outbound["down_mbps"] = down_val
            obfs_type = (payload.get("obfs_type") or "").strip()
            if obfs_type and obfs_type.lower() != "none":
                outbound["obfs"] = {
                    "type": obfs_type,
                    "password": (payload.get("obfs_password") or "").strip(),
                }
            srv_ports = (payload.get("server_ports") or "").strip()
            if srv_ports:
                ports_list = [p.strip() for p in srv_ports.split(",") if p.strip()]
                if ports_list:
                    outbound["server_ports"] = ports_list
            hop = (payload.get("hop_interval") or "").strip()
            if hop:
                outbound["hop_interval"] = hop
        elif proto == "tuic":
            uid = (payload.get("uuid") or "").strip()
            if not uid:
                raise ValueError("TUIC UUID is required.")
            outbound = {
                "type": "tuic",
                "server": server,
                "server_port": port,
                "uuid": uid,
                "password": (payload.get("password") or "").strip(),
                "congestion_control": (payload.get("congestion_control") or "bbr").strip(),
                "udp_relay_mode": (payload.get("udp_relay_mode") or "native").strip(),
            }
            if payload.get("zero_rtt_handshake"):
                outbound["zero_rtt_handshake"] = True
            hb = (payload.get("heartbeat") or "").strip()
            if hb:
                outbound["heartbeat"] = hb
        elif proto == "wireguard":
            priv = (payload.get("wg_private_key") or "").strip()
            pub = (payload.get("wg_public_key") or "").strip()
            if not priv or not pub:
                raise ValueError("WireGuard private key and peer public key are required.")
            addr_raw = (payload.get("wg_addresses") or "10.0.0.2/32").strip()
            addresses = [a.strip() for a in addr_raw.split(",") if a.strip()]
            allowed_raw = (payload.get("wg_allowed_ips") or "0.0.0.0/0, ::/0").strip()
            allowed_ips = [a.strip() for a in allowed_raw.split(",") if a.strip()] or ["0.0.0.0/0", "::/0"]
            peer: dict[str, Any] = {
                "address": server,
                "port": port,
                "public_key": pub,
                "allowed_ips": allowed_ips,
            }
            psk = (payload.get("wg_preshared_key") or "").strip()
            if psk:
                peer["pre_shared_key"] = psk
            res_raw = (payload.get("wg_reserved") or "").strip()
            if res_raw:
                parts = [int(x.strip()) for x in res_raw.split(",") if x.strip().isdigit()]
                if len(parts) == 3:
                    peer["reserved"] = parts
            keepalive_raw = payload.get("wg_keepalive")
            if keepalive_raw is None:
                keepalive_raw = payload.get("persistent_keepalive_interval")
            if keepalive_raw not in (None, ""):
                try:
                    ka_int = int(keepalive_raw)
                    if ka_int > 0:
                        peer["persistent_keepalive_interval"] = ka_int
                except (TypeError, ValueError):
                    pass
            outbound = {
                "type": "wireguard",
                "address": addresses,
                "private_key": priv,
                "mtu": int(payload.get("wg_mtu") or 1400),
                "peers": [peer],
            }
            workers_raw = payload.get("wg_workers")
            if workers_raw is None:
                workers_raw = payload.get("workers")
            if workers_raw not in (None, ""):
                try:
                    w_int = int(workers_raw)
                    if w_int > 0:
                        outbound["workers"] = w_int
                except (TypeError, ValueError):
                    pass
            udp_to = str(payload.get("wg_udp_timeout") or payload.get("udp_timeout") or "").strip()
            if udp_to:
                outbound["udp_timeout"] = udp_to
            return outbound, proto, server, port, security, network
        elif proto == "ssh":
            user = (payload.get("ssh_user") or payload.get("uuid") or "").strip()
            pw = payload.get("ssh_password") if payload.get("ssh_password") is not None else (payload.get("password") or "")
            priv_key = (payload.get("ssh_private_key") or "").strip()
            if not user:
                raise ValueError("SSH username is required.")
            if not pw and not priv_key:
                raise ValueError("SSH password or private key is required.")
            outbound = {
                "type": "ssh",
                "server": server,
                "server_port": port,
                "user": user,
            }
            if pw:
                outbound["password"] = str(pw)
            if priv_key:
                outbound["private_key"] = priv_key
                passphrase = payload.get("ssh_private_key_passphrase") or ""
                if passphrase:
                    outbound["private_key_passphrase"] = str(passphrase)
            hk_raw = (payload.get("ssh_host_key") or "").strip()
            if hk_raw:
                hk_list = [x.strip() for x in hk_raw.splitlines() if x.strip()]
                if hk_list:
                    outbound["host_key"] = hk_list
            hka_raw = (payload.get("ssh_host_key_algorithms") or "").strip()
            if hka_raw:
                hka_list = [x.strip() for x in hka_raw.split(",") if x.strip()]
                if hka_list:
                    outbound["host_key_algorithms"] = hka_list
            cver = (payload.get("ssh_client_version") or "").strip()
            if cver:
                outbound["client_version"] = cver

            p_mode = (payload.get("ssh_proxy_mode") or "none").strip().lower()
            if p_mode in ("http", "socks", "payload"):
                raw_p_host = (payload.get("ssh_proxy_host") or "").strip()
                if not raw_p_host:
                    raise ValueError("SSH proxy / tunnel host is required when Proxy Mode is enabled.")
                p_use_tls = bool(payload.get("ssh_proxy_tls", False))
                include_sni = p_mode == "payload" or p_use_tls
                raw_p_sni = str(payload.get("ssh_proxy_sni") or "").strip()
                entries = _parse_ssh_host_entries(raw_p_host, raw_p_sni, include_sni=include_sni)
                if not entries:
                    raise ValueError("SSH proxy / tunnel host is required when Proxy Mode is enabled.")
                default_pport = 1080 if p_mode == "socks" else (443 if p_use_tls else 8080)
                raw_p_port = payload.get("ssh_proxy_port")
                if raw_p_port not in (None, "", 0):
                    p_port = int(raw_p_port)
                else:
                    p_port = int(entries[0].get("port") or default_pport)
                if p_port < 1 or p_port > 65535:
                    raise ValueError("SSH proxy port must be between 1 and 65535.")

                host_daily_mb = _parse_daily_mb(payload.get("ssh_proxy_daily_mb"))
                if "ssh_proxy_strict_quota" in payload and payload.get("ssh_proxy_strict_quota") is not None:
                    raw_sq = payload.get("ssh_proxy_strict_quota")
                    strict_quota = _bool_param(raw_sq) if isinstance(raw_sq, str) else bool(raw_sq)
                    strict_explicit = True
                else:
                    strict_quota = bool(host_daily_mb > 0.0)
                    strict_explicit = False

                p_cfg: dict[str, Any] = {
                    "mode": p_mode,
                    "host": entries[0]["host"],
                    "port": p_port,
                }
                if p_mode == "socks":
                    p_cfg["version"] = (payload.get("ssh_proxy_socks_version") or "5").strip() or "5"
                if p_mode in ("http", "socks"):
                    p_user = (payload.get("ssh_proxy_username") or "").strip()
                    p_pass = payload.get("ssh_proxy_password") or ""
                    if p_user:
                        p_cfg["username"] = p_user
                    if p_pass:
                        p_cfg["password"] = str(p_pass)
                if p_mode == "http":
                    p_path = (payload.get("ssh_proxy_path") or "").strip()
                    if p_path:
                        p_cfg["path"] = p_path
                    p_hdrs = ConfigsModule._parse_headers(payload.get("ssh_proxy_headers"))
                    if p_hdrs:
                        p_cfg["headers"] = p_hdrs
                if p_mode in ("http", "payload") and p_use_tls:
                    p_cfg["tls"] = True
                    p_fp = (payload.get("ssh_proxy_fingerprint") or "").strip()
                    if p_fp:
                        p_cfg["fingerprint"] = p_fp
                    if "ssh_proxy_allow_insecure" in payload:
                        p_cfg["allow_insecure"] = bool(payload.get("ssh_proxy_allow_insecure"))
                if p_mode == "payload":
                    p_cfg["payload"] = str(payload.get("ssh_proxy_payload") or "")

                _apply_ssh_proxy_hosts_and_quota(
                    p_cfg,
                    entries,
                    p_port,
                    include_sni=include_sni,
                    host_daily_mb=host_daily_mb,
                    strict_quota=strict_quota,
                    strict_explicit=strict_explicit,
                )
                outbound["_proxy"] = p_cfg

            security, network = _describe_ssh_security_network(outbound)
        else:
            raise ValueError(f"Unsupported protocol '{proto}'. Use Raw JSON tab.")

        # --- TLS / REALITY ---
        if proto in ("vless", "vmess", "trojan", "hysteria2", "tuic") and security in ("tls", "reality"):
            tls_obj: dict[str, Any] = {"enabled": True}
            sni = (payload.get("sni") or "").strip()
            if sni:
                tls_obj["server_name"] = sni
            elif proto in ("hysteria2", "tuic") or security == "tls":
                tls_obj["server_name"] = server
            if payload.get("disable_sni"):
                tls_obj["disable_sni"] = True
            if security != "reality":
                if payload.get("allow_insecure") is True:
                    tls_obj["insecure"] = True
                elif payload.get("allow_insecure") is False:
                    # Only emit explicit false if SNI differs from server so auto-spoof doesn't override user's choice
                    sni_l = str(tls_obj.get("server_name") or "").lower().strip(".")
                    srv_l = server.lower().strip(".")
                    if sni_l and srv_l and sni_l != srv_l:
                        tls_obj["insecure"] = False
                alpn_raw = (payload.get("alpn") or "").strip()
                if alpn_raw:
                    alpn_list = [a.strip() for a in alpn_raw.split(",") if a.strip()]
                    if alpn_list:
                        tls_obj["alpn"] = alpn_list
            min_v = (payload.get("tls_min_version") or "").strip()
            max_v = (payload.get("tls_max_version") or "").strip()
            if min_v:
                tls_obj["min_version"] = min_v
            if max_v:
                tls_obj["max_version"] = max_v
            fp = (payload.get("fingerprint") if payload.get("fingerprint") is not None else ("edge" if security == "reality" else "")).strip()
            if security == "reality" and not fp:
                fp = "edge"
            if fp:
                tls_obj["utls"] = {"enabled": True, "fingerprint": fp}
            if security == "reality":
                pbk = (payload.get("public_key") or "").strip()
                if not pbk:
                    raise ValueError("REALITY Public Key (pbk) is required when Security is reality.")
                reality: dict[str, Any] = {"enabled": True, "public_key": pbk}
                sid = (payload.get("short_id") or "").strip()
                if sid:
                    reality["short_id"] = sid
                tls_obj["reality"] = reality
            outbound["tls"] = tls_obj

        # --- Transport ---
        if proto in ("vless", "vmess", "trojan"):
            tr_host = (payload.get("ws_host") or "").strip()
            tr_path = (payload.get("path") or "").strip()
            headers = ConfigsModule._parse_headers(payload.get("headers"))
            tr: dict[str, Any] | None = None
            if network == "ws":
                tr = {"type": "ws", "path": tr_path or "/"}
                if tr_host and "Host" not in headers:
                    headers["Host"] = tr_host
                if headers:
                    tr["headers"] = headers
                ed = int(payload.get("max_early_data") or 0)
                if ed > 0:
                    tr["max_early_data"] = ed
                    tr["early_data_header_name"] = (payload.get("early_data_header_name") or "Sec-WebSocket-Protocol").strip()
            elif network == "grpc":
                tr = {"type": "grpc"}
                svc = (payload.get("grpc_service_name") or tr_path or "").strip()
                if svc:
                    tr["service_name"] = svc
                if (payload.get("grpc_idle_timeout") or "").strip():
                    tr["idle_timeout"] = str(payload["grpc_idle_timeout"]).strip()
                if (payload.get("grpc_ping_timeout") or "").strip():
                    tr["ping_timeout"] = str(payload["grpc_ping_timeout"]).strip()
                if payload.get("grpc_permit_without_stream"):
                    tr["permit_without_stream"] = True
            elif network in ("http", "h2"):
                tr = {"type": "http"}
                if tr_host:
                    tr["host"] = [h.strip() for h in tr_host.split(",") if h.strip()]
                if tr_path:
                    tr["path"] = tr_path
                if (payload.get("http_method") or "").strip():
                    tr["method"] = str(payload["http_method"]).strip().upper()
                if headers:
                    tr["headers"] = headers
            elif network == "httpupgrade":
                tr = {"type": "httpupgrade", "path": tr_path or "/"}
                if tr_host:
                    tr["host"] = tr_host
                if headers:
                    tr["headers"] = headers
            elif network == "quic":
                tr = {"type": "quic"}
            if tr:
                outbound["transport"] = tr

        # --- Multiplex (Mux) ---
        if proto in ("vless", "vmess", "trojan", "shadowsocks") and payload.get("mux_enabled"):
            mux: dict[str, Any] = {
                "enabled": True,
                "protocol": (payload.get("mux_protocol") or "h2mux").strip(),
            }
            max_streams = int(payload.get("mux_max_streams") or 0)
            if max_streams > 0:
                mux["max_streams"] = max_streams
            else:
                max_conns = int(payload.get("mux_max_connections") or 4)
                min_streams = int(payload.get("mux_min_streams") or 4)
                if max_conns > 0:
                    mux["max_connections"] = max_conns
                if min_streams > 0:
                    mux["min_streams"] = min_streams
            if payload.get("mux_padding"):
                mux["padding"] = True
            b_up = int(payload.get("mux_brutal_up_mbps") or 0)
            b_down = int(payload.get("mux_brutal_down_mbps") or 0)
            if b_up > 0 and b_down > 0:
                mux["brutal"] = {"enabled": True, "up_mbps": b_up, "down_mbps": b_down}
            outbound["multiplex"] = mux

        # --- Advanced Dialer ---
        if payload.get("tcp_fast_open"):
            outbound["tcp_fast_open"] = True
        if payload.get("tcp_multi_path"):
            outbound["tcp_multi_path"] = True
        dial_net = (payload.get("dial_network") or "").strip().lower()
        if dial_net in ("tcp", "udp"):
            outbound["network"] = dial_net

        return outbound, proto, server, port, security, network

    @staticmethod
    def _extract_payload_detour(payload: dict[str, Any]) -> tuple[bool, str]:
        """Return (explicitly_specified, detour_profile_id) from a manual-save payload."""
        for key in ("detour_profile_id", "chain_detour_profile_id"):
            if key in payload:
                return True, str(payload.get(key) or "").strip()
        if "_chain" in payload:
            ch = payload.get("_chain")
            if isinstance(ch, dict):
                return True, str(ch.get("detour_profile_id") or "").strip()
            return True, ""
        ob_in = payload.get("outbound")
        if isinstance(ob_in, dict) and "_chain" in ob_in:
            ch = ob_in.get("_chain")
            if isinstance(ch, dict):
                return True, str(ch.get("detour_profile_id") or "").strip()
            return True, ""
        return False, ""

    def save_manual_profile(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Create or update a profile from either raw JSON or structured v2rayN-style GUI fields."""
        data = self.store.load()
        profile_id = payload.get("id")
        existing_prof = (
            next((p for p in data["profiles"] if p.get("id") == profile_id), None)
            if profile_id
            else None
        )
        existing_ob = (
            existing_prof.get("outbound")
            if isinstance(existing_prof, dict) and isinstance(existing_prof.get("outbound"), dict)
            else {}
        )
        is_raw_json = bool(payload.get("raw_json"))

        if is_raw_json:
            try:
                outbound = json.loads(payload["raw_json"])
            except json.JSONDecodeError as exc:
                return {"ok": False, "error": f"Invalid outbound JSON: {exc}"}
            if not isinstance(outbound, dict) or not outbound.get("type"):
                return {"ok": False, "error": "Outbound JSON must be an object with a 'type' field."}
            proto = outbound["type"]
            server = str(outbound.get("server") or "")
            port = int(outbound.get("server_port") or 0)
            if proto == "wireguard" and outbound.get("peers"):
                server = str(outbound["peers"][0].get("address") or "")
                port = int(outbound["peers"][0].get("port") or 51820)
            if proto == "ssh":
                security, network = _describe_ssh_security_network(outbound)
            else:
                tls = outbound.get("tls") or {}
                security = "reality" if (tls.get("reality") or {}).get("enabled") else ("tls" if tls.get("enabled") else (outbound.get("method") if proto == "shadowsocks" else ("noise" if proto == "wireguard" else "none")))
                network = (outbound.get("transport") or {}).get("type") or ("udp" if proto in ("hysteria2", "tuic", "wireguard") else "tcp")
            name = (payload.get("name") or outbound.get("tag") or f"{proto.upper()} {server}:{port}").strip()
        else:
            try:
                outbound, proto, server, port, security, network = self._build_manual_outbound(payload)
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}
            name = (payload.get("name") or f"{proto.upper()} {server}:{port}").strip()

        # Preserve or apply `_warp` and WireGuard low-latency tuning fields across structured edits
        if not is_raw_json:
            if "_warp" in payload:
                if bool(payload["_warp"]):
                    outbound["_warp"] = True
            elif "is_warp" in payload:
                if bool(payload["is_warp"]):
                    outbound["_warp"] = True
            elif proto == "wireguard" and existing_ob.get("_warp"):
                outbound["_warp"] = True

            if proto == "wireguard" and existing_ob.get("type") == "wireguard":
                if "workers" not in outbound and existing_ob.get("workers"):
                    outbound["workers"] = existing_ob["workers"]
                if "udp_timeout" not in outbound and existing_ob.get("udp_timeout"):
                    outbound["udp_timeout"] = existing_ob["udp_timeout"]
                ex_peers = existing_ob.get("peers") or []
                new_peers = outbound.get("peers") or []
                if (
                    ex_peers
                    and new_peers
                    and isinstance(ex_peers[0], dict)
                    and isinstance(new_peers[0], dict)
                    and "persistent_keepalive_interval" not in new_peers[0]
                    and ex_peers[0].get("persistent_keepalive_interval")
                ):
                    new_peers[0]["persistent_keepalive_interval"] = ex_peers[0]["persistent_keepalive_interval"]

        # Apply or preserve `_chain` metadata cleanly
        detour_specified, detour_id = self._extract_payload_detour(payload)
        if detour_specified:
            if detour_id and (not profile_id or detour_id != str(profile_id)):
                outbound["_chain"] = {"detour_profile_id": detour_id}
            else:
                outbound.pop("_chain", None)
        elif is_raw_json:
            if isinstance(outbound.get("_chain"), dict):
                raw_det = str(outbound["_chain"].get("detour_profile_id") or "").strip()
                if raw_det and (not profile_id or raw_det != str(profile_id)):
                    outbound["_chain"] = {"detour_profile_id": raw_det}
                else:
                    outbound.pop("_chain", None)
            elif "_chain" in outbound:
                outbound.pop("_chain", None)
        elif isinstance(existing_ob.get("_chain"), dict):
            ex_det = str(existing_ob["_chain"].get("detour_profile_id") or "").strip()
            if ex_det and (not profile_id or ex_det != str(profile_id)):
                outbound["_chain"] = {"detour_profile_id": ex_det}

        now = int(time.time())
        if profile_id:
            for p in data["profiles"]:
                if p["id"] == profile_id:
                    p.update(
                        {
                            "name": name,
                            "protocol": proto,
                            "server": server,
                            "port": port,
                            "security": security,
                            "network": network,
                            "outbound": outbound,
                        }
                    )
                    self.store.save(data)
                    enriched_data = self.list_profiles()
                    saved_p = next((x for x in enriched_data["profiles"] if x["id"] == profile_id), self._enrich_profile_summary(dict(p)))
                    return {"ok": True, "profile": saved_p, "data": enriched_data}
            return {"ok": False, "error": "Profile not found."}

        new_id = uuid.uuid4().hex[:12]
        new_prof = {
            "id": new_id,
            "name": name,
            "protocol": proto,
            "server": server,
            "port": port,
            "security": security,
            "network": network,
            "raw_uri": "",
            "outbound": outbound,
            "subscription_id": None,
            "latency_ms": None,
            "created_at": now,
        }
        data["profiles"].append(new_prof)
        if not data.get("selected_id"):
            data["selected_id"] = new_id
        self.store.save(data)
        enriched_data = self.list_profiles()
        saved_p = next((x for x in enriched_data["profiles"] if x["id"] == new_id), self._enrich_profile_summary(dict(new_prof)))
        return {"ok": True, "profile": saved_p, "data": enriched_data}

    def generate_warp_profile(
        self,
        name: str = "",
        detour_profile_id: str = "",
        port: int = 2408,
        endpoint_ip: str = "",
    ) -> dict[str, Any]:
        """Register a fresh free Cloudflare WARP WireGuard profile and save it."""
        try:
            port_int = int(port or 2408)
        except (TypeError, ValueError):
            return {"ok": False, "error": "WARP UDP port must be a valid integer."}
        if port_int < 1 or port_int > 65535:
            return {"ok": False, "error": "WARP UDP port must be between 1 and 65535."}

        ep_override = str(endpoint_ip or "").strip()
        if ep_override and not _warp_gen._extract_ipv4_host(ep_override, fallback=""):
            return {"ok": False, "error": "WARP endpoint IP must be a valid IPv4 address."}

        detour = ""
        reg_fn = (
            register_warp_account
            if register_warp_account is not _ORIG_REGISTER_WARP_ACCOUNT
            else _warp_gen.register_warp_account
        )
        try:
            warp_data = reg_fn()
            outbound = build_warp_outbound(
                warp_data,
                detour_profile_id=detour,
                port=port_int,
                mtu=1280,
                endpoint_override=ep_override,
            )
        except Exception as exc:
            self.ctx.emit_log("ERROR", f"Cloudflare WARP generation failed: {exc}")
            return {"ok": False, "error": f"Cloudflare WARP registration failed: {exc}"}

        data = self.store.load()
        clean_name = str(name or "").strip()
        if not clean_name:
            if detour == "__active__":
                clean_name = "Cloudflare WARP (Chained)"
            elif detour:
                hop = next((p for p in data.get("profiles", []) if p.get("id") == detour), None)
                clean_name = f"Cloudflare WARP (via {hop['name']})" if hop and hop.get("name") else "Cloudflare WARP (Chained)"
            else:
                clean_name = "Cloudflare WARP (Direct)"

        peers = outbound.get("peers") or []
        ep_host = (
            str(peers[0].get("address") or DEFAULT_WARP_ENDPOINT)
            if peers and isinstance(peers[0], dict)
            else DEFAULT_WARP_ENDPOINT
        )
        new_id = uuid.uuid4().hex[:12]
        new_prof = {
            "id": new_id,
            "name": clean_name,
            "protocol": "wireguard",
            "server": ep_host,
            "port": port_int,
            "security": "noise",
            "network": "udp",
            "raw_uri": "",
            "outbound": outbound,
            "subscription_id": None,
            "latency_ms": None,
            "created_at": int(time.time()),
        }
        data["profiles"].append(new_prof)
        if not data.get("selected_id"):
            data["selected_id"] = new_id
        self.store.save(data)

        self.ctx.emit_log(
            "SYSTEM",
            f"Generated Cloudflare WARP profile '{clean_name}' ({ep_host}:{port_int}, detour={detour or 'direct'}).",
        )
        profiles_data = self.list_profiles()
        saved_prof = next(
            (p for p in profiles_data["profiles"] if p["id"] == new_id),
            self._enrich_profile_summary(dict(new_prof)),
        )
        return {
            "ok": True,
            "profile": saved_prof,
            "profiles_data": profiles_data,
            "data": profiles_data,
        }

    def optimize_warp_profile(
        self,
        profile_id: str = "",
        primary_profile_id: str = "",
    ) -> dict[str, Any]:
        """Probe clean WARP endpoints through the active primary proxy and update the WARP profile."""
        data = self.store.load()
        profiles = data.get("profiles", [])
        settings = self.ctx.settings_store.load()
        engine = dict(settings.get("engine") or {})

        # 1. Resolve target WARP profile
        wanted_warp_id = str(profile_id or "").strip() or str(engine.get("warp_profile_id") or "").strip()
        warp_prof = next((p for p in profiles if p.get("id") == wanted_warp_id), None) if wanted_warp_id else None
        if warp_prof is None:
            warp_prof = next((p for p in profiles if is_warp_profile(p)), None)
        if warp_prof is None:
            return {
                "ok": False,
                "error": "No Cloudflare WARP profile found. Generate a WARP profile first.",
            }

        # 2. Resolve primary (outer) proxy profile
        wanted_primary_id = str(primary_profile_id or "").strip()
        primary_prof = next((p for p in profiles if p.get("id") == wanted_primary_id), None) if wanted_primary_id else None
        if primary_prof is None:
            sel_id = str(data.get("selected_id") or "").strip()
            sel_prof = next((p for p in profiles if p.get("id") == sel_id), None) if sel_id else None
            if sel_prof is not None and sel_prof.get("id") != warp_prof.get("id"):
                primary_prof = sel_prof
        if primary_prof is None:
            ob = warp_prof.get("outbound") or {}
            chain_detour = str((ob.get("_chain") or {}).get("detour_profile_id") or "").strip()
            if chain_detour and chain_detour != "__active__":
                primary_prof = next(
                    (p for p in profiles if p.get("id") == chain_detour and p.get("id") != warp_prof.get("id")),
                    None,
                )
        if primary_prof is None:
            primary_prof = next(
                (p for p in profiles if p.get("id") != warp_prof.get("id") and not is_warp_profile(p)),
                None,
            )
        if primary_prof is None:
            return {
                "ok": False,
                "error": "No primary proxy profile found to chain WARP through.",
            }

        # 3. Locate sing-box binary
        runner = self.ctx.runner
        core_bin = runner.find_core_binary() if runner and hasattr(runner, "find_core_binary") else None
        if core_bin is None:
            for cand in (
                self.ctx.data_dir / "bin" / "sing-box.exe",
                self.ctx.base_dir / "bin" / "sing-box.exe",
                self.ctx.base_dir / "sing-box.exe",
            ):
                if cand.exists() and cand.is_file():
                    core_bin = cand
                    break
        if core_bin is None:
            return {"ok": False, "error": "sing-box.exe binary not found."}

        opt_fn = (
            optimize_warp_endpoints
            if optimize_warp_endpoints is not _ORIG_OPTIMIZE_WARP_ENDPOINTS
            else _warp_gen.optimize_warp_endpoints
        )
        warp_port = int(warp_prof.get("port") or 2408)
        try:
            opt_res = opt_fn(
                core_bin,
                primary_prof,
                warp_prof,
                engine,
                port=warp_port,
            )
        except Exception as exc:
            self.ctx.emit_log("ERROR", f"WARP endpoint optimization failed: {exc}")
            return {"ok": False, "error": f"WARP endpoint optimization failed: {exc}"}

        if not opt_res.get("ok") or not opt_res.get("best"):
            return {
                "ok": False,
                "error": opt_res.get("error") or "All WARP endpoint probes failed.",
                "best": opt_res.get("best"),
                "candidates": opt_res.get("candidates") or [],
            }

        best = opt_res["best"]
        best_ip = str(best.get("endpoint_ip") or "").strip()
        if best_ip:
            warp_prof["server"] = best_ip
            ob = warp_prof.get("outbound")
            if isinstance(ob, dict):
                peers = ob.get("peers")
                if isinstance(peers, list) and peers and isinstance(peers[0], dict):
                    peers[0]["address"] = best_ip
            ping_ms = best.get("ping_ms")
            if isinstance(ping_ms, (int, float)) and ping_ms > 0:
                warp_prof["latency_ms"] = int(ping_ms)
            self.store.save(data)

        self.ctx.emit_log(
            "SYSTEM",
            f"Optimized WARP '{warp_prof.get('name')}' -> {best_ip or warp_prof.get('server')} "
            f"({best.get('summary') or best.get('colo') or 'ok'}).",
        )
        profiles_data = self.list_profiles()
        saved_prof = next(
            (p for p in profiles_data["profiles"] if p["id"] == warp_prof["id"]),
            self._enrich_profile_summary(dict(warp_prof)),
        )
        return {
            "ok": True,
            "best": best,
            "candidates": opt_res.get("candidates") or [],
            "profile": saved_prof,
            "profiles_data": profiles_data,
            "data": profiles_data,
            "reconnect_required": bool(runner and runner.is_running),
        }

    def generate_masque_profile(
        self,
        name: str = "Cloudflare WARP MASQUE (Direct)",
        select: bool = True,
    ) -> dict[str, Any]:
        """Register (if needed) and create a 1-click Cloudflare WARP MASQUE (usque.exe) profile."""
        from core.masque_relay import (
            MASQUE_DEFAULT_ENDPOINT_V4,
            ensure_masque_config,
            find_usque_binary,
        )

        prof_id = uuid.uuid4().hex[:12]
        cfg_path = self.ctx.data_dir / f"masque_{prof_id}.json"
        ep_v4 = MASQUE_DEFAULT_ENDPOINT_V4
        usque_bin = find_usque_binary(self.ctx.base_dir, self.ctx.data_dir)
        if usque_bin is not None:
            try:
                reg_cfg = ensure_masque_config(
                    usque_bin,
                    cfg_path,
                    log_callback=lambda msg: self.ctx.emit_log("SYSTEM", msg),
                )
                ep_v4 = str(reg_cfg.get("endpoint_v4") or ep_v4).strip() or ep_v4
            except Exception as exc:
                self.ctx.emit_log("ERROR", f"WARP MASQUE registration failed: {exc}")
                return {"ok": False, "error": f"WARP MASQUE registration failed: {exc}"}

        clean_name = (name or "Cloudflare WARP MASQUE (Direct)").strip()
        profile: dict[str, Any] = {
            "id": prof_id,
            "name": clean_name,
            "protocol": "masque",
            "server": ep_v4,
            "port": 443,
            "security": "masque",
            "network": "quic",
            "raw_uri": "",
            "outbound": {
                "type": "socks",
                "server": "127.0.0.1",
                "server_port": 10808,
                "version": "5",
                "_warp": True,
                "_warp_masque": {
                    "enabled": True,
                    "config_path": str(cfg_path),
                    "endpoint_v4": ep_v4,
                    "connect_port": 443,
                },
            },
            "subscription_id": None,
            "latency_ms": None,
            "created_at": int(time.time()),
        }
        data = self.store.load()
        data.setdefault("profiles", []).append(profile)
        if select or not data.get("selected_id"):
            data["selected_id"] = prof_id
        self.store.save(data)
        self.ctx.emit_log("SYSTEM", f"Created Cloudflare WARP MASQUE profile '{clean_name}' ({ep_v4}:443).")
        profiles_data = self.list_profiles()
        return {
            "ok": True,
            "profile": profile,
            "profiles_data": profiles_data,
            "data": profiles_data,
        }

    def check_chain_health(self) -> dict[str, Any]:
        """Run a fast live health & GeoIP cleanliness probe through the active VPN mixed proxy."""
        runner = self.ctx.runner
        if not runner or not runner.is_running:
            return {
                "ok": False,
                "error": "Connect to a VPN profile first (or use Optimize WARP Endpoint).",
            }
        status = runner.get_status()
        mixed_port = int((status.get("runtime") or {}).get("mixed_port") or 0)
        if mixed_port <= 0:
            settings = self.ctx.settings_store.load()
            mixed_port = int((settings.get("engine") or {}).get("mixed_port") or 12081)
        if mixed_port <= 0:
            return {
                "ok": False,
                "error": "Active tunnel has no local mixed proxy port available.",
            }

        health_fn = (
            check_chain_health_via_proxy
            if check_chain_health_via_proxy is not _ORIG_CHECK_CHAIN_HEALTH
            else _warp_gen.check_chain_health_via_proxy
        )
        res = health_fn(mixed_port)
        self.ctx.emit_log(
            "SYSTEM",
            f"Chain health check: {res.get('summary') or res.get('error') or 'completed'}",
        )
        return res

    def delete_profile(self, profile_id: str) -> dict[str, Any]:
        data = self.store.load()
        before = len(data["profiles"])
        data["profiles"] = [p for p in data["profiles"] if p.get("id") != profile_id]
        if len(data["profiles"]) == before:
            return {"ok": False, "error": "Profile not found."}
        if data.get("selected_id") == profile_id:
            data["selected_id"] = data["profiles"][0]["id"] if data["profiles"] else None
        self.store.save(data)
        try:
            settings = self.ctx.settings_store.load()
            if (settings.get("engine") or {}).get("warp_profile_id") == profile_id:
                self.ctx.settings_store.update({"engine": {"warp_profile_id": ""}})
        except Exception:
            pass
        return {"ok": True, "data": self.list_profiles()}

    def add_subscription(self, name: str, url: str) -> dict[str, Any]:
        url = (url or "").strip()
        if not url.startswith(("http://", "https://")):
            return {"ok": False, "error": "Subscription URL must start with http:// or https://"}
        sub_id = uuid.uuid4().hex[:10]
        data = self.store.load()
        sub = {
            "id": sub_id,
            "name": (name or url).strip(),
            "url": url,
            "updated_at": None,
            "count": 0,
        }
        data["subscriptions"].append(sub)
        self.store.save(data)
        return self.refresh_subscription(sub_id)

    def refresh_subscription(self, sub_id: str) -> dict[str, Any]:
        data = self.store.load()
        sub = next((s for s in data["subscriptions"] if s["id"] == sub_id), None)
        if not sub:
            return {"ok": False, "error": "Subscription not found."}
        try:
            req = urllib.request.Request(
                sub["url"],
                headers={"User-Agent": "ModBoxVPN/1.0 sing-box"},
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                body = resp.read().decode("utf-8", errors="replace")
        except Exception as exc:
            return {"ok": False, "error": f"Failed to fetch subscription: {exc}"}

        parsed, errors = parse_import_text(body)
        if not parsed:
            return {"ok": False, "error": f"No valid nodes in subscription ({'; '.join(errors[:2])})"}

        # Replace only nodes from this subscription
        data["profiles"] = [p for p in data["profiles"] if p.get("subscription_id") != sub_id]
        now = int(time.time())
        for item in parsed:
            data["profiles"].append(
                {
                    "id": uuid.uuid4().hex[:12],
                    "name": item["name"],
                    "protocol": item["protocol"],
                    "server": item["server"],
                    "port": item["port"],
                    "security": item.get("security", "none"),
                    "network": item.get("network", "tcp"),
                    "raw_uri": item.get("raw_uri", ""),
                    "outbound": item["outbound"],
                    "subscription_id": sub_id,
                    "latency_ms": None,
                    "created_at": now,
                }
            )
        sub["updated_at"] = now
        sub["count"] = len(parsed)
        if not data.get("selected_id") or not any(p["id"] == data["selected_id"] for p in data["profiles"]):
            data["selected_id"] = data["profiles"][0]["id"] if data["profiles"] else None
        self.store.save(data)
        self.ctx.emit_log("SYSTEM", f"Subscription '{sub['name']}' synced: {len(parsed)} node(s).")
        return {"ok": True, "added": len(parsed), "errors": errors, "data": self.list_profiles()}

    def delete_subscription(self, sub_id: str, remove_profiles: bool = True) -> dict[str, Any]:
        data = self.store.load()
        data["subscriptions"] = [s for s in data["subscriptions"] if s.get("id") != sub_id]
        if remove_profiles:
            data["profiles"] = [p for p in data["profiles"] if p.get("subscription_id") != sub_id]
        if data.get("selected_id") and not any(p["id"] == data["selected_id"] for p in data["profiles"]):
            data["selected_id"] = data["profiles"][0]["id"] if data["profiles"] else None
        self.store.save(data)
        return {"ok": True, "data": self.list_profiles()}

    @staticmethod
    def _ping_target(prof: dict[str, Any]) -> tuple[str, int]:
        ob = prof.get("outbound") or {}
        if isinstance(ob, dict) and str(ob.get("type") or "").lower() == "ssh":
            p_cfg = ob.get("_proxy")
            if isinstance(p_cfg, dict) and str(p_cfg.get("mode") or "none").lower() != "none":
                ph = str(p_cfg.get("host") or "").strip()
                pp = int(p_cfg.get("port") or 0)
                if ph and pp:
                    return ph, pp
        return str(prof.get("server") or ""), int(prof.get("port") or 0)

    def ping_profile(self, profile_id: str) -> dict[str, Any]:
        data = self.store.load()
        prof = next((p for p in data["profiles"] if p["id"] == profile_id), None)
        if not prof:
            return {"ok": False, "error": "Profile not found."}
        host, port = self._ping_target(prof)
        ms = tcp_ping(host, port)
        prof["latency_ms"] = ms if ms is not None else -1
        self.store.save(data)
        return {"ok": True, "id": profile_id, "latency_ms": prof["latency_ms"]}

    def ping_all_profiles(self) -> dict[str, Any]:
        data = self.store.load()
        profiles = data.get("profiles", [])

        def _probe(p: dict[str, Any]) -> tuple[str, int]:
            host, port = self._ping_target(p)
            ms = tcp_ping(host, port)
            return p["id"], (ms if ms is not None else -1)

        results: dict[str, int] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            for pid, ms in pool.map(_probe, profiles):
                results[pid] = ms

        for p in profiles:
            if p["id"] in results:
                p["latency_ms"] = results[p["id"]]
        self.store.save(data)
        return {"ok": True, "results": results, "data": self.list_profiles()}

    def export_profile_uri(self, profile_id: str | None = None) -> dict[str, Any]:
        prof = self.get_profile(profile_id)
        if not prof:
            return {"ok": False, "error": "Profile not found."}
        uri = export_profile_uri(prof)
        if not uri:
            return {"ok": False, "error": "No share URI available for this profile."}
        return {
            "ok": True,
            "uri": uri,
            "id": prof.get("id"),
            "name": prof.get("name"),
        }

    def get_api(self) -> dict[str, Any]:
        return {
            "configs_list": self.list_profiles,
            "configs_select": self.select_profile,
            "configs_import_text": self.import_text,
            "configs_import_wg_conf": self.import_wireguard_conf,
            "configs_save_manual": self.save_manual_profile,
            "configs_export_uri": self.export_profile_uri,
            "configs_generate_warp": self.generate_warp_profile,
            "configs_generate_masque": self.generate_masque_profile,
            "configs_optimize_warp": self.optimize_warp_profile,
            "configs_check_chain_health": self.check_chain_health,
            "configs_delete": self.delete_profile,
            "configs_add_subscription": self.add_subscription,
            "configs_refresh_subscription": self.refresh_subscription,
            "configs_delete_subscription": self.delete_subscription,
            "configs_ping": self.ping_profile,
            "configs_ping_all": self.ping_all_profiles,
        }
