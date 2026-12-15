"""Pure-Python Cloudflare WARP WireGuard keygen, registration, and outbound builder.

Zero external dependencies: implements RFC 7748 X25519 scalar multiplication directly
using Python's arbitrary-precision integers so it works cleanly in any stdlib environment
and PyInstaller bundle.
"""

from __future__ import annotations

import base64
import copy
from datetime import datetime, timezone
import gzip
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import time
from typing import Any
import urllib.error
import urllib.request
import zlib


_X25519_P = (1 << 255) - 19
_X25519_A24 = 121665
_X25519_BASEPOINT = bytes([9] + [0] * 31)

WARP_API_VERSIONS: tuple[str, ...] = ("v0a2158", "v0a4005", "v0a2483")
WARP_UDP_PORTS: tuple[int, ...] = (2408, 500, 1701, 4500)
DEFAULT_WARP_ENDPOINT = "188.114.97.3"
CLEAN_WARP_ENDPOINTS: tuple[str, ...] = (
    "188.114.97.3",
    "188.114.99.3",
    "188.114.96.3",
    "188.114.98.3",
    "162.159.192.1",
    "162.159.193.10",
)
RESTRICTED_GOOGLE_REGIONS: frozenset[str] = frozenset(
    {"RU", "BY", "CN", "IR", "KP", "SY", "CU", "HK"}
)
# Google Gemini Task mode ("Let's clear your plate") launch countries
GEMINI_TASK_SUPPORTED_REGIONS: frozenset[str] = frozenset({"US", "CA", "JP", "KR", "AU", "IN"})
# Google Gemini Task mode ("Let's clear your plate") is excluded in EEA, UK, and Switzerland
GEMINI_TASK_EXCLUDED_REGIONS: frozenset[str] = frozenset(
    {
        "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR",
        "HU", "IS", "IE", "IT", "LV", "LI", "LT", "LU", "MT", "NL", "NO", "PL",
        "PT", "RO", "SK", "SI", "ES", "SE", "CH", "GB",
    }
)
DEFAULT_WARP_PORT = 2408
DEFAULT_WARP_MTU = 1280
DEFAULT_WARP_PUBLIC_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

_BROWSER_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

_WARP_HEADERS: dict[str, str] = {
    "Content-Type": "application/json; charset=UTF-8",
    "User-Agent": "okhttp/3.12.1",
    "CF-Client-Version": "a-6.11-2223",
}


def _clamp_scalar(scalar_bytes: bytes) -> bytes:
    """Apply RFC 7748 X25519 scalar clamping to a 32-byte key."""
    if len(scalar_bytes) != 32:
        raise ValueError("X25519 key must be exactly 32 bytes.")
    buf = bytearray(scalar_bytes)
    buf[0] &= 248
    buf[31] &= 127
    buf[31] |= 64
    return bytes(buf)


def x25519(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
    """Compute RFC 7748 X25519(k, u) scalar multiplication over Curve25519."""
    if len(scalar_bytes) != 32 or len(u_bytes) != 32:
        raise ValueError("X25519 inputs must be exactly 32 bytes.")

    k = int.from_bytes(_clamp_scalar(scalar_bytes), "little")
    u_buf = bytearray(u_bytes)
    u_buf[31] &= 127
    u = int.from_bytes(u_buf, "little") % _X25519_P

    p = _X25519_P
    a24 = _X25519_A24

    x_1 = u
    x_2 = 1
    z_2 = 0
    x_3 = u
    z_3 = 1
    swap = 0

    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t

        a = (x_2 + z_2) % p
        aa = (a * a) % p
        b = (x_2 - z_2) % p
        bb = (b * b) % p
        e = (aa - bb) % p
        c = (x_3 + z_3) % p
        d = (x_3 - z_3) % p
        da = (d * a) % p
        cb = (c * b) % p

        x_3 = pow(da + cb, 2, p)
        z_3 = (x_1 * pow(da - cb, 2, p)) % p
        x_2 = (aa * bb) % p
        z_2 = (e * (aa + a24 * e)) % p

    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2

    result = (x_2 * pow(z_2, p - 2, p)) % p
    return result.to_bytes(32, "little")


def x25519_public_key(private_key_bytes: bytes) -> bytes:
    """Derive the 32-byte X25519 public key from a 32-byte private key."""
    return x25519(private_key_bytes, _X25519_BASEPOINT)


def generate_wg_keypair() -> tuple[str, str]:
    """Generate a WireGuard (private_key_b64, public_key_b64) Curve25519 keypair."""
    priv_bytes = _clamp_scalar(secrets.token_bytes(32))
    pub_bytes = x25519_public_key(priv_bytes)
    return (
        base64.b64encode(priv_bytes).decode("ascii"),
        base64.b64encode(pub_bytes).decode("ascii"),
    )


def _b64_decode_padded(text: str) -> bytes:
    cleaned = (text or "").strip().replace("-", "+").replace("_", "/")
    pad = (-len(cleaned)) % 4
    return base64.b64decode(cleaned + ("=" * pad))


def _extract_ipv4_host(raw: str, fallback: str = DEFAULT_WARP_ENDPOINT) -> str:
    """Strip optional :port suffix from an endpoint v4 string and validate literal IPv4."""
    text = (raw or "").strip()
    if ":" in text:
        text = text.split(":", 1)[0].strip()
    try:
        ip = ipaddress.IPv4Address(text)
        return str(ip)
    except ValueError:
        return fallback


def _http_json_request(
    url: str,
    *,
    method: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    timeout: float,
) -> dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        if (resp.headers.get("Content-Encoding") or "").lower() == "gzip":
            raw = gzip.decompress(raw)
        data = json.loads(raw.decode("utf-8", errors="replace"))
        if not isinstance(data, dict):
            raise ValueError("Cloudflare WARP API returned a non-object JSON payload.")
        return data


def _extract_reserved_bytes(client_id: str) -> list[int]:
    if not client_id:
        return []
    try:
        raw = _b64_decode_padded(client_id)
        if len(raw) >= 3:
            return [int(raw[0]), int(raw[1]), int(raw[2])]
    except Exception:
        pass
    return []


def register_warp_account(timeout: float = 12.0) -> dict[str, Any]:
    """Register a fresh free Cloudflare WARP account and activate warp_enabled=True.

    Returns a dictionary containing:
      private_key, public_key, v4, v6, endpoint_v4, reserved, account_id, client_id, warp_enabled
    """
    priv_b64, pub_b64 = generate_wg_keypair()
    now = datetime.now(timezone.utc)
    tos = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"

    reg_payload = {
        "key": pub_b64,
        "install_id": "",
        "fcm_token": "",
        "tos": tos,
        "model": "PC",
        "serial_number": "",
        "locale": "en_US",
    }

    last_error: Exception | None = None
    for ver in WARP_API_VERSIONS:
        base_url = f"https://api.cloudflareclient.com/{ver}/reg"
        try:
            reg_resp = _http_json_request(
                base_url,
                method="POST",
                payload=reg_payload,
                headers=dict(_WARP_HEADERS),
                timeout=timeout,
            )
            account_id = str(reg_resp.get("id") or "").strip()
            token = str(reg_resp.get("token") or "").strip()
            if not account_id or not token:
                raise ValueError(f"Cloudflare WARP ({ver}) registration missing id/token.")

            patch_headers = dict(_WARP_HEADERS)
            patch_headers["Authorization"] = f"Bearer {token}"
            patch_resp = _http_json_request(
                f"{base_url}/{account_id}",
                method="PATCH",
                payload={"warp_enabled": True},
                headers=patch_headers,
                timeout=timeout,
            )

            cfg = patch_resp.get("config") or reg_resp.get("config") or {}
            iface = cfg.get("interface") or {}
            addrs = iface.get("addresses") or {}
            v4 = str(addrs.get("v4") or "").split("/", 1)[0].strip()
            v6 = str(addrs.get("v6") or "").split("/", 1)[0].strip()
            if not v4:
                raise ValueError(f"Cloudflare WARP ({ver}) response missing interface IPv4 address.")

            peers = cfg.get("peers") or []
            peer = peers[0] if peers and isinstance(peers[0], dict) else {}
            peer_pub = str(peer.get("public_key") or DEFAULT_WARP_PUBLIC_KEY).strip()
            ep_obj = peer.get("endpoint") or {}
            ep_v4 = _extract_ipv4_host(str(ep_obj.get("v4") or ""), fallback=DEFAULT_WARP_ENDPOINT)

            client_id = str(cfg.get("client_id") or "").strip()
            reserved = _extract_reserved_bytes(client_id)

            return {
                "private_key": priv_b64,
                "public_key": peer_pub,
                "v4": v4,
                "v6": v6,
                "endpoint_v4": ep_v4,
                "reserved": reserved,
                "account_id": account_id,
                "client_id": client_id,
                "warp_enabled": bool(patch_resp.get("warp_enabled", True)),
                "api_version": ver,
            }
        except Exception as exc:
            last_error = exc
            continue

    raise RuntimeError(f"All Cloudflare WARP registration endpoints failed: {last_error}")


def build_warp_outbound(
    warp_data: dict[str, Any],
    *,
    detour_profile_id: str = "__active__",
    port: int = DEFAULT_WARP_PORT,
    mtu: int = DEFAULT_WARP_MTU,
    endpoint_override: str = "",
    prefer_clean_endpoint: bool = True,
) -> dict[str, Any]:
    """Build a low-latency sing-box 1.14 WireGuard endpoint outbound for Cloudflare WARP."""
    priv_key = str(warp_data.get("private_key") or "").strip()
    pub_key = str(warp_data.get("public_key") or DEFAULT_WARP_PUBLIC_KEY).strip()
    if not priv_key or not pub_key:
        raise ValueError("WARP data missing private_key or public_key.")

    v4 = str(warp_data.get("v4") or "").strip()
    v6 = str(warp_data.get("v6") or "").strip()
    if not v4:
        raise ValueError("WARP data missing interface IPv4 address.")

    addresses: list[str] = [v4 if "/" in v4 else f"{v4}/32"]
    if v6:
        addresses.append(v6 if "/" in v6 else f"{v6}/128")

    port_int = int(port or DEFAULT_WARP_PORT)
    if port_int < 1 or port_int > 65535:
        raise ValueError("WARP port must be between 1 and 65535.")

    mtu_int = max(576, min(int(mtu or DEFAULT_WARP_MTU), 1500))
    override_ip = _extract_ipv4_host(str(endpoint_override or ""), fallback="")
    if override_ip:
        ep_v4 = override_ip
    else:
        ep_v4 = _extract_ipv4_host(
            str(warp_data.get("endpoint_v4") or ""), fallback=DEFAULT_WARP_ENDPOINT
        )
        if prefer_clean_endpoint and ep_v4.startswith("162.159.192."):
            ep_v4 = DEFAULT_WARP_ENDPOINT

    peer: dict[str, Any] = {
        "address": ep_v4,
        "port": port_int,
        "public_key": pub_key,
        "allowed_ips": ["0.0.0.0/0", "::/0"],
        "persistent_keepalive_interval": 25,
    }
    reserved = warp_data.get("reserved")
    if isinstance(reserved, (list, tuple)) and len(reserved) == 3:
        peer["reserved"] = [int(x) for x in reserved]

    outbound: dict[str, Any] = {
        "type": "wireguard",
        "address": addresses,
        "private_key": priv_key,
        "mtu": mtu_int,
        "workers": 4,
        "udp_timeout": "5m",
        "peers": [peer],
        "_warp": True,
    }

    detour = str(detour_profile_id or "").strip()
    if detour:
        outbound["_chain"] = {"detour_profile_id": detour}

    return outbound


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Return 3xx responses directly without following redirects so Location headers can be inspected."""

    def http_error_301(self, req, fp, code, msg, headers):
        return fp

    http_error_302 = http_error_301
    http_error_303 = http_error_301
    http_error_307 = http_error_301
    http_error_308 = http_error_301


def _decode_http_body(raw: bytes, content_encoding: str = "") -> str:
    if not raw:
        return ""
    if "gzip" in (content_encoding or "").lower():
        try:
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            raw = decomp.decompress(raw)
        except Exception:
            pass
    return raw.decode("utf-8", errors="replace")


def _probe_http_response(
    opener: urllib.request.OpenerDirector,
    url: str,
    *,
    timeout: float,
    max_bytes: int | None = None,
) -> tuple[int, dict[str, str], str]:
    headers = {
        "User-Agent": _BROWSER_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "identity",
    }
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", None) or resp.getcode() or 0)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read(max_bytes) if max_bytes is not None else resp.read()
            text = _decode_http_body(raw, resp_headers.get("content-encoding", ""))
            return status, resp_headers, text
    except urllib.error.HTTPError as exc:
        resp_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        try:
            raw = exc.read(max_bytes) if max_bytes is not None else exc.read()
        except Exception:
            raw = b""
        text = _decode_http_body(raw, resp_headers.get("content-encoding", ""))
        return int(exc.code or 0), resp_headers, text


def check_chain_health_via_proxy(proxy_port: int, timeout: float = 7.0) -> dict[str, Any]:
    """Probe the active proxy chain for Exit IP, PoP, Google GeoIP region, Gemini & ChatGPT cleanliness."""
    proxy_url = f"http://127.0.0.1:{int(proxy_port)}"
    proxy_handler = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    opener = urllib.request.build_opener(proxy_handler)
    no_redirect_opener = urllib.request.build_opener(proxy_handler, _NoRedirectHandler())

    exit_ip = ""
    exit_ipv4 = ""
    exit_ipv6 = ""
    colo = ""
    loc = ""
    warp = ""
    google_gl = ""
    gemini_status = "error"
    chatgpt_status = "error"
    ping_ms = -1

    country = ""
    country_code = ""
    isp = ""
    org = ""
    asn = ""
    hosting: bool | None = None
    proxy_flag: bool | None = None
    mobile_flag: bool | None = None

    # 1. Cloudflare Trace (Exit IP, PoP colo, country loc, WARP status, latency)
    t0 = time.perf_counter()
    trace_err: Exception | None = None
    for trace_url in ("https://1.1.1.1/cdn-cgi/trace", "https://www.cloudflare.com/cdn-cgi/trace"):
        try:
            status, _hdrs, trace_body = _probe_http_response(
                opener,
                trace_url,
                timeout=timeout,
                max_bytes=16384,
            )
            ping_ms = max(1, int((time.perf_counter() - t0) * 1000))
            if status == 200 and trace_body:
                kv: dict[str, str] = {}
                for line in trace_body.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        kv[k.strip()] = v.strip()
                exit_ip = kv.get("ip", "")
                colo = kv.get("colo", "").upper()
                loc = kv.get("loc", "").upper()
                warp = kv.get("warp", "").lower()
                if exit_ip:
                    trace_err = None
                    break
        except Exception as exc:
            trace_err = exc
            continue

    if exit_ip:
        try:
            ip_obj = ipaddress.ip_address(exit_ip)
            if ip_obj.version == 4:
                exit_ipv4 = str(ip_obj)
            elif ip_obj.version == 6:
                exit_ipv6 = str(ip_obj)
        except ValueError:
            pass

    # 1a. Dual-stack IPv4 + IPv6 exit check (api.ipify.org + api64.ipify.org)
    for ipify_url, expect_ver in (("https://api.ipify.org", 4), ("https://api64.ipify.org", 6)):
        try:
            st_i, _h_i, body_i = _probe_http_response(
                opener,
                ipify_url,
                timeout=min(timeout, 4.5),
                max_bytes=256,
            )
            if st_i == 200 and body_i:
                cand = body_i.strip()
                ip_obj = ipaddress.ip_address(cand)
                if ip_obj.version == 4 and not exit_ipv4:
                    exit_ipv4 = str(ip_obj)
                elif ip_obj.version == 6 and not exit_ipv6:
                    exit_ipv6 = str(ip_obj)
                if not exit_ip:
                    exit_ip = str(ip_obj)
        except Exception:
            pass

    # 1b. ip-api.com CleanIP Audit (Country, ISP/Org/ASN, Hosting/Datacenter, Proxy, Mobile)
    try:
        ipapi_status, _ipapi_hdrs, ipapi_body = _probe_http_response(
            opener,
            "http://ip-api.com/json/?fields=status,country,countryCode,isp,org,as,hosting,proxy,mobile,query",
            timeout=timeout,
            max_bytes=16384,
        )
        if ipapi_status == 200 and ipapi_body:
            ipapi_data = json.loads(ipapi_body)
            if isinstance(ipapi_data, dict) and ipapi_data.get("status") == "success":
                if not exit_ip:
                    exit_ip = str(ipapi_data.get("query") or "").strip()
                country = str(ipapi_data.get("country") or "").strip()
                country_code = str(ipapi_data.get("countryCode") or "").strip().upper()
                if not loc and country_code:
                    loc = country_code
                isp = str(ipapi_data.get("isp") or "").strip()
                org = str(ipapi_data.get("org") or "").strip()
                asn = str(ipapi_data.get("as") or "").strip()
                hosting = bool(ipapi_data.get("hosting", False))
                proxy_flag = bool(ipapi_data.get("proxy", False))
                mobile_flag = bool(ipapi_data.get("mobile", False))
    except Exception:
        pass

    if not exit_ip and trace_err is not None:
        return {
            "ok": False,
            "error": f"Proxy trace failed: {trace_err}",
            "exit_ip": "",
            "colo": "",
            "loc": "",
            "warp": "off",
            "country": "",
            "country_code": "",
            "isp": "",
            "org": "",
            "asn": "",
            "hosting": None,
            "proxy": None,
            "mobile": None,
            "purity_grade": "Error",
            "google_gl": "",
            "gemini_status": "error",
            "chatgpt_status": "error",
            "ping_ms": -1,
            "is_clean": False,
            "summary": f"Probe failed: {trace_err}",
        }

    if not exit_ip:
        return {
            "ok": False,
            "error": "Unable to read Cloudflare trace exit IP through proxy.",
            "exit_ip": "",
            "colo": colo,
            "loc": loc,
            "warp": warp or "off",
            "google_gl": "",
            "gemini_status": "error",
            "chatgpt_status": "error",
            "ping_ms": ping_ms,
            "is_clean": False,
            "summary": "Probe failed: no exit IP returned.",
        }

    # 2. YouTube INNERTUBE_CONTEXT_GL -> Google's actual GeoIP perception of our exit IP
    try:
        _yt_status, _yt_hdrs, yt_body = _probe_http_response(
            opener,
            "https://www.youtube.com/",
            timeout=timeout,
            max_bytes=184320,
        )
        m_gl = re.search(r'"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})"', yt_body)
        if not m_gl:
            m_gl = re.search(r'"GL"\s*:\s*"([A-Z]{2})"', yt_body)
        if m_gl:
            google_gl = m_gl.group(1).upper()
    except Exception:
        google_gl = ""

    # 3. Gemini direct check (non-redirecting so 302 /sorry/index is detected cleanly)
    try:
        g_status, g_hdrs, g_body = _probe_http_response(
            no_redirect_opener,
            "https://gemini.google.com/app",
            timeout=timeout,
            max_bytes=65536,
        )
        g_loc = (g_hdrs.get("location") or "").lower()
        g_low = g_body.lower()
        if "/sorry/" in g_loc or "/sorry/" in g_low or g_status == 429:
            gemini_status = "captcha"
        elif (
            "isn't currently supported" in g_low
            or "not currently supported" in g_low
            or "not supported in your country" in g_low
            or "unsupported_country" in g_loc
        ):
            gemini_status = "geo_blocked"
        elif g_status == 200:
            gemini_status = "clean"
        else:
            gemini_status = "error"
    except Exception:
        gemini_status = "error"

    # 4. ChatGPT cleanliness check
    try:
        c_status, c_hdrs, c_body = _probe_http_response(
            no_redirect_opener,
            "https://chatgpt.com/",
            timeout=timeout,
            max_bytes=65536,
        )
        c_low = c_body.lower()
        if c_status in (200, 301, 302, 303, 307, 308):
            chatgpt_status = "clean"
        elif c_status == 403 and (
            bool(c_hdrs.get("cf-mitigated"))
            or "just a moment" in c_low
            or "challenge" in c_low
        ):
            chatgpt_status = "challenge"
        else:
            chatgpt_status = "error"
    except Exception:
        chatgpt_status = "error"

    warp_norm = warp or "off"
    is_cf_warp = warp_norm in ("on", "plus") or "AS13335" in (asn or "").upper()
    is_clean_warp = (
        is_cf_warp
        and hosting is not True
        and gemini_status not in ("geo_blocked", "captcha")
        and (google_gl not in RESTRICTED_GOOGLE_REGIONS)
    )
    if is_clean_warp:
        purity_grade = "Clean WARP (IPv6)" if exit_ipv6 else "Clean WARP"
    elif proxy_flag is True or gemini_status in ("geo_blocked", "captcha"):
        purity_grade = "Flagged"
    elif hosting is True or is_cf_warp:
        purity_grade = "Datacenter/WARP"
    elif hosting is False and proxy_flag is False and not is_cf_warp:
        purity_grade = "Clean Residential (Mobile)" if mobile_flag else "Clean Residential"
    else:
        purity_grade = "Standard"

    if gemini_status == "geo_blocked" or google_gl in RESTRICTED_GOOGLE_REGIONS:
        gemini_task_status = "blocked"
    elif google_gl in GEMINI_TASK_EXCLUDED_REGIONS:
        gemini_task_status = "eea_excluded"
    elif google_gl in GEMINI_TASK_SUPPORTED_REGIONS and gemini_status == "clean":
        gemini_task_status = "ready"
    elif google_gl in GEMINI_TASK_SUPPORTED_REGIONS and gemini_status == "captcha":
        gemini_task_status = "region_ready_captcha"
    elif google_gl:
        gemini_task_status = "limited_region"
    else:
        gemini_task_status = "unknown"

    is_clean = (
        bool(exit_ip)
        and (google_gl not in RESTRICTED_GOOGLE_REGIONS)
        and gemini_status != "geo_blocked"
        and (is_clean_warp or proxy_flag is not True)
    )
    gl_display = google_gl or "N/A"
    cc_display = country_code or loc or colo or "OK"
    asn_part = f" | {asn or org or isp}" if (asn or org or isp) else ""
    v6_part = f" | IPv6={exit_ipv6}" if exit_ipv6 else ""
    summary = (
        f"{purity_grade}: {cc_display} ({exit_ipv4 or exit_ip}){v6_part}{asn_part} | "
        f"WARP={warp_norm} | Google GL={gl_display} | "
        f"Gemini={gemini_status} | Task={gemini_task_status} | ChatGPT={chatgpt_status} | {ping_ms}ms"
    )
    return {
        "ok": True,
        "exit_ip": exit_ip,
        "exit_ipv4": exit_ipv4,
        "exit_ipv6": exit_ipv6,
        "colo": colo,
        "loc": loc,
        "warp": warp_norm,
        "country": country,
        "country_code": country_code or loc,
        "isp": isp,
        "org": org,
        "asn": asn,
        "hosting": hosting,
        "proxy": proxy_flag,
        "mobile": mobile_flag,
        "purity_grade": purity_grade,
        "google_gl": google_gl,
        "gemini_status": gemini_status,
        "gemini_task_status": gemini_task_status,
        "gemini_task_available": gemini_task_status in ("ready", "region_ready_captcha"),
        "chatgpt_status": chatgpt_status,
        "ping_ms": ping_ms,
        "is_clean": is_clean,
        "summary": summary,
    }


def score_warp_probe(result: dict[str, Any]) -> tuple[int, int, int, int, int, int, int]:
    """Score a WARP probe result (higher tuple is better).

    Priority:
      1. Working WARP (ok & exit_ip & warp in ("on", "plus"))
      2. Non-restricted Google GeoIP region (rejects RU/BY/CN/IR/KP/SY/CU/HK & geo_blocked)
      3. Gemini Task-eligible region (non-EEA, e.g. US/EG/CA/JP > EEA DE/FR/NL)
      4. Non-PRG PoP colo
      5. Gemini clean (> captcha > blocked/error)
      6. ChatGPT clean
      7. Lowest ping_ms
    """
    warp_val = str(result.get("warp") or "").strip().lower()
    warp_ok = 1 if (result.get("ok") and result.get("exit_ip") and warp_val in ("on", "plus")) else 0

    gl = str(result.get("google_gl") or "").strip().upper()
    gem = str(result.get("gemini_status") or "").strip().lower()
    if gl in RESTRICTED_GOOGLE_REGIONS or gem == "geo_blocked":
        gl_score = 0
    elif gl:
        gl_score = 2
    else:
        gl_score = 1

    if gl == "US":
        task_score = 3
    elif gl in GEMINI_TASK_SUPPORTED_REGIONS:
        task_score = 2
    elif gl and gl not in RESTRICTED_GOOGLE_REGIONS and gl not in GEMINI_TASK_EXCLUDED_REGIONS:
        task_score = 1
    else:
        task_score = 0

    colo = str(result.get("colo") or "").strip().upper()
    colo_score = 1 if (colo and colo != "PRG") else 0

    if gem == "clean":
        gem_score = 2
    elif gem == "captcha":
        gem_score = 1
    else:
        gem_score = 0

    cgpt = str(result.get("chatgpt_status") or "").strip().lower()
    cgpt_score = 1 if cgpt == "clean" else 0

    raw_ping = result.get("ping_ms")
    ping_val = int(raw_ping) if isinstance(raw_ping, (int, float)) and raw_ping > 0 else 999999

    return (warp_ok, gl_score, task_score, colo_score, gem_score, cgpt_score, -ping_val)


def _pick_ephemeral_localhost_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_probe_singbox(proc: subprocess.Popen[bytes], clash_port: int, timeout: float = 4.5) -> bool:
    deadline = time.time() + timeout
    url = f"http://127.0.0.1:{int(clash_port)}/version"
    direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with direct_opener.open(url, timeout=0.35) as resp:
                if int(getattr(resp, "status", 0) or resp.getcode() or 0) == 200:
                    return True
        except Exception:
            time.sleep(0.1)
    return False


def _stop_probe_process(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=2.0)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=1.5)
        except Exception:
            pass


def optimize_warp_endpoints(
    singbox_bin: Path,
    primary_profile: dict[str, Any],
    warp_profile: dict[str, Any],
    engine: dict[str, Any],
    candidates: list[str] | None = None,
    port: int = DEFAULT_WARP_PORT,
) -> dict[str, Any]:
    """Probe candidate WARP endpoint IPs through primary_profile using a temp non-TUN sing-box."""
    from core.config_builder import build_singbox_config

    core_path = Path(singbox_bin)
    if not core_path.exists() or not core_path.is_file():
        return {
            "ok": False,
            "error": f"sing-box binary not found at {core_path}",
            "best": None,
            "candidates": [],
        }

    port_int = int(port or warp_profile.get("port") or DEFAULT_WARP_PORT)
    candidate_ips = [
        _extract_ipv4_host(str(ip), fallback="")
        for ip in (candidates if candidates is not None else list(CLEAN_WARP_ENDPOINTS[:5]))
    ]
    candidate_ips = [ip for ip in dict.fromkeys(candidate_ips) if ip]
    if not candidate_ips:
        candidate_ips = list(CLEAN_WARP_ENDPOINTS[:5])

    all_results: list[dict[str, Any]] = []
    create_no_window = 0x08000000 if os.name == "nt" else 0

    for ep_ip in candidate_ips:
        warp_copy = copy.deepcopy(warp_profile)
        if not warp_copy.get("id"):
            warp_copy["id"] = "warp-probe"
        warp_copy["server"] = ep_ip
        warp_copy["port"] = port_int
        ob = warp_copy.setdefault("outbound", {})
        peers = ob.get("peers")
        if isinstance(peers, list) and peers and isinstance(peers[0], dict):
            peers[0]["address"] = ep_ip
            peers[0]["port"] = port_int
        ob["_warp"] = True

        mixed_port = _pick_ephemeral_localhost_port()
        clash_port = _pick_ephemeral_localhost_port()
        if clash_port == mixed_port:
            clash_port = _pick_ephemeral_localhost_port()

        temp_engine = dict(engine or {})
        temp_engine["tun_enabled"] = False
        temp_engine["warp_chain_enabled"] = True
        temp_engine["warp_profile_id"] = str(warp_copy["id"])
        temp_engine["warp_clean_mode"] = "off"
        temp_engine["mixed_port"] = mixed_port
        temp_engine["clash_api_port"] = clash_port
        temp_engine["log_level"] = "error"

        proc: subprocess.Popen[bytes] | None = None
        try:
            cfg = build_singbox_config(
                profile=primary_profile,
                engine=temp_engine,
                extra_profiles=[primary_profile, warp_copy],
            )
            payload = json.dumps(cfg).encode("utf-8")
            kwargs: dict[str, Any] = {
                "stdin": subprocess.PIPE,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
                "cwd": str(core_path.parent),
            }
            if os.name == "nt":
                kwargs["creationflags"] = create_no_window
            proc = subprocess.Popen([str(core_path), "run", "-c", "stdin"], **kwargs)
            assert proc.stdin is not None
            proc.stdin.write(payload)
            proc.stdin.close()

            if not _wait_for_probe_singbox(proc, clash_port, timeout=4.5):
                res: dict[str, Any] = {
                    "ok": False,
                    "error": "Probe sing-box did not become ready in time.",
                    "exit_ip": "",
                    "colo": "",
                    "loc": "",
                    "warp": "off",
                    "google_gl": "",
                    "gemini_status": "error",
                    "chatgpt_status": "error",
                    "ping_ms": -1,
                    "is_clean": False,
                    "summary": f"{ep_ip}: sing-box probe startup failed",
                }
            else:
                res = check_chain_health_via_proxy(mixed_port, timeout=6.5)
        except Exception as exc:
            res = {
                "ok": False,
                "error": str(exc),
                "exit_ip": "",
                "colo": "",
                "loc": "",
                "warp": "off",
                "google_gl": "",
                "gemini_status": "error",
                "chatgpt_status": "error",
                "ping_ms": -1,
                "is_clean": False,
                "summary": f"{ep_ip}: probe error ({exc})",
            }
        finally:
            _stop_probe_process(proc)

        res["endpoint_ip"] = ep_ip
        res["port"] = port_int
        all_results.append(res)

    best_res = max(all_results, key=score_warp_probe)
    if not best_res.get("ok"):
        return {
            "ok": False,
            "error": best_res.get("error") or "All WARP endpoint probes failed.",
            "best": best_res,
            "candidates": all_results,
        }
    return {
        "ok": True,
        "best": best_res,
        "candidates": all_results,
    }
