"""IP Quality / Risk Checker & Service Accessibility Probe module."""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from typing import Any

from modules.base import BaseModule


IPAPI_URL = "https://api.ipapi.is/"
IPLOCATE_URL = "https://www.iplocate.io/api/lookup/"
DEFAULT_TIMEOUT = 6.0


def _build_opener(proxy_url: str | None) -> urllib.request.OpenerDirector:
    if proxy_url:
        handler = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
        return urllib.request.build_opener(handler)
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http_get(
    url: str,
    opener: urllib.request.OpenerDirector,
    timeout: float = DEFAULT_TIMEOUT,
    headers: dict[str, str] | None = None,
) -> tuple[int, str, dict[str, str]]:
    req_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "Accept": "application/json, text/html;q=0.9, */*;q=0.8",
    }
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(131072).decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), body, resp_headers
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(65536).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        resp_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        return int(exc.code), body, resp_headers


def _parse_ipapi(data: dict[str, Any]) -> dict[str, Any]:
    ip = str(data.get("ip") or "")
    loc = data.get("location") if isinstance(data.get("location"), dict) else {}
    asn_obj = data.get("asn") if isinstance(data.get("asn"), dict) else {}
    company = data.get("company") if isinstance(data.get("company"), dict) else {}

    country = str(loc.get("country") or "")
    country_code = str(loc.get("country_code") or "").upper()
    asn_num = asn_obj.get("asn")
    asn = f"AS{asn_num}" if asn_num else ""
    org = str(asn_obj.get("org") or company.get("name") or "")

    is_dc = bool(data.get("is_datacenter"))
    is_mobile = bool(data.get("is_mobile"))
    is_proxy = bool(data.get("is_proxy"))
    is_vpn = bool(data.get("is_vpn"))
    is_tor = bool(data.get("is_tor"))
    is_abuser = bool(data.get("is_abuser"))
    is_bogon = bool(data.get("is_bogon"))

    if is_mobile:
        ip_type = "mobile"
    elif is_dc:
        ip_type = "datacenter"
    elif company.get("type") == "isp" or asn_obj.get("type") == "isp":
        ip_type = "residential"
    elif ip:
        ip_type = "unknown"
    else:
        ip_type = "unknown"

    score = 10
    if is_dc:
        score += 30
    if is_vpn:
        score += 20
    if is_proxy:
        score += 20
    if is_tor:
        score += 40
    if is_abuser:
        score += 25
    if is_bogon:
        score += 30
    if ip_type == "residential" and not (is_vpn or is_proxy or is_tor or is_abuser):
        score = 8
    elif ip_type == "mobile" and not (is_vpn or is_proxy or is_tor or is_abuser):
        score = 5
    score = max(0, min(100, score))

    return {
        "ip": ip,
        "country": country,
        "country_code": country_code,
        "asn": asn,
        "org": org,
        "ip_type": ip_type,
        "risk_score": score,
        "risk_level": _risk_level(score),
        "source": "ipapi.is",
    }


def _parse_iplocate(data: dict[str, Any]) -> dict[str, Any]:
    ip = str(data.get("ip") or "")
    country = str(data.get("country") or "")
    country_code = str(data.get("country_code") or "").upper()
    asn_obj = data.get("asn") if isinstance(data.get("asn"), dict) else {}
    privacy = data.get("privacy") if isinstance(data.get("privacy"), dict) else {}
    company = data.get("company") if isinstance(data.get("company"), dict) else {}

    asn_raw = str(asn_obj.get("asn") or data.get("asn") or "")
    if asn_raw and not asn_raw.upper().startswith("AS") and asn_raw.isdigit():
        asn_raw = f"AS{asn_raw}"
    org = str(asn_obj.get("name") or company.get("name") or data.get("org") or "")

    is_hosting = bool(privacy.get("is_hosting"))
    is_vpn = bool(privacy.get("is_vpn"))
    is_proxy = bool(privacy.get("is_proxy"))
    is_tor = bool(privacy.get("is_tor"))
    is_abuser = bool(privacy.get("is_abuser"))
    comp_type = str(company.get("type") or asn_obj.get("type") or "").lower()

    if comp_type == "mobile":
        ip_type = "mobile"
    elif is_hosting or comp_type == "hosting":
        ip_type = "datacenter"
    elif comp_type == "isp":
        ip_type = "residential"
    else:
        ip_type = "unknown"

    score = 12
    if is_hosting:
        score += 30
    if is_vpn:
        score += 20
    if is_proxy:
        score += 20
    if is_tor:
        score += 40
    if is_abuser:
        score += 25
    score = max(0, min(100, score))

    return {
        "ip": ip,
        "country": country,
        "country_code": country_code,
        "asn": asn_raw,
        "org": org,
        "ip_type": ip_type,
        "risk_score": score,
        "risk_level": _risk_level(score),
        "source": "iplocate.io",
    }


def _risk_level(score: int) -> str:
    if score <= 30:
        return "low"
    if score <= 65:
        return "medium"
    return "high"


def _probe_google_captcha(opener: urllib.request.OpenerDirector, timeout: float = 5.0) -> str:
    try:
        status, body, headers = _http_get("https://www.google.com/search?q=modbox&hl=en", opener, timeout=timeout)
        low = body.lower()
        if status == 429 or "sorry/index" in low or "unusual traffic" in low or "g-recaptcha" in low:
            return "captcha"
        if status in (200, 301, 302):
            return "clean"
        if status == 403:
            return "blocked"
        return "clean" if 200 <= status < 400 else "blocked"
    except Exception:
        return "error"


def _probe_chatgpt(opener: urllib.request.OpenerDirector, timeout: float = 5.0) -> str:
    try:
        status, body, _ = _http_get("https://chatgpt.com/cdn-cgi/trace", opener, timeout=timeout)
        if status == 200 and "fl=" in body:
            return "accessible"
        if status in (403, 451):
            return "blocked"
        return "accessible" if 200 <= status < 400 else "blocked"
    except Exception:
        return "error"


def _probe_netflix(opener: urllib.request.OpenerDirector, timeout: float = 5.0) -> str:
    try:
        # Breaking Bad (70143836) is licensed third-party content; Stranger Things (80057281) is Netflix Original
        st_licensed, _, _ = _http_get("https://www.netflix.com/title/70143836", opener, timeout=timeout)
        if st_licensed == 200:
            return "full"
        st_orig, _, _ = _http_get("https://www.netflix.com/title/80057281", opener, timeout=timeout)
        if st_orig == 200:
            return "originals"
        if st_licensed in (403, 404, 451) or st_orig in (403, 404, 451):
            return "blocked"
        return "blocked"
    except Exception:
        return "error"


def _probe_youtube(opener: urllib.request.OpenerDirector, timeout: float = 5.0) -> str:
    try:
        status, _, _ = _http_get("https://www.youtube.com/generate_204", opener, timeout=timeout)
        if status in (200, 204):
            return "accessible"
        if status in (403, 451):
            return "blocked"
        return "accessible" if 200 <= status < 400 else "blocked"
    except Exception:
        return "error"


class IpQualityModule(BaseModule):
    """1-click IP Quality / Risk Checker & streaming/AI accessibility probe."""

    module_id = "ip_quality"
    display_name = "IP Quality Checker"

    def __init__(self, ctx, manifest_entry: dict[str, Any]):
        super().__init__(ctx, manifest_entry)
        self._lock = threading.Lock()
        self._last_result: dict[str, Any] | None = None
        self._last_checked_at: float = 0.0

    def _resolve_proxy_url(self) -> str | None:
        runner = self.ctx.runner
        if runner and getattr(runner, "is_running", False):
            settings = self.ctx.settings_store.load()
            port = int((settings.get("engine") or {}).get("mixed_port") or 12081)
            return f"http://127.0.0.1:{port}"
        return None

    def check_ip_quality(self, timeout: float = DEFAULT_TIMEOUT) -> dict[str, Any]:
        proxy_url = self._resolve_proxy_url()
        opener = _build_opener(proxy_url)

        intel: dict[str, Any] | None = None
        try:
            status, body, _ = _http_get(IPAPI_URL, opener, timeout=timeout)
            if status == 200 and body:
                parsed = json.loads(body)
                if isinstance(parsed, dict) and parsed.get("ip"):
                    intel = _parse_ipapi(parsed)
        except Exception:
            intel = None

        if intel is None:
            try:
                status, body, _ = _http_get(IPLOCATE_URL, opener, timeout=timeout)
                if status == 200 and body:
                    parsed = json.loads(body)
                    if isinstance(parsed, dict) and parsed.get("ip"):
                        intel = _parse_iplocate(parsed)
            except Exception:
                intel = None

        if intel is None:
            intel = {
                "ip": "",
                "country": "",
                "country_code": "",
                "asn": "",
                "org": "",
                "ip_type": "unknown",
                "risk_score": 50,
                "risk_level": "medium",
                "source": "fallback",
            }

        checks: dict[str, str] = {
            "google_captcha": "error",
            "chatgpt": "error",
            "netflix": "error",
            "youtube": "error",
        }

        def _run_probe(key: str, fn) -> None:
            checks[key] = fn(opener, min(timeout, 5.0))

        threads = [
            threading.Thread(target=_run_probe, args=("google_captcha", _probe_google_captcha), daemon=True),
            threading.Thread(target=_run_probe, args=("chatgpt", _probe_chatgpt), daemon=True),
            threading.Thread(target=_run_probe, args=("netflix", _probe_netflix), daemon=True),
            threading.Thread(target=_run_probe, args=("youtube", _probe_youtube), daemon=True),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=min(timeout, 6.0) + 1.0)

        ok = bool(intel.get("ip")) or any(v != "error" for v in checks.values())
        result: dict[str, Any] = {
            "ok": ok,
            "ip": intel["ip"],
            "country": intel["country"],
            "country_code": intel["country_code"],
            "asn": intel["asn"],
            "org": intel["org"],
            "ip_type": intel["ip_type"],
            "risk_score": intel["risk_score"],
            "risk_level": intel["risk_level"],
            "source": intel["source"],
            "checks": checks,
            "via_vpn": bool(proxy_url),
            "checked_at": int(time.time()),
        }
        if not ok:
            result["error"] = "Could not reach IP intelligence or probe endpoints."

        with self._lock:
            self._last_result = result
            self._last_checked_at = time.time()
        return result

    def get_last_result(self) -> dict[str, Any]:
        with self._lock:
            if self._last_result is not None:
                return dict(self._last_result)
        return {"ok": False, "empty": True}

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": True,
                "has_result": self._last_result is not None,
                "last_result": dict(self._last_result) if self._last_result else None,
            }

    def get_api(self) -> dict[str, Any]:
        return {
            "ip_quality_check": self.check_ip_quality,
            "ip_quality_last": self.get_last_result,
        }
