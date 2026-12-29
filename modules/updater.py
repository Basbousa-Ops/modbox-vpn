"""Auto-Updater module for sing-box core, Wintun driver, cached .srs rule-sets, and app releases.

All updates come directly from official upstream sources:
  - sing-box core: https://github.com/SagerNet/sing-box/releases
  - Wintun driver: https://www.wintun.net/
  - Rule-sets (.srs): SagerNet/sing-geosite & SagerNet/sing-geoip
  - App releases: GitHub Releases (default: Basbousa-Ops/modbox-vpn)
"""

from __future__ import annotations

import ctypes
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from core.masque_relay import (
    BUNDLED_USQUE_FALLBACK_VER,
    find_usque_binary,
    probe_usque_version,
)
from core.storage import JsonStore
from modules.base import BaseModule


SINGBOX_RELEASES_API = "https://api.github.com/repos/SagerNet/sing-box/releases"
USQUE_RELEASES_API = "https://api.github.com/repos/Diniboy1123/usque/releases"
WINTUN_HOMEPAGE_URL = "https://www.wintun.net/"
GEOSITE_RAW_BASE = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set"
GEOIP_RAW_BASE = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set"
DEFAULT_GITHUB_OWNER = os.environ.get("MODBOX_GITHUB_OWNER", "Basbousa-Ops").strip() or "Basbousa-Ops"
DEFAULT_APP_REPO = os.environ.get("MODBOX_GITHUB_APP_REPO", f"{DEFAULT_GITHUB_OWNER}/modbox-vpn").strip() or "Basbousa-Ops/modbox-vpn"
GITHUB_APP_REPO = DEFAULT_APP_REPO
DEFAULT_APP_UPDATE_URL = f"https://github.com/{DEFAULT_APP_REPO}/releases/latest/download/manifest.json"
LEGACY_VPS_UPDATE_HOST = "updates.elhadary.cfd"
USER_AGENT = "ModBoxVPN-Updater/1.3"
CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200


def _resolve_powershell_exe() -> str:
    """Resolve full path to Windows PowerShell 5.1 executable."""
    sys_root = os.environ.get("SystemRoot") or r"C:\Windows"
    candidate = Path(sys_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if candidate.exists():
        return str(candidate)
    return shutil.which("powershell.exe") or "powershell.exe"

DEFAULT_UPDATER_DATA: dict[str, Any] = {
    "auto_check": True,
    "auto_update_core": True,
    "auto_update_wintun": True,
    "auto_update_rulesets": True,
    "include_prerelease": False,
    "check_interval_hours": 24,
    "app_update_url": DEFAULT_APP_UPDATE_URL,
    "app_repo": DEFAULT_APP_REPO,
    "last_checked_at": 0,
    "last_rulesets_updated_at": 0,
    "last_check_summary": {},
}


def _is_legacy_vps_url(url: str | None) -> bool:
    return LEGACY_VPS_UPDATE_HOST in str(url or "").strip().lower()


def _is_valid_sha256(value: str | None) -> bool:
    return bool(re.fullmatch(r"[0-9a-f]{64}", str(value or "").strip().lower()))


def _extract_github_repo(url: str | None) -> str:
    raw = str(url or "").strip()
    m = re.match(r"^https?://(?:www\.)?github\.com/([^/]+/[^/]+)/", raw, re.IGNORECASE)
    if m:
        return m.group(1).strip("/")
    m_api = re.match(r"^https?://api\.github\.com/repos/([^/]+/[^/]+)/", raw, re.IGNORECASE)
    if m_api:
        return m_api.group(1).strip("/")
    return ""


def _parse_sha256_digest(digest: str | None) -> str:
    val = str(digest or "").strip().lower()
    if val.startswith("sha256:"):
        val = val[len("sha256:"):].strip()
    return val if _is_valid_sha256(val) else ""


def _parse_sha256sums_text(text: str, asset_name: str) -> str:
    target = Path(asset_name).name.lower()
    if not target:
        return ""
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([0-9a-fA-F]{64})\s+[* ]?(.+)$", line)
        if not m:
            continue
        candidate_hash = m.group(1).lower()
        candidate_name = Path(m.group(2).strip()).name.lower()
        if candidate_name == target:
            return candidate_hash
    return ""


def _normalize_app_update_url(url: str | None, repo: str = "") -> str:
    raw = str(url or "").strip()
    clean_repo = str(repo or "").strip().strip("/")
    if not raw or _is_legacy_vps_url(raw):
        target_repo = clean_repo if "/" in clean_repo else DEFAULT_APP_REPO
        return f"https://github.com/{target_repo}/releases/latest/download/manifest.json"
    return raw


def parse_semver(version_text: str) -> tuple[int, ...]:
    """Extract numeric version tuple (e.g. 'sing-box version 1.14.4' -> (1, 14, 4))."""
    m = re.search(r"(\d+(?:\.\d+)+)", str(version_text or ""))
    if not m:
        return (0,)
    parts: list[int] = []
    for tok in m.group(1).split("."):
        try:
            parts.append(int(tok))
        except ValueError:
            parts.append(0)
    return tuple(parts) or (0,)


def is_newer_version(latest: str, current: str) -> bool:
    """Return True if latest > current using numeric semver comparison."""
    a = list(parse_semver(latest))
    b = list(parse_semver(current))
    n = max(len(a), len(b))
    a.extend([0] * (n - len(a)))
    b.extend([0] * (n - len(b)))
    return tuple(a) > tuple(b)


def get_pe_file_version(path: Path) -> str:
    """Read Windows PE FileVersion string (e.g. '0.14.1') from a DLL/EXE via version.dll."""
    if os.name != "nt" or not path.exists():
        return "unknown"
    try:
        ver = ctypes.windll.version
        size = ver.GetFileVersionInfoSizeW(str(path), None)
        if not size:
            return "unknown"
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(str(path), 0, size, buf):
            return "unknown"
        lptr = ctypes.c_void_p()
        ulen = ctypes.c_uint()
        if not ver.VerQueryValueW(buf, "\\", ctypes.byref(lptr), ctypes.byref(ulen)):
            return "unknown"

        class VS_FIXEDFILEINFO(ctypes.Structure):
            _fields_ = [
                ("dwSignature", ctypes.c_uint32),
                ("dwStrucVersion", ctypes.c_uint32),
                ("dwFileVersionMS", ctypes.c_uint32),
                ("dwFileVersionLS", ctypes.c_uint32),
                ("dwProductVersionMS", ctypes.c_uint32),
                ("dwProductVersionLS", ctypes.c_uint32),
                ("dwFileFlagsMask", ctypes.c_uint32),
                ("dwFileFlags", ctypes.c_uint32),
                ("dwFileOS", ctypes.c_uint32),
                ("dwFileType", ctypes.c_uint32),
                ("dwFileSubtype", ctypes.c_uint32),
                ("dwFileDateMS", ctypes.c_uint32),
                ("dwFileDateLS", ctypes.c_uint32),
            ]

        info = VS_FIXEDFILEINFO.from_address(lptr.value)
        major = (info.dwFileVersionMS >> 16) & 0xFFFF
        minor = info.dwFileVersionMS & 0xFFFF
        build = (info.dwFileVersionLS >> 16) & 0xFFFF
        rev = info.dwFileVersionLS & 0xFFFF
        if rev:
            return f"{major}.{minor}.{build}.{rev}"
        if build:
            return f"{major}.{minor}.{build}"
        return f"{major}.{minor}"
    except Exception:
        return "unknown"


def _ruleset_url_for_filename(filename: str) -> str | None:
    low = filename.lower()
    if low.startswith("geosite-") and low.endswith(".srs"):
        return f"{GEOSITE_RAW_BASE}/{filename}"
    if low.startswith("geoip-") and low.endswith(".srs"):
        return f"{GEOIP_RAW_BASE}/{filename}"
    return None


class UpdaterModule(BaseModule):
    """Automatic & on-demand updater for sing-box core, Wintun, rule-sets, and app releases."""

    module_id = "updater"
    display_name = "Auto-Updater"

    def __init__(self, ctx, manifest_entry):
        super().__init__(ctx, manifest_entry)
        self.store = JsonStore(ctx.data_dir / "updater.json", DEFAULT_UPDATER_DATA)
        self._lock = threading.RLock()
        self._busy = False
        self._stop_event = threading.Event()
        self._bg_thread: threading.Thread | None = None
        self._load_migrated_config()

    def _load_migrated_config(self) -> dict[str, Any]:
        cfg = self.store.load()
        changed = False
        repo = str(cfg.get("app_repo") or "").strip().strip("/")
        raw_url = cfg.get("app_update_url")
        if raw_url is None or _is_legacy_vps_url(str(raw_url)):
            cfg["app_update_url"] = _normalize_app_update_url(str(raw_url or ""), repo=repo)
            changed = True
        if not repo:
            extracted = _extract_github_repo(cfg.get("app_update_url"))
            if extracted:
                cfg["app_repo"] = extracted
                changed = True
        summary = cfg.get("last_check_summary")
        if isinstance(summary, dict):
            summary = dict(summary)
            app_sum = summary.get("app")
            if isinstance(app_sum, dict) and (
                _is_legacy_vps_url(app_sum.get("update_url"))
                or _is_legacy_vps_url(app_sum.get("download_url"))
            ):
                summary.pop("app", None)
                cfg["last_check_summary"] = summary
                changed = True
            reconciled_summary, summary_changed = self._reconcile_summary_with_installed(summary)
            if summary_changed:
                cfg["last_check_summary"] = reconciled_summary
                changed = True
        if changed:
            self.store.save(cfg)
        return cfg

    def _reconcile_summary_with_installed(self, summary: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        """Reconcile cached core/usque update summary against live installed versions."""
        if not isinstance(summary, dict):
            return {}, False
        out = dict(summary)
        changed = False

        core_sum = out.get("core")
        if isinstance(core_sum, dict):
            cur_core = str(self._current_core_info().get("version") or "").strip()
            if cur_core and cur_core not in ("unknown", "not found") and not cur_core.startswith("error:"):
                latest = str(core_sum.get("latest") or "").strip().lstrip("vV")
                avail = bool(latest and is_newer_version(latest, cur_core))
                if core_sum.get("current") != cur_core or bool(core_sum.get("update_available")) != avail:
                    updated_core = dict(core_sum)
                    updated_core["current"] = cur_core
                    updated_core["update_available"] = avail
                    out["core"] = updated_core
                    changed = True

        usq_sum = out.get("usque")
        if isinstance(usq_sum, dict):
            cur_usq = str(self._current_usque_info().get("version") or "").strip()
            if cur_usq and cur_usq not in ("unknown", "not found"):
                latest = str(usq_sum.get("latest") or "").strip().lstrip("vV")
                avail = bool(latest and is_newer_version(latest, cur_usq))
                if "download_url" in usq_sum and not usq_sum.get("download_url"):
                    avail = False
                if usq_sum.get("current") != cur_usq or bool(usq_sum.get("update_available")) != avail:
                    updated_usq = dict(usq_sum)
                    updated_usq["current"] = cur_usq
                    updated_usq["update_available"] = avail
                    out["usque"] = updated_usq
                    changed = True

        return out, changed

    # ---------------- HTTP helper (proxy-aware when VPN is connected) ----------------

    def _fetch_bytes(self, url: str, timeout: float = 25.0, headers: dict[str, str] | None = None) -> bytes:
        req_headers = {"User-Agent": USER_AGENT}
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(url, headers=req_headers)

        # If VPN is connected, try local mixed proxy first so ISP throttling/blocks never break updates
        proxy_url = None
        if self.ctx.runner and self.ctx.runner.is_running:
            rt = self.ctx.runner.get_status().get("runtime") or {}
            mp = rt.get("mixed_port")
            if mp:
                proxy_url = f"http://127.0.0.1:{mp}"

        if proxy_url:
            try:
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
                )
                with opener.open(req, timeout=timeout) as resp:
                    return resp.read()
            except Exception:
                pass

        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()

    def _fetch_json(self, url: str, timeout: float = 15.0) -> Any:
        raw = self._fetch_bytes(url, timeout=timeout, headers={"Accept": "application/vnd.github+json"})
        return json.loads(raw.decode("utf-8", errors="replace"))

    # ---------------- Local component inspection ----------------

    def _current_core_info(self) -> dict[str, Any]:
        core_path = self.ctx.runner.find_core_binary() if self.ctx.runner else None
        raw_ver = self.ctx.runner.get_core_version() if self.ctx.runner else "unknown"
        ver_tuple = parse_semver(raw_ver)
        ver_str = ".".join(str(x) for x in ver_tuple) if ver_tuple != (0,) else raw_ver
        return {
            "version": ver_str,
            "raw_version": raw_ver,
            "path": str(core_path) if core_path else "",
        }

    def _find_wintun_path(self) -> Path | None:
        candidates: list[Path] = []
        core = self.ctx.runner.find_core_binary() if self.ctx.runner else None
        if core:
            candidates.append(core.parent / "wintun.dll")
        candidates.append(self.ctx.data_dir / "bin" / "wintun.dll")
        candidates.append(self.ctx.base_dir / "bin" / "wintun.dll")
        for p in candidates:
            if p.exists() and p.is_file():
                return p
        return None

    def _current_wintun_info(self) -> dict[str, Any]:
        p = self._find_wintun_path()
        return {
            "version": get_pe_file_version(p) if p else "not found",
            "path": str(p) if p else "",
        }

    def _rulesets_dir(self) -> Path:
        d = self.ctx.data_dir / "rule_sets"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _current_rulesets_info(self) -> dict[str, Any]:
        rs_dir = self._rulesets_dir()
        files = sorted(rs_dir.glob("*.srs"))
        return {
            "count": len(files),
            "files": [f.name for f in files],
            "dir": str(rs_dir),
        }

    def _current_app_version(self) -> str:
        # Prefer bundled features.json in base_dir so in-place app updates reflect immediately
        bundled = self.ctx.base_dir / "features.json"
        if bundled.exists():
            try:
                ver = str(json.loads(bundled.read_text(encoding="utf-8")).get("version") or "").strip()
                if ver:
                    return ver
            except Exception:
                pass
        if self.ctx.registry:
            return str(self.ctx.registry.get_manifest().get("version") or "1.3.16")
        return "1.3.16"

    def _find_usque_path(self) -> Path | None:
        return find_usque_binary(self.ctx.base_dir, self.ctx.data_dir)

    def _current_usque_info(self) -> dict[str, Any]:
        p = self._find_usque_path()
        if p is None:
            return {"version": "not found", "path": ""}
        dyn_bin = self.ctx.data_dir / "bin" / "usque.exe"
        ver_file: Path | None = None
        try:
            if p.resolve() == dyn_bin.resolve():
                ver_file = self.ctx.data_dir / "bin" / ".usque_version"
        except OSError:
            if p == dyn_bin:
                ver_file = self.ctx.data_dir / "bin" / ".usque_version"
        ver = probe_usque_version(p, version_file=ver_file, fallback=BUNDLED_USQUE_FALLBACK_VER)
        return {"version": ver, "path": str(p)}

    # ---------------- Upstream version checks ----------------

    def _check_singbox_latest(self, include_prerelease: bool = False) -> dict[str, Any]:
        if include_prerelease:
            releases = self._fetch_json(f"{SINGBOX_RELEASES_API}?per_page=10")
            rel = releases[0] if isinstance(releases, list) and releases else {}
        else:
            rel = self._fetch_json(f"{SINGBOX_RELEASES_API}/latest")
        tag = str(rel.get("tag_name") or "").lstrip("v")
        asset_url = ""
        asset_name = ""
        for a in rel.get("assets") or []:
            name = str(a.get("name") or "")
            low = name.lower()
            if "windows-amd64" in low and low.endswith(".zip") and "legacy" not in low:
                asset_url = str(a.get("browser_download_url") or "")
                asset_name = name
                break
        cur = self._current_core_info()
        return {
            "current": cur["version"],
            "latest": tag or cur["version"],
            "update_available": bool(tag and is_newer_version(tag, cur["version"])),
            "asset_name": asset_name,
            "download_url": asset_url,
            "release_url": str(rel.get("html_url") or ""),
            "published_at": str(rel.get("published_at") or ""),
        }

    def _check_wintun_latest(self) -> dict[str, Any]:
        cur = self._current_wintun_info()
        html = self._fetch_bytes(WINTUN_HOMEPAGE_URL, timeout=15.0).decode("utf-8", errors="ignore")
        m = re.search(r'href=["\']([^"\']*wintun-(\d+\.\d+(?:\.\d+)?)\.zip)["\']', html, re.IGNORECASE)
        latest_ver = ""
        download_url = ""
        if m:
            href = m.group(1)
            latest_ver = m.group(2)
            if href.startswith("http"):
                download_url = href
            else:
                download_url = WINTUN_HOMEPAGE_URL.rstrip("/") + "/" + href.lstrip("/")
        return {
            "current": cur["version"],
            "latest": latest_ver or cur["version"],
            "update_available": bool(
                latest_ver and cur["version"] != "unknown" and is_newer_version(latest_ver, cur["version"])
            ),
            "download_url": download_url,
        }

    def _check_usque_latest(self) -> dict[str, Any]:
        cur = self._current_usque_info()
        rel = self._fetch_json(f"{USQUE_RELEASES_API}/latest")
        tag = str(rel.get("tag_name") or "").lstrip("vV")
        asset_url = ""
        asset_name = ""
        for a in rel.get("assets") or []:
            name = str(a.get("name") or "")
            low = name.lower()
            if "windows" in low and "amd64" in low and low.endswith(".zip"):
                asset_url = str(a.get("browser_download_url") or "")
                asset_name = name
                break
        return {
            "current": cur["version"],
            "latest": tag or cur["version"],
            "update_available": bool(tag and cur["version"] != "not found" and is_newer_version(tag, cur["version"]) and asset_url),
            "asset_name": asset_name,
            "download_url": asset_url,
            "release_url": str(rel.get("html_url") or ""),
        }

    @staticmethod
    def _parse_app_manifest_data(manifest: Any, cur_ver: str, feed_url: str) -> dict[str, Any] | None:
        if not isinstance(manifest, dict):
            return None
        win: dict[str, Any] | None = None
        if isinstance(manifest.get("windows"), dict):
            win = manifest.get("windows")
        else:
            platform_val = str(manifest.get("platform") or "").strip().lower()
            if platform_val and platform_val != "windows":
                return None
            if manifest.get("version") or manifest.get("url"):
                win = manifest
        if not isinstance(win, dict):
            return None

        latest = str(win.get("version") or "").strip().lstrip("vV")
        fname = str(win.get("filename") or "").strip()
        dl_url = str(win.get("url") or "").strip()
        sha256 = str(win.get("sha256") or "").strip().lower()
        installer_url = str(win.get("installer_url") or "").strip()
        installer_sha256 = str(win.get("installer_sha256") or "").strip().lower()
        if not dl_url and installer_url:
            dl_url = installer_url
            sha256 = installer_sha256
            if not fname:
                fname = Path(installer_url.split("?")[0]).name
        fmt = str(win.get("format") or ("zip" if (fname or dl_url).lower().endswith(".zip") else "exe")).strip().lower()
        notes = str(win.get("notes") or "").strip()
        try:
            size = int(win.get("size") or 0)
        except (TypeError, ValueError):
            size = 0
        try:
            version_code = int(win.get("version_code") or 0)
        except (TypeError, ValueError):
            version_code = 0

        return {
            "configured": True,
            "source": "github_manifest",
            "update_url": feed_url,
            "repo": _extract_github_repo(feed_url) or _extract_github_repo(dl_url),
            "current": cur_ver,
            "latest": latest or cur_ver,
            "version_code": version_code,
            "update_available": bool(latest and is_newer_version(latest, cur_ver) and dl_url),
            "asset_name": fname,
            "download_url": dl_url,
            "sha256": sha256,
            "installer_url": installer_url,
            "installer_sha256": installer_sha256,
            "size": size,
            "format": fmt,
            "notes": notes,
            "published_at": int(win.get("published_at") or 0),
        }

    def _resolve_asset_sha256_from_release(self, rel: dict[str, Any], asset: dict[str, Any] | None, asset_name: str) -> str:
        if isinstance(asset, dict):
            from_digest = _parse_sha256_digest(asset.get("digest"))
            if from_digest:
                return from_digest
        if not asset_name:
            return ""
        for candidate in rel.get("assets") or []:
            cname = str(candidate.get("name") or "").strip().lower()
            if cname in {"sha256sums.txt", "sha256sums", "checksums.txt"}:
                sums_url = str(candidate.get("browser_download_url") or "").strip()
                if sums_url:
                    try:
                        sums_text = self._fetch_bytes(sums_url, timeout=15.0).decode("utf-8", errors="replace")
                        parsed = _parse_sha256sums_text(sums_text, asset_name)
                        if parsed:
                            return parsed
                    except Exception:
                        pass
                break
        return ""

    def _check_app_latest(self, repo: str = "", update_url: str = "") -> dict[str, Any]:
        cur_ver = self._current_app_version()
        raw_feed = (update_url or "").strip()
        clean_repo = (repo or "").strip().strip("/")
        feed_url = _normalize_app_update_url(raw_feed, repo=clean_repo) if (_is_legacy_vps_url(raw_feed) or not raw_feed) else raw_feed
        resolved_repo = clean_repo if "/" in clean_repo else (_extract_github_repo(feed_url) or DEFAULT_APP_REPO)

        primary_err: Exception | None = None
        if feed_url.startswith("http://") or feed_url.startswith("https://"):
            try:
                manifest = self._fetch_json(feed_url, timeout=15.0)
                parsed = self._parse_app_manifest_data(manifest, cur_ver, feed_url)
                if parsed is not None:
                    if not parsed.get("repo"):
                        parsed["repo"] = resolved_repo
                    return parsed
            except Exception as exc:
                primary_err = exc

        # Fallback: GitHub Releases API (/repos/<owner>/<repo>/releases/latest)
        if not resolved_repo or "/" not in resolved_repo:
            if primary_err is not None:
                raise primary_err
            return {"configured": False, "current": cur_ver, "latest": cur_ver, "update_available": False}

        rel = self._fetch_json(f"https://api.github.com/repos/{resolved_repo}/releases/latest")
        tag = str(rel.get("tag_name") or "").lstrip("vV")
        assets = rel.get("assets") or []

        selected_asset: dict[str, Any] | None = None
        asset_url = ""
        asset_name = ""
        fmt = "zip"
        installer_asset: dict[str, Any] | None = None
        installer_url = ""
        installer_name = ""

        for a in assets:
            name = str(a.get("name") or "")
            low = name.lower()
            if not asset_url and ("win" in low or "win64" in low) and low.endswith(".zip"):
                selected_asset = a
                asset_url = str(a.get("browser_download_url") or "")
                asset_name = name
                fmt = "zip"
            if not installer_url and low.endswith(".exe") and "setup" in low:
                installer_asset = a
                installer_url = str(a.get("browser_download_url") or "")
                installer_name = name

        if not asset_url and installer_url:
            selected_asset = installer_asset
            asset_url = installer_url
            asset_name = installer_name
            fmt = "exe"

        sha256 = self._resolve_asset_sha256_from_release(rel, selected_asset, asset_name)
        installer_sha256 = (
            sha256
            if installer_asset is selected_asset
            else self._resolve_asset_sha256_from_release(rel, installer_asset, installer_name)
        )
        return {
            "configured": True,
            "source": "github_api",
            "update_url": feed_url,
            "repo": resolved_repo,
            "current": cur_ver,
            "latest": tag or cur_ver,
            "update_available": bool(tag and is_newer_version(tag, cur_ver) and asset_url),
            "asset_name": asset_name,
            "download_url": asset_url,
            "sha256": sha256,
            "installer_url": installer_url,
            "installer_sha256": installer_sha256,
            "size": int((selected_asset or {}).get("size") or 0),
            "format": fmt,
            "notes": str(rel.get("name") or rel.get("body") or "").strip(),
            "release_url": str(rel.get("html_url") or ""),
        }

    # ---------------- Public check & update actions ----------------

    def check_now(self) -> dict[str, Any]:
        cfg = self._load_migrated_config()
        summary: dict[str, Any] = {"checked_at": int(time.time()), "errors": []}
        try:
            summary["core"] = self._check_singbox_latest(bool(cfg.get("include_prerelease", False)))
        except Exception as exc:
            summary["core"] = {"current": self._current_core_info()["version"], "error": str(exc), "update_available": False}
            summary["errors"].append(f"sing-box check: {exc}")

        try:
            summary["usque"] = self._check_usque_latest()
        except Exception as exc:
            summary["usque"] = {"current": self._current_usque_info()["version"], "error": str(exc), "update_available": False}

        try:
            summary["wintun"] = self._check_wintun_latest()
        except Exception as exc:
            summary["wintun"] = {"current": self._current_wintun_info()["version"], "error": str(exc), "update_available": False}
            summary["errors"].append(f"wintun check: {exc}")

        try:
            update_url = _normalize_app_update_url(
                cfg.get("app_update_url"),
                repo=str(cfg.get("app_repo") or ""),
            )
            summary["app"] = self._check_app_latest(
                repo=str(cfg.get("app_repo") or DEFAULT_APP_REPO),
                update_url=update_url,
            )
        except Exception as exc:
            summary["app"] = {
                "configured": True,
                "current": self._current_app_version(),
                "error": str(exc),
                "update_available": False,
            }
            summary["errors"].append(f"app check: {exc}")

        summary["rulesets"] = self._current_rulesets_info()

        cfg["last_checked_at"] = summary["checked_at"]
        cfg["last_check_summary"] = summary
        self.store.save(cfg)

        self.ctx.emit_log(
            "UPDATER",
            f"Update check complete — app: {summary['app'].get('current')} (latest {summary['app'].get('latest', '?')}), "
            f"sing-box: {summary['core'].get('current')} (latest {summary['core'].get('latest', '?')}), "
            f"wintun: {summary['wintun'].get('current')} (latest {summary['wintun'].get('latest', '?')}), "
            f"rule-sets: {summary['rulesets']['count']}",
        )
        return {"ok": True, "summary": summary, "state": self.get_state()}

    def _ensure_wintun_next_to(self, target_bin_dir: Path) -> None:
        target_dll = target_bin_dir / "wintun.dll"
        if target_dll.exists():
            return
        src = self._find_wintun_path()
        if src and src.exists():
            target_bin_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target_dll)

    def update_core(self, force: bool = False) -> dict[str, Any]:
        with self._lock:
            if self._busy:
                return {"ok": False, "error": "Another update is already in progress."}
            self._busy = True
        try:
            cfg = self.store.load()
            info = self._check_singbox_latest(bool(cfg.get("include_prerelease", False)))
            if not force and not info.get("update_available"):
                return {
                    "ok": True,
                    "updated": False,
                    "message": f"sing-box is already up to date ({info.get('current')}).",
                    "state": self.get_state(),
                }
            url = info.get("download_url")
            if not url:
                return {"ok": False, "error": "No Windows amd64 sing-box release zip found."}

            self.ctx.emit_log("UPDATER", f"Downloading sing-box {info['latest']} ({info.get('asset_name')})...")
            zip_bytes = self._fetch_bytes(url, timeout=90.0)

            with tempfile.TemporaryDirectory(prefix="modbox_core_upd_") as tmp_dir:
                tmp_path = Path(tmp_dir)
                extracted_exe: Path | None = None
                with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
                    for member in zf.namelist():
                        if member.lower().endswith("sing-box.exe"):
                            extracted_exe = tmp_path / "sing-box.exe"
                            extracted_exe.write_bytes(zf.read(member))
                            break
                if not extracted_exe or not extracted_exe.exists():
                    return {"ok": False, "error": "Downloaded archive did not contain sing-box.exe."}

                # Verify new binary runs cleanly before swapping
                chk = subprocess.run(
                    [str(extracted_exe), "version"],
                    capture_output=True,
                    text=True,
                    timeout=8,
                    creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
                )
                ver_out = (chk.stdout or chk.stderr or "").strip().splitlines()
                if chk.returncode != 0 or not ver_out or "sing-box" not in ver_out[0].lower():
                    return {"ok": False, "error": f"New sing-box binary failed verification: {chk.stderr or chk.stdout}"}

                # Always install updated core into writable data_dir/bin (works in Program Files too)
                target_bin = self.ctx.data_dir / "bin"
                target_bin.mkdir(parents=True, exist_ok=True)
                self._ensure_wintun_next_to(target_bin)
                target_exe = target_bin / "sing-box.exe"
                backup_exe = target_bin / "sing-box.exe.bak"

                was_connected = bool(self.ctx.runner and self.ctx.runner.is_running)
                if was_connected and self.ctx.runner:
                    self.ctx.emit_log("UPDATER", "Pausing VPN briefly to swap sing-box core...")
                    self.ctx.runner.disconnect()
                    time.sleep(0.4)

                try:
                    if target_exe.exists():
                        shutil.copy2(target_exe, backup_exe)
                    shutil.copy2(extracted_exe, target_exe)
                except Exception as swap_exc:
                    if backup_exe.exists() and not target_exe.exists():
                        shutil.copy2(backup_exe, target_exe)
                    return {"ok": False, "error": f"Failed to install sing-box.exe: {swap_exc}"}
                finally:
                    if backup_exe.exists():
                        try:
                            backup_exe.unlink()
                        except OSError:
                            pass

                if self.ctx.runner:
                    self.ctx.runner.invalidate_core_version_cache()

                reconnected_msg = ""
                if was_connected and self.ctx.runner:
                    r = self.ctx.runner.reconnect()
                    reconnected_msg = " & reconnected!" if r.get("ok") else f" (reconnect error: {r.get('error')})"

                self.ctx.emit_log("UPDATER", f"Updated sing-box core to {info['latest']}{reconnected_msg}")
                # Refresh cached summary
                cfg = self.store.load()
                summary = dict(cfg.get("last_check_summary") or {})
                summary["core"] = {**info, "current": info["latest"], "update_available": False}
                cfg["last_check_summary"] = summary
                self.store.save(cfg)
                return {
                    "ok": True,
                    "updated": True,
                    "version": info["latest"],
                    "message": f"Updated sing-box to {info['latest']}{reconnected_msg}",
                    "state": self.get_state(),
                }
        except Exception as exc:
            self.ctx.emit_log("ERROR", f"sing-box update failed: {exc}")
            return {"ok": False, "error": str(exc)}
        finally:
            with self._lock:
                self._busy = False

    def update_wintun(self, force: bool = False) -> dict[str, Any]:
        with self._lock:
            if self._busy:
                return {"ok": False, "error": "Another update is already in progress."}
            self._busy = True
        try:
            info = self._check_wintun_latest()
            if not force and not info.get("update_available"):
                return {
                    "ok": True,
                    "updated": False,
                    "message": f"Wintun driver is already up to date ({info.get('current')}).",
                    "state": self.get_state(),
                }
            url = info.get("download_url")
            if not url:
                return {"ok": False, "error": "Could not locate official Wintun download URL."}

            self.ctx.emit_log("UPDATER", f"Downloading Wintun {info['latest']}...")
            zip_bytes = self._fetch_bytes(url, timeout=45.0)
            dll_bytes: bytes | None = None
            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
                for member in zf.namelist():
                    norm = member.replace("\\", "/").lower()
                    if norm.endswith("amd64/wintun.dll"):
                        dll_bytes = zf.read(member)
                        break
            if not dll_bytes or not dll_bytes.startswith(b"MZ"):
                return {"ok": False, "error": "Downloaded Wintun archive did not contain a valid amd64 wintun.dll."}

            was_connected = bool(self.ctx.runner and self.ctx.runner.is_running)
            if was_connected and self.ctx.runner:
                self.ctx.runner.disconnect()
                time.sleep(0.4)

            # Update data_dir/bin/wintun.dll (and base_dir/bin/wintun.dll if writable)
            targets = [self.ctx.data_dir / "bin" / "wintun.dll"]
            base_dll = self.ctx.base_dir / "bin" / "wintun.dll"
            if base_dll.parent.exists():
                targets.append(base_dll)
            wrote_any = False
            for dst in targets:
                try:
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(dll_bytes)
                    wrote_any = True
                except OSError:
                    pass
            if not wrote_any:
                return {"ok": False, "error": "Could not write updated wintun.dll."}

            reconnected_msg = ""
            if was_connected and self.ctx.runner:
                r = self.ctx.runner.reconnect()
                reconnected_msg = " & reconnected!" if r.get("ok") else f" (reconnect error: {r.get('error')})"

            self.ctx.emit_log("UPDATER", f"Updated Wintun to {info['latest']}{reconnected_msg}")
            cfg = self.store.load()
            summary = dict(cfg.get("last_check_summary") or {})
            summary["wintun"] = {**info, "current": info["latest"], "update_available": False}
            cfg["last_check_summary"] = summary
            self.store.save(cfg)
            return {
                "ok": True,
                "updated": True,
                "version": info["latest"],
                "message": f"Updated Wintun to {info['latest']}{reconnected_msg}",
                "state": self.get_state(),
            }
        except Exception as exc:
            self.ctx.emit_log("ERROR", f"Wintun update failed: {exc}")
            return {"ok": False, "error": str(exc)}
        finally:
            with self._lock:
                self._busy = False

    def update_rulesets(self) -> dict[str, Any]:
        with self._lock:
            if self._busy:
                return {"ok": False, "error": "Another update is already in progress."}
            self._busy = True
        try:
            rs_dir = self._rulesets_dir()
            files = sorted(rs_dir.glob("*.srs"))
            if not files:
                return {
                    "ok": True,
                    "updated_count": 0,
                    "checked_count": 0,
                    "message": "No cached .srs rule-sets to update.",
                    "state": self.get_state(),
                }
            updated_count = 0
            errors: list[str] = []
            for f in files:
                url = _ruleset_url_for_filename(f.name)
                if not url:
                    continue
                try:
                    old_hash = hashlib.sha256(f.read_bytes()).hexdigest()
                    new_bytes = self._fetch_bytes(url, timeout=25.0)
                    if not new_bytes.startswith(b"SRS"):
                        errors.append(f"{f.name}: invalid SRS header")
                        continue
                    if hashlib.sha256(new_bytes).hexdigest() != old_hash:
                        tmp_f = f.with_suffix(".srs.tmp")
                        tmp_f.write_bytes(new_bytes)
                        os.replace(tmp_f, f)
                        updated_count += 1
                except Exception as exc:
                    errors.append(f"{f.name}: {exc}")

            cfg = self.store.load()
            cfg["last_rulesets_updated_at"] = int(time.time())
            self.store.save(cfg)

            reconnected_msg = ""
            if updated_count > 0 and self.ctx.runner and self.ctx.runner.is_running:
                r = self.ctx.runner.reconnect()
                reconnected_msg = " & reconnected!" if r.get("ok") else ""

            msg = (
                f"Refreshed {len(files)} rule-set(s) ({updated_count} changed){reconnected_msg}."
                if not errors
                else f"Refreshed {len(files)} rule-set(s) ({updated_count} changed, {len(errors)} error(s))."
            )
            self.ctx.emit_log("UPDATER", msg)
            return {
                "ok": len(errors) == 0,
                "updated_count": updated_count,
                "checked_count": len(files),
                "errors": errors,
                "message": msg,
                "state": self.get_state(),
            }
        finally:
            with self._lock:
                self._busy = False

    @staticmethod
    def _safe_extract_zip(zip_bytes: bytes, dest_dir: Path) -> Path:
        """Extract a release ZIP safely (anti-zip-slip) and unwrap single top-level folder if present."""
        if dest_dir.exists():
            shutil.rmtree(dest_dir, ignore_errors=True)
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest_resolved = dest_dir.resolve()
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            for info in zf.infolist():
                member_name = info.filename.replace("\\", "/")
                if not member_name or member_name.startswith("/") or ".." in Path(member_name).parts:
                    raise ValueError(f"Unsafe zip entry path: {info.filename}")
                out_path = (dest_dir / member_name).resolve()
                if dest_resolved != out_path and dest_resolved not in out_path.parents:
                    raise ValueError(f"Zip entry escapes staging directory: {info.filename}")
                if info.is_dir():
                    out_path.mkdir(parents=True, exist_ok=True)
                else:
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info, "r") as src, out_path.open("wb") as dst:
                        shutil.copyfileobj(src, dst)
        # Unwrap single nested directory (e.g. ModBoxVPN/ModBoxVPN.exe -> ModBoxVPN.exe)
        entries = list(dest_dir.iterdir())
        if len(entries) == 1 and entries[0].is_dir():
            return entries[0]
        return dest_dir

    @staticmethod
    def _build_windows_apply_script(
        stage_root: Path,
        target_dir: Path,
        pid: int,
        launch_exe: Path,
        launch_args: list[str],
        log_path: Path,
    ) -> str:
        """Generate a crash-safe PowerShell in-place updater script with rollback & auto-relaunch."""
        def ps_quote(s: str) -> str:
            return "'" + str(s).replace("'", "''") + "'"

        args_literal = "@(" + ", ".join(ps_quote(a) for a in launch_args) + ")"
        return f"""$ErrorActionPreference = 'Stop'
$Stage = {ps_quote(str(stage_root))}
$Target = {ps_quote(str(target_dir))}
$OldPid = {int(pid)}
$LaunchExe = {ps_quote(str(launch_exe))}
$LaunchArgs = {args_literal}
$LogFile = {ps_quote(str(log_path))}
$Backup = Join-Path (Split-Path -Parent $Stage) 'rollback_backup'
$SvcName = 'ModBoxVPNHelper'
$IsPortable = Test-Path (Join-Path $Target 'portable.txt')
$IsFrozenExe = [System.IO.Path]::GetFileName($LaunchExe).ToLowerInvariant() -eq 'modboxvpn.exe'
$HadHelperService = $false

function Log-Upd($msg) {{
  $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
  Add-Content -Path $LogFile -Value "[$ts] [APP-UPDATER] $msg" -ErrorAction SilentlyContinue
}}

function Start-RelaunchedApp {{
  if ($LaunchArgs.Count -gt 0) {{
    Start-Process -FilePath $LaunchExe -ArgumentList $LaunchArgs -WorkingDirectory $Target
  }} else {{
    try {{
      Start-Process -FilePath 'explorer.exe' -ArgumentList @('"' + $LaunchExe + '"')
    }} catch {{
      Start-Process -FilePath $LaunchExe -WorkingDirectory $Target
    }}
  }}
}}

try {{
  Log-Upd "Waiting for ModBox VPN PID $OldPid to exit..."
  for ($i = 0; $i -lt 40; $i++) {{
    if (-not (Get-Process -Id $OldPid -ErrorAction SilentlyContinue)) {{ break }}
    Start-Sleep -Milliseconds 350
  }}
  if (Get-Process -Id $OldPid -ErrorAction SilentlyContinue) {{
    Stop-Process -Id $OldPid -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 600
  }}

  if (-not $IsPortable -and ($IsFrozenExe -or (Test-Path (Join-Path $Target 'ModBoxVPN.exe')))) {{
    $svc = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
    $HadHelperService = ($null -ne $svc)
    if ($svc -and $svc.Status -ne 'Stopped') {{
      Log-Upd "Stopping $SvcName service before file copy..."
      & sc.exe stop $SvcName | Out-Null
      for ($s = 0; $s -lt 24; $s++) {{
        Start-Sleep -Milliseconds 350
        $svc = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
        if (-not $svc -or $svc.Status -eq 'Stopped') {{ break }}
      }}
    }}
    try {{
      $helperProcs = Get-CimInstance Win32_Process -Filter "Name = 'ModBoxVPN.exe'" -ErrorAction SilentlyContinue |
        Where-Object {{ $_.CommandLine -and $_.CommandLine -match '--helper-service' }}
      foreach ($hp in $helperProcs) {{
        Log-Upd "Stopping lingering helper process PID $($hp.ProcessId)..."
        Stop-Process -Id $hp.ProcessId -Force -ErrorAction SilentlyContinue
      }}
    }} catch {{}}
  }}

  Start-Sleep -Milliseconds 400

  if (Test-Path $Backup) {{ Remove-Item -Recurse -Force $Backup -ErrorAction SilentlyContinue }}
  New-Item -ItemType Directory -Path $Backup -Force | Out-Null

  $SkipTop = @('data', '.venv', 'venv', 'unins000.exe', 'unins000.dat', '.git', '__pycache__')
  $StagedItems = Get-ChildItem -Path $Stage -Force
  foreach ($item in $StagedItems) {{
    if ($SkipTop -contains $item.Name.ToLower()) {{ continue }}
    $dst = Join-Path $Target $item.Name
    if (Test-Path $dst) {{
      Copy-Item -Path $dst -Destination (Join-Path $Backup $item.Name) -Recurse -Force -ErrorAction SilentlyContinue
    }}
  }}

  function Copy-WithRetry($srcPath, $dstPath, [switch]$IsDir) {{
    $maxAttempts = 5
    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {{
      try {{
        if ($IsDir) {{
          if (-not (Test-Path $dstPath)) {{ New-Item -ItemType Directory -Path $dstPath -Force | Out-Null }}
          Copy-Item -Path (Join-Path $srcPath '*') -Destination $dstPath -Recurse -Force
        }} else {{
          Copy-Item -Path $srcPath -Destination $dstPath -Force
        }}
        return
      }} catch {{
        if ($attempt -ge $maxAttempts) {{ throw }}
        Log-Upd "Copy attempt $attempt failed for '$dstPath': $($_.Exception.Message). Retrying..."
        Start-Sleep -Milliseconds (500 * $attempt)
      }}
    }}
  }}

  foreach ($item in $StagedItems) {{
    if ($SkipTop -contains $item.Name.ToLower()) {{ continue }}
    $dst = Join-Path $Target $item.Name
    if ($item.PSIsContainer) {{
      Copy-WithRetry -srcPath $item.FullName -dstPath $dst -IsDir
    }} else {{
      Copy-WithRetry -srcPath $item.FullName -dstPath $dst
    }}
  }}

  if (-not $IsPortable -and $IsFrozenExe -and (Test-Path (Join-Path $Target 'ModBoxVPN.exe'))) {{
    try {{
      $TargetExe = Join-Path $Target 'ModBoxVPN.exe'
      $BinPathArg = '\"' + ($TargetExe -replace '"', '') + '\" --helper-service'
      $existingSvc = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
      if ($existingSvc) {{
        Log-Upd "Updating $SvcName service configuration..."
        & sc.exe config $SvcName binPath= $BinPathArg start= auto DisplayName= "ModBox VPN Helper Service" | Out-Null
      }} else {{
        Log-Upd "Installing $SvcName service..."
        & sc.exe create $SvcName binPath= $BinPathArg start= auto DisplayName= "ModBox VPN Helper Service" | Out-Null
      }}
      & sc.exe description $SvcName "Privileged TUN and WFP Kill Switch helper for ModBox VPN" | Out-Null
      & sc.exe failure $SvcName reset= 86400 actions= restart/3000/restart/5000/restart/10000 | Out-Null
      & sc.exe start $SvcName | Out-Null
      for ($w = 0; $w -lt 20; $w++) {{
        Start-Sleep -Milliseconds 350
        $chkSvc = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
        if ($chkSvc -and $chkSvc.Status -eq 'Running') {{
          Log-Upd "$SvcName service is Running."
          break
        }}
      }}
    }} catch {{
      Log-Upd "WARNING: Failed to configure/start $SvcName service: $($_.Exception.Message)"
    }}
  }}

  Log-Upd "In-place app update completed successfully. Relaunching ModBox VPN..."
  Start-RelaunchedApp
  Start-Sleep -Seconds 2
  Remove-Item -Recurse -Force $Stage -ErrorAction SilentlyContinue
  Remove-Item -Recurse -Force $Backup -ErrorAction SilentlyContinue
}} catch {{
  Log-Upd "ERROR applying update: $($_.Exception.Message). Rolling back..."
  try {{
    if (Test-Path $Backup) {{
      foreach ($b in (Get-ChildItem -Path $Backup -Force)) {{
        $dst = Join-Path $Target $b.Name
        if ($b.PSIsContainer) {{
          if (-not (Test-Path $dst)) {{ New-Item -ItemType Directory -Path $dst -Force | Out-Null }}
          Copy-Item -Path (Join-Path $b.FullName '*') -Destination $dst -Recurse -Force -ErrorAction SilentlyContinue
        }} else {{
          Copy-Item -Path $b.FullName -Destination $dst -Force -ErrorAction SilentlyContinue
        }}
      }}
    }}
  }} catch {{}}
  if ($HadHelperService -and -not $IsPortable) {{
    try {{ & sc.exe start $SvcName | Out-Null }} catch {{}}
  }}
  if (Test-Path $LaunchExe) {{
    try {{ Start-RelaunchedApp }} catch {{}}
  }}
}}
"""

    def update_usque(self, force: bool = False) -> dict[str, Any]:
        with self._lock:
            if self._busy:
                return {"ok": False, "error": "Another update is already in progress."}
            self._busy = True
        try:
            info = self._check_usque_latest()
            if not force and not info.get("update_available"):
                return {
                    "ok": True,
                    "updated": False,
                    "message": f"usque MASQUE core is up to date ({info.get('current')}).",
                    "state": self.get_state(),
                }
            url = info.get("download_url")
            if not url:
                return {"ok": False, "error": "No Windows amd64 usque release zip found."}
            self.ctx.emit_log("UPDATER", f"Downloading usque {info['latest']}...")
            zip_bytes = self._fetch_bytes(url, timeout=60.0)
            with tempfile.TemporaryDirectory(prefix="modbox_usque_upd_") as tmp_dir:
                tmp_path = Path(tmp_dir)
                extracted_exe: Path | None = None
                with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
                    for member in zf.namelist():
                        if member.lower().endswith("usque.exe"):
                            exe_bytes = zf.read(member)
                            if exe_bytes.startswith(b"MZ"):
                                extracted_exe = tmp_path / "usque.exe"
                                extracted_exe.write_bytes(exe_bytes)
                            break
                if not extracted_exe or not extracted_exe.exists():
                    return {"ok": False, "error": "Downloaded archive did not contain a valid usque.exe."}

                chk = subprocess.run(
                    [str(extracted_exe), "--help"],
                    capture_output=True,
                    text=True,
                    timeout=8,
                    creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
                    cwd=str(tmp_path),
                )
                help_out = (chk.stdout or chk.stderr or "").strip()
                if chk.returncode != 0 or not help_out:
                    return {"ok": False, "error": f"New usque binary failed verification: {chk.stderr or chk.stdout}"}
                try:
                    if extracted_exe.stat().st_size >= 65_536 and not probe_usque_version(extracted_exe, fallback=""):
                        return {"ok": False, "error": "New usque binary failed version probe."}
                except OSError:
                    pass

                target_bin = self.ctx.data_dir / "bin"
                target_bin.mkdir(parents=True, exist_ok=True)
                target_exe = target_bin / "usque.exe"
                staging_exe = target_bin / "usque.exe.new"
                backup_exe = target_bin / "usque.exe.bak"
                ver_file = target_bin / ".usque_version"

                was_connected = bool(self.ctx.runner and self.ctx.runner.is_running)
                if was_connected and self.ctx.runner:
                    self.ctx.runner.disconnect()
                    time.sleep(0.4)

                try:
                    shutil.copy2(extracted_exe, staging_exe)
                    if target_exe.exists():
                        shutil.copy2(target_exe, backup_exe)
                    os.replace(staging_exe, target_exe)
                    installed_ver = probe_usque_version(target_exe, fallback=str(info["latest"]))
                    tmp_ver = target_bin / ".usque_version.tmp"
                    tmp_ver.write_text(str(installed_ver or info["latest"]), encoding="utf-8")
                    os.replace(tmp_ver, ver_file)
                except Exception as swap_exc:
                    if staging_exe.exists():
                        try:
                            staging_exe.unlink()
                        except OSError:
                            pass
                    if backup_exe.exists():
                        try:
                            os.replace(backup_exe, target_exe)
                        except OSError:
                            pass
                    return {"ok": False, "error": f"Failed to install usque.exe: {swap_exc}"}
                finally:
                    if backup_exe.exists():
                        try:
                            backup_exe.unlink()
                        except OSError:
                            pass

            reconnected_msg = ""
            if was_connected and self.ctx.runner:
                r = self.ctx.runner.reconnect()
                reconnected_msg = " & reconnected!" if r.get("ok") else ""

            installed_ver = probe_usque_version(target_exe, version_file=ver_file, fallback=str(info["latest"]))
            cfg = self.store.load()
            summary = dict(cfg.get("last_check_summary") or {})
            summary["usque"] = {**info, "current": installed_ver, "update_available": False}
            cfg["last_check_summary"] = summary
            self.store.save(cfg)

            self.ctx.emit_log("UPDATER", f"Updated usque MASQUE core to {installed_ver}{reconnected_msg}")
            return {
                "ok": True,
                "updated": True,
                "version": installed_ver,
                "message": f"Updated usque to {installed_ver}{reconnected_msg}",
                "state": self.get_state(),
            }
        except Exception as exc:
            self.ctx.emit_log("ERROR", f"usque update failed: {exc}")
            return {"ok": False, "error": str(exc)}
        finally:
            with self._lock:
                self._busy = False

    def update_app(self, force: bool = False, allow_unverified: bool = False) -> dict[str, Any]:
        with self._lock:
            if self._busy:
                return {"ok": False, "error": "Another update is already in progress."}
            self._busy = True
        try:
            cfg = self._load_migrated_config()
            repo = str(cfg.get("app_repo") or DEFAULT_APP_REPO).strip()
            update_url = _normalize_app_update_url(cfg.get("app_update_url"), repo=repo)
            if not update_url and not repo:
                return {"ok": False, "error": "No App Update Server URL configured in Updates settings."}

            info = self._check_app_latest(repo=repo, update_url=update_url)
            if not force and not info.get("update_available"):
                return {
                    "ok": True,
                    "updated": False,
                    "message": f"ModBox VPN is already up to date (v{info.get('current')}).",
                    "state": self.get_state(),
                }
            url = str(info.get("download_url") or "").strip()
            if not url:
                return {"ok": False, "error": "No downloadable Windows app release found on GitHub Releases."}

            latest = str(info.get("latest") or "latest")
            fmt = str(info.get("format") or ("zip" if url.lower().endswith(".zip") else "exe")).lower()
            expected_sha = str(info.get("sha256") or "").strip().lower()

            if not allow_unverified and not _is_valid_sha256(expected_sha):
                self.ctx.emit_log("ERROR", f"Refusing unverified update for ModBox VPN v{latest}: missing or invalid SHA-256.")
                return {
                    "ok": False,
                    "error": "Refusing unverified app update: missing or invalid SHA-256 checksum.",
                }

            self.ctx.emit_log("UPDATER", f"Downloading ModBox VPN v{latest} ({info.get('asset_name') or fmt})...")
            payload = self._fetch_bytes(url, timeout=180.0)
            if not payload:
                return {"ok": False, "error": "Downloaded empty app update payload."}

            actual_sha = hashlib.sha256(payload).hexdigest().lower()
            if not allow_unverified or expected_sha:
                if actual_sha != expected_sha:
                    return {
                        "ok": False,
                        "error": f"SHA-256 verification failed (expected {expected_sha[:12]}..., got {actual_sha[:12]}...).",
                    }

            if fmt == "zip" or url.lower().endswith(".zip"):
                stage_parent = self.ctx.data_dir / "update_stage"
                stage_dir = stage_parent / f"v{latest}"
                payload_root = self._safe_extract_zip(payload, stage_dir)
                is_frozen = bool(getattr(sys, "frozen", False))
                expected_entry = "ModBoxVPN.exe" if is_frozen else "app.py"
                if not (payload_root / expected_entry).exists():
                    # Also allow frozen bundle applied onto frozen dir or dev bundle with ui/index.html
                    if not (payload_root / "ui" / "index.html").exists():
                        return {
                            "ok": False,
                            "error": f"Update archive missing expected file '{expected_entry}'.",
                        }

                if self.ctx.runner and self.ctx.runner.is_running:
                    self.ctx.emit_log("UPDATER", "Disconnecting VPN cleanly before applying in-place app update...")
                    self.ctx.runner.disconnect()
                    time.sleep(0.4)

                target_dir = self.ctx.base_dir.resolve()
                launch_exe = Path(sys.executable).resolve()
                launch_args = [] if is_frozen else [str((self.ctx.base_dir / "app.py").resolve())]
                ps_script = self._build_windows_apply_script(
                    stage_root=payload_root,
                    target_dir=target_dir,
                    pid=os.getpid(),
                    launch_exe=launch_exe,
                    launch_args=launch_args,
                    log_path=self.ctx.data_dir / "startup.log",
                )
                script_path = stage_parent / "apply_update.ps1"
                script_path.write_text(ps_script, encoding="utf-8")

                if os.name == "nt":
                    ps_exe = _resolve_powershell_exe()
                    apply_log_path = stage_parent / "apply_update.log"

                    try:
                        currently_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
                    except Exception:
                        currently_admin = False

                    needs_elevation = False
                    if not currently_admin:
                        target_writable = False
                        probe = target_dir / f".modbox_write_probe_{os.getpid()}"
                        try:
                            probe.write_bytes(b"")
                            probe.unlink(missing_ok=True)
                            target_writable = True
                        except OSError:
                            target_writable = False
                        is_portable = (target_dir / "portable.txt").exists()
                        needs_elevation = (not target_writable) or (is_frozen and not is_portable)

                    if needs_elevation:
                        ps_args = (
                            f'-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{script_path}"'
                        )
                        rc = int(
                            ctypes.windll.shell32.ShellExecuteW(
                                None,
                                "runas",
                                ps_exe,
                                ps_args,
                                str(stage_parent),
                                0,
                            )
                        )
                        if rc <= 32:
                            self.ctx.emit_log(
                                "ERROR",
                                f"Elevated update launch cancelled or failed (ShellExecuteW code {rc}).",
                            )
                            return {
                                "ok": False,
                                "error": f"Administrator permission is required to complete the update (UAC cancelled or failed, code {rc}).",
                            }
                    else:
                        with apply_log_path.open("ab") as log_fh:
                            proc = subprocess.Popen(
                                [
                                    ps_exe,
                                    "-NoProfile",
                                    "-ExecutionPolicy",
                                    "Bypass",
                                    "-WindowStyle",
                                    "Hidden",
                                    "-File",
                                    str(script_path),
                                ],
                                stdin=subprocess.DEVNULL,
                                stdout=log_fh,
                                stderr=subprocess.STDOUT,
                                creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
                                close_fds=False,
                            )
                        if proc is not None and hasattr(proc, "poll"):
                            time.sleep(0.25)
                            rc = proc.poll()
                            if rc is not None and rc != 0:
                                self.ctx.emit_log("ERROR", f"Updater helper exited immediately with code {rc}.")
                                return {
                                    "ok": False,
                                    "error": f"Updater process exited immediately (code {rc}). Check {apply_log_path}.",
                                }

                    bridge = getattr(self.ctx, "api_bridge", None)
                    if bridge and hasattr(bridge, "quit_app"):
                        threading.Timer(0.8, bridge.quit_app).start()

                self.ctx.emit_log("UPDATER", f"Staged ModBox VPN v{latest} in-place update; restarting automatically...")
                return {
                    "ok": True,
                    "updated": True,
                    "restarting": True,
                    "version": latest,
                    "message": f"Applying ModBox VPN v{latest} in place & restarting automatically...",
                }

            # Fallback: silent Inno Setup upgrade (no wizard)
            dst = Path(tempfile.gettempdir()) / f"ModBoxVPN-Setup-{latest}.exe"
            dst.write_bytes(payload)
            if os.name == "nt":
                subprocess.Popen(
                    [str(dst), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-"],
                    creationflags=DETACHED_PROCESS,
                )
            return {"ok": True, "updated": True, "message": f"Running silent in-place update ({dst.name})..."}
        except Exception as exc:
            self.ctx.emit_log("ERROR", f"App update failed: {exc}")
            return {"ok": False, "error": str(exc)}
        finally:
            with self._lock:
                self._busy = False

    def update_all(self) -> dict[str, Any]:
        msgs: list[str] = []
        c = self.update_core(force=False)
        msgs.append(c.get("message") or c.get("error") or "")
        w = self.update_wintun(force=False)
        msgs.append(w.get("message") or w.get("error") or "")
        r = self.update_rulesets()
        msgs.append(r.get("message") or r.get("error") or "")
        ok = bool(c.get("ok") and w.get("ok") and r.get("ok"))
        return {"ok": ok, "message": " ".join(m for m in msgs if m), "state": self.get_state()}

    # ---------------- Background auto-update scheduler ----------------

    def _background_loop(self) -> None:
        # Wait 20s after boot so app startup & initial connection stay snappy
        if self._stop_event.wait(20.0):
            return
        while not self._stop_event.is_set():
            try:
                cfg = self.store.load()
                if cfg.get("auto_check", True):
                    interval_sec = max(1, int(cfg.get("check_interval_hours", 24))) * 3600
                    last_ts = int(cfg.get("last_checked_at") or 0)
                    if time.time() - last_ts >= interval_sec:
                        chk = self.check_now()
                        summary = chk.get("summary") or {}
                        if cfg.get("auto_update_core", True) and (summary.get("core") or {}).get("update_available"):
                            self.update_core(force=False)
                        if cfg.get("auto_update_wintun", True) and (summary.get("wintun") or {}).get("update_available"):
                            self.update_wintun(force=False)
                        if cfg.get("auto_update_rulesets", True):
                            self.update_rulesets()
            except Exception as exc:
                self.ctx.emit_log("UPDATER", f"Background update check error: {exc}")
            # Wake up every 15 minutes to re-evaluate interval
            if self._stop_event.wait(900.0):
                break

    def on_start(self) -> None:
        self._stop_event.clear()
        self._bg_thread = threading.Thread(target=self._background_loop, daemon=True, name="modbox-updater")
        self._bg_thread.start()

    def on_shutdown(self) -> None:
        self._stop_event.set()

    # ---------------- Settings & API ----------------

    def save_settings(self, patch: dict[str, Any]) -> dict[str, Any]:
        cur = self._load_migrated_config()
        for bk in ("auto_check", "auto_update_core", "auto_update_wintun", "auto_update_rulesets", "include_prerelease"):
            if bk in patch:
                cur[bk] = bool(patch[bk])
        if "check_interval_hours" in patch:
            try:
                cur["check_interval_hours"] = max(1, min(720, int(patch["check_interval_hours"])))
            except (TypeError, ValueError):
                pass
        if "app_repo" in patch:
            cur["app_repo"] = str(patch["app_repo"] or "").strip().strip("/")
        if "app_update_url" in patch:
            cur["app_update_url"] = _normalize_app_update_url(
                patch.get("app_update_url"),
                repo=str(cur.get("app_repo") or ""),
            )
        self.store.save(cur)
        self.ctx.emit_log("UPDATER", "Auto-update settings saved.")
        return {"ok": True, "state": self.get_state()}

    def get_state(self) -> dict[str, Any]:
        cfg = self._load_migrated_config()
        summary, summary_changed = self._reconcile_summary_with_installed(cfg.get("last_check_summary") or {})
        if summary_changed:
            cfg["last_check_summary"] = summary
            self.store.save(cfg)
        return {
            "settings": {
                "auto_check": bool(cfg.get("auto_check", True)),
                "auto_update_core": bool(cfg.get("auto_update_core", True)),
                "auto_update_wintun": bool(cfg.get("auto_update_wintun", True)),
                "auto_update_rulesets": bool(cfg.get("auto_update_rulesets", True)),
                "include_prerelease": bool(cfg.get("include_prerelease", False)),
                "check_interval_hours": int(cfg.get("check_interval_hours", 24)),
                "app_update_url": _normalize_app_update_url(
                    cfg.get("app_update_url"),
                    repo=str(cfg.get("app_repo") or ""),
                ),
                "app_repo": str(cfg.get("app_repo") or DEFAULT_APP_REPO),
            },
            "core": self._current_core_info(),
            "usque": self._current_usque_info(),
            "wintun": self._current_wintun_info(),
            "rulesets": self._current_rulesets_info(),
            "app_version": self._current_app_version(),
            "last_checked_at": int(cfg.get("last_checked_at") or 0),
            "last_rulesets_updated_at": int(cfg.get("last_rulesets_updated_at") or 0),
            "last_check_summary": summary,
            "busy": self._busy,
        }

    def get_status(self) -> dict[str, Any]:
        cfg = self._load_migrated_config()
        summary, summary_changed = self._reconcile_summary_with_installed(cfg.get("last_check_summary") or {})
        if summary_changed:
            cfg["last_check_summary"] = summary
            self.store.save(cfg)
        app_sum = summary.get("app") or {}
        cur_ver = self._current_app_version()
        raw_latest = str(app_sum.get("latest") or "").strip().lstrip("vV")
        app_avail = bool(
            app_sum.get("update_available")
            and raw_latest
            and is_newer_version(raw_latest, cur_ver)
        )
        return {
            "enabled": True,
            "auto_check": bool(cfg.get("auto_check", True)),
            "app_update_available": app_avail,
            "app_update_latest": raw_latest if app_avail else "",
            "app_update_notes": str(app_sum.get("notes") or "") if app_avail else "",
            "core_update_available": bool((summary.get("core") or {}).get("update_available")),
            "wintun_update_available": bool((summary.get("wintun") or {}).get("update_available")),
        }

    def get_api(self) -> dict[str, Any]:
        return {
            "updater_get_state": self.get_state,
            "updater_save_settings": self.save_settings,
            "updater_check_now": self.check_now,
            "updater_update_core": self.update_core,
            "updater_update_usque": self.update_usque,
            "updater_update_wintun": self.update_wintun,
            "updater_update_rulesets": self.update_rulesets,
            "updater_update_app": self.update_app,
            "updater_update_all": self.update_all,
        }
