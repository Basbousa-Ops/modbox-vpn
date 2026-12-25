"""App + Website/Domain/IP Split Tunneling module.

Upgrades House VPN's app-only split tunneling so users can route BOTH:
  - Apps (`process_name`, with live running-process picker)
  - Websites / Domains / IPs (`domain_suffix`, `domain`, `domain_keyword`, `ip_cidr`)

Supports 3 global modes (`global`, `bypass`, `proxy_only`) PLUS per-rule explicit
overrides (`mode`, `direct`, `proxy`, `block`, `profile`) so you can exclude specific
websites, block apps/domains, or route individual apps/websites to another saved server
config even while staying in Global Protection mode!
"""

from __future__ import annotations

import ipaddress
import re
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import psutil

from core.storage import JsonStore
from modules.base import BaseModule


VALID_RULE_ACTIONS = ("mode", "direct", "proxy", "block", "profile")

DEFAULT_SPLIT_DATA: dict[str, Any] = {
    "mode": "global",  # "global" | "bypass" | "proxy_only"
    "apps": [],        # [{"id", "name", "exe", "action": "mode"|"direct"|"proxy"|"block"|"profile", "target_profile_id": "", "enabled": True}]
    "websites": [],    # [{"id", "value", "match_type": "domain_suffix"|"domain"|"domain_keyword"|"ip_cidr"|"rule_set", "action": "mode"|"direct"|"proxy"|"block"|"profile", "target_profile_id": "", "note", "enabled": True}]
}


def _parse_rule_action(
    action: str,
    target_profile_id: str = "",
    *,
    fallback: str | None = None,
) -> tuple[str, str, str | None]:
    """Parse rule action (including 'profile:<id>' shorthand) into (action, target_profile_id, error)."""
    raw_action = (action or "").strip()
    target_id = (target_profile_id or "").strip()

    if raw_action.lower().startswith("profile:"):
        parsed_id = raw_action.split(":", 1)[1].strip()
        act = "profile"
        if parsed_id:
            target_id = parsed_id
    else:
        act = raw_action.lower()

    if not act and fallback is not None:
        act = fallback

    if act not in VALID_RULE_ACTIONS:
        if fallback is not None:
            act = fallback
        else:
            return "", "", "Invalid action."

    if act == "profile":
        if not target_id:
            return "profile", "", "Select a target server config."
        return "profile", target_id, None

    return act, "", None


def normalize_website_input(raw: str, requested_type: str = "auto") -> tuple[str, str]:
    """Normalize user input like 'https://www.youtube.com/watch?v=1' -> ('youtube.com', 'domain_suffix')."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("Website / domain / IP cannot be empty.")

    # Explicit prefix notation (e.g., domain:foo.com, full:a.b.com, keyword:ads, ip:1.2.3.4)
    low = text.lower()
    if low.startswith("full:") or low.startswith("exact:"):
        val = text.split(":", 1)[1].strip().lower().lstrip(".")
        return val, "domain"
    if low.startswith("domain:") or low.startswith("suffix:"):
        val = text.split(":", 1)[1].strip().lower().lstrip(".")
        return val, "domain_suffix"
    if low.startswith("keyword:"):
        val = text.split(":", 1)[1].strip().lower()
        return val, "domain_keyword"
    if low.startswith("ip:") or low.startswith("cidr:"):
        val = text.split(":", 1)[1].strip()
        return _normalize_ip_cidr(val), "ip_cidr"
    if low.startswith("geosite:") or low.startswith("geoip:"):
        prefix, tag = low.split(":", 1)
        tag = tag.strip()
        if not tag or not re.match(r"^[a-z0-9@._-]+$", tag):
            raise ValueError(f"Invalid {prefix} tag: '{raw}'")
        return f"{prefix}:{tag}", "rule_set"
    if low.startswith("geosite-") or low.startswith("geoip-"):
        prefix, tag = low.split("-", 1)
        tag = tag.strip().removesuffix(".srs")
        if not tag or not re.match(r"^[a-z0-9@._-]+$", tag):
            raise ValueError(f"Invalid rule_set tag: '{raw}'")
        return f"{prefix}:{tag}", "rule_set"
    if requested_type == "rule_set":
        tag = low.strip().removesuffix(".srs")
        if not tag or not re.match(r"^[a-z0-9@._-]+$", tag):
            raise ValueError(f"Invalid rule_set tag: '{raw}'")
        return f"geosite:{tag}", "rule_set"

    # Strip URL scheme / path if user pasted a full URL
    candidate = text
    if "://" in candidate:
        parsed = urlparse(candidate)
        candidate = parsed.hostname or candidate
    elif "/" in candidate:
        # Could be CIDR (e.g. 192.168.1.0/24) OR bare URL path (youtube.com/watch)
        try:
            return _normalize_ip_cidr(candidate), "ip_cidr"
        except ValueError:
            candidate = candidate.split("/", 1)[0]

    # Strip port if present on non-IPv6
    if ":" in candidate and candidate.count(":") == 1:
        host_part, port_part = candidate.rsplit(":", 1)
        if port_part.isdigit():
            candidate = host_part

    candidate = candidate.strip()

    # Check if IP or CIDR
    try:
        cidr = _normalize_ip_cidr(candidate)
        if requested_type in ("auto", "ip_cidr"):
            return cidr, "ip_cidr"
    except ValueError:
        pass

    # Clean wildcard/leading dot
    had_wildcard = candidate.startswith("*.") or candidate.startswith(".")
    clean = candidate.lower().lstrip("*").lstrip(".")
    if clean.startswith("www.") and requested_type in ("auto", "domain_suffix") and clean.count(".") >= 2:
        clean = clean[4:]

    if not clean or not re.match(r"^[a-z0-9._-]+$", clean):
        raise ValueError(f"Invalid domain, keyword, or IP: '{raw}'")

    if requested_type in ("domain", "domain_suffix", "domain_keyword", "ip_cidr"):
        if requested_type == "ip_cidr":
            return _normalize_ip_cidr(candidate), "ip_cidr"
        return clean, requested_type

    if had_wildcard or "." in clean:
        return clean, "domain_suffix"
    return clean, "domain_keyword"


def _normalize_ip_cidr(value: str) -> str:
    val = value.strip()
    if "/" in val:
        net = ipaddress.ip_network(val, strict=False)
        return str(net)
    ip_obj = ipaddress.ip_address(val)
    return f"{ip_obj}/32" if ip_obj.version == 4 else f"{ip_obj}/128"


def rule_set_tag_and_url(value: str) -> tuple[str, str] | None:
    """Map 'geosite:youtube' or 'geoip:eg' to (sing-box tag, SagerNet .srs URL)."""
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
    return None


def ensure_rule_set_cached(value: str, rule_sets_dir: Path, timeout: float = 10.0) -> Path | None:
    """Best-effort download of a SagerNet .srs binary rule-set to local cache."""
    info = rule_set_tag_and_url(value)
    if not info:
        return None
    tag, url = info
    rule_sets_dir.mkdir(parents=True, exist_ok=True)
    dst = rule_sets_dir / f"{tag}.srs"
    if dst.exists() and dst.stat().st_size > 8:
        return dst
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "ModBoxVPN/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
        if raw.startswith(b"SRS"):
            dst.write_bytes(raw)
            return dst
    except Exception:
        pass
    return None


class SplitTunnelModule(BaseModule):
    """Unified App + Website/Domain/IP Split Tunneling module."""

    module_id = "split_tunnel"
    display_name = "Split Tunneling"

    def __init__(self, ctx, manifest_entry):
        super().__init__(ctx, manifest_entry)
        self.store = JsonStore(ctx.data_dir / "split_tunnel.json", DEFAULT_SPLIT_DATA)
        self.rule_sets_dir = ctx.data_dir / "rule_sets"
        self._migration_marker = ctx.data_dir / ".migrated_no_default_porn"
        self._apps_cache: list[dict[str, Any]] | None = None
        self._apps_cache_ts: float = 0.0
        self._migrate_legacy_default_porn()

    def _migrate_legacy_default_porn(self) -> None:
        """One-time migration removing auto-seeded legacy porn rule and unreferenced .srs."""
        if self._migration_marker.exists():
            return
        data = self.store.load()
        websites = data.get("websites")
        changed = False
        if isinstance(websites, list):
            filtered = [
                w
                for w in websites
                if not (
                    isinstance(w, dict)
                    and w.get("id") == "35d2fd7f10"
                    and str(w.get("value") or "").strip().lower() == "geosite:category-porn"
                )
            ]
            if len(filtered) != len(websites):
                data["websites"] = filtered
                self.store.save(data)
                changed = True
            remaining_websites = filtered
        else:
            remaining_websites = []

        still_referenced = any(
            isinstance(w, dict)
            and str(w.get("value") or "").strip().lower()
            in ("geosite:category-porn", "geosite-category-porn", "geosite-category-porn.srs")
            for w in remaining_websites
        )
        if not still_referenced:
            for candidate in (
                self.rule_sets_dir / "geosite-category-porn.srs",
                self.ctx.base_dir / "rule_sets" / "geosite-category-porn.srs",
            ):
                try:
                    if candidate.exists() and candidate.is_file():
                        candidate.unlink()
                except OSError:
                    pass

        try:
            self._migration_marker.parent.mkdir(parents=True, exist_ok=True)
            self._migration_marker.write_text("1\n", encoding="utf-8")
        except OSError:
            pass
        if changed:
            try:
                self.ctx.emit_log("SYSTEM", "Removed legacy default geosite:category-porn rule.")
            except Exception:
                pass

    def _load_data(self) -> dict[str, Any]:
        if not self._migration_marker.exists():
            self._migrate_legacy_default_porn()
        data = self.store.load()
        for key in ("apps", "websites"):
            items = data.get(key)
            if not isinstance(items, list):
                data[key] = []
                continue
            for item in items:
                if isinstance(item, dict):
                    act, tid, _err = _parse_rule_action(
                        str(item.get("action") or "mode"),
                        str(item.get("target_profile_id") or ""),
                        fallback="mode",
                    )
                    if act == "profile":
                        item["action"] = "profile"
                        item["target_profile_id"] = tid
                    else:
                        item["target_profile_id"] = ""
        return data

    def contribute_config(self, config_inputs: dict[str, Any]) -> None:
        data = dict(self._load_data())
        data["rule_sets_dir"] = str(self.rule_sets_dir)
        config_inputs["split_tunnel"] = data

    def get_status(self) -> dict[str, Any]:
        data = self._load_data()
        return {
            "enabled": True,
            "mode": data.get("mode", "global"),
            "app_count": len([a for a in data.get("apps", []) if a.get("enabled", True)]),
            "website_count": len([w for w in data.get("websites", []) if w.get("enabled", True)]),
        }

    def get_config(self) -> dict[str, Any]:
        return self._load_data()

    def set_mode(self, mode: str) -> dict[str, Any]:
        mode = (mode or "global").lower()
        if mode not in ("global", "bypass", "proxy_only"):
            return {"ok": False, "error": "Mode must be 'global', 'bypass', or 'proxy_only'."}
        data = self._load_data()
        data["mode"] = mode
        self.store.save(data)
        self.ctx.emit_log("SYSTEM", f"Split tunneling mode set to '{mode}'.")
        return {"ok": True, "data": data}

    def add_app(
        self,
        exe: str,
        name: str = "",
        action: str = "mode",
        target_profile_id: str = "",
    ) -> dict[str, Any]:
        exe_clean = (exe or "").strip().replace("/", "\\").split("\\")[-1]
        if not exe_clean:
            return {"ok": False, "error": "Executable name (e.g. chrome.exe) is required."}
        if not exe_clean.lower().endswith(".exe") and "." not in exe_clean:
            exe_clean = f"{exe_clean}.exe"

        resolved_action, resolved_target_id, err = _parse_rule_action(
            action, target_profile_id, fallback="mode"
        )
        if err:
            return {"ok": False, "error": err}

        data = self._load_data()
        for existing in data["apps"]:
            if existing["exe"].lower() == exe_clean.lower():
                existing["action"] = resolved_action
                existing["target_profile_id"] = resolved_target_id
                existing["enabled"] = True
                if name:
                    existing["name"] = name.strip()
                self.store.save(data)
                return {"ok": True, "data": data, "updated": True}

        data["apps"].append(
            {
                "id": uuid.uuid4().hex[:10],
                "name": (name or exe_clean.removesuffix(".exe").removesuffix(".EXE")).strip(),
                "exe": exe_clean,
                "action": resolved_action,
                "target_profile_id": resolved_target_id,
                "enabled": True,
            }
        )
        self.store.save(data)
        return {"ok": True, "data": data}

    def toggle_app(self, item_id: str, enabled: bool) -> dict[str, Any]:
        data = self._load_data()
        for item in data["apps"]:
            if item["id"] == item_id:
                item["enabled"] = bool(enabled)
                self.store.save(data)
                return {"ok": True, "data": data}
        return {"ok": False, "error": "App rule not found."}

    def update_app_action(
        self,
        item_id: str,
        action: str,
        target_profile_id: str = "",
    ) -> dict[str, Any]:
        resolved_action, resolved_target_id, err = _parse_rule_action(
            action, target_profile_id, fallback=None
        )
        if err:
            return {"ok": False, "error": err}
        data = self._load_data()
        for item in data["apps"]:
            if item["id"] == item_id:
                item["action"] = resolved_action
                item["target_profile_id"] = resolved_target_id
                self.store.save(data)
                return {"ok": True, "data": data}
        return {"ok": False, "error": "App rule not found."}

    def remove_app(self, item_id: str) -> dict[str, Any]:
        data = self._load_data()
        data["apps"] = [a for a in data["apps"] if a.get("id") != item_id]
        self.store.save(data)
        return {"ok": True, "data": data}

    def add_website(
        self,
        raw_value: str,
        match_type: str = "auto",
        action: str = "direct",
        note: str = "",
        target_profile_id: str = "",
    ) -> dict[str, Any]:
        """Add one or multiple (newline/comma-separated) websites/domains/IPs."""
        resolved_action, resolved_target_id, err = _parse_rule_action(
            action, target_profile_id, fallback="direct"
        )
        if err:
            return {"ok": False, "error": err}

        tokens = [t.strip() for t in re.split(r"[\r\n,;]+", raw_value or "") if t.strip()]
        if not tokens:
            return {"ok": False, "error": "Enter at least one website, domain, or IP/CIDR."}

        data = self._load_data()
        added = 0
        errors: list[str] = []
        for token in tokens:
            try:
                value, resolved_type = normalize_website_input(token, match_type)
            except ValueError as exc:
                errors.append(str(exc))
                continue

            dup = next(
                (
                    w
                    for w in data["websites"]
                    if w["value"].lower() == value.lower() and w["match_type"] == resolved_type
                ),
                None,
            )
            if dup:
                dup["action"] = resolved_action
                dup["target_profile_id"] = resolved_target_id
                dup["enabled"] = True
                if note:
                    dup["note"] = note.strip()
            else:
                data["websites"].append(
                    {
                        "id": uuid.uuid4().hex[:10],
                        "value": value,
                        "match_type": resolved_type,
                        "action": resolved_action,
                        "target_profile_id": resolved_target_id,
                        "note": note.strip(),
                        "enabled": True,
                    }
                )
            if resolved_type == "rule_set":
                ensure_rule_set_cached(value, self.rule_sets_dir)
            added += 1

        self.store.save(data)
        if added == 0:
            return {"ok": False, "error": "; ".join(errors) or "Nothing added."}
        return {"ok": True, "added": added, "errors": errors, "data": data}

    def toggle_website(self, item_id: str, enabled: bool) -> dict[str, Any]:
        data = self._load_data()
        for item in data["websites"]:
            if item["id"] == item_id:
                item["enabled"] = bool(enabled)
                self.store.save(data)
                return {"ok": True, "data": data}
        return {"ok": False, "error": "Website rule not found."}

    def update_website_action(
        self,
        item_id: str,
        action: str,
        target_profile_id: str = "",
    ) -> dict[str, Any]:
        resolved_action, resolved_target_id, err = _parse_rule_action(
            action, target_profile_id, fallback=None
        )
        if err:
            return {"ok": False, "error": err}
        data = self._load_data()
        for item in data["websites"]:
            if item["id"] == item_id:
                item["action"] = resolved_action
                item["target_profile_id"] = resolved_target_id
                self.store.save(data)
                return {"ok": True, "data": data}
        return {"ok": False, "error": "Website rule not found."}

    def apply_drm_bypass_preset(self) -> dict[str, Any]:
        """1-click DRM / VdoCipher Direct Bypass preset (bassthalk.com, vdocipher.com)."""
        res = self.add_website(
            "bassthalk.com\nvdocipher.com",
            match_type="domain_suffix",
            action="direct",
            note="DRM / VdoCipher Direct Bypass",
        )
        if res.get("ok"):
            self.ctx.emit_log("SYSTEM", "Applied DRM / VdoCipher Direct Bypass preset (bassthalk.com, vdocipher.com).")
        return res

    def remove_website(self, item_id: str) -> dict[str, Any]:
        data = self._load_data()
        data["websites"] = [w for w in data["websites"] if w.get("id") != item_id]
        self.store.save(data)
        return {"ok": True, "data": data}

    def list_running_apps(self) -> list[dict[str, Any]]:
        """List deduplicated running desktop executables for one-click app selection."""
        now = time.monotonic()
        if self._apps_cache is not None and (now - self._apps_cache_ts) < 2.0:
            return list(self._apps_cache)
        skip = {
            "svchost.exe", "system", "registry", "idle", "csrss.exe", "wininit.exe",
            "services.exe", "lsass.exe", "smss.exe", "dwm.exe", "conhost.exe",
            "fontdrvhost.exe", "memory compression", "ntoskrnl.exe", "sing-box.exe",
        }
        seen: dict[str, dict[str, Any]] = {}
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                name = (proc.info.get("name") or "").strip()
                if not name or name.lower() in skip or not name.lower().endswith(".exe"):
                    continue
                key = name.lower()
                if key not in seen:
                    seen[key] = {
                        "exe": name,
                        "path": proc.info.get("exe") or "",
                        "pid": proc.info.get("pid"),
                    }
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        result = sorted(seen.values(), key=lambda x: x["exe"].lower())
        self._apps_cache = result
        self._apps_cache_ts = now
        return list(result)

    def get_api(self) -> dict[str, Any]:
        return {
            "split_get": self.get_config,
            "split_set_mode": self.set_mode,
            "split_add_app": self.add_app,
            "split_toggle_app": self.toggle_app,
            "split_update_app_action": self.update_app_action,
            "split_remove_app": self.remove_app,
            "split_add_website": self.add_website,
            "split_toggle_website": self.toggle_website,
            "split_update_website_action": self.update_website_action,
            "split_remove_website": self.remove_website,
            "split_apply_drm_preset": self.apply_drm_bypass_preset,
            "split_list_running_apps": self.list_running_apps,
        }
