"""Remote Service Presets client with local cache, offline fallback, and Split Tunnel integration."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from typing import Any

from core.storage import JsonStore
from modules.base import BaseModule


PRESETS_URL = "https://elhadary.cfd/api/presets.json"
FETCH_TIMEOUT = 5.0

DEFAULT_PRESETS_PAYLOAD: dict[str, Any] = {
    "schema_version": 1,
    "version": 1,
    "updated_at": "2026-12-21T18:00:00Z",
    "presets": [
        {
            "id": "youtube",
            "name": "YouTube",
            "name_ar": "يوتيوب",
            "icon": "▶️",
            "category": "streaming",
            "default_action": "proxy",
            "windows_processes": [],
            "android_packages": ["com.google.android.youtube"],
            "domains": ["youtube.com", "googlevideo.com", "ytimg.com", "youtu.be"],
            "ip_cidrs": [],
        },
        {
            "id": "discord",
            "name": "Discord",
            "name_ar": "ديسكورد",
            "icon": "💬",
            "category": "social",
            "default_action": "proxy",
            "windows_processes": ["Discord.exe"],
            "android_packages": ["com.discord"],
            "domains": ["discord.com", "discord.gg", "discordapp.com", "discord.media"],
            "ip_cidrs": [],
        },
        {
            "id": "openai",
            "name": "OpenAI / ChatGPT",
            "name_ar": "شات جي بي تي",
            "icon": "🤖",
            "category": "ai",
            "default_action": "proxy",
            "windows_processes": [],
            "android_packages": ["com.openai.chatgpt"],
            "domains": ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"],
            "ip_cidrs": [],
        },
        {
            "id": "egyptian_banks",
            "name": "Egyptian Banks",
            "name_ar": "البنوك المصرية",
            "icon": "🏦",
            "category": "banking",
            "default_action": "direct",
            "windows_processes": [],
            "android_packages": ["com.cib.cibmobile", "com.nbe.alahlynet", "com.instapay.egypt"],
            "domains": ["cibeg.com", "nbe.com.eg", "banquemisr.com", "instapay.eg", "fawry.com"],
            "ip_cidrs": [],
        },
        {
            "id": "gaming",
            "name": "Gaming (Steam / Riot / Epic)",
            "name_ar": "الألعاب",
            "icon": "🎮",
            "category": "gaming",
            "default_action": "direct",
            "windows_processes": ["steam.exe", "RiotClientServices.exe", "EpicGamesLauncher.exe"],
            "android_packages": [],
            "domains": ["steampowered.com", "steamcommunity.com", "riotgames.com", "epicgames.com"],
            "ip_cidrs": [],
        },
        {
            "id": "netflix",
            "name": "Netflix",
            "name_ar": "نتفليكس",
            "icon": "🎬",
            "category": "streaming",
            "default_action": "proxy",
            "windows_processes": [],
            "android_packages": ["com.netflix.mediaclient"],
            "domains": ["netflix.com", "nflxvideo.net", "nflximg.net", "nflxso.net"],
            "ip_cidrs": [],
        },
        {
            "id": "telegram",
            "name": "Telegram",
            "name_ar": "تيليجرام",
            "icon": "✈️",
            "category": "messaging",
            "default_action": "proxy",
            "windows_processes": ["Telegram.exe"],
            "android_packages": ["org.telegram.messenger"],
            "domains": ["telegram.org", "t.me", "tdesktop.com"],
            "ip_cidrs": ["91.108.4.0/22", "91.108.56.0/22", "149.154.160.0/20"],
        },
    ],
}


class PresetsClientModule(BaseModule):
    """Fetches remote service presets, caches them locally, and applies/toggles them in Split Tunnel."""

    module_id = "presets_client"
    display_name = "Service Presets"

    def __init__(self, ctx, manifest_entry: dict[str, Any]):
        super().__init__(ctx, manifest_entry)
        self.cache_store = JsonStore(ctx.data_dir / "presets_cache.json", DEFAULT_PRESETS_PAYLOAD)
        self._etag: str = ""
        self._lock = threading.Lock()
        self._source: str = "cache"

    def on_start(self) -> None:
        threading.Thread(target=self.refresh_presets, name="ModBoxPresetsSync", daemon=True).start()

    def refresh_presets(self, url: str = PRESETS_URL, timeout: float = FETCH_TIMEOUT) -> dict[str, Any]:
        headers = {"User-Agent": "ModBoxVPN/1.3.8", "Accept": "application/json"}
        with self._lock:
            if self._etag:
                headers["If-None-Match"] = self._etag
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read(524288).decode("utf-8", errors="replace")
                payload = json.loads(raw)
                if isinstance(payload, dict) and isinstance(payload.get("presets"), list):
                    self.cache_store.save(payload)
                    with self._lock:
                        self._etag = resp.headers.get("ETag") or ""
                        self._source = "remote"
                    return self.list_presets()
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                with self._lock:
                    self._source = "remote_cached"
                return self.list_presets()
        except Exception:
            pass
        with self._lock:
            self._source = "offline_fallback"
        return self.list_presets()

    def _active_preset_ids(self) -> set[str]:
        split_mod = self.ctx.get_module("split_tunnel")
        if not split_mod:
            return set()
        data = split_mod.get_config()
        active: set[str] = set()
        for w in data.get("websites", []):
            note = str(w.get("note") or "")
            if note.startswith("preset:") and w.get("enabled", True):
                active.add(note.split(":", 1)[1].strip())
        for a in data.get("apps", []):
            name = str(a.get("name") or "")
            if name.startswith("[preset:") and "]" in name and a.get("enabled", True):
                active.add(name[8:name.index("]")].strip())
        return active

    def list_presets(self) -> dict[str, Any]:
        payload = self.cache_store.load()
        presets = payload.get("presets", []) if isinstance(payload, dict) else []
        active_ids = self._active_preset_ids()
        enriched = []
        for p in presets:
            if not isinstance(p, dict) or not p.get("id"):
                continue
            item = dict(p)
            item["active"] = item["id"] in active_ids
            enriched.append(item)
        with self._lock:
            src = self._source
        return {
            "ok": True,
            "version": payload.get("version", 1) if isinstance(payload, dict) else 1,
            "updated_at": payload.get("updated_at", "") if isinstance(payload, dict) else "",
            "source": src,
            "presets": enriched,
        }

    def toggle_preset(self, preset_id: str, enable: bool | None = None, action: str | None = None) -> dict[str, Any]:
        split_mod = self.ctx.get_module("split_tunnel")
        if not split_mod:
            return {"ok": False, "error": "Split Tunnel module is not loaded."}

        payload = self.cache_store.load()
        preset = next((p for p in payload.get("presets", []) if isinstance(p, dict) and p.get("id") == preset_id), None)
        if not preset:
            return {"ok": False, "error": f"Unknown preset '{preset_id}'."}

        active_ids = self._active_preset_ids()
        should_enable = (preset_id not in active_ids) if enable is None else bool(enable)
        tag = f"preset:{preset_id}"
        app_prefix = f"[preset:{preset_id}] "

        if not should_enable:
            # Remove all rules tagged with this preset
            data = split_mod.get_config()
            for w in list(data.get("websites", [])):
                if str(w.get("note") or "") == tag:
                    split_mod.remove_website(w["id"])
            for a in list(data.get("apps", [])):
                if str(a.get("name") or "").startswith(app_prefix):
                    split_mod.remove_app(a["id"])
            self.ctx.emit_log("SYSTEM", f"Disabled service preset '{preset.get('name', preset_id)}'.")
            return {"ok": True, "preset_id": preset_id, "active": False, "presets": self.list_presets()["presets"]}

        chosen_action = (action or preset.get("default_action") or "proxy").strip().lower()
        if chosen_action not in ("direct", "proxy", "block"):
            chosen_action = "proxy"

        domains = [str(d).strip() for d in preset.get("domains", []) if str(d).strip()]
        cidrs = [str(c).strip() for c in preset.get("ip_cidrs", []) if str(c).strip()]
        procs = [str(p).strip() for p in preset.get("windows_processes", []) if str(p).strip()]

        if domains:
            split_mod.add_website("\n".join(domains), match_type="domain_suffix", action=chosen_action, note=tag)
        if cidrs:
            split_mod.add_website("\n".join(cidrs), match_type="ip_cidr", action=chosen_action, note=tag)
        for exe in procs:
            split_mod.add_app(exe, name=f"{app_prefix}{exe}", action=chosen_action)

        self.ctx.emit_log(
            "SYSTEM",
            f"Enabled service preset '{preset.get('name', preset_id)}' ({chosen_action}).",
        )
        return {"ok": True, "preset_id": preset_id, "active": True, "presets": self.list_presets()["presets"]}

    def get_status(self) -> dict[str, Any]:
        payload = self.cache_store.load()
        return {
            "enabled": True,
            "count": len(payload.get("presets", [])) if isinstance(payload, dict) else 0,
            "active_count": len(self._active_preset_ids()),
            "version": payload.get("version", 1) if isinstance(payload, dict) else 1,
        }

    def get_api(self) -> dict[str, Any]:
        return {
            "presets_list": self.list_presets,
            "presets_refresh": self.refresh_presets,
            "presets_toggle": self.toggle_preset,
        }
