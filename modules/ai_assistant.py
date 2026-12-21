"""ModBox VPN Built-in AI Chat Assistant module.

Supports ANY custom OpenAI-compatible, Anthropic, or Google Gemini endpoint
(including OpenAI, Claude, Gemini, OpenRouter, DeepSeek, Groq, Ollama, LM Studio,
and self-hosted proxies) using Python stdlib urllib — zero extra pip dependencies.

Implements a full-access agentic tool loop (up to 8 iterations per message) with:
  - Native function calling for OpenAI, Anthropic, and Gemini APIs
  - Automatic prompt-based ```tool_call``` fallback if an endpoint rejects `tools`
  - Complete read + write control over every ModBox VPN module and setting
"""

from __future__ import annotations

import copy
import gzip
import inspect
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

from core.storage import JsonStore
from modules.base import BaseModule


MAX_STORED_MESSAGES = 60
MAX_HISTORY_FOR_MODEL = 24
MAX_TOOL_ITERATIONS = 8
MAX_TOOL_RESULT_CHARS = 14000
USER_AGENT = "ModBoxVPN-AI/1.0"

DEFAULT_AI_CONFIG: dict[str, Any] = {
    "endpoint_url": "https://api.openai.com/v1",
    "api_format": "openai",  # "openai" | "anthropic" | "gemini"
    "api_key": "",
    "model": "gpt-4o-mini",
    "custom_headers": {},
    "system_prompt": "",
    "temperature": 0.3,
    "max_tokens": 2048,
    "timeout_sec": 90,
}

DEFAULT_AI_STORE: dict[str, Any] = {
    "config": copy.deepcopy(DEFAULT_AI_CONFIG),
    "messages": [],
}

_OFFICIAL_KEY_REQUIRED_HOSTS = {
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "openrouter.ai",
    "api.deepseek.com",
    "api.groq.com",
}

_TOOL_CALL_FENCE_RE = re.compile(
    r"```(tool_call|tool|json)?[ \t]*\r?\n(.*?)```",
    re.DOTALL | re.IGNORECASE,
)


class AiHttpError(RuntimeError):
    """Structured HTTP error raised by endpoint requests."""

    def __init__(self, status: int, message: str, body: str = ""):
        super().__init__(message)
        self.status = int(status)
        self.body = body


# ---------------- Endpoint URL Normalization ----------------


def _clean_base_url(endpoint_url: str, default: str) -> str:
    raw = (endpoint_url or "").strip()
    if not raw:
        raw = default
    return raw.rstrip("/")


def normalize_openai_chat_url(endpoint_url: str) -> str:
    """Normalize an OpenAI-compatible endpoint URL to its `/chat/completions` endpoint."""
    clean = _clean_base_url(endpoint_url, "https://api.openai.com/v1")
    if clean.endswith("/chat/completions"):
        return clean
    parsed = urllib.parse.urlparse(clean)
    path = (parsed.path or "").rstrip("/")
    if not path:
        return f"{clean}/v1/chat/completions"
    return f"{clean}/chat/completions"


def normalize_openai_models_url(endpoint_url: str) -> str:
    """Normalize an OpenAI-compatible endpoint URL to its `/models` endpoint."""
    clean = _clean_base_url(endpoint_url, "https://api.openai.com/v1")
    if clean.endswith("/chat/completions"):
        clean = clean[: -len("/chat/completions")].rstrip("/")
    if clean.endswith("/models"):
        return clean
    parsed = urllib.parse.urlparse(clean)
    path = (parsed.path or "").rstrip("/")
    if not path:
        return f"{clean}/v1/models"
    return f"{clean}/models"


def normalize_anthropic_messages_url(endpoint_url: str) -> str:
    """Normalize an Anthropic endpoint URL to its `/v1/messages` or `/messages` endpoint."""
    clean = _clean_base_url(endpoint_url, "https://api.anthropic.com")
    if clean.endswith("/messages"):
        return clean
    if clean.endswith("/v1"):
        return f"{clean}/messages"
    return f"{clean}/v1/messages"


def normalize_anthropic_models_url(endpoint_url: str) -> str:
    """Normalize an Anthropic endpoint URL to its `/v1/models` endpoint."""
    clean = _clean_base_url(endpoint_url, "https://api.anthropic.com")
    if clean.endswith("/messages"):
        return clean[: -len("/messages")] + "/models"
    if clean.endswith("/models"):
        return clean
    if clean.endswith("/v1"):
        return f"{clean}/models"
    return f"{clean}/v1/models"


def _append_query_param(url: str, key: str, value: str) -> str:
    if not value:
        return url
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    if key in qs:
        return url
    sep = "&" if parsed.query else "?"
    return f"{url}{sep}{urllib.parse.quote(key, safe='')}={urllib.parse.quote(value, safe='')}"


def normalize_gemini_generate_url(endpoint_url: str, model: str, api_key: str = "") -> str:
    """Normalize a Google Gemini endpoint URL to `/models/{model}:generateContent`."""
    clean = _clean_base_url(endpoint_url, "https://generativelanguage.googleapis.com/v1beta")
    model_clean = (model or "gemini-2.0-flash").strip()
    if model_clean.startswith("models/"):
        model_clean = model_clean[len("models/") :]

    if ":generateContent" in clean:
        url = clean
    else:
        parsed = urllib.parse.urlparse(clean)
        path = (parsed.path or "").rstrip("/")
        if not path:
            clean = f"{clean}/v1beta"
        if clean.endswith("/models"):
            url = f"{clean}/{urllib.parse.quote(model_clean, safe='.-_:')}:generateContent"
        else:
            url = f"{clean}/models/{urllib.parse.quote(model_clean, safe='.-_:')}:generateContent"
    return _append_query_param(url, "key", (api_key or "").strip())


def normalize_gemini_models_url(endpoint_url: str, api_key: str = "") -> str:
    """Normalize a Google Gemini endpoint URL to its `/models` listing endpoint."""
    clean = _clean_base_url(endpoint_url, "https://generativelanguage.googleapis.com/v1beta")
    # Strip any explicit /models/{model}:generateContent suffix
    clean = re.sub(r"/models/[^/?]+:generateContent.*$", "", clean)
    parsed = urllib.parse.urlparse(clean)
    path = (parsed.path or "").rstrip("/")
    if not path:
        clean = f"{clean}/v1beta"
    if not clean.endswith("/models"):
        clean = f"{clean}/models"
    return _append_query_param(clean, "key", (api_key or "").strip())


def parse_custom_headers(raw: Any) -> dict[str, str]:
    """Parse custom headers from dict, JSON string, or Key: Value lines."""
    if raw is None or raw == "":
        return {}
    if isinstance(raw, dict):
        return {str(k).strip(): str(v).strip() for k, v in raw.items() if str(k).strip()}
    text = str(raw).strip()
    if not text:
        return {}
    if text.startswith("{"):
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            raise ValueError("custom_headers JSON must be an object (e.g. {\"X-Title\": \"ModBox\"}).")
        return {str(k).strip(): str(v).strip() for k, v in parsed.items() if str(k).strip()}
    out: dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip():
                out[k.strip()] = v.strip()
        elif line.strip():
            raise ValueError(f"Invalid custom header line: '{line.strip()}' (expected JSON object or 'Key: Value').")
    return out


def _is_tools_unsupported_error(err: AiHttpError) -> bool:
    if err.status not in (400, 422):
        return False
    low = f"{err} {err.body}".lower()
    markers = (
        "tool",
        "function",
        "tool_choice",
        "function_declarations",
        "extra_forbidden",
        "unrecognized",
        "unknown field",
        "not supported",
        "unsupported",
    )
    return any(m in low for m in markers)


def parse_prompt_tool_calls(text: str, valid_tool_names: set[str] | None = None) -> list[dict[str, Any]]:
    """Extract ```tool_call {...}``` blocks from an assistant message."""
    calls: list[dict[str, Any]] = []
    if not text:
        return calls
    for m in _TOOL_CALL_FENCE_RE.finditer(text):
        lang = (m.group(1) or "").strip().lower()
        body = (m.group(2) or "").strip()
        if not body:
            continue
        is_explicit = lang in ("tool_call", "tool")
        try:
            obj = json.loads(body)
        except json.JSONDecodeError:
            continue
        items = obj if isinstance(obj, list) else [obj]
        for item in items:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            if not is_explicit and valid_tool_names is not None and name not in valid_tool_names:
                continue
            args = item.get("arguments")
            if args is None:
                args = item.get("args") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {}
            if not isinstance(args, dict):
                args = {}
            calls.append({"id": f"ptc_{uuid.uuid4().hex[:8]}", "name": name, "arguments": args})
    return calls


def strip_prompt_tool_calls(text: str) -> str:
    """Remove ```tool_call``` blocks from assistant prose."""
    if not text:
        return ""
    cleaned = re.sub(
        r"```(?:tool_call|tool)[ \t]*\r?\n.*?```",
        "",
        text,
        flags=re.DOTALL | re.IGNORECASE,
    )
    return cleaned.strip()


# ---------------- Tool Schemas ----------------


def _tool_spec(name: str, description: str, properties: dict[str, Any] | None = None, required: list[str] | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {
        "type": "object",
        "properties": properties or {},
    }
    if required:
        schema["required"] = required
    return {
        "name": name,
        "description": description,
        "parameters": schema,
    }


TOOL_SPECS: list[dict[str, Any]] = [
    # --- READ TOOLS ---
    _tool_spec(
        "get_app_snapshot",
        "Get a full live overview of ModBox VPN: connection status, active profile, split tunnel mode/counts, engine settings summary, modules, traffic totals, kill switch, LAN proxy, and bandwidth limiter.",
    ),
    _tool_spec(
        "list_profiles",
        "List all saved server configs/profiles (with IDs, names, protocol, server, port, latency) and subscriptions, plus selected_id.",
    ),
    _tool_spec(
        "get_profile_details",
        "Inspect the complete details of a saved server profile including its full outbound JSON and SSH _proxy config. Defaults to the currently selected profile if profile_id is omitted.",
        {"profile_id": {"type": "string", "description": "Profile ID or exact name (optional; defaults to selected profile)."}},
    ),
    _tool_spec(
        "get_split_tunnel",
        "Get current Split Tunneling mode and all App & Website rules (with resolved target server config names for action='profile' rules).",
    ),
    _tool_spec(
        "get_settings",
        "Get all persisted engine settings (TUN, DNS, QUIC block, IPv6, MTU, uTLS, ports) and UI settings (theme, accent).",
    ),
    _tool_spec(
        "get_logs",
        "Read recent sing-box core and module logs.",
        {
            "limit": {"type": "integer", "description": "Max log lines to return (default 80, max 400)."},
            "category": {
                "type": "string",
                "description": "Filter category: All, DNS, TUN, Proxy, LAN, Limiter, KillSwitch, Errors, System.",
            },
            "search": {"type": "string", "description": "Optional substring filter."},
        },
    ),
    _tool_spec(
        "get_generated_config",
        "Inspect the redacted live sing-box JSON config (when connected) or generated preview JSON (when disconnected).",
    ),
    _tool_spec(
        "validate_config",
        "Run real `sing-box.exe check` validation on the current profile, engine settings, and split tunnel rules.",
    ),
    _tool_spec(
        "get_traffic_and_connections",
        "Get live download/upload speed, session/daily/all-time traffic totals, quota settings, per-app usage, and active connections.",
        {"limit": {"type": "integer", "description": "Max active connections to include (default 30)."}},
    ),
    _tool_spec(
        "list_running_apps",
        "List currently running Windows desktop executables (e.g. chrome.exe, steam.exe) for split tunneling or bandwidth limiting.",
        {"search": {"type": "string", "description": "Optional substring filter on exe name or path."}},
    ),
    _tool_spec(
        "list_modules",
        "List all ModBox VPN feature modules from features.json with their enabled and loaded status.",
    ),
    _tool_spec(
        "ping_profile",
        "Run a TCP latency ping test on a single saved server profile.",
        {"profile_id": {"type": "string", "description": "Profile ID or exact name."}},
        ["profile_id"],
    ),
    _tool_spec(
        "ping_all_profiles",
        "Run concurrent TCP latency ping tests on all saved server profiles.",
    ),
    _tool_spec(
        "get_module_configs",
        "Read detailed config & live status of Kill Switch, LAN Proxy, Bandwidth Limiter, Windows Integration, and Auto-Updater.",
        {
            "module": {
                "type": "string",
                "description": "Optional single module: kill_switch, lan_proxy, bandwidth_limiter, windows_integration, updater. Omit for all.",
            }
        },
    ),
    # --- WRITE / CONTROL TOOLS ---
    _tool_spec(
        "vpn_control",
        "Control the VPN connection or switch the selected server profile.",
        {
            "action": {
                "type": "string",
                "enum": ["connect", "disconnect", "reconnect", "select_profile"],
                "description": "Action to perform.",
            },
            "profile_id": {
                "type": "string",
                "description": "Optional profile ID or name (required for select_profile, optional for connect).",
            },
        },
        ["action"],
    ),
    _tool_spec(
        "update_engine_settings",
        "Update one or more sing-box engine settings (e.g. tun_enabled, tun_stack, tun_mtu, block_quic_udp443, block_ipv6, bypass_lan, allow_insecure_tls, dns_strategy, remote_dns, direct_dns, log_level, utls_fingerprint_override, mixed_port, clash_api_port, warp_chain_enabled, warp_profile_id, warp_clean_mode).",
        {"patch": {"type": "object", "description": "Key-value dict of engine settings to update."}},
        ["patch"],
    ),
    _tool_spec(
        "reset_engine_defaults",
        "Reset all sing-box engine settings back to ModBox/House VPN fast defaults.",
    ),
    _tool_spec(
        "update_ui_settings",
        "Update UI settings such as theme (obsidian-gold, emerald-velvet, midnight-sapphire, crimson-ruby).",
        {"patch": {"type": "object", "description": "UI settings dict to merge."}},
        ["patch"],
    ),
    _tool_spec(
        "toggle_module",
        "Enable or disable a non-core feature module in features.json.",
        {
            "module_id": {"type": "string", "description": "Module ID (e.g. split_tunnel, kill_switch, lan_proxy, bandwidth_limiter, traffic_stats, live_logs, windows_integration, updater)."},
            "enabled": {"type": "boolean", "description": "True to enable, False to disable."},
        },
        ["module_id", "enabled"],
    ),
    _tool_spec(
        "import_profiles",
        "Import one or more server configs from share URIs (vless://, vmess://, trojan://, ss://, hy2://, tuic://, wg://, ssh://), Base64 subscription text, or raw sing-box JSON.",
        {"raw_text": {"type": "string", "description": "Raw URI(s), Base64 blob, or JSON string to import."}},
        ["raw_text"],
    ),
    _tool_spec(
        "upsert_profile",
        "Create a new server profile or edit an existing one (supports raw outbound dict/JSON including SSH _proxy, partial outbound_patch merged into an existing profile, or setting/clearing proxy chaining via detour_profile_id).",
        {
            "id": {"type": "string", "description": "Existing profile ID to edit (omit to create a new profile)."},
            "name": {"type": "string", "description": "Display name for the profile."},
            "outbound": {"type": "object", "description": "Full sing-box outbound/endpoint JSON object (including optional _proxy for SSH or _chain)."},
            "outbound_patch": {"type": "object", "description": "When editing an existing profile, deep-merge these keys into its existing outbound."},
            "raw_json": {"type": "string", "description": "Alternative raw JSON string of a sing-box outbound/endpoint."},
            "fields": {"type": "object", "description": "Alternative GUI manual fields dict matching configs_save_manual."},
            "detour_profile_id": {
                "type": "string",
                "description": "Optional proxy chain outer hop: saved profile ID or name, '__active__' (auto-chain via active server), or '' (clear chain / direct).",
            },
        },
    ),
    _tool_spec(
        "generate_cloudflare_warp",
        "Register a fresh free Cloudflare WARP WireGuard profile via Cloudflare API with low-latency tuning (MTU 1280, 4 workers, 25s keepalive, clean EU/FRA endpoint 188.114.97.3) and optionally enable global all-traffic WARP chaining.",
        {
            "name": {"type": "string", "description": "Optional display name (defaults to 'Cloudflare WARP (Chained)' or 'Cloudflare WARP')."},
            "detour_profile_id": {
                "type": "string",
                "description": "Proxy chain outer hop: '__active__' (default, auto-chain via active server), a saved profile ID/name, or '' for direct WARP.",
            },
            "port": {
                "type": "integer",
                "description": "Cloudflare WARP UDP port (default 2408; alternatives: 500, 1701, 4500).",
            },
            "endpoint_ip": {
                "type": "string",
                "description": "Optional Cloudflare WARP endpoint IPv4 (defaults to '188.114.97.3' clean EU/FRA Anycast; alternatives: '188.114.99.3', '188.114.96.3', '188.114.98.3', '162.159.192.1').",
            },
            "enable_all_traffic": {
                "type": "boolean",
                "description": "If true, also enable global all-traffic WARP chaining (warp_chain_enabled=True) pointing to the new WARP profile.",
            },
        },
    ),
    _tool_spec(
        "set_warp_chain",
        "Enable or disable global all-traffic Cloudflare WARP chaining (double-hop: Primary Server -> Cloudflare WARP) and optionally set Clean-Exit Guard mode (warp_clean_mode) in engine settings.",
        {
            "enabled": {"type": "boolean", "description": "True to route all VPN traffic through Cloudflare WARP, False for 1-hop direct."},
            "warp_profile_id": {
                "type": "string",
                "description": "Optional WARP profile ID or exact name (empty string '' auto-selects the first saved WARP profile).",
            },
            "warp_clean_mode": {
                "type": "string",
                "enum": ["google_ai", "google_all", "off"],
                "description": "Optional Clean-Exit Guard mode: 'google_ai' (routes Gemini & Google AI/Accounts via 1-hop primary inside SNI bundle), 'google_all' (all Google & YouTube via 1-hop primary), or 'off' (100% WARP).",
            },
        },
        ["enabled"],
    ),
    _tool_spec(
        "optimize_warp_chain",
        "Live-probe clean Cloudflare WARP Anycast endpoints (188.114.97.3, 188.114.99.3, 188.114.96.3, 188.114.98.3, etc.) through your primary server to avoid poisoned PRG/RU PoPs, save the cleanest fastest endpoint into the WARP profile, and optionally reconnect.",
        {
            "profile_id": {
                "type": "string",
                "description": "Optional WARP profile ID or name to optimize (omit to auto-pick the active/first WARP profile).",
            },
            "primary_profile_id": {
                "type": "string",
                "description": "Optional primary outer-hop profile ID or name (omit to use the currently selected server).",
            },
            "auto_reconnect": {
                "type": "boolean",
                "description": "If true (default) and VPN is currently connected, automatically reconnect after updating the WARP endpoint.",
            },
        },
    ),
    _tool_spec(
        "check_chain_health",
        "Run a fast live health check on the currently connected VPN tunnel to inspect Exit IP, Cloudflare PoP (colo), Google region (google_gl), Gemini status (clean/captcha/geo_blocked), ChatGPT status, ping latency, and overall cleanliness.",
    ),
    _tool_spec(
        "delete_profile",
        "Delete a saved server profile by ID or exact name.",
        {"profile_id": {"type": "string", "description": "Profile ID or exact name."}},
        ["profile_id"],
    ),
    _tool_spec(
        "manage_subscription",
        "Add, sync/refresh, or delete a subscription URL.",
        {
            "operation": {"type": "string", "enum": ["add", "sync", "delete"], "description": "Subscription action."},
            "name": {"type": "string", "description": "Subscription display name (for add)."},
            "url": {"type": "string", "description": "HTTP/HTTPS subscription URL (for add)."},
            "subscription_id": {"type": "string", "description": "Subscription ID (for sync/delete)."},
            "remove_profiles": {"type": "boolean", "description": "Whether to delete imported nodes on delete (default true)."},
        },
        ["operation"],
    ),
    _tool_spec(
        "set_split_mode",
        "Set the global Split Tunneling mode.",
        {"mode": {"type": "string", "enum": ["global", "bypass", "proxy_only"], "description": "Split tunnel mode."}},
        ["mode"],
    ),
    _tool_spec(
        "manage_split_app",
        "Add, update, toggle, or delete an App split-tunneling rule. Supports routing an app to another saved server config via action='profile' + target_profile_id!",
        {
            "operation": {"type": "string", "enum": ["add", "update", "toggle", "delete"], "description": "Operation to perform."},
            "exe": {"type": "string", "description": "Executable name (e.g. chrome.exe, steam.exe)."},
            "name": {"type": "string", "description": "Friendly display name (optional)."},
            "item_id": {"type": "string", "description": "Rule ID (for update/toggle/delete; can also match by exe)."},
            "action": {"type": "string", "enum": ["mode", "direct", "proxy", "block", "profile"], "description": "Routing action."},
            "target_profile_id": {"type": "string", "description": "Target server profile ID or exact name when action='profile'."},
            "enabled": {"type": "boolean", "description": "Enable/disable flag (for toggle)."},
        },
        ["operation"],
    ),
    _tool_spec(
        "manage_split_website",
        "Add, update, toggle, or delete a Website/Domain/IP/Geosite split-tunneling rule. Supports routing a website to another saved server config via action='profile' + target_profile_id!",
        {
            "operation": {"type": "string", "enum": ["add", "update", "toggle", "delete"], "description": "Operation to perform."},
            "value": {"type": "string", "description": "Website URL, domain (e.g. youtube.com), keyword, IP/CIDR, or geosite:tag."},
            "match_type": {
                "type": "string",
                "enum": ["auto", "domain_suffix", "domain", "domain_keyword", "ip_cidr", "rule_set"],
                "description": "Match type (default auto).",
            },
            "action": {"type": "string", "enum": ["mode", "direct", "proxy", "block", "profile"], "description": "Routing action."},
            "target_profile_id": {"type": "string", "description": "Target server profile ID or exact name when action='profile'."},
            "note": {"type": "string", "description": "Optional note."},
            "item_id": {"type": "string", "description": "Rule ID (for update/toggle/delete; can also match by value)."},
            "enabled": {"type": "boolean", "description": "Enable/disable flag (for toggle)."},
        },
        ["operation"],
    ),
    _tool_spec(
        "manage_bandwidth_limiter",
        "Configure the Bandwidth Limiter (master toggle, global tunnel speed cap, or per-app throttle rules).",
        {
            "operation": {
                "type": "string",
                "enum": ["set_enabled", "set_global", "add_rule", "toggle_rule", "delete_rule"],
                "description": "Operation to perform.",
            },
            "enabled": {"type": "boolean", "description": "Enabled flag."},
            "down_rate": {"type": "number", "description": "Global download speed cap."},
            "up_rate": {"type": "number", "description": "Global upload speed cap."},
            "rate": {"type": "number", "description": "Per-app speed cap."},
            "unit": {"type": "string", "enum": ["Mbps", "MB/s"], "description": "Speed unit (default Mbps)."},
            "exe": {"type": "string", "description": "Executable name (e.g. steam.exe)."},
            "name": {"type": "string", "description": "Optional display name."},
            "rule_id": {"type": "string", "description": "Rule ID (for toggle_rule/delete_rule; can also match by exe)."},
        },
        ["operation"],
    ),
    _tool_spec(
        "manage_kill_switch",
        "Enable/disable the Windows WFP Kill Switch, toggle LAN allowance, or run a WFP probe test.",
        {
            "operation": {"type": "string", "enum": ["set", "test"], "description": "Action (default 'set')."},
            "enabled": {"type": "boolean", "description": "Arm Kill Switch when connected."},
            "allow_lan": {"type": "boolean", "description": "Allow LAN & mDNS traffic while armed (default true)."},
        },
    ),
    _tool_spec(
        "manage_lan_proxy",
        "Configure LAN Proxy Sharing (enable/port, block/unblock a client IP, or set a client alias).",
        {
            "operation": {"type": "string", "enum": ["set", "block_client", "alias_client"], "description": "Action (default 'set')."},
            "enabled": {"type": "boolean", "description": "Enable LAN proxy gateway."},
            "port": {"type": "integer", "description": "Listen port 1024-65535 (default 2080)."},
            "ip": {"type": "string", "description": "Client IP address (for block_client / alias_client)."},
            "blocked": {"type": "boolean", "description": "Block flag (for block_client)."},
            "alias": {"type": "string", "description": "Friendly alias (for alias_client)."},
        },
    ),
    _tool_spec(
        "manage_windows_integration",
        "Update Windows Integration settings (auto_start, start_minimized, auto_connect, minimize_to_tray, prevent_sleep, disable_smart_name_resolution).",
        {"patch": {"type": "object", "description": "Boolean settings to update."}},
        ["patch"],
    ),
    _tool_spec(
        "manage_traffic_quota",
        "Configure the daily VPN data quota cap, reset traffic counters, or close active connections.",
        {
            "operation": {"type": "string", "enum": ["set_quota", "reset_stats", "close_connection"], "description": "Operation."},
            "enabled": {"type": "boolean", "description": "Enable quota cap."},
            "cap_gb": {"type": "number", "description": "Daily VPN cap in GB."},
            "auto_disconnect": {"type": "boolean", "description": "Auto-disconnect when cap is hit."},
            "conn_id": {"type": "string", "description": "Connection ID to close (empty = close all)."},
        },
        ["operation"],
    ),
    _tool_spec(
        "clear_logs",
        "Clear all entries in the Live Logs buffer.",
    ),
    _tool_spec(
        "check_updates",
        "Check upstream updates for sing-box core, Wintun, and rule-sets, refresh .srs rule-sets, or update Auto-Updater settings.",
        {
            "action": {
                "type": "string",
                "enum": ["check", "update_rulesets", "save_settings", "update_core", "update_wintun", "update_all"],
                "description": "Updater action (default 'check').",
            },
            "patch": {"type": "object", "description": "Updater settings patch (for save_settings)."},
        },
    ),
]

TOOL_NAMES: set[str] = {t["name"] for t in TOOL_SPECS}

MUTATING_TOOLS: set[str] = {
    "vpn_control",
    "update_engine_settings",
    "reset_engine_defaults",
    "update_ui_settings",
    "toggle_module",
    "import_profiles",
    "upsert_profile",
    "generate_cloudflare_warp",
    "set_warp_chain",
    "optimize_warp_chain",
    "delete_profile",
    "manage_subscription",
    "set_split_mode",
    "manage_split_app",
    "manage_split_website",
    "manage_bandwidth_limiter",
    "manage_kill_switch",
    "manage_lan_proxy",
    "manage_windows_integration",
    "manage_traffic_quota",
    "clear_logs",
    "check_updates",
}


def _deep_merge(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in patch.items():
        if k in out and isinstance(out[k], dict) and isinstance(v, dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _truncate_json(obj: Any, max_chars: int = MAX_TOOL_RESULT_CHARS) -> str:
    text = json.dumps(obj, ensure_ascii=False, default=str)
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + f"... [truncated {len(text) - max_chars} chars]"


def _summarize_tool_result(name: str, result: Any) -> str:
    if isinstance(result, dict):
        if result.get("ok") is False:
            return str(result.get("error") or result.get("message") or "Failed")[:180]
        if result.get("message"):
            return str(result["message"])[:180]
        if name == "list_profiles":
            profs = result.get("profiles") or []
            return f"{len(profs)} profile(s), selected={result.get('selected_id')}"
        if name == "get_logs":
            entries = result.get("entries") or []
            return f"{len(entries)} log line(s)"
        if name == "get_split_tunnel":
            return f"mode={result.get('mode')}, {len(result.get('apps') or [])} app(s), {len(result.get('websites') or [])} website(s)"
        if name == "get_app_snapshot":
            st = result.get("status") or {}
            return f"connected={bool(st.get('connected'))}, profiles={result.get('profile_count', 0)}, split={st.get('split_mode', 'global')}"
        if name == "list_running_apps":
            apps = result.get("apps") or []
            return f"{len(apps)} running app(s)"
        if name == "ping_all_profiles":
            res = result.get("results") or {}
            return f"pinged {len(res)} profile(s)"
        if name == "ping_profile":
            return f"latency={result.get('latency_ms')} ms"
        if name == "generate_cloudflare_warp":
            prof = result.get("profile") or {}
            suffix = ", all-traffic WARP ON" if result.get("warp_chain_enabled") else ""
            return f"created '{prof.get('name', 'WARP')}' (id={prof.get('id', '')}){suffix}"
        if name == "set_warp_chain":
            cm = result.get("warp_clean_mode")
            cm_part = f", clean_mode={cm}" if cm else ""
            return f"warp_chain_enabled={bool(result.get('warp_chain_enabled'))}{cm_part}"
        if name == "optimize_warp_chain":
            best = result.get("best") or {}
            ep = best.get("endpoint_ip") or (result.get("profile") or {}).get("server") or ""
            colo = best.get("colo") or ""
            gl = best.get("google_gl") or ""
            rec = ", reconnected" if result.get("reconnected") else ""
            return f"endpoint={ep} (colo={colo}, google_gl={gl}{rec})"
        if name == "check_chain_health":
            return str(
                result.get("summary")
                or f"exit={result.get('exit_ip', '')} ({result.get('colo', '')}), google_gl={result.get('google_gl', '')}, gemini={result.get('gemini_status', '')}"
            )[:180]
        if "added" in result:
            return f"added={result.get('added')}"
        return "OK"
    if isinstance(result, list):
        return f"{len(result)} item(s)"
    return str(result)[:180]


def _build_prompt_tools_instructions() -> str:
    lines = [
        "\n\nTOOL CALLING PROTOCOL (fallback mode — native function calling is not active on this endpoint):",
        "To call any tool, emit one or more fenced blocks using the EXACT format below (and wait for tool results before giving your final answer):",
        "```tool_call",
        '{"name": "tool_name", "arguments": {"key": "value"}}',
        "```",
        "Available tools:",
    ]
    for spec in TOOL_SPECS:
        props = spec["parameters"].get("properties") or {}
        req = set(spec["parameters"].get("required") or [])
        arg_sig = ", ".join(
            f"{k}{'*' if k in req else ''}: {v.get('type', 'any')}"
            for k, v in props.items()
        )
        lines.append(f"- {spec['name']}({arg_sig}): {spec['description']}")
    return "\n".join(lines)


class AiAssistantModule(BaseModule):
    """Built-in AI chat assistant with full read/write visibility into ModBox VPN."""

    module_id = "ai_assistant"
    display_name = "AI Assistant"

    def __init__(self, ctx, manifest_entry):
        super().__init__(ctx, manifest_entry)
        self.store = JsonStore(ctx.data_dir / "ai_assistant.json", DEFAULT_AI_STORE)
        self._lock = threading.RLock()

    # ---------------- Configuration & State ----------------

    def _load_data(self) -> dict[str, Any]:
        with self._lock:
            data = self.store.load()
            cfg = dict(DEFAULT_AI_CONFIG)
            if isinstance(data.get("config"), dict):
                cfg.update(data["config"])
            if not isinstance(cfg.get("custom_headers"), dict):
                try:
                    cfg["custom_headers"] = parse_custom_headers(cfg.get("custom_headers"))
                except Exception:
                    cfg["custom_headers"] = {}
            msgs = data.get("messages") if isinstance(data.get("messages"), list) else []
            return {"config": cfg, "messages": msgs[-MAX_STORED_MESSAGES:]}

    def _save_data(self, data: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            data["messages"] = (data.get("messages") or [])[-MAX_STORED_MESSAGES:]
            return self.store.save(data)

    @staticmethod
    def _is_configured(cfg: dict[str, Any]) -> tuple[bool, str]:
        endpoint = str(cfg.get("endpoint_url") or "").strip()
        model = str(cfg.get("model") or "").strip()
        api_key = str(cfg.get("api_key") or "").strip()
        if not endpoint:
            return False, "Endpoint URL required"
        if not model:
            return False, "Model name required"
        host = (urllib.parse.urlparse(endpoint).hostname or "").lower()
        if host in _OFFICIAL_KEY_REQUIRED_HOSTS and not api_key:
            return False, "API key required"
        return True, "Ready"

    def get_status(self) -> dict[str, Any]:
        data = self._load_data()
        cfg = data["config"]
        ok, reason = self._is_configured(cfg)
        return {
            "enabled": True,
            "configured": ok,
            "status_text": reason,
            "api_format": cfg.get("api_format", "openai"),
            "model": cfg.get("model", ""),
            "message_count": len(data.get("messages", [])),
        }

    def get_state(self) -> dict[str, Any]:
        data = self._load_data()
        cfg = data["config"]
        configured, reason = self._is_configured(cfg)
        return {
            "ok": True,
            "config": cfg,
            "messages": data["messages"],
            "configured": configured,
            "status_text": reason,
        }

    def save_config(self, patch: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(patch, dict):
            return {"ok": False, "error": "Configuration patch must be a JSON object."}
        data = self._load_data()
        cfg = dict(data["config"])

        if "endpoint_url" in patch:
            cfg["endpoint_url"] = str(patch["endpoint_url"] or "").strip()
        if "api_format" in patch:
            fmt = str(patch["api_format"] or "openai").strip().lower()
            if fmt not in ("openai", "anthropic", "gemini"):
                return {"ok": False, "error": "api_format must be 'openai', 'anthropic', or 'gemini'."}
            cfg["api_format"] = fmt
        if "api_key" in patch:
            cfg["api_key"] = str(patch["api_key"] or "").strip()
        if "model" in patch:
            cfg["model"] = str(patch["model"] or "").strip()
        if "custom_headers" in patch:
            try:
                cfg["custom_headers"] = parse_custom_headers(patch["custom_headers"])
            except Exception as exc:
                return {"ok": False, "error": f"Invalid custom_headers: {exc}"}
        if "system_prompt" in patch:
            cfg["system_prompt"] = str(patch["system_prompt"] or "")
        if "temperature" in patch and patch["temperature"] != "":
            try:
                cfg["temperature"] = max(0.0, min(2.0, float(patch["temperature"])))
            except (TypeError, ValueError):
                return {"ok": False, "error": "temperature must be a number between 0.0 and 2.0."}
        if "max_tokens" in patch and patch["max_tokens"] != "":
            try:
                cfg["max_tokens"] = max(64, min(32768, int(patch["max_tokens"])))
            except (TypeError, ValueError):
                return {"ok": False, "error": "max_tokens must be an integer between 64 and 32768."}
        if "timeout_sec" in patch and patch["timeout_sec"] != "":
            try:
                cfg["timeout_sec"] = max(5, min(300, int(patch["timeout_sec"])))
            except (TypeError, ValueError):
                return {"ok": False, "error": "timeout_sec must be an integer between 5 and 300."}

        data["config"] = cfg
        self._save_data(data)
        configured, reason = self._is_configured(cfg)
        self.ctx.emit_log("SYSTEM", f"AI Assistant endpoint saved ({cfg['api_format']} / {cfg['model'] or 'unset'}).")
        return {
            "ok": True,
            "config": cfg,
            "configured": configured,
            "status_text": reason,
        }

    def clear_history(self) -> dict[str, Any]:
        data = self._load_data()
        data["messages"] = []
        self._save_data(data)
        return {"ok": True, "messages": []}

    # ---------------- HTTP Transport ----------------

    @staticmethod
    def _build_headers(cfg: dict[str, Any], *, is_json_body: bool = True) -> dict[str, str]:
        fmt = str(cfg.get("api_format") or "openai").lower()
        api_key = str(cfg.get("api_key") or "").strip()
        headers: dict[str, str] = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Accept-Encoding": "gzip, identity",
        }
        if is_json_body:
            headers["Content-Type"] = "application/json"

        if fmt == "openai":
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
        elif fmt == "anthropic":
            headers["anthropic-version"] = "2023-06-01"
            if api_key:
                headers["x-api-key"] = api_key

        custom = cfg.get("custom_headers")
        if isinstance(custom, dict):
            for k, v in custom.items():
                ks = str(k).strip()
                if ks:
                    headers[ks] = str(v)
        return headers

    @staticmethod
    def _decode_response_bytes(raw: bytes, headers: Any) -> str:
        encoding = ""
        if headers is not None:
            encoding = str(headers.get("Content-Encoding") or "").lower()
        if "gzip" in encoding or (len(raw) >= 2 and raw[:2] == b"\x1f\x8b"):
            try:
                raw = gzip.decompress(raw)
            except OSError:
                pass
        return raw.decode("utf-8", errors="replace")

    def _http_json(
        self,
        url: str,
        *,
        method: str = "POST",
        headers: dict[str, str] | None = None,
        payload: dict[str, Any] | None = None,
        timeout: float = 90.0,
    ) -> Any:
        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=body_bytes, headers=headers or {}, method=method)

        # Avoid broken Windows system proxy interference when calling localhost / loopback endpoints
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        if host in ("127.0.0.1", "localhost", "::1"):
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        else:
            opener = urllib.request.build_opener()

        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read()
                text = self._decode_response_bytes(raw, resp.headers)
                if not text.strip():
                    return {}
                return json.loads(text)
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_raw = exc.read()
                err_body = self._decode_response_bytes(err_raw, exc.headers)
            except Exception:
                pass
            snippet = err_body.strip().replace("\r\n", "\n")[:600]
            msg = f"HTTP {exc.code} {exc.reason}" + (f": {snippet}" if snippet else "")
            raise AiHttpError(exc.code, msg, err_body) from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Connection failed: {exc.reason}") from exc
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Endpoint returned non-JSON response: {exc}") from exc
        except TimeoutError as exc:
            raise RuntimeError(f"Request timed out after {int(timeout)}s.") from exc
        except OSError as exc:
            raise RuntimeError(f"Network error: {exc}") from exc

    # ---------------- Model Listing & Connection Testing ----------------

    def fetch_models(self) -> dict[str, Any]:
        cfg = self._load_data()["config"]
        endpoint = str(cfg.get("endpoint_url") or "").strip()
        if not endpoint:
            return {"ok": False, "error": "Please enter an Endpoint URL first.", "models": []}
        fmt = str(cfg.get("api_format") or "openai").lower()
        api_key = str(cfg.get("api_key") or "").strip()
        timeout = min(30.0, float(cfg.get("timeout_sec") or 90))
        headers = self._build_headers(cfg, is_json_body=False)

        if fmt == "anthropic":
            url = normalize_anthropic_models_url(endpoint)
        elif fmt == "gemini":
            url = normalize_gemini_models_url(endpoint, api_key)
        else:
            url = normalize_openai_models_url(endpoint)

        try:
            resp = self._http_json(url, method="GET", headers=headers, payload=None, timeout=timeout)
        except Exception as exc:
            return {"ok": False, "error": str(exc), "models": []}

        models: list[str] = []
        if isinstance(resp, dict):
            if isinstance(resp.get("data"), list):
                for item in resp["data"]:
                    if isinstance(item, dict) and item.get("id"):
                        models.append(str(item["id"]))
                    elif isinstance(item, str):
                        models.append(item)
            elif isinstance(resp.get("models"), list):
                for item in resp["models"]:
                    if isinstance(item, dict):
                        mid = str(item.get("name") or item.get("id") or "").strip()
                        if mid.startswith("models/"):
                            mid = mid[len("models/") :]
                        if mid:
                            models.append(mid)
                    elif isinstance(item, str):
                        models.append(item)
        elif isinstance(resp, list):
            for item in resp:
                if isinstance(item, dict) and item.get("id"):
                    models.append(str(item["id"]))
                elif isinstance(item, str):
                    models.append(item)

        unique_models = sorted(dict.fromkeys(m for m in models if m))
        return {"ok": True, "models": unique_models, "count": len(unique_models)}

    def test_connection(self) -> dict[str, Any]:
        cfg = self._load_data()["config"]
        endpoint = str(cfg.get("endpoint_url") or "").strip()
        if not endpoint:
            return {"ok": False, "error": "Please enter an Endpoint URL first."}

        t0 = time.perf_counter()
        fmt = str(cfg.get("api_format") or "openai").lower()
        model = str(cfg.get("model") or "").strip()

        # First try lightweight /models query (zero token cost)
        models_res = self.fetch_models()
        if models_res.get("ok"):
            ms = max(1, int((time.perf_counter() - t0) * 1000))
            count = int(models_res.get("count") or 0)
            model_list = models_res.get("models") or []
            note = ""
            if model and model_list and model not in model_list:
                note = f" (Note: '{model}' not in listed models, but custom model IDs may still work)"
            return {
                "ok": True,
                "latency_ms": ms,
                "models_count": count,
                "models": model_list[:100],
                "message": f"Connected to {fmt} endpoint in {ms} ms ({count} model(s) listed).{note}",
            }

        # Fallback: minimal completion ping (for custom proxies that don't expose /models)
        if not model:
            return {"ok": False, "error": models_res.get("error") or "Model name is required to test chat endpoint."}

        try:
            reply_text, _ = self._invoke_provider_once(
                cfg,
                system_prompt="Reply with OK.",
                conversation=[{"role": "user", "content": "ping"}],
                use_native_tools=False,
                override_max_tokens=16,
            )
            ms = max(1, int((time.perf_counter() - t0) * 1000))
            snippet = (reply_text or "OK").strip()[:60]
            return {
                "ok": True,
                "latency_ms": ms,
                "message": f"Endpoint responded in {ms} ms: \"{snippet}\"",
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    # ---------------- Dynamic System Prompt ----------------

    def _build_system_prompt(self, cfg: dict[str, Any], *, prompt_tools_mode: bool = False) -> str:
        api = getattr(self.ctx, "api_bridge", None)
        status = api.get_status() if api else (self.ctx.runner.get_status() if self.ctx.runner else {})
        cfg_mod = self.ctx.get_module("configs")
        profiles_data = cfg_mod.list_profiles() if cfg_mod else {"profiles": [], "selected_id": None}
        profs = profiles_data.get("profiles") or []
        split_mod = self.ctx.get_module("split_tunnel")
        split_status = split_mod.get_status() if split_mod else {"mode": "global", "app_count": 0, "website_count": 0}
        active_prof = status.get("active_profile") or (cfg_mod.get_profile() if cfg_mod else None)
        eng = (self.ctx.settings_store.load().get("engine") or {}) if self.ctx.settings_store else {}
        warp_on = bool(eng.get("warp_chain_enabled", False))
        warp_pid = str(eng.get("warp_profile_id") or "")
        warp_clean_mode = str(eng.get("warp_clean_mode") or "google_ai")

        summary_lines = [
            "You are ModBox VPN's built-in Administrator AI Assistant on Windows.",
            "You have full live read and write access to the ModBox VPN desktop client via tools: server profiles & subscriptions, 1-click free Cloudflare WARP generation (generate_cloudflare_warp), global all-traffic WARP proxy chaining & Clean-Exit Guard (set_warp_chain), live WARP endpoint cleanliness optimization (optimize_warp_chain), live chain health inspection (check_chain_health), per-profile proxy chaining (upsert_profile with detour_profile_id), Split Tunneling (including routing any App or Website/Domain/IP/Geosite to another saved server config or chained WARP config using action='profile' and target_profile_id), sing-box engine settings, live logs, sing-box config inspection & validation, traffic & active connections, bandwidth limiter, kill switch, LAN proxy sharing, Windows integration, module toggles, and updates.",
            "",
            "OPERATING GUIDELINES:",
            "1. Inspect live state with read tools before making non-trivial edits (e.g. list_profiles before routing to a profile, get_split_tunnel before modifying rules, get_settings before tuning engine settings).",
            "2. Whenever the user asks to configure, edit, fix, route, ping, generate WARP, check IP health, optimize WARP endpoints, or toggle something, execute the appropriate write/control tools directly instead of telling them to click manually.",
            "3. When routing an app or website to a specific saved server config (or chained Cloudflare WARP config) in Split Tunneling, use manage_split_app or manage_split_website with action='profile' and target_profile_id set to that server's exact profile ID.",
            "4. For Cloudflare WARP requests: use generate_cloudflare_warp(detour_profile_id='__active__', endpoint_ip='188.114.97.3') for clean EU/FRA chained WARP. Use set_warp_chain(enabled=..., warp_clean_mode='google_ai'|'google_all'|'off') to control global WARP chaining and Clean-Exit Guard (default 'google_ai' avoids Gemini geo-blocks/CAPTCHAs). Use check_chain_health() to inspect live Exit IP/PoP/Google region/Gemini/ChatGPT status, and optimize_warp_chain() to find and save the cleanest non-RU WARP endpoint.",
            "5. After editing settings or split rules while the VPN is connected, mention whether a reconnect is needed (or reconnect immediately if the user asked to apply it now).",
            "6. Be concise, accurate, and clearly summarize every change made. Never fabricate tool results.",
            "",
            "LIVE QUICK CONTEXT:",
            f"- VPN Connected: {bool(status.get('connected'))} (Admin: {bool(status.get('is_admin'))})",
            f"- Active/Selected Server: {(active_prof or {}).get('name') or 'None'} ({(active_prof or {}).get('protocol') or 'n/a'})",
            f"- Global WARP Chain: {'ON' if warp_on else 'OFF'} (warp_profile_id={warp_pid or 'auto'}, warp_clean_mode={warp_clean_mode})",
            f"- Saved Servers: {len(profs)}",
            f"- Split Tunnel: mode={split_status.get('mode', 'global')}, apps={split_status.get('app_count', 0)}, websites={split_status.get('website_count', 0)}",
        ]
        extra_sys = str(cfg.get("system_prompt") or "").strip()
        if extra_sys:
            summary_lines.extend(["", "USER CUSTOM INSTRUCTIONS:", extra_sys])
        prompt = "\n".join(summary_lines)
        if prompt_tools_mode:
            prompt += _build_prompt_tools_instructions()
        return prompt

    # ---------------- Helper Lookups for Tool Execution ----------------

    def _resolve_profile(self, profile_id_or_name: str | None) -> dict[str, Any] | None:
        cfg_mod = self.ctx.get_module("configs")
        if not cfg_mod:
            return None
        data = cfg_mod.list_profiles()
        profs = data.get("profiles") or []
        if not profile_id_or_name:
            return cfg_mod.get_profile()
        needle = str(profile_id_or_name).strip()
        for p in profs:
            if str(p.get("id") or "") == needle:
                return p
        low = needle.lower()
        for p in profs:
            if str(p.get("name") or "").strip().lower() == low:
                return p
        for p in profs:
            if low in str(p.get("name") or "").strip().lower():
                return p
        return None

    def _resolve_profile_id(self, profile_id_or_name: str | None) -> str:
        raw = str(profile_id_or_name or "").strip()
        if not raw:
            return ""
        prof = self._resolve_profile(raw)
        return str(prof["id"]) if prof else raw

    @staticmethod
    def _call_split_with_optional_target(fn: Any, base_args: list[Any], target_profile_id: str) -> dict[str, Any]:
        sig = inspect.signature(fn)
        if "target_profile_id" in sig.parameters:
            return fn(*base_args, target_profile_id=target_profile_id)
        return fn(*base_args)

    # ---------------- Complete Tool Dispatcher ----------------

    def execute_tool(self, name: str, arguments: dict[str, Any] | None = None) -> tuple[dict[str, Any], bool]:
        """Execute a single AI tool by name. Returns (result_dict, did_mutate)."""
        args = arguments if isinstance(arguments, dict) else {}
        api = getattr(self.ctx, "api_bridge", None)
        cfg_mod = self.ctx.get_module("configs")
        split_mod = self.ctx.get_module("split_tunnel")
        logs_mod = self.ctx.get_module("live_logs")
        stats_mod = self.ctx.get_module("traffic_stats")
        lim_mod = self.ctx.get_module("bandwidth_limiter")
        ks_mod = self.ctx.get_module("kill_switch")
        lan_mod = self.ctx.get_module("lan_proxy")
        win_mod = self.ctx.get_module("windows_integration")
        upd_mod = self.ctx.get_module("updater")

        try:
            # --- READ TOOLS ---
            if name == "get_app_snapshot":
                status = api.get_status() if api else (self.ctx.runner.get_status() if self.ctx.runner else {})
                settings = self.ctx.settings_store.load()
                eng = dict(settings.get("engine") or {})
                warp_chain_enabled = bool(eng.get("warp_chain_enabled", False))
                warp_profile_id = str(eng.get("warp_profile_id") or "")
                warp_clean_mode = str(eng.get("warp_clean_mode") or "google_ai")
                eng["warp_chain_enabled"] = warp_chain_enabled
                eng["warp_profile_id"] = warp_profile_id
                eng["warp_clean_mode"] = warp_clean_mode
                profiles_data = cfg_mod.list_profiles() if cfg_mod else {"profiles": [], "subscriptions": [], "selected_id": None}
                profs = profiles_data.get("profiles") or []
                split_data = split_mod.get_config() if split_mod else {"mode": "global", "apps": [], "websites": []}
                modules = self.ctx.registry.list_modules_status() if self.ctx.registry else []
                return (
                    {
                        "ok": True,
                        "status": status,
                        "profile_count": len(profs),
                        "selected_profile_id": profiles_data.get("selected_id"),
                        "warp_chain_enabled": warp_chain_enabled,
                        "warp_profile_id": warp_profile_id,
                        "warp_clean_mode": warp_clean_mode,
                        "profiles_brief": [
                            {
                                "id": p.get("id"),
                                "name": p.get("name"),
                                "protocol": p.get("protocol"),
                                "server": p.get("server"),
                                "port": p.get("port"),
                                "latency_ms": p.get("latency_ms"),
                                "is_warp": bool(p.get("is_warp") or (p.get("outbound") or {}).get("_warp")),
                                "detour_profile_id": str(
                                    p.get("detour_profile_id")
                                    or ((p.get("outbound") or {}).get("_chain") or {}).get("detour_profile_id")
                                    or ""
                                ),
                            }
                            for p in profs[:30]
                        ],
                        "split_tunnel": {
                            "mode": split_data.get("mode", "global"),
                            "apps_count": len(split_data.get("apps") or []),
                            "websites_count": len(split_data.get("websites") or []),
                        },
                        "engine_settings": eng,
                        "ui_settings": settings.get("ui", {}),
                        "modules": [
                            {"id": m.get("id"), "name": m.get("name"), "enabled": m.get("enabled"), "loaded": m.get("loaded")}
                            for m in modules
                        ],
                    },
                    False,
                )

            if name == "list_profiles":
                if not cfg_mod:
                    return {"ok": False, "error": "Configs module is not loaded."}, False
                data = cfg_mod.list_profiles()
                sel_id = data.get("selected_id")
                brief = [
                    {
                        "id": p.get("id"),
                        "name": p.get("name"),
                        "protocol": p.get("protocol"),
                        "server": p.get("server"),
                        "port": p.get("port"),
                        "security": p.get("security"),
                        "network": p.get("network"),
                        "latency_ms": p.get("latency_ms"),
                        "subscription_id": p.get("subscription_id"),
                        "is_warp": bool(p.get("is_warp") or (p.get("outbound") or {}).get("_warp")),
                        "detour_profile_id": str(
                            p.get("detour_profile_id")
                            or ((p.get("outbound") or {}).get("_chain") or {}).get("detour_profile_id")
                            or ""
                        ),
                        "selected": p.get("id") == sel_id,
                    }
                    for p in (data.get("profiles") or [])
                ]
                return (
                    {
                        "ok": True,
                        "selected_id": sel_id,
                        "profiles": brief,
                        "subscriptions": data.get("subscriptions") or [],
                    },
                    False,
                )

            if name == "get_profile_details":
                if not cfg_mod:
                    return {"ok": False, "error": "Configs module is not loaded."}, False
                prof = self._resolve_profile(args.get("profile_id"))
                if not prof:
                    return {"ok": False, "error": "Profile not found."}, False
                return {"ok": True, "profile": prof}, False

            if name == "get_split_tunnel":
                if not split_mod:
                    return {"ok": False, "error": "Split Tunnel module is disabled or missing."}, False
                data = copy.deepcopy(split_mod.get_config())
                prof_map = {
                    p.get("id"): p.get("name")
                    for p in ((cfg_mod.list_profiles().get("profiles") if cfg_mod else []) or [])
                }
                for item in (data.get("apps") or []) + (data.get("websites") or []):
                    tpid = item.get("target_profile_id") or ""
                    if (item.get("action") or "").lower() == "profile":
                        item["target_profile_name"] = prof_map.get(tpid) or None
                        item["target_profile_missing"] = bool(tpid and tpid not in prof_map)
                return {"ok": True, **data}, False

            if name == "get_settings":
                return {"ok": True, "settings": self.ctx.settings_store.load()}, False

            if name == "get_logs":
                if not logs_mod:
                    return {"ok": False, "error": "Live Logs module is disabled."}, False
                limit = max(1, min(400, int(args.get("limit") or 80)))
                category = str(args.get("category") or "All")
                search = str(args.get("search") or "")
                return logs_mod.get_logs(category=category, search=search, since_id=0, limit=limit), False

            if name == "get_generated_config":
                if api:
                    return api.get_generated_config(), False
                return {"ok": False, "error": "ApiBridge is not attached."}, False

            if name == "validate_config":
                if api:
                    return api.validate_current_config(), False
                return {"ok": False, "error": "ApiBridge is not attached."}, False

            if name == "get_traffic_and_connections":
                if not stats_mod:
                    return {"ok": False, "error": "Traffic Stats module is disabled."}, False
                snap = stats_mod.get_snapshot()
                limit = max(1, min(120, int(args.get("limit") or 30)))
                snap["connections"] = (snap.get("connections") or [])[:limit]
                snap["history"] = (snap.get("history") or [])[-15:]
                return {"ok": True, **snap}, False

            if name == "list_running_apps":
                if not split_mod:
                    return {"ok": False, "error": "Split Tunnel module is disabled."}, False
                apps = split_mod.list_running_apps()
                q = str(args.get("search") or "").strip().lower()
                if q:
                    apps = [a for a in apps if q in a.get("exe", "").lower() or q in a.get("path", "").lower()]
                return {"ok": True, "count": len(apps), "apps": apps[:80]}, False

            if name == "list_modules":
                if not self.ctx.registry:
                    return {"ok": False, "error": "Registry unavailable."}, False
                return {"ok": True, "modules": self.ctx.registry.list_modules_status()}, False

            if name == "ping_profile":
                if not cfg_mod:
                    return {"ok": False, "error": "Configs module unavailable."}, False
                pid = self._resolve_profile_id(args.get("profile_id"))
                if not pid:
                    return {"ok": False, "error": "profile_id is required."}, False
                return cfg_mod.ping_profile(pid), False

            if name == "ping_all_profiles":
                if not cfg_mod:
                    return {"ok": False, "error": "Configs module unavailable."}, False
                res = cfg_mod.ping_all_profiles()
                return {"ok": res.get("ok", True), "results": res.get("results", {})}, False

            if name == "get_module_configs":
                wanted = str(args.get("module") or "").strip().lower()
                out: dict[str, Any] = {"ok": True}
                if not wanted or wanted == "kill_switch":
                    out["kill_switch"] = ks_mod.get_state() if ks_mod else {"loaded": False}
                if not wanted or wanted == "lan_proxy":
                    out["lan_proxy"] = lan_mod.get_state() if lan_mod else {"loaded": False}
                if not wanted or wanted == "bandwidth_limiter":
                    out["bandwidth_limiter"] = lim_mod.get_config() if lim_mod else {"loaded": False}
                if not wanted or wanted == "windows_integration":
                    out["windows_integration"] = win_mod.get_settings() if win_mod else {"loaded": False}
                if not wanted or wanted == "updater":
                    out["updater"] = upd_mod.get_state() if upd_mod else {"loaded": False}
                return out, False

            # --- WRITE / CONTROL TOOLS ---
            if name == "vpn_control":
                act = str(args.get("action") or "").strip().lower()
                pid = self._resolve_profile_id(args.get("profile_id")) if args.get("profile_id") else None
                if act == "select_profile":
                    if not cfg_mod or not pid:
                        return {"ok": False, "error": "profile_id is required for select_profile."}, False
                    res = cfg_mod.select_profile(pid)
                    return res, bool(res.get("ok"))
                if act == "connect":
                    if api:
                        res = api.connect(pid)
                    elif self.ctx.runner and cfg_mod:
                        if pid:
                            cfg_mod.select_profile(pid)
                        prof = cfg_mod.get_profile(pid)
                        res = self.ctx.runner.connect(prof) if prof else {"ok": False, "error": "No profile selected."}
                    else:
                        res = {"ok": False, "error": "VPN runner unavailable."}
                    return res, bool(res.get("ok"))
                if act == "disconnect":
                    res = api.disconnect() if api else (self.ctx.runner.disconnect() if self.ctx.runner else {"ok": False, "error": "Runner unavailable."})
                    return res, bool(res.get("ok"))
                if act == "reconnect":
                    if api:
                        res = api.reconnect()
                    elif self.ctx.runner and cfg_mod:
                        prof = cfg_mod.get_profile()
                        res = self.ctx.runner.connect(prof) if prof else {"ok": False, "error": "No profile selected."}
                    else:
                        res = {"ok": False, "error": "VPN runner unavailable."}
                    return res, bool(res.get("ok"))
                return {"ok": False, "error": f"Unknown vpn_control action '{act}'."}, False

            if name == "update_engine_settings":
                patch = args.get("patch") if isinstance(args.get("patch"), dict) else {
                    k: v for k, v in args.items() if k != "patch"
                }
                if not patch:
                    return {"ok": False, "error": "No engine settings provided in patch."}, False
                clean_patch = dict(patch)
                if "warp_clean_mode" in clean_patch:
                    cm = str(clean_patch.get("warp_clean_mode") or "").strip().lower()
                    if cm not in ("google_ai", "google_all", "off"):
                        return {
                            "ok": False,
                            "error": "warp_clean_mode must be 'google_ai', 'google_all', or 'off'.",
                        }, False
                    clean_patch["warp_clean_mode"] = cm
                if api:
                    res = api.save_engine_settings(clean_patch)
                else:
                    clean = dict(clean_patch)
                    clean["tun_auto_route"] = True
                    if "tun_strict_route" in clean:
                        clean["tun_strict_route"] = bool(clean["tun_strict_route"])
                    if "allow_insecure_tls" in clean:
                        clean["allow_insecure_tls"] = bool(clean["allow_insecure_tls"])
                    for ik in ("tun_mtu", "dns_cache_capacity", "mixed_port", "clash_api_port"):
                        if ik in clean:
                            clean[ik] = int(clean[ik])
                    updated = self.ctx.settings_store.update({"engine": clean})
                    res = {"ok": True, "settings": updated, "reconnect_required": bool(self.ctx.runner and self.ctx.runner.is_running)}
                return res, bool(res.get("ok"))

            if name == "reset_engine_defaults":
                if api:
                    res = api.reset_engine_defaults()
                    return res, bool(res.get("ok"))
                from core.registry import DEFAULT_ENGINE_SETTINGS

                updated = self.ctx.settings_store.update(
                    {"engine": dict(DEFAULT_ENGINE_SETTINGS), "settings_migration_v1310": True}
                )
                return {"ok": True, "settings": updated}, True

            if name == "update_ui_settings":
                patch = args.get("patch") if isinstance(args.get("patch"), dict) else {
                    k: v for k, v in args.items() if k != "patch"
                }
                if not patch:
                    return {"ok": False, "error": "No UI settings provided."}, False
                if api:
                    res = api.save_ui_settings(patch)
                else:
                    updated = self.ctx.settings_store.update({"ui": patch})
                    res = {"ok": True, "settings": updated}
                return res, bool(res.get("ok"))

            if name == "toggle_module":
                mod_id = str(args.get("module_id") or "").strip()
                if not mod_id or "enabled" not in args:
                    return {"ok": False, "error": "module_id and enabled are required."}, False
                en = bool(args["enabled"])
                if api:
                    res = api.set_module_enabled(mod_id, en)
                elif self.ctx.registry:
                    res = self.ctx.registry.set_module_enabled(mod_id, en)
                else:
                    res = {"ok": False, "error": "Module registry unavailable."}
                return res, bool(res.get("ok"))

            if name == "import_profiles":
                if not cfg_mod:
                    return {"ok": False, "error": "Configs module unavailable."}, False
                raw_text = str(args.get("raw_text") or "")
                res = cfg_mod.import_text(raw_text)
                return {k: v for k, v in res.items() if k != "data"}, bool(res.get("ok"))

            if name == "upsert_profile":
                if not cfg_mod:
                    return {"ok": False, "error": "Configs module unavailable."}, False
                pid = self._resolve_profile_id(args.get("id")) if args.get("id") else None
                existing = self._resolve_profile(pid) if pid else None
                if pid and not existing:
                    return {"ok": False, "error": f"Profile '{pid}' not found."}, False

                has_detour = "detour_profile_id" in args
                detour_val = ""
                if has_detour:
                    detour_raw = str(args.get("detour_profile_id") or "").strip()
                    if detour_raw == "__active__":
                        detour_val = "__active__"
                    elif detour_raw:
                        detour_val = self._resolve_profile_id(detour_raw)
                    else:
                        detour_val = ""

                payload: dict[str, Any] = {}
                if pid:
                    payload["id"] = pid
                if args.get("name"):
                    payload["name"] = str(args["name"])
                elif existing:
                    payload["name"] = existing.get("name", "")

                if isinstance(args.get("outbound"), dict):
                    ob_copy = copy.deepcopy(args["outbound"])
                    if has_detour:
                        if detour_val:
                            ob_copy["_chain"] = {"detour_profile_id": detour_val}
                        else:
                            ob_copy.pop("_chain", None)
                    payload["raw_json"] = json.dumps(ob_copy, ensure_ascii=False)
                elif isinstance(args.get("outbound_patch"), dict) and existing:
                    merged_ob = _deep_merge(existing.get("outbound") or {}, args["outbound_patch"])
                    if has_detour:
                        if detour_val:
                            merged_ob["_chain"] = {"detour_profile_id": detour_val}
                        else:
                            merged_ob.pop("_chain", None)
                    payload["raw_json"] = json.dumps(merged_ob, ensure_ascii=False)
                elif args.get("raw_json"):
                    payload["raw_json"] = str(args["raw_json"])
                elif isinstance(args.get("fields"), dict):
                    payload.update(args["fields"])
                    if pid:
                        payload["id"] = pid
                elif existing and (args.get("name") or has_detour):
                    ob_copy = copy.deepcopy(existing.get("outbound") or {})
                    if has_detour:
                        if detour_val:
                            ob_copy["_chain"] = {"detour_profile_id": detour_val}
                        else:
                            ob_copy.pop("_chain", None)
                    payload["raw_json"] = json.dumps(ob_copy, ensure_ascii=False)
                else:
                    return {"ok": False, "error": "Provide outbound, outbound_patch, raw_json, fields, or detour_profile_id."}, False

                if has_detour:
                    payload["detour_profile_id"] = detour_val

                res = cfg_mod.save_manual_profile(payload)
                return {k: v for k, v in res.items() if k not in ("data", "profiles_data")}, bool(res.get("ok"))

            if name == "generate_cloudflare_warp":
                if not cfg_mod:
                    return {"ok": False, "error": "Configs module unavailable."}, False
                gen_fn = getattr(cfg_mod, "generate_warp_profile", None)
                if not callable(gen_fn):
                    return {"ok": False, "error": "Cloudflare WARP generator is not available in Configs module."}, False

                warp_name = str(args.get("name") or "").strip()
                raw_detour = "__active__" if "detour_profile_id" not in args else str(args.get("detour_profile_id") or "").strip()
                if raw_detour and raw_detour != "__active__":
                    detour_id = self._resolve_profile_id(raw_detour)
                else:
                    detour_id = raw_detour
                port = int(args.get("port") or 2408)
                endpoint_ip = str(args.get("endpoint_ip") or "").strip()
                enable_all = bool(args.get("enable_all_traffic", False))

                gen_kwargs: dict[str, Any] = {
                    "name": warp_name,
                    "detour_profile_id": detour_id,
                    "port": port,
                }
                gen_sig = inspect.signature(gen_fn)
                if endpoint_ip and (
                    "endpoint_ip" in gen_sig.parameters
                    or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in gen_sig.parameters.values())
                ):
                    gen_kwargs["endpoint_ip"] = endpoint_ip
                res = gen_fn(**gen_kwargs)
                if not isinstance(res, dict) or not res.get("ok"):
                    return (res if isinstance(res, dict) else {"ok": False, "error": "WARP generation failed."}), False

                out = {k: v for k, v in res.items() if k not in ("data", "profiles_data")}
                new_prof = res.get("profile") or {}
                new_id = str(new_prof.get("id") or "")
                if enable_all and new_id:
                    patch = {"warp_chain_enabled": True, "warp_profile_id": new_id}
                    if api:
                        eng_res = api.save_engine_settings(patch)
                        out["reconnect_required"] = bool(eng_res.get("reconnect_required"))
                    else:
                        self.ctx.settings_store.update({"engine": patch})
                        out["reconnect_required"] = bool(self.ctx.runner and self.ctx.runner.is_running)
                    out["warp_chain_enabled"] = True
                    out["warp_profile_id"] = new_id
                else:
                    cur_eng = self.ctx.settings_store.load().get("engine") or {}
                    out["warp_chain_enabled"] = bool(cur_eng.get("warp_chain_enabled", False))
                    out["warp_profile_id"] = str(cur_eng.get("warp_profile_id") or "")
                return out, True

            if name == "set_warp_chain":
                if "enabled" not in args:
                    return {"ok": False, "error": "'enabled' (boolean) is required."}, False
                en = bool(args["enabled"])
                patch: dict[str, Any] = {"warp_chain_enabled": en}
                if "warp_profile_id" in args:
                    raw_wid = str(args.get("warp_profile_id") or "").strip()
                    patch["warp_profile_id"] = self._resolve_profile_id(raw_wid) if raw_wid else ""
                if "warp_clean_mode" in args and str(args.get("warp_clean_mode") or "").strip():
                    clean_mode = str(args.get("warp_clean_mode") or "").strip().lower()
                    if clean_mode not in ("google_ai", "google_all", "off"):
                        return {
                            "ok": False,
                            "error": "warp_clean_mode must be 'google_ai', 'google_all', or 'off'.",
                        }, False
                    patch["warp_clean_mode"] = clean_mode

                if api:
                    eng_res = api.save_engine_settings(patch)
                    updated_eng = (eng_res.get("settings") or {}).get("engine") or {}
                    reconnect_req = bool(eng_res.get("reconnect_required"))
                else:
                    updated = self.ctx.settings_store.update({"engine": patch})
                    updated_eng = updated.get("engine") or {}
                    reconnect_req = bool(self.ctx.runner and self.ctx.runner.is_running)

                effective_wid = str(updated_eng.get("warp_profile_id") or "")
                effective_clean_mode = str(updated_eng.get("warp_clean_mode") or "google_ai")
                resolved_prof = None
                if cfg_mod:
                    profs = cfg_mod.list_profiles().get("profiles") or []
                    if effective_wid:
                        resolved_prof = next((p for p in profs if p.get("id") == effective_wid), None)
                    if resolved_prof is None:
                        resolved_prof = next(
                            (
                                p
                                for p in profs
                                if p.get("is_warp")
                                or (p.get("outbound") or {}).get("_warp")
                                or (
                                    str(p.get("protocol") or "").lower() == "wireguard"
                                    and "warp" in str(p.get("name") or "").lower()
                                )
                            ),
                            None,
                        )
                out: dict[str, Any] = {
                    "ok": True,
                    "warp_chain_enabled": bool(updated_eng.get("warp_chain_enabled", en)),
                    "warp_profile_id": effective_wid,
                    "warp_clean_mode": effective_clean_mode,
                    "resolved_warp_profile": (
                        {"id": resolved_prof.get("id"), "name": resolved_prof.get("name")}
                        if resolved_prof
                        else None
                    ),
                    "reconnect_required": reconnect_req,
                }
                if en and not resolved_prof:
                    out["warning"] = "No Cloudflare WARP profile saved yet. Call generate_cloudflare_warp to create one."
                return out, True

            if name == "optimize_warp_chain":
                if not cfg_mod:
                    return {"ok": False, "error": "Configs module unavailable."}, False
                opt_fn = getattr(cfg_mod, "optimize_warp_profile", None)
                if not callable(opt_fn):
                    return {"ok": False, "error": "WARP optimizer is not available in Configs module."}, False

                raw_pid = str(args.get("profile_id") or "").strip()
                pid = self._resolve_profile_id(raw_pid) if raw_pid else ""
                raw_prim = str(args.get("primary_profile_id") or "").strip()
                prim_id = self._resolve_profile_id(raw_prim) if raw_prim else ""
                auto_reconnect = bool(args.get("auto_reconnect", True))

                opt_sig = inspect.signature(opt_fn)
                has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in opt_sig.parameters.values())
                if has_var_kw or ("profile_id" in opt_sig.parameters and "primary_profile_id" in opt_sig.parameters):
                    res = opt_fn(profile_id=pid, primary_profile_id=prim_id)
                elif "profile_id" in opt_sig.parameters:
                    res = opt_fn(profile_id=pid)
                else:
                    res = opt_fn(pid, prim_id)

                if not isinstance(res, dict) or not res.get("ok"):
                    return (
                        res if isinstance(res, dict) else {"ok": False, "error": "WARP endpoint optimization failed."}
                    ), False

                out = {k: v for k, v in res.items() if k not in ("data", "profiles_data")}
                is_connected = bool(
                    (api and (api.get_status() or {}).get("connected"))
                    or (self.ctx.runner and self.ctx.runner.is_running)
                )
                reconnected = False
                if auto_reconnect and is_connected:
                    if api:
                        r_res = api.reconnect()
                    elif self.ctx.runner and cfg_mod:
                        prof = cfg_mod.get_profile()
                        r_res = self.ctx.runner.connect(prof) if prof else {"ok": False, "error": "No profile selected."}
                    else:
                        r_res = {"ok": False, "error": "VPN runner unavailable."}
                    reconnected = bool(isinstance(r_res, dict) and r_res.get("ok"))
                    if reconnected:
                        out["reconnect_required"] = False
                    elif isinstance(r_res, dict) and r_res.get("error"):
                        out["reconnect_error"] = r_res["error"]
                out["reconnected"] = reconnected
                return out, True

            if name == "check_chain_health":
                if not cfg_mod:
                    return {"ok": False, "error": "Configs module unavailable."}, False
                chk_fn = getattr(cfg_mod, "check_chain_health", None)
                if not callable(chk_fn):
                    return {"ok": False, "error": "Chain health check is not available in Configs module."}, False
                res = chk_fn()
                if not isinstance(res, dict):
                    return {"ok": False, "error": "Chain health check returned invalid response."}, False
                return res, False

            if name == "delete_profile":
                if not cfg_mod:
                    return {"ok": False, "error": "Configs module unavailable."}, False
                pid = self._resolve_profile_id(args.get("profile_id"))
                if not pid:
                    return {"ok": False, "error": "profile_id is required."}, False
                res = cfg_mod.delete_profile(pid)
                return {k: v for k, v in res.items() if k != "data"}, bool(res.get("ok"))

            if name == "manage_subscription":
                if not cfg_mod:
                    return {"ok": False, "error": "Configs module unavailable."}, False
                op = str(args.get("operation") or "").strip().lower()
                if op == "add":
                    res = cfg_mod.add_subscription(str(args.get("name") or ""), str(args.get("url") or ""))
                elif op in ("sync", "refresh"):
                    res = cfg_mod.refresh_subscription(str(args.get("subscription_id") or ""))
                elif op in ("delete", "remove"):
                    res = cfg_mod.delete_subscription(
                        str(args.get("subscription_id") or ""),
                        bool(args.get("remove_profiles", True)),
                    )
                else:
                    return {"ok": False, "error": f"Unknown subscription operation '{op}'."}, False
                return {k: v for k, v in res.items() if k != "data"}, bool(res.get("ok"))

            if name == "set_split_mode":
                if not split_mod:
                    return {"ok": False, "error": "Split Tunnel module is disabled."}, False
                res = split_mod.set_mode(str(args.get("mode") or "global"))
                return {k: v for k, v in res.items() if k != "data"}, bool(res.get("ok"))

            if name == "manage_split_app":
                if not split_mod:
                    return {"ok": False, "error": "Split Tunnel module is disabled."}, False
                op = str(args.get("operation") or "").strip().lower()
                action = str(args.get("action") or "mode").strip()
                target_pid = self._resolve_profile_id(args.get("target_profile_id")) if args.get("target_profile_id") else ""
                if action.lower().startswith("profile:"):
                    target_pid = self._resolve_profile_id(action.split(":", 1)[1])
                    action = "profile"

                if op == "add":
                    exe = str(args.get("exe") or "").strip()
                    res = self._call_split_with_optional_target(
                        split_mod.add_app,
                        [exe, str(args.get("name") or ""), action],
                        target_pid,
                    )
                    out = {k: v for k, v in res.items() if k != "data"}
                    out.update({"exe": exe, "action": action, "target_profile_id": target_pid})
                    return out, bool(res.get("ok"))

                item_id = str(args.get("item_id") or "").strip()
                if not item_id and args.get("exe"):
                    want_exe = str(args["exe"]).strip().lower()
                    for a in split_mod.get_config().get("apps") or []:
                        if str(a.get("exe") or "").lower() == want_exe:
                            item_id = str(a["id"])
                            break
                if not item_id:
                    return {"ok": False, "error": "Could not locate app rule (provide item_id or matching exe)."}, False

                if op == "update":
                    res = self._call_split_with_optional_target(
                        split_mod.update_app_action,
                        [item_id, action],
                        target_pid,
                    )
                elif op == "toggle":
                    res = split_mod.toggle_app(item_id, bool(args.get("enabled", True)))
                elif op in ("delete", "remove"):
                    res = split_mod.remove_app(item_id)
                else:
                    return {"ok": False, "error": f"Unknown manage_split_app operation '{op}'."}, False
                return {k: v for k, v in res.items() if k != "data"}, bool(res.get("ok"))

            if name == "manage_split_website":
                if not split_mod:
                    return {"ok": False, "error": "Split Tunnel module is disabled."}, False
                op = str(args.get("operation") or "").strip().lower()
                action = str(args.get("action") or "direct").strip()
                target_pid = self._resolve_profile_id(args.get("target_profile_id")) if args.get("target_profile_id") else ""
                if action.lower().startswith("profile:"):
                    target_pid = self._resolve_profile_id(action.split(":", 1)[1])
                    action = "profile"

                if op == "add":
                    val = str(args.get("value") or "").strip()
                    mt = str(args.get("match_type") or "auto").strip()
                    note = str(args.get("note") or "")
                    res = self._call_split_with_optional_target(
                        split_mod.add_website,
                        [val, mt, action, note],
                        target_pid,
                    )
                    out = {k: v for k, v in res.items() if k != "data"}
                    out.update({"value": val, "action": action, "target_profile_id": target_pid})
                    return out, bool(res.get("ok"))

                item_id = str(args.get("item_id") or "").strip()
                if not item_id and args.get("value"):
                    want_val = str(args["value"]).strip().lower()
                    for w in split_mod.get_config().get("websites") or []:
                        if str(w.get("value") or "").lower() == want_val:
                            item_id = str(w["id"])
                            break
                if not item_id:
                    return {"ok": False, "error": "Could not locate website rule (provide item_id or matching value)."}, False

                if op == "update":
                    res = self._call_split_with_optional_target(
                        split_mod.update_website_action,
                        [item_id, action],
                        target_pid,
                    )
                elif op == "toggle":
                    res = split_mod.toggle_website(item_id, bool(args.get("enabled", True)))
                elif op in ("delete", "remove"):
                    res = split_mod.remove_website(item_id)
                else:
                    return {"ok": False, "error": f"Unknown manage_split_website operation '{op}'."}, False
                return {k: v for k, v in res.items() if k != "data"}, bool(res.get("ok"))

            if name == "manage_bandwidth_limiter":
                if not lim_mod:
                    return {"ok": False, "error": "Bandwidth Limiter module is disabled."}, False
                op = str(args.get("operation") or "").strip().lower()
                if op == "set_enabled":
                    res = lim_mod.set_enabled(bool(args.get("enabled", True)))
                elif op == "set_global":
                    cur = lim_mod.get_config().get("global") or {}
                    res = lim_mod.set_global_limit(
                        bool(args.get("enabled", cur.get("enabled", True))),
                        float(args.get("down_rate", cur.get("down_rate", 25.0))),
                        args.get("up_rate", cur.get("up_rate")),
                        str(args.get("unit") or cur.get("unit") or "Mbps"),
                    )
                elif op == "add_rule":
                    res = lim_mod.add_rule(
                        str(args.get("exe") or ""),
                        float(args.get("rate") or 5.0),
                        str(args.get("unit") or "Mbps"),
                        str(args.get("name") or ""),
                    )
                elif op in ("toggle_rule", "delete_rule", "remove_rule"):
                    rid = str(args.get("rule_id") or "").strip()
                    if not rid and args.get("exe"):
                        want_exe = str(args["exe"]).strip().lower()
                        for r in lim_mod.get_config().get("rules") or []:
                            if str(r.get("exe") or "").lower() == want_exe:
                                rid = str(r["id"])
                                break
                    if not rid:
                        return {"ok": False, "error": "rule_id (or matching exe) is required."}, False
                    if op == "toggle_rule":
                        res = lim_mod.toggle_rule(rid, bool(args.get("enabled", True)))
                    else:
                        res = lim_mod.remove_rule(rid)
                else:
                    return {"ok": False, "error": f"Unknown bandwidth limiter operation '{op}'."}, False
                return {k: v for k, v in res.items() if k != "data"}, bool(res.get("ok"))

            if name == "manage_kill_switch":
                if not ks_mod:
                    return {"ok": False, "error": "Kill Switch module is disabled."}, False
                op = str(args.get("operation") or "set").strip().lower()
                if op == "test":
                    return ks_mod.test_wfp(), False
                cur = ks_mod.get_state()
                en = bool(args["enabled"]) if "enabled" in args else bool(cur.get("enabled"))
                allow_lan = bool(args["allow_lan"]) if "allow_lan" in args else bool(cur.get("allow_lan", True))
                res = ks_mod.set_settings(en, allow_lan)
                return res, bool(res.get("ok"))

            if name == "manage_lan_proxy":
                if not lan_mod:
                    return {"ok": False, "error": "LAN Proxy module is disabled."}, False
                op = str(args.get("operation") or "set").strip().lower()
                if op == "block_client":
                    res = lan_mod.set_client_blocked(str(args.get("ip") or ""), bool(args.get("blocked", True)))
                elif op == "alias_client":
                    res = lan_mod.set_client_alias(str(args.get("ip") or ""), str(args.get("alias") or ""))
                else:
                    cur = lan_mod.get_state()
                    en = bool(args["enabled"]) if "enabled" in args else bool(cur.get("enabled"))
                    port = int(args.get("port") or cur.get("port") or 2080)
                    res = lan_mod.set_settings(en, port)
                return res, bool(res.get("ok"))

            if name == "manage_windows_integration":
                if not win_mod:
                    return {"ok": False, "error": "Windows Integration module is disabled."}, False
                patch = args.get("patch") if isinstance(args.get("patch"), dict) else {
                    k: v for k, v in args.items() if k != "patch"
                }
                res = win_mod.save_settings(patch)
                return res, bool(res.get("ok"))

            if name == "manage_traffic_quota":
                if not stats_mod:
                    return {"ok": False, "error": "Traffic Stats module is disabled."}, False
                op = str(args.get("operation") or "set_quota").strip().lower()
                if op == "reset_stats":
                    res = stats_mod.reset_stats()
                elif op == "close_connection":
                    res = stats_mod.close_connection(str(args.get("conn_id") or ""))
                else:
                    cur = (stats_mod.get_snapshot().get("quota") or {})
                    res = stats_mod.set_quota(
                        bool(args["enabled"]) if "enabled" in args else bool(cur.get("enabled")),
                        float(args.get("cap_gb", cur.get("cap_gb", 50.0))),
                        bool(args["auto_disconnect"]) if "auto_disconnect" in args else bool(cur.get("auto_disconnect")),
                    )
                return res, bool(res.get("ok"))

            if name == "clear_logs":
                if not logs_mod:
                    return {"ok": False, "error": "Live Logs module is disabled."}, False
                res = logs_mod.clear_logs()
                return res, bool(res.get("ok"))

            if name == "check_updates":
                if not upd_mod:
                    return {"ok": False, "error": "Auto-Updater module is disabled."}, False
                act = str(args.get("action") or "check").strip().lower()
                if act == "update_rulesets":
                    res = upd_mod.update_rulesets()
                    return {k: v for k, v in res.items() if k != "state"}, bool(res.get("ok"))
                if act == "save_settings":
                    patch = args.get("patch") if isinstance(args.get("patch"), dict) else {}
                    res = upd_mod.save_settings(patch)
                    return {k: v for k, v in res.items() if k != "state"}, bool(res.get("ok"))
                if act == "update_core":
                    res = upd_mod.update_core(force=False)
                    return {k: v for k, v in res.items() if k != "state"}, bool(res.get("ok"))
                if act == "update_wintun":
                    res = upd_mod.update_wintun(force=False)
                    return {k: v for k, v in res.items() if k != "state"}, bool(res.get("ok"))
                if act == "update_all":
                    res = upd_mod.update_all()
                    return {k: v for k, v in res.items() if k != "state"}, bool(res.get("ok"))
                res = upd_mod.check_now()
                return {k: v for k, v in res.items() if k != "state"}, False

            return {"ok": False, "error": f"Unknown tool '{name}'."}, False
        except Exception as exc:
            return {"ok": False, "error": str(exc)}, False

    # ---------------- Provider Formatters & Invoker ----------------

    @staticmethod
    def _openai_tools_payload() -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t["description"],
                    "parameters": t["parameters"],
                },
            }
            for t in TOOL_SPECS
        ]

    @staticmethod
    def _anthropic_tools_payload() -> list[dict[str, Any]]:
        return [
            {
                "name": t["name"],
                "description": t["description"],
                "input_schema": t["parameters"],
            }
            for t in TOOL_SPECS
        ]

    @staticmethod
    def _gemini_tools_payload() -> list[dict[str, Any]]:
        return [
            {
                "functionDeclarations": [
                    {
                        "name": t["name"],
                        "description": t["description"],
                        "parameters": t["parameters"],
                    }
                    for t in TOOL_SPECS
                ]
            }
        ]

    def _invoke_provider_once(
        self,
        cfg: dict[str, Any],
        *,
        system_prompt: str,
        conversation: list[dict[str, Any]],
        use_native_tools: bool,
        override_max_tokens: int | None = None,
    ) -> tuple[str, list[dict[str, Any]]]:
        """Call the configured LLM endpoint once and return (text, tool_calls)."""
        fmt = str(cfg.get("api_format") or "openai").lower()
        endpoint = str(cfg.get("endpoint_url") or "").strip()
        model = str(cfg.get("model") or "").strip()
        api_key = str(cfg.get("api_key") or "").strip()
        temperature = float(cfg.get("temperature", 0.3))
        max_tokens = int(override_max_tokens or cfg.get("max_tokens", 2048))
        timeout = float(cfg.get("timeout_sec", 90))
        headers = self._build_headers(cfg, is_json_body=True)

        if fmt == "openai":
            url = normalize_openai_chat_url(endpoint)
            msgs: list[dict[str, Any]] = [{"role": "system", "content": system_prompt}]
            msgs.extend(conversation)
            body: dict[str, Any] = {
                "model": model,
                "messages": msgs,
                "temperature": temperature,
                "max_tokens": max_tokens,
            }
            if use_native_tools:
                body["tools"] = self._openai_tools_payload()
                body["tool_choice"] = "auto"

            resp = self._http_json(url, method="POST", headers=headers, payload=body, timeout=timeout)
            choices = resp.get("choices") or []
            if not choices:
                raise RuntimeError("Endpoint returned no choices in response.")
            msg = choices[0].get("message") or {}
            raw_content = msg.get("content")
            if isinstance(raw_content, list):
                text = "\n".join(
                    str(b.get("text") or "") for b in raw_content if isinstance(b, dict) and b.get("text")
                )
            else:
                text = str(raw_content or "")

            calls: list[dict[str, Any]] = []
            for tc in msg.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                fn = tc.get("function") or {}
                fn_name = str(fn.get("name") or "").strip()
                raw_args = fn.get("arguments")
                if isinstance(raw_args, str):
                    try:
                        parsed_args = json.loads(raw_args) if raw_args.strip() else {}
                    except json.JSONDecodeError:
                        parsed_args = {}
                elif isinstance(raw_args, dict):
                    parsed_args = raw_args
                else:
                    parsed_args = {}
                if fn_name:
                    calls.append(
                        {
                            "id": str(tc.get("id") or f"call_{uuid.uuid4().hex[:8]}"),
                            "name": fn_name,
                            "arguments": parsed_args if isinstance(parsed_args, dict) else {},
                            "raw_tc": tc,
                        }
                    )
            # Legacy OpenAI function_call support
            if not calls and isinstance(msg.get("function_call"), dict):
                fc = msg["function_call"]
                fn_name = str(fc.get("name") or "").strip()
                raw_args = fc.get("arguments")
                try:
                    parsed_args = json.loads(raw_args) if isinstance(raw_args, str) and raw_args.strip() else (raw_args or {})
                except json.JSONDecodeError:
                    parsed_args = {}
                if fn_name:
                    calls.append(
                        {
                            "id": f"call_{uuid.uuid4().hex[:8]}",
                            "name": fn_name,
                            "arguments": parsed_args if isinstance(parsed_args, dict) else {},
                        }
                    )
            return text, calls

        if fmt == "anthropic":
            url = normalize_anthropic_messages_url(endpoint)
            body = {
                "model": model,
                "system": system_prompt,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "messages": conversation,
            }
            if use_native_tools:
                body["tools"] = self._anthropic_tools_payload()

            resp = self._http_json(url, method="POST", headers=headers, payload=body, timeout=timeout)
            blocks = resp.get("content") or []
            text_parts: list[str] = []
            calls = []
            for blk in blocks:
                if not isinstance(blk, dict):
                    continue
                btype = blk.get("type")
                if btype == "text":
                    text_parts.append(str(blk.get("text") or ""))
                elif btype == "tool_use":
                    fn_name = str(blk.get("name") or "").strip()
                    inp = blk.get("input") if isinstance(blk.get("input"), dict) else {}
                    if fn_name:
                        calls.append(
                            {
                                "id": str(blk.get("id") or f"toolu_{uuid.uuid4().hex[:8]}"),
                                "name": fn_name,
                                "arguments": inp,
                                "raw_block": blk,
                            }
                        )
            return "\n".join(text_parts).strip(), calls

        if fmt == "gemini":
            url = normalize_gemini_generate_url(endpoint, model, api_key)
            body = {
                "systemInstruction": {"parts": [{"text": system_prompt}]},
                "contents": conversation,
                "generationConfig": {
                    "temperature": temperature,
                    "maxOutputTokens": max_tokens,
                },
            }
            if use_native_tools:
                body["tools"] = self._gemini_tools_payload()

            resp = self._http_json(url, method="POST", headers=headers, payload=body, timeout=timeout)
            cands = resp.get("candidates") or []
            if not cands:
                fb = resp.get("promptFeedback") or {}
                raise RuntimeError(f"Gemini returned no candidates ({fb}).")
            parts = ((cands[0].get("content") or {}).get("parts")) or []
            text_parts = []
            calls = []
            for part in parts:
                if not isinstance(part, dict):
                    continue
                if "text" in part and part["text"] is not None:
                    text_parts.append(str(part["text"]))
                if isinstance(part.get("functionCall"), dict):
                    fc = part["functionCall"]
                    fn_name = str(fc.get("name") or "").strip()
                    fargs = fc.get("args") if isinstance(fc.get("args"), dict) else {}
                    if fn_name:
                        calls.append(
                            {
                                "id": f"gem_{uuid.uuid4().hex[:8]}",
                                "name": fn_name,
                                "arguments": fargs,
                                "raw_part": part,
                            }
                        )
            return "\n".join(text_parts).strip(), calls

        raise RuntimeError(f"Unsupported api_format '{fmt}'.")

    @staticmethod
    def _history_to_provider_messages(fmt: str, stored_messages: list[dict[str, Any]], user_text: str) -> list[dict[str, Any]]:
        recent = stored_messages[-MAX_HISTORY_FOR_MODEL:]
        out: list[dict[str, Any]] = []
        if fmt == "gemini":
            for m in recent:
                role = "model" if m.get("role") == "assistant" else "user"
                content = str(m.get("content") or "").strip()
                if content:
                    out.append({"role": role, "parts": [{"text": content}]})
            out.append({"role": "user", "parts": [{"text": user_text}]})
            return out

        for m in recent:
            role = m.get("role")
            if role not in ("user", "assistant"):
                continue
            content = str(m.get("content") or "").strip()
            if content:
                out.append({"role": role, "content": content})
        out.append({"role": "user", "content": user_text})
        return out

    # ---------------- Agentic Chat Loop ----------------

    def send_message(self, text: str) -> dict[str, Any]:
        user_text = str(text or "").strip()
        if not user_text:
            return {"ok": False, "error": "Message cannot be empty."}

        data = self._load_data()
        cfg = data["config"]
        configured, reason = self._is_configured(cfg)
        if not configured:
            return {"ok": False, "error": f"AI Assistant is not configured: {reason}. Open Endpoint Settings first."}

        fmt = str(cfg.get("api_format") or "openai").lower()
        conversation = self._history_to_provider_messages(fmt, data["messages"], user_text)

        use_native_tools = True
        tool_events: list[dict[str, Any]] = []
        mutated = False
        final_reply = ""

        try:
            for _step in range(MAX_TOOL_ITERATIONS):
                sys_prompt = self._build_system_prompt(cfg, prompt_tools_mode=not use_native_tools)
                try:
                    reply_text, tool_calls = self._invoke_provider_once(
                        cfg,
                        system_prompt=sys_prompt,
                        conversation=conversation,
                        use_native_tools=use_native_tools,
                    )
                except AiHttpError as http_exc:
                    if use_native_tools and _is_tools_unsupported_error(http_exc):
                        # Automatically fall back to prompt-based ```tool_call``` mode!
                        use_native_tools = False
                        self.ctx.emit_log(
                            "SYSTEM",
                            "AI endpoint rejected native tools param; retrying automatically with prompt-based tool calling.",
                        )
                        sys_prompt = self._build_system_prompt(cfg, prompt_tools_mode=True)
                        reply_text, tool_calls = self._invoke_provider_once(
                            cfg,
                            system_prompt=sys_prompt,
                            conversation=conversation,
                            use_native_tools=False,
                        )
                    else:
                        raise

                # In prompt-tools mode (or if model emitted ```tool_call``` blocks anyway), parse them
                prompt_mode_calls = False
                if not tool_calls and (not use_native_tools or "```tool_call" in reply_text.lower()):
                    parsed_calls = parse_prompt_tool_calls(reply_text, TOOL_NAMES)
                    if parsed_calls:
                        tool_calls = parsed_calls
                        prompt_mode_calls = True

                if not tool_calls:
                    final_reply = strip_prompt_tool_calls(reply_text) or reply_text
                    break

                # Execute requested tools
                step_results: list[tuple[dict[str, Any], dict[str, Any]]] = []
                for tc in tool_calls:
                    t_name = tc["name"]
                    t_args = tc.get("arguments") or {}
                    res, did_mut = self.execute_tool(t_name, t_args)
                    if did_mut:
                        mutated = True
                    summary = _summarize_tool_result(t_name, res)
                    tool_events.append(
                        {
                            "name": t_name,
                            "arguments": t_args,
                            "ok": bool(res.get("ok", True)) if isinstance(res, dict) else True,
                            "summary": summary,
                            "result_preview": _truncate_json(res, 1200),
                        }
                    )
                    step_results.append((tc, res))

                # Append tool call + results to provider conversation for next iteration
                if prompt_mode_calls or not use_native_tools:
                    serialized_results = [
                        {"name": tc["name"], "result": res} for tc, res in step_results
                    ]
                    feedback = (
                        "Tool results:\n"
                        + _truncate_json(serialized_results, MAX_TOOL_RESULT_CHARS)
                        + "\nUse these results to continue. Call another tool if needed or provide your concise final answer."
                    )
                    if fmt == "gemini":
                        conversation.append({"role": "model", "parts": [{"text": reply_text or "Calling tools..."}]})
                        conversation.append({"role": "user", "parts": [{"text": feedback}]})
                    else:
                        conversation.append({"role": "assistant", "content": reply_text or "Calling tools..."})
                        conversation.append({"role": "user", "content": feedback})
                elif fmt == "openai":
                    assistant_msg: dict[str, Any] = {
                        "role": "assistant",
                        "content": reply_text or None,
                        "tool_calls": [
                            {
                                "id": tc["id"],
                                "type": "function",
                                "function": {
                                    "name": tc["name"],
                                    "arguments": json.dumps(tc.get("arguments") or {}, ensure_ascii=False),
                                },
                            }
                            for tc, _ in step_results
                        ],
                    }
                    conversation.append(assistant_msg)
                    for tc, res in step_results:
                        conversation.append(
                            {
                                "role": "tool",
                                "tool_call_id": tc["id"],
                                "name": tc["name"],
                                "content": _truncate_json(res),
                            }
                        )
                elif fmt == "anthropic":
                    assistant_blocks: list[dict[str, Any]] = []
                    if reply_text:
                        assistant_blocks.append({"type": "text", "text": reply_text})
                    for tc, _ in step_results:
                        assistant_blocks.append(
                            {
                                "type": "tool_use",
                                "id": tc["id"],
                                "name": tc["name"],
                                "input": tc.get("arguments") or {},
                            }
                        )
                    conversation.append({"role": "assistant", "content": assistant_blocks})
                    result_blocks = [
                        {
                            "type": "tool_result",
                            "tool_use_id": tc["id"],
                            "content": _truncate_json(res),
                        }
                        for tc, res in step_results
                    ]
                    conversation.append({"role": "user", "content": result_blocks})
                elif fmt == "gemini":
                    model_parts: list[dict[str, Any]] = []
                    if reply_text:
                        model_parts.append({"text": reply_text})
                    for tc, _ in step_results:
                        model_parts.append(
                            {"functionCall": {"name": tc["name"], "args": tc.get("arguments") or {}}}
                        )
                    conversation.append({"role": "model", "parts": model_parts})
                    resp_parts = [
                        {
                            "functionResponse": {
                                "name": tc["name"],
                                "response": {"result": res},
                            }
                        }
                        for tc, res in step_results
                    ]
                    conversation.append({"role": "user", "parts": resp_parts})
            else:
                if not final_reply:
                    final_reply = "Completed requested tool actions (reached maximum tool steps)."
        except Exception as exc:
            self.ctx.emit_log("ERROR", f"AI Assistant error: {exc}")
            return {
                "ok": False,
                "error": str(exc),
                "tool_events": tool_events,
                "mutated": mutated,
                "messages": self._load_data()["messages"],
            }

        now = int(time.time())
        fresh = self._load_data()
        fresh["messages"].append(
            {
                "id": uuid.uuid4().hex[:10],
                "role": "user",
                "content": user_text,
                "tool_calls": [],
                "timestamp": now,
            }
        )
        fresh["messages"].append(
            {
                "id": uuid.uuid4().hex[:10],
                "role": "assistant",
                "content": final_reply,
                "tool_calls": tool_events,
                "timestamp": int(time.time()),
            }
        )
        saved = self._save_data(fresh)
        return {
            "ok": True,
            "reply": final_reply,
            "tool_events": tool_events,
            "mutated": mutated,
            "messages": saved["messages"],
        }

    def get_api(self) -> dict[str, Any]:
        return {
            "ai_get_state": self.get_state,
            "ai_save_config": self.save_config,
            "ai_test_connection": self.test_connection,
            "ai_fetch_models": self.fetch_models,
            "ai_send_message": self.send_message,
            "ai_clear_history": self.clear_history,
        }
