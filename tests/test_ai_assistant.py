"""Tests for the Windows AI Chat Assistant module (modules/ai_assistant.py).

Spins up a local mock OpenAI/Anthropic-compatible `http.server` and verifies:
  1. Endpoint URL normalization (OpenAI / Anthropic / Gemini)
  2. Full native tool-calling loop that reads AND mutates real ModBox stores
  3. Automatic fallback to prompt-based ```tool_call``` blocks on HTTP 400 "tools unsupported"
  4. ai_fetch_models & ai_test_connection against the mock server
"""

from __future__ import annotations

import json
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

import pytest

from app import ApiBridge
from core.registry import AppContext, ModuleRegistry
from core.singbox_runner import SingboxRunner
from modules import ai_assistant as ai


VLESS_A = (
    "vless://11111111-2222-3333-4444-555555555555@primary.example.com:443"
    "?encryption=none&security=reality&sni=ea.com&fp=chrome"
    "&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1a2b3c&type=tcp#PrimaryNode"
)
VLESS_B = (
    "vless://66666666-7777-8888-9999-000000000000@streaming.example.net:8443"
    "?encryption=none&security=tls&sni=streaming.example.net&type=tcp#StreamingNode"
)


# ---------------- Mock LLM HTTP server ----------------


class _MockLLM:
    """Threaded local HTTP server whose responses are produced by a Python callback."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.responder: Callable[[str, str, dict[str, Any], dict[str, str]], tuple[int, Any]] = (
            lambda method, path, body, headers: (404, {"error": "no responder"})
        )
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:  # silence test output
                pass

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw.decode("utf-8")) if raw else {}
                except json.JSONDecodeError:
                    body = {}
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                outer.requests.append({"method": method, "path": self.path, "body": body, "headers": hdrs})
                status, payload = outer.responder(method, self.path, body, hdrs)
                data = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:  # noqa: N802
                self._handle("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._handle("POST")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def mock_llm():
    srv = _MockLLM()
    try:
        yield srv
    finally:
        srv.close()


@pytest.fixture()
def app_env(tmp_path):
    """Boot a real AppContext + ModuleRegistry + ApiBridge with two imported server profiles."""
    root = Path(__file__).resolve().parent.parent
    shutil.copy(root / "features.json", tmp_path / "features.json")
    (tmp_path / "bin").mkdir(exist_ok=True)
    core_exe = root / "bin" / "sing-box.exe"
    if core_exe.exists():
        shutil.copy(core_exe, tmp_path / "bin" / "sing-box.exe")

    ctx = AppContext(tmp_path)
    runner = SingboxRunner(ctx)
    ctx.runner = runner
    reg = ModuleRegistry(ctx)
    reg.load_enabled_modules()
    reg.start_all()
    api = ApiBridge(ctx, runner, reg, lambda: None)
    assert getattr(ctx, "api_bridge", None) is api

    imp = api.call_api("configs_import_text", [VLESS_A + "\n" + VLESS_B])
    assert imp["ok"] is True and imp["added"] == 2
    profiles = api.call_api("configs_list")["profiles"]
    primary = next(p for p in profiles if p["name"] == "PrimaryNode")
    streaming = next(p for p in profiles if p["name"] == "StreamingNode")
    api.call_api("configs_select", [primary["id"]])

    ai_mod = ctx.get_module("ai_assistant")
    assert ai_mod is not None, f"ai_assistant failed to load: {reg.load_errors}"
    try:
        yield {"ctx": ctx, "api": api, "reg": reg, "ai": ai_mod, "primary": primary, "streaming": streaming}
    finally:
        reg.shutdown_all()


def _openai_tool_call(call_id: str, name: str, args: dict[str, Any]) -> dict[str, Any]:
    return {"id": call_id, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}


def _openai_reply(content: str | None = None, tool_calls: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    msg: dict[str, Any] = {"role": "assistant", "content": content}
    if tool_calls:
        msg["tool_calls"] = tool_calls
    return {
        "id": "chatcmpl-mock",
        "object": "chat.completion",
        "choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls" if tool_calls else "stop"}],
    }


# ---------------- 1. Endpoint URL normalization ----------------


def test_endpoint_url_normalization():
    # OpenAI-compatible chat completions
    assert ai.normalize_openai_chat_url("https://api.openai.com/v1") == "https://api.openai.com/v1/chat/completions"
    assert ai.normalize_openai_chat_url("https://api.openai.com/v1/") == "https://api.openai.com/v1/chat/completions"
    assert (
        ai.normalize_openai_chat_url("https://api.openai.com/v1/chat/completions")
        == "https://api.openai.com/v1/chat/completions"
    )
    assert ai.normalize_openai_chat_url("http://localhost:11434") == "http://localhost:11434/v1/chat/completions"
    assert ai.normalize_openai_chat_url("http://localhost:11434/") == "http://localhost:11434/v1/chat/completions"
    assert (
        ai.normalize_openai_chat_url("https://openrouter.ai/api/v1")
        == "https://openrouter.ai/api/v1/chat/completions"
    )

    # OpenAI-compatible model listing
    assert ai.normalize_openai_models_url("https://api.openai.com/v1") == "https://api.openai.com/v1/models"
    assert (
        ai.normalize_openai_models_url("https://api.openai.com/v1/chat/completions")
        == "https://api.openai.com/v1/models"
    )
    assert ai.normalize_openai_models_url("http://127.0.0.1:1234") == "http://127.0.0.1:1234/v1/models"

    # Anthropic
    assert ai.normalize_anthropic_messages_url("https://api.anthropic.com") == "https://api.anthropic.com/v1/messages"
    assert ai.normalize_anthropic_messages_url("https://api.anthropic.com/v1") == "https://api.anthropic.com/v1/messages"
    assert (
        ai.normalize_anthropic_messages_url("https://api.anthropic.com/v1/messages/")
        == "https://api.anthropic.com/v1/messages"
    )
    assert ai.normalize_anthropic_models_url("https://api.anthropic.com/v1/messages") == "https://api.anthropic.com/v1/models"

    # Google Gemini
    assert (
        ai.normalize_gemini_generate_url("https://generativelanguage.googleapis.com/v1beta", "gemini-2.5-flash", "KEY123")
        == "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=KEY123"
    )
    assert (
        ai.normalize_gemini_generate_url("https://generativelanguage.googleapis.com", "models/gemini-2.0-flash", "")
        == "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent"
    )
    assert (
        ai.normalize_gemini_models_url("https://generativelanguage.googleapis.com/v1beta/", "K")
        == "https://generativelanguage.googleapis.com/v1beta/models?key=K"
    )

    # Custom headers parsing
    assert ai.parse_custom_headers('{"X-Title": "ModBox"}') == {"X-Title": "ModBox"}
    assert ai.parse_custom_headers("HTTP-Referer: https://modbox.local\nX-Test: 1") == {
        "HTTP-Referer": "https://modbox.local",
        "X-Test": "1",
    }
    with pytest.raises(ValueError):
        ai.parse_custom_headers("[1, 2]")


def test_prompt_tool_call_parser_extracts_and_strips_blocks():
    text = (
        "Let me check.\n```tool_call\n{\"name\": \"get_logs\", \"arguments\": {\"limit\": 5}}\n```\n"
        "```json\n{\"name\": \"not_a_tool\", \"arguments\": {}}\n```"
    )
    calls = ai.parse_prompt_tool_calls(text, ai.TOOL_NAMES)
    assert [c["name"] for c in calls] == ["get_logs"]
    assert calls[0]["arguments"] == {"limit": 5}
    assert "tool_call" not in ai.strip_prompt_tool_calls(text)


# ---------------- 2. Native OpenAI tool-calling loop ----------------


def test_native_tool_loop_reads_and_mutates_real_stores(app_env, mock_llm):
    api = app_env["api"]
    ai_mod = app_env["ai"]
    streaming_id = app_env["streaming"]["id"]

    def responder(method, path, body, headers):
        assert path == "/v1/chat/completions", path
        assert body.get("tools"), "native tools param must be sent"
        assert body["messages"][0]["role"] == "system"
        assert "ModBox VPN" in body["messages"][0]["content"]
        assert headers.get("authorization") == "Bearer sk-test-123"
        assert headers.get("x-custom") == "yes"
        tool_msgs = [m for m in body["messages"] if m.get("role") == "tool"]
        if not tool_msgs:
            return 200, _openai_reply(None, [_openai_tool_call("call_1", "get_app_snapshot", {})])
        if len(tool_msgs) == 1:
            snap = json.loads(tool_msgs[0]["content"])
            assert snap["ok"] is True and snap["profile_count"] == 2
            return 200, _openai_reply(
                "Applying changes.",
                [
                    _openai_tool_call("call_2", "update_engine_settings", {"patch": {"tun_mtu": 1380, "block_quic_udp443": True}}),
                    _openai_tool_call(
                        "call_3",
                        "manage_split_website",
                        {"operation": "add", "value": "youtube.com", "action": "profile", "target_profile_id": streaming_id},
                    ),
                ],
            )
        return 200, _openai_reply("Done! Set MTU to **1380** and routed `youtube.com` to StreamingNode.")

    mock_llm.responder = responder

    saved = api.call_api(
        "ai_save_config",
        [
            {
                "api_format": "openai",
                "endpoint_url": mock_llm.base_url,
                "api_key": "sk-test-123",
                "model": "mock-gpt",
                "custom_headers": '{"X-Custom": "yes"}',
                "temperature": 0.2,
                "max_tokens": 512,
            }
        ],
    )
    assert saved["ok"] is True and saved["configured"] is True

    res = api.call_api("ai_send_message", ["Lower MTU and route YouTube to my streaming server"])
    assert res["ok"] is True, res
    assert res["mutated"] is True
    assert "1380" in res["reply"]
    names = [ev["name"] for ev in res["tool_events"]]
    assert names == ["get_app_snapshot", "update_engine_settings", "manage_split_website"]
    assert all(ev["ok"] for ev in res["tool_events"]), res["tool_events"]

    # Real stores were mutated
    assert app_env["ctx"].settings_store.load()["engine"]["tun_mtu"] == 1380
    split = api.call_api("split_get")
    yt = next(w for w in split["websites"] if w["value"] == "youtube.com")
    assert yt["action"] == "profile"
    assert yt["target_profile_id"] == streaming_id

    # Chat history persisted with tool_calls metadata
    state = ai_mod.get_state()
    assert [m["role"] for m in state["messages"]] == ["user", "assistant"]
    assert len(state["messages"][1]["tool_calls"]) == 3
    assert len(mock_llm.requests) == 3


def test_split_rule_target_can_be_resolved_by_profile_name(app_env, mock_llm):
    """AI may reference target config by its display name; module resolves it to the real ID."""
    ai_mod = app_env["ai"]
    res, mutated = ai_mod.execute_tool(
        "manage_split_app",
        {"operation": "add", "exe": "discord.exe", "action": "profile", "target_profile_id": "StreamingNode"},
    )
    assert res["ok"] is True, res
    assert mutated is True
    split, _ = ai_mod.execute_tool("get_split_tunnel", {})
    rule = next(a for a in split["apps"] if a["exe"] == "discord.exe")
    assert rule["target_profile_id"] == app_env["streaming"]["id"]
    assert rule["target_profile_name"] == "StreamingNode"


# ---------------- 3. Automatic prompt-based fallback ----------------


def test_fallback_to_prompt_tool_calls_when_tools_rejected(app_env, mock_llm):
    api = app_env["api"]
    streaming_id = app_env["streaming"]["id"]
    seen = {"rejected": 0, "fallback_calls": 0}

    def responder(method, path, body, headers):
        if "tools" in body:
            seen["rejected"] += 1
            return 400, {"error": {"message": "tools is not supported for this model", "type": "invalid_request_error"}}
        seen["fallback_calls"] += 1
        system = body["messages"][0]["content"]
        assert "TOOL CALLING PROTOCOL" in system and "manage_split_app" in system
        feedback = [m for m in body["messages"] if m.get("role") == "user" and str(m.get("content", "")).startswith("Tool results:")]
        if not feedback:
            content = (
                "I'll inspect and then edit.\n"
                "```tool_call\n"
                + json.dumps({"name": "get_split_tunnel", "arguments": {}})
                + "\n```\n```tool_call\n"
                + json.dumps(
                    {
                        "name": "manage_split_app",
                        "arguments": {"operation": "add", "exe": "steam.exe", "action": "profile", "target_profile_id": streaming_id},
                    }
                )
                + "\n```"
            )
            return 200, _openai_reply(content)
        assert "steam.exe" in feedback[-1]["content"]
        return 200, _openai_reply("Steam now routes through StreamingNode.")

    mock_llm.responder = responder
    assert api.call_api(
        "ai_save_config",
        [{"api_format": "openai", "endpoint_url": mock_llm.base_url + "/v1/chat/completions", "api_key": "", "model": "local-llm"}],
    )["ok"]

    res = api.call_api("ai_send_message", ["Route Steam to my streaming server"])
    assert res["ok"] is True, res
    assert res["mutated"] is True
    assert seen["rejected"] == 1
    assert seen["fallback_calls"] == 2
    assert [ev["name"] for ev in res["tool_events"]] == ["get_split_tunnel", "manage_split_app"]
    assert "tool_call" not in res["reply"]

    split = api.call_api("split_get")
    steam = next(a for a in split["apps"] if a["exe"] == "steam.exe")
    assert steam["action"] == "profile" and steam["target_profile_id"] == streaming_id


# ---------------- 4. Models listing & connection test ----------------


def test_fetch_models_and_test_connection(app_env, mock_llm):
    api = app_env["api"]

    def responder(method, path, body, headers):
        if method == "GET" and path == "/v1/models":
            return 200, {"object": "list", "data": [{"id": "mock-b"}, {"id": "mock-a"}, {"id": "mock-a"}]}
        return 404, {"error": "not found"}

    mock_llm.responder = responder
    assert api.call_api(
        "ai_save_config",
        [{"api_format": "openai", "endpoint_url": mock_llm.base_url + "/v1/", "api_key": "k", "model": "mock-a"}],
    )["ok"]

    models = api.call_api("ai_fetch_models")
    assert models["ok"] is True
    assert models["models"] == ["mock-a", "mock-b"]

    test = api.call_api("ai_test_connection")
    assert test["ok"] is True, test
    assert test["models_count"] == 2
    assert "Connected" in test["message"]


def test_connection_falls_back_to_chat_ping_when_models_endpoint_missing(app_env, mock_llm):
    api = app_env["api"]

    def responder(method, path, body, headers):
        if method == "POST" and path == "/v1/chat/completions":
            assert "tools" not in body
            return 200, _openai_reply("OK")
        return 404, {"error": "not found"}

    mock_llm.responder = responder
    api.call_api("ai_save_config", [{"api_format": "openai", "endpoint_url": mock_llm.base_url, "model": "m"}])
    test = api.call_api("ai_test_connection")
    assert test["ok"] is True, test
    assert "OK" in test["message"]


def test_http_error_reports_status_and_body_snippet(app_env, mock_llm):
    api = app_env["api"]
    mock_llm.responder = lambda m, p, b, h: (401, {"error": {"message": "Invalid API key provided"}})
    api.call_api("ai_save_config", [{"api_format": "openai", "endpoint_url": mock_llm.base_url, "api_key": "bad", "model": "m"}])
    res = api.call_api("ai_send_message", ["hi"])
    assert res["ok"] is False
    assert "HTTP 401" in res["error"] and "Invalid API key" in res["error"]


# ---------------- Anthropic native tool loop ----------------


def test_anthropic_native_tool_loop(app_env, mock_llm):
    api = app_env["api"]

    def responder(method, path, body, headers):
        assert path == "/v1/messages"
        assert headers.get("x-api-key") == "ant-key"
        assert headers.get("anthropic-version") == "2023-06-01"
        assert body["tools"] and "input_schema" in body["tools"][0]
        has_result = any(
            isinstance(m.get("content"), list) and any(b.get("type") == "tool_result" for b in m["content"])
            for m in body["messages"]
        )
        if not has_result:
            return 200, {
                "content": [
                    {"type": "text", "text": "Checking modes."},
                    {"type": "tool_use", "id": "toolu_1", "name": "set_split_mode", "input": {"mode": "bypass"}},
                ],
                "stop_reason": "tool_use",
            }
        return 200, {"content": [{"type": "text", "text": "Split mode is now bypass."}], "stop_reason": "end_turn"}

    mock_llm.responder = responder
    api.call_api(
        "ai_save_config",
        [{"api_format": "anthropic", "endpoint_url": mock_llm.base_url, "api_key": "ant-key", "model": "claude-mock"}],
    )
    res = api.call_api("ai_send_message", ["Switch to bypass mode"])
    assert res["ok"] is True, res
    assert res["mutated"] is True
    assert api.call_api("split_get")["mode"] == "bypass"


def test_clear_history_and_unconfigured_guard(app_env):
    ai_mod = app_env["ai"]
    ai_mod.save_config({"endpoint_url": "https://api.openai.com/v1", "api_key": "", "model": "gpt-4o-mini"})
    st = ai_mod.get_state()
    assert st["configured"] is False and "API key" in st["status_text"]
    res = ai_mod.send_message("hello")
    assert res["ok"] is False and "not configured" in res["error"]
    assert ai_mod.clear_history() == {"ok": True, "messages": []}


def test_gemini_native_tool_loop(app_env, mock_llm):
    api = app_env["api"]

    def responder(method, path, body, headers):
        assert "/models/gemini-2.5-flash:generateContent?key=gem-key" in path, path
        assert body.get("tools") and "functionDeclarations" in body["tools"][0]
        contents = body.get("contents") or []
        has_fn_resp = any(
            any("functionResponse" in p for p in (c.get("parts") or []))
            for c in contents
        )
        if not has_fn_resp:
            return 200, {
                "candidates": [
                    {
                        "content": {
                            "role": "model",
                            "parts": [
                                {"functionCall": {"name": "update_ui_settings", "args": {"patch": {"theme": "emerald-velvet"}}}}
                            ],
                        }
                    }
                ]
            }
        return 200, {
            "candidates": [
                {
                    "content": {
                        "role": "model",
                        "parts": [{"text": "Switched UI theme to emerald-velvet."}],
                    }
                }
            ]
        }

    mock_llm.responder = responder
    api.call_api(
        "ai_save_config",
        [{"api_format": "gemini", "endpoint_url": mock_llm.base_url + "/v1beta", "api_key": "gem-key", "model": "gemini-2.5-flash"}],
    )
    res = api.call_api("ai_send_message", ["Switch theme to emerald velvet"])
    assert res["ok"] is True, res
    assert res["mutated"] is True
    assert app_env["ctx"].settings_store.load()["ui"]["theme"] == "emerald-velvet"


# ---------------- 5. Cloudflare WARP & Proxy Chaining AI tools ----------------


def _fake_warp_registration(timeout: float = 12.0) -> dict[str, Any]:
    return {
        "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
        "v4": "172.16.0.2",
        "v6": "2606:4700:110:8a36:df92:102a:9602:fa18",
        "endpoint_v4": "162.159.192.6",
        "reserved": [12, 34, 56],
        "account_id": "mock-warp-account-1",
        "client_id": "DCI4",
        "warp_enabled": True,
        "api_version": "v0a2158",
    }


def _patch_warp_registration(monkeypatch) -> None:
    import core.warp_generator as wg
    import modules.configs as cfg_mod

    monkeypatch.setattr(wg, "register_warp_account", _fake_warp_registration)
    if hasattr(cfg_mod, "register_warp_account"):
        monkeypatch.setattr(cfg_mod, "register_warp_account", _fake_warp_registration)








def test_ai_warp_clean_mode_and_endpoint_ip(app_env, monkeypatch):
    ai_mod = app_env["ai"]
    cfg_mod = app_env["ctx"].get_module("configs")
    assert cfg_mod is not None

    # set_warp_chain updates warp_clean_mode cleanly & validates allowed values
    r1, m1 = ai_mod.execute_tool("set_warp_chain", {"enabled": True, "warp_clean_mode": "google_all"})
    assert r1["ok"] is True and m1 is True
    assert r1["warp_chain_enabled"] is True
    assert r1["warp_clean_mode"] == "google_all"
    assert app_env["ctx"].settings_store.load()["engine"]["warp_clean_mode"] == "google_all"

    snap, _ = ai_mod.execute_tool("get_app_snapshot", {})
    assert snap["warp_clean_mode"] == "google_all"
    assert snap["engine_settings"]["warp_clean_mode"] == "google_all"

    r_bad, m_bad = ai_mod.execute_tool("set_warp_chain", {"enabled": True, "warp_clean_mode": "bogus"})
    assert r_bad["ok"] is False and m_bad is False
    assert "warp_clean_mode" in r_bad["error"]

    r2, m2 = ai_mod.execute_tool("set_warp_chain", {"enabled": False, "warp_clean_mode": "off"})
    assert r2["ok"] is True and m2 is True
    assert r2["warp_clean_mode"] == "off"

    # generate_cloudflare_warp forwards optional endpoint_ip end-to-end into configs.generate_warp_profile
    _patch_warp_registration(monkeypatch)
    gen, gen_mut = ai_mod.execute_tool(
        "generate_cloudflare_warp",
        {
            "name": "Clean EU WARP",
            "detour_profile_id": "__active__",
            "port": 2408,
            "endpoint_ip": "188.114.99.3",
            "enable_all_traffic": False,
        },
    )
    assert gen["ok"] is True and gen_mut is True
    assert gen["profile"]["server"] == "188.114.99.3"
    assert gen["profile"]["outbound"]["peers"][0]["address"] == "188.114.99.3"

    # Without explicit endpoint_ip, clean EU/FRA default (188.114.97.3) replaces 162.159.192.x
    gen_def, gen_def_mut = ai_mod.execute_tool(
        "generate_cloudflare_warp",
        {
            "name": "Default Clean WARP",
            "detour_profile_id": "__active__",
            "port": 2408,
            "enable_all_traffic": False,
        },
    )
    assert gen_def["ok"] is True and gen_def_mut is True
    assert gen_def["profile"]["server"] == "188.114.97.3"
    assert gen_def["profile"]["outbound"]["peers"][0]["address"] == "188.114.97.3"


def test_ai_check_chain_health_and_optimize_warp_chain_tool_loop(app_env, mock_llm, monkeypatch):
    api = app_env["api"]
    ai_mod = app_env["ai"]
    cfg_mod = app_env["ctx"].get_module("configs")
    primary_id = app_env["primary"]["id"]
    assert cfg_mod is not None

    health_calls = 0
    opt_calls: list[dict[str, Any]] = []
    reconnect_calls = 0

    def fake_health() -> dict[str, Any]:
        nonlocal health_calls
        health_calls += 1
        return {
            "ok": True,
            "exit_ip": "104.28.210.15",
            "colo": "PRG",
            "loc": "RU",
            "warp": "on",
            "google_gl": "RU",
            "gemini_status": "geo_blocked",
            "chatgpt_status": "clean",
            "ping_ms": 88,
            "is_clean": False,
            "summary": "Exit 104.28.210.15 via PRG — Google GL=RU (geo-blocked)",
        }

    def fake_optimize(profile_id: str = "", primary_profile_id: str = "") -> dict[str, Any]:
        opt_calls.append({"profile_id": profile_id, "primary_profile_id": primary_profile_id})
        best = {
            "endpoint_ip": "188.114.97.3",
            "exit_ip": "104.28.221.44",
            "colo": "FRA",
            "loc": "DE",
            "warp": "on",
            "google_gl": "US",
            "gemini_status": "clean",
            "chatgpt_status": "clean",
            "ping_ms": 64,
            "is_clean": True,
            "summary": "Clean FRA exit 104.28.221.44 (Google GL=US, 64ms)",
        }
        return {
            "ok": True,
            "best": best,
            "candidates": [best],
            "profile": {
                "id": profile_id or "warp-1",
                "name": "Cloudflare WARP (Chained)",
                "server": "188.114.97.3",
                "port": 2408,
            },
            "profiles_data": {"profiles": []},
            "reconnect_required": True,
        }

    orig_get_status = api.get_status

    def fake_status() -> dict[str, Any]:
        st = orig_get_status()
        st["connected"] = True
        return st

    def fake_reconnect() -> dict[str, Any]:
        nonlocal reconnect_calls
        reconnect_calls += 1
        return {"ok": True}

    monkeypatch.setattr(cfg_mod, "check_chain_health", fake_health, raising=False)
    monkeypatch.setattr(cfg_mod, "optimize_warp_profile", fake_optimize, raising=False)
    monkeypatch.setattr(api, "get_status", fake_status)
    monkeypatch.setattr(api, "reconnect", fake_reconnect)

    def responder(method, path, body, headers):
        tool_msgs = [m for m in body["messages"] if m.get("role") == "tool"]
        if not tool_msgs:
            return 200, _openai_reply(None, [_openai_tool_call("call_health", "check_chain_health", {})])
        if len(tool_msgs) == 1:
            h_res = json.loads(tool_msgs[0]["content"])
            assert h_res["ok"] is True
            assert h_res["colo"] == "PRG"
            assert h_res["google_gl"] == "RU"
            assert h_res["is_clean"] is False
            return 200, _openai_reply(
                None,
                [
                    _openai_tool_call(
                        "call_opt",
                        "optimize_warp_chain",
                        {"primary_profile_id": "PrimaryNode", "auto_reconnect": True},
                    ),
                    _openai_tool_call(
                        "call_guard",
                        "set_warp_chain",
                        {"enabled": True, "warp_clean_mode": "google_ai"},
                    ),
                ],
            )
        opt_res = json.loads(tool_msgs[1]["content"])
        guard_res = json.loads(tool_msgs[2]["content"])
        assert opt_res["ok"] is True
        assert opt_res["best"]["endpoint_ip"] == "188.114.97.3"
        assert opt_res["best"]["colo"] == "FRA"
        assert opt_res["best"]["google_gl"] == "US"
        assert opt_res["reconnected"] is True
        assert opt_res["reconnect_required"] is False
        assert "profiles_data" not in opt_res
        assert guard_res["ok"] is True and guard_res["warp_clean_mode"] == "google_ai"
        return 200, _openai_reply("Switched WARP to clean FRA endpoint `188.114.97.3` (Google US) and reconnected.")

    mock_llm.responder = responder
    assert api.call_api(
        "ai_save_config",
        [{"api_format": "openai", "endpoint_url": mock_llm.base_url, "api_key": "k", "model": "mock-gpt"}],
    )["ok"]

    res = api.call_api("ai_send_message", ["Check why Gemini is blocked and fix my WARP endpoint"])
    assert res["ok"] is True, res
    assert res["mutated"] is True
    assert [ev["name"] for ev in res["tool_events"]] == [
        "check_chain_health",
        "optimize_warp_chain",
        "set_warp_chain",
    ]
    assert all(ev["ok"] for ev in res["tool_events"]), res["tool_events"]
    assert health_calls == 1
    assert len(opt_calls) == 1 and opt_calls[0]["primary_profile_id"] == primary_id
    assert reconnect_calls == 1

    # Verify auto_reconnect=False skips reconnect even while connected
    opt2, mut2 = ai_mod.execute_tool("optimize_warp_chain", {"auto_reconnect": False})
    assert opt2["ok"] is True and mut2 is True
    assert opt2["reconnected"] is False
    assert opt2["reconnect_required"] is True
    assert reconnect_calls == 1



