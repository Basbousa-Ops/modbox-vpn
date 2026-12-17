"""Unit tests for log_scrubber, crash_reporter, and scripts/inspect_logs.py."""

from __future__ import annotations

import base64
import json
import os
from datetime import date
from pathlib import Path

from core.crash_reporter import CrashReporter
from core.log_scrubber import scrub_lines, scrub_text
from scripts.inspect_logs import (
    decode_blob_json,
    filter_tree_entries,
    parse_log_path,
    summarize_reports,
)


# ---------------------------------------------------------------------------
# 1. LogScrubber tests (SPEC.md §4.3)
# ---------------------------------------------------------------------------


def test_scrub_json_and_kv_secrets():
    raw = (
        '{"password": "s3cr3t!", "uuid": "1234-5678", "private_key": "abc", '
        '"x-modbox-ingest-key": "ingest-tok-99", "authorization": "Basic xyz"} '
        'api_key=my_api_key_123 x-modbox-ingest-key: super_secret_key '
        'pre_shared_key=psk_val'
    )
    out = scrub_text(raw)
    for secret in (
        "s3cr3t!",
        "1234-5678",
        "ingest-tok-99",
        "Basic xyz",
        "my_api_key_123",
        "super_secret_key",
        "psk_val",
    ):
        assert secret not in out
    assert "<REDACTED>" in out


def test_scrub_bearer_and_api_tokens():
    raw = (
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def "
        "tok1=ghp_1234567890abcdef tok2=github_pat_11AABBCC_xyz "
        "openai=sk-proj-abcdef123456"
    )
    out = scrub_text(raw)
    assert "eyJhbGciOiJIUzI1NiJ9" not in out
    assert "ghp_1234567890abcdef" not in out
    assert "github_pat_11AABBCC_xyz" not in out
    assert "sk-proj-abcdef123456" not in out


def test_scrub_inline_url_credentials():
    raw = "Connecting via https://alice:hunter2@proxy.example.com:8443/path and http://bob:pw@1.2.3.4/"
    out = scrub_text(raw)
    assert "alice:hunter2" not in out
    assert "bob:pw" not in out
    assert "https://<REDACTED>@proxy.example.com:8443/path" in out
    assert "http://<REDACTED>@1.2.3.4/" in out


def test_scrub_proxy_vpn_uris():
    uris = [
        "vless://uuid-123@host.example.com:443?security=reality#Node1",
        "vmess://eyJhZGQiOiIxLjIuMy40In0=",
        "trojan://pass123@host.example.com:443",
        "ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388",
        "hysteria2://authpass@host.example.com:443",
        "hy2://authpass@host.example.com:443",
        "tuic://uuid:pass@host.example.com:443",
        "wg://privkey@1.2.3.4:51820",
        "ssh://user:pass@1.2.3.4:22",
    ]
    scrubbed = scrub_lines(uris)
    for line in scrubbed:
        assert "://<REDACTED>" in line
        assert "host.example.com" not in line
        assert "authpass" not in line
        assert "privkey" not in line


def test_scrub_email_and_windows_user_path():
    raw = r"User muham@example.com opened C:\Users\muham\AppData\Local\ModBox VPN\data.json"
    out = scrub_text(raw)
    assert "muham@example.com" not in out
    assert "<REDACTED_EMAIL>" in out
    assert r"C:\Users\muham" not in out
    assert r"C:\Users\<REDACTED>\AppData" in out


# ---------------------------------------------------------------------------
# 2. CrashReporter tests (SPEC.md §4.1-4.2)
# ---------------------------------------------------------------------------


def test_reporter_reentrancy_guard_prevents_recursive_upload(tmp_path: Path):
    calls = []

    def failing_post(url: str, key: str, body: bytes) -> int:
        calls.append((url, key))
        # Attempt to re-enter report_error and flush_pending during an upload failure
        assert reporter.report_error("upload failed 500", upload_async=False) is False
        assert reporter.flush_pending() == 0
        return 500

    reporter = CrashReporter(
        data_dir=tmp_path,
        app_version="1.3.2",
        http_post=failing_post,
        ingest_url="https://logs.example.com/api/v1/logs",
        ingest_key="test-key",
        error_debounce_seconds=0.0,
    )
    reporter.report_crash("boom", stacktrace="Traceback...", upload_async=False)
    uploaded = reporter.flush_pending()
    assert uploaded == 0
    assert len(calls) == 1
    # Pending file should still exist since upload returned 500
    assert len(list((tmp_path / "pending_crash_reports").glob("*.json"))) == 1


def test_reporter_debounce_and_scrubbing(tmp_path: Path):
    now = [1000.0]
    sent_payloads: list[dict] = []

    def ok_post(url: str, key: str, body: bytes) -> int:
        sent_payloads.append(json.loads(body.decode("utf-8")))
        return 201

    reporter = CrashReporter(
        data_dir=tmp_path,
        app_version="1.3.2",
        http_post=ok_post,
        ingest_url="https://logs.example.com/api/v1/logs",
        ingest_key="test-key",
        error_debounce_seconds=300.0,
        clock=lambda: now[0],
    )

    assert reporter.report_error(
        r"Failed for C:\Users\alice\config with vless://secret@host:443",
        upload_async=False,
    ) is True
    # Within 5 minutes -> debounced
    now[0] += 120.0
    assert reporter.report_error("Second error", upload_async=False) is False
    # After 5 minutes -> allowed
    now[0] += 200.0
    assert reporter.report_error("Third error", upload_async=False) is True

    assert len(sent_payloads) == 2
    first = sent_payloads[0]
    assert first["schema_version"] == 1
    assert first["platform"] == "windows"
    assert first["app_version"] == "1.3.2"
    assert first["event_type"] == "error"
    assert "alice" not in first["summary"]
    assert "vless://<REDACTED>" in first["summary"]


def test_reporter_queue_bounds_and_flush_delete_on_2xx(tmp_path: Path):
    wall = [1_700_000_000.0]
    uploaded_count = [0]

    def ok_post(url: str, key: str, body: bytes) -> int:
        uploaded_count[0] += 1
        return 200

    reporter = CrashReporter(
        data_dir=tmp_path,
        app_version="1.3.2",
        http_post=ok_post,
        ingest_url="https://logs.example.com/api/v1/logs",
        ingest_key="test-key",
        max_pending_files=20,
        max_pending_age_seconds=7 * 24 * 3600,
        wall_clock=lambda: wall[0],
    )

    # Create 25 crash reports -> should be capped at 20
    for i in range(25):
        wall[0] += 1.0
        p = reporter.report_crash(f"crash #{i}", upload_async=False)
        assert p is not None
        os.utime(p, (wall[0], wall[0]))

    pending = list((tmp_path / "pending_crash_reports").glob("*.json"))
    assert len(pending) == 20

    # Age one file past 7 days -> should be pruned before upload
    oldest = sorted(pending, key=lambda p: p.stat().st_mtime)[0]
    old_ts = wall[0] - (8 * 24 * 3600)
    os.utime(oldest, (old_ts, old_ts))

    count = reporter.flush_pending()
    assert count == 19
    assert uploaded_count[0] == 19
    assert list((tmp_path / "pending_crash_reports").glob("*.json")) == []


# ---------------------------------------------------------------------------
# 3. scripts/inspect_logs.py tests (SPEC.md §4.4)
# ---------------------------------------------------------------------------


def test_inspect_logs_parse_and_filter_tree():
    assert parse_log_path("logs/android/2026-12-16/120000_abcd.json") == (
        "android",
        date(2026, 12, 16),
        "120000_abcd.json",
    )
    assert parse_log_path("README.md") is None
    assert parse_log_path("logs/linux/2026-12-16/a.json") is None

    tree = [
        {"path": "logs/android/2026-12-17/100000_a.json", "type": "blob", "sha": "s1"},
        {"path": "logs/windows/2026-12-16/090000_b.json", "type": "blob", "sha": "s2"},
        {"path": "logs/android/2026-12-01/080000_old.json", "type": "blob", "sha": "s3"},
        {"path": "logs/android/2026-12-17", "type": "tree", "sha": "t1"},
        {"path": "logs/android/2026-12-17/110000_c.json", "type": "blob", "sha": "s4"},
    ]
    filtered = filter_tree_entries(
        tree, platform="android", days=7, limit=2, today=date(2026, 12, 17)
    )
    assert [e["sha"] for e in filtered] == ["s4", "s1"]


def test_inspect_logs_decode_and_summarize():
    report = {
        "schema_version": 1,
        "platform": "windows",
        "app_version": "1.3.2",
        "event_type": "crash",
        "timestamp_utc": "2026-12-17T12:00:00Z",
        "summary": "RuntimeError: sing-box exited unexpectedly",
        "stacktrace": "\n".join(f"line {i}" for i in range(10)),
    }
    encoded = base64.b64encode(json.dumps(report).encode("utf-8")).decode("ascii")
    decoded = decode_blob_json({"encoding": "base64", "content": encoded})
    assert decoded == report

    summary_txt = summarize_reports([report, report], errors_only=True)
    assert "2 reports" in summary_txt
    assert "windows=2" in summary_txt
    assert "1.3.2=2" in summary_txt
    assert "[  2] RuntimeError: sing-box exited unexpectedly" in summary_txt
    assert "... (truncated)" in summary_txt


def test_scrub_redacts_basic_authorization_headers():
    raw = (
        "Authorization: Basic dXNlcjpwYXNz\n"
        "Proxy-Authorization: Basic cHJveHk6cGFzcw=="
    )
    out = scrub_text(raw)
    assert "dXNlcjpwYXNz" not in out
    assert "cHJveHk6cGFzcw==" not in out


def test_inspect_logs_summarize_handles_null_event_type():
    out = summarize_reports([{"event_type": None, "summary": "boom"}])
    assert "boom" in out
