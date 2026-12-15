"""Regression tests for WebView2 late pywebviewready recovery and single-instance mutex hardening."""

from __future__ import annotations

import ctypes
import re
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import app as app_mod


BASE_DIR = Path(__file__).resolve().parent.parent
UI_APP_JS = BASE_DIR / "ui" / "app.js"


def _make_fake_kernel32(mutex_handle: int | None = 111, event_handle: int | None = 222):
    k32 = MagicMock()
    k32.CreateMutexW.return_value = mutex_handle
    k32.CreateEventW.return_value = event_handle
    k32.SetEvent.return_value = True
    k32.CloseHandle.return_value = True
    return k32


@pytest.mark.parametrize("err_code", [183, 5])
def test_acquire_single_instance_signals_existing_on_already_exists_or_access_denied(monkeypatch, err_code):
    k32 = _make_fake_kernel32(mutex_handle=None if err_code == 5 else 111, event_handle=222)
    monkeypatch.setattr(app_mod.os, "name", "nt")
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, use_last_error=False: k32)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: err_code)

    is_primary, mutex_h, event_h = app_mod._acquire_single_instance()

    assert is_primary is False
    assert mutex_h is None
    assert event_h is None
    k32.SetEvent.assert_called_once_with(222)
    k32.CloseHandle.assert_any_call(222)


def test_acquire_single_instance_succeeds_when_primary(monkeypatch):
    k32 = _make_fake_kernel32(mutex_handle=111, event_handle=222)
    monkeypatch.setattr(app_mod.os, "name", "nt")
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, use_last_error=False: k32)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: 0)

    is_primary, mutex_h, event_h = app_mod._acquire_single_instance()

    assert is_primary is True
    assert mutex_h == 111
    assert event_h == 222
    k32.SetEvent.assert_not_called()


def test_ui_app_js_allows_late_pywebviewready_upgrade_and_guards_bind_events():
    src = UI_APP_JS.read_text(encoding="utf-8")

    # bindEvents() must be idempotent
    assert "let eventsBound = false;" in src
    assert "if (eventsBound) return;" in src

    # init() must track backendInitialized separately so standalone fallback does not block it
    assert "let backendInitialized = false;" in src
    assert "if (backendInitialized) return;" in src
    assert "const upgradingFromStandalone = state.standalone;" in src
    assert "resetRenderSigs();" in src

    # bootWhenReady() must not use the old 180ms timer and must skip fallback inside WebView2
    assert "setTimeout(initStandaloneFallback, 180)" not in src
    assert "window.chrome && window.chrome.webview" in src
    assert re.search(r"setTimeout\(initStandaloneFallback,\s*2500\)", src)
