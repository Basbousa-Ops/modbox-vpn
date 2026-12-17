"""Automatic crash and error log reporter for ModBox VPN Windows client (SPEC.md §4.1-4.2)."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

from core.log_scrubber import scrub_lines, scrub_text

# Build-time constants (can be injected before PyInstaller freeze); overridden by env vars at runtime.
DEFAULT_LOG_INGEST_URL: str = ""
DEFAULT_LOG_INGEST_KEY: str = ""

MAX_PENDING_FILES: int = 20
MAX_PENDING_AGE_SECONDS: int = 7 * 24 * 3600
ERROR_DEBOUNCE_SECONDS: float = 300.0
HTTP_TIMEOUT_SECONDS: float = 8.0
MAX_RECENT_LOGS: int = 50

_reentrancy = threading.local()


def _is_in_reporter() -> bool:
    return bool(getattr(_reentrancy, "active", False))


def _get_ingest_config() -> tuple[str, str]:
    url = (os.environ.get("MODBOX_LOG_INGEST_URL") or DEFAULT_LOG_INGEST_URL or "").strip()
    key = (os.environ.get("MODBOX_LOG_INGEST_KEY") or DEFAULT_LOG_INGEST_KEY or "").strip()
    return url, key


def _compute_device_hash() -> str:
    raw = f"{platform.node()}|{platform.machine()}|{platform.system()}|{uuid.getnode()}"
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:12]


def _get_os_version() -> str:
    try:
        return f"{platform.system()} {platform.release()} ({platform.version()})"
    except Exception:
        return "Windows"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _default_http_post(url: str, ingest_key: str, payload_bytes: bytes) -> int:
    req = urllib.request.Request(
        url,
        data=payload_bytes,
        headers={
            "Content-Type": "application/json",
            "X-ModBox-Ingest-Key": ingest_key,
            "User-Agent": "ModBoxVPN-Windows",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            return int(getattr(resp, "status", 200))
    except urllib.error.HTTPError as exc:
        return int(exc.code)
    except Exception:
        return 0


class CrashReporter:
    """Scrubs, queues, and uploads Windows crash & error reports with re-entrancy protection."""

    def __init__(
        self,
        data_dir: Path,
        app_version: str = "1.3.2",
        recent_logs_provider: Callable[[], Iterable[str]] | None = None,
        http_post: Callable[[str, str, bytes], int] | None = None,
        ingest_url: str | None = None,
        ingest_key: str | None = None,
        error_debounce_seconds: float = ERROR_DEBOUNCE_SECONDS,
        max_pending_files: int = MAX_PENDING_FILES,
        max_pending_age_seconds: int = MAX_PENDING_AGE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.pending_dir = self.data_dir / "pending_crash_reports"
        self.app_version = app_version
        self._recent_logs_provider = recent_logs_provider
        self._http_post = http_post or _default_http_post
        self._override_url = ingest_url
        self._override_key = ingest_key
        self._error_debounce_seconds = float(error_debounce_seconds)
        self._max_pending_files = int(max_pending_files)
        self._max_pending_age_seconds = int(max_pending_age_seconds)
        self._clock = clock
        self._wall_clock = wall_clock

        self._lock = threading.RLock()
        self._last_error_ts: float | None = None
        self._hooks_installed = False
        self._prev_sys_excepthook = None
        self._prev_threading_excepthook = None
        self._device_hash = _compute_device_hash()
        self._os_version = _get_os_version()

    def _resolve_config(self) -> tuple[str, str]:
        if self._override_url is not None or self._override_key is not None:
            return (self._override_url or "").strip(), (self._override_key or "").strip()
        return _get_ingest_config()

    def set_recent_logs_provider(self, provider: Callable[[], Iterable[str]] | None) -> None:
        self._recent_logs_provider = provider

    def build_payload(
        self,
        event_type: str,
        summary: str,
        stacktrace: str = "",
        recent_logs: Iterable[str] | None = None,
    ) -> dict:
        logs_src = recent_logs
        if logs_src is None and self._recent_logs_provider is not None:
            try:
                logs_src = list(self._recent_logs_provider())[-MAX_RECENT_LOGS:]
            except Exception:
                logs_src = []
        logs_list = scrub_lines(list(logs_src or [])[-MAX_RECENT_LOGS:])
        return {
            "schema_version": 1,
            "platform": "windows",
            "app_version": self.app_version,
            "os_version": self._os_version,
            "event_type": "crash" if event_type == "crash" else "error",
            "timestamp_utc": _utc_now_iso(),
            "device_hash": self._device_hash,
            "summary": scrub_text(summary)[:500],
            "stacktrace": scrub_text(stacktrace)[:32000],
            "recent_logs": logs_list,
        }

    def prune_pending(self) -> None:
        """Enforce max age (7 days) and max file count (20) on pending_crash_reports/."""
        if not self.pending_dir.exists():
            return
        now = self._wall_clock()
        files: list[tuple[float, Path]] = []
        for p in self.pending_dir.glob("*.json"):
            try:
                mtime = p.stat().st_mtime
            except OSError:
                continue
            if now - mtime > self._max_pending_age_seconds:
                try:
                    p.unlink()
                except OSError:
                    pass
            else:
                files.append((mtime, p))
        files.sort(key=lambda item: item[0])  # oldest first
        excess = len(files) - self._max_pending_files
        if excess > 0:
            for _, p in files[:excess]:
                try:
                    p.unlink()
                except OSError:
                    pass

    def enqueue_payload(self, payload: dict) -> Path | None:
        """Synchronously write a scrubbed report to pending_crash_reports/ and enforce bounds."""
        try:
            self.pending_dir.mkdir(parents=True, exist_ok=True)
            ts_ms = int(self._wall_clock() * 1000)
            short_id = uuid.uuid4().hex[:8]
            target = self.pending_dir / f"{ts_ms}_{payload.get('event_type', 'error')}_{short_id}.json"
            target.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            self.prune_pending()
            return target
        except Exception:
            return None

    def _upload_bytes(self, payload_bytes: bytes) -> bool:
        url, key = self._resolve_config()
        if not url or not key:
            return False
        try:
            status = self._http_post(url, key, payload_bytes)
            return 200 <= int(status) < 300
        except Exception:
            return False

    def flush_pending(self) -> int:
        """Upload all pending crash reports, deleting each on HTTP 2xx. Returns count uploaded."""
        if _is_in_reporter():
            return 0
        _reentrancy.active = True
        uploaded = 0
        try:
            with self._lock:
                self.prune_pending()
                if not self.pending_dir.exists():
                    return 0
                url, key = self._resolve_config()
                if not url or not key:
                    return 0
                files = sorted(self.pending_dir.glob("*.json"), key=lambda p: p.name)
            for p in files:
                try:
                    data = p.read_bytes()
                except OSError:
                    continue
                if self._upload_bytes(data):
                    uploaded += 1
                    try:
                        p.unlink()
                    except OSError:
                        pass
            return uploaded
        finally:
            _reentrancy.active = False

    def flush_pending_async(self) -> None:
        """Start a daemon thread to flush pending_crash_reports/."""
        if _is_in_reporter():
            return
        threading.Thread(target=self.flush_pending, daemon=True, name="modbox-crash-flush").start()

    def report_crash(
        self,
        summary: str,
        stacktrace: str = "",
        recent_logs: Iterable[str] | None = None,
        upload_async: bool = True,
    ) -> Path | None:
        """Record a fatal crash synchronously to disk and optionally trigger background upload."""
        if _is_in_reporter():
            return None
        _reentrancy.active = True
        try:
            payload = self.build_payload(
                event_type="crash",
                summary=summary,
                stacktrace=stacktrace,
                recent_logs=recent_logs,
            )
            written = self.enqueue_payload(payload)
            if upload_async and written is not None:
                threading.Thread(target=self.flush_pending, daemon=True, name="modbox-crash-upload").start()
            return written
        finally:
            _reentrancy.active = False

    def report_error(
        self,
        summary: str,
        stacktrace: str = "",
        recent_logs: Iterable[str] | None = None,
        upload_async: bool = True,
    ) -> bool:
        """Record & upload a non-fatal error event, debounced to 1 per 5 minutes."""
        if _is_in_reporter():
            return False
        now = self._clock()
        with self._lock:
            if self._last_error_ts is not None and (now - self._last_error_ts) < self._error_debounce_seconds:
                return False
            self._last_error_ts = now

        _reentrancy.active = True
        try:
            payload = self.build_payload(
                event_type="error",
                summary=summary,
                stacktrace=stacktrace,
                recent_logs=recent_logs,
            )
            payload_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            if upload_async:
                def _send() -> None:
                    if _is_in_reporter():
                        return
                    _reentrancy.active = True
                    try:
                        self._upload_bytes(payload_bytes)
                    finally:
                        _reentrancy.active = False

                threading.Thread(target=_send, daemon=True, name="modbox-error-upload").start()
            else:
                self._upload_bytes(payload_bytes)
            return True
        finally:
            _reentrancy.active = False

    def install_hooks(self) -> None:
        """Install sys.excepthook and threading.excepthook to capture uncaught exceptions."""
        if self._hooks_installed:
            return
        self._hooks_installed = True
        self._prev_sys_excepthook = sys.excepthook
        self._prev_threading_excepthook = getattr(threading, "excepthook", None)

        def _sys_hook(exc_type, exc_value, exc_tb) -> None:
            try:
                if exc_type is not KeyboardInterrupt:
                    tb_str = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
                    summary = f"{getattr(exc_type, '__name__', 'Exception')}: {exc_value}"
                    self.report_crash(summary=summary, stacktrace=tb_str, upload_async=True)
            except Exception:
                pass
            if self._prev_sys_excepthook is not None:
                self._prev_sys_excepthook(exc_type, exc_value, exc_tb)

        def _thread_hook(args) -> None:
            try:
                if args.exc_type is not KeyboardInterrupt:
                    tb_str = "".join(traceback.format_exception(args.exc_type, args.exc_value, args.exc_traceback))
                    thread_name = getattr(args.thread, "name", "unknown")
                    summary = f"[Thread:{thread_name}] {getattr(args.exc_type, '__name__', 'Exception')}: {args.exc_value}"
                    self.report_crash(summary=summary, stacktrace=tb_str, upload_async=True)
            except Exception:
                pass
            if self._prev_threading_excepthook is not None:
                self._prev_threading_excepthook(args)

        sys.excepthook = _sys_hook
        if hasattr(threading, "excepthook"):
            threading.excepthook = _thread_hook


_singleton: CrashReporter | None = None
_singleton_lock = threading.Lock()


def init_crash_reporter(
    data_dir: Path,
    app_version: str = "1.3.2",
    recent_logs_provider: Callable[[], Iterable[str]] | None = None,
    install_hooks: bool = True,
    flush_async: bool = True,
) -> CrashReporter:
    """Initialize the global CrashReporter singleton."""
    global _singleton
    with _singleton_lock:
        reporter = CrashReporter(
            data_dir=data_dir,
            app_version=app_version,
            recent_logs_provider=recent_logs_provider,
        )
        _singleton = reporter
    if install_hooks:
        reporter.install_hooks()
    if flush_async:
        reporter.flush_pending_async()
    return reporter


def get_crash_reporter() -> CrashReporter | None:
    return _singleton


def report_error(summary: str, stacktrace: str = "", recent_logs: Iterable[str] | None = None) -> bool:
    rep = _singleton
    if rep is None:
        return False
    return rep.report_error(summary=summary, stacktrace=stacktrace, recent_logs=recent_logs)
