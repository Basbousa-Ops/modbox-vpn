"""Native Cloudflare WARP MASQUE (usque.exe) local SOCKS5 relay manager.

Manages auto-registration and subprocess lifecycle for `bin/usque.exe` (v5.0.0),
exposing a dual-stack TCP+UDP SOCKS5 listener on `127.0.0.1:<port>` for sing-box.
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

from core.win_job import assign_process_to_job


CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
BUNDLED_USQUE_FALLBACK_VER = "5.0.0"
_MIN_EXECUTABLE_BYTES = 65_536
_USQUE_VER_RE = re.compile(r"usque\s+version:\s*v?(\d+(?:\.\d+)+)", re.IGNORECASE)

MASQUE_DEFAULT_ENDPOINT_V4 = "162.159.198.2"
MASQUE_DIRECT_HOSTS: tuple[str, ...] = (
    "162.159.198.1",
    "162.159.198.2",
    "162.159.199.1",
    "162.159.199.2",
)
MASQUE_TUN_EXCLUDE_CIDRS: tuple[str, ...] = (
    "162.159.198.1/32",
    "162.159.198.2/32",
    "162.159.199.1/32",
    "162.159.199.2/32",
    "162.159.198.0/24",
    "2606:4700:103::/48",
)


def _parse_usque_semver(version_text: str) -> tuple[int, ...]:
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


def _pad_semver_pair(a: str, b: str) -> tuple[tuple[int, ...], tuple[int, ...]]:
    ta = list(_parse_usque_semver(a))
    tb = list(_parse_usque_semver(b))
    n = max(len(ta), len(tb))
    ta.extend([0] * (n - len(ta)))
    tb.extend([0] * (n - len(tb)))
    return tuple(ta), tuple(tb)


def probe_usque_version(
    usque_bin: Path,
    version_file: Path | None = None,
    fallback: str = BUNDLED_USQUE_FALLBACK_VER,
) -> str:
    """Probe usque version safely via `usque version` (matching stdout+stderr) or version_file."""
    p = Path(usque_bin)
    if p.exists() and p.is_file():
        try:
            size = p.stat().st_size
        except OSError:
            size = 0
        if size >= _MIN_EXECUTABLE_BYTES:
            try:
                res = subprocess.run(
                    [str(p), "version"],
                    capture_output=True,
                    text=True,
                    timeout=8,
                    creationflags=CREATE_NO_WINDOW,
                    cwd=str(p.parent),
                )
                combined = (res.stdout or "") + "\n" + (res.stderr or "")
                m = _USQUE_VER_RE.search(combined)
                if m:
                    return m.group(1)
            except (OSError, subprocess.SubprocessError, Exception):
                pass
    if version_file is not None:
        vf = Path(version_file)
        if vf.exists() and vf.is_file():
            try:
                v = vf.read_text(encoding="utf-8").strip().lstrip("vV")
                if v and _parse_usque_semver(v) != (0,):
                    return v
            except OSError:
                pass
    return fallback


def find_usque_binary(base_dir: Path, data_dir: Path | None = None) -> Path | None:
    """Locate `usque.exe`, preferring newer bundled binary and cleaning stale dynamic copies."""
    dyn_bin: Path | None = None
    if data_dir is not None:
        candidate = Path(data_dir) / "bin" / "usque.exe"
        if candidate.exists() and candidate.is_file():
            dyn_bin = candidate

    bundled_candidates = [
        Path(base_dir) / "bin" / "usque.exe",
        Path(base_dir) / "usque.exe",
    ]
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled_candidates.append(Path(meipass) / "bin" / "usque.exe")
        bundled_candidates.append(Path(meipass) / "usque.exe")

    bundled_bin: Path | None = None
    for p in bundled_candidates:
        if p.exists() and p.is_file():
            bundled_bin = p
            break

    if dyn_bin is not None:
        if bundled_bin is not None:
            dyn_ver_file = dyn_bin.parent / ".usque_version"
            dyn_ver = probe_usque_version(dyn_bin, version_file=dyn_ver_file, fallback="")
            bundled_ver = probe_usque_version(bundled_bin, fallback=BUNDLED_USQUE_FALLBACK_VER)
            dyn_tuple = _parse_usque_semver(dyn_ver)
            bundled_tuple = _parse_usque_semver(bundled_ver)
            if dyn_tuple != (0,) and bundled_tuple != (0,):
                dyn_pad, bundled_pad = _pad_semver_pair(dyn_ver, bundled_ver)
                if dyn_pad <= bundled_pad:
                    for stale in (dyn_bin, dyn_bin.parent / "usque.exe.bak", dyn_ver_file):
                        try:
                            if stale.exists():
                                stale.unlink()
                        except OSError:
                            pass
                    return bundled_bin
        return dyn_bin

    return bundled_bin


def _pick_free_local_port(preferred: int = 0) -> int:
    if preferred and preferred > 0:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", int(preferred)))
                return int(preferred)
            except OSError:
                pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def load_masque_config(config_path: Path) -> dict[str, Any] | None:
    """Load and validate an existing usque config JSON file."""
    if not config_path.exists() or not config_path.is_file():
        return None
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("private_key") and data.get("endpoint_v4"):
            return data
    except Exception:
        pass
    return None


def ensure_masque_config(
    usque_bin: Path,
    config_path: Path,
    *,
    device_name: str = "ModBox-PC",
    timeout: float = 25.0,
    log_callback: Optional[Callable[[str], None]] = None,
) -> dict[str, Any]:
    """Ensure a registered usque WARP MASQUE config exists at `config_path`."""
    existing = load_masque_config(config_path)
    if existing is not None:
        return existing

    config_path.parent.mkdir(parents=True, exist_ok=True)
    if log_callback:
        try:
            log_callback(f"[ModBox] Registering free Cloudflare WARP MASQUE config -> {config_path.name}...")
        except Exception:
            pass

    cmd = [
        str(usque_bin),
        "register",
        "-a",
        "-c",
        str(config_path),
        "-l",
        "en_US",
        "-m",
        "PC",
        "-n",
        device_name,
    ]
    res = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
        cwd=str(usque_bin.parent),
    )
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "").strip()
        raise RuntimeError(f"usque register failed (code {res.returncode}): {err}")

    cfg = load_masque_config(config_path)
    if cfg is None:
        raise RuntimeError(f"usque register succeeded but config was not written to {config_path}")
    return cfg


class MasqueRelay:
    """Manages a local `usque.exe socks` subprocess for Cloudflare WARP MASQUE."""

    def __init__(
        self,
        usque_bin: Path,
        config_path: Path,
        *,
        port: int = 0,
        connect_port: int = 443,
        use_http2: bool = False,
        sni_address: str = "",
        mtu: int = 1280,
        log_callback: Optional[Callable[[str], None]] = None,
    ):
        self.usque_bin = Path(usque_bin)
        self.config_path = Path(config_path)
        self.preferred_port = int(port or 0)
        self.connect_port = int(connect_port or 443)
        self.use_http2 = bool(use_http2)
        self.sni_address = (sni_address or "").strip()
        self.mtu = max(576, min(int(mtu or 1280), 1500))
        self._log = log_callback

        self._lock = threading.RLock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._reader_thread: threading.Thread | None = None
        self._stop_requested = False
        self.port: int = 0
        self.endpoint_v4: str = MASQUE_DEFAULT_ENDPOINT_V4

    def _emit(self, message: str) -> None:
        if self._log:
            try:
                self._log(message)
            except Exception:
                pass

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None and not self._stop_requested

    def _read_output(self, proc: subprocess.Popen[bytes], startup_lines: list[str]) -> None:
        if not proc.stdout:
            return
        try:
            for raw_line in iter(proc.stdout.readline, b""):
                if not raw_line:
                    break
                text = raw_line.decode("utf-8", errors="replace").rstrip()
                if text:
                    if len(startup_lines) < 40:
                        startup_lines.append(text)
                    if not self._stop_requested:
                        self._emit(f"[MASQUE] {text}")
        except Exception:
            pass

    def start(self, ready_timeout: float = 8.0) -> int:
        self.stop()
        with self._lock:
            if not self.usque_bin.exists() or not self.usque_bin.is_file():
                raise FileNotFoundError(f"usque.exe not found at {self.usque_bin}")

            cfg = ensure_masque_config(
                self.usque_bin,
                self.config_path,
                log_callback=self._log,
            )
            ep_v4 = str(cfg.get("endpoint_v4") or "").strip()
            if ep_v4:
                self.endpoint_v4 = ep_v4

            listen_port = _pick_free_local_port(self.preferred_port)
            cmd = [
                str(self.usque_bin),
                "socks",
                "-c",
                str(self.config_path),
                "-b",
                "127.0.0.1",
                "-p",
                str(listen_port),
                "-m",
                str(self.mtu),
                "-d",
                "1.1.1.1",
                "-d",
                "2606:4700:4700::1111",
                "-k",
                "60s",
                "--always-reconnect",
            ]
            if self.connect_port and self.connect_port != 443:
                cmd.extend(["-P", str(self.connect_port)])
            if self.use_http2:
                cmd.append("--http2")
            if self.sni_address:
                cmd.extend(["-s", self.sni_address])

            self._stop_requested = False
            startup_lines: list[str] = []
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                creationflags=CREATE_NO_WINDOW,
                cwd=str(self.usque_bin.parent),
            )
            assign_process_to_job(proc)
            self._proc = proc
            self._reader_thread = threading.Thread(
                target=self._read_output,
                args=(proc, startup_lines),
                daemon=True,
                name="usque-masque-logs",
            )
            self._reader_thread.start()

            deadline = time.time() + ready_timeout
            listening = False
            while time.time() < deadline:
                if proc.poll() is not None:
                    break
                try:
                    with socket.create_connection(("127.0.0.1", listen_port), timeout=0.25):
                        listening = True
                        break
                except OSError:
                    time.sleep(0.1)

            if not listening:
                rc = proc.poll()
                self.stop()
                tail = " | ".join(startup_lines[-3:]) if startup_lines else f"exit code {rc}"
                raise RuntimeError(f"usque MASQUE relay failed to listen on 127.0.0.1:{listen_port}: {tail}")

            self.port = listen_port
            proto = "HTTP/2" if self.use_http2 else "HTTP/3 QUIC"
            self._emit(
                f"[ModBox] WARP MASQUE ({proto}) listening on 127.0.0.1:{self.port} -> {self.endpoint_v4}:{self.connect_port}"
            )
            return self.port

    def stop(self) -> None:
        with self._lock:
            self._stop_requested = True
            proc = self._proc
            self._proc = None
            self.port = 0

        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.5)
                except Exception:
                    pass
