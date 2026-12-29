r"""Hardened Windows Helper Service (`ModBoxVPNHelper`) for ModBox VPN.

Runs as LocalSystem via Windows SCM (`ModBoxVPN.exe --helper-service`) and exposes
a strict JSON-line RPC over Named Pipe `\\.\pipe\ModBoxVPN_Helper_v1`.

Security invariants:
  1. Explicit pipe DACL allowing Authenticated Users read/write (no TCP fallback).
  2. Peer PID + Owner-SID + executable path verification on every request.
  3. Helper-owned atomic config materialization to `%ProgramData%\ModBox VPN\runtime\config.json`
     (max 2 MB JSON object; no caller-supplied config paths).
  4. SHA-256 verification of `bin/sing-box.exe` against `bin/sing-box.sha256` under the
     trusted install directory before spawning.
  5. Crash-safe WFP Kill Switch watchdog monitoring both caller UI PID and sing-box PID.
"""

from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import threading
import time
from collections import deque
from ctypes import wintypes
from pathlib import Path
from typing import Any

SERVICE_NAME = "ModBoxVPNHelper"
PIPE_NAME = r"\\.\pipe\ModBoxVPN_Helper_v1"
HELPER_VERSION = "1.3.17"
NUM_PIPE_ACCEPTORS = 4
MAX_IPC_LINE_BYTES = 2 * 1024 * 1024  # 2 MB hard cap

ERROR_FILE_NOT_FOUND = 2
ERROR_BROKEN_PIPE = 109
ERROR_PIPE_BUSY = 231
ERROR_PIPE_NOT_CONNECTED = 233

_CLIENT_PIPE_LOCK = threading.RLock()

ALLOWED_COMMANDS = frozenset({
    "ping",
    "start_core",
    "stop_core",
    "status",
    "apply_kill_switch",
    "repair_network",
})

# SIDs that must never be accepted as interactive local callers
REJECTED_SIDS = frozenset({
    "S-1-5-7",   # Anonymous Logon
    "S-1-5-2",   # Network
    "S-1-5-1",   # Dialup
    "S-1-1-0",   # Everyone
    "S-1-5-14",  # Remote Interactive Logon (optional? keep local/interactive only)
})

CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_CONSOLE = 0x00000010
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text or "").strip()


def _extract_tun_interface_names(config: dict[str, Any] | None) -> list[str]:
    names: list[str] = []
    if isinstance(config, dict):
        for inb in config.get("inbounds") or []:
            if isinstance(inb, dict) and inb.get("type") == "tun":
                iface = str(inb.get("interface_name") or "").strip()
                if iface and iface not in names:
                    names.append(iface)
    if "ModBoxVPN" not in names:
        names.append("ModBoxVPN")
    return names


def _parse_pnputil_disconnected_devices(output: str) -> list[dict[str, str]]:
    devices: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for raw_line in (output or "").splitlines():
        line = raw_line.strip()
        if not line:
            if current:
                devices.append(current)
                current = {}
            continue
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        k_low = key.strip().lower()
        v_str = val.strip()
        if k_low == "instance id":
            if current:
                devices.append(current)
                current = {}
            current["instance_id"] = v_str
        elif k_low == "device description":
            current["description"] = v_str
        elif k_low == "status":
            current["status"] = v_str
    if current:
        devices.append(current)
    return devices


def _is_target_wintun_device(dev: dict[str, str], target_names: list[str]) -> bool:
    inst_id = str(dev.get("instance_id") or "").strip()
    if not inst_id.lower().startswith("swd\\wintun\\"):
        return False
    status_low = str(dev.get("status") or "").strip().lower()
    if status_low not in ("disconnected", "unknown"):
        return False
    desc_low = str(dev.get("description") or "").strip().lower()
    if not desc_low:
        return False
    for raw_name in target_names:
        t = str(raw_name or "").strip().lower()
        if not t:
            continue
        if (
            desc_low == t
            or desc_low == f"{t} tunnel"
            or desc_low.startswith(f"{t} ")
            or desc_low.startswith(f"{t}-")
        ):
            return True
    return False


def _extract_last_error(logs: list[str], exit_code: int | None) -> str | None:
    cleaned = [_strip_ansi(ln) for ln in logs if ln]
    for ln in reversed(cleaned):
        upper = ln.upper()
        if "FATAL" in upper or "ERROR" in upper:
            return ln
    for ln in reversed(cleaned):
        if "WARN" in ln.upper():
            return ln
    if exit_code not in (None, 0):
        return f"sing-box exited (code {exit_code})."
    return None


def get_helper_runtime_dir() -> Path:
    r"""Return helper-owned runtime directory under %ProgramData%\ModBox VPN\runtime."""
    prog_data = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
    return Path(prog_data) / "ModBox VPN" / "runtime"


def compute_file_sha256(path: Path) -> str:
    """Compute lowercase hex SHA-256 digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def verify_singbox_binary(base_dir: Path, core_path: Path | None = None) -> tuple[bool, str, Path | None]:
    """Verify bin/sing-box.exe resides under trusted base_dir and matches bin/sing-box.sha256."""
    trusted_root = Path(base_dir).resolve()
    target = (Path(core_path) if core_path is not None else (trusted_root / "bin" / "sing-box.exe")).resolve()
    try:
        target.relative_to(trusted_root)
    except ValueError:
        return False, f"Untrusted sing-box path outside install directory: {target}", None

    if not target.exists() or not target.is_file():
        return False, f"sing-box.exe not found at {target}", None

    sha_file = target.parent / "sing-box.sha256"
    if not sha_file.exists() or not sha_file.is_file():
        return False, f"Missing pinned hash file: {sha_file}", None

    raw_expected = sha_file.read_text(encoding="utf-8").strip().split()
    expected = raw_expected[0].strip().lower() if raw_expected else ""
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        return False, "Invalid SHA-256 format in bin/sing-box.sha256", None

    actual = compute_file_sha256(target)
    if actual != expected:
        return False, f"sing-box.exe SHA-256 mismatch (expected {expected[:12]}..., got {actual[:12]}...)", None

    return True, "ok", target


def _harden_runtime_dir_acl(runtime_dir: Path) -> None:
    """Restrict runtime directory to SYSTEM and Administrators only on Windows."""
    if os.name != "nt":
        return
    try:
        subprocess.run(
            [
                "icacls",
                str(runtime_dir),
                "/inheritance:r",
                "/grant:r",
                "SYSTEM:(OI)(CI)F",
                "Administrators:(OI)(CI)F",
            ],
            capture_output=True,
            timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
    except Exception:
        pass


def materialize_config_atomic(config: dict[str, Any], runtime_dir: Path | None = None) -> Path:
    """Validate config is a JSON object (<= 2 MB) and write atomically to helper-owned path."""
    if not isinstance(config, dict):
        raise ValueError("config must be a JSON object")
    raw = json.dumps(config, indent=2, ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_IPC_LINE_BYTES:
        raise ValueError("config exceeds 2 MB limit")

    rdir = Path(runtime_dir) if runtime_dir is not None else get_helper_runtime_dir()
    rdir.mkdir(parents=True, exist_ok=True)
    _harden_runtime_dir_acl(rdir)

    target = rdir / "config.json"
    tmp = rdir / f"config.{os.getpid()}.{time.time_ns()}.tmp"
    try:
        with tmp.open("wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
    return target


def _is_valid_caller_sid(sid_str: str) -> bool:
    """Return True if SID string is a valid local/interactive user or local admin/system SID."""
    s = (sid_str or "").strip().upper()
    if not s or not s.startswith("S-1-"):
        return False
    if s in REJECTED_SIDS:
        return False
    # Accept local/domain user SIDs (S-1-5-21-...), AzureAD (S-1-12-1-...), SYSTEM (S-1-5-18), Builtin Admins
    if s.startswith("S-1-5-21-") or s.startswith("S-1-12-1-") or s in ("S-1-5-18", "S-1-5-32-544"):
        return True
    return False


def _is_trusted_caller_exe(exe_path: str, base_dir: Path) -> bool:
    """Verify client executable is ModBoxVPN.exe (or Python dev runner when MODBOX_HELPER_DEV=1)."""
    if not exe_path:
        return False
    try:
        p = Path(exe_path).resolve()
    except Exception:
        return False
    name_low = p.name.lower()
    if name_low == "modboxvpn.exe":
        # When installed, prefer matching install directory if ModBoxVPN.exe exists there
        expected = (Path(base_dir).resolve() / "ModBoxVPN.exe")
        if expected.exists():
            return p == expected.resolve()
        return True
    if os.environ.get("MODBOX_HELPER_DEV") == "1" and name_low in ("python.exe", "pythonw.exe"):
        return True
    return False


def _get_process_exe_and_sid(pid: int) -> tuple[str | None, str | None]:
    """Extract executable path and owner SID string for a Windows process ID."""
    if os.name != "nt" or pid <= 0:
        return None, None
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)

    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    TOKEN_QUERY = 0x0008
    TokenUser = 1

    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)
    ]
    k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.LocalFree.argtypes = [wintypes.HLOCAL]
    k32.LocalFree.restype = wintypes.HLOCAL

    advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi.OpenProcessToken.restype = wintypes.BOOL
    advapi.GetTokenInformation.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
    ]
    advapi.GetTokenInformation.restype = wintypes.BOOL
    advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi.ConvertSidToStringSidW.restype = wintypes.BOOL

    h_proc = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h_proc:
        return None, None
    exe_path: str | None = None
    sid_str: str | None = None
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = wintypes.DWORD(1024)
        if k32.QueryFullProcessImageNameW(h_proc, 0, buf, ctypes.byref(size)):
            exe_path = buf.value

        h_tok = wintypes.HANDLE()
        if advapi.OpenProcessToken(h_proc, TOKEN_QUERY, ctypes.byref(h_tok)):
            try:
                needed = wintypes.DWORD(0)
                advapi.GetTokenInformation(h_tok, TokenUser, None, 0, ctypes.byref(needed))
                if needed.value > 0:
                    raw_buf = ctypes.create_string_buffer(needed.value)
                    if advapi.GetTokenInformation(h_tok, TokenUser, raw_buf, needed.value, ctypes.byref(needed)):
                        # First pointer-sized field of TOKEN_USER is PSID
                        psid = ctypes.c_void_p.from_buffer(raw_buf).value
                        str_ptr = wintypes.LPWSTR()
                        if psid and advapi.ConvertSidToStringSidW(psid, ctypes.byref(str_ptr)):
                            try:
                                sid_str = str_ptr.value
                            finally:
                                k32.LocalFree(str_ptr)
            finally:
                k32.CloseHandle(h_tok)
    finally:
        k32.CloseHandle(h_proc)
    return exe_path, sid_str


def _is_pid_alive(pid: int) -> bool:
    if os.name != "nt" or pid <= 0:
        return False
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    SYNCHRONIZE = 0x00100000
    WAIT_TIMEOUT = 0x00000102
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, False, pid)
    if not h:
        return False
    try:
        rc = k32.WaitForSingleObject(h, 0)
        return rc == WAIT_TIMEOUT
    finally:
        k32.CloseHandle(h)


class HelperCoreManager:
    """Stateful helper backend managing sing-box.exe, dynamic WFP session, and crash watchdog."""

    def __init__(self, base_dir: Path, runtime_dir: Path | None = None):
        self.base_dir = Path(base_dir).resolve()
        self.runtime_dir = Path(runtime_dir) if runtime_dir is not None else get_helper_runtime_dir()
        self._op_lock = threading.RLock()
        self._lock = threading.RLock()
        self._log_lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._reader_thread: threading.Thread | None = None
        self._recent_logs: deque[str] = deque(maxlen=80)
        self._last_exit_code: int | None = None
        self._exit_logged: bool = False
        self._caller_pid: int | None = None
        self._tun_active: bool = False
        self._wfp_session: Any = None
        self._wfp_armed: bool = False
        self._mdns_routes: list[tuple[str, int]] = []
        self._watchdog_stop = threading.Event()
        self._watchdog_thread: threading.Thread | None = None

    def _ensure_wfp(self) -> Any:
        if self._wfp_session is None:
            from modules.kill_switch import _WfpDynamicSession

            self._wfp_session = _WfpDynamicSession()
        return self._wfp_session

    def _start_watchdog_locked(self) -> None:
        if self._watchdog_thread is not None and self._watchdog_thread.is_alive():
            return
        self._watchdog_stop.clear()
        self._watchdog_thread = threading.Thread(
            target=self._watchdog_loop,
            daemon=True,
            name="modbox-helper-watchdog",
        )
        self._watchdog_thread.start()

    def _read_proc_output(self, proc: subprocess.Popen[bytes]) -> None:
        stdout = getattr(proc, "stdout", None)
        if stdout is None:
            return
        try:
            for raw_line in iter(stdout.readline, b""):
                if not raw_line:
                    break
                text = raw_line.decode("utf-8", errors="replace").rstrip()
                if text:
                    with self._log_lock:
                        self._recent_logs.append(text)
        except Exception:
            pass
        finally:
            try:
                stdout.close()
            except Exception:
                pass

    def _cleanup_orphaned_singbox_processes(self) -> list[int]:
        """Terminate orphaned ModBox sing-box.exe processes (never usque.exe)."""
        if os.name != "nt":
            return []
        killed: list[int] = []
        bin_dirs: set[Path] = {
            (self.base_dir / "bin").resolve(),
            (self.runtime_dir.parent / "bin").resolve(),
        }
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            bin_dirs.add((Path(local_app) / "ModBox VPN" / "bin").resolve())
        bin_dir_strs = {str(p).lower() for p in bin_dirs}

        skip_pids: set[int] = {os.getpid()}
        if self._proc is not None:
            try:
                if self._proc.poll() is None and self._proc.pid:
                    skip_pids.add(int(self._proc.pid))
            except Exception:
                pass

        psutil_used = False
        try:
            import psutil

            psutil_used = True
            for p in psutil.process_iter(["pid", "name", "exe"]):
                try:
                    pid = int(p.info.get("pid") or 0)
                    if not pid or pid in skip_pids:
                        continue
                    pname = str(p.info.get("name") or "").strip().lower()
                    if pname != "sing-box.exe":
                        continue
                    pexe = str(p.info.get("exe") or "").strip()
                    if not pexe or str(Path(pexe).resolve().parent).lower() not in bin_dir_strs:
                        continue
                    try:
                        p.terminate()
                        p.wait(timeout=1.5)
                    except psutil.TimeoutExpired:
                        try:
                            p.kill()
                            p.wait(timeout=1.0)
                        except Exception:
                            pass
                    except Exception:
                        try:
                            subprocess.run(
                                ["taskkill", "/F", "/PID", str(pid)],
                                capture_output=True,
                                timeout=3.0,
                                creationflags=CREATE_NO_WINDOW,
                            )
                        except Exception:
                            pass
                    killed.append(pid)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
                except Exception:
                    continue
        except Exception:
            psutil_used = False

        if not psutil_used:
            try:
                ps_cmd = (
                    "Get-CimInstance Win32_Process -Filter \"Name='sing-box.exe'\" "
                    "-ErrorAction SilentlyContinue | Select-Object ProcessId, ExecutablePath | ConvertTo-Json -Compress"
                )
                res = subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                    capture_output=True,
                    text=True,
                    timeout=3.5,
                    creationflags=CREATE_NO_WINDOW,
                )
                raw = (res.stdout or "").strip()
                if raw:
                    items = json.loads(raw)
                    if isinstance(items, dict):
                        items = [items]
                    for item in items or []:
                        pid = int(item.get("ProcessId") or 0)
                        exe_path = str(item.get("ExecutablePath") or "").strip()
                        if not pid or pid in skip_pids or not exe_path:
                            continue
                        if str(Path(exe_path).resolve().parent).lower() in bin_dir_strs:
                            try:
                                subprocess.run(
                                    ["taskkill", "/F", "/PID", str(pid)],
                                    capture_output=True,
                                    timeout=3.0,
                                    creationflags=CREATE_NO_WINDOW,
                                )
                                killed.append(pid)
                            except Exception:
                                pass
            except Exception:
                pass
        return killed

    def _cleanup_ghost_wintun_adapters(self, interface_names: list[str] | None = None) -> bool:
        """Best-effort removal of disconnected ModBox SWD\\Wintun\\* ghost devices via pnputil."""
        if os.name != "nt":
            return False
        targets: list[str] = []
        for candidate in [*(interface_names or []), "ModBoxVPN"]:
            c = str(candidate or "").strip()
            if c and c not in targets:
                targets.append(c)

        cleaned = False
        deadline = time.monotonic() + 4.0
        try:
            res = subprocess.run(
                ["pnputil", "/enum-devices", "/class", "Net", "/disconnected"],
                capture_output=True,
                text=True,
                timeout=3.0,
                creationflags=CREATE_NO_WINDOW,
            )
            if res.returncode == 0 and res.stdout:
                for dev in _parse_pnputil_disconnected_devices(res.stdout):
                    rem = deadline - time.monotonic()
                    if rem <= 0.2:
                        break
                    if not _is_target_wintun_device(dev, targets):
                        continue
                    inst_id = dev["instance_id"]
                    try:
                        rm_res = subprocess.run(
                            ["pnputil", "/remove-device", inst_id],
                            capture_output=True,
                            text=True,
                            timeout=min(3.0, rem),
                            creationflags=CREATE_NO_WINDOW,
                        )
                        if rm_res.returncode == 0:
                            cleaned = True
                    except Exception:
                        continue
        except Exception:
            pass
        return cleaned

    def _record_proc_exit_locked(self, proc: Any, rc: int | None) -> None:
        """Record process exit code and append a single diagnostic log line (caller must hold self._lock)."""
        self._last_exit_code = rc
        if not self._exit_logged:
            self._exit_logged = True
            pid_val = getattr(proc, "pid", "?")
            with self._log_lock:
                self._recent_logs.append(f"[helper] sing-box.exe exited (pid={pid_val}, code={rc}).")

    def _watchdog_loop(self) -> None:
        while not self._watchdog_stop.wait(1.0):
            # Step 1: snapshot state under _lock
            with self._lock:
                proc = self._proc
                caller_pid = self._caller_pid
                wfp_armed = self._wfp_armed
                if proc is None and not wfp_armed:
                    return

            # Step 2: perform OS/process liveness checks outside _lock
            proc_rc = proc.poll() if proc is not None else None
            proc_dead = proc is not None and proc_rc is not None
            caller_dead = caller_pid is not None and not _is_pid_alive(caller_pid)
            if not (proc_dead or caller_dead):
                continue

            # Step 3: acquire _op_lock -> _lock and re-verify before tearing down
            with self._op_lock:
                wfp_to_disarm: Any = None
                reader_to_join: threading.Thread | None = None
                cur_proc: Any = None
                need_stop_proc = False
                need_mdns_cleanup = False

                with self._lock:
                    cur_proc = self._proc
                    cur_caller_pid = self._caller_pid
                    cur_wfp_armed = self._wfp_armed
                    cur_proc_rc = cur_proc.poll() if cur_proc is not None else None
                    cur_proc_dead = cur_proc is not None and cur_proc_rc is not None
                    cur_caller_dead = cur_caller_pid is not None and not _is_pid_alive(cur_caller_pid)
                    if not (cur_proc_dead or cur_caller_dead):
                        continue

                    # Crash-safe teardown: disarm dynamic WFP session outside _lock
                    if self._wfp_session is not None and cur_wfp_armed:
                        wfp_to_disarm = self._wfp_session
                        self._wfp_armed = False

                    if cur_caller_dead and cur_proc is not None and cur_proc_rc is None:
                        need_stop_proc = True
                    elif cur_proc_dead:
                        self._record_proc_exit_locked(cur_proc, cur_proc_rc)
                        reader = self._reader_thread
                        self._reader_thread = None
                        self._proc = None
                        self._tun_active = False
                        need_mdns_cleanup = True
                        if reader is not None and reader is not threading.current_thread():
                            if getattr(cur_proc, "stdout", None) is not None or reader.is_alive():
                                reader_to_join = reader

                    if cur_caller_dead:
                        self._caller_pid = None

                if wfp_to_disarm is not None:
                    try:
                        wfp_to_disarm.disarm()
                    except Exception:
                        pass

                if need_stop_proc:
                    self._stop_proc_locked()
                elif need_mdns_cleanup:
                    self._cleanup_windows_mdns_routes()
                    if reader_to_join is not None:
                        try:
                            reader_to_join.join(timeout=0.3)
                        except Exception:
                            pass

    @staticmethod
    def _run_net_cmd(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
        )

    @staticmethod
    def _should_pin_mdns(config: dict[str, Any] | None) -> bool:
        if not isinstance(config, dict):
            return False
        for inb in config.get("inbounds") or []:
            if isinstance(inb, dict) and inb.get("type") == "tun":
                excludes = inb.get("route_exclude_address") or []
                if isinstance(excludes, list) and "224.0.0.0/4" in excludes:
                    return True
        route = config.get("route")
        if isinstance(route, dict):
            for r in route.get("rules") or []:
                if not isinstance(r, dict):
                    continue
                if r.get("outbound") == "direct":
                    if r.get("ip_is_private") is True:
                        return True
                    cidrs = r.get("ip_cidr") or []
                    if isinstance(cidrs, list) and "224.0.0.0/4" in cidrs:
                        return True
        return False

    def _discover_physical_lan_interface_idx(self, tun_if_name: str) -> int | None:
        if os.name != "nt":
            return None
        try:
            iface_res = self._run_net_cmd(["netsh", "interface", "ipv4", "show", "interfaces"])
            route_res = self._run_net_cmd(["netsh", "interface", "ipv4", "show", "route"])
        except Exception:
            return None

        if iface_res.returncode != 0 or route_res.returncode != 0:
            return None

        tun_norm = (tun_if_name or "").strip().lower()
        ifaces: dict[int, tuple[int, str]] = {}
        for raw_line in (iface_res.stdout or "").splitlines():
            parts = raw_line.strip().split(None, 4)
            if len(parts) < 5:
                continue
            try:
                idx = int(parts[0])
                iface_met = int(parts[1])
                int(parts[2])
            except ValueError:
                continue
            state = parts[3].strip().lower()
            name = parts[4].strip()
            if idx == 1 or "loopback" in name.lower():
                continue
            if tun_norm and name.lower() == tun_norm:
                continue
            if state == "disconnected":
                continue
            ifaces[idx] = (iface_met, name)

        candidates: list[tuple[int, int, int]] = []
        for raw_line in (route_res.stdout or "").splitlines():
            parts = raw_line.strip().split(None, 5)
            if len(parts) < 5:
                continue
            try:
                route_met = int(parts[2])
                idx = int(parts[4])
            except ValueError:
                continue
            prefix = parts[3].strip()
            if prefix != "0.0.0.0/0" or idx not in ifaces:
                continue
            iface_met, _name = ifaces[idx]
            candidates.append((iface_met + route_met, route_met, idx))

        if not candidates:
            return None
        candidates.sort()
        return candidates[0][2]

    def _pin_windows_mdns_routes(self, tun_if_name: str) -> None:
        if os.name != "nt":
            return
        if self._mdns_routes:
            self._cleanup_windows_mdns_routes()

        phys_idx = self._discover_physical_lan_interface_idx(tun_if_name)
        if phys_idx is None:
            return

        targets = [
            ("224.0.0.0/24", "224.0.0.0", "255.255.255.0"),
            ("224.0.0.251/32", "224.0.0.251", "255.255.255.255"),
        ]
        for prefix, ip_addr, mask in targets:
            cmds = [
                ["netsh", "interface", "ipv4", "add", "route", f"prefix={prefix}", f"interface={phys_idx}", "nexthop=0.0.0.0", "metric=1", "store=active"],
                ["netsh", "interface", "ipv4", "set", "route", f"prefix={prefix}", f"interface={phys_idx}", "nexthop=0.0.0.0", "metric=1", "store=active"],
                ["route.exe", "ADD", ip_addr, "MASK", mask, "0.0.0.0", "METRIC", "1", "IF", str(phys_idx)],
            ]
            ok = False
            for cmd in cmds:
                try:
                    if self._run_net_cmd(cmd).returncode == 0:
                        ok = True
                        break
                except Exception:
                    continue
            if ok:
                self._mdns_routes.append((prefix, phys_idx))

    def _cleanup_windows_mdns_routes(self) -> None:
        if not self._mdns_routes:
            return
        routes = list(self._mdns_routes)
        self._mdns_routes.clear()
        if os.name != "nt":
            return
        for prefix, phys_idx in routes:
            try:
                self._run_net_cmd(
                    [
                        "netsh",
                        "interface",
                        "ipv4",
                        "delete",
                        "route",
                        f"prefix={prefix}",
                        f"interface={phys_idx}",
                        "store=active",
                    ]
                )
            except Exception:
                pass

    def _stop_proc_locked(self) -> None:
        """Stop active sing-box process without holding self._lock across OS waits (caller holds _op_lock)."""
        with self._lock:
            proc = self._proc
            reader = self._reader_thread
            self._proc = None
            self._tun_active = False
            self._reader_thread = None
            self._exit_logged = True

        self._cleanup_windows_mdns_routes()
        if proc is None:
            return
        if proc.poll() is None:
            try:
                from core.singbox_runner import _graceful_stop_process

                _graceful_stop_process(proc, timeout=3.5)
            except Exception:
                pass
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=2.0)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
        try:
            rc = proc.poll()
        except Exception:
            rc = None
        with self._lock:
            self._last_exit_code = rc
        if reader is not None and reader is not threading.current_thread():
            if getattr(proc, "stdout", None) is not None or reader.is_alive():
                try:
                    reader.join(timeout=0.5)
                except Exception:
                    pass
        stdout = getattr(proc, "stdout", None)
        if stdout is not None:
            try:
                stdout.close()
            except Exception:
                pass

    def handle_request(self, req: dict[str, Any], caller_pid: int) -> dict[str, Any]:
        if not isinstance(req, dict):
            return {"ok": False, "error": "Request must be a JSON object."}
        cmd = str(req.get("cmd") or "").strip()
        if cmd not in ALLOWED_COMMANDS:
            return {"ok": False, "error": f"Command '{cmd}' is not allowed."}

        if cmd == "ping":
            return {"ok": True, "version": HELPER_VERSION, "elevated": True}

        if cmd == "status":
            reader_to_join: threading.Thread | None = None
            with self._lock:
                proc = self._proc
                rc = proc.poll() if proc is not None else None
                running = proc is not None and rc is None
                if proc is not None and rc is not None:
                    self._record_proc_exit_locked(proc, rc)
                    reader = self._reader_thread
                    if reader is not None and reader is not threading.current_thread():
                        if getattr(proc, "stdout", None) is not None or reader.is_alive():
                            reader_to_join = reader
                pid_val = proc.pid if running and proc else None
                tun_val = bool(self._tun_active and running)
                wfp_armed = bool(self._wfp_armed)
                last_exit = self._last_exit_code

            if reader_to_join is not None:
                try:
                    reader_to_join.join(timeout=0.3)
                except Exception:
                    pass

            with self._log_lock:
                logs = list(self._recent_logs)
            last_err = None if running else _extract_last_error(logs, last_exit)
            return {
                "ok": True,
                "version": HELPER_VERSION,
                "running": running,
                "pid": pid_val,
                "tun": tun_val,
                "kill_switch_armed": wfp_armed,
                "recent_logs": logs,
                "last_exit_code": last_exit,
                "last_error": last_err,
            }

        if cmd == "start_core":
            config = req.get("config")
            if not isinstance(config, dict):
                return {"ok": False, "error": "start_core requires a JSON object 'config'."}
            ok_bin, bin_msg, core_path = verify_singbox_binary(self.base_dir)
            if not ok_bin or core_path is None:
                return {"ok": False, "error": bin_msg}
            try:
                cfg_path = materialize_config_atomic(config, self.runtime_dir)
            except Exception as exc:
                return {"ok": False, "error": f"Config write failed: {exc}"}

            with self._op_lock:
                self._stop_proc_locked()
                with self._lock:
                    with self._log_lock:
                        self._recent_logs.clear()
                    self._last_exit_code = None
                    self._exit_logged = False

                self._cleanup_orphaned_singbox_processes()
                if req.get("cleanup_wintun"):
                    self._cleanup_ghost_wintun_adapters(_extract_tun_interface_names(config))

                kwargs: dict[str, Any] = {
                    "stdout": subprocess.PIPE,
                    "stderr": subprocess.STDOUT,
                    "cwd": str(core_path.parent),
                }
                if os.name == "nt":
                    si = subprocess.STARTUPINFO()
                    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                    si.wShowWindow = 0
                    kwargs["startupinfo"] = si
                    kwargs["creationflags"] = CREATE_NEW_CONSOLE
                try:
                    proc = subprocess.Popen([str(core_path), "run", "-c", str(cfg_path)], **kwargs)
                except Exception as exc:
                    return {"ok": False, "error": f"Failed to spawn sing-box: {exc}"}

                tun_active = bool(req.get("tun", True))
                if os.name == "nt" and tun_active and self._should_pin_mdns(config):
                    tun_names = _extract_tun_interface_names(config)
                    self._pin_windows_mdns_routes(tun_names[0])

                with self._lock:
                    self._proc = proc
                    self._caller_pid = caller_pid
                    self._tun_active = tun_active
                    if getattr(proc, "stdout", None) is not None:
                        reader = threading.Thread(
                            target=self._read_proc_output,
                            args=(proc,),
                            daemon=True,
                            name="modbox-helper-logs",
                        )
                        self._reader_thread = reader
                        reader.start()
                    else:
                        self._reader_thread = None
                    self._start_watchdog_locked()
                return {"ok": True, "pid": proc.pid, "config_path": str(cfg_path)}

        if cmd == "stop_core":
            with self._op_lock:
                self._stop_proc_locked()
                wfp_to_disarm: Any = None
                with self._lock:
                    if self._wfp_session is not None and self._wfp_armed:
                        wfp_to_disarm = self._wfp_session
                        self._wfp_armed = False
                if wfp_to_disarm is not None:
                    wfp_to_disarm.disarm()
                return {"ok": True}

        if cmd == "apply_kill_switch":
            action = str(req.get("action") or "").strip().lower()
            params = req.get("params") if isinstance(req.get("params"), dict) else {}
            with self._op_lock:
                with self._lock:
                    wfp = self._ensure_wfp()
                if action == "disable":
                    with self._lock:
                        self._wfp_armed = False
                    wfp.disarm()
                    return {"ok": True, "armed": False}
                if action == "enable":
                    core_path = str((self.base_dir / "bin" / "sing-box.exe").resolve())
                    ok, msg = wfp.arm(
                        core_exe_path=core_path,
                        tun_cidr_v4=str(params.get("tun_cidr_v4") or "172.19.0.1/30"),
                        allow_lan=bool(params.get("allow_lan", True)),
                        extra_permit_v4_ips=list(params.get("extra_permit_v4_ips") or []),
                        extra_app_paths=list(params.get("extra_app_paths") or []),
                        usque_exe_paths=list(params.get("usque_exe_paths") or []),
                    )
                    with self._lock:
                        self._wfp_armed = bool(ok)
                        if ok:
                            self._caller_pid = caller_pid
                            self._start_watchdog_locked()
                        armed_val = self._wfp_armed
                    return {"ok": ok, "armed": armed_val, "message": msg}
                return {"ok": False, "error": "apply_kill_switch action must be 'enable' or 'disable'."}

        if cmd == "repair_network":
            with self._op_lock:
                self._stop_proc_locked()
                wfp_to_disarm = None
                with self._lock:
                    if self._wfp_session is not None and self._wfp_armed:
                        wfp_to_disarm = self._wfp_session
                        self._wfp_armed = False
                if wfp_to_disarm is not None:
                    wfp_to_disarm.disarm()
                try:
                    from core.registry import AppContext
                    from core.singbox_runner import SingboxRunner

                    ctx = AppContext(self.base_dir, data_dir=self.runtime_dir / "repair_data")
                    runner = SingboxRunner(ctx)
                    res = runner.repair_network()
                    return {"ok": True, "details": res}
                except Exception as exc:
                    return {"ok": False, "error": str(exc)}

        return {"ok": False, "error": "Unhandled command."}

    def shutdown(self) -> None:
        self._watchdog_stop.set()
        with self._op_lock:
            wfp_to_disarm: Any = None
            with self._lock:
                if self._wfp_session is not None and self._wfp_armed:
                    wfp_to_disarm = self._wfp_session
                    self._wfp_armed = False
            if wfp_to_disarm is not None:
                try:
                    wfp_to_disarm.disarm()
                except Exception:
                    pass
            self._stop_proc_locked()


class HelperPipeServer:
    """Windows Named Pipe JSON-line RPC server with explicit DACL and peer PID/SID checks."""

    def __init__(self, base_dir: Path, pipe_name: str = PIPE_NAME, num_acceptors: int = NUM_PIPE_ACCEPTORS):
        self.base_dir = Path(base_dir).resolve()
        self.pipe_name = pipe_name
        self.num_acceptors = max(1, int(num_acceptors))
        self.manager = HelperCoreManager(self.base_dir)
        self._stop_event = threading.Event()
        self._acceptor_threads: list[threading.Thread] = []
        self._acceptors_lock = threading.Lock()

    def _create_pipe_instance(self) -> int:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)

        class SECURITY_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("nLength", wintypes.DWORD),
                ("lpSecurityDescriptor", ctypes.c_void_p),
                ("bInheritHandle", wintypes.BOOL),
            ]

        # Allow Authenticated Users read/write, SYSTEM & Administrators full control
        sddl = "D:(A;;GRGW;;;AU)(A;;GA;;;SY)(A;;GA;;;BA)"
        sd = ctypes.c_void_p(0)
        advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p
        ]
        advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(sd), None):
            raise OSError(f"ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {ctypes.get_last_error()}")

        sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), sd, False)
        PIPE_ACCESS_DUPLEX = 0x00000003
        PIPE_TYPE_BYTE = 0x00000000
        PIPE_READMODE_BYTE = 0x00000000
        PIPE_WAIT = 0x00000000
        PIPE_UNLIMITED_INSTANCES = 255
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        k32.CreateNamedPipeW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
            wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(SECURITY_ATTRIBUTES),
        ]
        k32.CreateNamedPipeW.restype = wintypes.HANDLE
        k32.LocalFree.argtypes = [wintypes.HLOCAL]
        try:
            h_pipe = k32.CreateNamedPipeW(
                self.pipe_name,
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                ctypes.byref(sa),
            )
            if h_pipe == INVALID_HANDLE_VALUE or not h_pipe:
                raise OSError(f"CreateNamedPipeW failed: {ctypes.get_last_error()}")
            return int(h_pipe)
        finally:
            if sd.value:
                k32.LocalFree(sd)

    def _verify_client(self, h_pipe: int) -> tuple[bool, int, str]:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetNamedPipeClientProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k32.GetNamedPipeClientProcessId.restype = wintypes.BOOL
        pid_val = wintypes.DWORD(0)
        if not k32.GetNamedPipeClientProcessId(h_pipe, ctypes.byref(pid_val)):
            return False, 0, "Failed to query client PID"
        pid = int(pid_val.value)
        exe_path, sid_str = _get_process_exe_and_sid(pid)
        if not _is_valid_caller_sid(sid_str or ""):
            return False, pid, f"Rejected caller SID: {sid_str}"
        if not _is_trusted_caller_exe(exe_path or "", self.base_dir):
            return False, pid, f"Rejected caller executable: {exe_path}"
        return True, pid, "ok"

    def _handle_client(self, h_pipe: int) -> None:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.ReadFile.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
        ]
        k32.ReadFile.restype = wintypes.BOOL
        k32.WriteFile.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
        ]
        k32.WriteFile.restype = wintypes.BOOL
        k32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
        k32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        try:
            ok_auth, caller_pid, reason = self._verify_client(h_pipe)
            if not ok_auth:
                resp = (json.dumps({"ok": False, "error": f"Unauthorized: {reason}"}) + "\n").encode("utf-8")
                written = wintypes.DWORD(0)
                k32.WriteFile(h_pipe, resp, len(resp), ctypes.byref(written), None)
                k32.FlushFileBuffers(h_pipe)
                return

            buf = bytearray()
            chunk = ctypes.create_string_buffer(65536)
            read_n = wintypes.DWORD(0)
            while len(buf) <= MAX_IPC_LINE_BYTES:
                if not k32.ReadFile(h_pipe, chunk, 65536, ctypes.byref(read_n), None) or read_n.value == 0:
                    break
                buf.extend(chunk.raw[: read_n.value])
                if b"\n" in buf:
                    break
            if len(buf) > MAX_IPC_LINE_BYTES:
                result = {"ok": False, "error": "Request exceeds 2 MB limit."}
            else:
                line = bytes(buf).split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
                try:
                    req = json.loads(line) if line else {}
                except json.JSONDecodeError as exc:
                    result = {"ok": False, "error": f"Invalid JSON: {exc}"}
                else:
                    result = self.manager.handle_request(req, caller_pid=caller_pid)

            out = (json.dumps(result) + "\n").encode("utf-8")
            written = wintypes.DWORD(0)
            k32.WriteFile(h_pipe, out, len(out), ctypes.byref(written), None)
            k32.FlushFileBuffers(h_pipe)
        except Exception:
            pass
        finally:
            try:
                k32.DisconnectNamedPipe(h_pipe)
                k32.CloseHandle(h_pipe)
            except Exception:
                pass

    def _acceptor_loop(self) -> None:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        k32.ConnectNamedPipe.restype = wintypes.BOOL
        k32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
        k32.DisconnectNamedPipe.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        ERROR_PIPE_CONNECTED = 535

        while not self._stop_event.is_set():
            try:
                h_pipe = self._create_pipe_instance()
            except OSError:
                if self._stop_event.wait(0.5):
                    break
                continue
            connected = k32.ConnectNamedPipe(h_pipe, None)
            if not connected and ctypes.get_last_error() != ERROR_PIPE_CONNECTED:
                k32.CloseHandle(h_pipe)
                if self._stop_event.is_set():
                    break
                continue
            if self._stop_event.is_set():
                try:
                    k32.DisconnectNamedPipe(h_pipe)
                except Exception:
                    pass
                k32.CloseHandle(h_pipe)
                break
            threading.Thread(target=self._handle_client, args=(h_pipe,), daemon=True).start()

    def serve_forever(self) -> None:
        count = max(1, int(self.num_acceptors))
        threads = [
            threading.Thread(
                target=self._acceptor_loop,
                daemon=True,
                name=f"modbox-pipe-acceptor-{idx}",
            )
            for idx in range(count)
        ]
        with self._acceptors_lock:
            self._acceptor_threads = list(threads)
        try:
            for t in threads:
                t.start()
            while any(t.is_alive() for t in threads):
                for t in threads:
                    if t.is_alive():
                        t.join(timeout=0.5)
        finally:
            with self._acceptors_lock:
                self._acceptor_threads = []

    def _send_wake_connect(self, wait_ms: int) -> None:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        GENERIC_READ = 0x80000000
        GENERIC_WRITE = 0x40000000
        OPEN_EXISTING = 3
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
        k32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
        k32.WaitNamedPipeW.restype = wintypes.BOOL
        k32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
            ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.WaitNamedPipeW(self.pipe_name, wait_ms)
        h = k32.CreateFileW(
            self.pipe_name,
            GENERIC_READ | GENERIC_WRITE,
            0,
            None,
            OPEN_EXISTING,
            0,
            None,
        )
        if h and h != INVALID_HANDLE_VALUE:
            k32.CloseHandle(h)

    def stop(self) -> None:
        self._stop_event.set()
        with self._acceptors_lock:
            threads = list(self._acceptor_threads)
        if os.name == "nt":
            if not threads:
                try:
                    self._send_wake_connect(500)
                except Exception:
                    pass
            else:
                deadline = time.monotonic() + 2.0
                while any(t.is_alive() for t in threads) and time.monotonic() < deadline:
                    try:
                        self._send_wake_connect(200)
                    except Exception:
                        pass
                    for t in threads:
                        if t.is_alive():
                            t.join(timeout=0.05)
        self.manager.shutdown()


class HelperClient:
    """Thin JSON-line RPC client talking to `ModBoxVPNHelper` over Named Pipe."""

    def __init__(self, pipe_name: str = PIPE_NAME, timeout: float = 5.0):
        self.pipe_name = pipe_name
        self.timeout = timeout

    def request(self, payload: dict[str, Any]) -> dict[str, Any]:
        if os.name != "nt":
            return {"ok": False, "error": "Windows Named Pipe helper is Windows-only."}
        raw = (json.dumps(payload) + "\n").encode("utf-8")
        if len(raw) > MAX_IPC_LINE_BYTES:
            return {"ok": False, "error": "IPC payload exceeds 2 MB limit."}

        deadline = time.monotonic() + max(0.2, min(float(self.timeout), 3.0))
        not_found_wait_count = 0
        with _CLIENT_PIPE_LOCK:
            while True:
                try:
                    with open(self.pipe_name, "r+b", buffering=0) as pipe:
                        pipe.write(raw)
                        line = pipe.readline()
                        if not line:
                            return {"ok": False, "error": "Empty response from helper service."}
                        return json.loads(line.decode("utf-8", errors="replace"))
                except OSError as exc:
                    winerror = getattr(exc, "winerror", None)
                    errno_val = getattr(exc, "errno", None)
                    if winerror == ERROR_FILE_NOT_FOUND or (winerror is None and errno_val == errno.ENOENT):
                        return {"ok": False, "error": f"Helper service unavailable: {exc}", "unavailable": True}
                    is_pipe_busy = winerror == ERROR_PIPE_BUSY or (winerror is None and errno_val == errno.EINVAL)
                    if is_pipe_busy or winerror in (ERROR_PIPE_NOT_CONNECTED, ERROR_BROKEN_PIPE):
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            return {"ok": False, "error": f"Helper service unavailable: {exc}", "unavailable": True}
                        if is_pipe_busy:
                            try:
                                k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                                k32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
                                k32.WaitNamedPipeW.restype = wintypes.BOOL
                                wait_ms = max(50, min(500, int(remaining * 1000)))
                                ctypes.set_last_error(0)
                                ok_wait = k32.WaitNamedPipeW(self.pipe_name, wait_ms)
                                if not ok_wait and ctypes.get_last_error() == ERROR_FILE_NOT_FOUND:
                                    not_found_wait_count += 1
                                    if not_found_wait_count >= 2:
                                        return {
                                            "ok": False,
                                            "error": f"Helper service unavailable: {exc}",
                                            "unavailable": True,
                                        }
                                else:
                                    not_found_wait_count = 0
                            except Exception:
                                pass
                        sleep_sec = min(remaining, random.uniform(0.02, 0.06))
                        if sleep_sec > 0:
                            time.sleep(sleep_sec)
                        continue
                    return {"ok": False, "error": f"Helper service unavailable: {exc}", "unavailable": True}
                except Exception as exc:
                    return {"ok": False, "error": str(exc)}

    def ping(self) -> dict[str, Any]:
        return self.request({"cmd": "ping"})

    def is_available(self) -> bool:
        res = self.ping()
        return bool(res.get("ok") and res.get("elevated"))

    def start_core(
        self,
        config: dict[str, Any],
        *,
        tun: bool = True,
        cleanup_wintun: bool = False,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"cmd": "start_core", "config": config, "tun": bool(tun)}
        if cleanup_wintun:
            payload["cleanup_wintun"] = True
        return self.request(payload)

    def stop_core(self) -> dict[str, Any]:
        return self.request({"cmd": "stop_core"})

    def status(self) -> dict[str, Any]:
        return self.request({"cmd": "status"})

    def apply_kill_switch(self, action: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.request({"cmd": "apply_kill_switch", "action": action, "params": params or {}})

    def repair_network(self) -> dict[str, Any]:
        return self.request({"cmd": "repair_network"})


def relaunch_elevated(args: list[str] | None = None) -> bool:
    """Prompt UAC elevation via ShellExecuteW('runas') for portable runs without helper service."""
    if os.name != "nt":
        return False
    try:
        exe = sys.executable
        params = " ".join(f'"{a}"' for a in (args if args is not None else sys.argv[1:]))
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
        return int(rc) > 32
    except Exception:
        return False


def install_and_start_helper_service(exe_path: Path) -> tuple[bool, str]:
    """Install (or update) and start the ModBoxVPNHelper Windows service via sc.exe."""
    if os.name != "nt":
        return False, "Windows only."

    exe = Path(exe_path).resolve()
    if not exe.exists() or not exe.is_file():
        return False, f"Executable not found: {exe}"

    bin_path = f'"{exe}" --helper-service'
    cflags = CREATE_NO_WINDOW

    def _sc(args: list[str], timeout: float = 10.0) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["sc.exe", *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=cflags,
        )

    def _sc_err(res: subprocess.CompletedProcess[str]) -> str:
        out = (res.stdout or "").strip()
        err = (res.stderr or "").strip()
        parts = [p for p in (out, err) if p]
        return " | ".join(parts) if parts else f"sc.exe exited with code {res.returncode}"

    def _is_marked_for_delete(res: subprocess.CompletedProcess[str]) -> bool:
        combined = f"{res.stdout or ''} {res.stderr or ''}".lower()
        return res.returncode == 1072 or "1072" in combined or "marked for deletion" in combined

    def _norm_bin(val: str) -> str:
        return re.sub(r"\s+", " ", (val or "").strip()).lower()

    def _query_state() -> str:
        q = _sc(["query", SERVICE_NAME])
        if q.returncode != 0:
            return "MISSING"
        for ln in (q.stdout or "").splitlines():
            if "STATE" in ln.upper():
                upper = ln.upper()
                if "RUNNING" in upper:
                    return "RUNNING"
                if "STOPPED" in upper:
                    return "STOPPED"
                if "STOP_PENDING" in upper:
                    return "STOP_PENDING"
                if "START_PENDING" in upper:
                    return "START_PENDING"
        return "UNKNOWN"

    def _query_bin_path() -> str:
        qc = _sc(["qc", SERVICE_NAME])
        if qc.returncode != 0:
            return ""
        for ln in (qc.stdout or "").splitlines():
            if "BINARY_PATH_NAME" in ln.upper() and ":" in ln:
                return ln.split(":", 1)[1].strip()
        return ""

    try:
        state = _query_state()
        if state != "MISSING":
            cur_bin = _query_bin_path()
            wrong_bin = _norm_bin(cur_bin) != _norm_bin(bin_path)
            if wrong_bin or state == "STOP_PENDING":
                if state != "STOPPED":
                    _sc(["stop", SERVICE_NAME])
                    stop_deadline = time.monotonic() + 8.0
                    while time.monotonic() < stop_deadline:
                        state = _query_state()
                        if state in ("STOPPED", "MISSING"):
                            break
                        time.sleep(0.3)

            if state != "MISSING":
                cfg_res = _sc(
                    [
                        "config",
                        SERVICE_NAME,
                        "binPath=",
                        bin_path,
                        "start=",
                        "auto",
                        "DisplayName=",
                        "ModBox VPN Helper Service",
                    ]
                )
                if cfg_res.returncode != 0:
                    if _is_marked_for_delete(cfg_res):
                        del_deadline = time.monotonic() + 5.0
                        created = False
                        last_create_res: subprocess.CompletedProcess[str] | None = None
                        while time.monotonic() < del_deadline:
                            time.sleep(0.4)
                            cr = _sc(
                                [
                                    "create",
                                    SERVICE_NAME,
                                    "binPath=",
                                    bin_path,
                                    "start=",
                                    "auto",
                                    "DisplayName=",
                                    "ModBox VPN Helper Service",
                                ]
                            )
                            last_create_res = cr
                            if cr.returncode == 0:
                                created = True
                                break
                            if not _is_marked_for_delete(cr):
                                return False, f"Failed to recreate {SERVICE_NAME}: {_sc_err(cr)}"
                        if not created:
                            err_detail = _sc_err(last_create_res) if last_create_res else _sc_err(cfg_res)
                            return False, f"Service {SERVICE_NAME} is marked for deletion: {err_detail}"
                    else:
                        return False, f"Failed to configure {SERVICE_NAME}: {_sc_err(cfg_res)}"
        else:
            cr = _sc(
                [
                    "create",
                    SERVICE_NAME,
                    "binPath=",
                    bin_path,
                    "start=",
                    "auto",
                    "DisplayName=",
                    "ModBox VPN Helper Service",
                ]
            )
            if cr.returncode != 0:
                return False, f"Failed to create {SERVICE_NAME}: {_sc_err(cr)}"

        _sc(["description", SERVICE_NAME, "Privileged TUN and WFP Kill Switch helper for ModBox VPN"])
        _sc(["failure", SERVICE_NAME, "reset=", "86400", "actions=", "restart/3000/restart/5000/restart/10000"])

        if _query_state() != "RUNNING":
            st_res = _sc(["start", SERVICE_NAME])
            if st_res.returncode != 0 and st_res.returncode != 1056 and "1056" not in f"{st_res.stdout} {st_res.stderr}":
                return False, f"Failed to start {SERVICE_NAME}: {_sc_err(st_res)}"

        client = HelperClient()
        ready_deadline = time.monotonic() + 10.0
        while time.monotonic() < ready_deadline:
            if _query_state() == "RUNNING" or client.is_available():
                return True, "ModBoxVPNHelper service is installed and running."
            time.sleep(0.3)

        final_state = _query_state()
        return False, f"Timed out waiting for {SERVICE_NAME} to start (state={final_state})."
    except Exception as exc:
        return False, str(exc)


def run_helper_service(base_dir: Path | None = None) -> int:
    """Entry point for `ModBoxVPN.exe --helper-service` (SCM or console fallback)."""
    resolved_base = (
        Path(base_dir).resolve()
        if base_dir is not None
        else (Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent.parent)
    )
    server = HelperPipeServer(resolved_base)

    if os.name != "nt" or os.environ.get("MODBOX_HELPER_CONSOLE") == "1":
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.stop()
        return 0

    # Register with Windows Service Control Manager (SCM); fall back to direct loop if not launched by SCM
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    SERVICE_WIN32_OWN_PROCESS = 0x00000010
    SERVICE_STOPPED = 0x00000001
    SERVICE_START_PENDING = 0x00000002
    SERVICE_STOP_PENDING = 0x00000003
    SERVICE_RUNNING = 0x00000004
    SERVICE_ACCEPT_STOP = 0x00000001
    SERVICE_ACCEPT_SHUTDOWN = 0x00000004
    SERVICE_CONTROL_STOP = 0x00000001
    SERVICE_CONTROL_SHUTDOWN = 0x00000005

    class SERVICE_STATUS(ctypes.Structure):
        _fields_ = [
            ("dwServiceType", wintypes.DWORD),
            ("dwCurrentState", wintypes.DWORD),
            ("dwControlsAccepted", wintypes.DWORD),
            ("dwWin32ExitCode", wintypes.DWORD),
            ("dwServiceSpecificExitCode", wintypes.DWORD),
            ("dwCheckPoint", wintypes.DWORD),
            ("dwWaitHint", wintypes.DWORD),
        ]

    HANDLER_FUNC = ctypes.WINFUNCTYPE(None, wintypes.DWORD)
    SERVICE_MAIN_FUNC = ctypes.WINFUNCTYPE(None, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR))

    class SERVICE_TABLE_ENTRYW(ctypes.Structure):
        _fields_ = [
            ("lpServiceName", wintypes.LPWSTR),
            ("lpServiceProc", SERVICE_MAIN_FUNC),
        ]

    advapi.RegisterServiceCtrlHandlerW.argtypes = [wintypes.LPCWSTR, HANDLER_FUNC]
    advapi.RegisterServiceCtrlHandlerW.restype = wintypes.HANDLE
    advapi.SetServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(SERVICE_STATUS)]
    advapi.SetServiceStatus.restype = wintypes.BOOL
    advapi.StartServiceCtrlDispatcherW.argtypes = [ctypes.POINTER(SERVICE_TABLE_ENTRYW)]
    advapi.StartServiceCtrlDispatcherW.restype = wintypes.BOOL

    status_handle: list[Any] = [None]

    def _set_state(
        state: int,
        accepted: int = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
        check_point: int = 0,
        wait_hint: int = 0,
    ) -> None:
        if not status_handle[0]:
            return
        st = SERVICE_STATUS(SERVICE_WIN32_OWN_PROCESS, state, accepted, 0, 0, check_point, wait_hint)
        advapi.SetServiceStatus(status_handle[0], ctypes.byref(st))

    @HANDLER_FUNC
    def _ctrl_handler(ctrl: int) -> None:
        if ctrl in (SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN):
            _set_state(SERVICE_STOP_PENDING, accepted=0, check_point=1, wait_hint=5000)
            server.stop()
            _set_state(SERVICE_STOPPED, accepted=0, check_point=0, wait_hint=0)

    @SERVICE_MAIN_FUNC
    def _service_main(_argc: int, _argv: Any) -> None:
        status_handle[0] = advapi.RegisterServiceCtrlHandlerW(SERVICE_NAME, _ctrl_handler)
        _set_state(SERVICE_START_PENDING, accepted=0, check_point=1, wait_hint=3000)
        _set_state(SERVICE_RUNNING, accepted=SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN, check_point=0, wait_hint=0)
        try:
            server.serve_forever()
        finally:
            _set_state(SERVICE_STOPPED, accepted=0, check_point=0, wait_hint=0)

    null_proc = SERVICE_MAIN_FUNC()
    table = (SERVICE_TABLE_ENTRYW * 2)(
        SERVICE_TABLE_ENTRYW(SERVICE_NAME, _service_main),
        SERVICE_TABLE_ENTRYW(None, null_proc),
    )
    if not advapi.StartServiceCtrlDispatcherW(table):
        # ERROR_FAILED_SERVICE_CONTROLLER_CONNECT (1063) -> launched interactively
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.stop()
    return 0
