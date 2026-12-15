"""Windows Job Object helper ensuring child core processes die with ModBoxVPN.exe."""

from __future__ import annotations

import ctypes
import os
import subprocess
import threading
from ctypes import wintypes
from typing import Any


JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS = 9


if os.name == "nt":
    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]


class WinJobObject:
    """Manages a Windows Job Object configured with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE."""

    def __init__(self, name: str | None = None):
        self._lock = threading.Lock()
        self._handle: int | None = None
        self._k32: Any = None
        if os.name == "nt":
            self._init_job(name)

    def _init_job(self, name: str | None) -> None:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        k32.CreateJobObjectW.restype = wintypes.HANDLE
        k32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        k32.SetInformationJobObject.restype = wintypes.BOOL
        k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        k32.AssignProcessToJobObject.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        handle = k32.CreateJobObjectW(None, name)
        if not handle:
            return
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = k32.SetInformationJobObject(
            handle,
            JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            k32.CloseHandle(handle)
            return
        self._k32 = k32
        self._handle = int(handle)

    @property
    def is_active(self) -> bool:
        return bool(self._handle)

    def assign(self, proc: subprocess.Popen[Any]) -> bool:
        """Attach a Popen child process to this Job Object."""
        if os.name != "nt" or proc is None:
            return False
        with self._lock:
            if not self._handle or not self._k32:
                return False
            raw_handle = getattr(proc, "_handle", None)
            if not raw_handle:
                return False
            try:
                return bool(
                    self._k32.AssignProcessToJobObject(
                        wintypes.HANDLE(self._handle),
                        wintypes.HANDLE(int(raw_handle)),
                    )
                )
            except Exception:
                return False

    def close(self) -> None:
        with self._lock:
            if self._handle and self._k32:
                try:
                    self._k32.CloseHandle(wintypes.HANDLE(self._handle))
                except Exception:
                    pass
                self._handle = None


_SHARED_JOB_LOCK = threading.Lock()
_SHARED_JOB: WinJobObject | None = None


def get_shared_job() -> WinJobObject:
    global _SHARED_JOB
    with _SHARED_JOB_LOCK:
        if _SHARED_JOB is None or (os.name == "nt" and not _SHARED_JOB.is_active):
            _SHARED_JOB = WinJobObject()
        return _SHARED_JOB


def assign_process_to_job(proc: subprocess.Popen[Any]) -> bool:
    """Attach `proc` to the process-wide KILL_ON_JOB_CLOSE Job Object."""
    return get_shared_job().assign(proc)
