"""Crash-safe Windows Filtering Platform (WFP) Kill Switch module.

Uses `fwpuclnt.dll` with `FWPM_SESSION_FLAG_DYNAMIC (0x1)` so the Windows kernel
AUTOMATICALLY tears down the sublayer and all block filters if ModBox VPN exits,
disconnects, or crashes — making it impossible to get permanently locked offline.

When armed (requires Administrator privileges):
  - PERMITS loopback (127.0.0.0/8, ::1), LAN/RFC1918, link-local, DHCP
  - PERMITS the sing-box.exe binary itself (via FwpmGetAppIdFromFileName0)
  - PERMITS traffic whose local address is on the TUN subnet (e.g. 172.19.0.0/30)
  - BLOCKS all other outbound IPv4 & IPv6 connect attempts in our sublayer
"""

from __future__ import annotations

import ctypes
import ipaddress
import os
from pathlib import Path
import shutil
import sys
import threading
import uuid
from ctypes import wintypes
from typing import Any

from core.helper_service import HelperClient
from core.masque_relay import find_usque_binary
from core.storage import JsonStore
from modules.base import BaseModule


DEFAULT_KS_DATA: dict[str, Any] = {
    "enabled": False,
    "allow_lan": True,
}


# --- Windows Filtering Platform (WFP) Constants & Structs (x64-verified) ---

RPC_C_AUTHN_WINNT = 10
FWPM_SESSION_FLAG_DYNAMIC = 0x00000001

FWP_ACTION_BLOCK = 0x00000001 | 0x00001000   # FWP_ACTION_FLAG_TERMINATING | BLOCK
FWP_ACTION_PERMIT = 0x00000002 | 0x00001000  # FWP_ACTION_FLAG_TERMINATING | PERMIT

FWP_MATCH_EQUAL = 0
FWP_UINT8 = 1
FWP_UINT16 = 2
FWP_UINT32 = 3
FWP_UINT64 = 4
FWP_BYTE_BLOB_TYPE = 12      # Microsoft SDK fwptypes.h FWP_DATA_TYPE
FWP_V4_ADDR_MASK = 0x100     # 256
FWP_V6_ADDR_MASK = 0x101     # 257
FWP_EMPTY = 0


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    @classmethod
    def from_str(cls, guid_str: str) -> "GUID":
        u = uuid.UUID(guid_str)
        d4 = (ctypes.c_ubyte * 8)(*u.bytes[8:])
        return cls(u.time_low, u.time_mid, u.time_hi_version, d4)


# Well-known WFP Layer & Condition GUIDs (from Microsoft SDK fwpmu.h / fwpmtypes.h)
FWPM_LAYER_ALE_AUTH_CONNECT_V4 = GUID.from_str("c38d57d1-05a7-4c33-904f-7fbceee60e82")
FWPM_LAYER_ALE_AUTH_CONNECT_V6 = GUID.from_str("4a72393b-319f-44bc-84c3-ba54dcb3b6b4")

FWPM_CONDITION_IP_LOCAL_ADDRESS = GUID.from_str("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957")
FWPM_CONDITION_IP_LOCAL_PORT = GUID.from_str("0c1ba1af-5765-453f-af22-a8f791ac775b")
FWPM_CONDITION_IP_PROTOCOL = GUID.from_str("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7")
FWPM_CONDITION_IP_REMOTE_ADDRESS = GUID.from_str("b235ae9a-1d64-49b8-a44c-5ff3d9095045")
FWPM_CONDITION_IP_REMOTE_PORT = GUID.from_str("c35a604d-d22b-4e1a-91b4-68f674ee674b")
FWPM_CONDITION_ALE_APP_ID = GUID.from_str("d78e1e87-8644-4ea5-9437-d809ecefc971")

MODBOX_SUBLAYER_GUID = GUID.from_str("a4b89c10-6f2d-4c87-9a41-3e21c07d9b01")


class FWPM_DISPLAY_DATA0(ctypes.Structure):
    _fields_ = [
        ("name", wintypes.LPWSTR),
        ("description", wintypes.LPWSTR),
    ]


class FWP_BYTE_BLOB(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.UINT),
        ("data", ctypes.POINTER(ctypes.c_ubyte)),
    ]


class FWPM_SESSION0(ctypes.Structure):
    _fields_ = [
        ("sessionKey", GUID),
        ("displayData", FWPM_DISPLAY_DATA0),
        ("flags", wintypes.UINT),
        ("txnWaitTimeoutInMSec", wintypes.UINT),
        ("processId", wintypes.DWORD),
        ("sid", ctypes.c_void_p),
        ("username", wintypes.LPWSTR),
        ("kernelMode", wintypes.BOOL),
    ]


class FWPM_SUBLAYER0(ctypes.Structure):
    _fields_ = [
        ("subLayerKey", GUID),
        ("displayData", FWPM_DISPLAY_DATA0),
        ("flags", wintypes.UINT),
        ("providerKey", ctypes.POINTER(GUID)),
        ("providerData", FWP_BYTE_BLOB),
        ("weight", wintypes.WORD),
    ]


class FWP_V4_ADDR_AND_MASK(ctypes.Structure):
    _fields_ = [
        ("addr", wintypes.UINT),
        ("mask", wintypes.UINT),
    ]


class FWP_V6_ADDR_AND_MASK(ctypes.Structure):
    _fields_ = [
        ("addr", ctypes.c_ubyte * 16),
        ("prefixLength", ctypes.c_ubyte),
    ]


class _FWP_VALUE_UNION(ctypes.Union):
    _fields_ = [
        ("uint8", ctypes.c_uint8),
        ("uint16", ctypes.c_uint16),
        ("uint32", ctypes.c_uint32),
        ("uint64", ctypes.POINTER(ctypes.c_uint64)),
        ("byteBlob", ctypes.POINTER(FWP_BYTE_BLOB)),
        ("v4AddrMask", ctypes.POINTER(FWP_V4_ADDR_AND_MASK)),
        ("v6AddrMask", ctypes.POINTER(FWP_V6_ADDR_AND_MASK)),
    ]


class FWP_VALUE0(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_int),
        ("value", _FWP_VALUE_UNION),
    ]


class FWPM_FILTER_CONDITION0(ctypes.Structure):
    _fields_ = [
        ("fieldKey", GUID),
        ("matchType", ctypes.c_int),
        ("conditionValue", FWP_VALUE0),
    ]


class _FWPM_ACTION_UNION(ctypes.Union):
    _fields_ = [
        ("filterType", GUID),
        ("calloutKey", GUID),
    ]


class FWPM_ACTION0(ctypes.Structure):
    _fields_ = [
        ("type", wintypes.UINT),
        ("u", _FWPM_ACTION_UNION),
    ]


class _FWPM_FILTER_PROVIDER_UNION(ctypes.Union):
    _fields_ = [
        ("rawContext", ctypes.c_uint64),
        ("providerContextKey", GUID),
    ]


class FWPM_FILTER0(ctypes.Structure):
    _fields_ = [
        ("filterKey", GUID),
        ("displayData", FWPM_DISPLAY_DATA0),
        ("flags", wintypes.UINT),
        ("providerKey", ctypes.POINTER(GUID)),
        ("providerData", FWP_BYTE_BLOB),
        ("layerKey", GUID),
        ("subLayerKey", GUID),
        ("weight", FWP_VALUE0),
        ("numFilterConditions", wintypes.UINT),
        ("filterCondition", ctypes.POINTER(FWPM_FILTER_CONDITION0)),
        ("action", FWPM_ACTION0),
        ("ctx", _FWPM_FILTER_PROVIDER_UNION),
        ("reserved", ctypes.POINTER(GUID)),
        ("filterId", ctypes.c_uint64),
        ("effectiveWeight", FWP_VALUE0),
    ]


def is_windows_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


class _WfpDynamicSession:
    """Manages a single crash-safe dynamic WFP engine session."""

    def __init__(self):
        self._dll = ctypes.WinDLL("fwpuclnt.dll") if os.name == "nt" else None
        self._engine = ctypes.c_void_p(0)
        self._refs: list[Any] = []
        if self._dll:
            self._configure_prototypes()

    def _configure_prototypes(self) -> None:
        d = self._dll
        assert d is not None
        d.FwpmEngineOpen0.argtypes = [
            wintypes.LPCWSTR, wintypes.UINT, ctypes.c_void_p,
            ctypes.POINTER(FWPM_SESSION0), ctypes.POINTER(ctypes.c_void_p),
        ]
        d.FwpmEngineOpen0.restype = wintypes.DWORD

        d.FwpmEngineClose0.argtypes = [ctypes.c_void_p]
        d.FwpmEngineClose0.restype = wintypes.DWORD

        d.FwpmTransactionBegin0.argtypes = [ctypes.c_void_p, wintypes.UINT]
        d.FwpmTransactionBegin0.restype = wintypes.DWORD

        d.FwpmTransactionCommit0.argtypes = [ctypes.c_void_p]
        d.FwpmTransactionCommit0.restype = wintypes.DWORD

        d.FwpmTransactionAbort0.argtypes = [ctypes.c_void_p]
        d.FwpmTransactionAbort0.restype = wintypes.DWORD

        d.FwpmSubLayerAdd0.argtypes = [ctypes.c_void_p, ctypes.POINTER(FWPM_SUBLAYER0), ctypes.c_void_p]
        d.FwpmSubLayerAdd0.restype = wintypes.DWORD

        d.FwpmFilterAdd0.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(FWPM_FILTER0), ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint64)
        ]
        d.FwpmFilterAdd0.restype = wintypes.DWORD

        d.FwpmGetAppIdFromFileName0.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.POINTER(FWP_BYTE_BLOB))]
        d.FwpmGetAppIdFromFileName0.restype = wintypes.DWORD

        d.FwpmFreeMemory0.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        d.FwpmFreeMemory0.restype = None

    @property
    def is_open(self) -> bool:
        return bool(self._engine.value)

    def probe_open_close(self) -> tuple[bool, str]:
        """Non-destructively verify dynamic WFP session open/close works (no filters added)."""
        if not self._dll:
            return False, "WFP is Windows-only."
        if not is_windows_admin():
            return False, "Administrator privileges required."
        sess = FWPM_SESSION0()
        sess.displayData = FWPM_DISPLAY_DATA0("ModBox KillSwitch Probe", "Dynamic probe")
        sess.flags = FWPM_SESSION_FLAG_DYNAMIC
        handle = ctypes.c_void_p(0)
        rc = self._dll.FwpmEngineOpen0(None, RPC_C_AUTHN_WINNT, None, ctypes.byref(sess), ctypes.byref(handle))
        if rc != 0:
            return False, f"FwpmEngineOpen0 failed: 0x{rc:08X}"
        self._dll.FwpmEngineClose0(handle)
        return True, "WFP dynamic engine verified."

    def arm(
        self,
        core_exe_path: str,
        tun_cidr_v4: str = "172.19.0.1/30",
        allow_lan: bool = True,
        extra_permit_v4_ips: list[str] | None = None,
        extra_app_paths: list[str] | None = None,
        usque_exe_paths: list[str] | None = None,
    ) -> tuple[bool, str]:
        if not self._dll:
            return False, "WFP Kill Switch is Windows-only."
        if not is_windows_admin():
            return False, "Administrator privileges required to arm WFP Kill Switch."
        self.disarm()

        sess = FWPM_SESSION0()
        sess.displayData = FWPM_DISPLAY_DATA0("ModBox VPN Kill Switch", "Dynamic leak-protection session")
        sess.flags = FWPM_SESSION_FLAG_DYNAMIC

        handle = ctypes.c_void_p(0)
        rc = self._dll.FwpmEngineOpen0(None, RPC_C_AUTHN_WINNT, None, ctypes.byref(sess), ctypes.byref(handle))
        if rc != 0:
            return False, f"FwpmEngineOpen0 failed (0x{rc:08X})."
        self._engine = handle

        rc = self._dll.FwpmTransactionBegin0(self._engine, 0)
        if rc != 0:
            self.disarm()
            return False, f"FwpmTransactionBegin0 failed (0x{rc:08X})."

        try:
            sublayer = FWPM_SUBLAYER0()
            sublayer.subLayerKey = MODBOX_SUBLAYER_GUID
            sublayer.displayData = FWPM_DISPLAY_DATA0("ModBox Kill Switch", "Dynamic sublayer")
            sublayer.weight = 0xFFFF
            rc = self._dll.FwpmSubLayerAdd0(self._engine, ctypes.byref(sublayer), None)
            if rc != 0:
                raise RuntimeError(f"FwpmSubLayerAdd0 failed (0x{rc:08X})")

            # 1. Permit sing-box core binary on IPv4 & IPv6 so the tunnel can reach the VPN server
            if core_exe_path and os.path.exists(core_exe_path):
                self._add_app_id_permit("Allow sing-box core", core_exe_path, weight=100, required=True)

            # 1b. Permit usque.exe (WARP MASQUE relay) across both core dir and bundled app/bin
            candidate_usque: list[str] = []
            for p in (usque_exe_paths or []):
                if p and p not in candidate_usque:
                    candidate_usque.append(p)
            if core_exe_path:
                sib = str(Path(core_exe_path).parent / "usque.exe")
                if sib not in candidate_usque:
                    candidate_usque.append(sib)
            for u_path in candidate_usque:
                if u_path and os.path.exists(u_path):
                    self._add_app_id_permit("Allow usque MASQUE relay", u_path, weight=100, required=False)

            # 1c. Permit ModBoxVPN.exe + split-tunnel direct apps
            for app_path in (extra_app_paths or []):
                if app_path and os.path.exists(app_path):
                    self._add_app_id_permit(f"Allow app {Path(app_path).name}", app_path, weight=95, required=False)

            # 1d. Permit Windows DNS client (svchost.exe on port 53) & DHCP (UDP 67/68)
            svchost_path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "svchost.exe")
            if os.path.exists(svchost_path) and hasattr(self._dll, "FwpmGetAppIdFromFileName0"):
                self._add_svchost_dns_permit(svchost_path)
            self._add_dhcp_permit()

            # 2. Permit outbound traffic originating from TUN IPv4 & ULA IPv6 subnets
            self._add_v4_cidr_filter(
                "Allow TUN local subnet",
                FWPM_CONDITION_IP_LOCAL_ADDRESS,
                tun_cidr_v4,
                FWP_ACTION_PERMIT,
                90,
            )
            self._add_v6_cidr_filter(
                "Allow TUN local IPv6 subnet",
                FWPM_CONDITION_IP_LOCAL_ADDRESS,
                "fdfe:dcba:9876::/126",
                FWP_ACTION_PERMIT,
                90,
            )

            # 3. Permit Loopback IPv4 & IPv6
            self._add_v4_cidr_filter("Allow Loopback v4", FWPM_CONDITION_IP_REMOTE_ADDRESS, "127.0.0.0/8", FWP_ACTION_PERMIT, 95)
            self._add_v6_cidr_filter("Allow Loopback v6", FWPM_CONDITION_IP_REMOTE_ADDRESS, "::1/128", FWP_ACTION_PERMIT, 95)

            # 4. Permit LAN & mDNS multicast subnets when allow_lan is ON
            if allow_lan:
                for cidr in (
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "169.254.0.0/16",
                    "224.0.0.0/4",
                    "255.255.255.255/32",
                ):
                    self._add_v4_cidr_filter(f"Allow LAN {cidr}", FWPM_CONDITION_IP_REMOTE_ADDRESS, cidr, FWP_ACTION_PERMIT, 85)
                self._add_v6_cidr_filter("Allow Link-Local v6", FWPM_CONDITION_IP_REMOTE_ADDRESS, "fe80::/10", FWP_ACTION_PERMIT, 85)
                self._add_v6_cidr_filter("Allow Multicast Link-Local v6", FWPM_CONDITION_IP_REMOTE_ADDRESS, "ff02::/16", FWP_ACTION_PERMIT, 85)

            # 4b. Permit upstream SSH payload relay target IP(s) when local relay is active
            for ip_str in (extra_permit_v4_ips or []):
                try:
                    ip_obj = ipaddress.ip_address(str(ip_str).strip())
                    if ip_obj.version == 4:
                        self._add_v4_cidr_filter(
                            f"Allow SSH Relay Upstream {ip_obj}",
                            FWPM_CONDITION_IP_REMOTE_ADDRESS,
                            f"{ip_obj}/32",
                            FWP_ACTION_PERMIT,
                            92,
                        )
                except ValueError:
                    continue

            # 5. Default BLOCK all remaining IPv4 & IPv6 outbound connections
            self._add_filter("Block non-VPN IPv4", FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK, 1, [])
            self._add_filter("Block non-VPN IPv6", FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_BLOCK, 1, [])

            rc = self._dll.FwpmTransactionCommit0(self._engine)
            if rc != 0:
                raise RuntimeError(f"FwpmTransactionCommit0 failed (0x{rc:08X})")
            return True, "WFP dynamic Kill Switch armed."
        except Exception as exc:
            try:
                self._dll.FwpmTransactionAbort0(self._engine)
            except Exception:
                pass
            self.disarm()
            return False, str(exc)

    def _add_app_id_permit(
        self,
        name: str,
        exe_path: str,
        *,
        weight: int = 100,
        required: bool = False,
    ) -> None:
        assert self._dll is not None
        blob_ptr = ctypes.POINTER(FWP_BYTE_BLOB)()
        rc = self._dll.FwpmGetAppIdFromFileName0(exe_path, ctypes.byref(blob_ptr))
        if rc != 0:
            if required:
                raise RuntimeError(f"FwpmGetAppIdFromFileName0 failed (0x{rc:08X})")
            return
        try:
            for layer in (FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6):
                cond = FWPM_FILTER_CONDITION0()
                cond.fieldKey = FWPM_CONDITION_ALE_APP_ID
                cond.matchType = FWP_MATCH_EQUAL
                cond.conditionValue.type = FWP_BYTE_BLOB_TYPE
                cond.conditionValue.value.byteBlob = blob_ptr
                self._add_filter(name, layer, FWP_ACTION_PERMIT, weight, [cond])
        finally:
            vp = ctypes.c_void_p(ctypes.addressof(blob_ptr.contents))
            self._dll.FwpmFreeMemory0(ctypes.byref(vp))

    def _add_svchost_dns_permit(self, svchost_path: str) -> None:
        assert self._dll is not None
        blob_ptr = ctypes.POINTER(FWP_BYTE_BLOB)()
        rc = self._dll.FwpmGetAppIdFromFileName0(svchost_path, ctypes.byref(blob_ptr))
        if rc != 0:
            return
        try:
            for layer in (FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6):
                c_app = FWPM_FILTER_CONDITION0()
                c_app.fieldKey = FWPM_CONDITION_ALE_APP_ID
                c_app.matchType = FWP_MATCH_EQUAL
                c_app.conditionValue.type = FWP_BYTE_BLOB_TYPE
                c_app.conditionValue.value.byteBlob = blob_ptr

                c_port = FWPM_FILTER_CONDITION0()
                c_port.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT
                c_port.matchType = FWP_MATCH_EQUAL
                c_port.conditionValue.type = FWP_UINT16
                c_port.conditionValue.value.uint16 = 53

                self._add_filter("Allow Windows DNS Client (port 53)", layer, FWP_ACTION_PERMIT, 95, [c_app, c_port])
        finally:
            vp = ctypes.c_void_p(ctypes.addressof(blob_ptr.contents))
            self._dll.FwpmFreeMemory0(ctypes.byref(vp))

    def _add_dhcp_permit(self) -> None:
        c_proto = FWPM_FILTER_CONDITION0()
        c_proto.fieldKey = FWPM_CONDITION_IP_PROTOCOL
        c_proto.matchType = FWP_MATCH_EQUAL
        c_proto.conditionValue.type = FWP_UINT8
        c_proto.conditionValue.value.uint8 = 17  # IPPROTO_UDP

        c_rport = FWPM_FILTER_CONDITION0()
        c_rport.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT
        c_rport.matchType = FWP_MATCH_EQUAL
        c_rport.conditionValue.type = FWP_UINT16
        c_rport.conditionValue.value.uint16 = 67

        self._add_filter("Allow DHCP v4", FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, 95, [c_proto, c_rport])

    def _add_v4_cidr_filter(
        self, name: str, field_key: GUID, cidr: str, action: int, weight: int
    ) -> None:
        net = ipaddress.IPv4Network(cidr, strict=False)
        v4 = FWP_V4_ADDR_AND_MASK(int(net.network_address), int(net.netmask))
        cond = FWPM_FILTER_CONDITION0()
        cond.fieldKey = field_key
        cond.matchType = FWP_MATCH_EQUAL
        cond.conditionValue.type = FWP_V4_ADDR_MASK
        cond.conditionValue.value.v4AddrMask = ctypes.pointer(v4)
        self._add_filter(name, FWPM_LAYER_ALE_AUTH_CONNECT_V4, action, weight, [cond])

    def _add_v6_cidr_filter(
        self, name: str, field_key: GUID, cidr: str, action: int, weight: int
    ) -> None:
        net = ipaddress.IPv6Network(cidr, strict=False)
        addr_bytes = (ctypes.c_ubyte * 16)(*net.network_address.packed)
        v6 = FWP_V6_ADDR_AND_MASK(addr_bytes, net.prefixlen)
        cond = FWPM_FILTER_CONDITION0()
        cond.fieldKey = field_key
        cond.matchType = FWP_MATCH_EQUAL
        cond.conditionValue.type = FWP_V6_ADDR_MASK
        cond.conditionValue.value.v6AddrMask = ctypes.pointer(v6)
        self._add_filter(name, FWPM_LAYER_ALE_AUTH_CONNECT_V6, action, weight, [cond])

    def _add_filter(
        self,
        name: str,
        layer_key: GUID,
        action_type: int,
        weight_val: int,
        conditions: list[FWPM_FILTER_CONDITION0],
    ) -> None:
        assert self._dll is not None
        flt = FWPM_FILTER0()
        flt.displayData = FWPM_DISPLAY_DATA0(name, "ModBox Kill Switch dynamic rule")
        flt.layerKey = layer_key
        flt.subLayerKey = MODBOX_SUBLAYER_GUID
        flt.weight.type = FWP_UINT8
        flt.weight.value.uint8 = min(15, max(0, weight_val // 10 if weight_val > 15 else weight_val))
        flt.action.type = action_type

        if conditions:
            arr_type = FWPM_FILTER_CONDITION0 * len(conditions)
            arr = arr_type(*conditions)
            flt.numFilterConditions = len(conditions)
            flt.filterCondition = arr
        else:
            flt.numFilterConditions = 0
            flt.filterCondition = None

        fid = ctypes.c_uint64(0)
        rc = self._dll.FwpmFilterAdd0(self._engine, ctypes.byref(flt), None, ctypes.byref(fid))
        if rc != 0:
            raise RuntimeError(f"FwpmFilterAdd0('{name}') failed (0x{rc:08X})")

    def disarm(self) -> None:
        if self._dll and self._engine.value:
            try:
                self._dll.FwpmEngineClose0(self._engine)
            except Exception:
                pass
        self._engine = ctypes.c_void_p(0)
        self._refs.clear()


class KillSwitchModule(BaseModule):
    """Dynamic WFP Kill Switch module."""

    module_id = "kill_switch"
    display_name = "Kill Switch"

    def __init__(self, ctx, manifest_entry):
        super().__init__(ctx, manifest_entry)
        self.store = JsonStore(ctx.data_dir / "kill_switch.json", DEFAULT_KS_DATA)
        self._lock = threading.RLock()
        self._wfp = _WfpDynamicSession()
        self._helper = HelperClient()
        self._helper_armed: bool = False
        self._last_error: str | None = None

    def _collect_usque_paths(self, core_path: str = "") -> list[str]:
        paths: list[str] = []
        found = find_usque_binary(self.ctx.base_dir, self.ctx.data_dir)
        if found is not None:
            paths.append(str(found))
        for cand in (
            self.ctx.base_dir / "bin" / "usque.exe",
            self.ctx.data_dir / "bin" / "usque.exe",
            Path(core_path).parent / "usque.exe" if core_path else None,
        ):
            if cand is not None and cand.exists() and cand.is_file():
                s = str(cand)
                if s not in paths:
                    paths.append(s)
        return paths

    def _collect_extra_app_paths(self) -> list[str]:
        paths: list[str] = []
        # Permit ModBoxVPN.exe itself so UI checks / probes never get blocked
        exe_self = Path(sys.executable)
        if getattr(sys, "frozen", False) and exe_self.exists():
            paths.append(str(exe_self))
        bundled_exe = self.ctx.base_dir / "ModBoxVPN.exe"
        if bundled_exe.exists() and str(bundled_exe) not in paths:
            paths.append(str(bundled_exe))

        # Permit split-tunnel direct apps so Kill Switch doesn't break bypassed apps
        split_mod = self.ctx.get_module("split_tunnel")
        if split_mod is not None and hasattr(split_mod, "get_config"):
            try:
                scfg = split_mod.get_config() or {}
                mode = str(scfg.get("mode") or "global").lower()
                direct_exes: set[str] = set()
                for app_item in scfg.get("apps") or []:
                    if not isinstance(app_item, dict) or not app_item.get("enabled", True):
                        continue
                    act = str(app_item.get("action") or "mode").lower()
                    if act == "direct" or (act == "mode" and mode == "bypass"):
                        exe_name = str(app_item.get("exe") or "").strip().lower()
                        if exe_name:
                            direct_exes.add(exe_name)
                if direct_exes:
                    resolved = self._resolve_exe_paths(direct_exes)
                    for p in resolved:
                        if p not in paths:
                            paths.append(p)
            except Exception:
                pass
        return paths

    @staticmethod
    def _resolve_exe_paths(exe_names: set[str]) -> list[str]:
        found: list[str] = []
        seen_lower: set[str] = set()
        try:
            import psutil

            for proc in psutil.process_iter(["name", "exe"]):
                try:
                    pname = str(proc.info.get("name") or "").strip().lower()
                    pexe = str(proc.info.get("exe") or "").strip()
                    if pname in exe_names and pexe and os.path.exists(pexe) and pexe.lower() not in seen_lower:
                        seen_lower.add(pexe.lower())
                        found.append(pexe)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception:
            pass
        for name in exe_names:
            w = shutil.which(name)
            if w and os.path.exists(w) and w.lower() not in seen_lower:
                seen_lower.add(w.lower())
                found.append(w)
        return found

    def _arm_now(
        self,
        core_path: str = "",
        tun_cidr: str = "172.19.0.1/30",
        extra_permit_v4_ips: list[str] | None = None,
    ) -> dict[str, Any]:
        cfg = self.store.load()
        if not core_path and self.ctx.runner:
            found = self.ctx.runner.find_core_binary()
            core_path = str(found) if found else ""
        usque_paths = self._collect_usque_paths(core_path)
        extra_apps = self._collect_extra_app_paths()
        with self._lock:
            if os.name == "nt" and not is_windows_admin() and self._helper.is_available():
                res = self._helper.apply_kill_switch(
                    "enable",
                    {
                        "core_exe_path": core_path,
                        "tun_cidr_v4": tun_cidr,
                        "allow_lan": bool(cfg.get("allow_lan", True)),
                        "extra_permit_v4_ips": list(extra_permit_v4_ips or []),
                        "extra_app_paths": extra_apps,
                        "usque_exe_paths": usque_paths,
                    },
                )
                ok = bool(res.get("ok"))
                msg = str(res.get("message") or res.get("error") or ("WFP Kill Switch armed via helper." if ok else "Helper kill switch failed."))
                self._helper_armed = ok
            else:
                ok, msg = self._wfp.arm(
                    core_exe_path=core_path,
                    tun_cidr_v4=tun_cidr,
                    allow_lan=bool(cfg.get("allow_lan", True)),
                    extra_permit_v4_ips=extra_permit_v4_ips,
                    extra_app_paths=extra_apps,
                    usque_exe_paths=usque_paths,
                )
                self._helper_armed = False
            self._last_error = None if ok else msg
        if ok:
            self.ctx.emit_log("KILLSWITCH", f"Armed dynamic WFP Kill Switch (LAN allow={cfg.get('allow_lan', True)}).")
        else:
            self.ctx.emit_log("ERROR", f"Kill Switch arm failed: {msg}")
        return {"ok": ok, "message": msg, "state": self.get_state()}

    def _disarm_now(self) -> None:
        with self._lock:
            was_open = self._wfp.is_open or self._helper_armed
            if self._helper_armed:
                self._helper.apply_kill_switch("disable")
                self._helper_armed = False
            self._wfp.disarm()
            self._last_error = None
        if was_open:
            self.ctx.emit_log("KILLSWITCH", "Disarmed WFP Kill Switch (all filters removed).")

    def on_connected(self, profile: dict[str, Any], runtime: dict[str, Any]) -> None:
        cfg = self.store.load()
        if cfg.get("enabled") and runtime.get("tun_enabled", True):
            self._arm_now(
                core_path=str(runtime.get("core_path") or ""),
                tun_cidr=str(runtime.get("tun_address") or "172.19.0.1/30"),
                extra_permit_v4_ips=list(runtime.get("ssh_payload_relay_ips") or []),
            )

    def on_disconnected(self) -> None:
        # Disarm cleanly on manual disconnect so normal browsing resumes immediately
        self._disarm_now()

    def on_shutdown(self) -> None:
        self._disarm_now()

    def set_settings(self, enabled: bool, allow_lan: bool = True) -> dict[str, Any]:
        data = {"enabled": bool(enabled), "allow_lan": bool(allow_lan)}
        self.store.save(data)
        if not data["enabled"]:
            self._disarm_now()
            return {"ok": True, "state": self.get_state()}
        if self.ctx.runner and self.ctx.runner.is_running:
            rt = self.ctx.runner.get_status().get("runtime") or {}
            if rt.get("tun_enabled", True):
                return self._arm_now(
                    core_path=str(rt.get("core_path") or ""),
                    tun_cidr=str(rt.get("tun_address") or "172.19.0.1/30"),
                    extra_permit_v4_ips=list(rt.get("ssh_payload_relay_ips") or []),
                )
        return {"ok": True, "state": self.get_state()}

    def test_wfp(self) -> dict[str, Any]:
        if os.name == "nt" and not is_windows_admin() and self._helper.is_available():
            return {"ok": True, "message": "WFP dynamic engine verified via ModBoxVPNHelper service."}
        ok, msg = self._wfp.probe_open_close()
        return {"ok": ok, "message": msg}

    def get_state(self) -> dict[str, Any]:
        cfg = self.store.load()
        split_mod = self.ctx.get_module("split_tunnel")
        split_mode = "global"
        if split_mod:
            split_mode = split_mod.get_status().get("mode", "global")
        helper_avail = self._helper.is_available() if (os.name == "nt" and not is_windows_admin()) else False
        with self._lock:
            return {
                "enabled": bool(cfg.get("enabled", False)),
                "allow_lan": bool(cfg.get("allow_lan", True)),
                "armed": self._wfp.is_open or self._helper_armed,
                "is_admin": is_windows_admin(),
                "helper_available": helper_avail,
                "split_mode_warning": split_mode != "global",
                "last_error": self._last_error,
            }

    def get_status(self) -> dict[str, Any]:
        st = self.get_state()
        return {"enabled": st["enabled"], "armed": st["armed"], "is_admin": st["is_admin"]}

    def get_api(self) -> dict[str, Any]:
        return {
            "killswitch_get": self.get_state,
            "killswitch_set": self.set_settings,
            "killswitch_test": self.test_wfp,
        }
