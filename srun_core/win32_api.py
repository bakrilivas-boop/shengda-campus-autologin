# -*- coding: utf-8 -*-
"""Win32 系统原生接口：DPAPI、互斥锁、精确物理网卡发现、零发包 TCP 统计与工作集整理。"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import json
import os
from pathlib import Path
import socket
import struct
import time

from .constants import (
    APP_VERSION,
    AUTH_MUTEX_NAME,
    BASE_DIR,
    INSTALL_ID,
    LEGACY_MUTEX_NAME,
    LOCK_PATH,
    MUTEX_NAME,
    READY_EVENT_NAME,
    STOP_EVENT_NAME,
)

# 虚拟网卡关键字黑名单（防止 Sangfor/Clash/VMware/Hyper-V/WSL 等虚拟适配器的私网 IP 误入候选）
_VIRTUAL_ADAPTER_KEYWORDS = (
    "virtual",
    "vnic",
    "sangfor",
    "vmware",
    "hyper-v",
    "vethernet",
    "wsl",
    "docker",
    "tap-",
    "tun",
    "wintun",
    "wireguard",
    "zerotier",
    "tailscale",
    "clash",
    "mihomo",
    "sing-box",
    "loopback",
    "pseudo",
    "npcap",
    "wi-fi direct",
    "teredo",
    "isatap",
)

_PHYS_IPV4_CACHE: dict[str, str | None] = {"value": None, "populated": False}
_BEST_IF_CACHE: dict[str, int] = {}


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


class _DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS(ctypes.Structure):
    _fields_ = [
        ("Callback", ctypes.c_void_p),
        ("Context", ctypes.c_void_p),
    ]


class _MIB_TCPSTATS(ctypes.Structure):
    _fields_ = [
        ("dwRtoAlgorithm", ctypes.wintypes.DWORD),
        ("dwRtoMin", ctypes.wintypes.DWORD),
        ("dwRtoMax", ctypes.wintypes.DWORD),
        ("dwMaxConn", ctypes.wintypes.DWORD),
        ("dwActiveOpens", ctypes.wintypes.DWORD),
        ("dwPassiveOpens", ctypes.wintypes.DWORD),
        ("dwAttemptFails", ctypes.wintypes.DWORD),
        ("dwEstabResets", ctypes.wintypes.DWORD),
        ("dwCurrEstab", ctypes.wintypes.DWORD),
        ("dwInSegs", ctypes.wintypes.DWORD),
        ("dwOutSegs", ctypes.wintypes.DWORD),
        ("dwRetransSegs", ctypes.wintypes.DWORD),
        ("dwInErrs", ctypes.wintypes.DWORD),
        ("dwOutRsts", ctypes.wintypes.DWORD),
        ("dwNumConns", ctypes.wintypes.DWORD),
    ]


class _SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [("lpSockaddr", ctypes.c_void_p), ("iSockaddrLength", ctypes.c_int)]


class _IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
    pass


_IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
    ("Length", ctypes.wintypes.ULONG),
    ("Flags", ctypes.wintypes.DWORD),
    ("Next", ctypes.POINTER(_IP_ADAPTER_UNICAST_ADDRESS)),
    ("Address", _SOCKET_ADDRESS),
]


class _IP_ADAPTER_ADDRESSES_LH(ctypes.Structure):
    pass


_IP_ADAPTER_ADDRESSES_LH._fields_ = [
    ("Length", ctypes.wintypes.ULONG),
    ("IfIndex", ctypes.wintypes.DWORD),
    ("Next", ctypes.POINTER(_IP_ADAPTER_ADDRESSES_LH)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.POINTER(_IP_ADAPTER_UNICAST_ADDRESS)),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.c_void_p),
    ("DnsSuffix", ctypes.wintypes.LPCWSTR),
    ("Description", ctypes.wintypes.LPCWSTR),
    ("FriendlyName", ctypes.wintypes.LPCWSTR),
    ("PhysicalAddress", ctypes.c_ubyte * 8),
    ("PhysicalAddressLength", ctypes.wintypes.DWORD),
    ("Flags", ctypes.wintypes.DWORD),
    ("Mtu", ctypes.wintypes.DWORD),
    ("IfType", ctypes.wintypes.DWORD),
    ("OperStatus", ctypes.wintypes.DWORD),
]


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.wintypes.DWORD),
        ("Data2", ctypes.wintypes.WORD),
        ("Data3", ctypes.wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


if os.name == "nt":
    _crypt32 = ctypes.windll.crypt32
    _kernel32 = ctypes.windll.kernel32
    _iphlpapi = ctypes.windll.iphlpapi
    _powrprof = ctypes.windll.powrprof
    _psapi = ctypes.windll.psapi
    _ole32 = ctypes.windll.ole32

    _POWER_CB_TYPE = ctypes.WINFUNCTYPE(
        ctypes.wintypes.ULONG,
        ctypes.c_void_p,
        ctypes.wintypes.ULONG,
        ctypes.c_void_p,
    )
    _NET_CB_TYPE = ctypes.WINFUNCTYPE(
        None, ctypes.c_void_p, ctypes.c_void_p, ctypes.wintypes.DWORD
    )

    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.wintypes.LPCWSTR,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = ctypes.wintypes.BOOL

    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(ctypes.wintypes.LPWSTR),
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = ctypes.wintypes.BOOL

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p

    _kernel32.GetCurrentProcess.argtypes = []
    _kernel32.GetCurrentProcess.restype = ctypes.wintypes.HANDLE

    _kernel32.CreateMutexW.argtypes = [
        ctypes.c_void_p,
        ctypes.wintypes.BOOL,
        ctypes.wintypes.LPCWSTR,
    ]
    _kernel32.CreateMutexW.restype = ctypes.wintypes.HANDLE

    _kernel32.OpenMutexW.argtypes = [
        ctypes.wintypes.DWORD,
        ctypes.wintypes.BOOL,
        ctypes.wintypes.LPCWSTR,
    ]
    _kernel32.OpenMutexW.restype = ctypes.wintypes.HANDLE

    _kernel32.ReleaseMutex.argtypes = [ctypes.wintypes.HANDLE]
    _kernel32.ReleaseMutex.restype = ctypes.wintypes.BOOL

    _kernel32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
    _kernel32.CloseHandle.restype = ctypes.wintypes.BOOL

    _kernel32.GetLastError.argtypes = []
    _kernel32.GetLastError.restype = ctypes.wintypes.DWORD

    _kernel32.CreateEventW.argtypes = [
        ctypes.c_void_p,
        ctypes.wintypes.BOOL,
        ctypes.wintypes.BOOL,
        ctypes.wintypes.LPCWSTR,
    ]
    _kernel32.CreateEventW.restype = ctypes.wintypes.HANDLE

    _kernel32.OpenEventW.argtypes = [
        ctypes.wintypes.DWORD,
        ctypes.wintypes.BOOL,
        ctypes.wintypes.LPCWSTR,
    ]
    _kernel32.OpenEventW.restype = ctypes.wintypes.HANDLE

    _kernel32.SetEvent.argtypes = [ctypes.wintypes.HANDLE]
    _kernel32.SetEvent.restype = ctypes.wintypes.BOOL

    _kernel32.ResetEvent.argtypes = [ctypes.wintypes.HANDLE]
    _kernel32.ResetEvent.restype = ctypes.wintypes.BOOL

    _kernel32.WaitForSingleObject.argtypes = [
        ctypes.wintypes.HANDLE,
        ctypes.wintypes.DWORD,
    ]
    _kernel32.WaitForSingleObject.restype = ctypes.wintypes.DWORD

    _kernel32.WaitForMultipleObjects.argtypes = [
        ctypes.wintypes.DWORD,
        ctypes.POINTER(ctypes.wintypes.HANDLE),
        ctypes.wintypes.BOOL,
        ctypes.wintypes.DWORD,
    ]
    _kernel32.WaitForMultipleObjects.restype = ctypes.wintypes.DWORD

    _kernel32.FindFirstChangeNotificationW.argtypes = [
        ctypes.wintypes.LPCWSTR,
        ctypes.wintypes.BOOL,
        ctypes.wintypes.DWORD,
    ]
    _kernel32.FindFirstChangeNotificationW.restype = ctypes.wintypes.HANDLE

    _kernel32.FindNextChangeNotification.argtypes = [ctypes.wintypes.HANDLE]
    _kernel32.FindNextChangeNotification.restype = ctypes.wintypes.BOOL

    _kernel32.FindCloseChangeNotification.argtypes = [ctypes.wintypes.HANDLE]
    _kernel32.FindCloseChangeNotification.restype = ctypes.wintypes.BOOL

    _iphlpapi.NotifyIpInterfaceChange.argtypes = [
        ctypes.wintypes.USHORT,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.wintypes.BOOLEAN,
        ctypes.POINTER(ctypes.wintypes.HANDLE),
    ]
    _iphlpapi.NotifyIpInterfaceChange.restype = ctypes.wintypes.DWORD

    _iphlpapi.NotifyRouteChange2.argtypes = [
        ctypes.wintypes.USHORT,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.wintypes.BOOLEAN,
        ctypes.POINTER(ctypes.wintypes.HANDLE),
    ]
    _iphlpapi.NotifyRouteChange2.restype = ctypes.wintypes.DWORD

    _iphlpapi.CancelMibChangeNotify2.argtypes = [ctypes.wintypes.HANDLE]
    _iphlpapi.CancelMibChangeNotify2.restype = ctypes.wintypes.DWORD

    _iphlpapi.GetBestInterface.argtypes = [
        ctypes.wintypes.DWORD,
        ctypes.POINTER(ctypes.wintypes.DWORD),
    ]
    _iphlpapi.GetBestInterface.restype = ctypes.wintypes.DWORD

    _iphlpapi.GetAdaptersAddresses.argtypes = [
        ctypes.wintypes.ULONG,
        ctypes.wintypes.ULONG,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.wintypes.ULONG),
    ]
    _iphlpapi.GetAdaptersAddresses.restype = ctypes.wintypes.ULONG

    _iphlpapi.GetTcpStatistics.argtypes = [ctypes.POINTER(_MIB_TCPSTATS)]
    _iphlpapi.GetTcpStatistics.restype = ctypes.wintypes.DWORD

    _powrprof.PowerRegisterSuspendResumeNotification.argtypes = [
        ctypes.wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.wintypes.HANDLE),
    ]
    _powrprof.PowerRegisterSuspendResumeNotification.restype = ctypes.wintypes.DWORD

    _powrprof.PowerUnregisterSuspendResumeNotification.argtypes = [
        ctypes.wintypes.HANDLE
    ]
    _powrprof.PowerUnregisterSuspendResumeNotification.restype = ctypes.wintypes.DWORD

    _psapi.EmptyWorkingSet.argtypes = [ctypes.wintypes.HANDLE]
    _psapi.EmptyWorkingSet.restype = ctypes.wintypes.BOOL

    _ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, ctypes.wintypes.DWORD]
    _ole32.CoInitializeEx.restype = ctypes.c_long
    _ole32.CoUninitialize.argtypes = []
    _ole32.CoUninitialize.restype = None
    _ole32.CoCreateInstance.argtypes = [
        ctypes.POINTER(_GUID),
        ctypes.c_void_p,
        ctypes.wintypes.DWORD,
        ctypes.POINTER(_GUID),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _ole32.CoCreateInstance.restype = ctypes.c_long


def _build_optional_blob(raw: bytes | None) -> tuple[_DATA_BLOB | None, object]:
    if not raw:
        return None, None
    buf = ctypes.create_string_buffer(raw, len(raw))
    blob = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    return blob, buf


def dpapi_encrypt(plaintext: str, entropy: bytes | None = None) -> str:
    """使用当前 Windows 用户的 DPAPI 加密字符串并返回 Base64（可选绑定额外 entropy）。"""
    if os.name != "nt":
        raise RuntimeError("DPAPI 仅支持 Windows 系统")
    raw = plaintext.encode("utf-8")
    buf = ctypes.create_string_buffer(raw, len(raw))
    blob_in = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    entropy_blob, _ebuf = _build_optional_blob(entropy)
    entropy_ptr = ctypes.byref(entropy_blob) if entropy_blob is not None else None
    blob_out = _DATA_BLOB()
    ok = _crypt32.CryptProtectData(
        ctypes.byref(blob_in), "ShengdaSrun", entropy_ptr, None, None, 0x1, ctypes.byref(blob_out)
    )
    if not ok:
        raise ctypes.WinError()
    try:
        encrypted = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        return base64.b64encode(encrypted).decode("ascii")
    finally:
        _kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


def dpapi_decrypt(encoded: str, entropy: bytes | None = None) -> str:
    """解密由 dpapi_encrypt 生成的 Base64 字符串。"""
    if os.name != "nt":
        raise RuntimeError("DPAPI 仅支持 Windows 系统")
    raw = base64.b64decode(encoded.encode("ascii"))
    buf = ctypes.create_string_buffer(raw, len(raw))
    blob_in = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    entropy_blob, _ebuf = _build_optional_blob(entropy)
    entropy_ptr = ctypes.byref(entropy_blob) if entropy_blob is not None else None
    blob_out = _DATA_BLOB()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, entropy_ptr, None, None, 0x1, ctypes.byref(blob_out)
    )
    if not ok:
        raise ctypes.WinError()
    try:
        decrypted = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        return decrypted.decode("utf-8")
    finally:
        _kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


def is_daemon_running(mutex_name: str = MUTEX_NAME) -> bool:
    """检查后台保活进程互斥量是否存在。"""
    if os.name != "nt":
        return False
    handle = _kernel32.OpenMutexW(0x00100000, False, mutex_name)
    if handle:
        _kernel32.CloseHandle(handle)
        return True
    return False


def has_legacy_daemon_running() -> bool:
    """只读检查是否存在使用旧版固定互斥量的守护进程（v1.0.0 / v1.0.1）。"""
    return is_daemon_running(LEGACY_MUTEX_NAME)


def is_daemon_ready(ready_event_name: str = READY_EVENT_NAME) -> bool:
    """检查后台保活进程是否已完成配置加载与事件总线初始化。"""
    if os.name != "nt":
        return False
    handle = _kernel32.OpenEventW(0x00100000, False, ready_event_name)
    if not handle:
        return False
    try:
        return _kernel32.WaitForSingleObject(handle, 0) == 0
    finally:
        _kernel32.CloseHandle(handle)


def acquire_daemon_mutex(mutex_name: str = MUTEX_NAME):
    """获取单实例命名互斥量，若已存在返回 None，否则返回句柄。"""
    if os.name != "nt":
        return object()
    handle = _kernel32.CreateMutexW(None, False, mutex_name)
    if not handle:
        raise ctypes.WinError()
    if _kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
        _kernel32.CloseHandle(handle)
        return None
    return handle


def release_daemon_mutex(handle) -> None:
    if os.name == "nt" and handle:
        _kernel32.CloseHandle(handle)


class _AuthOpLock:
    """跨进程认证互斥锁，避免向导与后台或并发命令行同时提交登录/清理/下线。"""

    def __init__(self, mutex_name: str | None = AUTH_MUTEX_NAME, timeout_ms: int = 8000) -> None:
        self.mutex_name = mutex_name
        self.timeout_ms = int(timeout_ms)
        self._handle = None
        self.acquired = False

    def __enter__(self) -> "_AuthOpLock":
        if os.name != "nt" or not self.mutex_name:
            self.acquired = True
            return self
        h = _kernel32.CreateMutexW(None, False, self.mutex_name)
        if not h:
            return self
        self._handle = h
        rc = _kernel32.WaitForSingleObject(h, self.timeout_ms)
        if rc in (0, 0x80):  # WAIT_OBJECT_0 or WAIT_ABANDONED
            self.acquired = True
        return self

    def __exit__(self, *args) -> None:
        if os.name == "nt" and self._handle:
            if self.acquired:
                try:
                    _kernel32.ReleaseMutex(self._handle)
                except Exception:
                    pass
            try:
                _kernel32.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None


def signal_daemon_stop(stop_event_name: str = STOP_EVENT_NAME) -> bool:
    """向正在运行的守护进程发送命名停止事件。"""
    if os.name != "nt":
        return False
    handle = _kernel32.OpenEventW(0x0002, False, stop_event_name)
    if not handle:
        return False
    try:
        return bool(_kernel32.SetEvent(handle))
    finally:
        _kernel32.CloseHandle(handle)


def get_startup_lnk_path(install_id: str = INSTALL_ID) -> Path:
    lnk_name = f"升达校园网自动认证_{install_id[:6]}.lnk"
    appdata = os.environ.get("APPDATA", "")
    if not appdata:
        return (
            Path.home()
            / "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup"
            / lnk_name
        )
    return (
        Path(appdata)
        / "Microsoft"
        / "Windows"
        / "Start Menu"
        / "Programs"
        / "Startup"
        / lnk_name
    )


def write_daemon_lock(lock_path: Path = LOCK_PATH, version: str = APP_VERSION) -> None:
    payload = {
        "pid": os.getpid(),
        "install_id": INSTALL_ID,
        "version": version,
        "base_dir": str(BASE_DIR),
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
    }
    tmp = lock_path.with_suffix(".lock.tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
        f.flush()
    os.replace(tmp, lock_path)


def read_daemon_lock(lock_path: Path = LOCK_PATH) -> dict | None:
    try:
        if not lock_path.exists():
            return None
        data = json.loads(lock_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def remove_daemon_lock(lock_path: Path = LOCK_PATH, own_pid_only: bool = True) -> None:
    try:
        if own_pid_only:
            cur = read_daemon_lock(lock_path)
            if cur is not None and cur.get("pid") != os.getpid():
                return
        if lock_path.exists():
            lock_path.unlink()
    except OSError:
        pass


def invalidate_net_caches() -> None:
    _PHYS_IPV4_CACHE["value"] = None
    _PHYS_IPV4_CACHE["populated"] = False
    _BEST_IF_CACHE.clear()


def _is_virtual_or_tun_ip(ip: str) -> bool:
    return (
        ip.startswith("198.18.")
        or ip.startswith("198.19.")
        or ip.startswith("127.")
        or ip.startswith("169.254.")
        or ip == "0.0.0.0"
    )


def _select_physical_ipv4_from_adapters(adapters: list[dict]) -> str | None:
    """从适配器清单中精确筛选真实在线物理网卡（有线优先、彻底排除 VNIC/TUN/VMware/Wi-Fi Direct）。"""
    candidates: list[tuple[int, int, str]] = []
    for ad in adapters:
        if int(ad.get("oper_status") or 0) != 1:
            continue
        if_type = int(ad.get("if_type") or 0)
        if if_type not in (6, 71):  # Ethernet (6) or IEEE 802.11 Wi-Fi (71)
            continue
        desc = f"{ad.get('friendly_name', '')} {ad.get('description', '')}".lower()
        if any(kw in desc for kw in _VIRTUAL_ADAPTER_KEYWORDS):
            continue
        nic_prio = 0 if if_type == 6 else 1
        for ip in ad.get("ips", ()):
            if not ip or _is_virtual_or_tun_ip(ip):
                continue
            range_prio = (
                0 if (ip.startswith("172.") or ip.startswith("10.") or ip.startswith("192.168.")) else 1
            )
            candidates.append((nic_prio, range_prio, ip))
    if not candidates:
        return None
    candidates.sort(key=lambda x: (x[0], x[1]))
    return candidates[0][2]


def _enumerate_ipv4_adapters() -> list[dict]:
    if os.name != "nt":
        return []
    flags = 0x0010 | 0x0002 | 0x0004  # SKIP_FRIENDLY_NAME=0, INCLUDE_PREFIX=0x10, SKIP_ANYCAST=2, SKIP_MULTICAST=4
    sz = ctypes.wintypes.ULONG(0)
    _iphlpapi.GetAdaptersAddresses(2, flags, None, None, ctypes.byref(sz))
    if sz.value == 0:
        return []
    buf = ctypes.create_string_buffer(sz.value)
    if _iphlpapi.GetAdaptersAddresses(2, flags, None, buf, ctypes.byref(sz)) != 0:
        return []
    out: list[dict] = []
    cur = ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES_LH))
    while cur:
        a = cur.contents
        ips: list[str] = []
        u = a.FirstUnicastAddress
        while u:
            sa_ptr = u.contents.Address.lpSockaddr
            if sa_ptr and u.contents.Address.iSockaddrLength >= 8:
                raw_sa = ctypes.string_at(sa_ptr, 8)
                fam = struct.unpack_from("<H", raw_sa, 0)[0]
                if fam == 2:
                    ips.append(socket.inet_ntoa(raw_sa[4:8]))
            u = u.contents.Next
        out.append(
            {
                "if_index": int(a.IfIndex),
                "if_type": int(a.IfType),
                "oper_status": int(a.OperStatus),
                "friendly_name": a.FriendlyName or "",
                "description": a.Description or "",
                "ips": ips,
            }
        )
        cur = a.Next
    return out


def get_best_interface_index(host: str) -> int:
    """获取通往目标网关的最佳网卡接口索引（带路由级内存缓存，避免重复解析）。"""
    if os.name != "nt":
        return 0
    if host in _BEST_IF_CACHE:
        return _BEST_IF_CACHE[host]
    try:
        dest_ip = socket.gethostbyname(host)
        packed = struct.unpack("<I", socket.inet_aton(dest_ip))[0]
        idx = ctypes.wintypes.DWORD(0)
        if _iphlpapi.GetBestInterface(packed, ctypes.byref(idx)) == 0:
            val = int(idx.value)
            _BEST_IF_CACHE[host] = val
            return val
    except Exception:
        pass
    return 0


def find_physical_ipv4(force_refresh: bool = False) -> str | None:
    """查找本机真实物理校园网 IPv4（带缓存，避开 Sangfor/Clash/VMware/Hyper-V 等虚拟网卡）。"""
    if os.name != "nt":
        return None
    if not force_refresh and _PHYS_IPV4_CACHE["populated"]:
        return _PHYS_IPV4_CACHE["value"]
    ip = _select_physical_ipv4_from_adapters(_enumerate_ipv4_adapters())
    _PHYS_IPV4_CACHE["value"] = ip
    _PHYS_IPV4_CACHE["populated"] = True
    return ip


def get_tcp_stats() -> dict[str, int] | None:
    """极低开销获取操作系统 TCP 统计计数（实测 ~2.5 µs、零网络发包、免管理员权限）。"""
    if os.name != "nt":
        return None
    stats = _MIB_TCPSTATS()
    if _iphlpapi.GetTcpStatistics(ctypes.byref(stats)) != 0:
        return None
    return {
        "active_opens": int(stats.dwActiveOpens),
        "attempt_fails": int(stats.dwAttemptFails),
        "estab_resets": int(stats.dwEstabResets),
        "out_segs": int(stats.dwOutSegs),
        "retrans_segs": int(stats.dwRetransSegs),
    }


def _pack_guid(s: str) -> _GUID:
    parts = s.strip("{}").split("-")
    b = bytes.fromhex("".join(parts[3:]))
    return _GUID(int(parts[0], 16), int(parts[1], 16), int(parts[2], 16), (ctypes.c_ubyte * 8)(*b))


_CLSID_NLM = _pack_guid("DCB00C01-570F-4A9B-8D69-199FDBA5723B")
_IID_INLM = _pack_guid("DCB00000-570F-4A9B-8D69-199FDBA5723B")


def get_ncsi_connectivity() -> str:
    """零发包查询 Windows NCSI 网络连接状态（'internet' / 'local' / 'disconnected' / 'unknown'）。"""
    if os.name != "nt":
        return "unknown"
    inited = _ole32.CoInitializeEx(None, 0x0)  # COINIT_MULTITHREADED
    should_uninit = inited in (0, 1)  # S_OK or S_FALSE
    ptr = ctypes.c_void_p()
    try:
        hr = _ole32.CoCreateInstance(
            ctypes.byref(_CLSID_NLM), None, 0x17, ctypes.byref(_IID_INLM), ctypes.byref(ptr)
        )
        if hr != 0 or not ptr:
            return "unknown"
        try:
            vtbl = ctypes.cast(
                ctypes.cast(ptr, ctypes.POINTER(ctypes.c_void_p)).contents,
                ctypes.POINTER(ctypes.c_void_p),
            )
            # INetworkListManager vtable: IUnknown(0..2) IDispatch(3..6) GetNetworks(7) GetNetwork(8)
            # GetNetworkConnections(9) GetNetworkConnection(10) get_IsConnectedToInternet(11)
            # get_IsConnected(12) GetConnectivity(13) Release(2)
            fn_conn = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int))(
                vtbl[13]
            )
            conn_val = ctypes.c_int(0)
            if fn_conn(ptr, ctypes.byref(conn_val)) != 0:
                return "unknown"
            mask = conn_val.value
            if mask == 0:
                return "disconnected"
            if mask & (0x0040 | 0x0400):  # IPv4/IPv6 Internet
                return "internet"
            return "local"
        finally:
            fn_rel = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(
                ctypes.cast(
                    ctypes.cast(ptr, ctypes.POINTER(ctypes.c_void_p)).contents,
                    ctypes.POINTER(ctypes.c_void_p),
                )[2]
            )
            fn_rel(ptr)
    except Exception:
        return "unknown"
    finally:
        if should_uninit:
            try:
                _ole32.CoUninitialize()
            except Exception:
                pass


def trim_working_set() -> bool:
    """在长等待期温和管理进程工作集页面，降低常驻物理内存占用。"""
    if os.name != "nt":
        return False
    try:
        return bool(_psapi.EmptyWorkingSet(_kernel32.GetCurrentProcess()))
    except Exception:
        return False
