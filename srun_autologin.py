#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""郑州升达经贸管理学院深澜 (Srun) 校园网极简高性能自动认证守护程序。

架构特性：
1. 零重型标准库：守护路径完全不导入 urllib / http.client / ssl / logging / argparse，内存降半。
2. 原始 Socket HTTP/1.1 Keep-Alive 直连网关，强制绕过系统代理并支持物理网卡绑定抗 Clash TUN 劫持。
3. 四合一 Win32 内核事件总线（网络接口 + 路由 + 电源唤醒 + 配置目录变更 + 优雅停止事件），零轮询空转。
4. 僵死会话（ip_already_online_error）自动调用 rad_user_dm 清理自愈，ac_id 路由级缓存，Windows DPAPI 加密凭据。
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import socket
import struct
import sys
import time

if os.name == "nt":
    for _stream in (sys.stdout, sys.stderr):
        if _stream is not None and hasattr(_stream, "reconfigure"):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

if getattr(sys, "frozen", False):
    BASE_DIR = Path(sys.executable).resolve().parent
else:
    BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "config.json"
LOG_PATH = BASE_DIR / "srun_autologin.log"

DEFAULT_PORTAL_URL = "http://218.198.32.106"
DEFAULT_AC_ID = "auto"
FALLBACK_AC_ID = "1"
DEFAULT_INTERVAL = 30


def _compute_install_id(base_dir: Path = BASE_DIR) -> str:
    norm = os.path.normcase(os.path.abspath(str(base_dir))).rstrip("\\/")
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:12]


INSTALL_ID = _compute_install_id(BASE_DIR)
MUTEX_NAME = rf"Local\ShengdaSrunAutoLoginDaemon_{INSTALL_ID}"
STOP_EVENT_NAME = rf"Local\ShengdaSrunAutoLoginStop_{INSTALL_ID}"
READY_EVENT_NAME = rf"Local\ShengdaSrunAutoLoginReady_{INSTALL_ID}"
AUTH_MUTEX_NAME = rf"Local\ShengdaSrunAutoLoginAuth_{INSTALL_ID}"
STARTUP_LNK_NAME = f"升达校园网自动认证_{INSTALL_ID[:6]}.lnk"
LEGACY_STARTUP_LNK_NAME = "升达校园网自动认证.lnk"

SRUN_ALPHA = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"
SRUN_N = "200"
SRUN_TYPE = "1"
SRUN_ENC = "srun_bx1"

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

_MAX_HTTP_BODY = 262144  # 256 KB safety cap
_REAUTH_COOLDOWN_SEC = 60.0
_LAST_REAUTH_MONO = 0.0
_AC_ID_CACHE: dict[tuple[str, int], str] = {}

# 与升达网关 /static/themes/pro/js/lang.js 对齐的官方错误码中文说明
SRUN_ERROR_MAP: dict[str, str] = {
    "E2531": "用户不存在（请检查学号是否输入正确）",
    "E2532": "两次认证间隔太短，需等待约 10 秒后再试",
    "E2533": "密码错误次数过多，已被网关暂时限制 5 分钟",
    "E2534": "账号因疑似代理行为被暂时禁用",
    "E2535": "校园网认证系统当前已被禁用",
    "E2536": "校园网授权已过期",
    "E2553": "账号或密码错误（请重新运行 1_配置账号.bat 核对）",
    "E2554": "EAP 校验失败",
    "E2601": "终端类型或混杂模式校验不通过",
    "E2602": "未绑定手机号或绑定号码不符",
    "E2606": "账号已被禁用",
    "E2607": "当前认证接口已被禁用",
    "E2611": "当前设备非该账号绑定设备，请使用绑定设备登录或前往自助服务解绑",
    "E2613": "NAS PORT 绑定错误",
    "E2614": "MAC 地址绑定错误",
    "E2615": "IP 地址绑定错误",
    "E2616": "用户已欠费，请及时充值缴费",
    "E2620": "已达到在线设备数上限或当前 IP 已在线",
    "E2621": "已达到账号授权人数上限",
    "E2806": "找不到符合条件的产品",
    "E2807": "找不到符合条件的计费策略",
    "E2808": "找不到符合条件的控制策略",
    "E2833": "IP 不在 DHCP 表中，需要重新获取 IP 地址",
    "E2840": "当前校内地址不允许访问外网",
    "E2841": "IP 地址绑定错误",
    "E2842": "当前 IP 无需认证即可直接上网",
    "E2843": "IP 地址不在允许列表中",
    "E2844": "当前 IP 地址在黑名单中",
    "E2901": "第三方认证接口返回错误",
    "not_online_error": "当前尚未登录认证",
    "ip_already_online_error": "当前 IP 已经在线",
    "password_error": "账号或密码错误（请重新运行 1_配置账号.bat 核对）",
    "userid error": "学号不存在（请检查学号是否输入正确）",
    "user_not_found": "学号不存在",
    "arrears": "用户已欠费，请充值后再试",
    "online_num_error": "在线设备数已达上限",
    "user_must_modify_password": "网关要求先修改密码后才可认证，请登录学校自助服务改密",
    "no_response_data_error": "认证服务未返回有效响应",
}

FATAL_ERROR_KEYWORDS = (
    "E2531",
    "E2533",
    "E2534",
    "E2535",
    "E2536",
    "E2553",
    "E2606",
    "E2611",
    "E2614",
    "E2615",
    "E2616",
    "E2844",
    "password_error",
    "userid error",
    "user_not_found",
    "arrears",
    "user_must_modify_password",
)

RATE_LIMIT_KEYWORDS = ("E2532",)

DEVICE_LIMIT_KEYWORDS = (
    "E2620",
    "E2621",
    "online_num_error",
)

_URL_SAFE = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"
)


# ---------------------------------------------------------------------------
# Windows DPAPI, Mutex & Kernel Event Bindings
# ---------------------------------------------------------------------------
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


class _MIB_IPADDRROW(ctypes.Structure):
    _fields_ = [
        ("dwAddr", ctypes.wintypes.DWORD),
        ("dwIndex", ctypes.wintypes.DWORD),
        ("dwMask", ctypes.wintypes.DWORD),
        ("dwBCastAddr", ctypes.wintypes.DWORD),
        ("dwReasmSize", ctypes.wintypes.DWORD),
        ("unused1", ctypes.wintypes.USHORT),
        ("wType", ctypes.wintypes.USHORT),
    ]


if os.name == "nt":
    _crypt32 = ctypes.windll.crypt32
    _kernel32 = ctypes.windll.kernel32
    _iphlpapi = ctypes.windll.iphlpapi
    _powrprof = ctypes.windll.powrprof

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

    _iphlpapi.GetIpAddrTable.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.wintypes.ULONG),
        ctypes.wintypes.BOOL,
    ]
    _iphlpapi.GetIpAddrTable.restype = ctypes.wintypes.DWORD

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
    # EVENT_MODIFY_STATE = 0x0002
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


# ---------------------------------------------------------------------------
# Lightweight Logger (zero `import logging`)
# ---------------------------------------------------------------------------
class SimpleLogger:
    """零依赖极简滚动文件日志器，兼容 % 格式化接口。"""

    def __init__(
        self,
        log_path: Path = LOG_PATH,
        max_bytes: int = 1_048_576,
        backup_count: int = 2,
        to_console: bool = False,
    ) -> None:
        self.log_path = Path(log_path)
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self.to_console = to_console

    def _rotate_if_needed(self) -> None:
        try:
            if not self.log_path.exists() or self.log_path.stat().st_size < self.max_bytes:
                return
            for i in range(self.backup_count - 1, 0, -1):
                src = Path(f"{self.log_path}.{i}")
                dst = Path(f"{self.log_path}.{i + 1}")
                if src.exists():
                    os.replace(src, dst)
            if self.backup_count >= 1:
                os.replace(self.log_path, Path(f"{self.log_path}.1"))
        except OSError:
            pass

    def _write(self, level: str, fmt: str, args: tuple) -> None:
        raw_msg = fmt % args if args else str(fmt)
        msg = sanitize_log_text(raw_msg)
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        line = f"{ts} [{level}] {msg}\n"
        self._rotate_if_needed()
        try:
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(line)
        except OSError:
            pass
        if self.to_console:
            sys.stdout.write(line)
            sys.stdout.flush()

    def info(self, fmt: str, *args) -> None:
        self._write("INFO", fmt, args)

    def warning(self, fmt: str, *args) -> None:
        self._write("WARNING", fmt, args)

    def error(self, fmt: str, *args) -> None:
        self._write("ERROR", fmt, args)


def setup_logger(log_path: Path = LOG_PATH, to_console: bool = False) -> SimpleLogger:
    return SimpleLogger(log_path=log_path, to_console=to_console)


# ---------------------------------------------------------------------------
# Srun srun_bx1 crypto (strictly aligned with Portal.js)
# ---------------------------------------------------------------------------
def _sencode(msg: str, include_len: bool) -> list[int]:
    c = len(msg)
    v: list[int] = []
    for i in range(0, c, 4):
        w = ord(msg[i])
        if i + 1 < c:
            w |= ord(msg[i + 1]) << 8
        if i + 2 < c:
            w |= ord(msg[i + 2]) << 16
        if i + 3 < c:
            w |= ord(msg[i + 3]) << 24
        v.append(w & 0xFFFFFFFF)
    if include_len:
        v.append(c & 0xFFFFFFFF)
    return v


def _lencode_bytes(words: list[int]) -> bytes:
    out = bytearray()
    for w in words:
        out.append(w & 0xFF)
        out.append((w >> 8) & 0xFF)
        out.append((w >> 16) & 0xFF)
        out.append((w >> 24) & 0xFF)
    return bytes(out)


def xencode_bytes(msg: str, key: str) -> bytes:
    """深澜 XXTEA 变体加密，返回原始字节序列（供自定义 Base64 编码）。"""
    if msg == "":
        return b""
    v = _sencode(msg, True)
    k = _sencode(key, False)
    while len(k) < 4:
        k.append(0)
    n = len(v) - 1
    z = v[n]
    y = v[0]
    c = (0x86014019 | 0x183639A0) & 0xFFFFFFFF  # 0x9E3779B9
    q = math.floor(6 + 52 / (n + 1))
    d = 0
    while q > 0:
        q -= 1
        d = (d + c) & 0xFFFFFFFF
        e = (d >> 2) & 3
        for p in range(n):
            y = v[p + 1]
            m = ((z >> 5) ^ ((y << 2) & 0xFFFFFFFF)) & 0xFFFFFFFF
            m = (m + (((y >> 3) ^ ((z << 4) & 0xFFFFFFFF)) ^ (d ^ y))) & 0xFFFFFFFF
            m = (m + (k[(p & 3) ^ e] ^ z)) & 0xFFFFFFFF
            z = v[p] = (v[p] + m) & 0xFFFFFFFF
        p = n
        y = v[0]
        m = ((z >> 5) ^ ((y << 2) & 0xFFFFFFFF)) & 0xFFFFFFFF
        m = (m + (((y >> 3) ^ ((z << 4) & 0xFFFFFFFF)) ^ (d ^ y))) & 0xFFFFFFFF
        m = (m + (k[(p & 3) ^ e] ^ z)) & 0xFFFFFFFF
        z = v[n] = (v[n] + m) & 0xFFFFFFFF
    return _lencode_bytes(v)


def custom_base64(data: bytes, alpha: str = SRUN_ALPHA) -> str:
    """使用深澜自定义字母表的 Base64 编码。"""
    if not data:
        return ""
    res: list[str] = []
    length = len(data)
    i = 0
    while i + 2 < length:
        b10 = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2]
        res.append(alpha[(b10 >> 18) & 0x3F])
        res.append(alpha[(b10 >> 12) & 0x3F])
        res.append(alpha[(b10 >> 6) & 0x3F])
        res.append(alpha[b10 & 0x3F])
        i += 3
    rem = length - i
    if rem == 1:
        b10 = data[i] << 16
        res.append(alpha[(b10 >> 18) & 0x3F])
        res.append(alpha[(b10 >> 12) & 0x3F])
        res.append("==")
    elif rem == 2:
        b10 = (data[i] << 16) | (data[i + 1] << 8)
        res.append(alpha[(b10 >> 18) & 0x3F])
        res.append(alpha[(b10 >> 12) & 0x3F])
        res.append(alpha[(b10 >> 6) & 0x3F])
        res.append("=")
    return "".join(res)


def build_login_payload(
    username: str,
    password: str,
    ip: str,
    token: str,
    ac_id: str = FALLBACK_AC_ID,
) -> dict:
    """构造 srun_portal 登录所需的全部加密字段与请求参数。"""
    hmd5 = hmac.new(token.encode("utf-8"), password.encode("utf-8"), hashlib.md5).hexdigest()
    info_obj = {
        "username": username,
        "password": password,
        "ip": ip,
        "acid": str(ac_id),
        "enc_ver": SRUN_ENC,
    }
    info_json = json.dumps(info_obj, separators=(",", ":"), ensure_ascii=True)
    info = "{SRBX1}" + custom_base64(xencode_bytes(info_json, token))

    chkstr = (
        token
        + username
        + token
        + hmd5
        + token
        + str(ac_id)
        + token
        + ip
        + token
        + SRUN_N
        + token
        + SRUN_TYPE
        + token
        + info
    )
    chksum = hashlib.sha1(chkstr.encode("utf-8")).hexdigest()

    params = {
        "action": "login",
        "username": username,
        "password": "{MD5}" + hmd5,
        "os": "Windows 10",
        "name": "Windows",
        "double_stack": "0",
        "chksum": chksum,
        "info": info,
        "ac_id": str(ac_id),
        "ip": ip,
        "n": SRUN_N,
        "type": SRUN_TYPE,
    }
    return {
        "hmd5": hmd5,
        "info": info,
        "chksum": chksum,
        "params": params,
    }


# ---------------------------------------------------------------------------
# Minimal HTTP/1.1 Keep-Alive Raw Socket Client (Proxy-proof & Anti-TUN)
# ---------------------------------------------------------------------------
def _quote_component(val: str) -> str:
    out: list[str] = []
    for b in str(val).encode("utf-8"):
        if b in _URL_SAFE:
            out.append(chr(b))
        else:
            out.append(f"%{b:02X}")
    return "".join(out)


def _urlencode(params: dict) -> str:
    return "&".join(f"{_quote_component(k)}={_quote_component(v)}" for k, v in params.items())


def validate_portal_url(url: str) -> str:
    """校验并标准化校园网网关 URL（仅支持 http://主机[:端口] 站点根地址）。"""
    raw = str(url or "").strip()
    if not raw:
        raise ValueError("网关地址不能为空")
    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        raise ValueError("网关地址包含非法空白或控制字符")
    low = raw.lower()
    if low.startswith("https://"):
        raise ValueError("当前网关协议为 HTTP，不支持 HTTPS 直连")
    if "://" in low and not low.startswith("http://"):
        raise ValueError(f"不支持的网关协议: {raw}")
    u = raw[7:] if low.startswith("http://") else raw
    if "?" in u or "#" in u:
        raise ValueError("网关地址不能包含查询参数或锚点，请只填写 http://主机[:端口]")
    slash = u.find("/")
    if slash != -1:
        suffix = u[slash:]
        if suffix.strip("/") != "":
            raise ValueError("网关地址只需填写站点根地址 (http://主机[:端口])，不支持附加子路径")
        hostport = u[:slash]
    else:
        hostport = u
    if not hostport or "@" in hostport or "\\" in hostport:
        raise ValueError(f"无效的网关主机地址: {raw}")
    if ":" in hostport:
        host, port_str = hostport.rsplit(":", 1)
        if not port_str.isdigit():
            raise ValueError(f"无效的网关端口: {port_str}")
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError(f"网关端口超出有效范围 (1-65535): {port}")
    else:
        host, port = hostport, 80
    if not host or any(c in host for c in "/\\?#"):
        raise ValueError(f"无效的网关主机名: {raw}")
    return f"http://{host}" if port == 80 else f"http://{host}:{port}"


def _parse_http_url(url: str) -> tuple[str, int, str]:
    normalized = validate_portal_url(url)
    u = normalized[7:]
    if ":" in u:
        host, port_str = u.rsplit(":", 1)
        port = int(port_str)
    else:
        host, port = u, 80
    return host, port, "/"


def mask_username(user: str) -> str:
    """对日志中的学号/账号进行无重叠脱敏（如 2025****0226、***@example）。"""
    s = str(user or "").strip()
    if not s:
        return "-"
    local, sep, domain = s.partition("@")
    n = len(local)
    if n <= 3:
        masked_local = "***"
    elif n <= 8:
        masked_local = local[0] + "****" + local[-1]
    elif n == 9:
        masked_local = local[:3] + "****" + local[-2:]
    else:
        masked_local = local[:4] + "****" + local[-4:]
    return f"{masked_local}{sep}{domain}" if sep else masked_local


def mask_ip(ip: str) -> str:
    """对日志中的 IPv4/IPv6 地址进行脱敏（如 172.21.*.*）。"""
    s = str(ip or "").strip()
    if not s or s == "-":
        return "-"
    if "." in s:
        parts = s.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.*.*"
    if ":" in s:
        parts = [p for p in s.split(":") if p]
        if len(parts) >= 2:
            return f"{parts[0]}:{parts[1]}:****"
        return "****"
    return "***"


def sanitize_log_text(text: str) -> str:
    """在写入日志前统一清除或脱敏意外包含的学号、邮箱式账号和 IP 地址。"""
    urls: list[str] = []

    def _keep_url(m: re.Match[str]) -> str:
        urls.append(m.group(0))
        return f"\x00U{len(urls) - 1}\x00"

    # 仅保留网关 URL（例如 http://218.198.32.106 或 http://127.0.0.1:8080）以便排查连通性
    out = re.sub(r"http://[^\s),;'\"\]>]+", _keep_url, str(text))
    out = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", lambda m: mask_ip(m.group(0)), out)
    out = re.sub(
        r"(?<![A-Za-z0-9:])(?!\d{2}:\d{2}:\d{2}(?!:))(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}(?![A-Za-z0-9:])",
        lambda m: mask_ip(m.group(0)),
        out,
    )
    out = re.sub(
        r"\b[A-Za-z0-9._-]{1,32}@[A-Za-z0-9.-]{2,32}\b",
        lambda m: mask_username(m.group(0)),
        out,
    )
    out = re.sub(r"(?<!\d)\d{7,}(?!\d)", lambda m: mask_username(m.group(0)), out)
    for idx, val in enumerate(urls):
        out = out.replace(f"\x00U{idx}\x00", val)
    return out


class _NullLogger:
    """自检用的空日志器，避免污染持久化日志文件。"""

    def info(self, fmt: str, *args) -> None:
        pass

    def warning(self, fmt: str, *args) -> None:
        pass

    def error(self, fmt: str, *args) -> None:
        pass


def _is_virtual_or_tun_ip(ip: str) -> bool:
    return (
        ip.startswith("198.18.")
        or ip.startswith("198.19.")
        or ip.startswith("127.")
        or ip.startswith("169.254.")
        or ip == "0.0.0.0"
    )


def get_best_interface_index(host: str) -> int:
    """获取通往目标网关的最佳网卡接口索引，用作 ac_id 路由缓存键。"""
    if os.name != "nt":
        return 0
    try:
        dest_ip = socket.gethostbyname(host)
        packed = struct.unpack("<I", socket.inet_aton(dest_ip))[0]
        idx = ctypes.wintypes.DWORD(0)
        if _iphlpapi.GetBestInterface(packed, ctypes.byref(idx)) == 0:
            return int(idx.value)
    except Exception:
        pass
    return 0


def find_physical_ipv4() -> str | None:
    """查找本机物理校园网 IPv4（自动避开 198.18.x.x Clash TUN 等虚拟网卡）。"""
    if os.name != "nt":
        return None
    size = ctypes.wintypes.ULONG(0)
    _iphlpapi.GetIpAddrTable(None, ctypes.byref(size), False)
    if size.value <= 4:
        return None
    buf = ctypes.create_string_buffer(size.value)
    if _iphlpapi.GetIpAddrTable(buf, ctypes.byref(size), False) != 0:
        return None
    num_entries = struct.unpack_from("<I", buf.raw, 0)[0]
    row_size = ctypes.sizeof(_MIB_IPADDRROW)
    candidates: list[tuple[int, str]] = []
    for i in range(num_entries):
        off = 4 + i * row_size
        if off + row_size > size.value:
            break
        row = _MIB_IPADDRROW.from_buffer_copy(buf.raw, off)
        ip = socket.inet_ntoa(struct.pack("<I", row.dwAddr))
        if _is_virtual_or_tun_ip(ip):
            continue
        # 优先选择典型校园网私网段
        if ip.startswith("172.") or ip.startswith("10.") or ip.startswith("192.168."):
            candidates.append((0, ip))
        else:
            candidates.append((1, ip))
    if not candidates:
        return None
    candidates.sort(key=lambda x: x[0])
    return candidates[0][1]


def parse_jsonp(text: str) -> dict:
    """安全解析 JSONP 或纯 JSON 响应。"""
    stripped = text.strip()
    if stripped.startswith("{"):
        return json.loads(stripped)
    start = stripped.find("(")
    end = stripped.rfind(")")
    if start == -1 or end == -1 or end <= start:
        raise ValueError(f"无法解析网关响应格式: {stripped[:120]}")
    return json.loads(stripped[start + 1 : end])


class _EmptyCloseError(ConnectionResetError):
    """服务端在 Keep-Alive 空闲超时后主动关闭连接。"""


class DirectHttpClient:
    """零依赖原始 Socket HTTP/1.1 Keep-Alive 直连客户端（防代理/防 TUN 劫持）。"""

    def __init__(self, portal_url: str = DEFAULT_PORTAL_URL, timeout: float = 5.0) -> None:
        self.set_portal(portal_url)
        self.timeout = timeout
        self._sock: socket.socket | None = None
        self._last_used_mono: float = 0.0

    def set_portal(self, portal_url: str) -> None:
        host, port, _ = _parse_http_url(portal_url)
        if getattr(self, "host", None) != host or getattr(self, "port", None) != port:
            self.close()
        self.portal_url = validate_portal_url(portal_url)
        self.host = host
        self.port = port

    def close(self) -> None:
        if getattr(self, "_sock", None) is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _is_loopback_host(self) -> bool:
        return self.host in ("localhost", "::1") or self.host.startswith("127.")

    def _connect(self, timeout: float | None = None) -> socket.socket:
        to = self.timeout if timeout is None else timeout
        sock: socket.socket | None = None
        try:
            sock = socket.create_connection((self.host, self.port), timeout=to)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            local_ip = sock.getsockname()[0]
            if not self._is_loopback_host() and _is_virtual_or_tun_ip(local_ip):
                phys_ip = find_physical_ipv4()
                if phys_ip and phys_ip != local_ip:
                    sock.close()
                    sock = socket.create_connection(
                        (self.host, self.port), timeout=to, source_address=(phys_ip, 0)
                    )
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self._sock = sock
            self._last_used_mono = time.monotonic()
            return sock
        except OSError:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            if not self._is_loopback_host():
                phys_ip = find_physical_ipv4()
                if phys_ip:
                    sock2 = socket.create_connection(
                        (self.host, self.port), timeout=to, source_address=(phys_ip, 0)
                    )
                    sock2.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    self._sock = sock2
                    self._last_used_mono = time.monotonic()
                    return sock2
            raise

    def probe_and_warm(self, timeout: float = 0.4) -> bool:
        """探测网关 TCP 可达性并预热复用的 Keep-Alive 连接。"""
        if self._sock is not None:
            return True
        try:
            self._connect(timeout=timeout)
            return True
        except OSError:
            return False

    def _recv_with_deadline(self, sock: socket.socket, n: int, deadline: float) -> bytes:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("HTTP 响应总耗时超出上限")
        sock.settimeout(rem)
        return sock.recv(n)

    def _read_http_response(
        self, sock: socket.socket, deadline: float
    ) -> tuple[int, dict[str, str], bytes]:
        buf = bytearray()
        while True:
            idx = buf.find(b"\r\n\r\n")
            if idx != -1:
                break
            chunk = self._recv_with_deadline(sock, 4096, deadline)
            if not chunk:
                raise _EmptyCloseError("server closed connection before headers")
            buf.extend(chunk)
            if len(buf) > 32768:
                raise ValueError("HTTP 响应头过大")

        header_bytes = bytes(buf[:idx])
        body_buf = bytearray(buf[idx + 4 :])
        lines = header_bytes.decode("latin-1").split("\r\n")
        status_parts = lines[0].split(" ", 2)
        if (
            len(status_parts) < 2
            or not status_parts[0].upper().startswith("HTTP/")
            or not status_parts[1].isdigit()
        ):
            raise ValueError(f"无效的 HTTP 状态行: {lines[0][:60]}")
        status = int(status_parts[1])
        if not (100 <= status <= 599):
            raise ValueError(f"非法的 HTTP 状态码: {status}")

        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        te = headers.get("transfer-encoding", "").lower()
        cl_str = headers.get("content-length")

        if "chunked" in te:
            body = self._read_chunked(sock, body_buf, deadline)
        elif cl_str is not None:
            raw_cl = int(cl_str)
            if raw_cl < 0:
                raise ValueError(f"非法的 Content-Length: {raw_cl}")
            if raw_cl > _MAX_HTTP_BODY:
                self.close()
                raise ValueError(f"HTTP 响应体超出安全上限 ({raw_cl} > {_MAX_HTTP_BODY})")
            while len(body_buf) < raw_cl:
                chunk = self._recv_with_deadline(sock, min(4096, raw_cl - len(body_buf)), deadline)
                if not chunk:
                    raise _EmptyCloseError("unexpected EOF reading body")
                body_buf.extend(chunk)
            body = bytes(body_buf[:raw_cl])
        else:
            while len(body_buf) <= _MAX_HTTP_BODY:
                chunk = self._recv_with_deadline(sock, 4096, deadline)
                if not chunk:
                    break
                body_buf.extend(chunk)
            if len(body_buf) > _MAX_HTTP_BODY:
                self.close()
                raise ValueError(f"HTTP 响应体超出安全上限 (>{_MAX_HTTP_BODY})")
            body = bytes(body_buf)
            self.close()

        if headers.get("connection", "").lower() == "close":
            self.close()

        return status, headers, body

    def _read_chunked(self, sock: socket.socket, buf: bytearray, deadline: float) -> bytes:
        out = bytearray()
        pos = 0

        def ensure(n: int) -> bool:
            while len(buf) - pos < n:
                chunk = self._recv_with_deadline(sock, 4096, deadline)
                if not chunk:
                    return False
                buf.extend(chunk)
                if len(buf) - pos > _MAX_HTTP_BODY + 16384:
                    raise ValueError("HTTP 分块缓冲区超出安全上限")
            return True

        while True:
            while True:
                crlf = buf.find(b"\r\n", pos)
                if crlf != -1:
                    break
                chunk = self._recv_with_deadline(sock, 4096, deadline)
                if not chunk:
                    raise _EmptyCloseError("incomplete chunk size line")
                buf.extend(chunk)
                if len(buf) - pos > 16384:
                    raise ValueError("HTTP 分块头行过长")
            size_line = buf[pos:crlf].split(b";", 1)[0].strip()
            chunk_size = int(size_line, 16)
            if chunk_size < 0:
                raise ValueError("非法的分块大小")
            pos = crlf + 2

            if chunk_size == 0:
                # 严格消费尾部的结束空行 \r\n 或 trailer-section...\r\n\r\n，防止污染长连接
                if not ensure(2):
                    raise _EmptyCloseError("incomplete chunked end")
                if buf[pos : pos + 2] == b"\r\n":
                    pos += 2
                    return bytes(out)
                while True:
                    trailer_end = buf.find(b"\r\n\r\n", pos)
                    if trailer_end != -1:
                        pos = trailer_end + 4
                        return bytes(out)
                    chunk = self._recv_with_deadline(sock, 4096, deadline)
                    if not chunk:
                        raise _EmptyCloseError("incomplete chunked trailer")
                    buf.extend(chunk)
                    if len(buf) - pos > 16384:
                        raise ValueError("HTTP 分块尾部字段过长")

            if len(out) + chunk_size > _MAX_HTTP_BODY:
                raise ValueError("HTTP 分块响应超出安全上限")
            if not ensure(chunk_size + 2):
                raise _EmptyCloseError("incomplete chunked body")
            if buf[pos + chunk_size : pos + chunk_size + 2] != b"\r\n":
                raise ValueError("无效的分块结束标记")
            out.extend(buf[pos : pos + chunk_size])
            pos += chunk_size + 2

    def request_raw(
        self, path_and_query: str, timeout: float | None = None, idempotent: bool = True
    ) -> tuple[int, dict[str, str], bytes]:
        to = max(0.05, float(self.timeout if timeout is None else timeout))
        host_hdr = self.host if self.port == 80 else f"{self.host}:{self.port}"
        req_bytes = (
            f"GET {path_and_query} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            f"Connection: keep-alive\r\n"
            f"\r\n"
        ).encode("ascii")

        if (
            not idempotent
            and self._sock is not None
            and (time.monotonic() - self._last_used_mono > 5.0)
        ):
            self.close()

        for attempt in (1, 2):
            reused = self._sock is not None
            sock = self._sock if reused else self._connect(timeout=to)
            deadline = time.monotonic() + to
            try:
                sock.settimeout(max(0.05, deadline - time.monotonic()))
                sock.sendall(req_bytes)
                resp = self._read_http_response(sock, deadline)
                self._last_used_mono = time.monotonic()
                return resp
            except Exception as exc:
                self.close()
                # 非幂等请求（login/dm/logout）以及读超时绝不盲目重发，避免重复提交状态变更
                if (
                    attempt == 1
                    and reused
                    and idempotent
                    and not isinstance(exc, (TimeoutError, socket.timeout))
                    and isinstance(exc, (_EmptyCloseError, ConnectionResetError, BrokenPipeError))
                ):
                    continue
                raise
        raise RuntimeError("HTTP 请求重试失败")

    def get_jsonp(
        self,
        path: str,
        params: dict | None = None,
        timeout: float | None = None,
        idempotent: bool = True,
    ) -> dict:
        query_params = dict(params or {})
        now_ms = int(time.time() * 1000)
        query_params.setdefault("callback", f"jQuery1124_{now_ms}")
        query_params.setdefault("_", str(now_ms))
        pq = f"{path}?{_urlencode(query_params)}"
        status, _, body = self.request_raw(pq, timeout=timeout, idempotent=idempotent)
        if not (200 <= status < 300):
            raise RuntimeError(f"网关返回异常 HTTP 状态码: {status}")
        return parse_jsonp(body.decode("utf-8", errors="replace"))


_SHARED_CLIENT: DirectHttpClient | None = None


def _get_client(portal_url: str, client: DirectHttpClient | None = None) -> DirectHttpClient:
    global _SHARED_CLIENT
    if client is not None:
        client.set_portal(portal_url)
        return client
    if _SHARED_CLIENT is None:
        _SHARED_CLIENT = DirectHttpClient(portal_url)
    else:
        _SHARED_CLIENT.set_portal(portal_url)
    return _SHARED_CLIENT


# ---------------------------------------------------------------------------
# Gateway operations & Error Translation
# ---------------------------------------------------------------------------
def _extract_ac_id_from_text(text: str) -> str | None:
    if not text:
        return None
    m = re.search(r"ac_id=(\d+)|index_(\d+)\.html", text)
    if m:
        return m.group(1) or m.group(2)
    return None


def _resolve_relative_path(portal_url: str, loc: str) -> str | None:
    loc = loc.strip()
    if not loc:
        return None
    if loc.startswith("http://"):
        host, port, path = _parse_http_url(loc)
        base_host, base_port, _ = _parse_http_url(portal_url)
        if host != base_host or port != base_port:
            return None
        return path
    if not loc.startswith("/"):
        loc = "/" + loc
    return loc


def detect_ac_id(
    portal_url: str,
    configured_ac_id: str,
    timeout: float = 5.0,
    no_redirect_opener=None,
    direct_opener=None,
    client: DirectHttpClient | None = None,
    force_refresh: bool = False,
) -> str:
    """解析 ac_id；auto 模式支持路由级缓存，命中时零网络开销。"""
    if configured_ac_id and configured_ac_id.lower() != "auto":
        return str(configured_ac_id)

    base = portal_url.rstrip("/")
    host, _, _ = _parse_http_url(base)
    cache_key = (base, get_best_interface_index(host))
    if not force_refresh and no_redirect_opener is None and cache_key in _AC_ID_CACHE:
        return _AC_ID_CACHE[cache_key]

    # 单元测试兼容分支：允许注入模拟 opener
    if no_redirect_opener is not None:
        import urllib.request as _ur  # 仅测试注入路径按需使用

        req = _ur.Request(f"{base}/", headers={"User-Agent": USER_AGENT})
        loc = ""
        body = ""
        try:
            with no_redirect_opener.open(req, timeout=timeout) as resp:
                loc = resp.headers.get("Location", "") if resp.headers else ""
                if not loc:
                    body = resp.read(8192).decode("utf-8", errors="replace")
        except Exception as e:
            hdrs = getattr(e, "headers", None)
            loc = hdrs.get("Location", "") if hdrs else ""
        found = _extract_ac_id_from_text(loc) or _extract_ac_id_from_text(body)
        if found:
            return found
        if loc and direct_opener is not None:
            path = _resolve_relative_path(base, loc)
            if path:
                req2 = _ur.Request(f"{base}{path}", headers={"User-Agent": USER_AGENT})
                with direct_opener.open(req2, timeout=timeout) as resp2:
                    html = resp2.read(16384).decode("utf-8", errors="replace")
                found2 = _extract_ac_id_from_text(html)
                if found2:
                    return found2
        return FALLBACK_AC_ID

    cli = _get_client(base, client)
    found: str | None = None
    try:
        status1, hdrs, body_bytes = cli.request_raw("/", timeout=timeout)
        if 200 <= status1 < 400:
            loc = hdrs.get("location", "")
            body = "" if loc else body_bytes[:8192].decode("utf-8", errors="replace")
            found = _extract_ac_id_from_text(loc) or _extract_ac_id_from_text(body)
            if not found and loc:
                next_path = _resolve_relative_path(base, loc)
                if next_path:
                    status2, _, html_bytes = cli.request_raw(next_path, timeout=timeout)
                    if 200 <= status2 < 400:
                        found = _extract_ac_id_from_text(
                            html_bytes[:16384].decode("utf-8", errors="replace")
                        )
    except Exception:
        return FALLBACK_AC_ID

    if found:
        _AC_ID_CACHE[cache_key] = found
        return found
    return FALLBACK_AC_ID


class SrunAuthError(RuntimeError):
    """携带网关结构化返回字段的认证错误异常，便于上层统一分类与保护。"""

    def __init__(self, res: dict, message: str) -> None:
        super().__init__(message)
        self.res = dict(res) if isinstance(res, dict) else {"error": "unknown"}


def check_online(
    portal_url: str, timeout: float = 5.0, client: DirectHttpClient | None = None
) -> tuple[bool, dict]:
    """查询网关 rad_user_info 判断当前是否在线。"""
    cli = _get_client(portal_url, client)
    data = cli.get_jsonp("/cgi-bin/rad_user_info", timeout=timeout)
    if not isinstance(data, dict):
        data = {}
    online = str(data.get("error") or "").strip().lower() == "ok" and bool(
        data.get("online_ip") or data.get("user_name")
    )
    return online, data


def classify_online_check(
    online: bool,
    info: dict | None,
    cfg: dict | None = None,
    expected_ip: str = "",
) -> str:
    """严格区分网关状态核验结论，防止将未知/他人会话误判为当前账号在线或离线。"""
    if not isinstance(info, dict) or not info:
        return "unknown"
    err = str(info.get("error") or "").strip().lower()
    err_msg = str(info.get("error_msg") or "").strip().lower()
    ecode = str(info.get("ecode") or "").strip()
    if err == "not_online_error" or err_msg == "not_online_error":
        return "offline"
    if (err and err != "ok") or (ecode and ecode != "0") or classify_auth_error(info) != "transient":
        return "gateway_error"
    if online or err == "ok":
        online_user = str(info.get("user_name") or "").strip()
        online_ip = str(info.get("online_ip") or "").strip()
        if not online_user:
            return "unknown_identity"
        if cfg is not None:
            base_u = str(cfg.get("username") or "").strip()
            dom = str(cfg.get("domain") or "")
            expected = {u for u in (base_u, f"{base_u}{dom}".strip()) if u}
            if online_user not in expected:
                return "other_user"
        if expected_ip and (not online_ip or online_ip != expected_ip):
            return "ip_mismatch"
        return "online_self"
    return "unknown"


def get_challenge(
    portal_url: str,
    full_username: str,
    ip: str = "",
    timeout: float = 5.0,
    client: DirectHttpClient | None = None,
) -> tuple[str, str, dict]:
    """从网关获取 challenge token 与权威 client_ip。"""
    cli = _get_client(portal_url, client)
    data = cli.get_jsonp(
        "/cgi-bin/get_challenge",
        params={"username": full_username, "ip": ip},
        timeout=timeout,
    )
    if not isinstance(data, dict):
        data = {}
    token = data.get("challenge") or ""
    client_ip = data.get("client_ip") or data.get("online_ip") or ip
    if not token:
        msg = translate_srun_error(data)
        raise SrunAuthError(data, f"获取 challenge 失败: {msg}")
    return token, client_ip, data


def _is_login_success(res: dict) -> bool:
    if not isinstance(res, dict) or not res:
        return False
    err = str(res.get("error") or "").strip().lower()
    res_flag = str(res.get("res") or "").strip().lower()
    suc_msg = str(res.get("suc_msg") or "").strip().lower()
    err_msg = str(res.get("error_msg") or "").strip().lower()
    ecode = str(res.get("ecode") or "").strip()
    if err_msg == "ip_already_online_error" or suc_msg == "ip_already_online_error":
        return False
    if ecode and ecode != "0":
        return False
    if classify_auth_error(res) != "transient":
        return False
    if err and err != "ok":
        return False
    if res_flag and res_flag != "ok":
        return False
    if err_msg and err_msg not in ("ok", "login_ok"):
        return False
    return err == "ok" or res_flag == "ok" or suc_msg == "login_ok"


def _is_already_online_conflict(res: dict) -> bool:
    suc_msg = str(res.get("suc_msg") or "").lower()
    err_msg = str(res.get("error_msg") or "").lower()
    return err_msg == "ip_already_online_error" or suc_msg == "ip_already_online_error"


def translate_srun_error(res: dict) -> str:
    """将深澜网关返回的错误码与英文错误翻译为可读中文说明，未收录错误不回显原始文本以防泄露个人信息。"""
    if not isinstance(res, dict) or not res:
        return "网关返回空响应或未知状态"
    ecode = str(res.get("ecode") or "").strip()
    err_msg = str(res.get("error_msg") or "").strip()
    ploy_msg = str(res.get("ploy_msg") or "").strip()
    err = str(res.get("error") or "").strip()

    if ecode and ecode in SRUN_ERROR_MAP:
        return f"[{ecode}] {SRUN_ERROR_MAP[ecode]}"

    blob = " ".join(x for x in (ecode, err_msg, ploy_msg, err) if x)
    lower_blob = blob.lower()
    for key, zh in SRUN_ERROR_MAP.items():
        if key.lower() in lower_blob:
            prefix = f"[{ecode}] " if re.fullmatch(r"[A-Za-z0-9_.-]{1,20}", ecode) else ""
            return f"{prefix}{zh}"

    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,20}", ecode):
        return f"[{ecode}] 网关返回未收录错误（原始详情已省略）"
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{1,30}", err):
        return f"[{err}] 网关返回未收录错误（原始详情已省略）"
    return "网关返回未收录错误（原始详情已省略）"


def translate_network_error(exc: Exception) -> str:
    """将常见底层网络异常转为可读中文提示。"""
    msg = str(exc)
    lower = msg.lower()
    if isinstance(exc, (TimeoutError, socket.timeout)) or "timed out" in lower:
        return "连接网关超时（可能未接入校园网或网络信号较弱）"
    if "10061" in msg or "refused" in lower:
        return "网关拒绝连接"
    if "10051" in msg or "10065" in msg or "unreachable" in lower:
        return "校园网网关不可达（Wi-Fi/网线未连接或尚未分配到校园网 IP）"
    if "11001" in msg or "getaddrinfo" in lower:
        return "网关地址解析失败"
    return msg


def classify_auth_error(res: dict) -> str:
    """区分认证错误类别：'fatal'（账号/密码问题）、'rate_limit'、'device_limit'、'transient'。"""
    blob = " ".join(
        str(res.get(k) or "")
        for k in ("ecode", "error", "error_msg", "ploy_msg", "suc_msg")
    )
    upper = blob.upper()
    for kw in FATAL_ERROR_KEYWORDS:
        if kw.upper() in upper:
            return "fatal"
    for kw in RATE_LIMIT_KEYWORDS:
        if kw.upper() in upper:
            return "rate_limit"
    for kw in DEVICE_LIMIT_KEYWORDS:
        if kw.upper() in upper:
            return "device_limit"
    return "transient"


def build_dm_logout_params(username: str, ip: str, ts: int | None = None) -> dict:
    """构造与学校 Portal.js 完全一致的 /cgi-bin/rad_user_dm 踢旧会话签名参数。"""
    cur_ts = int(time.time()) if ts is None else int(ts)
    unbind = "1"
    raw = f"{cur_ts}{username}{ip}{unbind}{cur_ts}"
    sign = hashlib.sha1(raw.encode("utf-8")).hexdigest()
    return {
        "ip": ip,
        "username": username,
        "time": str(cur_ts),
        "unbind": unbind,
        "sign": sign,
    }


def logout_dm(
    cfg: dict,
    ip: str,
    timeout: float = 5.0,
    client: DirectHttpClient | None = None,
) -> tuple[bool, dict]:
    """调用 /cgi-bin/rad_user_dm 清理僵死在线会话（非幂等，禁止自动重发）。"""
    portal_url = cfg["portal_url"].rstrip("/")
    full_username = cfg["username"] + cfg.get("domain", "")
    cli = _get_client(portal_url, client)
    params = build_dm_logout_params(full_username, ip)
    res = cli.get_jsonp(
        "/cgi-bin/rad_user_dm", params=params, timeout=timeout, idempotent=False
    )
    ok = str(res.get("error") or "").lower() == "ok" or str(res.get("res") or "").lower() == "ok"
    return ok, res


def _single_login_attempt(
    cfg: dict,
    ac_id: str,
    timeout: float,
    cli: DirectHttpClient,
) -> tuple[str, dict]:
    portal_url = cfg["portal_url"].rstrip("/")
    full_username = cfg["username"] + cfg.get("domain", "")
    password = cfg["password"]
    token, client_ip, _ = get_challenge(
        portal_url, full_username, ip="", timeout=timeout, client=cli
    )
    if not client_ip:
        raise RuntimeError("未能从网关获取到本机 IP 地址")
    payload = build_login_payload(full_username, password, client_ip, token, ac_id=ac_id)
    res = cli.get_jsonp(
        "/cgi-bin/srun_portal",
        params=payload["params"],
        timeout=timeout,
        idempotent=False,
    )
    return client_ip, res


def _invalidate_ac_id_cache(portal_url: str) -> None:
    try:
        base = portal_url.rstrip("/")
        host, _, _ = _parse_http_url(base)
        _AC_ID_CACHE.pop((base, get_best_interface_index(host)), None)
    except Exception:
        pass


def login(
    cfg: dict,
    timeout: float = 5.0,
    client: DirectHttpClient | None = None,
    allow_reauth: bool = True,
    dm_fn=None,
    check_fn=None,
    stop_check_fn=None,
    sleep_fn=time.sleep,
    auth_mutex_name: str | None = AUTH_MUTEX_NAME,
) -> tuple[bool, str, dict]:
    """执行一次完整的 Srun 登录流程，严格核验会话归属后才允许清理僵死会话。"""
    global _LAST_REAUTH_MONO
    if stop_check_fn is not None and stop_check_fn():
        return False, "收到停止信号，已取消本次登录", {"error": "stopped"}

    with _AuthOpLock(auth_mutex_name) as lock:
        if not lock.acquired:
            return False, "另一进程正在执行认证操作，已跳过并发提交", {"error": "auth_busy"}

        portal_url = cfg["portal_url"].rstrip("/")
        cli = _get_client(portal_url, client)
        ac_id = detect_ac_id(
            portal_url, cfg.get("ac_id", DEFAULT_AC_ID), timeout=timeout, client=cli
        )
        if stop_check_fn is not None and stop_check_fn():
            return False, "收到停止信号，已取消本次登录", {"error": "stopped"}

        try:
            client_ip, res = _single_login_attempt(cfg, ac_id, timeout, cli)
        except SrunAuthError as exc:
            _invalidate_ac_id_cache(portal_url)
            return False, str(exc), exc.res

        if _is_login_success(res):
            raw_suc = str(res.get("suc_msg") or "").strip().lower()
            safe_msg = raw_suc if raw_suc in ("login_ok", "ok") else "ok"
            return True, f"登录成功 (IP={mask_ip(client_ip)}, ac_id={ac_id}, msg={safe_msg})", res

        if _is_already_online_conflict(res):
            # 1. 严格查询网关核实当前 IP 会话归属；任何未知/超时/他人在线/IP不一致均禁止清理
            verify_fn = check_fn or (lambda url: check_online(url, timeout=timeout, client=cli))
            try:
                online, info = verify_fn(portal_url)
            except Exception as exc:
                return (
                    False,
                    f"网关核验在线状态失败，已取消自动清理: {translate_network_error(exc)}",
                    {"error": "verify_failed"},
                )

            verdict = classify_online_check(online, info, cfg, expected_ip=client_ip)
            if verdict == "online_self":
                real_ip = str(info.get("online_ip") or client_ip)
                return (
                    True,
                    f"核验确认当前账号已在线 (IP={mask_ip(real_ip)}, ac_id={ac_id})",
                    info,
                )
            if verdict == "other_user":
                return (
                    False,
                    f"当前 IP 已被其他账号占用，已停止自动清理 (IP={mask_ip(client_ip)})",
                    {"error": "other_user_online"},
                )
            if verdict == "ip_mismatch":
                return (
                    False,
                    f"网关返回 IP 与本机当前地址不一致，需只读复查 (IP={mask_ip(client_ip)})",
                    {"error": "ip_mismatch"},
                )
            if verdict in ("unknown_identity", "unknown", "gateway_error"):
                return (
                    False,
                    "无法核实在线会话账号归属，已禁止自动清理并等待下次只读核验",
                    info if isinstance(info, dict) and info else {"error": "verify_uncertain"},
                )

            # 2. 仅当 rad_user_info 明确返回 not_online_error 且登录返回 ip_already_online_error 时才清理僵死旧会话
            if stop_check_fn is not None and stop_check_fn():
                return False, "收到停止信号，已取消会话清理", {"error": "stopped"}

            now_mono = time.monotonic()
            if not allow_reauth or (now_mono - _LAST_REAUTH_MONO < _REAUTH_COOLDOWN_SEC):
                return (
                    False,
                    "网关返回 IP 已在线但尚未到达僵死清理冷却窗口，稍后只读复查",
                    res,
                )

            _LAST_REAUTH_MONO = now_mono
            try:
                if dm_fn is not None:
                    dm_ret = dm_fn(cfg, client_ip)
                    if isinstance(dm_ret, tuple) and len(dm_ret) == 2:
                        dm_ok, dm_res = bool(dm_ret[0]), dm_ret[1]
                    else:
                        dm_ok, dm_res = True, (dm_ret if isinstance(dm_ret, dict) else {"error": "ok"})
                else:
                    dm_ok, dm_res = logout_dm(cfg, client_ip, timeout=timeout, client=cli)
            except Exception as exc:
                return (
                    False,
                    f"清理僵死会话异常: {translate_network_error(exc)}",
                    {"error": "reauth_dm_error"},
                )

            if not dm_ok:
                return (
                    False,
                    f"清理僵死会话失败: {translate_srun_error(dm_res if isinstance(dm_res, dict) else {})}",
                    dm_res if isinstance(dm_res, dict) else {"error": "reauth_dm_failed"},
                )

            stopped = sleep_fn(0.4)
            if stopped is True or (stop_check_fn is not None and stop_check_fn()):
                return False, "收到停止信号，已取消清理后重登", {"error": "stopped"}

            try:
                client_ip2, res2 = _single_login_attempt(cfg, ac_id, timeout, cli)
            except SrunAuthError as exc:
                _invalidate_ac_id_cache(portal_url)
                return False, f"清理旧会话后重登失败: {exc}", exc.res
            except Exception as exc:
                return (
                    False,
                    f"清理旧会话后重登异常: {translate_network_error(exc)}",
                    {"error": "reauth_login_error"},
                )

            if _is_login_success(res2):
                raw_suc2 = str(res2.get("suc_msg") or "").strip().lower()
                safe_msg2 = raw_suc2 if raw_suc2 in ("login_ok", "ok") else "ok"
                return (
                    True,
                    f"检测到僵死会话并已清理重登成功 (IP={mask_ip(client_ip2)}, ac_id={ac_id}, msg={safe_msg2})",
                    res2,
                )

            _invalidate_ac_id_cache(portal_url)
            return False, f"清理旧会话后重登仍失败: {translate_srun_error(res2)}", res2

        _invalidate_ac_id_cache(portal_url)
        return False, f"登录失败: {translate_srun_error(res)}", res


def logout(
    cfg: dict,
    timeout: float = 5.0,
    client: DirectHttpClient | None = None,
    check_fn=None,
    auth_mutex_name: str | None = AUTH_MUTEX_NAME,
) -> tuple[bool, str, dict]:
    """注销当前设备校园网登录状态（严格核验当前在线账号归属，绝不误踢他人会话）。"""
    with _AuthOpLock(auth_mutex_name) as lock:
        if not lock.acquired:
            return False, "另一进程正在执行认证操作，已跳过下线请求", {"error": "auth_busy"}
        portal_url = cfg["portal_url"].rstrip("/")
        full_username = cfg["username"] + cfg.get("domain", "")
        cli = _get_client(portal_url, client)
        verify_fn = check_fn or (lambda url: check_online(url, timeout=timeout, client=cli))
        online, info = verify_fn(portal_url)
        verdict = classify_online_check(online, info, cfg)
        if verdict == "offline":
            return True, "当前本机未在线，无需下线", info
        if verdict == "other_user":
            return False, "当前在线会话属于其他账号，已拒绝下线", {"error": "other_user_online"}
        if verdict != "online_self":
            return (
                False,
                "无法确认当前在线会话账号归属，已取消下线",
                info if isinstance(info, dict) and info else {"error": "verify_uncertain"},
            )
        ip = str(info.get("online_ip") or "").strip()
        if not ip:
            return False, "网关未返回本机在线 IP，已取消下线", {"error": "missing_online_ip"}
        ac_id = detect_ac_id(
            portal_url, cfg.get("ac_id", DEFAULT_AC_ID), timeout=timeout, client=cli
        )
        res = cli.get_jsonp(
            "/cgi-bin/srun_portal",
            params={
                "action": "logout",
                "username": full_username,
                "ip": ip,
                "ac_id": ac_id,
            },
            timeout=timeout,
            idempotent=False,
        )
        ok = str(res.get("error") or "").lower() == "ok" or str(res.get("res") or "").lower() == "ok"
        return ok, f"下线结果: {translate_srun_error(res)}", res


# ---------------------------------------------------------------------------
# Config & Hot-Reload (credential-bound DPAPI v2)
# ---------------------------------------------------------------------------
def _make_cred_entropy(portal_url: str, username: str, domain: str) -> bytes:
    return f"ShengdaSrunV2|{portal_url}|{username}|{domain}".encode("utf-8")


def _cred_fingerprint(cfg: dict) -> str:
    raw = (
        f"{cfg.get('portal_url', '')}\0"
        f"{cfg.get('username', '')}\0"
        f"{cfg.get('domain', '')}\0"
        f"{cfg.get('password', '')}"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _validate_ac_id_value(raw_ac) -> str:
    if raw_ac is None:
        return DEFAULT_AC_ID
    if isinstance(raw_ac, bool) or not isinstance(raw_ac, (str, int)):
        raise ValueError("配置文件中的 ac_id 必须是 'auto' 或整数")
    ac = str(raw_ac).strip() or DEFAULT_AC_ID
    if ac.lower() == "auto":
        return "auto"
    if not ac.isdigit():
        raise ValueError(f"配置文件中的 ac_id 非法: {ac}")
    return ac


def _validate_interval_value(raw_iv) -> int:
    if isinstance(raw_iv, bool) or not isinstance(raw_iv, int):
        raise ValueError("配置文件中的 check_interval 必须是整数（5-86400 秒）")
    if not (5 <= raw_iv <= 86400):
        raise ValueError("配置文件中的 check_interval 必须在 5 到 86400 秒之间")
    return raw_iv


def load_config(config_path: Path = CONFIG_PATH, warn_fn=None) -> dict:
    if not config_path.exists():
        raise FileNotFoundError(
            f"未找到配置文件 {config_path.name}，请先运行「1_配置账号.bat」"
        )
    with config_path.open("r", encoding="utf-8") as f:
        raw = json.load(f)
    if not isinstance(raw, dict):
        raise ValueError("配置文件格式错误：根节点必须是 JSON 对象")

    raw_user = raw.get("username")
    if not isinstance(raw_user, str) or not raw_user.strip():
        raise ValueError("配置文件缺少有效 username")
    username = raw_user.strip()

    raw_dom = raw.get("domain", "")
    if raw_dom is None:
        domain = ""
    elif isinstance(raw_dom, str):
        domain = raw_dom
    else:
        raise ValueError("配置文件中的 domain 必须是字符串")

    portal_url = validate_portal_url(str(raw.get("portal_url") or DEFAULT_PORTAL_URL))
    ac_id = _validate_ac_id_value(raw.get("ac_id", DEFAULT_AC_ID))
    interval = _validate_interval_value(raw.get("check_interval", DEFAULT_INTERVAL))

    plaintext_pw = False
    if raw.get("password_dpapi"):
        enc_val = raw["password_dpapi"]
        if not isinstance(enc_val, str):
            raise ValueError("配置文件中的 password_dpapi 格式非法")
        cred_ver = raw.get("cred_version")
        if cred_ver == 2:
            try:
                dec = dpapi_decrypt(enc_val, entropy=_make_cred_entropy(portal_url, username, domain))
                payload = json.loads(dec)
            except Exception as exc:
                raise ValueError(
                    "目标网关或账号与已加密凭据绑定不一致，已暂停自动认证，请运行「1_配置账号.bat」重新确认"
                ) from exc
            if (
                not isinstance(payload, dict)
                or payload.get("v") != 2
                or payload.get("portal_url") != portal_url
                or payload.get("username") != username
                or payload.get("domain") != domain
                or not isinstance(payload.get("password"), str)
                or payload["password"] == ""
            ):
                raise ValueError(
                    "目标网关或账号与已加密凭据绑定不一致，已暂停自动认证，请运行「1_配置账号.bat」重新确认"
                )
            password = payload["password"]
        else:
            # 仅允许未绑定的旧版 v1 DPAPI 凭据用于默认升达网关，严禁将旧密文发送到未确认的新目标网关
            if portal_url != DEFAULT_PORTAL_URL:
                raise ValueError(
                    "检测到旧版未绑定网关的加密凭据指向自定义网关，已禁止自动认证，请运行「1_配置账号.bat」重新确认目标网关"
                )
            try:
                password = dpapi_decrypt(enc_val)
            except Exception as exc:
                raise ValueError("凭据解密失败，请重新运行「1_配置账号.bat」") from exc
            if not isinstance(password, str) or password == "":
                raise ValueError("配置文件缺少有效密码，请重新运行「1_配置账号.bat」")
    elif "password" in raw:
        raw_pw = raw["password"]
        if not isinstance(raw_pw, str) or raw_pw == "":
            raise ValueError("配置文件中的明文 password 必须是非空字符串")
        password = raw_pw
        plaintext_pw = True
        msg = "警告：检测到配置文件使用明文 password 字段，建议运行「1_配置账号.bat」迁移为绑定网关的 DPAPI 加密"
        if warn_fn is not None:
            warn_fn(msg)
    else:
        raise ValueError("配置文件缺少有效密码，请重新运行「1_配置账号.bat」")

    return {
        "username": username,
        "password": password,
        "portal_url": portal_url,
        "ac_id": ac_id,
        "domain": domain,
        "check_interval": interval,
        "_plaintext_password": plaintext_pw,
    }


def save_config(
    username: str,
    password: str,
    check_interval: int = DEFAULT_INTERVAL,
    portal_url: str = DEFAULT_PORTAL_URL,
    ac_id: str = DEFAULT_AC_ID,
    domain: str = "",
    config_path: Path = CONFIG_PATH,
) -> None:
    if not isinstance(username, str) or not username.strip():
        raise ValueError("username 不能为空")
    if not isinstance(password, str) or password == "":
        raise ValueError("password 不能为空")
    if not isinstance(domain, str):
        raise ValueError("domain 必须是字符串")
    clean_user = username.strip()
    clean_url = validate_portal_url(portal_url)
    clean_ac = _validate_ac_id_value(ac_id)
    clean_iv = _validate_interval_value(check_interval)
    bound_blob = json.dumps(
        {
            "v": 2,
            "portal_url": clean_url,
            "username": clean_user,
            "domain": domain,
            "password": password,
        },
        separators=(",", ":"),
        ensure_ascii=False,
    )
    obj = {
        "cred_version": 2,
        "username": clean_user,
        "password_dpapi": dpapi_encrypt(
            bound_blob, entropy=_make_cred_entropy(clean_url, clean_user, domain)
        ),
        "portal_url": clean_url,
        "ac_id": clean_ac,
        "domain": domain,
        "check_interval": clean_iv,
    }
    tmp_path = config_path.with_suffix(".json.tmp")
    with tmp_path.open("w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, config_path)


def get_config_mtime_ns(config_path: Path = CONFIG_PATH) -> int | None:
    try:
        return config_path.stat().st_mtime_ns
    except FileNotFoundError:
        return None


def reload_config_if_changed(
    cfg: dict,
    state: dict,
    logger,
    config_path: Path = CONFIG_PATH,
    client: DirectHttpClient | None = None,
) -> tuple[dict, bool]:
    """区分临时占用、文件移除与内容校验失败，仅在新配置实际成功加载后才更新生效版本，且仅凭据变化才重置保护。"""
    cur_mtime = get_config_mtime_ns(config_path)
    if cur_mtime is None:
        streak = int(state.get("config_missing_streak", 0)) + 1
        state["config_missing_streak"] = streak
        state["config_retry_pending"] = False
        if streak >= 2 and state.get("auth_paused_code") != "config_missing":
            state["auth_paused_code"] = "config_missing"
            state["auth_paused_reason"] = "配置文件已移除或不存在，已暂停自动认证"
            state["auth_paused_cred_fp"] = state.get("cred_fp") or _cred_fingerprint(cfg)
            state["pause_logged"] = None
            logger.error("检测到配置文件持续缺失，已暂停自动认证直到恢复有效配置")
        return cfg, False

    state["config_missing_streak"] = 0
    retry_pending = bool(state.get("config_retry_pending"))
    if (
        not retry_pending
        and cur_mtime == state.get("config_mtime_ns")
        and state.get("auth_paused_code") != "config_missing"
    ):
        return cfg, False
    if not retry_pending and cur_mtime == state.get("last_failed_mtime_ns"):
        return cfg, False

    try:
        new_cfg = load_config(config_path, warn_fn=lambda m: logger.warning("%s", m))
        if new_cfg.get("_plaintext_password") and new_cfg["portal_url"] != cfg["portal_url"]:
            raise ValueError(
                "明文配置禁止热切换目标网关，请运行「1_配置账号.bat」重新确认并加密保存"
            )
        if client is not None:
            client.set_portal(new_cfg["portal_url"])
    except FileNotFoundError:
        state["config_retry_pending"] = True
        return cfg, False
    except PermissionError as exc:
        retries = int(state.get("config_retry_count", 0)) + 1
        state["config_retry_count"] = retries
        state["config_retry_pending"] = retries <= 20
        if retries in (1, 5, 20):
            logger.warning("配置文件暂时被占用（第 %d 次重试中）: %s", retries, exc)
        return cfg, False
    except Exception as exc:
        logger.error("检测到配置文件变动但校验失败，继续沿用原有有效配置: %s", exc)
        state["last_failed_mtime_ns"] = cur_mtime
        state["config_retry_pending"] = False
        state["config_retry_count"] = 0
        return cfg, False

    new_fp = _cred_fingerprint(new_cfg)
    old_fp = state.get("cred_fp") or _cred_fingerprint(cfg)
    state["config_mtime_ns"] = cur_mtime
    state["last_failed_mtime_ns"] = None
    state["config_retry_pending"] = False
    state["config_retry_count"] = 0
    state["config_missing_streak"] = 0
    state["cred_fp"] = new_fp

    if state.get("auth_paused_code") == "config_missing":
        state["auth_paused_code"] = None
        state["auth_paused_reason"] = None
        state["auth_paused_cred_fp"] = None
        state["pause_logged"] = None

    cred_changed = new_fp != old_fp
    if cred_changed:
        state["fail_streak"] = 0
        state["unreachable_streak"] = 0
        state["net_state"] = None
        state["auth_paused_reason"] = None
        state["auth_paused_code"] = None
        state["auth_paused_cred_fp"] = None
        state["pause_logged"] = None
        state["auth_blocked_until"] = 0.0
        state["auth_blocked_cred_fp"] = None
        state["transient_blocked_until"] = 0.0
        _AC_ID_CACHE.clear()
        logger.info(
            "已热重载新凭据配置 (学号=%s, 检查间隔=%ss, ac_id=%s, 网关=%s)",
            mask_username(new_cfg["username"]),
            new_cfg["check_interval"],
            new_cfg["ac_id"],
            new_cfg["portal_url"],
        )
    else:
        if new_cfg.get("ac_id") != cfg.get("ac_id"):
            _AC_ID_CACHE.clear()
        logger.info(
            "已热重载普通配置（凭据未变，现有认证保护状态已保留；检查间隔=%ss, ac_id=%s）",
            new_cfg["check_interval"],
            new_cfg["ac_id"],
        )
    return new_cfg, True


# ---------------------------------------------------------------------------
# 4-in-1 Win32 Kernel Event Bus & Adaptive Route-Ready Probe
# ---------------------------------------------------------------------------
class KernelEventBus:
    """持久化四合一 Win32 内核事件总线（停机 + 网络/路由 + 休眠唤醒 + 目录变更）。"""

    def __init__(
        self,
        config_path: Path = CONFIG_PATH,
        stop_event_name: str = STOP_EVENT_NAME,
    ) -> None:
        self.config_path = Path(config_path)
        self.stop_event_name = stop_event_name
        self.ev_stop = None
        self.ev_net = None
        self.ev_pwr = None
        self.h_dir = None
        self._h_if_reg = None
        self._h_rt_reg = None
        self._h_pwr_reg = None
        self._cb_net = None
        self._cb_pwr = None
        self._handles: list[tuple[str, int]] = []
        self._handle_array = None
        self._closed = False
        self._init_handles()

    def _init_handles(self) -> None:
        if os.name != "nt":
            return
        self.ev_stop = _kernel32.CreateEventW(None, True, False, self.stop_event_name)
        if self.ev_stop:
            _kernel32.ResetEvent(self.ev_stop)
            self._handles.append(("stop", self.ev_stop))

        self.ev_net = _kernel32.CreateEventW(None, False, False, None)
        if self.ev_net:
            ev_net_h = self.ev_net

            @_NET_CB_TYPE
            def _on_net(_ctx, _row, _ntype):
                _kernel32.SetEvent(ev_net_h)

            self._cb_net = _on_net
            h_if = ctypes.wintypes.HANDLE()
            if (
                _iphlpapi.NotifyIpInterfaceChange(
                    0, ctypes.cast(_on_net, ctypes.c_void_p), None, False, ctypes.byref(h_if)
                )
                == 0
            ):
                self._h_if_reg = h_if
            h_rt = ctypes.wintypes.HANDLE()
            if (
                _iphlpapi.NotifyRouteChange2(
                    0, ctypes.cast(_on_net, ctypes.c_void_p), None, False, ctypes.byref(h_rt)
                )
                == 0
            ):
                self._h_rt_reg = h_rt
            if self._h_if_reg or self._h_rt_reg:
                self._handles.append(("network_change", self.ev_net))

        self.ev_pwr = _kernel32.CreateEventW(None, False, False, None)
        if self.ev_pwr:
            ev_pwr_h = self.ev_pwr

            @_POWER_CB_TYPE
            def _on_pwr(_ctx, _ptype, _setting):
                _kernel32.SetEvent(ev_pwr_h)
                return 0

            self._cb_pwr = _on_pwr
            params = _DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS(
                ctypes.cast(_on_pwr, ctypes.c_void_p), None
            )
            h_pwr = ctypes.wintypes.HANDLE()
            if (
                _powrprof.PowerRegisterSuspendResumeNotification(
                    2, ctypes.byref(params), ctypes.byref(h_pwr)
                )
                == 0
            ):
                self._h_pwr_reg = h_pwr
                self._handles.append(("wake", self.ev_pwr))

        watch_dir = str(self.config_path.parent)
        # FILE_NOTIFY_CHANGE_FILE_NAME (0x1) | FILE_NOTIFY_CHANGE_LAST_WRITE (0x10)
        h_dir = _kernel32.FindFirstChangeNotificationW(watch_dir, False, 0x10 | 0x01)
        if h_dir and h_dir not in (-1, 0xFFFFFFFFFFFFFFFF):
            self.h_dir = h_dir
            self._handles.append(("config_changed", h_dir))

        if self._handles:
            arr_t = ctypes.wintypes.HANDLE * len(self._handles)
            self._handle_array = arr_t(*(h for _, h in self._handles))

    def __enter__(self) -> "KernelEventBus":
        return self

    def __exit__(self, *args) -> None:
        self.close()

    def is_stop_signaled(self) -> bool:
        if os.name != "nt" or not self.ev_stop:
            return False
        return _kernel32.WaitForSingleObject(self.ev_stop, 0) == 0

    def wait_stop(self, seconds: float) -> bool:
        """可被优雅停止事件毫秒级打断的等待；若收到停止信号返回 True。"""
        total = max(0.01, float(seconds))
        if os.name != "nt" or not self.ev_stop:
            time.sleep(total)
            return False
        return _kernel32.WaitForSingleObject(self.ev_stop, max(1, int(total * 1000))) == 0

    def wait(self, seconds: float, last_mtime_ns: int | None = None) -> str:
        """零轮询内核等待；自动过滤同目录日志文件写入导致的误唤醒。"""
        total = max(0.01, float(seconds))
        if os.name != "nt" or not self._handles or self._handle_array is None:
            time.sleep(total)
            return "timeout"

        end_mono = time.monotonic() + total
        n = len(self._handles)
        while True:
            rem_ms = max(1, int((end_mono - time.monotonic()) * 1000))
            rc = _kernel32.WaitForMultipleObjects(n, self._handle_array, False, rem_ms)
            if rc == 258:  # WAIT_TIMEOUT
                return "timeout"
            if 0 <= rc < n:
                kind, handle = self._handles[rc]
                if kind == "config_changed":
                    _kernel32.FindNextChangeNotification(handle)
                    if last_mtime_ns is not None:
                        cur = get_config_mtime_ns(self.config_path)
                        if cur is None or cur == last_mtime_ns:
                            # 忽略同目录 srun_autologin.log 等非配置写入
                            if time.monotonic() >= end_mono:
                                return "timeout"
                            continue
                    return "config_changed"
                return kind
            return "timeout"

    def close(self) -> None:
        if self._closed or os.name != "nt":
            return
        self._closed = True
        if self._h_if_reg:
            try:
                _iphlpapi.CancelMibChangeNotify2(self._h_if_reg)
            except Exception:
                pass
            self._h_if_reg = None
        if self._h_rt_reg:
            try:
                _iphlpapi.CancelMibChangeNotify2(self._h_rt_reg)
            except Exception:
                pass
            self._h_rt_reg = None
        if self._h_pwr_reg:
            try:
                _powrprof.PowerUnregisterSuspendResumeNotification(self._h_pwr_reg)
            except Exception:
                pass
            self._h_pwr_reg = None
        if self.h_dir:
            try:
                _kernel32.FindCloseChangeNotification(self.h_dir)
            except Exception:
                pass
            self.h_dir = None
        for h_attr in ("ev_net", "ev_pwr", "ev_stop"):
            h = getattr(self, h_attr, None)
            if h:
                try:
                    _kernel32.CloseHandle(h)
                except Exception:
                    pass
                setattr(self, h_attr, None)
        self._cb_net = None
        self._cb_pwr = None
        self._handles.clear()
        self._handle_array = None


def wait_gateway_ready(
    client: DirectHttpClient, bus: KernelEventBus | None = None, max_wait: float = 2.0
) -> bool:
    """自适应网关路由就绪探测（每步均可被停止事件立即打断，路由就绪即 ~50ms 触发并预热 socket）。"""
    schedule = (0.05, 0.12, 0.25, 0.45, 0.70)
    elapsed = 0.0
    for step in schedule:
        if bus is not None:
            if bus.wait_stop(step) or bus.is_stop_signaled():
                return False
        else:
            time.sleep(step)
        elapsed += step
        if bus is not None and bus.is_stop_signaled():
            return False
        if client.probe_and_warm(timeout=0.35):
            return not (bus is not None and bus.is_stop_signaled())
        if elapsed >= max_wait:
            break
    return False


def wait_for_next_check(
    seconds: float,
    logger,
    config_path: Path = CONFIG_PATH,
    last_mtime_ns: int | None = None,
    debounce_sec: float = 0.0,
    use_net_events: bool = True,
    stop_event_name: str = STOP_EVENT_NAME,
) -> str:
    """单次等待辅助函数（供自检与单元测试使用）。"""
    if os.name != "nt" or not use_net_events:
        time.sleep(max(0.01, float(seconds)))
        return "timeout"
    with KernelEventBus(config_path=config_path, stop_event_name=stop_event_name) as bus:
        reason = bus.wait(seconds, last_mtime_ns=last_mtime_ns)
        if reason in ("network_change", "wake") and debounce_sec > 0:
            bus.wait_stop(debounce_sec)
        return reason


# ---------------------------------------------------------------------------
# Daemon loop (stateful transition logging, auth cooldown & fatal pause)
# ---------------------------------------------------------------------------
def _fatal_error_category(res: dict) -> tuple[str, str]:
    blob = " ".join(
        str(res.get(k) or "")
        for k in ("ecode", "error", "error_msg", "ploy_msg", "suc_msg")
    ).upper()
    if "E2533" in blob:
        return "lockout", "因连续密码错误已被网关临时限制，请先核对新密码并运行「1_配置账号.bat」"
    if "E2553" in blob or "PASSWORD_ERROR" in blob or "E2531" in blob or "USERID ERROR" in blob or "USER_NOT_FOUND" in blob:
        return "credential", "请重新运行「1_配置账号.bat」修正学号或密码后自动恢复"
    if "E2616" in blob or "ARREARS" in blob:
        return "arrears", "账号已欠费，请先充值缴费后再重启后台或更新配置恢复"
    if any(k in blob for k in ("E2606", "E2534", "E2535", "E2536", "E2844")):
        return "disabled", "账号或认证服务当前不可用/被禁用，请联系学校网络中心处理后再恢复"
    if any(k in blob for k in ("E2611", "E2614", "E2615")):
        return "binding", "设备/MAC/IP 绑定校验不通过，请使用绑定设备登录或前往自助服务解绑"
    if "USER_MUST_MODIFY_PASSWORD" in blob:
        return "modify_password", "请先前往学校自助服务修改密码，再运行「1_配置账号.bat」更新凭据"
    return "fatal", "请排查账号状态或运行「1_配置账号.bat」更新凭据后自动恢复"


def _handle_auth_failure(
    state: dict,
    res: dict,
    last_msg: str,
    cfg: dict,
    logger,
    mono_fn,
) -> float:
    interval = float(cfg["check_interval"])
    last_kind = classify_auth_error(res if isinstance(res, dict) else {})
    if last_kind == "rate_limit":
        state["auth_blocked_until"] = mono_fn() + 12.0
        state["auth_blocked_cred_fp"] = _cred_fingerprint(cfg)
        logger.warning("%s（12 秒认证冷却期后重试）", last_msg)
        return 12.0

    streak = int(state.get("fail_streak", 0)) + 1
    state["fail_streak"] = streak

    if last_kind == "fatal":
        cat, hint = _fatal_error_category(res if isinstance(res, dict) else {})
        state["auth_paused_reason"] = last_msg
        state["auth_paused_code"] = cat
        state["auth_paused_cred_fp"] = _cred_fingerprint(cfg)
        state["pause_logged"] = last_msg
        state["auth_blocked_until"] = float("inf")
        state["auth_blocked_cred_fp"] = _cred_fingerprint(cfg)
        logger.error("%s（已自动暂停后续登录：%s）", last_msg, hint)
        return interval

    if last_kind == "device_limit":
        backoff = min(60.0 * (2 ** min(streak - 1, 2)), 240.0)
        state["auth_blocked_until"] = mono_fn() + backoff
        state["auth_blocked_cred_fp"] = _cred_fingerprint(cfg)
        logger.warning("%s（%.0f 秒认证冷却期后重试，请在自助服务或其他设备下线多余终端）", last_msg, backoff)
        return backoff

    backoff = min(5.0 * (2 ** min(streak - 1, 5)), 120.0)
    state["transient_blocked_until"] = mono_fn() + backoff
    logger.warning("%s（连续失败 %d 次，%.0f 秒后退避重试）", last_msg, streak, backoff)
    return backoff


def daemon_step(
    cfg: dict,
    state: dict,
    logger,
    check_fn=check_online,
    login_fn=login,
    sleep_fn=time.sleep,
    mono_fn=time.monotonic,
    stop_check_fn=None,
) -> float:
    """执行一轮在线检查与必要的重连，严格区分会话归属、网络唤醒与认证保护。"""
    interval = float(cfg["check_interval"])
    portal_url = cfg["portal_url"]
    if stop_check_fn is not None and stop_check_fn():
        return 0.0

    if state.get("auth_paused_code") == "config_missing":
        paused_reason = state.get("auth_paused_reason") or "配置文件已移除"
        if state.get("pause_logged") != paused_reason:
            logger.error("自动认证已暂停（%s），请恢复有效配置后自动恢复", paused_reason)
            state["pause_logged"] = paused_reason
        return interval

    try:
        online, info = check_fn(portal_url)
    except Exception as exc:
        streak = int(state.get("unreachable_streak", 0)) + 1
        state["unreachable_streak"] = streak
        backoff = min(interval * (2 ** min(streak - 1, 3)), 300.0)
        if state.get("net_state") != "unreachable":
            logger.warning(
                "无法连接校园网网关 %s（%s），将按指数退避等待 %.0f 秒并在网络恢复时立即唤醒",
                portal_url,
                translate_network_error(exc),
                backoff,
            )
            state["net_state"] = "unreachable"
        return backoff

    state["unreachable_streak"] = 0
    verdict = classify_online_check(online, info, cfg)

    if verdict == "online_self":
        state["fail_streak"] = 0
        state["auth_paused_reason"] = None
        state["auth_paused_code"] = None
        state["auth_paused_cred_fp"] = None
        state["pause_logged"] = None
        state["auth_blocked_until"] = 0.0
        state["auth_blocked_cred_fp"] = None
        state["transient_blocked_until"] = 0.0
        if state.get("net_state") != "online":
            ip = mask_ip(str(info.get("online_ip") or "-"))
            user = mask_username(str(info.get("user_name") or cfg["username"]))
            logger.info("校园网已在线 (账号=%s, IP=%s)", user, ip)
            state["net_state"] = "online"
        return interval

    if verdict == "other_user":
        if state.get("net_state") != "other_user":
            other_u = mask_username(str(info.get("user_name") or ""))
            ip = mask_ip(str(info.get("online_ip") or "-"))
            logger.warning(
                "检测到当前设备已被其他账号登录 (在线账号=%s, IP=%s)，本工具保持只读待命，未覆盖或解除现有认证保护",
                other_u,
                ip,
            )
            state["net_state"] = "other_user"
        return interval

    if verdict in ("unknown_identity", "unknown"):
        if state.get("net_state") != "unknown":
            logger.warning("网关返回信息不足以核实当前账号归属，保持只读观察，不擅自触发登录或清理")
            state["net_state"] = "unknown"
        return interval

    if verdict == "gateway_error":
        state["net_state"] = "offline"
        paused_reason = state.get("auth_paused_reason")
        if paused_reason:
            if state.get("pause_logged") != paused_reason:
                logger.error("自动认证已暂停（%s），请排查或更新凭据后恢复", paused_reason)
                state["pause_logged"] = paused_reason
            return interval
        err_zh = translate_srun_error(info)
        return _handle_auth_failure(state, info, f"状态查询返回异常: {err_zh}", cfg, logger, mono_fn)

    # verdict == "offline"
    if state.get("net_state") != "offline":
        err_zh = translate_srun_error(info)
        logger.info("检测到未认证或已掉线（%s）", err_zh)
        state["net_state"] = "offline"

    # 1. 若因密码错误/欠费/禁用等致命原因已暂停自动认证，不再发送任何登录请求
    paused_reason = state.get("auth_paused_reason")
    if paused_reason:
        if state.get("pause_logged") != paused_reason:
            logger.error(
                "自动认证已暂停（%s），请处理后运行「1_配置账号.bat」更新凭据恢复",
                paused_reason,
            )
            state["pause_logged"] = paused_reason
        return interval

    # 2. 若尚在设备上限/频率限制或临时退避冷却期内，网络唤醒只允许查状态，禁止绕过冷却提交登录
    now_mono = mono_fn()
    blocked_until = float(state.get("auth_blocked_until") or 0.0)
    if now_mono < blocked_until:
        return max(1.0, blocked_until - now_mono)
    transient_until = float(state.get("transient_blocked_until") or 0.0)
    if now_mono < transient_until:
        return max(1.0, transient_until - now_mono)

    if stop_check_fn is not None and stop_check_fn():
        return 0.0

    prev_fail = int(state.get("fail_streak", 0))
    attempts = (1, 2) if prev_fail == 0 else (1,)
    last_res: dict = {}
    last_msg = "登录失败"
    non_retriable_err_keys = {
        "other_user_online",
        "verify_uncertain",
        "verify_failed",
        "ip_mismatch",
        "reauth_dm_error",
        "reauth_login_error",
        "auth_busy",
        "stopped",
    }

    for attempt in attempts:
        if stop_check_fn is not None and stop_check_fn():
            return 0.0
        try:
            ok, msg, res = login_fn(cfg)
            if ok:
                state["fail_streak"] = 0
                state["auth_paused_reason"] = None
                state["auth_paused_code"] = None
                state["auth_paused_cred_fp"] = None
                state["pause_logged"] = None
                state["auth_blocked_until"] = 0.0
                state["auth_blocked_cred_fp"] = None
                state["transient_blocked_until"] = 0.0
                logger.info(msg)
                state["net_state"] = "online"
                return interval
            last_res = res if isinstance(res, dict) else {}
            last_msg = msg
            if last_res.get("error") == "stopped":
                return 0.0
            last_kind = classify_auth_error(last_res)
            if last_kind in ("fatal", "rate_limit", "device_limit"):
                break
            if last_res.get("error") in non_retriable_err_keys:
                logger.warning("第 %d 次%s", attempt, msg)
                break
            logger.warning("第 %d 次%s", attempt, msg)
        except (TimeoutError, socket.timeout) as exc:
            # 请求可能已送达网关后读取响应超时：先只读核验在线状态，绝不直接重发登录
            last_res = {}
            last_msg = f"登录请求响应超时: {translate_network_error(exc)}"
            logger.warning("第 %d 次%s（正在只读核验是否已实际生效）", attempt, last_msg)
            try:
                v_on, v_info = check_fn(portal_url)
                if classify_online_check(v_on, v_info, cfg) == "online_self":
                    state["fail_streak"] = 0
                    state["transient_blocked_until"] = 0.0
                    logger.info(
                        "只读核验确认账号已在线 (IP=%s)",
                        mask_ip(str(v_info.get("online_ip") or "-")),
                    )
                    state["net_state"] = "online"
                    return interval
            except Exception:
                pass
            break
        except Exception as exc:
            last_res = {}
            last_msg = f"登录请求异常: {translate_network_error(exc)}"
            logger.warning("第 %d 次%s", attempt, last_msg)

        if attempt == 1 and len(attempts) > 1:
            if stop_check_fn is not None and stop_check_fn():
                return 0.0
            stopped = sleep_fn(3)
            if stopped is True or (stop_check_fn is not None and stop_check_fn()):
                return 0.0

    return _handle_auth_failure(state, last_res, last_msg, cfg, logger, mono_fn)


def _sleep_or_wake(seconds: float, logger) -> None:
    wait_for_next_check(seconds, logger)


def run_daemon(logger=None) -> int:
    log = logger or setup_logger(to_console=False)
    initial_mtime = get_config_mtime_ns()
    try:
        cfg = load_config(warn_fn=lambda m: log.warning("%s", m))
    except Exception as exc:
        log.error("启动失败: %s", exc)
        return 1

    handle = acquire_daemon_mutex()
    if handle is None:
        log.info("后台保活进程已在运行，跳过重复启动")
        return 0

    ev_ready = None
    if os.name == "nt":
        ev_ready = _kernel32.CreateEventW(None, True, False, READY_EVENT_NAME)
        if ev_ready:
            _kernel32.ResetEvent(ev_ready)

    cli = _get_client(cfg["portal_url"])
    log.info(
        "升达校园网自动认证后台保活已启动 (安装标识=%s, 网关=%s, 检查间隔=%ss, ac_id=%s, 已开启零轮询内核事件总线与长连接复用)",
        INSTALL_ID[:6],
        cfg["portal_url"],
        cfg["check_interval"],
        cfg["ac_id"],
    )
    state: dict = {
        "net_state": None,
        "fail_streak": 0,
        "unreachable_streak": 0,
        "auth_paused_reason": None,
        "auth_paused_code": None,
        "auth_paused_cred_fp": None,
        "pause_logged": None,
        "auth_blocked_until": 0.0,
        "auth_blocked_cred_fp": None,
        "transient_blocked_until": 0.0,
        "config_mtime_ns": initial_mtime,
        "last_failed_mtime_ns": None,
        "config_retry_pending": False,
        "config_retry_count": 0,
        "config_missing_streak": 0,
        "cred_fp": _cred_fingerprint(cfg),
    }
    try:
        with KernelEventBus(config_path=CONFIG_PATH, stop_event_name=STOP_EVENT_NAME) as bus:
            if os.name == "nt" and ev_ready:
                _kernel32.SetEvent(ev_ready)
            while True:
                if bus.is_stop_signaled():
                    log.info("收到优雅停止信号，后台保活已停止")
                    return 0
                try:
                    cfg, _ = reload_config_if_changed(cfg, state, log, client=cli)
                    wait_sec = daemon_step(
                        cfg,
                        state,
                        log,
                        check_fn=lambda url: check_online(url, client=cli),
                        login_fn=lambda c: login(
                            c,
                            client=cli,
                            stop_check_fn=bus.is_stop_signaled,
                            sleep_fn=bus.wait_stop,
                        ),
                        sleep_fn=bus.wait_stop,
                        stop_check_fn=bus.is_stop_signaled,
                    )
                    if bus.is_stop_signaled():
                        log.info("收到优雅停止信号，后台保活已停止")
                        return 0
                    if state.get("config_retry_pending"):
                        wait_sec = min(wait_sec, 0.5)
                    watch_mtime = state.get("last_failed_mtime_ns") or state.get("config_mtime_ns")
                    reason = bus.wait(wait_sec, last_mtime_ns=watch_mtime)
                    if reason == "stop" or bus.is_stop_signaled():
                        log.info("收到优雅停止信号，后台保活已停止")
                        return 0
                    if reason == "network_change":
                        log.info("检测到本机网络/路由变化，正在自适应探测网关状态")
                        cli.close()
                        _AC_ID_CACHE.clear()
                        state["unreachable_streak"] = 0
                        wait_gateway_ready(cli, bus)
                        if bus.is_stop_signaled():
                            log.info("收到优雅停止信号，后台保活已停止")
                            return 0
                    elif reason == "wake":
                        log.info("检测到系统刚从休眠/睡眠唤醒，立即探测校园网状态")
                        cli.close()
                        _AC_ID_CACHE.clear()
                        state["unreachable_streak"] = 0
                        wait_gateway_ready(cli, bus)
                        if bus.is_stop_signaled():
                            log.info("收到优雅停止信号，后台保活已停止")
                            return 0
                except KeyboardInterrupt:
                    raise
                except Exception as exc:
                    log.error("守护循环发生未预期异常（将在 30 秒后继续）: %s", exc)
                    if bus.wait(30.0, last_mtime_ns=state.get("config_mtime_ns")) == "stop":
                        log.info("收到优雅停止信号，后台保活已停止")
                        return 0
    except KeyboardInterrupt:
        log.info("收到退出信号，后台保活已停止")
        return 0
    finally:
        if os.name == "nt" and ev_ready:
            try:
                _kernel32.ResetEvent(ev_ready)
                _kernel32.CloseHandle(ev_ready)
            except Exception:
                pass
        cli.close()
        release_daemon_mutex(handle)


# ---------------------------------------------------------------------------
# CLI commands (zero argparse overhead)
# ---------------------------------------------------------------------------
def format_bytes(num_bytes: int | float) -> str:
    val = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} TB"


def format_duration(seconds: int | float) -> str:
    total = max(0, int(seconds))
    h, rem = divmod(total, 3600)
    m, s = divmod(rem, 60)
    return f"{h}小时{m}分{s}秒"


def cmd_setup(
    config_path: Path = CONFIG_PATH,
    input_fn=input,
    getpass_fn=None,
    test_network: bool = True,
    daemon_running_fn=is_daemon_running,
) -> int:
    if getpass_fn is None:
        import getpass

        getpass_fn = getpass.getpass

    print("==========================================")
    print("  郑州升达经贸管理学院 校园网自动认证配置")
    print("==========================================")
    existing_user = ""
    existing_interval = DEFAULT_INTERVAL
    existing_portal_url = DEFAULT_PORTAL_URL
    existing_ac_id = DEFAULT_AC_ID
    existing_domain = ""
    if config_path.exists():
        try:
            with config_path.open("r", encoding="utf-8") as f:
                old = json.load(f)
            if not isinstance(old, dict):
                raise ValueError("根节点必须是 JSON 对象")
            raw_u = old.get("username")
            if raw_u is not None and not isinstance(raw_u, str):
                raise ValueError("username 字段类型非法")
            existing_user = (raw_u or "").strip()
            existing_interval = _validate_interval_value(
                old.get("check_interval", DEFAULT_INTERVAL)
            )
            raw_url = old.get("portal_url")
            if raw_url is not None:
                if not isinstance(raw_url, str):
                    raise ValueError("portal_url 字段类型非法")
                if raw_url.strip():
                    existing_portal_url = validate_portal_url(raw_url)
            existing_ac_id = _validate_ac_id_value(old.get("ac_id", DEFAULT_AC_ID))
            raw_dom = old.get("domain", "")
            if raw_dom is not None and not isinstance(raw_dom, str):
                raise ValueError("domain 字段类型非法")
            existing_domain = raw_dom or ""
        except Exception as exc:
            print(f"[错误] 现有配置文件 {config_path.name} 已损坏或格式非法: {exc}", file=sys.stderr)
            print(
                "[保护] 为避免回落默认网关后将密码发送到未确认地址，已保留原文件且未作修改。",
                file=sys.stderr,
            )
            print("       请先人工修正或删除该文件后再运行「1_配置账号.bat」。", file=sys.stderr)
            return 1

    print(f"当前目标网关 : {existing_portal_url}")
    if existing_domain or existing_ac_id != DEFAULT_AC_ID:
        print(f"保留网关参数 : ac_id={existing_ac_id}, domain={existing_domain or '(空)'}")

    gw_raw = input_fn(f"目标认证网关 [回车确认 {existing_portal_url}]: ").strip()
    if gw_raw:
        try:
            target_portal_url = validate_portal_url(gw_raw)
        except ValueError as exc:
            print(f"[错误] 网关地址无效: {exc}", file=sys.stderr)
            return 1
        if target_portal_url != existing_portal_url:
            confirm = (
                input_fn(
                    f"[安全确认] 网关将变更 ({existing_portal_url} -> {target_portal_url})，"
                    "输入 yes 确认将账号凭据绑定到该目标: "
                )
                .strip()
                .lower()
            )
            if confirm != "yes":
                print("未输入 yes 确认目标网关变更，已取消配置，原配置文件未修改。")
                return 1
    else:
        target_portal_url = existing_portal_url

    prompt_user = f"请输入学号{f' [回车沿用 {existing_user}]' if existing_user else ''}: "
    while True:
        username = input_fn(prompt_user).strip()
        if not username and existing_user:
            username = existing_user
        if username:
            break
        print("学号不能为空，请重新输入。")

    print("提示：输入密码时屏幕不会显示字符，输完直接按回车即可。")
    while True:
        password = getpass_fn("请输入校园网密码: ")
        if password:
            break
        print("密码不能为空，请重新输入。")

    while True:
        interval_raw = input_fn(f"掉线检查间隔（秒，5-86400，默认 {existing_interval}）: ").strip()
        if not interval_raw:
            check_interval = existing_interval
            break
        try:
            check_interval = _validate_interval_value(int(interval_raw))
            break
        except ValueError:
            print("输入无效，请输入 5 到 86400 之间的整数。")

    save_config(
        username=username,
        password=password,
        check_interval=check_interval,
        portal_url=target_portal_url,
        ac_id=existing_ac_id,
        domain=existing_domain,
        config_path=config_path,
    )
    print(f"\n[OK] 已使用绑定网关的 Windows DPAPI 加密保存配置到: {config_path}")
    print(f"     认证目标网关: {target_portal_url} (ac_id={existing_ac_id})")
    if not test_network:
        return 0
    if daemon_running_fn():
        print("[提示] 检测到当前目录的后台保活正在运行，已移交后台瞬时热重载并统一执行认证验证（避免并发双登录）。")
        print("       可随后运行「3_查看状态与日志.bat」确认最终在线结果。")
        return 0

    cfg = load_config(config_path)
    print(f"\n正在检测认证网关 ({cfg['portal_url']}) 连通性...")
    try:
        online, info = check_online(cfg["portal_url"])
    except Exception as exc:
        print(f"[!] 暂时无法连接校园网网关 ({cfg['portal_url']}): {translate_network_error(exc)}")
        print("请确认已连接校园网 Wi-Fi 或网线后再运行「2_启动后台保活.bat」。")
        return 0

    verdict = classify_online_check(online, info, cfg)
    if verdict == "online_self":
        print(
            f"[OK] 当前校园网已在线 (账号: {mask_username(str(info.get('user_name') or cfg['username']))}, "
            f"IP: {mask_ip(str(info.get('online_ip') or '-'))})，网关通信正常！"
        )
        return 0
    if verdict == "other_user":
        print(
            f"[提示] 当前设备已被其他账号登录 (账号: {mask_username(str(info.get('user_name') or ''))})，"
            "配置已保存但未自动覆盖当前在线会话。"
        )
        return 1
    if verdict in ("unknown_identity", "unknown", "gateway_error"):
        print(f"[!] 网关返回状态无法核实当前归属 ({translate_srun_error(info)})，请稍后运行「3_查看状态与日志.bat」确认。")
        return 1

    print("当前未认证，正在用刚才保存的账号尝试登录验证...")
    ok, msg, _ = login(cfg)
    print(f"[{'OK' if ok else 'FAIL'}] {msg}")
    return 0 if ok else 1


def cmd_status() -> int:
    portal_url = DEFAULT_PORTAL_URL
    configured_ac_id = DEFAULT_AC_ID
    cfg_status = "未配置（请先运行 1_配置账号.bat）"
    cfg: dict | None = None
    cfg_ok = False
    plaintext_warn = False
    if CONFIG_PATH.exists():
        try:
            cfg = load_config()
            portal_url = cfg["portal_url"]
            configured_ac_id = cfg["ac_id"]
            plaintext_warn = bool(cfg.get("_plaintext_password"))
            cfg_ok = True
            cfg_status = (
                f"已配置 (学号: {cfg['username']}, 检查间隔: {cfg['check_interval']}秒, "
                f"ac_id: {configured_ac_id})"
            )
        except Exception as exc:
            cfg_status = f"配置文件异常: {exc}"

    daemon_running = is_daemon_running()
    startup_enabled = get_startup_lnk_path().exists()

    print("========== 升达校园网自动认证状态 ==========")
    print(f"安装标识 : {INSTALL_ID[:6]}")
    print(f"账号配置 : {cfg_status}")
    if plaintext_warn:
        print("[警告]   : 当前 config.json 使用明文密码，建议运行「1_配置账号.bat」转为 DPAPI 加密！")
    print(f"后台保活 : {'运行中' if daemon_running else '未运行'}")
    print(f"开机自启 : {'已开启' if startup_enabled else '未开启'}")
    print(f"认证网关 : {portal_url} (已绕过系统代理)")

    gateway_reachable = False
    cli = DirectHttpClient(portal_url)
    try:
        online, info = check_online(portal_url, client=cli)
        detected_ac = detect_ac_id(portal_url, configured_ac_id, client=cli)
        gateway_reachable = True
        print(f"探测ac_id: {detected_ac}")
        verdict = classify_online_check(online, info, cfg)
        if verdict == "online_self":
            print("网络状态 : 在线 (当前账号已认证)")
            print(f"当前账号 : {info.get('user_name') or '-'}")
            print(f"产品名称 : {info.get('products_name') or '-'}")
            print(f"本机 IP  : {info.get('online_ip') or '-'}")
            print(f"已用流量 : {format_bytes(info.get('sum_bytes') or 0)}")
            print(f"已用时长 : {format_duration(info.get('sum_seconds') or 0)}")
            print(f"账户余额 : {info.get('user_balance', 0)}")
        elif verdict == "other_user":
            print(f"网络状态 : 在线 (当前为其他账号 {info.get('user_name') or '-'} 登录，非本配置账号)")
            print(f"本机 IP  : {info.get('online_ip') or '-'}")
        elif verdict == "unknown_identity":
            print("网络状态 : 网关返回在线但缺少账号信息（归属未确认）")
            print(f"本机 IP  : {info.get('online_ip') or '-'}")
        elif verdict == "offline":
            print(f"网络状态 : 未认证/已掉线（{translate_srun_error(info)}）")
        else:
            print(f"网络状态 : 网关返回异常状态（{translate_srun_error(info)}）")
    except Exception as exc:
        print(f"网络状态 : 无法连接网关（{translate_network_error(exc)}）")
    finally:
        cli.close()
    print("============================================")
    return 0 if (cfg_ok and gateway_reachable) else 1


def cmd_wait_running(
    timeout_sec: float = 3.0,
    mutex_name: str = MUTEX_NAME,
    ready_event_name: str | None = None,
) -> int:
    """等待后台保活进程启动就绪（验证互斥量及可选的就绪事件）。"""
    deadline = time.monotonic() + max(0.1, float(timeout_sec))
    while True:
        if is_daemon_running(mutex_name) and (
            ready_event_name is None or is_daemon_ready(ready_event_name)
        ):
            return 0
        if time.monotonic() >= deadline:
            return 1
        time.sleep(0.05)


def cmd_stop() -> int:
    if not is_daemon_running():
        print("[提示] 当前目录下没有正在运行的校园网后台保活进程。")
        return 0
    t0 = time.perf_counter()
    signaled = signal_daemon_stop()
    if not signaled:
        print("[提示] 未检测到本目录内核停止事件，将尝试兜底停止。")
        return 2
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if not is_daemon_running():
            elapsed_ms = (time.perf_counter() - t0) * 1000
            print(f"[OK] 已优雅停止后台保活进程 (耗时 {elapsed_ms:.1f} ms)")
            return 0
        time.sleep(0.02)
    print("[提示] 后台进程未在 10 秒内退出，请使用兜底终止。")
    return 2


def cmd_once(
    config_path: Path = CONFIG_PATH,
    check_fn=None,
    login_fn=None,
    logger=None,
) -> int:
    log = logger or setup_logger(to_console=True)
    cfg = load_config(config_path, warn_fn=lambda m: log.warning("%s", m))
    cli = DirectHttpClient(cfg["portal_url"])
    try:
        chk = check_fn or (lambda url: check_online(url, client=cli))
        online, info = chk(cfg["portal_url"])
        verdict = classify_online_check(online, info, cfg)
        if verdict == "online_self":
            log.info(
                "当前账号已在线，无需重复登录 (账号=%s, IP=%s)",
                mask_username(str(info.get("user_name") or cfg["username"])),
                mask_ip(str(info.get("online_ip") or "-")),
            )
            return 0
        if verdict == "other_user":
            log.warning(
                "当前设备已被其他账号登录 (账号=%s, IP=%s)，未触发本配置账号登录",
                mask_username(str(info.get("user_name") or "")),
                mask_ip(str(info.get("online_ip") or "-")),
            )
            return 1
        if verdict in ("unknown_identity", "unknown", "gateway_error"):
            log.error(
                "网关状态查询未确认离线 (%s)，已取消本次登录",
                translate_srun_error(info),
            )
            return 1
        lfn = login_fn or (lambda c: login(c, client=cli))
        ok, msg, _ = lfn(cfg)
        if ok:
            log.info(msg)
            return 0
        log.error(msg)
        return 1
    finally:
        cli.close()


def cmd_logout() -> int:
    cfg = load_config()
    ok, msg, _ = logout(cfg)
    print(msg)
    return 0 if ok else 1


def cmd_tail_log(lines: int = 20) -> int:
    if not LOG_PATH.exists():
        print("(暂无日志记录，启动后台保活或单次认证后会生成日志)")
        return 0
    content = LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
    for line in content[-lines:]:
        print(line)
    return 0


def cmd_self_test(offline: bool = False) -> int:
    print("1. 检查零重型依赖瘦身状态...")
    bloated = [
        m
        for m in ("ssl", "_ssl", "urllib.request", "http.client", "logging", "argparse")
        if m in sys.modules
    ]
    assert not bloated, f"发现重型冗余模块: {bloated}"
    print(
        f"   模块精简校验通过 (已加载 {len(sys.modules)} 个模块，未引入 ssl/urllib.request/http.client/logging/argparse)。"
    )

    print("2. 检查 Windows DPAPI v2 绑定加解密...")
    sample = 'TestPass 123!@#"\'中文'
    entropy = _make_cred_entropy(DEFAULT_PORTAL_URL, "202000000000", "")
    enc = dpapi_encrypt(sample, entropy=entropy)
    dec = dpapi_decrypt(enc, entropy=entropy)
    assert dec == sample, "DPAPI v2 往返校验失败"
    mismatch_blocked = False
    try:
        dpapi_decrypt(enc, entropy=_make_cred_entropy("http://127.0.0.1:8080", "202000000000", ""))
    except Exception:
        mismatch_blocked = True
    assert mismatch_blocked, "DPAPI v2 未拦截目标网关变更"
    print("   DPAPI 加解密及网关绑定校验通过。")

    print("3. 检查 srun_bx1 与 rad_user_dm 签名算法...")
    p = build_login_payload("202000000000", "test_pw", "172.21.0.1", "abcdef123456")
    assert p["info"].startswith("{SRBX1}") and len(p["chksum"]) == 40 and len(p["hmd5"]) == 32
    dm = build_dm_logout_params("202000000000", "172.21.0.1", ts=1700000000)
    assert len(dm["sign"]) == 40
    print("   加密与签名格式校验通过。")

    if not offline:
        print("4. 只读实测校园网 Keep-Alive 直连（rad_user_info + ac_id探测 + get_challenge）...")
        cli = DirectHttpClient(DEFAULT_PORTAL_URL)
        try:
            online, info = check_online(DEFAULT_PORTAL_URL, client=cli)
            print(f"   rad_user_info 响应正常: online={online}, error={info.get('error')}")
            detected_ac = detect_ac_id(DEFAULT_PORTAL_URL, "auto", client=cli)
            print(f"   ac_id 自适应探测正常: ac_id={detected_ac}")
            probe_user = info.get("user_name") or "test"
            token, client_ip, ch_raw = get_challenge(
                DEFAULT_PORTAL_URL, probe_user, ip="", client=cli
            )
            print(
                f"   get_challenge 响应正常: client_ip={mask_ip(client_ip)}, token_len={len(token)}, srun_ver={ch_raw.get('srun_ver')}"
            )
        finally:
            cli.close()
    else:
        print("4. 离线模式跳过校园网实时网关探测。")

    print("5. 检查错误码中文翻译、日志脱敏与四合一独立内核事件总线...")
    assert "账号或密码错误" in translate_srun_error({"ecode": "E2553"})
    assert classify_auth_error({"ecode": "E2532"}) == "rate_limit"
    assert mask_username("202500001234") == "2025****1234"
    assert mask_username("123") == "***"
    assert mask_username("@example") == "***@example"
    assert mask_ip("172.21.10.20") == "172.21.*.*"
    isolated_stop = f"Local\\ShengdaSrunSelfTestStop_{os.getpid()}_{time.monotonic_ns()}"
    with KernelEventBus(config_path=CONFIG_PATH, stop_event_name=isolated_stop) as bus:
        registered = {k for k, _ in bus._handles}
        if os.name == "nt":
            expected_handles = {"stop", "network_change", "wake", "config_changed"}
            missing = expected_handles - registered
            assert not missing, f"KernelEventBus 缺少关键内核句柄: {missing}"
        reason = bus.wait(0.05)
        assert reason in ("timeout", "network_change", "wake", "config_changed")
    print(f"   错误码翻译、脱敏与独立 KernelEventBus 4 类句柄注册/等待正常 (wait={reason})。")

    print("[PASS] 全部自检项通过！")
    return 0


def _print_help() -> None:
    print(
        "用法: python srun_autologin.py [--setup | --once | --daemon | --status | --stop | --wait-running [秒] | --logout | --tail-log [N] | --self-test | --self-test-offline]"
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if not args:
        return cmd_status()
    cmd = args[0]
    try:
        if cmd in ("-h", "--help"):
            _print_help()
            return 0
        if cmd == "--setup":
            return cmd_setup()
        if cmd == "--once":
            return cmd_once()
        if cmd == "--daemon":
            return run_daemon()
        if cmd == "--status":
            return cmd_status()
        if cmd == "--stop":
            return cmd_stop()
        if cmd == "--wait-running":
            sec = float(args[1]) if len(args) > 1 else 3.0
            return cmd_wait_running(sec, mutex_name=MUTEX_NAME, ready_event_name=READY_EVENT_NAME)
        if cmd == "--logout":
            return cmd_logout()
        if cmd == "--tail-log":
            n = int(args[1]) if len(args) > 1 else 20
            return cmd_tail_log(n)
        if cmd == "--self-test":
            return cmd_self_test(offline=False)
        if cmd == "--self-test-offline":
            return cmd_self_test(offline=True)
        _print_help()
        return 2
    except Exception as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
