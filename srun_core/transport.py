# -*- coding: utf-8 -*-
"""网络传输层：HTTP/1.1 原始 Socket 长连接客户端与基于系统 WinHTTP 的零 OpenSSL HTTPS 客户端。"""

from __future__ import annotations

import ctypes
import ctypes.wintypes
import json
import os
import socket
import time

from .constants import (
    _IDLE_SOCKET_TTL,
    _MAX_HTTP_BODY,
    _URL_SAFE,
    DEFAULT_PORTAL_URL,
    USER_AGENT,
)
from .win32_api import _is_virtual_or_tun_ip, find_physical_ipv4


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
    """校验并标准化校园网网关 URL（支持 http:// 与经系统 CA 校验的 https:// 站点根地址）。"""
    raw = str(url or "").strip()
    if not raw:
        raise ValueError("网关地址不能为空")
    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        raise ValueError("网关地址包含非法空白或控制字符")
    low = raw.lower()
    if "://" in low:
        if low.startswith("https://"):
            scheme = "https"
            u = raw[8:]
        elif low.startswith("http://"):
            scheme = "http"
            u = raw[7:]
        else:
            raise ValueError(f"不支持的网关协议: {raw}")
    else:
        scheme = "http"
        u = raw

    if "?" in u or "#" in u:
        raise ValueError("网关地址不能包含查询参数或锚点，请只填写 http(s)://主机[:端口]")
    slash = u.find("/")
    if slash != -1:
        suffix = u[slash:]
        if suffix.strip("/") != "":
            raise ValueError("网关地址只需填写站点根地址 (http(s)://主机[:端口])，不支持附加子路径")
        hostport = u[:slash]
    else:
        hostport = u
    if not hostport or "@" in hostport or "\\" in hostport:
        raise ValueError(f"无效的网关主机地址: {raw}")

    default_port = 443 if scheme == "https" else 80
    if ":" in hostport:
        host, port_str = hostport.rsplit(":", 1)
        if not port_str.isdigit():
            raise ValueError(f"无效的网关端口: {port_str}")
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError(f"网关端口超出有效范围 (1-65535): {port}")
    else:
        host, port = hostport, default_port
    if not host or any(c in host for c in "/\\?#"):
        raise ValueError(f"无效的网关主机名: {raw}")
    return f"{scheme}://{host}" if port == default_port else f"{scheme}://{host}:{port}"


def _parse_portal_url(url: str) -> tuple[str, str, int, str]:
    normalized = validate_portal_url(url)
    if normalized.startswith("https://"):
        scheme = "https"
        default_port = 443
        u = normalized[8:]
    else:
        scheme = "http"
        default_port = 80
        u = normalized[7:]
    if ":" in u:
        host, port_str = u.rsplit(":", 1)
        port = int(port_str)
    else:
        host, port = u, default_port
    return scheme, host, port, "/"


def _parse_http_url(url: str) -> tuple[str, int, str]:
    _scheme, host, port, path = _parse_portal_url(url)
    return host, port, path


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
    """零依赖原始 Socket HTTP/1.1 Keep-Alive 直连客户端（含 12s 空闲回收与物理网卡回退）。"""

    scheme = "http"

    def __init__(
        self,
        portal_url: str = DEFAULT_PORTAL_URL,
        timeout: float = 5.0,
        idle_ttl: float = _IDLE_SOCKET_TTL,
    ) -> None:
        self.idle_ttl = float(idle_ttl)
        self.timeout = timeout
        self._sock: socket.socket | None = None
        self._last_used_mono: float = 0.0
        self.set_portal(portal_url)

    def set_portal(self, portal_url: str) -> None:
        scheme, host, port, _ = _parse_portal_url(portal_url)
        if scheme != "http":
            raise ValueError(f"DirectHttpClient 仅支持 http://，请使用 WinHttpClient 处理 {portal_url}")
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

    def _is_socket_fresh(self) -> bool:
        if self._sock is None:
            return False
        if (time.monotonic() - self._last_used_mono) >= self.idle_ttl:
            self.close()
            return False
        return True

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
        if self._is_socket_fresh():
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

        for attempt in (1, 2):
            reused = self._is_socket_fresh()
            if not idempotent and reused and (time.monotonic() - self._last_used_mono > 5.0):
                self.close()
                reused = False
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


if os.name == "nt":
    _winhttp = ctypes.windll.winhttp
    _HINTERNET = ctypes.c_void_p
    _winhttp.WinHttpOpen.argtypes = [
        ctypes.wintypes.LPCWSTR,
        ctypes.wintypes.DWORD,
        ctypes.wintypes.LPCWSTR,
        ctypes.wintypes.LPCWSTR,
        ctypes.wintypes.DWORD,
    ]
    _winhttp.WinHttpOpen.restype = _HINTERNET
    _winhttp.WinHttpSetTimeouts.argtypes = [
        _HINTERNET,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
    ]
    _winhttp.WinHttpSetTimeouts.restype = ctypes.wintypes.BOOL
    _winhttp.WinHttpConnect.argtypes = [
        _HINTERNET,
        ctypes.wintypes.LPCWSTR,
        ctypes.wintypes.WORD,
        ctypes.wintypes.DWORD,
    ]
    _winhttp.WinHttpConnect.restype = _HINTERNET
    _winhttp.WinHttpOpenRequest.argtypes = [
        _HINTERNET,
        ctypes.wintypes.LPCWSTR,
        ctypes.wintypes.LPCWSTR,
        ctypes.wintypes.LPCWSTR,
        ctypes.wintypes.LPCWSTR,
        ctypes.c_void_p,
        ctypes.wintypes.DWORD,
    ]
    _winhttp.WinHttpOpenRequest.restype = _HINTERNET
    _winhttp.WinHttpSetOption.argtypes = [
        _HINTERNET,
        ctypes.wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.wintypes.DWORD,
    ]
    _winhttp.WinHttpSetOption.restype = ctypes.wintypes.BOOL
    _winhttp.WinHttpSendRequest.argtypes = [
        _HINTERNET,
        ctypes.wintypes.LPCWSTR,
        ctypes.wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.wintypes.DWORD,
        ctypes.wintypes.DWORD,
        ctypes.c_size_t,
    ]
    _winhttp.WinHttpSendRequest.restype = ctypes.wintypes.BOOL
    _winhttp.WinHttpReceiveResponse.argtypes = [_HINTERNET, ctypes.c_void_p]
    _winhttp.WinHttpReceiveResponse.restype = ctypes.wintypes.BOOL
    _winhttp.WinHttpQueryHeaders.argtypes = [
        _HINTERNET,
        ctypes.wintypes.DWORD,
        ctypes.wintypes.LPCWSTR,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.wintypes.DWORD),
        ctypes.POINTER(ctypes.wintypes.DWORD),
    ]
    _winhttp.WinHttpQueryHeaders.restype = ctypes.wintypes.BOOL
    _winhttp.WinHttpQueryDataAvailable.argtypes = [
        _HINTERNET,
        ctypes.POINTER(ctypes.wintypes.DWORD),
    ]
    _winhttp.WinHttpQueryDataAvailable.restype = ctypes.wintypes.BOOL
    _winhttp.WinHttpReadData.argtypes = [
        _HINTERNET,
        ctypes.c_void_p,
        ctypes.wintypes.DWORD,
        ctypes.POINTER(ctypes.wintypes.DWORD),
    ]
    _winhttp.WinHttpReadData.restype = ctypes.wintypes.BOOL
    _winhttp.WinHttpCloseHandle.argtypes = [_HINTERNET]
    _winhttp.WinHttpCloseHandle.restype = ctypes.wintypes.BOOL


class WinHttpClient:
    """基于 Windows 原生 WinHTTP (Schannel) 的零 OpenSSL HTTPS/HTTP 客户端（默认绕过代理并强制 CA 校验证书）。"""

    def __init__(
        self,
        portal_url: str,
        timeout: float = 5.0,
        idle_ttl: float = _IDLE_SOCKET_TTL,
    ) -> None:
        self.timeout = float(timeout)
        self.idle_ttl = float(idle_ttl)
        self._h_session = None
        self._h_conn = None
        self._last_used_mono: float = 0.0
        self.set_portal(portal_url)

    def set_portal(self, portal_url: str) -> None:
        scheme, host, port, _ = _parse_portal_url(portal_url)
        if (
            getattr(self, "scheme", None) != scheme
            or getattr(self, "host", None) != host
            or getattr(self, "port", None) != port
        ):
            self.close()
        self.scheme = scheme
        self.host = host
        self.port = port
        self.portal_url = validate_portal_url(portal_url)

    def close(self) -> None:
        if os.name == "nt":
            for attr in ("_h_conn", "_h_session"):
                h = getattr(self, attr, None)
                if h:
                    try:
                        _winhttp.WinHttpCloseHandle(h)
                    except Exception:
                        pass
                    setattr(self, attr, None)

    def _ensure_conn(self, to: float):
        if os.name != "nt":
            raise RuntimeError("WinHttpClient 仅支持 Windows 系统")
        if self._h_conn is not None and (time.monotonic() - self._last_used_mono) >= self.idle_ttl:
            try:
                _winhttp.WinHttpCloseHandle(self._h_conn)
            except Exception:
                pass
            self._h_conn = None
        ms = max(100, int(to * 1000))
        if self._h_session is None:
            # WINHTTP_ACCESS_TYPE_NO_PROXY = 1
            h_s = _winhttp.WinHttpOpen(USER_AGENT, 1, None, None, 0)
            if not h_s:
                raise ctypes.WinError()
            self._h_session = h_s
        _winhttp.WinHttpSetTimeouts(self._h_session, ms, ms, ms, ms)
        if self._h_conn is None:
            h_c = _winhttp.WinHttpConnect(self._h_session, self.host, self.port, 0)
            if not h_c:
                raise ctypes.WinError()
            self._h_conn = h_c
        return self._h_conn

    def probe_and_warm(self, timeout: float = 0.4) -> bool:
        try:
            with socket.create_connection((self.host, self.port), timeout=timeout):
                return True
        except OSError:
            return False

    def request_raw(
        self, path_and_query: str, timeout: float | None = None, idempotent: bool = True
    ) -> tuple[int, dict[str, str], bytes]:
        if os.name != "nt":
            raise RuntimeError("当前仅在 Windows 平台支持免 OpenSSL 的 WinHTTP HTTPS 传输")
        to = max(0.05, float(self.timeout if timeout is None else timeout))
        h_conn = self._ensure_conn(to)
        flags = 0x00800000 if self.scheme == "https" else 0  # WINHTTP_FLAG_SECURE
        h_req = _winhttp.WinHttpOpenRequest(h_conn, "GET", path_and_query, None, None, None, flags)
        if not h_req:
            raise ctypes.WinError()
        deadline = time.monotonic() + to
        try:
            # 禁止自动跳转，保留 302 Location 供 detect_ac_id 解析；绝不禁用系统证书校验标志
            disable = ctypes.wintypes.DWORD(0x00000002)  # WINHTTP_DISABLE_REDIRECTS
            _winhttp.WinHttpSetOption(h_req, 63, ctypes.byref(disable), ctypes.sizeof(disable))

            if not _winhttp.WinHttpSendRequest(h_req, None, 0, None, 0, 0, 0):
                err = ctypes.windll.kernel32.GetLastError()
                self._raise_winhttp_error(err)
            if not _winhttp.WinHttpReceiveResponse(h_req, None):
                err = ctypes.windll.kernel32.GetLastError()
                self._raise_winhttp_error(err)

            status = ctypes.wintypes.DWORD(0)
            st_sz = ctypes.wintypes.DWORD(4)
            # WINHTTP_QUERY_STATUS_CODE (19) | WINHTTP_QUERY_FLAG_NUMBER (0x20000000)
            if not _winhttp.WinHttpQueryHeaders(
                h_req, 19 | 0x20000000, None, ctypes.byref(status), ctypes.byref(st_sz), None
            ):
                raise ctypes.WinError()

            hdr_sz = ctypes.wintypes.DWORD(0)
            _winhttp.WinHttpQueryHeaders(h_req, 22, None, None, ctypes.byref(hdr_sz), None)
            headers: dict[str, str] = {}
            if hdr_sz.value > 0:
                h_buf = ctypes.create_unicode_buffer(hdr_sz.value // 2 + 2)
                if _winhttp.WinHttpQueryHeaders(h_req, 22, None, h_buf, ctypes.byref(hdr_sz), None):
                    for line in h_buf.value.split("\r\n"):
                        if ":" in line:
                            k, v = line.split(":", 1)
                            headers[k.strip().lower()] = v.strip()

            body = bytearray()
            avail = ctypes.wintypes.DWORD(0)
            read = ctypes.wintypes.DWORD(0)
            chunk_buf = ctypes.create_string_buffer(4096)
            while True:
                if time.monotonic() > deadline:
                    raise TimeoutError("HTTP 响应总耗时超出上限")
                if not _winhttp.WinHttpQueryDataAvailable(h_req, ctypes.byref(avail)):
                    self._raise_winhttp_error(ctypes.windll.kernel32.GetLastError())
                if avail.value == 0:
                    break
                if len(body) + avail.value > _MAX_HTTP_BODY:
                    raise ValueError(f"HTTP 响应体超出安全上限 (>{_MAX_HTTP_BODY})")
                to_read = min(4096, avail.value)
                if not _winhttp.WinHttpReadData(h_req, chunk_buf, to_read, ctypes.byref(read)):
                    self._raise_winhttp_error(ctypes.windll.kernel32.GetLastError())
                if read.value == 0:
                    break
                body.extend(chunk_buf.raw[: read.value])
                if len(body) > _MAX_HTTP_BODY:
                    raise ValueError(f"HTTP 响应体超出安全上限 (>{_MAX_HTTP_BODY})")

            self._last_used_mono = time.monotonic()
            return int(status.value), headers, bytes(body)
        finally:
            try:
                _winhttp.WinHttpCloseHandle(h_req)
            except Exception:
                pass

    @staticmethod
    def _raise_winhttp_error(err: int) -> None:
        if err == 12002:  # ERROR_WINHTTP_TIMEOUT
            raise TimeoutError("WinHTTP 请求网关超时")
        if err in (12175, 12037, 12038, 12044, 12045):
            raise RuntimeError(f"HTTPS 证书校验失败（WinHTTP 错误码 {err}），已拒绝不安全连接")
        if err == 12007:
            raise OSError("11001 getaddrinfo failed")
        if err == 12029:
            raise ConnectionRefusedError("无法建立网关连接 (WinHTTP 12029)")
        raise ctypes.WinError(err)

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


def create_http_client(
    portal_url: str = DEFAULT_PORTAL_URL,
    timeout: float = 5.0,
    idle_ttl: float = _IDLE_SOCKET_TTL,
):
    scheme, _, _, _ = _parse_portal_url(portal_url)
    if scheme == "https":
        return WinHttpClient(portal_url, timeout=timeout, idle_ttl=idle_ttl)
    return DirectHttpClient(portal_url, timeout=timeout, idle_ttl=idle_ttl)


_SHARED_CLIENT = None


def _get_client(portal_url: str, client=None):
    global _SHARED_CLIENT
    normalized = validate_portal_url(portal_url)
    scheme, _, _, _ = _parse_portal_url(normalized)
    if client is not None:
        client.set_portal(normalized)
        return client
    if _SHARED_CLIENT is None or getattr(_SHARED_CLIENT, "scheme", "http") != scheme:
        if _SHARED_CLIENT is not None:
            try:
                _SHARED_CLIENT.close()
            except Exception:
                pass
        _SHARED_CLIENT = create_http_client(normalized)
    else:
        _SHARED_CLIENT.set_portal(normalized)
    return _SHARED_CLIENT
