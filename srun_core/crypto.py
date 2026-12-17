# -*- coding: utf-8 -*-
"""Srun srun_bx1 协议加密与凭据指纹（直接使用 CPython 内置哈希模块，完全剥离 OpenSSL 依赖）。"""

from __future__ import annotations

import json
import math

try:
    import _md5 as _mod_md5
    import _sha1 as _mod_sha1
    import _sha2 as _mod_sha2
except ImportError:  # pragma: no cover - fallback for non-CPython
    import hashlib as _fallback_hashlib

    _mod_md5 = _fallback_hashlib
    _mod_sha1 = _fallback_hashlib
    _mod_sha2 = _fallback_hashlib

from .constants import FALLBACK_AC_ID, SRUN_ALPHA, SRUN_ENC, SRUN_N, SRUN_TYPE


def md5_bytes(data: bytes) -> bytes:
    return _mod_md5.md5(data).digest()


def md5_hex(data: bytes) -> str:
    return _mod_md5.md5(data).hexdigest()


def sha1_hex(data: bytes) -> str:
    return _mod_sha1.sha1(data).hexdigest()


def sha256_hex(data: bytes) -> str:
    return _mod_sha2.sha256(data).hexdigest()


def hmac_md5_hex(key: bytes, msg: bytes) -> str:
    """RFC 2104 HMAC-MD5，直接使用内置 _md5，不引入 hmac / hashlib / libcrypto-3.dll。"""
    block_size = 64
    if len(key) > block_size:
        key = md5_bytes(key)
    key = key.ljust(block_size, b"\x00")
    o_pad = bytes(b ^ 0x5C for b in key)
    i_pad = bytes(b ^ 0x36 for b in key)
    return md5_hex(o_pad + md5_bytes(i_pad + msg))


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
    hmd5 = hmac_md5_hex(token.encode("utf-8"), password.encode("utf-8"))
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
    chksum = sha1_hex(chkstr.encode("utf-8"))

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


def build_dm_logout_params(username: str, ip: str, ts: int | None = None) -> dict:
    """构造与学校 Portal.js 完全一致的 /cgi-bin/rad_user_dm 踢旧会话签名参数。"""
    import time

    cur_ts = int(time.time()) if ts is None else int(ts)
    unbind = "1"
    raw = f"{cur_ts}{username}{ip}{unbind}{cur_ts}"
    sign = sha1_hex(raw.encode("utf-8"))
    return {
        "ip": ip,
        "username": username,
        "time": str(cur_ts),
        "unbind": unbind,
        "sign": sign,
    }


def _make_cred_entropy(portal_url: str, username: str, domain: str) -> bytes:
    return f"ShengdaSrunV2|{portal_url}|{username}|{domain}".encode("utf-8")


def _cred_fingerprint(cfg: dict) -> str:
    raw = (
        f"{cfg.get('portal_url', '')}\0"
        f"{cfg.get('username', '')}\0"
        f"{cfg.get('domain', '')}\0"
        f"{cfg.get('password', '')}"
    )
    return sha256_hex(raw.encode("utf-8"))
