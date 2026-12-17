# -*- coding: utf-8 -*-
"""Srun 网关交互与状态核验：ac_id 路由级持久化、严格会话归属判断与安全清理。"""

from __future__ import annotations

import re
import socket
import sys
import time

from .config import mask_ip, mask_username
from .constants import (
    _REAUTH_COOLDOWN_SEC,
    AUTH_MUTEX_NAME,
    DEFAULT_AC_ID,
    DEVICE_LIMIT_KEYWORDS,
    FALLBACK_AC_ID,
    FATAL_ERROR_KEYWORDS,
    RATE_LIMIT_KEYWORDS,
    SRUN_ERROR_MAP,
)
from .crypto import build_dm_logout_params, build_login_payload
from .transport import _get_client, _parse_http_url
from .win32_api import _AuthOpLock, get_best_interface_index

_LAST_REAUTH_MONO = 0.0
_AC_ID_CACHE: dict[tuple[str, int], str] = {}


def _sync_get_last_reauth_mono() -> float:
    fa = sys.modules.get("srun_autologin")
    if fa is not None and hasattr(fa, "_LAST_REAUTH_MONO"):
        return float(getattr(fa, "_LAST_REAUTH_MONO"))
    return _LAST_REAUTH_MONO


def _sync_set_last_reauth_mono(val: float) -> None:
    global _LAST_REAUTH_MONO
    _LAST_REAUTH_MONO = float(val)
    fa = sys.modules.get("srun_autologin")
    if fa is not None:
        setattr(fa, "_LAST_REAUTH_MONO", _LAST_REAUTH_MONO)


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
    if loc.startswith("http://") or loc.startswith("https://"):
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
    client=None,
    force_refresh: bool = False,
) -> str:
    """解析 ac_id；auto 模式采用路由级持久化缓存，命中时零额外 RTT，仅在登录失败时失效。"""
    if configured_ac_id and configured_ac_id.lower() != "auto":
        return str(configured_ac_id)

    base = portal_url.rstrip("/")
    host, _, _ = _parse_http_url(base)
    cache_key = (base, get_best_interface_index(host))
    if not force_refresh and no_redirect_opener is None and cache_key in _AC_ID_CACHE:
        return _AC_ID_CACHE[cache_key]

    if no_redirect_opener is not None:
        import urllib.request as _ur

        req = _ur.Request(f"{base}/", headers={"User-Agent": "Mozilla/5.0"})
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
                req2 = _ur.Request(f"{base}{path}", headers={"User-Agent": "Mozilla/5.0"})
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
    msg = str(exc)
    lower = msg.lower()
    if isinstance(exc, (TimeoutError, socket.timeout)) or "timed out" in lower:
        return "连接网关超时（可能未接入校园网或网络信号较弱）"
    if "10061" in msg or "12029" in msg or "refused" in lower:
        return "网关拒绝连接"
    if "10051" in msg or "10065" in msg or "unreachable" in lower:
        return "校园网网关不可达（Wi-Fi/网线未连接或尚未分配到校园网 IP）"
    if "11001" in msg or "getaddrinfo" in lower:
        return "网关地址解析失败"
    return msg


def classify_auth_error(res: dict) -> str:
    """区分认证错误类别：'fatal'、'rate_limit'（含 speed_limit_error）、'device_limit'、'transient'。"""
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


def check_online(
    portal_url: str, timeout: float = 5.0, client=None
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
    client=None,
) -> tuple[str, str, dict]:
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


def logout_dm(
    cfg: dict,
    ip: str,
    timeout: float = 5.0,
    client=None,
) -> tuple[bool, dict]:
    portal_url = cfg["portal_url"].rstrip("/")
    full_username = cfg["username"] + cfg.get("domain", "")
    cli = _get_client(portal_url, client)
    params = build_dm_logout_params(full_username, ip)
    res = cli.get_jsonp(
        "/cgi-bin/rad_user_dm", params=params, timeout=timeout, idempotent=False
    )
    ok = str(res.get("error") or "").lower() == "ok" or str(res.get("res") or "").lower() == "ok"
    return ok, res


def _single_login_attempt(cfg: dict, ac_id: str, timeout: float, cli) -> tuple[str, dict]:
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
    client=None,
    allow_reauth: bool = True,
    dm_fn=None,
    check_fn=None,
    stop_check_fn=None,
    sleep_fn=time.sleep,
    auth_mutex_name: str | None = AUTH_MUTEX_NAME,
) -> tuple[bool, str, dict]:
    """执行一次完整的 Srun 登录流程，严格核验会话归属后才允许清理僵死会话。"""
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

            if stop_check_fn is not None and stop_check_fn():
                return False, "收到停止信号，已取消会话清理", {"error": "stopped"}

            now_mono = time.monotonic()
            if not allow_reauth or (now_mono - _sync_get_last_reauth_mono() < _REAUTH_COOLDOWN_SEC):
                return (
                    False,
                    "网关返回 IP 已在线但尚未到达僵死清理冷却窗口，稍后只读复查",
                    res,
                )

            _sync_set_last_reauth_mono(now_mono)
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
    client=None,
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
