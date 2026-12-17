# -*- coding: utf-8 -*-
"""四合一内核事件总线、零盲等探测、零发包被动健康感知与自适应守护循环。"""

from __future__ import annotations

import ctypes
import ctypes.wintypes
import os
from pathlib import Path
import socket
import time

from .auth import (
    _AC_ID_CACHE,
    check_online,
    classify_auth_error,
    classify_online_check,
    login,
    translate_network_error,
    translate_srun_error,
)
from .config import (
    get_config_mtime_ns,
    load_config,
    load_runtime_state,
    mask_ip,
    mask_username,
    reload_config_if_changed,
    save_runtime_state,
    setup_logger,
)
from .constants import (
    CONFIG_PATH,
    INSTALL_ID,
    LOCK_PATH,
    MAX_STEADY_INTERVAL,
    MUTEX_NAME,
    OFF_CAMPUS_SUSPEND_SEC,
    READY_EVENT_NAME,
    STATE_PATH,
    STOP_EVENT_NAME,
)
from .crypto import _cred_fingerprint
from .transport import create_http_client
from .win32_api import (
    _DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS,
    _NET_CB_TYPE,
    _POWER_CB_TYPE,
    _iphlpapi,
    _kernel32,
    _powrprof,
    acquire_daemon_mutex,
    get_ncsi_connectivity,
    get_tcp_stats,
    invalidate_net_caches,
    release_daemon_mutex,
    remove_daemon_lock,
    trim_working_set,
    write_daemon_lock,
)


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
        """零轮询内核等待；自动过滤同目录日志和状态文件写入导致的误唤醒。"""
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
    client, bus: KernelEventBus | None = None, max_wait: float = 1.0
) -> bool:
    """零盲等自适应网关就绪探测：0ms 立即首探，之后按 (30, 80, 200, 450)ms 递增且每步可被停止信号打断。"""
    schedule = (0.0, 0.03, 0.08, 0.20, 0.45)
    elapsed = 0.0
    for step in schedule:
        if bus is not None and bus.is_stop_signaled():
            return False
        if step > 0:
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
    if os.name != "nt" or not use_net_events:
        time.sleep(max(0.01, float(seconds)))
        return "timeout"
    with KernelEventBus(config_path=config_path, stop_event_name=stop_event_name) as bus:
        reason = bus.wait(seconds, last_mtime_ns=last_mtime_ns)
        if reason in ("network_change", "wake") and debounce_sec > 0:
            bus.wait_stop(debounce_sec)
        return reason


class PassiveNetMonitor:
    """零发包被动健康感知：结合 GetTcpStatistics（~2.5µs）与 NCSI 状态，在稳态期间免发冗余 HTTP 心跳。"""

    def __init__(
        self,
        tcp_stats_fn=get_tcp_stats,
        ncsi_fn=get_ncsi_connectivity,
        max_skip_sec: float = MAX_STEADY_INTERVAL,
    ) -> None:
        self.tcp_stats_fn = tcp_stats_fn
        self.ncsi_fn = ncsi_fn
        self.max_skip_sec = float(max_skip_sec)
        self.prev_tcp: dict[str, int] | None = None
        self.prev_ncsi: str = "unknown"
        self.last_active_check_mono: float = 0.0
        self.skipped_polls: int = 0

    def reset(self) -> None:
        self.prev_tcp = self.tcp_stats_fn()
        self.prev_ncsi = self.ncsi_fn()
        self.last_active_check_mono = 0.0

    def record_active_check(self, now_mono: float, online: bool) -> None:
        self.last_active_check_mono = float(now_mono) if online else 0.0
        self.prev_tcp = self.tcp_stats_fn()
        self.prev_ncsi = self.ncsi_fn()

    def should_probe_actively(self, now_mono: float, state: dict) -> tuple[bool, str]:
        if state.get("net_state") != "online" or int(state.get("stable_online_streak", 0)) < 2:
            return True, "not_steady_online"
        if self.last_active_check_mono <= 0.0 or (
            now_mono - self.last_active_check_mono >= self.max_skip_sec
        ):
            return True, "max_interval_elapsed"

        cur_ncsi = self.ncsi_fn()
        if self.prev_ncsi == "internet" and cur_ncsi in ("local", "disconnected"):
            self.prev_ncsi = cur_ncsi
            return True, f"ncsi_degraded:{cur_ncsi}"
        if cur_ncsi in ("disconnected", "local") and self.prev_ncsi == "unknown":
            self.prev_ncsi = cur_ncsi
            return True, f"ncsi_offline:{cur_ncsi}"
        if cur_ncsi != "unknown":
            self.prev_ncsi = cur_ncsi

        cur_tcp = self.tcp_stats_fn()
        if self.prev_tcp and cur_tcp:
            d_fails = max(0, cur_tcp.get("attempt_fails", 0) - self.prev_tcp.get("attempt_fails", 0))
            d_resets = max(0, cur_tcp.get("estab_resets", 0) - self.prev_tcp.get("estab_resets", 0))
            d_retrans = max(0, cur_tcp.get("retrans_segs", 0) - self.prev_tcp.get("retrans_segs", 0))
            self.prev_tcp = cur_tcp
            if d_fails >= 3 or d_resets >= 4 or d_retrans >= 6:
                return True, f"tcp_anomaly:f={d_fails},r={d_resets},ret={d_retrans}"
        elif cur_tcp:
            self.prev_tcp = cur_tcp

        self.skipped_polls += 1
        return False, "passive_healthy"


def _compute_adaptive_online_interval(base_interval: float, streak: int, adaptive: bool) -> float:
    if not adaptive:
        return base_interval
    if streak <= 2:
        return base_interval
    if streak <= 4:
        return min(base_interval * 2.0, float(MAX_STEADY_INTERVAL))
    if streak <= 6:
        return min(base_interval * 4.0, float(MAX_STEADY_INTERVAL))
    return min(max(base_interval * 8.0, 180.0), float(MAX_STEADY_INTERVAL))


def _fatal_error_category(res: dict) -> tuple[str, str]:
    blob = " ".join(
        str(res.get(k) or "")
        for k in ("ecode", "error", "error_msg", "ploy_msg", "suc_msg")
    ).upper()
    if "E2533" in blob:
        return "lockout", "因连续密码错误已被网关临时限制，请先核对新密码并运行「1_配置账号.bat」"
    if (
        "E2553" in blob
        or "PASSWORD_ERROR" in blob
        or "E2531" in blob
        or "USERID ERROR" in blob
        or "USER_NOT_FOUND" in blob
    ):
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
    from_query: bool = False,
) -> float:
    interval = float(cfg["check_interval"])
    last_kind = classify_auth_error(res if isinstance(res, dict) else {})
    if last_kind == "rate_limit":
        state["rate_limit_hits"] = int(state.get("rate_limit_hits", 0)) + 1
        rl_streak = int(state.get("rate_limit_streak", 0)) + 1
        state["rate_limit_streak"] = rl_streak
        is_speed_limit = "speed_limit_error" in " ".join(
            str(res.get(k) or "") for k in ("ecode", "error", "error_msg")
        ).lower()
        if from_query or is_speed_limit:
            schedule = (30.0, 60.0, 120.0, 240.0)
        else:
            schedule = (12.0, 30.0, 60.0, 120.0)
        backoff = schedule[min(rl_streak - 1, len(schedule) - 1)]
        until = mono_fn() + backoff
        if from_query or is_speed_limit:
            state["query_blocked_until"] = until
        else:
            state["auth_blocked_until"] = until
        state["auth_blocked_cred_fp"] = _cred_fingerprint(cfg)
        logger.warning("%s（第 %d 次限流，%.0f 秒认证冷却期后重试）", last_msg, rl_streak, backoff)
        return backoff

    state["rate_limit_streak"] = 0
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
    passive_monitor: PassiveNetMonitor | None = None,
) -> float:
    """执行一轮在线检查与必要的重连，支持零发包被动感知、稳态自适应间隔与离校低功耗挂起。"""
    interval = float(cfg["check_interval"])
    adaptive = bool(cfg.get("adaptive_interval", True))
    portal_url = cfg["portal_url"]
    if stop_check_fn is not None and stop_check_fn():
        return 0.0

    if state.get("auth_paused_code") == "config_missing":
        paused_reason = state.get("auth_paused_reason") or "配置文件已移除"
        if state.get("pause_logged") != paused_reason:
            logger.error("自动认证已暂停（%s），请恢复有效配置后自动恢复", paused_reason)
            state["pause_logged"] = paused_reason
        return interval

    now_mono = mono_fn()
    query_blocked = float(state.get("query_blocked_until") or 0.0)
    if now_mono < query_blocked:
        return max(1.0, query_blocked - now_mono)

    if passive_monitor is not None:
        should_probe, _reason = passive_monitor.should_probe_actively(now_mono, state)
        if not should_probe:
            online_streak = int(state.get("stable_online_streak", 0)) + 1
            state["stable_online_streak"] = online_streak
            return _compute_adaptive_online_interval(interval, online_streak, adaptive)

    try:
        online, info = check_fn(portal_url)
    except Exception as exc:
        state["stable_online_streak"] = 0
        if passive_monitor is not None:
            passive_monitor.record_active_check(mono_fn(), online=False)
        streak = int(state.get("unreachable_streak", 0)) + 1
        state["unreachable_streak"] = streak
        if streak >= 4:
            state["off_campus"] = True
            backoff = float(OFF_CAMPUS_SUSPEND_SEC)
            if state.get("net_state") != "off_campus":
                logger.info(
                    "连续 %d 次无法访问校园网网关，已进入离校零功耗挂起模式（切回校园网/唤醒后毫秒级自动恢复）",
                    streak,
                )
                state["net_state"] = "off_campus"
            return backoff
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
    state["off_campus"] = False
    verdict = classify_online_check(online, info, cfg)

    if verdict == "online_self":
        state["fail_streak"] = 0
        state["rate_limit_streak"] = 0
        state["query_blocked_until"] = 0.0
        state["auth_paused_reason"] = None
        state["auth_paused_code"] = None
        state["auth_paused_cred_fp"] = None
        state["pause_logged"] = None
        state["auth_blocked_until"] = 0.0
        state["auth_blocked_cred_fp"] = None
        state["transient_blocked_until"] = 0.0
        online_streak = int(state.get("stable_online_streak", 0)) + 1
        state["stable_online_streak"] = online_streak
        if passive_monitor is not None:
            passive_monitor.record_active_check(mono_fn(), online=True)
        if state.get("net_state") != "online":
            ip = mask_ip(str(info.get("online_ip") or "-"))
            user = mask_username(str(info.get("user_name") or cfg["username"]))
            logger.info("校园网已在线 (账号=%s, IP=%s)", user, ip)
            state["net_state"] = "online"
        return _compute_adaptive_online_interval(interval, online_streak, adaptive)

    state["stable_online_streak"] = 0
    if passive_monitor is not None:
        passive_monitor.record_active_check(mono_fn(), online=False)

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
        return _handle_auth_failure(
            state, info, f"状态查询返回异常: {err_zh}", cfg, logger, mono_fn, from_query=True
        )

    # verdict == "offline"
    state["rate_limit_streak"] = 0
    state["query_blocked_until"] = 0.0
    if state.get("net_state") != "offline":
        err_zh = translate_srun_error(info)
        logger.info("检测到未认证或已掉线（%s）", err_zh)
        state["net_state"] = "offline"

    if state.get("user_logout_paused"):
        if state.get("pause_logged") != "user_logout_paused":
            logger.info("检测到此前已主动下线，自动重连已暂停（运行 --resume / --once / 1_配置账号.bat 恢复）")
            state["pause_logged"] = "user_logout_paused"
        return interval

    paused_reason = state.get("auth_paused_reason")
    if paused_reason:
        if state.get("pause_logged") != paused_reason:
            logger.error(
                "自动认证已暂停（%s），请处理后运行「1_配置账号.bat」更新凭据恢复",
                paused_reason,
            )
            state["pause_logged"] = paused_reason
        return interval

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
        t_auth0 = time.perf_counter()
        try:
            ok, msg, res = login_fn(cfg)
            if ok:
                auth_ms = round((time.perf_counter() - t_auth0) * 1000, 1)
                state["fail_streak"] = 0
                state["auth_paused_reason"] = None
                state["auth_paused_code"] = None
                state["auth_paused_cred_fp"] = None
                state["pause_logged"] = None
                state["auth_blocked_until"] = 0.0
                state["auth_blocked_cred_fp"] = None
                state["transient_blocked_until"] = 0.0
                state["stable_online_streak"] = 1
                state["last_auth_ms"] = auth_ms
                state["reconnect_count"] = int(state.get("reconnect_count", 0)) + 1
                if passive_monitor is not None:
                    passive_monitor.record_active_check(mono_fn(), online=True)
                logger.info("%s (耗时 %.1f ms)", msg, auth_ms)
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
            last_res = {}
            last_msg = f"登录请求响应超时: {translate_network_error(exc)}"
            logger.warning("第 %d 次%s（正在只读核验是否已实际生效）", attempt, last_msg)
            try:
                v_on, v_info = check_fn(portal_url)
                if classify_online_check(v_on, v_info, cfg) == "online_self":
                    state["fail_streak"] = 0
                    state["transient_blocked_until"] = 0.0
                    state["stable_online_streak"] = 1
                    if passive_monitor is not None:
                        passive_monitor.record_active_check(mono_fn(), online=True)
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


def _persist_snapshot(cfg: dict, state: dict, passive_monitor: PassiveNetMonitor, next_wait: float) -> None:
    save_runtime_state(
        {
            "daemon_pid": os.getpid(),
            "net_state": state.get("net_state"),
            "off_campus": bool(state.get("off_campus")),
            "user_logout_paused": bool(state.get("user_logout_paused")),
            "auth_paused_code": state.get("auth_paused_code"),
            "auth_paused_reason": state.get("auth_paused_reason"),
            "fail_streak": int(state.get("fail_streak", 0)),
            "unreachable_streak": int(state.get("unreachable_streak", 0)),
            "stable_online_streak": int(state.get("stable_online_streak", 0)),
            "next_check_sec": round(float(next_wait), 1),
            "last_auth_ms": state.get("last_auth_ms"),
            "reconnect_count": int(state.get("reconnect_count", 0)),
            "rate_limit_hits": int(state.get("rate_limit_hits", 0)),
            "passive_skipped_polls": passive_monitor.skipped_polls,
            "portal_url": cfg.get("portal_url"),
            "masked_user": mask_username(str(cfg.get("username") or "")),
        },
        state_path=STATE_PATH,
    )


def run_daemon(logger=None) -> int:
    log = logger or setup_logger(to_console=False)
    initial_mtime = get_config_mtime_ns()
    try:
        cfg = load_config(warn_fn=lambda m: log.warning("%s", m))
    except Exception as exc:
        log.error("启动失败: %s", exc)
        return 1

    handle = acquire_daemon_mutex(MUTEX_NAME)
    if handle is None:
        log.info("后台保活进程已在运行，跳过重复启动")
        return 0

    write_daemon_lock(LOCK_PATH)
    ev_ready = None
    if os.name == "nt":
        ev_ready = _kernel32.CreateEventW(None, True, False, READY_EVENT_NAME)
        if ev_ready:
            _kernel32.ResetEvent(ev_ready)

    cli = create_http_client(cfg["portal_url"])
    passive_monitor = PassiveNetMonitor()
    persisted = load_runtime_state(STATE_PATH)
    log.info(
        "升达校园网自动认证后台保活已启动 (安装标识=%s, 网关=%s, 检查间隔=%ss, 自适应=%s, ac_id=%s)",
        INSTALL_ID[:6],
        cfg["portal_url"],
        cfg["check_interval"],
        cfg.get("adaptive_interval", True),
        cfg["ac_id"],
    )
    state: dict = {
        "net_state": None,
        "fail_streak": 0,
        "unreachable_streak": 0,
        "stable_online_streak": 0,
        "off_campus": False,
        "user_logout_paused": bool(persisted.get("user_logout_paused", False)),
        "auth_paused_reason": None,
        "auth_paused_code": None,
        "auth_paused_cred_fp": None,
        "pause_logged": None,
        "auth_blocked_until": 0.0,
        "auth_blocked_cred_fp": None,
        "transient_blocked_until": 0.0,
        "last_auth_ms": persisted.get("last_auth_ms"),
        "reconnect_count": int(persisted.get("reconnect_count", 0)),
        "rate_limit_hits": int(persisted.get("rate_limit_hits", 0)),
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
            trimmed_once = False
            while True:
                if bus.is_stop_signaled():
                    log.info("收到优雅停止信号，后台保活已停止")
                    return 0
                try:
                    # 同步主动下线标记与配置变更
                    ext_state = load_runtime_state(STATE_PATH)
                    ext_logout_paused = bool(ext_state.get("user_logout_paused", False))
                    if ext_logout_paused != bool(state.get("user_logout_paused", False)):
                        state["user_logout_paused"] = ext_logout_paused
                        if not ext_logout_paused:
                            state["pause_logged"] = None
                            log.info("检测到恢复命令，已解除主动下线暂停状态")

                    old_scheme = "https" if cfg["portal_url"].startswith("https://") else "http"
                    cfg, reloaded = reload_config_if_changed(
                        cfg, state, log, client=cli, ac_id_cache=_AC_ID_CACHE
                    )
                    if reloaded:
                        trimmed_once = False
                        new_scheme = "https" if cfg["portal_url"].startswith("https://") else "http"
                        if new_scheme != old_scheme:
                            cli.close()
                            cli = create_http_client(cfg["portal_url"])
                        passive_monitor.reset()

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
                        passive_monitor=passive_monitor,
                    )
                    if bus.is_stop_signaled():
                        log.info("收到优雅停止信号，后台保活已停止")
                        return 0
                    if state.get("config_retry_pending"):
                        wait_sec = min(wait_sec, 0.5)

                    _persist_snapshot(cfg, state, passive_monitor, wait_sec)

                    if not trimmed_once and state.get("net_state") in ("online", "off_campus"):
                        trim_working_set()
                        trimmed_once = True

                    watch_mtime = state.get("last_failed_mtime_ns") or state.get("config_mtime_ns")
                    reason = bus.wait(wait_sec, last_mtime_ns=watch_mtime)
                    if reason == "stop" or bus.is_stop_signaled():
                        log.info("收到优雅停止信号，后台保活已停止")
                        return 0
                    if reason == "network_change":
                        log.info("检测到本机网络/路由变化，正在 0ms 瞬时探测网关状态")
                        cli.close()
                        invalidate_net_caches()
                        passive_monitor.reset()
                        state["unreachable_streak"] = 0
                        state["stable_online_streak"] = 0
                        state["rate_limit_streak"] = 0
                        state["query_blocked_until"] = 0.0
                        state["off_campus"] = False
                        trimmed_once = False
                        wait_gateway_ready(cli, bus)
                        if bus.is_stop_signaled():
                            log.info("收到优雅停止信号，后台保活已停止")
                            return 0
                    elif reason == "wake":
                        log.info("检测到系统刚从休眠/睡眠唤醒，立即探测校园网状态")
                        cli.close()
                        invalidate_net_caches()
                        passive_monitor.reset()
                        state["unreachable_streak"] = 0
                        state["stable_online_streak"] = 0
                        state["rate_limit_streak"] = 0
                        state["query_blocked_until"] = 0.0
                        state["off_campus"] = False
                        trimmed_once = False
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
        remove_daemon_lock(LOCK_PATH)
        if os.name == "nt" and ev_ready:
            try:
                _kernel32.ResetEvent(ev_ready)
                _kernel32.CloseHandle(ev_ready)
            except Exception:
                pass
        cli.close()
        release_daemon_mutex(handle)
