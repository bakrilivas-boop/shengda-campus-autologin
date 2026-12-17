# -*- coding: utf-8 -*-
"""日志统一脱敏、DPAPI v2 绑定配置管理、热重载与结构化运行态快照。"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sys
import time

from .constants import (
    APP_VERSION,
    CONFIG_PATH,
    DEFAULT_AC_ID,
    DEFAULT_INTERVAL,
    DEFAULT_PORTAL_URL,
    INSTALL_ID,
    LOG_PATH,
    STATE_PATH,
)
from .crypto import _cred_fingerprint, _make_cred_entropy
from .transport import validate_portal_url
from .win32_api import dpapi_decrypt, dpapi_encrypt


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

    out = re.sub(r"https?://[^\s),;'\"\]>]+", _keep_url, str(text))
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


class SimpleLogger:
    """零依赖极简滚动文件日志器，兼容 % 格式化接口并自动全链路脱敏。"""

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


class _NullLogger:
    """自检与单测用的空日志器，避免污染持久化日志文件。"""

    def info(self, fmt: str, *args) -> None:
        pass

    def warning(self, fmt: str, *args) -> None:
        pass

    def error(self, fmt: str, *args) -> None:
        pass


def setup_logger(log_path: Path = LOG_PATH, to_console: bool = False) -> SimpleLogger:
    return SimpleLogger(log_path=log_path, to_console=to_console)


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

    raw_adaptive = raw.get("adaptive_interval", True)
    if not isinstance(raw_adaptive, bool):
        raise ValueError("配置文件中的 adaptive_interval 必须是布尔值")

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
        "adaptive_interval": raw_adaptive,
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
    adaptive_interval: bool = True,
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
        "adaptive_interval": bool(adaptive_interval),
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


def load_runtime_state(state_path: Path = STATE_PATH) -> dict:
    try:
        if not state_path.exists():
            return {}
        raw = json.loads(state_path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def save_runtime_state(snapshot: dict, state_path: Path = STATE_PATH) -> None:
    """原子保存脱敏后的运行态快照（绝不写入明文密码或完整学号/IP）。"""
    try:
        existing = load_runtime_state(state_path)
        existing.update(snapshot)
        existing["app_version"] = APP_VERSION
        existing["install_id"] = INSTALL_ID[:6]
        existing["updated_at"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        tmp = state_path.with_suffix(".state.tmp")
        with tmp.open("w", encoding="utf-8") as f:
            json.dump(existing, f, indent=2, ensure_ascii=False)
            f.flush()
        os.replace(tmp, state_path)
    except Exception:
        pass


def set_manual_logout_pause(paused: bool, state_path: Path = STATE_PATH) -> None:
    save_runtime_state({"user_logout_paused": bool(paused)}, state_path=state_path)


def reload_config_if_changed(
    cfg: dict,
    state: dict,
    logger,
    config_path: Path = CONFIG_PATH,
    client=None,
    ac_id_cache: dict | None = None,
) -> tuple[dict, bool]:
    """区分临时占用、文件移除与内容校验失败，仅新配置成功加载后更新生效版本，且仅凭据变化才重置保护。"""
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
        facade = sys.modules.get("srun_autologin")
        loader = getattr(facade, "load_config", load_config) if facade is not None else load_config
        new_cfg = loader(config_path, warn_fn=lambda m: logger.warning("%s", m))
        if new_cfg.get("_plaintext_password") and new_cfg["portal_url"] != cfg["portal_url"]:
            raise ValueError(
                "明文配置禁止热切换目标网关，请运行「1_配置账号.bat」重新确认并加密保存"
            )
        if client is not None:
            new_scheme = "https" if new_cfg["portal_url"].startswith("https://") else "http"
            if getattr(client, "scheme", "http") == new_scheme:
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
    state["stable_online_streak"] = 0
    state["off_campus"] = False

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
        if ac_id_cache is not None:
            ac_id_cache.clear()
        logger.info(
            "已热重载新凭据配置 (学号=%s, 检查间隔=%ss, ac_id=%s, 网关=%s)",
            mask_username(new_cfg["username"]),
            new_cfg["check_interval"],
            new_cfg["ac_id"],
            new_cfg["portal_url"],
        )
    else:
        if new_cfg.get("ac_id") != cfg.get("ac_id") and ac_id_cache is not None:
            ac_id_cache.clear()
        logger.info(
            "已热重载普通配置（凭据未变，现有认证保护状态已保留；检查间隔=%ss, ac_id=%s）",
            new_cfg["check_interval"],
            new_cfg["ac_id"],
        )
    return new_cfg, True
