# -*- coding: utf-8 -*-
"""常量、错误码映射、路径与按目录隔离的内核标识定义。"""

from __future__ import annotations

import os
from pathlib import Path
import sys

try:
    import _sha2 as _builtin_sha2
except ImportError:  # pragma: no cover - fallback for non-CPython
    import hashlib as _builtin_sha2

APP_VERSION = "1.1.0"

if getattr(sys, "frozen", False):
    BASE_DIR = Path(sys.executable).resolve().parent
else:
    BASE_DIR = Path(__file__).resolve().parent.parent

CONFIG_PATH = BASE_DIR / "config.json"
LOG_PATH = BASE_DIR / "srun_autologin.log"
STATE_PATH = BASE_DIR / "state.json"
LOCK_PATH = BASE_DIR / "daemon.lock"

DEFAULT_PORTAL_URL = "http://218.198.32.106"
DEFAULT_HTTPS_PORTAL_URL = "https://renzheng.shengda.edu.cn"
DEFAULT_AC_ID = "auto"
FALLBACK_AC_ID = "1"
DEFAULT_INTERVAL = 30
MAX_STEADY_INTERVAL = 300
OFF_CAMPUS_SUSPEND_SEC = 3600.0


def _compute_install_id(base_dir: Path = BASE_DIR) -> str:
    norm = os.path.normcase(os.path.abspath(str(base_dir))).rstrip("\\/")
    return _builtin_sha2.sha256(norm.encode("utf-8")).hexdigest()[:12]


INSTALL_ID = _compute_install_id(BASE_DIR)
MUTEX_NAME = rf"Local\ShengdaSrunAutoLoginDaemon_{INSTALL_ID}"
STOP_EVENT_NAME = rf"Local\ShengdaSrunAutoLoginStop_{INSTALL_ID}"
READY_EVENT_NAME = rf"Local\ShengdaSrunAutoLoginReady_{INSTALL_ID}"
AUTH_MUTEX_NAME = rf"Local\ShengdaSrunAutoLoginAuth_{INSTALL_ID}"
LEGACY_MUTEX_NAME = r"Local\ShengdaSrunAutoLoginDaemon"
LEGACY_STOP_EVENT_NAME = r"Local\ShengdaSrunAutoLoginStop"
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

_MAX_HTTP_BODY = 262144  # 256 KiB safety cap
_REAUTH_COOLDOWN_SEC = 60.0
_IDLE_SOCKET_TTL = 12.0  # 低于实测网关 nginx keepalive_timeout=15s，杜绝死连接双发

# 与升达网关 /static/themes/pro/js/lang.js 及实测限流响应对齐的错误码说明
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
    "speed_limit_error": "网关接口请求过于频繁，已触发服务端限流保护，将自动退避冷却",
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

RATE_LIMIT_KEYWORDS = ("E2532", "speed_limit_error")

DEVICE_LIMIT_KEYWORDS = (
    "E2620",
    "E2621",
    "online_num_error",
)

_URL_SAFE = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"
)
