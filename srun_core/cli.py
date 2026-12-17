# -*- coding: utf-8 -*-
"""CLI 命令与交互向导、状态面板、脱敏诊断报告、恢复与全链路自检。"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import time

from .auth import (
    build_dm_logout_params,
    build_login_payload,
    check_online,
    classify_auth_error,
    classify_online_check,
    detect_ac_id,
    get_challenge,
    login,
    logout,
    translate_network_error,
    translate_srun_error,
)
from .config import (
    _validate_ac_id_value,
    _validate_interval_value,
    load_config,
    load_runtime_state,
    mask_ip,
    mask_username,
    save_config,
    set_manual_logout_pause,
    setup_logger,
)
from .constants import (
    APP_VERSION,
    CONFIG_PATH,
    DEFAULT_AC_ID,
    DEFAULT_HTTPS_PORTAL_URL,
    DEFAULT_INTERVAL,
    DEFAULT_PORTAL_URL,
    INSTALL_ID,
    LOG_PATH,
    MUTEX_NAME,
    READY_EVENT_NAME,
    STATE_PATH,
    STOP_EVENT_NAME,
)
from .crypto import _make_cred_entropy
from .daemon import KernelEventBus, run_daemon
from .transport import create_http_client, validate_portal_url
from .win32_api import (
    dpapi_decrypt,
    dpapi_encrypt,
    find_physical_ipv4,
    get_ncsi_connectivity,
    get_startup_lnk_path,
    get_tcp_stats,
    has_legacy_daemon_running,
    is_daemon_ready,
    is_daemon_running,
    signal_daemon_stop,
)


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
    existing_adaptive = True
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
            raw_adp = old.get("adaptive_interval", True)
            if not isinstance(raw_adp, bool):
                raise ValueError("adaptive_interval 字段类型非法")
            existing_adaptive = raw_adp
        except Exception as exc:
            print(f"[错误] 现有配置文件 {config_path.name} 已损坏或格式非法: {exc}", file=sys.stderr)
            print(
                "[保护] 为避免回落默认网关后将密码发送到未确认地址，已保留原文件且未作修改。",
                file=sys.stderr,
            )
            print("       请先人工修正或删除该文件后再运行「1_配置账号.bat」。", file=sys.stderr)
            return 1

    print(f"当前目标网关 : {existing_portal_url}")
    print(f"可选加密网关 : {DEFAULT_HTTPS_PORTAL_URL} (内置系统 CA 证书校验，无需 OpenSSL)")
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
        adaptive_interval=existing_adaptive,
    )
    if config_path == CONFIG_PATH:
        set_manual_logout_pause(False, STATE_PATH)
    print(f"\n[OK] 已使用绑定网关的 Windows DPAPI 加密保存配置到: {config_path}")
    print(f"     认证目标网关: {target_portal_url} (ac_id={existing_ac_id})")
    if not test_network:
        return 0
    if daemon_running_fn():
        print("[提示] 检测到当前目录的后台保活正在运行，已移交后台瞬时热重载并统一执行认证验证（避免并发双登录）。")
        print("       可随后运行「3_查看状态与日志.bat」确认最终在线结果。")
        return 0

    facade = sys.modules.get("srun_autologin")
    load_fn = getattr(facade, "load_config", load_config) if facade is not None else load_config
    check_fn = getattr(facade, "check_online", check_online) if facade is not None else check_online
    login_fn = getattr(facade, "login", login) if facade is not None else login

    cfg = load_fn(config_path)
    print(f"\n正在检测认证网关 ({cfg['portal_url']}) 连通性...")
    cli = create_http_client(cfg["portal_url"])
    try:
        online, info = check_fn(cfg["portal_url"], client=cli)
    except Exception as exc:
        print(f"[!] 暂时无法连接校园网网关 ({cfg['portal_url']}): {translate_network_error(exc)}")
        print("请确认已连接校园网 Wi-Fi 或网线后再运行「2_启动后台保活.bat」。")
        cli.close()
        return 0

    verdict = classify_online_check(online, info, cfg)
    if verdict == "online_self":
        print(
            f"[OK] 当前校园网已在线 (账号: {mask_username(str(info.get('user_name') or cfg['username']))}, "
            f"IP: {mask_ip(str(info.get('online_ip') or '-'))})，网关通信正常！"
        )
        cli.close()
        return 0
    if verdict == "other_user":
        print(
            f"[提示] 当前设备已被其他账号登录 (账号: {mask_username(str(info.get('user_name') or ''))})，"
            "配置已保存但未自动覆盖当前在线会话。"
        )
        cli.close()
        return 1
    if verdict in ("unknown_identity", "unknown", "gateway_error"):
        print(f"[!] 网关返回状态无法核实当前归属 ({translate_srun_error(info)})，请稍后运行「3_查看状态与日志.bat」确认。")
        cli.close()
        return 1

    print("当前未认证，正在用刚才保存的账号尝试登录验证...")
    ok, msg, _ = login_fn(cfg, client=cli)
    cli.close()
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
                f"已配置 (学号: {cfg['username']}, 基础间隔: {cfg['check_interval']}秒, "
                f"自适应节流: {'开' if cfg.get('adaptive_interval', True) else '关'}, ac_id: {configured_ac_id})"
            )
        except Exception as exc:
            cfg_status = f"配置文件异常: {exc}"

    daemon_running = is_daemon_running(MUTEX_NAME)
    legacy_running = has_legacy_daemon_running()
    startup_enabled = get_startup_lnk_path().exists()
    rt = load_runtime_state(STATE_PATH)

    print(f"========== 升达校园网自动认证状态 (v{APP_VERSION}) ==========")
    print(f"安装标识 : {INSTALL_ID[:6]}")
    print(f"账号配置 : {cfg_status}")
    if plaintext_warn:
        print("[警告]   : 当前 config.json 使用明文密码，建议运行「1_配置账号.bat」转为 DPAPI 加密！")
    print(f"后台保活 : {'运行中' if daemon_running else '未运行'}")
    if legacy_running:
        print("[提醒]   : 检测到系统仍在运行旧版互斥量的旧进程 (v1.0.0/v1.0.1)，建议运行「4_停止后台保活.bat」清理后再启动新版以避免双实例并跑。")
    if rt:
        mode = (
            "主动下线已暂停"
            if rt.get("user_logout_paused")
            else ("离校零功耗挂起" if rt.get("off_campus") else (rt.get("net_state") or "-"))
        )
        print(
            f"运行态势 : {mode} | 下轮检测={rt.get('next_check_sec', '-')}s | 累计重连={rt.get('reconnect_count', 0)} | 被动免发包={rt.get('passive_skipped_polls', 0)}"
        )
    print(f"开机自启 : {'已开启' if startup_enabled else '未开启'}")
    print(f"认证网关 : {portal_url} (已绕过系统代理)")

    gateway_reachable = False
    cli = create_http_client(portal_url)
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
    print("====================================================")
    return 0 if (cfg_ok and gateway_reachable) else 1


def cmd_wait_running(
    timeout_sec: float = 3.0,
    mutex_name: str = MUTEX_NAME,
    ready_event_name: str | None = None,
) -> int:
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
    if not is_daemon_running(MUTEX_NAME):
        if has_legacy_daemon_running():
            print("[提示] 未检测到本目录新版守护，但检测到旧版互斥量进程，交由本目录精准兜底停止。")
            return 2
        print("[提示] 当前目录下没有正在运行的校园网后台保活进程。")
        return 0
    t0 = time.perf_counter()
    signaled = signal_daemon_stop(STOP_EVENT_NAME)
    if not signaled:
        print("[提示] 未检测到本目录内核停止事件，将尝试兜底停止。")
        return 2
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if not is_daemon_running(MUTEX_NAME):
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
    if config_path == CONFIG_PATH:
        set_manual_logout_pause(False, STATE_PATH)
    cli = create_http_client(cfg["portal_url"])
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


def cmd_logout(
    config_path: Path = CONFIG_PATH,
    state_path: Path = STATE_PATH,
    check_fn=None,
    client=None,
) -> int:
    cfg = load_config(config_path)
    ok, msg, _ = logout(cfg, client=client, check_fn=check_fn)
    print(msg)
    if ok:
        set_manual_logout_pause(True, state_path)
        print("[提示] 已记录主动下线暂停状态，后台保活不会立即自动重登；需要恢复时运行 --resume 或 --once。")
    return 0 if ok else 1


def cmd_resume(state_path: Path = STATE_PATH) -> int:
    set_manual_logout_pause(False, state_path)
    print("[OK] 已解除主动下线暂停状态，自动保活将恢复正常工作。")
    return 0


def cmd_diagnose() -> int:
    print("========== 升达校园网脱敏诊断报告 ==========")
    print(f"程序版本 : v{APP_VERSION}")
    print(f"安装标识 : {INSTALL_ID[:6]} (Python {sys.version.split()[0]}, OS={os.name})")
    print(f"本目录守护 : {'运行中' if is_daemon_running(MUTEX_NAME) else '未运行'} | 旧版互斥量={has_legacy_daemon_running()}")
    print(f"NCSI 状态  : {get_ncsi_connectivity()}")
    print(f"物理网卡IP : {mask_ip(find_physical_ipv4() or '-')}")
    tcp = get_tcp_stats()
    print(f"TCP 计数   : {tcp or '不可用'}")
    rt = load_runtime_state(STATE_PATH)
    print(f"运行快照   : {json.dumps(rt, ensure_ascii=False)}")
    if LOG_PATH.exists():
        print("---------- 最近 10 条已脱敏日志 ----------")
        lines = LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
        for ln in lines[-10:]:
            print(ln)
    print("==========================================")
    return 0


def cmd_tail_log(lines: int = 20) -> int:
    if not LOG_PATH.exists():
        print("(暂无日志记录，启动后台保活或单次认证后会生成日志)")
        return 0
    content = LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
    for line in content[-lines:]:
        print(line)
    return 0


def cmd_self_test(offline: bool = False) -> int:
    print("1. 检查零重型依赖瘦身状态（含 zero OpenSSL / unicodedata）...")
    bloated = [
        m
        for m in (
            "ssl",
            "_ssl",
            "hashlib",
            "_hashlib",
            "hmac",
            "urllib.request",
            "http.client",
            "logging",
            "argparse",
            "unicodedata",
        )
        if m in sys.modules
    ]
    assert not bloated, f"发现重型或 OpenSSL 冗余模块: {bloated}"
    print(
        f"   模块精简校验通过 (已加载 {len(sys.modules)} 个模块，未引入 ssl/hashlib/hmac/unicodedata/urllib.request/http.client/logging/argparse)。"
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

    print("3. 检查内置零 OpenSSL 的 srun_bx1 与 rad_user_dm 加密向量...")
    p = build_login_payload("202004060140", "111111", "172.21.10.20", "abcdef123456", "1")
    assert p["hmd5"] == "a2ca79f8196947ae2162b6e7d1b2d087", p["hmd5"]
    assert p["info"].startswith("{SRBX1}") and len(p["chksum"]) == 40
    dm = build_dm_logout_params("202004060140", "172.21.10.20", ts=1700000000)
    assert len(dm["sign"]) == 40
    print("   内置 _md5/_sha1/_sha2 加密与签名校验通过。")

    if not offline:
        print("4. 只读实测校园网直连（rad_user_info + ac_id探测 + get_challenge）...")
        cli = create_http_client(DEFAULT_PORTAL_URL)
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

    print("5. 检查错误码（含 speed_limit_error）、日志脱敏、零发包探针与四合一独立内核事件总线...")
    assert "账号或密码错误" in translate_srun_error({"ecode": "E2553"})
    assert classify_auth_error({"ecode": "E2532"}) == "rate_limit"
    assert classify_auth_error({"error": "speed_limit_error"}) == "rate_limit"
    assert mask_username("202500001234") == "2025****1234"
    assert mask_username("123") == "***"
    assert mask_username("@example") == "***@example"
    assert mask_ip("172.21.10.20") == "172.21.*.*"
    assert b"127.0.0.1" == "127.0.0.1".encode("idna")
    assert b"renzheng.shengda.edu.cn" == "renzheng.shengda.edu.cn".encode("idna")
    if os.name == "nt":
        assert get_tcp_stats() is not None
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
        "用法: python srun_autologin.py [--setup | --once | --daemon | --status | --stop | --wait-running [秒] | --logout | --resume | --diagnose | --tail-log [N] | --self-test | --self-test-offline]"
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
        if cmd == "--resume":
            return cmd_resume()
        if cmd == "--diagnose":
            return cmd_diagnose()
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
