import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))
import srun_autologin as sa


class _FakeClient:
    def __init__(self, responses: list[dict | Exception]):
        self.portal_url = "http://mock.local"
        self.responses = list(responses)
        self.calls: list[tuple[str, dict]] = []

    def set_portal(self, portal_url: str) -> None:
        self.portal_url = portal_url

    def request_raw(self, path_and_query: str, timeout=None, idempotent: bool = True):
        return 302, {"location": "/srun_portal_pc?ac_id=1&theme=pro"}, b""

    def get_jsonp(self, path: str, params=None, timeout=None, idempotent: bool = True):
        self.calls.append((path, dict(params or {})))
        nxt = self.responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


def _unique_kernel_name(prefix: str) -> str:
    return rf"Local\ShengdaSrunUnitTest_{prefix}_{os.getpid()}_{time.monotonic_ns()}"


def _make_cfg(portal_url: str = "http://mock.invalid", **overrides) -> dict:
    cfg = {
        "username": "202500000001",
        "password": "pw",
        "portal_url": portal_url,
        "ac_id": "1",
        "domain": "",
        "check_interval": 30,
    }
    cfg.update(overrides)
    return cfg


class TestSrunRegression(unittest.TestCase):
    def test_00_zero_heavy_stdlib_imports_and_clean_module_count(self):
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    f"import sys; sys.path.insert(0, {str(ROOT_DIR)!r}); "
                    "import srun_autologin; "
                    "bad=[m for m in ('ssl','_ssl','hashlib','_hashlib','hmac','unicodedata','urllib.request','email','http.client','logging','argparse','getpass','tempfile') if m in sys.modules]; "
                    "assert not bad, bad; "
                    "stdlib_cnt=len([m for m in sys.modules if not m.startswith('srun_core')]); "
                    "print(stdlib_cnt)"
                ),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )
        self.assertLess(int(proc.stdout.strip()), 95)

    def test_p1_01_uncertain_identity_never_cleans_or_logs_out(self):
        cfg = _make_cfg()
        uncertain_verdicts = [
            lambda _u: (_ for _ in ()).throw(TimeoutError("verify timeout")),
            lambda _u: (True, {"error": "ok", "online_ip": "192.0.2.5"}),  # missing user_name
            lambda _u: (False, {}),  # empty object
            lambda _u: (False, {"error": "fail", "ecode": "E500", "error_msg": "internal_error"}),
            lambda _u: (True, {"error": "ok", "user_name": "999999999999", "online_ip": "192.0.2.5"}),
            lambda _u: (True, {"error": "ok", "user_name": "202500000001", "online_ip": "192.0.2.99"}),  # IP changed
        ]
        for idx, verify_cb in enumerate(uncertain_verdicts):
            sa._LAST_REAUTH_MONO = 0.0
            dm_calls = [0]
            cli = _FakeClient(
                [
                    {"challenge": "t1", "client_ip": "192.0.2.5"},
                    {"error": "fail", "error_msg": "ip_already_online_error"},
                ]
            )
            ok, _msg, _res = sa.login(
                cfg,
                client=cli,
                dm_fn=lambda _c, _ip: (dm_calls.__setitem__(0, dm_calls[0] + 1) or (True, {"error": "ok"})),
                check_fn=verify_cb,
                auth_mutex_name=None,
            )
            self.assertFalse(ok, f"case {idx} must return False")
            self.assertEqual(dm_calls[0], 0, f"case {idx} must NOT call rad_user_dm")

        # Verified same user & same IP -> returns True without cleanup
        sa._LAST_REAUTH_MONO = 0.0
        dm_calls_ok = [0]
        cli_ok = _FakeClient(
            [
                {"challenge": "t1", "client_ip": "192.0.2.5"},
                {"error": "fail", "error_msg": "ip_already_online_error"},
            ]
        )
        ok_self, msg_self, _ = sa.login(
            cfg,
            client=cli_ok,
            dm_fn=lambda _c, _ip: (dm_calls_ok.__setitem__(0, dm_calls_ok[0] + 1) or (True, {"error": "ok"})),
            check_fn=lambda _u: (True, {"error": "ok", "user_name": "202500000001", "online_ip": "192.0.2.5"}),
            auth_mutex_name=None,
        )
        self.assertTrue(ok_self)
        self.assertEqual(dm_calls_ok[0], 0)
        self.assertIn("核验确认", msg_self)

        # Confirmed offline (not_online_error) -> cleanup proceeds; failure/timeout never returns True
        sa._LAST_REAUTH_MONO = 0.0
        cli_dm_fail = _FakeClient(
            [
                {"challenge": "t1", "client_ip": "192.0.2.5"},
                {"error": "fail", "error_msg": "ip_already_online_error"},
                {"error": "fail", "error_msg": "dm_failed"},
            ]
        )
        ok_dm_f, msg_dm_f, _ = sa.login(
            cfg,
            client=cli_dm_fail,
            check_fn=lambda _u: (False, {"error": "not_online_error"}),
            sleep_fn=lambda _: False,
            auth_mutex_name=None,
        )
        self.assertFalse(ok_dm_f)
        self.assertIn("清理僵死会话失败", msg_dm_f)

        # logout() MUST refuse other user, IP-only, empty {}, gateway error (0 logout calls!)
        for bad_check in (
            lambda _u: (True, {"error": "ok", "user_name": "888888888888", "online_ip": "192.0.2.5"}),
            lambda _u: (True, {"error": "ok", "online_ip": "192.0.2.5"}),
            lambda _u: (False, {}),
            lambda _u: (False, {"error": "fail", "ecode": "E500"}),
        ):
            cli_lo = _FakeClient([{"error": "ok"}])
            ok_lo, _msg_lo, _ = sa.logout(
                cfg, client=cli_lo, check_fn=bad_check, auth_mutex_name=None
            )
            self.assertFalse(ok_lo)
            self.assertEqual(len(cli_lo.calls), 0)

    def test_p1_02_auth_pause_survives_other_user_ip_only_and_interval_edit(self):
        cfg = _make_cfg(password="wrong_pw")
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "p1_02.log"
            cfg_path = Path(td) / "config.json"
            logger = sa.SimpleLogger(log_path)
            sa.save_config(
                cfg["username"], cfg["password"], check_interval=30, portal_url=cfg["portal_url"], config_path=cfg_path
            )
            loaded = sa.load_config(cfg_path)
            state = {
                "net_state": None,
                "fail_streak": 0,
                "unreachable_streak": 0,
                "config_mtime_ns": sa.get_config_mtime_ns(cfg_path),
                "cred_fp": sa._cred_fingerprint(loaded),
            }
            login_calls = [0]

            def fake_login(_cfg):
                login_calls[0] += 1
                return False, "登录失败: [E2553] 账号或密码错误", {"ecode": "E2553"}

            fake_now = [100.0]
            sa.daemon_step(
                loaded,
                state,
                logger,
                check_fn=lambda _: (False, {"error": "not_online_error"}),
                login_fn=fake_login,
                sleep_fn=lambda _: False,
                mono_fn=lambda: fake_now[0],
            )
            self.assertEqual(login_calls[0], 1)
            self.assertEqual(state.get("auth_paused_code"), "credential")

            # Other user online -> offline, IP-only online -> offline: MUST NOT unlock E2553 pause
            for seq_check in (
                lambda _: (True, {"error": "ok", "user_name": "999900001111", "online_ip": "192.0.2.8"}),
                lambda _: (False, {"error": "not_online_error"}),
                lambda _: (True, {"error": "ok", "online_ip": "192.0.2.8"}),
                lambda _: (False, {"error": "not_online_error"}),
            ):
                fake_now[0] += 10.0
                sa.daemon_step(
                    loaded, state, logger, check_fn=seq_check, login_fn=fake_login, sleep_fn=lambda _: False, mono_fn=lambda: fake_now[0]
                )
            self.assertEqual(login_calls[0], 1)

            # Changing only check_interval (30 -> 31) with SAME password MUST preserve pause!
            sa.save_config(
                cfg["username"], cfg["password"], check_interval=31, portal_url=cfg["portal_url"], config_path=cfg_path
            )
            t_ns = (sa.get_config_mtime_ns(cfg_path) or time.time_ns()) + 10_000_000
            os.utime(cfg_path, ns=(t_ns, t_ns))
            loaded, reloaded = sa.reload_config_if_changed(loaded, state, logger, config_path=cfg_path)
            self.assertTrue(reloaded)
            self.assertEqual(loaded["check_interval"], 31)
            self.assertIsNotNone(state.get("auth_paused_reason"))
            sa.daemon_step(
                loaded,
                state,
                logger,
                check_fn=lambda _: (False, {"error": "not_online_error"}),
                login_fn=fake_login,
                sleep_fn=lambda _: False,
                mono_fn=lambda: fake_now[0] + 10.0,
            )
            self.assertEqual(login_calls[0], 1)

            # Updating password actually clears pause and permits 1 new verification
            sa.save_config(
                cfg["username"], "new_pw", check_interval=31, portal_url=cfg["portal_url"], config_path=cfg_path
            )
            t_ns2 = t_ns + 10_000_000
            os.utime(cfg_path, ns=(t_ns2, t_ns2))
            loaded, reloaded2 = sa.reload_config_if_changed(loaded, state, logger, config_path=cfg_path)
            self.assertTrue(reloaded2)
            self.assertIsNone(state.get("auth_paused_reason"))
            sa.daemon_step(
                loaded,
                state,
                logger,
                check_fn=lambda _: (False, {"error": "not_online_error"}),
                login_fn=lambda _c: (login_calls.__setitem__(0, login_calls[0] + 1) or (True, "ok", {"error": "ok"})),
                sleep_fn=lambda _: False,
                mono_fn=lambda: fake_now[0] + 20.0,
            )
            self.assertEqual(login_calls[0], 2)

            # cmd_once must reject other-user and IP-only online
            for bad_once in (
                lambda _: (True, {"error": "ok", "user_name": "888888888888", "online_ip": "192.0.2.8"}),
                lambda _: (True, {"error": "ok", "online_ip": "192.0.2.8"}),
            ):
                called = [0]
                rc_once = sa.cmd_once(
                    config_path=cfg_path,
                    check_fn=bad_once,
                    login_fn=lambda _c: (called.__setitem__(0, 1) or (True, "ok", {})),
                    logger=sa._NullLogger(),
                )
                self.assertEqual(rc_once, 1)
                self.assertEqual(called[0], 0)

            # Distinct fatal recovery categories
            self.assertEqual(sa._fatal_error_category({"ecode": "E2553"})[0], "credential")
            self.assertEqual(sa._fatal_error_category({"ecode": "E2533"})[0], "lockout")
            self.assertEqual(sa._fatal_error_category({"ecode": "E2616"})[0], "arrears")
            self.assertEqual(sa._fatal_error_category({"ecode": "E2606"})[0], "disabled")

    def test_p1_03_credential_bound_to_gateway_and_corrupt_config_no_fallback(self):
        srv_b = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_b.bind(("127.0.0.1", 0))
        srv_b.listen(4)
        port_b = srv_b.getsockname()[1]
        b_hits = [0]
        stop_b = threading.Event()

        def watch_b():
            srv_b.settimeout(0.05)
            while not stop_b.is_set():
                try:
                    c, _ = srv_b.accept()
                    b_hits[0] += 1
                    c.close()
                except TimeoutError:
                    continue
                except OSError:
                    break

        tb = threading.Thread(target=watch_b, daemon=True)
        tb.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                cfg_path = Path(td) / "config.json"
                url_a = "http://127.0.0.1:18081"
                url_b = f"http://127.0.0.1:{port_b}"
                sa.save_config("202500000001", "secret_pw", portal_url=url_a, config_path=cfg_path)
                raw_obj = json.loads(cfg_path.read_text(encoding="utf-8"))
                # Keep password_dpapi verbatim, swap portal_url -> url_b
                raw_obj["portal_url"] = url_b
                cfg_path.write_text(json.dumps(raw_obj), encoding="utf-8")

                with self.assertRaises(ValueError):
                    sa.load_config(cfg_path)

                # Even stripping cred_version must fail when target != DEFAULT_PORTAL_URL
                raw_obj.pop("cred_version", None)
                cfg_path.write_text(json.dumps(raw_obj), encoding="utf-8")
                with self.assertRaises(ValueError):
                    sa.load_config(cfg_path)

                # Hot-reload must also reject swapped portal_url, leaving gateway B with 0 hits
                sa.save_config("202500000001", "secret_pw", portal_url=url_a, config_path=cfg_path)
                cfg_a = sa.load_config(cfg_path)
                cli = sa.DirectHttpClient(url_a)
                state = {"config_mtime_ns": sa.get_config_mtime_ns(cfg_path)}
                tampered = json.loads(cfg_path.read_text(encoding="utf-8"))
                tampered["portal_url"] = url_b
                cfg_path.write_text(json.dumps(tampered), encoding="utf-8")
                t_ns = time.time_ns() + 10_000_000
                os.utime(cfg_path, ns=(t_ns, t_ns))
                new_cfg, reloaded = sa.reload_config_if_changed(
                    cfg_a, state, sa._NullLogger(), config_path=cfg_path, client=cli
                )
                self.assertFalse(reloaded)
                self.assertEqual(new_cfg["portal_url"], url_a)
                cli.close()

                # Corrupt config in cmd_setup must preserve broken file & return 1
                for bad_text in (
                    "{broken json",
                    json.dumps({"username": "u", "check_interval": "bad"}),
                    json.dumps({"username": "u", "portal_url": "ftp://bad.invalid"}),
                    json.dumps({"username": "u", "portal_url": "https://bad.invalid/subpath"}),
                ):
                    cfg_path.write_text(bad_text, encoding="utf-8")
                    rc = sa.cmd_setup(config_path=cfg_path, input_fn=lambda _p: "", getpass_fn=lambda _p: "x", test_network=False)
                    self.assertEqual(rc, 1)
                    self.assertEqual(cfg_path.read_text(encoding="utf-8"), bad_text)

                # cmd_setup changing gateway requires explicit "yes" confirmation
                sa.save_config("u1", "old_pw", portal_url=url_a, ac_id="44", domain="@d", config_path=cfg_path)
                abort_inputs = iter([url_b, "no"])
                rc_abort = sa.cmd_setup(
                    config_path=cfg_path,
                    input_fn=lambda _p: next(abort_inputs),
                    getpass_fn=lambda _p: "x",
                    test_network=False,
                )
                self.assertEqual(rc_abort, 1)
                self.assertEqual(sa.load_config(cfg_path)["portal_url"], url_a)

                # Confirming existing gateway preserves ac_id & domain cleanly
                keep_inputs = iter(["", "", "45"])
                rc_keep = sa.cmd_setup(
                    config_path=cfg_path,
                    input_fn=lambda _p: next(keep_inputs),
                    getpass_fn=lambda _p: "new_pw_!@#",
                    test_network=False,
                )
                self.assertEqual(rc_keep, 0)
                loaded_after = sa.load_config(cfg_path)
                self.assertEqual((loaded_after["portal_url"], loaded_after["ac_id"], loaded_after["domain"], loaded_after["check_interval"]), (url_a, "44", "@d", 45))

            self.assertEqual(b_hits[0], 0)
        finally:
            stop_b.set()
            srv_b.close()
            tb.join(timeout=2)

    def test_p1_04_no_concurrent_wizard_daemon_login_and_no_timeout_resend(self):
        # 1. When current install daemon is running, cmd_setup saves config without making direct login requests
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            inputs = iter(["", "202500000001", "30"])
            with mock.patch.object(sa, "check_online", side_effect=AssertionError("should not probe directly")):
                with mock.patch.object(sa, "login", side_effect=AssertionError("should not login directly")):
                    rc = sa.cmd_setup(
                        config_path=cfg_path,
                        input_fn=lambda _p: next(inputs),
                        getpass_fn=lambda _p: "pw123",
                        test_network=True,
                        daemon_running_fn=lambda: True,
                    )
            self.assertEqual(rc, 0)
            self.assertEqual(sa.load_config(cfg_path)["password"], "pw123")

        # 2. Read timeout on state-changing login/dm/logout sends EXACTLY 1 request (never resends!)
        for mode in ("login_timeout", "dm_timeout", "logout_timeout"):
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(4)
            port = srv.getsockname()[1]
            req_paths: list[str] = []
            stop_srv = threading.Event()
            conns: list[socket.socket] = []

            def worker():
                srv.settimeout(0.05)
                while not stop_srv.is_set():
                    try:
                        conn, _ = srv.accept()
                    except TimeoutError:
                        continue
                    except OSError:
                        break
                    conns.append(conn)
                    conn.settimeout(0.5)
                    try:
                        while not stop_srv.is_set():
                            data = conn.recv(4096).decode("latin-1", errors="replace")
                            if not data:
                                break
                            first = data.splitlines()[0]
                            req_paths.append(first)
                            if "/get_challenge" in first:
                                body = b'cb({"challenge":"tok1","client_ip":"192.0.2.5"})'
                                conn.sendall(
                                    b"HTTP/1.1 200 OK\r\n"
                                    + f"Content-Length: {len(body)}\r\n".encode()
                                    + b"Connection: keep-alive\r\n\r\n"
                                    + body
                                )
                            elif "/rad_user_info" in first:
                                body = b'cb({"error":"ok","user_name":"202500000001","online_ip":"192.0.2.5"})'
                                conn.sendall(
                                    b"HTTP/1.1 200 OK\r\n"
                                    + f"Content-Length: {len(body)}\r\n".encode()
                                    + b"Connection: keep-alive\r\n\r\n"
                                    + body
                                )
                            else:
                                # Stall after state-changing request received so client hits read timeout
                                time.sleep(0.4)
                                break
                    except Exception:
                        pass

            th = threading.Thread(target=worker, daemon=True)
            th.start()
            try:
                cli = sa.DirectHttpClient(f"http://127.0.0.1:{port}", timeout=0.15)
                cfg = _make_cfg(portal_url=f"http://127.0.0.1:{port}")
                if mode == "login_timeout":
                    with self.assertRaises((TimeoutError, socket.timeout)):
                        sa.login(cfg, timeout=0.15, client=cli, auth_mutex_name=None)
                    sends = [r for r in req_paths if "/cgi-bin/srun_portal" in r]
                    self.assertEqual(len(sends), 1)
                elif mode == "dm_timeout":
                    with self.assertRaises((TimeoutError, socket.timeout)):
                        sa.logout_dm(cfg, "192.0.2.5", timeout=0.15, client=cli)
                    sends = [r for r in req_paths if "/cgi-bin/rad_user_dm" in r]
                    self.assertEqual(len(sends), 1)
                elif mode == "logout_timeout":
                    with self.assertRaises((TimeoutError, socket.timeout)):
                        sa.logout(cfg, timeout=0.15, client=cli, auth_mutex_name=None)
                    sends = [r for r in req_paths if "/cgi-bin/srun_portal" in r]
                    self.assertEqual(len(sends), 1)
                cli.close()
            finally:
                stop_srv.set()
                for c in conns:
                    try:
                        c.close()
                    except OSError:
                        pass
                srv.close()
                th.join(timeout=2)

    def test_p2_01_isolated_mock_daemon_survives_self_test_and_suite(self):
        if os.name != "nt":
            self.skipTest("Win32 kernel events require Windows")
        mock_stop = _unique_kernel_name("MockDaemonStop")
        mock_pre_set = _unique_kernel_name("OtherSignal")
        ev_other = sa._kernel32.CreateEventW(None, True, False, mock_pre_set)
        try:
            sa._kernel32.SetEvent(ev_other)
            with tempfile.TemporaryDirectory() as td:
                dummy_cfg = Path(td) / "config.json"
                with sa.KernelEventBus(config_path=dummy_cfg, stop_event_name=mock_stop) as bus:
                    self.assertFalse(bus.is_stop_signaled())
                    proc = subprocess.run(
                        [sys.executable, str(ROOT_DIR / "srun_autologin.py"), "--self-test-offline"],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        check=True,
                    )
                    self.assertIn("[PASS]", proc.stdout)
                    self.assertFalse(bus.is_stop_signaled())
                    self.assertEqual(sa._kernel32.WaitForSingleObject(ev_other, 0), 0)
        finally:
            sa._kernel32.CloseHandle(ev_other)

    def test_p2_02_multi_install_isolation_and_literal_path_matching(self):
        with tempfile.TemporaryDirectory() as td:
            dir_a = Path(td) / "中文 空格 [x]"
            dir_b = Path(td) / "中文 空格 x"
            dir_a.mkdir()
            dir_b.mkdir()
            id_a = sa._compute_install_id(dir_a)
            id_b = sa._compute_install_id(dir_b)
            self.assertNotEqual(id_a, id_b)
            self.assertNotEqual(sa.get_startup_lnk_path(id_a), sa.get_startup_lnk_path(id_b))

            # Verify literal string matching logic used in 4_停止后台保活.bat on [x] vs x
            ps_script = (
                "$dirA = [System.IO.Path]::GetFullPath($env:DIR_A).TrimEnd('\\','/'); "
                "$pyA = [System.IO.Path]::Combine($dirA, 'srun_autologin.py'); "
                "$cmdA = '\"python.exe\" \"' + $pyA + '\" --daemon'; "
                "$cmdB = '\"python.exe\" \"' + [System.IO.Path]::Combine($env:DIR_B, 'srun_autologin.py') + '\" --daemon'; "
                "$matchA = $cmdA.IndexOf($pyA, [StringComparison]::OrdinalIgnoreCase) -ge 0; "
                "$matchB = $cmdB.IndexOf($pyA, [StringComparison]::OrdinalIgnoreCase) -ge 0; "
                "Write-Output \"$matchA|$matchB\""
            )
            env = dict(os.environ, DIR_A=str(dir_a), DIR_B=str(dir_b))
            out = subprocess.check_output(
                ["powershell", "-NoProfile", "-Command", ps_script],
                env=env,
                text=True,
                encoding="utf-8",
                errors="replace",
            ).strip()
            self.assertEqual(out, "True|False")

            # Verify two isolated daemon mutexes for distinct dirs do not interfere
            m_a = sa.acquire_daemon_mutex(rf"Local\ShengdaSrunDaemon_{id_a}_{os.getpid()}")
            m_b = sa.acquire_daemon_mutex(rf"Local\ShengdaSrunDaemon_{id_b}_{os.getpid()}")
            try:
                self.assertIsNotNone(m_a)
                self.assertIsNotNone(m_b)
            finally:
                sa.release_daemon_mutex(m_a)
                sa.release_daemon_mutex(m_b)

    def test_p2_03_stop_during_probe_triggers_zero_logins(self):
        if os.name != "nt":
            self.skipTest("Win32 event requires Windows")
        stop_name = _unique_kernel_name("ProbeStop")
        with tempfile.TemporaryDirectory() as td:
            with sa.KernelEventBus(config_path=Path(td) / "config.json", stop_event_name=stop_name) as bus:
                # Signal stop after 30ms during wait_gateway_ready
                timer = threading.Timer(0.03, lambda: sa.signal_daemon_stop(stop_name))
                timer.start()
                cli = sa.DirectHttpClient("http://127.0.0.1:9", timeout=0.2)
                t0 = time.monotonic()
                ready = sa.wait_gateway_ready(cli, bus, max_wait=2.0)
                dt = time.monotonic() - t0
                timer.join(timeout=1)
                cli.close()
                self.assertFalse(ready)
                self.assertLess(dt, 0.5)

                # daemon_step must perform 0 logins when stop is signaled
                calls = [0]
                cfg = _make_cfg()
                state = {"net_state": None, "fail_streak": 0, "unreachable_streak": 0}
                sa.daemon_step(
                    cfg,
                    state,
                    sa._NullLogger(),
                    check_fn=lambda _: (False, {"error": "not_online_error"}),
                    login_fn=lambda _: (calls.__setitem__(0, calls[0] + 1) or (True, "ok", {})),
                    sleep_fn=bus.wait_stop,
                    stop_check_fn=bus.is_stop_signaled,
                )
                self.assertEqual(calls[0], 0)

    def test_p2_04_complete_log_masking_and_pii_scrubbing(self):
        # 1..12 char usernames + malformed @example
        self.assertEqual(sa.mask_username(""), "-")
        self.assertEqual(sa.mask_username("@example"), "***@example")
        self.assertEqual(sa.mask_username("1"), "***")
        self.assertEqual(sa.mask_username("123"), "***")
        self.assertEqual(sa.mask_username("1234"), "1****4")
        self.assertEqual(sa.mask_username("1234567"), "1****7")
        self.assertEqual(sa.mask_username("12345678"), "1****8")
        self.assertEqual(sa.mask_username("123456789"), "123****89")
        self.assertEqual(sa.mask_username("202500001234"), "2025****1234")
        self.assertEqual(sa.mask_username("202500001234@unicom"), "2025****1234@unicom")
        self.assertEqual(sa.mask_ip("172.21.10.20"), "172.21.*.*")

        # Unknown gateway error containing fake student ID and IP MUST NOT enter log file
        err_res = {
            "ecode": "E9999",
            "error_msg": "debug user=202512345678 ip=192.0.2.88 failed",
            "ploy_msg": "raw 202512345678@cmcc",
        }
        translated = sa.translate_srun_error(err_res)
        self.assertIn("E9999", translated)
        self.assertNotIn("202512345678", translated)
        self.assertNotIn("192.0.2.88", translated)

        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "scrub.log"
            logger = sa.SimpleLogger(log_path)
            logger.warning(
                "连接异常 网关=http://218.198.32.106 用户=202512345678 IP=192.0.2.88 raw=%s",
                translated,
            )
            written = log_path.read_text(encoding="utf-8")
            self.assertIn("http://218.198.32.106", written)
            self.assertNotIn("202512345678", written)
            self.assertNotIn("192.0.2.88", written)
            self.assertIn("2025****5678", written)
            self.assertIn("192.0.*.*", written)

    def test_p2_05_challenge_and_status_errors_enter_auth_protection(self):
        cfg = _make_cfg()
        # 1. get_challenge returning E2531 / E2553 / E2532 / E2620 calls challenge ONCE & classifies properly
        for ecode, expected_cat, expected_paused in (
            ("E2531", "fatal", True),
            ("E2553", "fatal", True),
            ("E2532", "rate_limit", False),
            ("E2620", "device_limit", False),
        ):
            cli = _FakeClient([{"error": "fail", "ecode": ecode}])
            state = {"net_state": None, "fail_streak": 0, "unreachable_streak": 0}
            wait_sec = sa.daemon_step(
                cfg,
                state,
                sa._NullLogger(),
                check_fn=lambda _: (False, {"error": "not_online_error"}),
                login_fn=lambda c: sa.login(c, client=cli, auth_mutex_name=None),
                sleep_fn=lambda _: False,
                mono_fn=lambda: 100.0,
            )
            self.assertEqual(len(cli.calls), 1, f"{ecode} must stop on 1st challenge failure")
            if expected_paused:
                self.assertIsNotNone(state.get("auth_paused_reason"))
            elif expected_cat == "rate_limit":
                self.assertGreaterEqual(wait_sec, 12.0)
            else:
                self.assertGreaterEqual(wait_sec, 60.0)

        # 2. rad_user_info returning {}, E500, E2533, E2532 MUST NOT trigger login()
        for status_res in ({}, {"error": "server_error"}, {"ecode": "E2533"}, {"ecode": "E2532"}):
            login_cnt = [0]
            state = {"net_state": None, "fail_streak": 0, "unreachable_streak": 0}
            sa.daemon_step(
                cfg,
                state,
                sa._NullLogger(),
                check_fn=lambda _u, r=status_res: (False, r),
                login_fn=lambda _c: (login_cnt.__setitem__(0, login_cnt[0] + 1) or (True, "ok", {})),
                sleep_fn=lambda _: False,
                mono_fn=lambda: 100.0,
            )
            self.assertEqual(login_cnt[0], 0)

        # 3. Contradictory synthetic response never marks login success
        self.assertFalse(sa._is_login_success({"error": "ok", "ecode": "E2553"}))
        self.assertFalse(sa._is_login_success({"res": "ok", "error_msg": "ip_already_online_error"}))

        # 4. Transient cooldown blocks burst across rapid consecutive network events
        t_calls = [0]
        state_tr = {"net_state": None, "fail_streak": 0, "unreachable_streak": 0}
        now = [100.0]
        sa.daemon_step(
            cfg,
            state_tr,
            sa._NullLogger(),
            check_fn=lambda _: (False, {"error": "not_online_error"}),
            login_fn=lambda _: (t_calls.__setitem__(0, t_calls[0] + 1) or (False, "fail", {"error": "fail"})),
            sleep_fn=lambda _: False,
            mono_fn=lambda: now[0],
        )
        first_calls = t_calls[0]
        self.assertEqual(first_calls, 2)  # initial fail_streak==0 retries once after 3s
        for dt in (0.2, 0.5, 1.0):
            now[0] += dt
            sa.daemon_step(
                cfg,
                state_tr,
                sa._NullLogger(),
                check_fn=lambda _: (False, {"error": "not_online_error"}),
                login_fn=lambda _: (t_calls.__setitem__(0, t_calls[0] + 1) or (False, "fail", {"error": "fail"})),
                sleep_fn=lambda _: False,
                mono_fn=lambda: now[0],
            )
        self.assertEqual(t_calls[0], first_calls)  # 0 extra burst calls within 5s transient cooldown!

    def test_p2_06_config_temp_lock_retry_deleted_pause_and_validation(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            logger = sa.SimpleLogger(Path(td) / "cfg.log")
            sa.save_config("u1", "pw1", check_interval=30, config_path=cfg_path)
            cfg = sa.load_config(cfg_path)
            state = {"config_mtime_ns": sa.get_config_mtime_ns(cfg_path), "cred_fp": sa._cred_fingerprint(cfg)}

            # Save new config, simulate PermissionError on 1st reload, readable on 2nd with SAME mtime_ns
            sa.save_config("u1", "pw2", check_interval=45, config_path=cfg_path)
            orig_load = sa.load_config
            with mock.patch.object(sa, "load_config", side_effect=PermissionError("locked")):
                c1, r1 = sa.reload_config_if_changed(cfg, state, logger, config_path=cfg_path)
            self.assertFalse(r1)
            self.assertTrue(state.get("config_retry_pending"))
            self.assertEqual(c1["password"], "pw1")

            c2, r2 = sa.reload_config_if_changed(c1, state, logger, config_path=cfg_path)
            self.assertTrue(r2)
            self.assertFalse(state.get("config_retry_pending"))
            self.assertEqual(c2["password"], "pw2")
            self.assertEqual(c2["check_interval"], 45)
            self.assertIs(sa.load_config, orig_load)

            # Deleting config for 2 consecutive checks pauses auto auth
            cfg_path.unlink()
            sa.reload_config_if_changed(c2, state, logger, config_path=cfg_path)
            sa.reload_config_if_changed(c2, state, logger, config_path=cfg_path)
            self.assertEqual(state.get("auth_paused_code"), "config_missing")
            chk_cnt = [0]
            sa.daemon_step(
                c2,
                state,
                logger,
                check_fn=lambda _: (chk_cnt.__setitem__(0, 1) or (False, {"error": "not_online_error"})),
                login_fn=lambda _: (False, "fail", {}),
            )
            self.assertEqual(chk_cnt[0], 0)

            # Reject null password, bool interval, huge interval
            for bad in (
                {"username": "u1", "password": None, "portal_url": sa.DEFAULT_PORTAL_URL},
                {"username": "u1", "password": "p", "check_interval": True},
                {"username": "u1", "password": "p", "check_interval": 10**50},
                {"username": "u1", "password": "p", "check_interval": 2},
            ):
                cfg_path.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaises(ValueError):
                    sa.load_config(cfg_path)

    def test_p2_07_shortcut_failure_and_bat_exit_codes(self):
        # 1. Verify 5_开启开机自启.bat PowerShell shortcut logic fails with non-zero and NO [OK] on missing parent dir
        with tempfile.TemporaryDirectory() as td:
            bad_lnk = Path(td) / "missing_parent" / "test.lnk"
            bat5_ps = (
                "$ErrorActionPreference='Stop'; "
                "try { "
                "$norm=[System.IO.Path]::GetFullPath($env:SRUN_DIR).TrimEnd('\\','/'); "
                "$lnk=$env:SRUN_LNK; "
                "$parent=[System.IO.Path]::GetDirectoryName($lnk); "
                "if (-not (Test-Path -LiteralPath $parent)) { throw ('启动目录不存在: ' + $parent) }; "
                "$ws=New-Object -ComObject WScript.Shell; "
                "$s=$ws.CreateShortcut($lnk); "
                "$s.TargetPath=$env:SRUN_TARGET; $s.Save(); "
                "Write-Host ('[OK] 已开启开机自启: ' + $lnk) "
                "} catch { Write-Error $_; exit 1 }"
            )
            res = subprocess.run(
                ["powershell", "-NoProfile", "-Command", bat5_ps],
                env=dict(os.environ, SRUN_DIR=str(ROOT_DIR), SRUN_LNK=str(bad_lnk), SRUN_TARGET="pythonw.exe"),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertNotIn("[OK]", res.stdout)

        # 2. Verify 1_配置账号.bat contains no parenthesized %errorlevel% trap
        bat1 = (ROOT_DIR / "1_配置账号.bat").read_text(encoding="utf-8")
        self.assertIn("SETUP_RC", bat1)
        self.assertNotIn("if exist \"%~dp0srun_autologin.exe\" (", bat1)

    def test_p2_08_release_script_failure_branches(self):
        # Extract & test the exact publish guard structure against mock gh shim
        wf_text = (ROOT_DIR / ".github/workflows/release.yml").read_text(encoding="utf-8")
        marker = "          $ErrorActionPreference = \"Stop\"\n"
        self.assertIn(marker, wf_text)
        block = wf_text.split(marker, 1)[1]
        ps_lines = [ln[10:] if ln.startswith("          ") else ln for ln in block.splitlines()]
        script_body = "$ErrorActionPreference = \"Stop\"\n" + "\n".join(ps_lines)

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            zip_path = td_p / "shengda-campus-autologin-win64-v9.9.9.zip"
            zip_path.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
            sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
            (td_p / "SHA256SUMS.txt").write_text(f"{sha}  {zip_path.name}\n", encoding="ascii")
            (td_p / "release_notes.md").write_text("notes", encoding="utf-8")
            shim_dir = td_p / "bin"
            shim_dir.mkdir()
            edit_marker = td_p / "published.flag"
            gh_py = td_p / "mock_gh.py"
            gh_py.write_text(
                """
import json, os, sys
args = sys.argv[1:]
mode = os.environ["MOCK_MODE"]
edit_marker = os.environ["EDIT_MARKER"]
if args[:2] == ["api", "-i"] and "/git/ref/tags/" in args[2]:
    if mode == "tag_mismatch":
        print("HTTP/2 200\\n\\n" + json.dumps({"object": {"type": "commit", "sha": "0"*40}}))
        sys.exit(0)
    print("HTTP/2 404\\n\\n{}")
    sys.exit(1)
if args[:2] == ["api", "-i"] and "/releases/tags/" in args[2]:
    if mode == "api_500":
        print("HTTP/2 500\\n\\nInternal Error")
        sys.exit(1)
    if mode == "rel_exists":
        print("HTTP/2 200\\n\\n{}")
        sys.exit(0)
    print("HTTP/2 404\\n\\n{}")
    sys.exit(1)
if args[0] == "api" and "/releases?per_page=100" in args[1]:
    if mode == "draft_exists":
        print(json.dumps([{"tag_name": "v9.9.9", "draft": True}]))
        sys.exit(0)
    print("[]")
    sys.exit(0)
if args[:2] == ["release", "create"]:
    if mode == "create_fail":
        sys.exit(1)
    sys.exit(0)
if args[:2] == ["release", "view"]:
    if mode == "bad_asset":
        print(json.dumps({"isDraft": True, "assets": []}))
        sys.exit(0)
    print(json.dumps({"isDraft": True, "assets": [
        {"name": os.environ["ZIP_NAME"], "size": int(os.environ["ZIP_SIZE"])},
        {"name": "SHA256SUMS.txt", "size": int(os.environ["SUMS_SIZE"])},
    ]}))
    sys.exit(0)
if args[:2] == ["release", "edit"]:
    open(edit_marker, "w").write("PUBLISHED")
    sys.exit(0)
sys.exit(1)
""".strip(),
                encoding="utf-8",
            )
            (shim_dir / "gh.cmd").write_text(
                f'@echo off\r\n"{sys.executable}" "{gh_py}" %*\r\n', encoding="utf-8"
            )
            script_file = td_p / "publish.ps1"
            script_file.write_text(script_body, encoding="utf-8")

            for fail_mode in ("api_500", "rel_exists", "draft_exists", "tag_mismatch", "create_fail", "bad_asset"):
                if edit_marker.exists():
                    edit_marker.unlink()
                env = dict(
                    os.environ,
                    PATH=f"{shim_dir};{os.environ.get('PATH', '')}",
                    GH_TOKEN="x",
                    GH_REPO="owner/repo",
                    GITHUB_REF_TYPE="tag",
                    GITHUB_REF_NAME="v9.9.9",
                    GITHUB_SHA="a" * 40,
                    INPUT_TAG="",
                    MOCK_MODE=fail_mode,
                    EDIT_MARKER=str(edit_marker),
                    ZIP_NAME=zip_path.name,
                    ZIP_SIZE=str(zip_path.stat().st_size),
                    SUMS_SIZE=str((td_p / "SHA256SUMS.txt").stat().st_size),
                )
                r = subprocess.run(
                    ["pwsh" if shutil.which("pwsh") else "powershell", "-NoProfile", "-File", str(script_file)],
                    cwd=td,
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                self.assertNotEqual(r.returncode, 0, f"{fail_mode} should fail")
                self.assertFalse(edit_marker.exists(), f"{fail_mode} MUST NOT publish!")

    def test_p2_09_http_host_port_path_rejection_cap_and_deadline(self):
        # 1. Path / query / fragment rejected at validation
        for bad_url in ("http://127.0.0.1:18080/custom", "http://127.0.0.1/?a=1", "http://127.0.0.1/#frag"):
            with self.assertRaises(ValueError):
                sa.validate_portal_url(bad_url)
        self.assertEqual(sa.validate_portal_url("http://127.0.0.1:80/"), "http://127.0.0.1")
        self.assertEqual(sa.validate_portal_url("http://127.0.0.1:18080/"), "http://127.0.0.1:18080")

        # 2. Host header includes explicit port; >256KB close-delimited body raises ValueError; slow drip hits total deadline
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(6)
        port = srv.getsockname()[1]
        captured_hosts: list[str] = []

        def srv_worker():
            # Req 1: Host check
            c1, _ = srv.accept()
            with c1:
                req = c1.recv(4096).decode("latin-1")
                for ln in req.splitlines():
                    if ln.lower().startswith("host:"):
                        captured_hosts.append(ln.split(":", 1)[1].strip())
                c1.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            # Req 2: oversized close-delimited body (> 256 KiB)
            c2, _ = srv.accept()
            with c2:
                _ = c2.recv(4096)
                c2.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + (b"x" * (sa._MAX_HTTP_BODY + 2048)))
            # Req 3: slow drip exceeding 0.25s total deadline
            c3, _ = srv.accept()
            with c3:
                _ = c3.recv(4096)
                try:
                    c3.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
                    for _ in range(10):
                        time.sleep(0.06)
                        c3.sendall(b"1234567890")
                except OSError:
                    pass

        th = threading.Thread(target=srv_worker, daemon=True)
        th.start()
        try:
            cli = sa.DirectHttpClient(f"http://127.0.0.1:{port}", timeout=0.25)
            st, _, body = cli.request_raw("/ok")
            self.assertEqual((st, body), (200, b"ok"))
            self.assertEqual(captured_hosts, [f"127.0.0.1:{port}"])
            cli.close()

            cli2 = sa.DirectHttpClient(f"http://127.0.0.1:{port}", timeout=2.0)
            with self.assertRaises(ValueError):
                cli2.request_raw("/huge")
            cli2.close()

            cli3 = sa.DirectHttpClient(f"http://127.0.0.1:{port}", timeout=0.25)
            t0 = time.monotonic()
            with self.assertRaises((TimeoutError, socket.timeout)):
                cli3.request_raw("/drip")
            self.assertLess(time.monotonic() - t0, 1.0)
            cli3.close()
        finally:
            srv.close()
            th.join(timeout=2)

    def test_self_test_verifies_four_kernel_handles(self):
        if os.name != "nt":
            self.skipTest("Win32 kernel handles require Windows")
        # Real fresh subprocess self-test passes with all 4 handles registered
        ok_proc = subprocess.run(
            [sys.executable, str(ROOT_DIR / "srun_autologin.py"), "--self-test-offline"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )
        self.assertIn("4 类句柄注册", ok_proc.stdout)
        # Simulated 0-handle KernelEventBus MUST FAIL self-test instead of silently passing via timeout
        fail_proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    f"import sys; sys.path.insert(0, {str(ROOT_DIR)!r}); "
                    "import srun_autologin as sa; "
                    "sa.KernelEventBus._init_handles = lambda self: None; "
                    "raise SystemExit(sa.cmd_self_test(offline=True))"
                ),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertNotEqual(fail_proc.returncode, 0)
        self.assertIn("缺少关键内核句柄", fail_proc.stderr + fail_proc.stdout)

    def test_v101_ac_id_timeout_not_cached(self):
        sa._AC_ID_CACHE.clear()
        calls = [0]

        class _FlakyClient:
            def set_portal(self, _u):
                pass

            def request_raw(self, _pq, timeout=None, idempotent: bool = True):
                calls[0] += 1
                if calls[0] == 1:
                    raise TimeoutError("timed out")
                return 302, {"location": "/srun_portal_pc?ac_id=44&theme=pro"}, b""

        fc = _FlakyClient()
        first = sa.detect_ac_id("http://127.0.0.1", "auto", client=fc)
        second = sa.detect_ac_id("http://127.0.0.1", "auto", client=fc)
        third = sa.detect_ac_id("http://127.0.0.1", "auto", client=fc)
        self.assertEqual((first, second, third), ("1", "44", "44"))
        self.assertEqual(calls[0], 2)

    def test_v101_http_chunked_split_keepalive_and_http_error(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def server_worker():
            conn, _ = srv.accept()
            with conn:
                _ = conn.recv(4096)
                p1 = b'cb({"error":"ok","step":1})'
                head1 = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Transfer-Encoding: chunked\r\n"
                    b"Connection: keep-alive\r\n\r\n"
                    + f"{len(p1):x}\r\n".encode()
                    + p1
                    + b"\r\n0\r\n"
                )
                conn.sendall(head1)
                time.sleep(0.03)
                conn.sendall(b"X-Trailer: ok\r\n\r\n")

                _ = conn.recv(4096)
                p2 = b'cb({"error":"ok","step":2})'
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\n"
                    + f"Content-Length: {len(p2)}\r\n".encode()
                    + b"Connection: keep-alive\r\n\r\n"
                    + p2
                )

                _ = conn.recv(4096)
                err_b = b"Internal Server Error"
                conn.sendall(
                    b"HTTP/1.1 500 Internal Server Error\r\n"
                    + f"Content-Length: {len(err_b)}\r\n".encode()
                    + b"Connection: close\r\n\r\n"
                    + err_b
                )

        th = threading.Thread(target=server_worker, daemon=True)
        th.start()
        try:
            cli = sa.DirectHttpClient(f"http://127.0.0.1:{port}", timeout=2.0)
            r1 = cli.get_jsonp("/one")
            r2 = cli.get_jsonp("/two")
            self.assertEqual(r1["step"], 1)
            self.assertEqual(r2["step"], 2)
            with self.assertRaises(RuntimeError):
                cli.get_jsonp("/three")
            cli.close()
        finally:
            srv.close()
            th.join(timeout=2)

    def test_dpapi_v2_and_srun_crypto_vectors(self):
        if os.name == "nt":
            for pw in ("123456", "中文密码!@#", 'a b"c\\d'):
                ent = sa._make_cred_entropy("http://218.198.32.106", "202004060140", "")
                self.assertEqual(sa.dpapi_decrypt(sa.dpapi_encrypt(pw, entropy=ent), entropy=ent), pw)
        p = sa.build_login_payload("202004060140", "111111", "172.21.10.20", "abcdef123456", "1")
        self.assertEqual(p["hmd5"], "a2ca79f8196947ae2162b6e7d1b2d087")
        dm = sa.build_dm_logout_params("202004060140", "172.21.10.20", ts=1700000000)
        expected_dm = hashlib.sha1(b"1700000000202004060140172.21.10.2011700000000").hexdigest()
        self.assertEqual(dm["sign"], expected_dm)

    def test_phase1_idle_ttl_closes_stale_socket_zero_eof_double_send(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(6)
        port = srv.getsockname()[1]
        conn_reqs: list[int] = []
        stop_ev = threading.Event()

        def worker():
            srv.settimeout(0.05)
            while not stop_ev.is_set():
                try:
                    c, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                cnt = 0
                with c:
                    c.settimeout(0.5)
                    while not stop_ev.is_set():
                        try:
                            d = c.recv(4096)
                        except TimeoutError:
                            continue
                        except OSError:
                            break
                        if not d:
                            break
                        cnt += 1
                        body = json.dumps({"error": "ok", "step": cnt}).encode("utf-8")
                        c.sendall(
                            b"HTTP/1.1 200 OK\r\n"
                            + f"Content-Length: {len(body)}\r\n".encode()
                            + b"Connection: keep-alive\r\n\r\n"
                            + body
                        )
                conn_reqs.append(cnt)

        th = threading.Thread(target=worker, daemon=True)
        th.start()
        try:
            cli = sa.DirectHttpClient(f"http://127.0.0.1:{port}", timeout=2.0, idle_ttl=0.15)
            r1 = cli.get_jsonp("/one")
            r2 = cli.get_jsonp("/two")
            self.assertEqual((r1["step"], r2["step"]), (1, 2))  # reused immediately within idle_ttl
            time.sleep(0.22)  # exceed idle_ttl -> proactive close BEFORE send!
            r3 = cli.get_jsonp("/three")
            self.assertEqual(r3["step"], 1)  # opened fresh TCP conn with 0 EOF retries!
            cli.close()
        finally:
            stop_ev.set()
            srv.close()
            th.join(timeout=2)
        self.assertEqual(conn_reqs, [2, 1])

    def test_phase1_speed_limit_error_classified_as_rate_limit(self):
        cfg = _make_cfg()
        self.assertEqual(sa.classify_auth_error({"error": "speed_limit_error"}), "rate_limit")
        self.assertIn("限流", sa.translate_srun_error({"error": "speed_limit_error"}))

        state = {"net_state": None, "fail_streak": 0, "unreachable_streak": 0}
        now = [200.0]
        login_calls = [0]
        wait_s1 = sa.daemon_step(
            cfg,
            state,
            sa._NullLogger(),
            check_fn=lambda _: (False, {"error": "speed_limit_error"}),
            login_fn=lambda _: (login_calls.__setitem__(0, login_calls[0] + 1) or (True, "ok", {})),
            sleep_fn=lambda _: False,
            mono_fn=lambda: now[0],
        )
        self.assertEqual(login_calls[0], 0)
        self.assertEqual(wait_s1, 30.0)
        self.assertGreaterEqual(state.get("query_blocked_until", 0.0), 230.0)
        # During cooldown, calling daemon_step at +5s skips check_fn cleanly
        chk_during = [0]
        rem_s = sa.daemon_step(
            cfg,
            state,
            sa._NullLogger(),
            check_fn=lambda _: (chk_during.__setitem__(0, 1) or (False, {"error": "speed_limit_error"})),
            mono_fn=lambda: 205.0,
        )
        self.assertEqual(chk_during[0], 0)
        self.assertAlmostEqual(rem_s, 25.0, places=1)
        # Second consecutive speed_limit_error escalates 30 -> 60 -> 120
        now[0] = 231.0
        wait_s2 = sa.daemon_step(
            cfg,
            state,
            sa._NullLogger(),
            check_fn=lambda _: (False, {"error": "speed_limit_error"}),
            mono_fn=lambda: now[0],
        )
        self.assertEqual(wait_s2, 60.0)

    def test_phase1_0ms_first_probe_and_physical_nic_filter(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        port = srv.getsockname()[1]
        cli = sa.DirectHttpClient(f"http://127.0.0.1:{port}", timeout=1.0)
        try:
            t0 = time.monotonic()
            ok = sa.wait_gateway_ready(cli, None, max_wait=1.0)
            elapsed = time.monotonic() - t0
            self.assertTrue(ok)
            self.assertLess(elapsed, 0.04)  # 0ms first probe, NO 50ms blind sleep!
        finally:
            cli.close()
            srv.close()

        # Adapter selection strictly rejects Sangfor aTrust VNIC, Wi-Fi Direct, VMware, Clash TUN, Down links
        adapters = [
            {"if_index": 15, "if_type": 53, "oper_status": 1, "friendly_name": "本地连接", "description": "Sangfor aTrust VNIC", "ips": ["10.99.1.5"]},
            {"if_index": 4, "if_type": 71, "oper_status": 1, "friendly_name": "本地连接* 1", "description": "Microsoft Wi-Fi Direct Virtual Adapter", "ips": ["192.168.137.1"]},
            {"if_index": 9, "if_type": 6, "oper_status": 1, "friendly_name": "Clash", "description": "Clash Tunnel Interface", "ips": ["198.18.0.1"]},
            {"if_index": 8, "if_type": 6, "oper_status": 1, "friendly_name": "VMnet8", "description": "VMware Virtual Ethernet Adapter", "ips": ["192.168.80.1"]},
            {"if_index": 3, "if_type": 71, "oper_status": 2, "friendly_name": "WLAN", "description": "Intel(R) Wi-Fi 6E AX211", "ips": ["172.21.5.5"]},
            {"if_index": 14, "if_type": 6, "oper_status": 1, "friendly_name": "以太网", "description": "Realtek PCIe GbE Family Controller", "ips": ["172.21.94.236"]},
        ]
        self.assertEqual(sa._select_physical_ipv4_from_adapters(adapters), "172.21.94.236")

    def test_phase2_https_validation_and_winhttp_client(self):
        self.assertEqual(sa.validate_portal_url("https://renzheng.shengda.edu.cn"), "https://renzheng.shengda.edu.cn")
        self.assertEqual(sa.validate_portal_url("https://renzheng.shengda.edu.cn:443/"), "https://renzheng.shengda.edu.cn")
        self.assertEqual(sa.validate_portal_url("https://renzheng.shengda.edu.cn:8443"), "https://renzheng.shengda.edu.cn:8443")
        with self.assertRaises(ValueError):
            sa.validate_portal_url("https://renzheng.shengda.edu.cn/subpath")
        with self.assertRaises(ValueError):
            sa.validate_portal_url("ftp://renzheng.shengda.edu.cn")

        c_https = sa.create_http_client("https://renzheng.shengda.edu.cn")
        c_http = sa.create_http_client("http://218.198.32.106")
        self.assertIsInstance(c_https, sa.WinHttpClient)
        self.assertIsInstance(c_http, sa.DirectHttpClient)
        c_https.close()
        c_http.close()

        if os.name != "nt":
            self.skipTest("WinHttpClient requires Windows")

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(6)
        port = srv.getsockname()[1]

        def worker():
            # 1. JSONP OK
            c1, _ = srv.accept()
            with c1:
                _ = c1.recv(4096)
                b1 = b'cb({"error":"ok","v":42})'
                c1.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(b1)).encode() + b"\r\nConnection: keep-alive\r\n\r\n" + b1)
            # 2. 302 Location (must NOT auto-redirect)
            c2, _ = srv.accept()
            with c2:
                _ = c2.recv(4096)
                c2.sendall(b"HTTP/1.1 302 Found\r\nLocation: /index_44.html\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
            # 3. Oversized > 256 KiB -> ValueError
            c3, _ = srv.accept()
            with c3:
                _ = c3.recv(4096)
                big = b"a" * (sa._MAX_HTTP_BODY + 4096)
                try:
                    c3.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(big)).encode() + b"\r\nConnection: close\r\n\r\n" + big)
                except OSError:
                    pass

        th = threading.Thread(target=worker, daemon=True)
        th.start()
        try:
            wh = sa.WinHttpClient(f"http://127.0.0.1:{port}", timeout=2.0)
            wh.scheme = "http"
            j = wh.get_jsonp("/api")
            self.assertEqual(j["v"], 42)
            st, hdrs, _ = wh.request_raw("/")
            self.assertEqual(st, 302)
            self.assertEqual(hdrs.get("location"), "/index_44.html")
            with self.assertRaises(ValueError):
                wh.request_raw("/huge")
            wh.close()
        finally:
            srv.close()
            th.join(timeout=2)

    def test_phase2_adaptive_steady_interval_off_campus_and_passive_monitor(self):
        cfg = _make_cfg(check_interval=30, adaptive_interval=True)
        tcp_snap = [{"attempt_fails": 10, "estab_resets": 10, "retrans_segs": 10, "out_segs": 100, "active_opens": 5}]
        ncsi_val = ["internet"]
        mon = sa.PassiveNetMonitor(
            tcp_stats_fn=lambda: dict(tcp_snap[0]),
            ncsi_fn=lambda: ncsi_val[0],
            max_skip_sec=300.0,
        )
        state = {"net_state": None, "fail_streak": 0, "unreachable_streak": 0, "stable_online_streak": 0}
        http_checks = [0]
        now = [100.0]

        def fake_check(_u):
            http_checks[0] += 1
            return True, {"error": "ok", "user_name": "202500000001", "online_ip": "172.21.1.1"}

        # First 2 online checks verify on wire & establish steady state
        w1 = sa.daemon_step(cfg, state, sa._NullLogger(), check_fn=fake_check, mono_fn=lambda: now[0], passive_monitor=mon)
        now[0] += 30.0
        w2 = sa.daemon_step(cfg, state, sa._NullLogger(), check_fn=fake_check, mono_fn=lambda: now[0], passive_monitor=mon)
        self.assertEqual((w1, w2), (30.0, 30.0))
        self.assertEqual(http_checks[0], 2)

        # Steady online checks 3..5 skip wire HTTP when passive OS signals are healthy & back off 60 -> 60 -> 120!
        now[0] += 30.0
        w3 = sa.daemon_step(cfg, state, sa._NullLogger(), check_fn=fake_check, mono_fn=lambda: now[0], passive_monitor=mon)
        now[0] += 60.0
        w4 = sa.daemon_step(cfg, state, sa._NullLogger(), check_fn=fake_check, mono_fn=lambda: now[0], passive_monitor=mon)
        now[0] += 60.0
        w5 = sa.daemon_step(cfg, state, sa._NullLogger(), check_fn=fake_check, mono_fn=lambda: now[0], passive_monitor=mon)
        self.assertEqual((w3, w4, w5), (60.0, 60.0, 120.0))
        self.assertEqual(http_checks[0], 2)  # 0 redundant wire requests!
        self.assertEqual(mon.skipped_polls, 3)

        # TCP retransmit spike immediately triggers an active check!
        tcp_snap[0]["retrans_segs"] += 10
        now[0] += 60.0
        _w6 = sa.daemon_step(cfg, state, sa._NullLogger(), check_fn=fake_check, mono_fn=lambda: now[0], passive_monitor=mon)
        self.assertEqual(http_checks[0], 3)

        # NCSI drop (internet -> local) also immediately triggers active check!
        ncsi_val[0] = "local"
        now[0] += 30.0
        _w7 = sa.daemon_step(cfg, state, sa._NullLogger(), check_fn=fake_check, mono_fn=lambda: now[0], passive_monitor=mon)
        self.assertEqual(http_checks[0], 4)

        # Off-campus unreachable streak >= 4 enters 3600s zero-poll suspend
        state_off = {"net_state": None, "fail_streak": 0, "unreachable_streak": 0}
        waits = []
        for _ in range(4):
            waits.append(
                sa.daemon_step(
                    cfg,
                    state_off,
                    sa._NullLogger(),
                    check_fn=lambda _u: (_ for _ in ()).throw(TimeoutError("no gateway")),
                )
            )
        self.assertTrue(state_off.get("off_campus"))
        self.assertEqual(waits[-1], sa.OFF_CAMPUS_SUSPEND_SEC)

    def test_phase2_manual_logout_pause_resume_and_state_json(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cfg_path = td_p / "config.json"
            state_path = td_p / "state.json"
            lock_path = td_p / "daemon.lock"
            sa.save_config("202512345678", "secret_pw", config_path=cfg_path)

            # cmd_logout sets user_logout_paused=True in state.json
            cli = _FakeClient([{"error": "ok", "suc_msg": "logout_ok"}])
            with mock.patch("builtins.print"):
                rc_lo = sa.cmd_logout(
                    config_path=cfg_path,
                    state_path=state_path,
                    check_fn=lambda _u: (True, {"error": "ok", "user_name": "202512345678", "online_ip": "172.21.2.3"}),
                    client=cli,
                )
            self.assertEqual(rc_lo, 0)
            rt = sa.load_runtime_state(state_path)
            self.assertTrue(rt.get("user_logout_paused"))

            # Daemon respects user_logout_paused and makes 0 login calls while offline
            cfg = sa.load_config(cfg_path)
            state = {"net_state": None, "fail_streak": 0, "unreachable_streak": 0, "user_logout_paused": True}
            login_cnt = [0]
            sa.daemon_step(
                cfg,
                state,
                sa._NullLogger(),
                check_fn=lambda _u: (False, {"error": "not_online_error"}),
                login_fn=lambda _c: (login_cnt.__setitem__(0, 1) or (True, "ok", {})),
            )
            self.assertEqual(login_cnt[0], 0)

            # cmd_resume clears pause
            with mock.patch("builtins.print"):
                self.assertEqual(sa.cmd_resume(state_path), 0)
            self.assertFalse(sa.load_runtime_state(state_path).get("user_logout_paused"))

            # Runtime snapshot sanitizes PII (no plaintext password / full student ID / full IP)
            sa.save_runtime_state({"masked_user": sa.mask_username("202512345678")}, state_path=state_path)
            raw_txt = state_path.read_text(encoding="utf-8")
            self.assertNotIn("secret_pw", raw_txt)
            self.assertNotIn("202512345678", raw_txt)

            # Lockfile lifecycle + _common.bat presence
            sa.write_daemon_lock(lock_path)
            self.assertEqual(sa.read_daemon_lock(lock_path)["pid"], os.getpid())
            sa.remove_daemon_lock(lock_path)
            self.assertIsNone(sa.read_daemon_lock(lock_path))
            self.assertTrue((ROOT_DIR / "_common.bat").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
