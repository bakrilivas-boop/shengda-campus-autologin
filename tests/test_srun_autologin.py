import ctypes
import ctypes.wintypes as wt
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))
import srun_autologin as sa


class _FakeResp:
    def __init__(self, headers: dict, body: bytes = b""):
        self.headers = headers
        self._body = body

    def read(self, n: int = -1) -> bytes:
        return self._body if n < 0 else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeOpener:
    def __init__(self, mapping: dict[str, _FakeResp | Exception]):
        self.mapping = mapping
        self.requests: list[str] = []

    def open(self, req, timeout=5.0):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        self.requests.append(url)
        item = self.mapping[url]
        if isinstance(item, Exception):
            raise item
        return item


class _FakeClient:
    def __init__(self, responses: list[dict | Exception]):
        self.portal_url = "http://mock.local"
        self.responses = list(responses)
        self.calls: list[tuple[str, dict]] = []

    def set_portal(self, portal_url: str) -> None:
        self.portal_url = portal_url

    def request_raw(self, path_and_query: str, timeout=None):
        return 302, {"location": "/srun_portal_pc?ac_id=1&theme=pro"}, b""

    def get_jsonp(self, path: str, params=None, timeout=None):
        self.calls.append((path, dict(params or {})))
        nxt = self.responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


class TestSrunRegression(unittest.TestCase):
    def test_zero_heavy_stdlib_imports_and_no_log_leak_on_self_test(self):
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    f"import sys; sys.path.insert(0, {str(ROOT_DIR)!r}); "
                    "import srun_autologin; "
                    "bad=[m for m in ('ssl','_ssl','urllib.request','email','http.client','logging','argparse','getpass','tempfile') if m in sys.modules]; "
                    "assert not bad, bad; "
                    "print(len(sys.modules))"
                ),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )
        self.assertLess(int(proc.stdout.strip()), 100)

    def test_p1_01_password_error_pauses_and_ignores_network_wake(self):
        cfg = {
            "username": "202500000001",
            "password": "wrong",
            "portal_url": "http://mock.invalid",
            "ac_id": "1",
            "domain": "",
            "check_interval": 30,
        }
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "test.log"
            logger = sa.SimpleLogger(log_path)
            state = {"net_state": None, "fail_streak": 0, "unreachable_streak": 0}
            login_calls = []

            def fake_login(_cfg):
                login_calls.append(1)
                return False, "登录失败: [E2553] 账号或密码错误", {"ecode": "E2553"}

            fake_now = [100.0]
            # 1st attempt triggers E2553 -> pauses automatic login
            sa.daemon_step(
                cfg,
                state,
                logger,
                check_fn=lambda _: (False, {"error": "not_online_error"}),
                login_fn=fake_login,
                sleep_fn=lambda _: None,
                mono_fn=lambda: fake_now[0],
            )
            self.assertEqual(len(login_calls), 1)
            self.assertIsNotNone(state.get("auth_paused_reason"))

            # Subsequent network_change / wake events must NOT bypass fatal pause
            for dt in (1.0, 2.0, 500.0):
                fake_now[0] += dt
                state["unreachable_streak"] = 0
                sa.daemon_step(
                    cfg,
                    state,
                    logger,
                    check_fn=lambda _: (False, {"error": "not_online_error"}),
                    login_fn=fake_login,
                    sleep_fn=lambda _: None,
                    mono_fn=lambda: fake_now[0],
                )
            self.assertEqual(len(login_calls), 1)

            # Device limit cooldown (60s) must NOT be bypassed by wake at +5s
            state2 = {"net_state": None, "fail_streak": 0, "unreachable_streak": 0}
            dev_calls = []
            sa.daemon_step(
                cfg,
                state2,
                logger,
                check_fn=lambda _: (False, {"error": "not_online_error"}),
                login_fn=lambda _: (dev_calls.append(1) or (False, "设备上限", {"ecode": "E2620"})),
                sleep_fn=lambda _: None,
                mono_fn=lambda: 100.0,
            )
            self.assertEqual(len(dev_calls), 1)
            wait_rem = sa.daemon_step(
                cfg,
                state2,
                logger,
                check_fn=lambda _: (False, {"error": "not_online_error"}),
                login_fn=lambda _: (dev_calls.append(1) or (False, "设备上限", {"ecode": "E2620"})),
                sleep_fn=lambda _: None,
                mono_fn=lambda: 105.0,
            )
            self.assertEqual(len(dev_calls), 1)
            self.assertAlmostEqual(wait_rem, 55.0, places=1)

            # Config hot-reload clears fatal pause cleanly
            cfg_path = Path(td) / "config.json"
            sa.save_config("202500000001", "new_pw", config_path=cfg_path)
            state["config_mtime_ns"] = 0
            new_cfg, reloaded = sa.reload_config_if_changed(cfg, state, logger, config_path=cfg_path)
            self.assertTrue(reloaded)
            self.assertIsNone(state["auth_paused_reason"])
            self.assertEqual(new_cfg["password"], "new_pw")

    def test_p1_02_already_online_never_false_success(self):
        cfg = {
            "username": "202500000001",
            "password": "pw",
            "portal_url": "http://mock.invalid",
            "ac_id": "1",
            "domain": "",
            "check_interval": 30,
        }
        # 1. rad_user_dm fails -> MUST return False
        sa._LAST_REAUTH_MONO = 0.0
        cli1 = _FakeClient(
            [
                {"challenge": "t1", "client_ip": "192.0.2.5"},
                {"error": "fail", "error_msg": "ip_already_online_error"},
                {"error": "fail", "error_msg": "dm_failed"},
            ]
        )
        ok1, msg1, _ = sa.login(cfg, client=cli1, check_fn=lambda _: (False, {"error": "not_online_error"}))
        self.assertFalse(ok1)
        self.assertIn("清理僵死会话失败", msg1)

        # 2. rad_user_dm times out -> MUST return False
        sa._LAST_REAUTH_MONO = 0.0
        cli2 = _FakeClient(
            [
                {"challenge": "t1", "client_ip": "192.0.2.5"},
                {"error": "fail", "error_msg": "ip_already_online_error"},
                TimeoutError("timed out"),
            ]
        )
        ok2, msg2, _ = sa.login(cfg, client=cli2, check_fn=lambda _: (False, {"error": "not_online_error"}))
        self.assertFalse(ok2)
        self.assertIn("异常", msg2)

        # 3. rad_user_dm succeeds, 2nd login times out -> MUST return False
        sa._LAST_REAUTH_MONO = 0.0
        cli3 = _FakeClient(
            [
                {"challenge": "t1", "client_ip": "192.0.2.5"},
                {"error": "fail", "error_msg": "ip_already_online_error"},
                {"error": "ok"},
                TimeoutError("timed out"),
            ]
        )
        ok3, msg3, _ = sa.login(cfg, client=cli3, check_fn=lambda _: (False, {"error": "not_online_error"}))
        self.assertFalse(ok3)
        self.assertIn("重登异常", msg3)

        # 4. rad_user_dm succeeds, 2nd login STILL returns ip_already_online_error -> MUST return False
        sa._LAST_REAUTH_MONO = 0.0
        cli4 = _FakeClient(
            [
                {"challenge": "t1", "client_ip": "192.0.2.5"},
                {"error": "fail", "error_msg": "ip_already_online_error"},
                {"error": "ok"},
                {"challenge": "t2", "client_ip": "192.0.2.5"},
                {"error": "fail", "error_msg": "ip_already_online_error"},
            ]
        )
        ok4, msg4, _ = sa.login(cfg, client=cli4, check_fn=lambda _: (False, {"error": "not_online_error"}))
        self.assertFalse(ok4)
        self.assertIn("仍失败", msg4)

        # 5. Another user owns this IP -> MUST return False
        sa._LAST_REAUTH_MONO = 0.0
        cli5 = _FakeClient(
            [
                {"challenge": "t1", "client_ip": "192.0.2.5"},
                {"error": "fail", "error_msg": "ip_already_online_error"},
            ]
        )
        ok5, msg5, _ = sa.login(
            cfg,
            client=cli5,
            check_fn=lambda _: (True, {"user_name": "999999999999", "online_ip": "192.0.2.5"}),
        )
        self.assertFalse(ok5)
        self.assertIn("其他账号", msg5)

        # 6. Verified same user already online -> returns True safely without kicking self
        sa._LAST_REAUTH_MONO = 0.0
        cli6 = _FakeClient(
            [
                {"challenge": "t1", "client_ip": "192.0.2.5"},
                {"error": "fail", "error_msg": "ip_already_online_error"},
            ]
        )
        ok6, msg6, _ = sa.login(
            cfg,
            client=cli6,
            check_fn=lambda _: (True, {"user_name": "202500000001", "online_ip": "192.0.2.5"}),
        )
        self.assertTrue(ok6)
        self.assertIn("核验确认", msg6)
        self.assertEqual([p for p, _ in cli6.calls], ["/cgi-bin/get_challenge", "/cgi-bin/srun_portal"])

    def test_p1_03_setup_preserves_custom_gateway_fields(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            sa.save_config(
                username="sample_user",
                password="old_password",
                check_interval=45,
                portal_url="http://sample.invalid:8080",
                ac_id="44",
                domain="@sample",
                config_path=cfg_path,
            )
            answers = iter(["", ""])  # keep username & check_interval
            rc = sa.cmd_setup(
                config_path=cfg_path,
                input_fn=lambda _p: next(answers),
                getpass_fn=lambda _p: "new_password_!@#",
                test_network=False,
            )
            self.assertEqual(rc, 0)
            loaded = sa.load_config(cfg_path)
            self.assertEqual(loaded["username"], "sample_user")
            self.assertEqual(loaded["password"], "new_password_!@#")
            self.assertEqual(loaded["check_interval"], 45)
            self.assertEqual(loaded["portal_url"], "http://sample.invalid:8080")
            self.assertEqual(loaded["ac_id"], "44")
            self.assertEqual(loaded["domain"], "@sample")

    def test_p1_04_hot_reload_invalid_config_never_crashes(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            logger = sa.SimpleLogger(Path(td) / "t.log")
            sa.save_config("u1", "p1", portal_url="http://127.0.0.1:8080", config_path=cfg_path)
            cfg = sa.load_config(cfg_path)
            cli = sa.DirectHttpClient(cfg["portal_url"])
            state = {"config_mtime_ns": sa.get_config_mtime_ns(cfg_path)}

            bad_payloads = [
                json.dumps({"username": "u1", "password": "p1", "portal_url": "https://bad.invalid"}),
                json.dumps({"username": "u1", "password": "p1", "portal_url": "http://bad.invalid:99999"}),
                "{invalid json",
                json.dumps({"username": "u1", "portal_url": "http://127.0.0.1"}),
            ]
            for idx, content in enumerate(bad_payloads, start=1):
                cfg_path.write_text(content, encoding="utf-8")
                t_ns = time.time_ns() + idx * 5_000_000
                os.utime(cfg_path, ns=(t_ns, t_ns))
                new_cfg, reloaded = sa.reload_config_if_changed(
                    cfg, state, logger, config_path=cfg_path, client=cli
                )
                self.assertFalse(reloaded)
                self.assertEqual(new_cfg["portal_url"], "http://127.0.0.1:8080")
                self.assertEqual(cli.host, "127.0.0.1")
                self.assertEqual(cli.port, 8080)
            cli.close()

    def test_p2_01_ac_id_timeout_not_cached(self):
        sa._AC_ID_CACHE.clear()
        calls = [0]

        class _FlakyClient:
            def set_portal(self, _u):
                pass

            def request_raw(self, _pq, timeout=None):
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

    def test_p2_02_http_chunked_split_keepalive_and_http_error(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def server_worker():
            conn, _ = srv.accept()
            with conn:
                # 1st request: chunked body with split terminating \r\n + trailer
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

                # 2nd request on SAME Keep-Alive socket
                _ = conn.recv(4096)
                p2 = b'cb({"error":"ok","step":2})'
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\n"
                    + f"Content-Length: {len(p2)}\r\n".encode()
                    + b"Connection: keep-alive\r\n\r\n"
                    + p2
                )

                # 3rd request returns HTTP 500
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

    def test_p2_03_and_p2_05_wait_running_and_isolated_self_test(self):
        test_mutex = r"Local\ShengdaSrunWaitRunningUnitTest"
        self.assertEqual(sa.cmd_wait_running(0.15, mutex_name=test_mutex), 1)
        h = sa.acquire_daemon_mutex(test_mutex)
        self.assertIsNotNone(h)
        try:
            self.assertEqual(sa.cmd_wait_running(0.2, mutex_name=test_mutex), 0)
        finally:
            sa.release_daemon_mutex(h)

        # Ensure --self-test-offline in subprocess does NOT reset production STOP_EVENT_NAME
        if os.name == "nt":
            prod_ev = sa._kernel32.CreateEventW(None, True, False, sa.STOP_EVENT_NAME)
            try:
                sa._kernel32.SetEvent(prod_ev)
                proc = subprocess.run(
                    [sys.executable, str(ROOT_DIR / "srun_autologin.py"), "--self-test-offline"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=True,
                )
                self.assertIn("[PASS]", proc.stdout)
                self.assertEqual(sa._kernel32.WaitForSingleObject(prod_ev, 0), 0)
            finally:
                sa._kernel32.CloseHandle(prod_ev)

    def test_p2_06_log_masking_and_dpapi_crypto(self):
        self.assertEqual(sa.mask_username("202500001234"), "2025****1234")
        self.assertEqual(sa.mask_username("202500001234@unicom"), "2025****1234@unicom")
        self.assertEqual(sa.mask_ip("172.21.10.20"), "172.21.*.*")

        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "masked.log"
            logger = sa.SimpleLogger(log_path)
            cfg = {
                "username": "202599998888",
                "password": "p",
                "portal_url": "http://mock.invalid",
                "ac_id": "1",
                "domain": "",
                "check_interval": 30,
            }
            state = {"net_state": None, "fail_streak": 0, "unreachable_streak": 0}
            sa.daemon_step(
                cfg,
                state,
                logger,
                check_fn=lambda _: (True, {"user_name": "202599998888", "online_ip": "172.21.88.99"}),
            )
            log_text = log_path.read_text(encoding="utf-8")
            self.assertNotIn("202599998888", log_text)
            self.assertNotIn("172.21.88.99", log_text)
            self.assertIn("2025****8888", log_text)
            self.assertIn("172.21.*.*", log_text)

        # DPAPI & deterministic srun_bx1 sanity
        if os.name == "nt":
            for pw in ("123456", "中文密码!@#", 'a b"c\\d'):
                self.assertEqual(sa.dpapi_decrypt(sa.dpapi_encrypt(pw)), pw)
        p = sa.build_login_payload("202004060140", "111111", "172.21.10.20", "abcdef123456", "1")
        self.assertEqual(p["hmd5"], "a2ca79f8196947ae2162b6e7d1b2d087")
        dm = sa.build_dm_logout_params("202004060140", "172.21.10.20", ts=1700000000)
        expected_dm = hashlib.sha1(b"1700000000202004060140172.21.10.2011700000000").hexdigest()
        self.assertEqual(dm["sign"], expected_dm)


if __name__ == "__main__":
    unittest.main(verbosity=2)
