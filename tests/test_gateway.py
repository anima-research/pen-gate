"""Unit tests for pen-gate gateway.py (mocked serial, zero external deps required)."""
import hmac
import importlib
import json
import os
import stat
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit


# ---------------------------------------------------------------------------
# Lightweight fallback shims when pyserial / flask are not installed locally.
# When real flask is present, real flask is used automatically.
# ---------------------------------------------------------------------------
if "serial" not in sys.modules:
    try:
        import serial  # noqa: F401
    except ImportError:
        serial_stub = types.ModuleType("serial")

        class _StubSerial:
            def __init__(self, *args, **kwargs):
                raise RuntimeError("Serial must be mocked in unit tests")

        serial_stub.Serial = _StubSerial
        sys.modules["serial"] = serial_stub


def _install_flask_shim_if_missing():
    try:
        import flask  # noqa: F401
        return
    except ImportError:
        pass

    flask_mod = types.ModuleType("flask")
    _tls = threading.local()

    class _Headers(dict):
        def get(self, key, default=None):
            kl = key.lower()
            for k, v in self.items():
                if k.lower() == kl:
                    return v
            return default

    class _RequestProxy:
        def _cur(self):
            return _tls.req

        @property
        def headers(self):
            return self._cur().headers

        @property
        def args(self):
            return self._cur().args

        def get_json(self, silent=False):
            return self._cur().get_json(silent=silent)

    class _RequestObj:
        def __init__(self, headers=None, args=None, body=b""):
            self.headers = _Headers(headers or {})
            self.args = args or {}
            self._body = body

        def get_json(self, silent=False):
            if not self._body:
                return None
            try:
                return json.loads(self._body.decode("utf-8"))
            except Exception:
                if silent:
                    return None
                raise

    class Response:
        def __init__(self, data=b"", status=200, mimetype="text/html", headers=None):
            if isinstance(data, str):
                self.data = data.encode("utf-8")
            elif isinstance(data, (bytes, bytearray)):
                self.data = bytes(data)
            else:
                self._gen = data
                self.data = b""
            self.status_code = status
            self.mimetype = mimetype
            self.headers = _Headers(headers or {})

        def get_json(self):
            return json.loads(self.data.decode("utf-8"))

        def get_data(self, as_text=False):
            return self.data.decode("utf-8") if as_text else self.data

    def jsonify(obj):
        return Response(json.dumps(obj), status=200, mimetype="application/json")

    def render_template_string(s, **kwargs):
        return Response(s, status=200, mimetype="text/html")

    class _TestClient:
        def __init__(self, app):
            self._app = app

        def _dispatch(self, method, path, headers=None, json_body=None, data=None):
            parsed = urlsplit(path)
            qs = {k: v[-1] for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
            hdrs = dict(headers or {})
            if json_body is not None:
                raw = json.dumps(json_body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            elif isinstance(data, str):
                raw = data.encode("utf-8")
            elif isinstance(data, (bytes, bytearray)):
                raw = bytes(data)
            else:
                raw = b""

            handler = self._app._routes.get((parsed.path, method))
            if handler is None:
                return Response(json.dumps({"error": "not found"}), status=404, mimetype="application/json")

            prev = getattr(_tls, "req", None)
            _tls.req = _RequestObj(headers=hdrs, args=qs, body=raw)
            try:
                res = handler()
            finally:
                _tls.req = prev

            if isinstance(res, tuple):
                resp, code = res[0], res[1]
                if not isinstance(resp, Response):
                    resp = Response(resp, status=code)
                else:
                    resp.status_code = code
                return resp
            if isinstance(res, Response):
                return res
            return Response(res, status=200)

        def get(self, path, headers=None):
            return self._dispatch("GET", path, headers=headers)

        def post(self, path, headers=None, json=None, data=None):
            return self._dispatch("POST", path, headers=headers, json_body=json, data=data)

    class Flask:
        def __init__(self, name):
            self.name = name
            self._routes = {}

        def route(self, rule, methods=None):
            methods = methods or ["GET"]

            def decorator(fn):
                for m in methods:
                    self._routes[(rule, m.upper())] = fn
                return fn

            return decorator

        def test_client(self):
            return _TestClient(self)

    flask_mod.Flask = Flask
    flask_mod.Response = Response
    flask_mod.jsonify = jsonify
    flask_mod.render_template_string = render_template_string
    flask_mod.request = _RequestProxy()
    sys.modules["flask"] = flask_mod


_install_flask_shim_if_missing()

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


class FakeSerial:
    """In-memory mock of serial.Serial recording every EBB command sent."""

    def __init__(self, responses=None, commands_log=None, open_log=None):
        self._responses = responses or {"V": b"EBBv13_and_above EB Firmware Version 2.8.1\r\n"}
        self.commands_log = commands_log if commands_log is not None else []
        self.open_log = open_log if open_log is not None else []
        self._buf = b""

    def factory(self, port, baud, timeout=1):
        self.open_log.append((port, baud, timeout))
        return self

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    @property
    def in_waiting(self):
        return len(self._buf)

    def write(self, data: bytes):
        cmd = data.decode("ascii", errors="replace").strip()
        self.commands_log.append(cmd)
        self._buf = self._responses.get(cmd, b"OK\r\n")
        return len(data)

    def flush(self):
        pass

    def read(self, n: int):
        out = self._buf[:n]
        self._buf = self._buf[n:]
        return out


class GatewayTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="pen-gate-test-")
        cls._tmp_path = Path(cls._tmp.name)
        cls._runner = cls._tmp_path / "fake_runner.sh"
        cls._runner.write_text(f"#!/bin/sh\nexec {sys.executable} -\n")
        cls._runner.chmod(0o755)

        os.environ["PEN_GATE_HOME"] = str(cls._tmp_path)
        os.environ["PEN_GATE_RUN_SCRIPT"] = str(cls._runner)
        if "gateway" in sys.modules:
            cls.gw = importlib.reload(sys.modules["gateway"])
        else:
            import gateway
            cls.gw = gateway
        cls.client = cls.gw.app.test_client()
        cls.token = cls.gw.TOKEN

    @classmethod
    def tearDownClass(cls):
        os.environ.pop("PEN_GATE_HOME", None)
        os.environ.pop("PEN_GATE_TOKEN_FILE", None)
        os.environ.pop("PEN_GATE_RUN_SCRIPT", None)
        cls._tmp.cleanup()

    def setUp(self):
        # Wait briefly if a prior test's worker thread is still finishing cleanup
        deadline = time.monotonic() + 2.0
        while self.gw.port_lock.locked() and time.monotonic() < deadline:
            time.sleep(0.01)
        with self.gw.job_state_lock:
            self.gw.job_state.update({
                "active": False, "id": None, "started": None,
                "stdout": [], "exit_code": None, "ended": None,
                "cancelled": False, "proc": None,
            })
        self.gw.RUN_SCRIPT = self._runner
        self.gw.SUBPROCESS_TIMEOUT = 10
        self.gw.CANCEL_KILL_GRACE_S = 5.0

    def auth_headers(self, token=None):
        return {"Authorization": f"Bearer {self.token if token is None else token}"}

    def wait_for_idle(self, timeout=5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.gw.job_state_lock:
                active = self.gw.job_state["active"]
            if not active and not self.gw.port_lock.locked():
                return True
            time.sleep(0.02)
        return False


class TestAuth(GatewayTestBase):
    def test_token_file_created_with_0600_permissions(self):
        mode = stat.S_IMODE(self.gw.TOKEN_FILE.stat().st_mode)
        self.assertEqual(mode, 0o600)
        self.assertGreaterEqual(len(self.token), 32)

    def test_missing_and_invalid_tokens_rejected_with_401(self):
        for method, path in [
            ("GET", "/status"),
            ("POST", "/pen/up"),
            ("POST", "/run"),
            ("POST", "/run/cancel"),
            ("GET", "/camera/snapshot.jpg"),
            ("GET", "/events"),
        ]:
            fn = self.client.get if method == "GET" else self.client.post
            self.assertEqual(fn(path).status_code, 401, f"missing token on {path}")
            self.assertEqual(
                fn(path, headers=self.auth_headers("wrong-token")).status_code,
                401,
                f"invalid token on {path}",
            )

    def test_bearer_header_does_not_fallback_to_query_param(self):
        r = self.client.get(
            f"/status?token={self.token}",
            headers=self.auth_headers("wrong-token"),
        )
        self.assertEqual(r.status_code, 401)

    def test_non_ascii_token_returns_401_not_500(self):
        # hmac.compare_digest on str raises TypeError for non-ASCII; bytes must handle it safely
        r1 = self.client.get("/status", headers=self.auth_headers("café-🔑"))
        self.assertEqual(r1.status_code, 401)
        r2 = self.client.get("/status?token=café")
        self.assertEqual(r2.status_code, 401)

    def test_uses_hmac_compare_digest_timing_safe_comparison(self):
        with mock.patch.object(self.gw.hmac, "compare_digest", wraps=hmac.compare_digest) as spy:
            self.assertTrue(self.gw._is_authorized(self.token))
            self.assertFalse(self.gw._is_authorized("wrong"))
            self.assertEqual(spy.call_count, 2)
            # Verified constant-time comparison on UTF-8 bytes
            a, b = spy.call_args_list[0].args
            self.assertIsInstance(a, bytes)
            self.assertIsInstance(b, bytes)


class TestStatusAndSerial(GatewayTestBase):
    def test_status_no_port(self):
        with mock.patch.object(self.gw, "find_port", return_value=None):
            r = self.client.get("/status", headers=self.auth_headers())
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertFalse(body["connected"])
        self.assertIsNone(body["port"])
        self.assertEqual(body["message"], "no port")
        self.assertIn("job", body)

    def test_status_connected_with_mocked_serial(self):
        fake = FakeSerial()
        with (
            mock.patch.object(self.gw, "find_port", return_value="/dev/ttyACM0"),
            mock.patch.object(self.gw.serial, "Serial", side_effect=fake.factory),
        ):
            r = self.client.get("/status", headers=self.auth_headers())
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertTrue(body["connected"])
        self.assertEqual(body["port"], "/dev/ttyACM0")
        self.assertIn("EBBv13", body["fw"])
        self.assertEqual(fake.commands_log, ["V"])

    def test_status_no_reply_reports_disconnected(self):
        fake = FakeSerial(responses={"V": b""})
        with (
            mock.patch.object(self.gw, "find_port", return_value="/dev/ttyACM0"),
            mock.patch.object(self.gw.serial, "Serial", side_effect=fake.factory),
        ):
            r = self.client.get("/status", headers=self.auth_headers())
        body = r.get_json()
        self.assertFalse(body["connected"])
        self.assertIn("no reply", body["message"])

    def test_status_and_camera_never_touch_serial_during_post_job_park_lock(self):
        """Regression: when active=False but port_lock is still held (safe_park_after_job),
        /status must NOT open the serial port and /camera/snapshot.jpg must pause with 503."""
        fake = FakeSerial()
        self.assertTrue(self.gw.port_lock.acquire(blocking=False))
        try:
            with (
                mock.patch.object(self.gw, "find_port", return_value="/dev/ttyACM0"),
                mock.patch.object(self.gw.serial, "Serial", side_effect=fake.factory),
            ):
                r_status = self.client.get("/status", headers=self.auth_headers())
                r_cam = self.client.get("/camera/snapshot.jpg", headers=self.auth_headers())
        finally:
            self.gw.port_lock.release()

        self.assertEqual(r_status.status_code, 200)
        self.assertEqual(r_status.get_json()["fw"], "busy…")
        self.assertEqual(fake.open_log, [], "serial port must not be probed while port_lock is held")
        self.assertEqual(r_cam.status_code, 503)
        self.assertEqual(r_cam.headers.get("Retry-After"), "5")


class TestInputValidation(GatewayTestBase):
    def test_run_rejects_invalid_payloads_and_paths(self):
        bad_payloads = [
            None,
            {},
            {"path": "/etc/passwd"},
            {"script_path": "../../secret.py"},
            {"script": ""},
            {"script": "   \n\t  "},
            {"script": 12345},
            {"script": ["print(1)"]},
            {"script": "print('hi')\x00print('evil')"},
        ]
        for payload in bad_payloads:
            r = self.client.post("/run", headers=self.auth_headers(), json=payload)
            self.assertEqual(r.status_code, 400, f"payload={payload!r}")

        # Non-object JSON (list) must return 400, not 500 AttributeError
        r_list = self.client.post("/run", headers=self.auth_headers(), data='["not-a-dict"]')
        self.assertEqual(r_list.status_code, 400)

        # Oversized script rejected with 413
        big = "x = 1\n" * (self.gw.MAX_SCRIPT_BYTES // 5 + 10)
        r_big = self.client.post("/run", headers=self.auth_headers(), json={"script": big})
        self.assertEqual(r_big.status_code, 413)

    def test_command_raw_validates_type_and_blocks_multiline_injection(self):
        for payload in [
            {},
            {"cmd": ""},
            {"cmd": "   "},
            {"cmd": 42},
            {"cmd": "V\rSP,0,500,2"},
            {"cmd": "V\nEM,0,0"},
            {"cmd": "V\x00"},
        ]:
            r = self.client.post("/command/raw", headers=self.auth_headers(), json=payload)
            self.assertEqual(r.status_code, 400, f"payload={payload!r}")

        r_list = self.client.post("/command/raw", headers=self.auth_headers(), data='["V"]')
        self.assertEqual(r_list.status_code, 400)

        fake = FakeSerial()
        with (
            mock.patch.object(self.gw, "find_port", return_value="/dev/ttyACM0"),
            mock.patch.object(self.gw.serial, "Serial", side_effect=fake.factory),
        ):
            r_ok = self.client.post("/command/raw", headers=self.auth_headers(), json={"cmd": "V\r"})
        self.assertEqual(r_ok.status_code, 200)
        self.assertTrue(r_ok.get_json()["ok"])
        self.assertEqual(fake.commands_log, ["V"])

    def test_camera_snapshot_rejects_bad_size_with_400(self):
        for bad_size in ["../../etc/passwd", "not-a-size", "1280x99999", "1x1"]:
            r = self.client.get(
                f"/camera/snapshot.jpg?size={bad_size}",
                headers=self.auth_headers(),
            )
            self.assertEqual(r.status_code, 400, f"size={bad_size!r}")


class TestRunAbortRecoveryAndConcurrency(GatewayTestBase):
    def test_valid_run_streams_stdout_parks_pen_and_releases_lock(self):
        fake = FakeSerial()
        with (
            mock.patch.object(self.gw, "find_port", return_value="/dev/ttyACM0"),
            mock.patch.object(self.gw.serial, "Serial", side_effect=fake.factory),
        ):
            r = self.client.post(
                "/run",
                headers=self.auth_headers(),
                json={"script": "print('line1')\nprint('line2')\n"},
            )
            self.assertEqual(r.status_code, 202)
            job_id = r.get_json()["job_id"]
            self.assertTrue(self.wait_for_idle(), "job did not finish in time")

        snap = self.gw.job_snapshot()
        self.assertEqual(snap["id"], job_id)
        self.assertFalse(snap["active"])
        self.assertEqual(snap["exit_code"], 0)
        self.assertFalse(snap["cancelled"])
        self.assertEqual(snap["stdout"], ["line1", "line2"])
        # safe_park_after_job raised pen (SP,1,500,2) and disabled steppers (EM,0,0)
        self.assertIn("SP,1,500,2", fake.commands_log)
        self.assertIn("EM,0,0", fake.commands_log)

    def test_mid_plot_concurrency_and_abort_recovery(self):
        fake = FakeSerial()
        script = (
            "import sys, time\n"
            "print('started', flush=True)\n"
            "time.sleep(30)\n"
        )
        with (
            mock.patch.object(self.gw, "find_port", return_value="/dev/ttyACM0"),
            mock.patch.object(self.gw.serial, "Serial", side_effect=fake.factory),
        ):
            r = self.client.post("/run", headers=self.auth_headers(), json={"script": script})
            self.assertEqual(r.status_code, 202)
            job_id = r.get_json()["job_id"]

            # Wait until child has started and emitted its first line
            deadline = time.monotonic() + 3.0
            while "started" not in self.gw.job_snapshot()["stdout"] and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertIn("started", self.gw.job_snapshot()["stdout"])

            # /status must report plotting without opening serial port
            r_status = self.client.get("/status", headers=self.auth_headers())
            self.assertEqual(r_status.status_code, 200)
            self.assertEqual(r_status.get_json()["fw"], "plotting…")
            self.assertEqual(fake.open_log, [], "/status opened serial mid-plot!")

            # Concurrent /run, /pen/up, /motors/off, /command/raw must all return 409 busy
            for path, body in [
                ("/run", {"script": "print(2)"}),
                ("/pen/up", None),
                ("/motors/off", None),
                ("/command/raw", {"cmd": "V"}),
            ]:
                rc = self.client.post(path, headers=self.auth_headers(), json=body)
                self.assertEqual(rc.status_code, 409, f"expected 409 on {path}")
                self.assertEqual(rc.get_json()["job"], job_id)

            # Cancel active job
            r_cancel = self.client.post("/run/cancel", headers=self.auth_headers())
            self.assertEqual(r_cancel.status_code, 200)
            self.assertTrue(self.wait_for_idle(), "cancelled job did not terminate")

            snap = self.gw.job_snapshot()
            self.assertTrue(snap["cancelled"])
            self.assertFalse(snap["active"])
            self.assertNotEqual(snap["exit_code"], 0)
            self.assertIn("SP,1,500,2", fake.commands_log)
            self.assertIn("EM,0,0", fake.commands_log)

            # Gateway recovered: cancel while idle returns 400, new /run succeeds
            self.assertEqual(
                self.client.post("/run/cancel", headers=self.auth_headers()).status_code,
                400,
            )
            r2 = self.client.post("/run", headers=self.auth_headers(), json={"script": "print('recovered')"})
            self.assertEqual(r2.status_code, 202)
            self.assertTrue(self.wait_for_idle())
            self.assertEqual(self.gw.job_snapshot()["stdout"], ["recovered"])

    def test_cancel_before_popen_race_still_aborts_cleanly(self):
        fake = FakeSerial()
        self.assertTrue(self.gw.port_lock.acquire(blocking=False))
        self.gw._reset_job("prepop01")
        # proc is still None (worker thread hasn't called Popen yet)
        r_cancel = self.client.post("/run/cancel", headers=self.auth_headers())
        self.assertEqual(r_cancel.status_code, 200)

        with (
            mock.patch.object(self.gw, "find_port", return_value="/dev/ttyACM0"),
            mock.patch.object(self.gw.serial, "Serial", side_effect=fake.factory),
        ):
            self.gw.run_worker("print('should not run')", "prepop01")

        self.assertFalse(self.gw.port_lock.locked())
        snap = self.gw.job_snapshot()
        self.assertFalse(snap["active"])
        self.assertTrue(snap["cancelled"])
        self.assertEqual(snap["stdout"], [])
        self.assertIn("SP,1,500,2", fake.commands_log)

    def test_cancel_escalates_to_sigkill_when_child_ignores_sigterm(self):
        fake = FakeSerial()
        self.gw.CANCEL_KILL_GRACE_S = 0.25
        script = (
            "import signal, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "print('armed', flush=True)\n"
            "time.sleep(30)\n"
        )
        with (
            mock.patch.object(self.gw, "find_port", return_value="/dev/ttyACM0"),
            mock.patch.object(self.gw.serial, "Serial", side_effect=fake.factory),
        ):
            r = self.client.post("/run", headers=self.auth_headers(), json={"script": script})
            self.assertEqual(r.status_code, 202)
            deadline = time.monotonic() + 3.0
            while "armed" not in self.gw.job_snapshot()["stdout"] and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertIn("armed", self.gw.job_snapshot()["stdout"])

            rc = self.client.post("/run/cancel", headers=self.auth_headers())
            self.assertEqual(rc.status_code, 200)
            self.assertTrue(self.wait_for_idle(timeout=4.0), "SIGTERM-ignoring job was not SIGKILLed")

        snap = self.gw.job_snapshot()
        self.assertTrue(snap["cancelled"])
        self.assertFalse(snap["active"])
        self.assertTrue(any("cancel grace expired" in line for line in snap["stdout"]))

    def test_silent_hang_enforces_subprocess_timeout(self):
        fake = FakeSerial()
        self.gw.SUBPROCESS_TIMEOUT = 0.3
        with (
            mock.patch.object(self.gw, "find_port", return_value="/dev/ttyACM0"),
            mock.patch.object(self.gw.serial, "Serial", side_effect=fake.factory),
        ):
            r = self.client.post(
                "/run",
                headers=self.auth_headers(),
                json={"script": "import time\ntime.sleep(30)\n"},
            )
            self.assertEqual(r.status_code, 202)
            self.assertTrue(self.wait_for_idle(timeout=4.0), "silent hung job did not time out")

        snap = self.gw.job_snapshot()
        self.assertFalse(snap["active"])
        self.assertTrue(any("TIMEOUT" in line for line in snap["stdout"]))
        self.assertIn("SP,1,500,2", fake.commands_log)

    def test_spawn_failure_releases_port_lock_and_recovers(self):
        fake = FakeSerial()
        self.gw.RUN_SCRIPT = self._tmp_path / "does_not_exist.sh"
        with (
            mock.patch.object(self.gw, "find_port", return_value="/dev/ttyACM0"),
            mock.patch.object(self.gw.serial, "Serial", side_effect=fake.factory),
        ):
            r = self.client.post("/run", headers=self.auth_headers(), json={"script": "print(1)"})
            self.assertEqual(r.status_code, 202)
            self.assertTrue(self.wait_for_idle(timeout=3.0), "lock leaked after Popen OSError!")

        snap = self.gw.job_snapshot()
        self.assertFalse(snap["active"])
        self.assertEqual(snap["exit_code"], -1)
        self.assertTrue(any("spawn error" in line for line in snap["stdout"]))
        self.assertFalse(self.gw.port_lock.locked())


if __name__ == "__main__":
    unittest.main()
