import io
import json
import sys
import unittest
from pathlib import Path

# Same plumbing test_demo.py needs: the app we're testing lives in ../app.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))

from patched_server import ATTACK_SECRET_PATCHED, ATTACK_SECRET_VULNERABLE, FAILS, MAX_FAILS
from timing_benchmark import DEMO_PIN
from wsgi_app import application


class WsgiTests(unittest.TestCase):
    """The WSGI entry point (app/wsgi_app.py, used for hosts like
    PythonAnywhere that only accept a WSGI callable) is meant to be a thin
    adapter over the exact same logic the raw socket server in
    test_demo.py already exercises -- not a second implementation. These
    tests check that claim: the same requests through this different
    calling convention produce the same outcomes."""

    def request(self, path, body=b"", method="POST", cookie=None):
        environ = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path,
            "CONTENT_LENGTH": str(len(body)),
            "wsgi.input": io.BytesIO(body),
        }
        if cookie:
            environ["HTTP_COOKIE"] = cookie
        captured = {}

        def start_response(status, headers):
            captured["status"] = status
            captured["headers"] = headers

        result = b"".join(application(environ, start_response))
        return captured["status"], result, captured["headers"]

    def test_patched_route_accepts_and_rejects(self):
        status, body, _ = self.request(
            "/check-patched", json.dumps({"pin": DEMO_PIN}).encode(),
            cookie="pinlab_session=wsgi-test-patched",
        )
        self.assertEqual(status, "200 OK")
        self.assertTrue(json.loads(body)["accepted"])

        status, body, _ = self.request(
            "/check-patched", json.dumps({"pin": "000000"}).encode(),
            cookie="pinlab_session=wsgi-test-patched",
        )
        self.assertEqual(status, "200 OK")
        self.assertFalse(json.loads(body)["accepted"])

    def test_first_visit_gets_a_session_cookie(self):
        status, page, headers = self.request("/", method="GET")
        self.assertEqual(status, "200 OK")
        self.assertIn(b"<html", page.lower())
        names = [name for name, _ in headers]
        self.assertIn("Set-Cookie", names)

    def test_a_cookie_that_merely_contains_the_name_is_not_mistaken_for_it(self):
        # Regression test: the "does this visitor already have a session?"
        # check used to be a raw substring search on the whole Cookie
        # header, so an unrelated cookie whose name or value happened to
        # contain the text "pinlab_session" (e.g. a tracking cookie) would
        # be mistaken for a real session and silently skip setting one.
        status, _, headers = self.request(
            "/", method="GET",
            cookie="analytics_id=pinlab_session_tracker_demo",
        )
        self.assertEqual(status, "200 OK")
        names = [name for name, _ in headers]
        self.assertIn("Set-Cookie", names)

    def test_attack_routes_accept_and_reject_and_are_never_rate_limited(self):
        for path, secret in (
            ("/check-vulnerable", ATTACK_SECRET_VULNERABLE),
            ("/check-attack-patched", ATTACK_SECRET_PATCHED),
        ):
            with self.subTest(path=path):
                status, body, _ = self.request(path, json.dumps({"pin": secret}).encode())
                self.assertEqual(status, "200 OK")
                self.assertTrue(json.loads(body)["accepted"])

        for _ in range(MAX_FAILS + 5):
            status, body, _ = self.request(
                "/check-vulnerable", json.dumps({"pin": "000000"}).encode()
            )
            self.assertEqual(status, "200 OK")

    def test_check_patched_locks_out_after_repeated_failures(self):
        cookie = "pinlab_session=wsgi-test-lockout"
        FAILS.pop("wsgi-test-lockout", None)
        try:
            for _ in range(MAX_FAILS):
                self.request(
                    "/check-patched", json.dumps({"pin": "000000"}).encode(), cookie=cookie
                )
            status, body, _ = self.request(
                "/check-patched", json.dumps({"pin": DEMO_PIN}).encode(), cookie=cookie
            )
            self.assertEqual(status, "429 Too Many Requests")
            self.assertIn("retry_after", json.loads(body))
        finally:
            FAILS.pop("wsgi-test-lockout", None)

    def test_activity_feed_reachable(self):
        status, body, _ = self.request("/activity", method="GET")
        self.assertEqual(status, "200 OK")
        self.assertIn("rows", json.loads(body))

    def test_unknown_route_is_404(self):
        status, _, _ = self.request("/not-a-real-route", method="GET")
        self.assertEqual(status, "404 Not Found")


if __name__ == "__main__":
    unittest.main()
