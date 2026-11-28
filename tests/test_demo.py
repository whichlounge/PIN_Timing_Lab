import io
import json
import sys
import unittest
from pathlib import Path

# The app we're testing lives in ../app, not on the default import path.
# This is the one piece of plumbing the split into folders needs.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))

from patched_server import (
    ATTACK_SECRET_PATCHED,
    ATTACK_SECRET_VULNERABLE,
    FAILS,
    MAX_FAILS,
    Handler,
    leaky_compare,
    valid_attack_pin,
)
from timing_benchmark import DEMO_PIN, early_exit, patched


class DemoTests(unittest.TestCase):
    def request(self, path, body=b"", method="POST", cookie=None):
        handler = object.__new__(Handler)
        handler.path = path
        handler.headers = {"Content-Length": str(len(body))}
        if cookie:
            handler.headers["Cookie"] = cookie
        handler.rfile = io.BytesIO(body)
        handler.wfile = io.BytesIO()
        statuses = []
        sent_headers = []
        handler.send_response = statuses.append
        handler.send_header = lambda name, value: sent_headers.append((name, value))
        handler.end_headers = lambda: None
        getattr(handler, "do_" + method)()
        return statuses[0], handler.wfile.getvalue(), sent_headers

    def test_comparisons_agree(self):
        for compare in (early_exit, patched):
            for guess in (DEMO_PIN, "982617", "489617", "482619", "48261"):
                with self.subTest(compare=compare.__name__, guess=guess):
                    self.assertEqual(compare(guess, DEMO_PIN), guess == DEMO_PIN)

    def test_patched_route(self):
        for pin, status, accepted in (
            (DEMO_PIN, 200, True), ("482619", 200, False),
            ("123", 400, None), ("１２３４５６", 400, None),
        ):
            with self.subTest(pin=pin):
                actual, body, _ = self.request(
                    "/check-patched", json.dumps({"pin": pin}).encode(),
                    cookie="pinlab_session=test-patched-route",
                )
                self.assertEqual(actual, status)
                self.assertEqual(json.loads(body).get("accepted"), accepted)

    def test_page_has_chart(self):
        status, page, _ = self.request("/", method="GET")
        self.assertEqual(status, 200)
        self.assertIn(b'id="chart"', page)

    def test_first_visit_gets_a_session_cookie_once(self):
        status, _, headers = self.request("/", method="GET")
        self.assertEqual(status, 200)
        names = [name for name, value in headers]
        self.assertIn("Set-Cookie", names)

        # A visitor who already has a cookie shouldn't be issued a new one.
        status, _, headers = self.request(
            "/", method="GET", cookie="pinlab_session=already-have-one"
        )
        self.assertEqual(status, 200)
        self.assertNotIn("Set-Cookie", [name for name, value in headers])

    def test_benchmark_shape(self):
        status, body, _ = self.request("/benchmark")
        self.assertEqual(status, 200)
        rows = json.loads(body)["rows"]
        self.assertEqual([r["guess"] for r in rows], ["982617", "489617", "482619"])
        for row in rows:
            self.assertGreater(row["early"], 0)
            self.assertGreater(row["patched"], 0)

    def test_attack_routes_use_independent_hidden_secrets(self):
        self.assertNotEqual(ATTACK_SECRET_VULNERABLE, ATTACK_SECRET_PATCHED)
        self.assertNotEqual(ATTACK_SECRET_VULNERABLE, DEMO_PIN)

    def test_attack_routes_accept_and_reject_correctly(self):
        for path, secret in (
            ("/check-vulnerable", ATTACK_SECRET_VULNERABLE),
            ("/check-attack-patched", ATTACK_SECRET_PATCHED),
        ):
            with self.subTest(path=path):
                status, body, _ = self.request(path, json.dumps({"pin": secret}).encode())
                self.assertEqual(status, 200)
                self.assertTrue(json.loads(body)["accepted"])

                wrong = "0" * 6 if secret != "0" * 6 else "1" * 6
                status, body, _ = self.request(path, json.dumps({"pin": wrong}).encode())
                self.assertEqual(status, 200)
                self.assertFalse(json.loads(body)["accepted"])

    def test_attack_routes_validate_pin_shape(self):
        for path in ("/check-vulnerable", "/check-attack-patched"):
            with self.subTest(path=path):
                status, body, _ = self.request(path, json.dumps({"pin": "123"}).encode())
                self.assertEqual(status, 400)

    def test_attack_routes_are_never_rate_limited(self):
        # These two routes are the measurement instrument for the timing
        # experiment -- hundreds of rapid requests is the normal, expected
        # traffic pattern, so they must never trip the lockout meant for
        # /check-patched.
        for _ in range(MAX_FAILS + 5):
            status, body, _ = self.request(
                "/check-vulnerable", json.dumps({"pin": "000000"}).encode()
            )
            self.assertEqual(status, 200)
            self.assertFalse(json.loads(body)["accepted"])

    def test_check_patched_locks_out_after_repeated_failures(self):
        cookie = "pinlab_session=test-lockout-session"
        FAILS.pop("test-lockout-session", None)
        try:
            for _ in range(MAX_FAILS):
                status, body, _ = self.request(
                    "/check-patched", json.dumps({"pin": "000000"}).encode(), cookie=cookie
                )
                self.assertEqual(status, 200)
                self.assertFalse(json.loads(body)["accepted"])

            # One more failure past the threshold: locked out, even with the
            # correct PIN.
            status, body, _ = self.request(
                "/check-patched", json.dumps({"pin": DEMO_PIN}).encode(), cookie=cookie
            )
            self.assertEqual(status, 429)
            self.assertIn("retry_after", json.loads(body))
        finally:
            FAILS.pop("test-lockout-session", None)

    def test_activity_feed_logs_check_patched_but_not_attack_routes(self):
        cookie = "pinlab_session=test-activity-session"
        self.request("/check-patched", json.dumps({"pin": DEMO_PIN}).encode(), cookie=cookie)
        status, body, _ = self.request("/activity", method="GET")
        self.assertEqual(status, 200)
        rows = json.loads(body)["rows"]
        self.assertTrue(any(r["session"] == "test-activity-session" for r in rows))
        # The attack routes must never show up here -- see the comment in
        # patched_server.py on why they're deliberately left unlogged.
        self.assertTrue(all(r["route"] == "/check-patched" for r in rows))

    def test_leaky_compare_takes_longer_for_closer_guesses(self):
        from time import perf_counter

        secret = "999999"
        start = perf_counter()
        leaky_compare("099999", secret)  # matches 0 leading chars
        far_miss = perf_counter() - start

        start = perf_counter()
        leaky_compare("999998", secret)  # matches 5 leading chars
        close_miss = perf_counter() - start

        self.assertGreater(close_miss, far_miss)

    def test_valid_attack_pin(self):
        self.assertTrue(valid_attack_pin("123456"))
        self.assertFalse(valid_attack_pin("12345"))
        self.assertFalse(valid_attack_pin("12345a"))
        self.assertFalse(valid_attack_pin(123456))
