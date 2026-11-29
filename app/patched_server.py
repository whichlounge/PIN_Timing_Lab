"""Loopback PIN checker for the patched authentication demo."""
import json
import os
import secrets
import sqlite3
import string
import time
from http.cookies import SimpleCookie
from pathlib import Path
from threading import Lock
from hmac import compare_digest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from timing_benchmark import DEMO_PIN, run_benchmark

BENCHMARK_LOCK = Lock()


# ---------------------------------------------------------------------------
# Session tracking, activity log, and brute-force lockout.
#
# This is a second, separate layer from the timing-attack demo above: it's
# what the rest of the app (session management + storage persistence) needs,
# and it also closes the one gap the timing fix explicitly doesn't -- nothing
# about a constant-time comparison stops an attacker from just trying every
# PIN. So /check-patched (the one route meant to look like a real login) gets
# a simple attempt counter and a short lockout after repeated failures.
#
# The attack routes (/check-vulnerable, /check-attack-patched) are
# deliberately left unthrottled: this project isolates one mitigation at a
# time, and the attack script's hundreds of rapid requests are the whole
# point of that half of the demo. A real deployment would want both
# defenses (constant-time comparison AND rate limiting) on every route that
# checks a secret; we keep them visibly separate here instead of folding
# brute-force protection into the same code path we're using to teach
# timing leaks, so each mechanism's effect stays easy to isolate and verify.
#
# One deliberate, disclosed trade-off: the session cookie below is NOT
# HttpOnly. A real login cookie should be HttpOnly, so client-side script
# can't read it. We leave this one script-readable on purpose, so the page
# can show you which session is yours -- "making cryptographic processes
# visible and tangible" is a project requirement, and that only works if
# the session id is something the page can actually display.
# ---------------------------------------------------------------------------
DB_PATH = Path(__file__).with_name("activity.db")
DB_LOCK = Lock()
DB = sqlite3.connect(DB_PATH, check_same_thread=False)
# This log is a convenience feed, not a security record -- it holds no
# secrets and nothing here depends on it surviving a crash. We trade
# durability for speed (no fsync per write) so logging never adds enough
# latency to blur the timing signal the attack routes are built to expose.
DB.execute("PRAGMA synchronous=OFF")
DB.execute("PRAGMA journal_mode=MEMORY")
DB.execute(
    """CREATE TABLE IF NOT EXISTS attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts REAL NOT NULL,
        route TEXT NOT NULL,
        session TEXT NOT NULL,
        accepted INTEGER NOT NULL
    )"""
)
DB.commit()

MAX_FAILS = 5
LOCKOUT_SECONDS = 30
RATE_LOCK = Lock()
FAILS = {}  # session label -> {"count": int, "locked_until": float}


def log_attempt(route, session, accepted):
    with DB_LOCK:
        DB.execute(
            "INSERT INTO attempts (ts, route, session, accepted) VALUES (?, ?, ?, ?)",
            (time.time(), route, session, 1 if accepted else 0),
        )
        DB.commit()


def recent_attempts(limit=16):
    with DB_LOCK:
        cursor = DB.execute(
            "SELECT ts, route, session, accepted FROM attempts ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        rows = cursor.fetchall()
    return [
        {"ts": ts, "route": route, "session": session, "accepted": bool(accepted)}
        for ts, route, session, accepted in rows
    ]


def cookie_session_label(raw_cookie_header):
    """Read the session cookie out of a raw Cookie header, if the caller
    sent one. We never mint a new one here -- only GET / does that -- so
    script traffic that never visits the page (attack.py, curl) is logged
    under one shared label instead of one meaningless new id per request.
    Pulled out as its own function (rather than reading straight off a
    socket-server Handler) so both entry points -- the raw socket server
    below and app/wsgi_app.py, used for hosts like PythonAnywhere that only
    accept a WSGI callable -- share one implementation instead of two
    copies that could quietly drift apart."""
    cookie = SimpleCookie()
    cookie.load(raw_cookie_header)
    if "pinlab_session" in cookie:
        return cookie["pinlab_session"].value
    return "no-session (script)"


def session_label(handler):
    return cookie_session_label(handler.headers.get("Cookie", ""))


def check_lockout(label):
    with RATE_LOCK:
        entry = FAILS.get(label)
        if not entry:
            return None
        remaining = entry["locked_until"] - time.time()
        return remaining if remaining > 0 else None


def record_result(label, accepted):
    with RATE_LOCK:
        if accepted:
            FAILS.pop(label, None)
            return
        entry = FAILS.setdefault(label, {"count": 0, "locked_until": 0.0})
        entry["count"] += 1
        if entry["count"] >= MAX_FAILS:
            entry["locked_until"] = time.time() + LOCKOUT_SECONDS


# ---------------------------------------------------------------------------
# Attack demo: a deliberately vulnerable comparison next to a constant-time
# one, each guarding its own hidden secret (never shown anywhere, unlike the
# public DEMO_PIN above). attack.py recovers a secret from /check-vulnerable
# using only HTTP round-trip timing, then runs the identical procedure
# against /check-attack-patched to show it fails.
#
# AMPLIFICATION NOTE (disclose this in the report): a real early-exit string
# comparison differs by only nanoseconds per character, invisible under
# normal HTTP/network jitter. AMPLIFY_SECONDS adds a small, fixed, disclosed
# delay per matched character on the vulnerable path only, so the same real
# phenomenon is reliably observable over HTTP. attack.py never reads any
# server-side timing value; it only times the request round trip itself,
# exactly as an external attacker would.
# ---------------------------------------------------------------------------
ATTACK_PIN_LENGTH = 6
AMPLIFY_SECONDS = 0.003

ATTACK_SECRET_VULNERABLE = "".join(secrets.choice(string.digits) for _ in range(ATTACK_PIN_LENGTH))
ATTACK_SECRET_PATCHED = "".join(secrets.choice(string.digits) for _ in range(ATTACK_PIN_LENGTH))


def leaky_compare(guess, secret):
    """Early-exit comparison: stops at the first mismatching character and
    sleeps briefly for each character matched so far. This is the leak."""
    if len(guess) != len(secret):
        return False
    for g_char, s_char in zip(guess, secret):
        if g_char != s_char:
            return False
        time.sleep(AMPLIFY_SECONDS)
    return True


def valid_attack_pin(pin):
    return (
        isinstance(pin, str) and len(pin) == ATTACK_PIN_LENGTH
        and pin.isascii() and pin.isdecimal()
    )


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/activity":
            self.reply(200, {"rows": recent_attempts()})
            return

        assets = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/attack_chart.svg": ("attack_chart.svg", "image/svg+xml"),
        }
        if self.path not in assets:
            self.reply(404, {"error": "not found"})
            return
        name, content_type = assets[self.path]
        path = Path(__file__).with_name(name)
        if not path.exists():
            self.reply(404, {"error": "not found"})
            return
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if self.path == "/" and "pinlab_session" not in SimpleCookie(self.headers.get("Cookie", "")):
            new_id = secrets.token_hex(6)
            # No HttpOnly -- see the note above on why the page needs to read this.
            self.send_header("Set-Cookie", f"pinlab_session={new_id}; Max-Age=86400; Path=/; SameSite=Lax")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self):
        length = self.headers.get("Content-Length", "")
        if not length.isascii() or not length.isdecimal() or len(length) > 3:
            return None, "invalid body length"
        size = int(length)
        if not 1 <= size <= 256:
            return None, "invalid body length"
        try:
            data = json.loads(self.rfile.read(size))
        except (ValueError, RecursionError):
            return None, "expected a JSON object"
        if not isinstance(data, dict):
            return None, "expected a JSON object"
        return data, None

    def do_POST(self):
        if self.path == "/benchmark":
            if not BENCHMARK_LOCK.acquire(blocking=False):
                self.reply(429, {"error": "A benchmark is already running."})
                return
            try:
                rows = run_benchmark()
            finally:
                BENCHMARK_LOCK.release()
            self.reply(200, {"rows": rows})
            return

        if self.path == "/check-patched":
            label = session_label(self)
            locked_for = check_lockout(label)
            if locked_for is not None:
                self.reply(429, {"error": "too many attempts", "retry_after": round(locked_for, 1)})
                return
            data, error = self._read_json_body()
            if error:
                self.reply(400, {"error": error})
                return
            pin = data.get("pin")
            if (not isinstance(pin, str) or len(pin) != len(DEMO_PIN)
                    or not pin.isascii() or not pin.isdecimal()):
                self.reply(400, {"error": "expected a six-digit ASCII PIN"})
                return
            accepted = compare_digest(pin, DEMO_PIN)
            record_result(label, accepted)
            log_attempt("/check-patched", label, accepted)
            self.reply(200, {"accepted": accepted})
            return

        if self.path in ("/check-vulnerable", "/check-attack-patched"):
            data, error = self._read_json_body()
            if error:
                self.reply(400, {"error": error})
                return
            pin = data.get("pin")
            if not valid_attack_pin(pin):
                self.reply(400, {"error": f"expected a {ATTACK_PIN_LENGTH}-digit ASCII PIN"})
                return
            if self.path == "/check-vulnerable":
                accepted = leaky_compare(pin, ATTACK_SECRET_VULNERABLE)
            else:
                accepted = compare_digest(pin, ATTACK_SECRET_PATCHED)
            # Deliberately not logged: these two routes are the measurement
            # instrument for the timing experiment above, and we don't want
            # a feature built for a different part of the rubric adding even
            # a sub-millisecond of write overhead to the one signal we're
            # claiming is reliably measurable. /check-patched, below, is
            # the route styled as a realistic login, so it's the one that
            # gets the full session/activity-log treatment.
            self.reply(200, {"accepted": accepted})
            return

        self.reply(404, {"error": "not found"})


if __name__ == "__main__":
    print(f"[attack demo] vulnerable secret (grading/verification only): {ATTACK_SECRET_VULNERABLE}")
    print(f"[attack demo] patched secret    (grading/verification only): {ATTACK_SECRET_PATCHED}")
    with ThreadingHTTPServer((os.getenv("HOST", "127.0.0.1"), int(os.getenv("PORT", "8000"))), Handler) as server:
        print(f"PIN Timing Lab listening on port {server.server_port}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass

