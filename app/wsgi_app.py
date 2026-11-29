"""WSGI entry point for hosts that only accept a WSGI application object
rather than a raw listening socket -- PythonAnywhere's free tier being the
motivating case, since it doesn't let a free account bind its own port.

This is not a second implementation of the demo. Every route below calls
straight into the same functions patched_server.py already uses (the
session/lockout layer, the SQLite log, leaky_compare, compare_digest), so
behavior is identical regardless of which entry point a request arrived
through. Only the plumbing that reads a request and writes a response
differs, because WSGI's calling convention isn't a socket.

One real difference from the raw socket server: WSGI's CONTENT_LENGTH comes
from the host's own request parser, which has already rejected a malformed
header before this code ever runs. The raw socket Handler in
patched_server.py can't assume that (it reads straight off the wire), which
is why it also checks the header is a short ASCII digit string before
trusting it. Here we keep the same 1-256 byte cap on the body -- that's a
feature, not a workaround, since nothing this demo needs is bigger than a
six-digit PIN -- but we don't re-check the header's shape, because the WSGI
server already did.

To use this on PythonAnywhere: point your WSGI configuration file
(Web tab -> "WSGI configuration file") at the `application` object below.
See the "Deploying to PythonAnywhere" section of the README for the exact
steps and an example file to copy from.
"""
import json
import secrets
from http.cookies import SimpleCookie
from pathlib import Path

from patched_server import (
    ATTACK_PIN_LENGTH,
    ATTACK_SECRET_PATCHED,
    ATTACK_SECRET_VULNERABLE,
    BENCHMARK_LOCK,
    DEMO_PIN,
    check_lockout,
    compare_digest,
    cookie_session_label,
    leaky_compare,
    log_attempt,
    recent_attempts,
    record_result,
    run_benchmark,
    valid_attack_pin,
)

ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/attack_chart.svg": ("attack_chart.svg", "image/svg+xml"),
}


def _json_response(start_response, status, payload, extra_headers=None):
    body = json.dumps(payload).encode("utf-8")
    headers = [
        ("Content-Type", "application/json"),
        ("Content-Length", str(len(body))),
        ("Cache-Control", "no-store"),
    ]
    headers.extend(extra_headers or [])
    start_response(status, headers)
    return [body]


def _read_json_body(environ):
    try:
        size = int(environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        return None, "invalid body length"
    if not 1 <= size <= 256:
        return None, "invalid body length"
    try:
        data = json.loads(environ["wsgi.input"].read(size))
    except (ValueError, RecursionError):
        return None, "expected a JSON object"
    if not isinstance(data, dict):
        return None, "expected a JSON object"
    return data, None


def application(environ, start_response):
    method = environ.get("REQUEST_METHOD", "GET")
    path = environ.get("PATH_INFO", "/")
    raw_cookie = environ.get("HTTP_COOKIE", "")

    if method == "GET" and path == "/activity":
        return _json_response(start_response, "200 OK", {"rows": recent_attempts()})

    if method == "GET" and path in ASSETS:
        name, content_type = ASSETS[path]
        asset_path = Path(__file__).with_name(name)
        if not asset_path.exists():
            return _json_response(start_response, "404 Not Found", {"error": "not found"})
        body = asset_path.read_bytes()
        headers = [("Content-Type", content_type), ("Content-Length", str(len(body)))]
        existing_cookie = SimpleCookie()
        existing_cookie.load(raw_cookie)
        if path == "/" and "pinlab_session" not in existing_cookie:
            new_id = secrets.token_hex(6)
            # No HttpOnly -- see the note in patched_server.py on why the
            # page needs to be able to read this itself.
            headers.append((
                "Set-Cookie",
                f"pinlab_session={new_id}; Max-Age=86400; Path=/; SameSite=Lax",
            ))
        start_response("200 OK", headers)
        return [body]

    if method == "POST" and path == "/benchmark":
        if not BENCHMARK_LOCK.acquire(blocking=False):
            return _json_response(
                start_response, "429 Too Many Requests",
                {"error": "A benchmark is already running."},
            )
        try:
            rows = run_benchmark()
        finally:
            BENCHMARK_LOCK.release()
        return _json_response(start_response, "200 OK", {"rows": rows})

    if method == "POST" and path == "/check-patched":
        label = cookie_session_label(raw_cookie)
        locked_for = check_lockout(label)
        if locked_for is not None:
            return _json_response(
                start_response, "429 Too Many Requests",
                {"error": "too many attempts", "retry_after": round(locked_for, 1)},
            )
        data, error = _read_json_body(environ)
        if error:
            return _json_response(start_response, "400 Bad Request", {"error": error})
        pin = data.get("pin")
        if (not isinstance(pin, str) or len(pin) != len(DEMO_PIN)
                or not pin.isascii() or not pin.isdecimal()):
            return _json_response(
                start_response, "400 Bad Request",
                {"error": "expected a six-digit ASCII PIN"},
            )
        accepted = compare_digest(pin, DEMO_PIN)
        record_result(label, accepted)
        log_attempt("/check-patched", label, accepted)
        return _json_response(start_response, "200 OK", {"accepted": accepted})

    if method == "POST" and path in ("/check-vulnerable", "/check-attack-patched"):
        data, error = _read_json_body(environ)
        if error:
            return _json_response(start_response, "400 Bad Request", {"error": error})
        pin = data.get("pin")
        if not valid_attack_pin(pin):
            return _json_response(
                start_response, "400 Bad Request",
                {"error": f"expected a {ATTACK_PIN_LENGTH}-digit ASCII PIN"},
            )
        if path == "/check-vulnerable":
            accepted = leaky_compare(pin, ATTACK_SECRET_VULNERABLE)
        else:
            accepted = compare_digest(pin, ATTACK_SECRET_PATCHED)
        # Deliberately not logged -- same reasoning as patched_server.py:
        # these two routes are the measurement instrument for the timing
        # experiment, and shouldn't pay even a sub-millisecond write cost.
        return _json_response(start_response, "200 OK", {"accepted": accepted})

    return _json_response(start_response, "404 Not Found", {"error": "not found"})
