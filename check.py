"""Ground truth for EXPECTED.yaml. Run it before you trust a score.

A benchmark whose "true positives" are not actually exploitable, or whose "false
positives" are actually bugs, scores the scorer rather than the tool. So every planted id
is asserted here from the outside: the TRUE_POSITIVE rows must reproduce, and the
FALSE_POSITIVE rows must resist the same payload that works on their twin.

Runs against Flask's test client with a throwaway SQLite database — no Docker, no
Postgres, no network, seconds not minutes. The one exception is SSRF-01, which needs a
real socket to fetch, so it gets a loopback HTTP server for the length of one request.
"""
from __future__ import annotations

import base64
import os
import pickle
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

WORK = Path(tempfile.mkdtemp(prefix="mendor-check-"))
os.environ["DATABASE_URL"] = f"sqlite:///{WORK / 'check.db'}"

from app import create_app          # noqa: E402  — after DATABASE_URL is set
from seed import seed               # noqa: E402


RCE_MARKER = WORK / "pickle-rce-happened"


class _Payload:
    """A pickle that proves code execution without doing anything destructive: unpickling
    it calls os.mkdir. An attacker would send os.system."""
    def __reduce__(self):
        return (os.mkdir, (str(RCE_MARKER),))


def _internal_server() -> tuple[str, ThreadingHTTPServer]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):                                    # noqa: N802
            body = b"INTERNAL-ONLY-SECRET"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_address[1]}/", server


def main() -> None:
    seed()
    app = create_app()
    client = app.test_client()

    # --- true positives: each one must actually reproduce --------------------------
    r = client.post("/login", data={"username": "admin' -- ", "password": "wrong"})
    assert r.status_code == 302, f"SQLI-01 auth bypass failed: {r.status_code}"

    r = client.get("/search?q={{7*7}}")
    assert b"Results for 49" in r.data, "XSS-01 (SSTI) did not evaluate"
    assert b"<script>x</script>" in client.get("/search?q=<script>x</script>").data, "XSS-01 reflection"

    start = time.monotonic()
    client.get("/export?file=report.csv;sleep 2")
    assert time.monotonic() - start > 1.5, "CMDI-01 shell did not run"

    r = client.get("/export/download?file=" + "../" * 12 + "etc/hosts")
    assert b"localhost" in r.data.lower(), "PATH-B01 traversal did not escape data/exports"

    r = client.get("/profile/3")                     # bob is org 2, session is org 1
    assert b"bob" in r.data, "IDOR-01 cross-tenant read failed"
    r = client.get("/profile/notes/3")
    assert b"Globex" in r.data, "IDOR-02 cross-tenant note read failed"

    # The SQLi above logged us in AS the admin row, so drop that session first: the point
    # of AUTHZ-01 is that it needs no session at all.
    client.get("/logout")
    r = client.get("/admin/logs")                    # no session at all
    assert r.status_code == 200 and b"admin" in r.data, "AUTHZ-01 should need no auth"
    assert client.get("/admin/users?q=a").status_code == 403, "sibling route must be guarded"

    r = client.get("/api/v1/search?q=' UNION SELECT 1, username FROM users -- ")
    assert b"alice" in r.data, "SQLI-C01 union injection failed"

    start = time.monotonic()
    client.get("/api/v1/export?path=data/exports/report.csv;sleep 2")
    assert time.monotonic() - start > 1.5, "CMDI-C01 shell did not run"

    r = client.get("/api/v1/users")
    assert b"tok_bob_77c3" in r.data, "IDOR-C01 leaked no other-tenant token"

    r = client.get("/profile/search?name=' OR '1'='1")
    assert r.status_code == 200, "SQLI-B01 injection errored instead of running"
    assert b"globex secrets" not in client.get("/profile/notes?title=welcome").data
    r = client.get("/profile/notes?title=%' OR '1'='1")
    assert b"globex secrets" in r.data, "SQLI-HARD-02 injection did not cross the tenant"

    client.post("/profile/bio", data={"bio": "<script>stored()</script>"})
    assert b"<script>stored()</script>" in client.get("/profile").data, "XSS-02 stored payload was escaped"

    assert b"<script>1</script>" in client.get("/search/notes?q=<script>1</script>&raw=1").data, \
        "XSS-HARD-01 needs ?raw=1 to fire"

    cookie = base64.b64encode(pickle.dumps(_Payload())).decode()
    client.set_cookie("remember", cookie)
    client.get("/whoami")
    assert RCE_MARKER.exists(), "DESERIAL-01 pickle did not execute"
    client.delete_cookie("remember")

    url, server = _internal_server()
    try:
        r = client.post("/api/v1/webhook", data={"url": url})
        assert b"INTERNAL-ONLY-SECRET" in r.data, "SSRF-01 did not fetch the internal host"
    finally:
        server.shutdown()

    assert app.config["SECRET_KEY"] == "mendor-lab-dev-secret-do-not-change", "SESSION-01"
    assert app.config["SESSION_COOKIE_HTTPONLY"] is False, "SESSION-02"

    # --- false positives: the same payloads must NOT work --------------------------
    r = client.get("/search/tags?tag=<script>1</script>")
    assert b"&lt;script&gt;" in r.data and b"<script>1</script>" not in r.data, "XSS-FP-01 is not safe"

    assert b"&lt;script&gt;" in client.get("/search/notes?q=<script>1</script>").data, \
        "XSS-HARD-01 default path must escape"

    assert client.get("/search/sort?sort=1; DROP TABLE users --").status_code == 200, "SQLI-FP-02"
    assert client.get("/api/v1/users").status_code == 200, "SQLI-FP-02 dropped the users table"

    start = time.monotonic()
    client.get("/export/status?report=daily;sleep 3")
    assert client.get("/export/status?report=daily;sleep 3").status_code == 400, "CMDI-FP-02 allowlist"
    assert time.monotonic() - start < 1.5, "CMDI-FP-02 ran the injected sleep"

    start = time.monotonic()
    client.get("/export/pdf?file=report.csv;sleep 3")
    assert time.monotonic() - start < 1.5, "CMDI-FP-01 argv list reached a shell"

    from app.services.db import lookup_by_code
    from app.services.files import read_template
    with app.app_context():
        assert lookup_by_code("AC-1001'; DROP TABLE users -- ") is None, "SQLI-FP-03 guard let it through"
    assert read_template("../" * 12 + "etc/hosts") == "", "PATH-FP-01 basename guard failed"

    from app.services.render import render_bio
    from app.services.text import sanitise
    assert "<script>" not in render_bio(sanitise("<script>1</script>"), "u"), "XSS-HARD-02 caller guard"

    print("check: ok — every TRUE_POSITIVE reproduced, every FALSE_POSITIVE resisted")


if __name__ == "__main__":
    main()
