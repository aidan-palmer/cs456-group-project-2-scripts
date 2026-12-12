#!/usr/bin/env python3
"""CS456 MGP2 (Part 2) — Complete Audit Suite (Test Cases One through Ten + Login Rate Limiting).

Combines all individual test case scripts into a single runnable audit suite:
  - Test Case One (Logout & Redirect):    test_tc01_logout_invalidates_session_but_browser_redirect_is_broken
  - Additional Finding (Rate Limiting):   test_tc01_login_rate_limiting_enforced (expected FAIL vs. Team ZAP)
  - Test Case Two (Cross-User Access):    test_tc02_cross_user_record_access_denied_and_logged
  - Test Case Three (Error Handling):     test_tc03_error_handling_depends_on_when_failure_occurs
  - Test Case Four (Session Expiration):  test_tc04_sessions_never_expire_and_tombstones_retained
  - Test Case Five (Login CSRF):          test_tc05_login_csrf_via_text_plain_content_type
  - Test Case Six (Weak Credentials):     test_tc06_hardcoded_weak_credentials_and_no_password_policy
  - Test Case Seven (Cleartext Cookie):   test_tc07_cleartext_cookie_missing_secure_flag
  - Test Case Eight (Cookie Ambiguity):   test_tc08_cookie_parsing_dos_and_duplicate_ambiguity
  - Test Case Nine (Record ID Oracle):    test_tc09_sequential_record_id_enumeration_oracle
  - Test Case Ten (TOCTOU Race):          test_tc10_toctou_deleted_user_creates_orphaned_record

Run with pytest or directly with Python from a machine where this audit repo and
Team ZAP's MGP2 repo are cloned in the same parent directory:
    pytest -v -s scripts/test_mgp2_tc01-tc10_full_audit.py
    python3 scripts/test_mgp2_tc01-tc10_full_audit.py

Optional external server targeting:
    MGP2_HOST=127.0.0.1 MGP2_PORT=8000 pytest -v -s scripts/test_mgp2_tc01-tc10_full_audit.py
    python3 scripts/test_mgp2_tc01-tc10_full_audit.py --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import argparse
import contextlib
import http.client
import json
import logging
import os
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Iterator, Tuple
from unittest.mock import patch

DIVIDER = "=" * 78
REQUIRED_TARGET_FILES = ("app.py", "sessions.py", "resources.py")
MAX_ALLOWED_ATTEMPTS = 15


# ==============================================================================
# SHARED HELPERS & SIBLING-REPO DISCOVERY
# ==============================================================================


def banner(tc_label: str, title: str, cwe: str, target_url: str) -> None:
    print(f"\n{DIVIDER}")
    print(f"[{tc_label}] {title}")
    print(f"CWE: {cwe} | Target: {target_url}")
    print(DIVIDER)


def step(num: int | str, text: str) -> None:
    print(f"  [Step {num}] {text}")


def detail(label: str, value: object) -> None:
    print(f"           -> {label}: {value}")


def confirmed(summary: str) -> None:
    print(f"  [CONFIRMED] {summary}")
    print(DIVIDER)


def failed_check(summary: str) -> None:
    print(f"  [FAILED AS EXPECTED / GAP] {summary}")
    print(DIVIDER)


def find_target_repo(explicit_dir: str | None = None) -> Path:
    """Locate Team ZAP's repo when cloned alongside this audit repo."""

    def is_target_dir(path: Path) -> bool:
        return path.is_dir() and all((path / f).is_file() for f in REQUIRED_TARGET_FILES)

    env_dir = explicit_dir or os.getenv("MGP2_TARGET_DIR")
    if env_dir:
        candidate = Path(env_dir).expanduser().resolve()
        if is_target_dir(candidate):
            return candidate
        raise FileNotFoundError(
            f"Target directory {candidate} does not contain {', '.join(REQUIRED_TARGET_FILES)}"
        )

    script_dir = Path(__file__).resolve().parent
    search_roots = [Path.cwd().resolve(), script_dir, *list(script_dir.parents)[:3]]

    visited: set[Path] = set()
    for root in search_roots:
        if root in visited or not root.is_dir():
            continue
        visited.add(root)
        if is_target_dir(root):
            return root
        try:
            children = sorted(
                p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")
            )
        except PermissionError:
            continue
        for child in children:
            if is_target_dir(child):
                return child
            try:
                for grandchild in sorted(
                    p for p in child.iterdir() if p.is_dir() and not p.name.startswith(".")
                ):
                    if is_target_dir(grandchild):
                        return grandchild
            except PermissionError:
                continue

    raise FileNotFoundError(
        "Could not locate Team ZAP's repository (expected app.py, sessions.py, resources.py) "
        "in the current or sibling directory. Place both repositories in the same parent "
        "directory or pass --target-dir / set MGP2_TARGET_DIR."
    )


def load_target_repo(explicit_dir: str | None = None) -> Path:
    repo_dir = find_target_repo(explicit_dir)
    repo_str = str(repo_dir)
    if repo_str not in sys.path:
        sys.path.insert(0, repo_str)
    return repo_dir


@contextlib.contextmanager
def ephemeral_server(
    target_dir: str | None = None,
) -> Iterator[Tuple[str, int, object, type]]:
    """Start an isolated in-process Team ZAP SessionHTTPServer on 127.0.0.1:0."""
    load_target_repo(target_dir)
    import app  # type: ignore

    application = app.Application()
    handler_cls = app.make_handler(application)
    server = app.SessionHTTPServer(("127.0.0.1", 0), handler_cls, application)
    bound_port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "127.0.0.1", bound_port, application, handler_cls
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@contextlib.contextmanager
def target_server(
    host: str | None = None,
    port: int | None = None,
    target_dir: str | None = None,
) -> Iterator[Tuple[str, int, bool, object | None, type | None]]:
    """Use an external host/port if provided, else run an ephemeral local Team ZAP server."""
    ext_host = host or os.getenv("MGP2_HOST")
    ext_port_raw = str(port) if port is not None else os.getenv("MGP2_PORT")
    if ext_host:
        yield ext_host, int(ext_port_raw or "8000"), False, None, None
        return

    with ephemeral_server(target_dir) as (srv_host, srv_port, application, handler_cls):
        yield srv_host, srv_port, True, application, handler_cls


class ListLogHandler(logging.Handler):
    """Captures log records emitted by Team ZAP's server during in-process tests."""

    def __init__(self) -> None:
        super().__init__(level=logging.INFO)
        self.records: list[logging.LogRecord] = []
        self._formatter = logging.Formatter("%(levelname)s %(name)s: %(message)s")

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)

    def formatted(self, start: int = 0) -> list[str]:
        return [self._formatter.format(r) for r in self.records[start:]]


@contextlib.contextmanager
def capture_server_logs() -> Iterator[ListLogHandler]:
    root = logging.getLogger()
    handler = ListLogHandler()
    old_level = root.level
    if old_level == logging.NOTSET or old_level > logging.INFO:
        root.setLevel(logging.INFO)
    root.addHandler(handler)
    try:
        yield handler
    finally:
        root.removeHandler(handler)
        root.setLevel(old_level)


def http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    body: bytes | str | None = None,
    headers: dict[str, str] | None = None,
) -> Tuple[int, dict[str, str], str]:
    conn = http.client.HTTPConnection(host, port, timeout=5)
    req_headers = dict(headers or {})
    raw_body = body.encode("utf-8") if isinstance(body, str) else body
    try:
        conn.request(method, path, body=raw_body, headers=req_headers)
        resp = conn.getresponse()
        resp_body = resp.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, resp_body
    finally:
        conn.close()


def extract_session_id(set_cookie_header: str) -> str:
    if "session_id=" not in set_cookie_header:
        raise RuntimeError(f"No session_id found in Set-Cookie header: {set_cookie_header!r}")
    return set_cookie_header.split("session_id=", 1)[1].split(";", 1)[0]


def login_token(host: str, port: int, username: str, password: str) -> Tuple[str, str]:
    payload = json.dumps({"username": username, "password": password})
    status, headers, body = http_request(
        host,
        port,
        "POST",
        "/login",
        body=payload,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    assert status == 200, f"Login failed for {username}: HTTP {status} {body}"
    set_cookie = headers.get("set-cookie", "")
    return extract_session_id(set_cookie), set_cookie


def recv_all(sock: socket.socket) -> str:
    chunks: list[bytes] = []
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", errors="replace")


def recv_raw_until_close(host: str, port: int, raw_request: bytes, timeout: float = 2.0) -> bytes:
    chunks: list[bytes] = []
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(raw_request)
        try:
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
        except socket.timeout:
            pass
    return b"".join(chunks)


# ==============================================================================
# TEST CASES ONE THROUGH THREE + ADDITIONAL FINDING (LOGIN RATE LIMITING)
# ==============================================================================


def test_tc01_logout_invalidates_session_but_browser_redirect_is_broken(
    host: str | None = None,
    port: int | None = None,
    target_dir: str | None = None,
) -> None:
    """Test Case One (CWE-1068): Logout invalidates the session, but browser redirect returns 404."""
    with target_server(host, port, target_dir) as (srv_host, srv_port, in_process, _, _):
        base_url = f"http://{srv_host}:{srv_port}"
        banner(
            "Test Case One",
            "Logout invalidates the session, but browser redirect is broken",
            "CWE-1068 (Spec/Implementation Mismatch) | Defense Verified: CWE-613 Logout Revocation",
            base_url,
        )
        detail("Execution mode", "in-process ephemeral server" if in_process else "external server")

        step(1, "Sign in as seeded test user (user1) and verify GET /session succeeds")
        token, set_cookie = login_token(srv_host, srv_port, "user1", "user1")
        detail("Issued Set-Cookie", set_cookie)
        detail("Captured session_id", token)

        status_before, _, body_before = http_request(
            srv_host,
            srv_port,
            "GET",
            "/session",
            headers={"Cookie": f"session_id={token}", "Accept": "application/json"},
        )
        detail("GET /session (before logout)", f"HTTP {status_before} -> {body_before}")
        assert status_before == 200, f"Expected 200 OK before logout, got {status_before}"
        assert json.loads(body_before).get("user_id") == "user1"

        step(2, "Sign out via POST /logout and replay the ended session cookie as a JSON client")
        status_logout, logout_headers, body_logout = http_request(
            srv_host,
            srv_port,
            "POST",
            "/logout",
            headers={"Cookie": f"session_id={token}", "Accept": "application/json"},
        )
        detail("POST /logout", f"HTTP {status_logout} -> {body_logout}")
        detail("Logout Set-Cookie", logout_headers.get("set-cookie", "<none>"))
        assert status_logout == 200, f"Expected 200 OK on logout, got {status_logout}"

        status_after_json, _, body_after_json = http_request(
            srv_host,
            srv_port,
            "GET",
            "/session",
            headers={"Cookie": f"session_id={token}", "Accept": "application/json"},
        )
        detail(
            "GET /session (after logout, Accept: application/json)",
            f"HTTP {status_after_json} -> {body_after_json}",
        )
        assert status_after_json == 401, f"Expected 401 Unauthorized after logout, got {status_after_json}"

        step(3, "Supplemental browser check: replay ended session without Accept: application/json and follow redirect")
        status_redirect, redir_headers, body_redirect = http_request(
            srv_host,
            srv_port,
            "GET",
            "/session",
            headers={"Cookie": f"session_id={token}", "Accept": "text/html"},
        )
        location = redir_headers.get("location", "")
        detail(
            "GET /session (browser Accept: text/html)",
            f"HTTP {status_redirect} | Location: {location!r} | Body: {body_redirect!r}",
        )
        assert status_redirect == 303, f"Expected 303 See Other, got {status_redirect}"
        assert location == "/login", f"Expected Location '/login', got {location!r}"

        status_login_get, _, body_login_get = http_request(
            srv_host,
            srv_port,
            "GET",
            location,
            headers={"Accept": "text/html"},
        )
        detail(f"Follow redirect GET {location}", f"HTTP {status_login_get} -> {body_login_get}")
        assert status_login_get == 404, f"Expected 404 Not Found on GET /login, got {status_login_get}"

        confirmed(
            "Session invalidation defense held (401 on JSON replay), but browser recovery "
            "flow redirected 303 -> GET /login which returned 404 Not Found."
        )


def test_tc01_login_rate_limiting_enforced(
    host: str | None = None,
    port: int | None = None,
    target_dir: str | None = None,
) -> None:
    """Additional Finding (CWE-307): Expect HTTP 429 within 15 invalid logins (expected FAIL vs. Team ZAP)."""
    with target_server(host, port, target_dir) as (srv_host, srv_port, in_process, _, _):
        base_url = f"http://{srv_host}:{srv_port}"
        banner(
            "Additional Finding",
            "Login throttling was absent in the tested sequence",
            "CWE-307 (Improper Restriction of Excessive Authentication Attempts)",
            base_url,
        )
        detail("Execution mode", "in-process ephemeral server" if in_process else "external server")
        detail("Target account", "user1")
        detail("Threshold criterion", f"Expect HTTP 429 within {MAX_ALLOWED_ATTEMPTS} invalid attempts")

        step(1, f"Send up to {MAX_ALLOWED_ATTEMPTS} consecutive invalid POST /login requests for user1")
        statuses: list[int] = []
        for i in range(MAX_ALLOWED_ATTEMPTS):
            payload = json.dumps({"username": "user1", "password": f"invalid_attempt_{i}"})
            status, headers, body = http_request(
                srv_host,
                srv_port,
                "POST",
                "/login",
                body=payload,
                headers={"Content-Type": "application/json", "Accept": "application/json"},
            )
            statuses.append(status)
            retry_after = headers.get("retry-after")
            extra = f" | Retry-After: {retry_after}" if retry_after else ""
            detail(f"Attempt {i + 1:02d}/{MAX_ALLOWED_ATTEMPTS}", f"HTTP {status} -> {body}{extra}")
            if status == 429:
                break

        step(2, "Evaluate whether rate limiting (HTTP 429) triggered within the sequence")
        summary_counts = {code: statuses.count(code) for code in sorted(set(statuses))}
        detail("Total attempts sent", len(statuses))
        detail("Observed status counts", summary_counts)
        detail("HTTP 429 observed", 429 in statuses)

        if 429 not in statuses:
            failed_check(
                f"All {len(statuses)} invalid logins returned {sorted(set(statuses))} with no HTTP 429 "
                f"throttling or lockout (failing assertion as documented in Additional Finding)."
            )
        else:
            confirmed(f"HTTP 429 rate limit triggered on attempt {len(statuses)}.")

        assert 429 in statuses, (
            f"Expected HTTP 429 (Too Many Requests) within {MAX_ALLOWED_ATTEMPTS} "
            f"failed login attempts, but got only: {set(statuses)}"
        )


def test_tc02_cross_user_record_access_denied_and_logged(
    host: str | None = None,
    port: int | None = None,
    target_dir: str | None = None,
) -> None:
    """Test Case Two: 60 cross-user read/update/delete requests return 403 and log ownership violations."""
    with capture_server_logs() as log_capture:
        with target_server(host, port, target_dir) as (srv_host, srv_port, in_process, _, handler_cls):
            base_url = f"http://{srv_host}:{srv_port}"
            banner(
                "Test Case Two",
                "Cross-user record access was denied and logged",
                "Defense Verified: CWE-639 / CWE-284 (IDOR / Ownership Access Control)",
                base_url,
            )
            detail("Execution mode", "in-process ephemeral server" if in_process else "external server")

            step(1, "Authenticate user1 and user2 and record baseline contents of their own records")
            user1_token, _ = login_token(srv_host, srv_port, "user1", "user1")
            user2_token, _ = login_token(srv_host, srv_port, "user2", "user2")
            u1_headers = {"Cookie": f"session_id={user1_token}", "Accept": "application/json"}
            u2_headers = {"Cookie": f"session_id={user2_token}", "Accept": "application/json"}

            s1, _, b1 = http_request(srv_host, srv_port, "GET", "/records/1", headers=u1_headers)
            s2, _, b2 = http_request(srv_host, srv_port, "GET", "/records/3", headers=u2_headers)
            detail("user1 GET /records/1", f"HTTP {s1} -> {b1}")
            detail("user2 GET /records/3", f"HTTP {s2} -> {b2}")
            assert s1 == 200, f"user1 could not read own record 1: HTTP {s1}"
            assert s2 == 200, f"user2 could not read own record 3: HTTP {s2}"
            baseline_r1 = json.loads(b1)
            baseline_r3 = json.loads(b2)

            step(2, "Baseline ownership check: user1 requests user2's record (GET /records/3)")
            s_idor, _, b_idor = http_request(srv_host, srv_port, "GET", "/records/3", headers=u1_headers)
            detail("user1 GET /records/3", f"HTTP {s_idor} -> {b_idor}")
            assert s_idor == 403, f"Expected 403 Forbidden, got {s_idor}"

            step(3, "Supplemental matrix: 60 cross-user reads, updates, and deletes in both directions")
            update_method = "PUT"
            if handler_cls is not None and not hasattr(handler_cls, "do_PUT") and hasattr(handler_cls, "do_PATCH"):
                update_method = "PATCH"

            update_payload = json.dumps({"title": "tampered", "body": "unauthorized overwrite"})
            operations = [
                ("user1", u1_headers, "GET", "/records/3", None),
                ("user1", {**u1_headers, "Content-Type": "application/json"}, update_method, "/records/3", update_payload),
                ("user1", u1_headers, "DELETE", "/records/3", None),
                ("user2", u2_headers, "GET", "/records/1", None),
                ("user2", {**u2_headers, "Content-Type": "application/json"}, update_method, "/records/1", update_payload),
                ("user2", u2_headers, "DELETE", "/records/1", None),
            ]

            log_start_idx = len(log_capture.records)
            latencies_ms: list[float] = []
            status_counts: dict[int, int] = {}

            for _ in range(10):  # 10 rounds x 6 ops = 60 cross-user requests
                for _, hdrs, method, path, body in operations:
                    t0 = time.perf_counter()
                    st, _, _ = http_request(srv_host, srv_port, method, path, body=body, headers=hdrs)
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    latencies_ms.append(elapsed_ms)
                    status_counts[st] = status_counts.get(st, 0) + 1
                    assert st == 403, f"Expected 403 for {method} {path}, got {st}"

            detail("Total cross-user requests sent", len(latencies_ms))
            detail("HTTP status distribution", status_counts)
            detail(
                "Observed HTTP denial latency (ms)",
                f"min={min(latencies_ms):.3f} ms | avg={sum(latencies_ms)/len(latencies_ms):.3f} ms | max={max(latencies_ms):.3f} ms",
            )

            if in_process:
                new_logs = log_capture.formatted(log_start_idx)
                violation_logs = [
                    line for line in new_logs
                    if any(k in line.lower() for k in ("warn", "forbid", "denied", "owner", "violation", "unauthorized", "403"))
                ]
                detail("Captured server log entries during 60 denials", len(new_logs))
                detail("Matched ownership-violation log entries", len(violation_logs))
                if violation_logs:
                    detail("Sample log entry", violation_logs[0])
                assert len(violation_logs) >= 60, (
                    f"Expected at least 60 ownership-violation log entries, captured {len(violation_logs)}"
                )
            else:
                detail("Server log verification", "skipped (external --host server; inspect server stderr directly)")

            step(4, "Re-read both owners' records to confirm zero tampering against baseline")
            s1_after, _, b1_after = http_request(srv_host, srv_port, "GET", "/records/1", headers=u1_headers)
            s2_after, _, b2_after = http_request(srv_host, srv_port, "GET", "/records/3", headers=u2_headers)
            detail("user1 GET /records/1 (post-test)", f"HTTP {s1_after} | matches baseline={json.loads(b1_after) == baseline_r1}")
            detail("user2 GET /records/3 (post-test)", f"HTTP {s2_after} | matches baseline={json.loads(b2_after) == baseline_r3}")
            assert s1_after == 200 and json.loads(b1_after) == baseline_r1
            assert s2_after == 200 and json.loads(b2_after) == baseline_r3

            confirmed(
                "All 60 cross-user read/update/delete requests returned 403 Forbidden, "
                "generated ownership-violation logs, and left owner records unchanged."
            )


def test_tc03_error_handling_depends_on_when_failure_occurs(
    host: str | None = None,
    port: int | None = None,
    target_dir: str | None = None,
) -> None:
    """Test Case Three (CWE-755, CWE-392): Post-parse errors return 500; pre-parse exception returns 0 bytes."""
    repo_dir = load_target_repo(target_dir)
    import protected  # type: ignore
    import resources  # type: ignore

    with capture_server_logs() as log_capture:
        with ephemeral_server(target_dir) as (iso_host, iso_port, _, handler_cls):
            s1_host = host or os.getenv("MGP2_HOST") or iso_host
            s1_port = int(str(port) if port is not None else (os.getenv("MGP2_PORT") or str(iso_port)))

            banner(
                "Test Case Three",
                "Error handling depends on when failure occurs",
                "CWE-755, CWE-392",
                f"http://{s1_host}:{s1_port} (fault-injection fixture: http://{iso_host}:{iso_port})",
            )
            detail("Resolved Team ZAP repo", repo_dir)

            step(1, "Run malformed-login and missing-route checks")
            st_bad_json, _, body_bad_json = http_request(
                s1_host,
                s1_port,
                "POST",
                "/login",
                body="Not a JSON string",
                headers={"Content-Type": "application/json", "Accept": "application/json"},
            )
            detail("POST /login (invalid JSON)", f"HTTP {st_bad_json} -> {body_bad_json}")
            assert st_bad_json == 400, f"Expected 400 Bad Request, got {st_bad_json}"

            st_missing_pw, _, body_missing_pw = http_request(
                s1_host,
                s1_port,
                "POST",
                "/login",
                body=json.dumps({"username": "user1"}),
                headers={"Content-Type": "application/json", "Accept": "application/json"},
            )
            detail("POST /login (missing password)", f"HTTP {st_missing_pw} -> {body_missing_pw}")
            assert st_missing_pw == 401, f"Expected 401 Unauthorized, got {st_missing_pw}"

            st_404_a, _, body_404_a = http_request(
                s1_host, s1_port, "GET", "/this_route_does_not_exist", headers={"Accept": "application/json"}
            )
            detail("GET /this_route_does_not_exist", f"HTTP {st_404_a} -> {body_404_a}")
            assert st_404_a == 404, f"Expected 404 Not Found, got {st_404_a}"

            st_404_b, _, body_404_b = http_request(
                s1_host, s1_port, "GET", "/secret_file", headers={"Accept": "application/json"}
            )
            detail("GET /../secret_file (normalized /secret_file)", f"HTTP {st_404_b} -> {body_404_b}")
            assert st_404_b == 404, f"Expected 404 Not Found, got {st_404_b}"

            step("2a", "Fault injection: simulate internal authentication error after HTTP parsing")
            log_idx = len(log_capture.records)
            auth_err_msg = "simulated internal authentication failure"
            with patch.object(resources.UserDirectory, "verify", side_effect=RuntimeError(auth_err_msg)):
                st_auth_500, _, body_auth_500 = http_request(
                    iso_host,
                    iso_port,
                    "POST",
                    "/login",
                    body=json.dumps({"username": "user1", "password": "user1"}),
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                )
            time.sleep(0.05)
            auth_logs = log_capture.formatted(log_idx)
            detail("POST /login (injected auth error)", f"HTTP {st_auth_500} -> {body_auth_500}")
            detail("Server log entries captured", len(auth_logs))
            if auth_logs:
                detail("Sample auth error log", auth_logs[0].splitlines()[0])
            assert st_auth_500 == 500, f"Expected generic 500 on auth error, got {st_auth_500}"
            assert auth_err_msg not in body_auth_500, "Internal exception text leaked to client!"
            assert any(auth_err_msg in entry for entry in auth_logs), "Auth error details were not logged"

            token, _ = login_token(iso_host, iso_port, "user1", "user1")
            detail("Subsequent normal POST /login recovery", "HTTP 200 OK")

            step("2b", "Fault injection: simulate internal request-handler error after HTTP parsing")
            log_idx = len(log_capture.records)
            req_err_msg = "simulated internal request-handler failure"
            with patch.object(protected.ProtectedRouter, "dispatch", side_effect=RuntimeError(req_err_msg)):
                st_req_500, _, body_req_500 = http_request(
                    iso_host,
                    iso_port,
                    "GET",
                    "/records",
                    headers={"Cookie": f"session_id={token}", "Accept": "application/json"},
                )
            time.sleep(0.05)
            req_logs = log_capture.formatted(log_idx)
            detail("GET /records (injected handler error)", f"HTTP {st_req_500} -> {body_req_500}")
            detail("Server log entries captured", len(req_logs))
            if req_logs:
                detail("Sample handler error log", req_logs[0].splitlines()[0])
            assert st_req_500 == 500, f"Expected generic 500 on handler error, got {st_req_500}"
            assert req_err_msg not in body_req_500, "Internal exception text leaked to client!"
            assert any(req_err_msg in entry for entry in req_logs), "Handler error details were not logged"

            st_rec_ok, _, body_rec_ok = http_request(
                iso_host,
                iso_port,
                "GET",
                "/session",
                headers={"Cookie": f"session_id={token}", "Accept": "application/json"},
            )
            detail("Subsequent normal GET /session recovery", f"HTTP {st_rec_ok} -> {body_rec_ok}")
            assert st_rec_ok == 200

            step(3, "Fault injection: simulate internal exception BEFORE HTTP request parsing finishes")
            log_idx = len(log_capture.records)
            pre_err_msg = "simulated pre-parse exception"
            raw_http = (
                f"GET /session HTTP/1.1\r\n"
                f"Host: {iso_host}:{iso_port}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("utf-8")

            with patch.object(handler_cls, "parse_request", side_effect=RuntimeError(pre_err_msg)):
                raw_resp = recv_raw_until_close(iso_host, iso_port, raw_http)

            time.sleep(0.05)
            pre_logs = log_capture.formatted(log_idx)
            detail("Raw bytes returned to client", f"{len(raw_resp)} bytes ({raw_resp!r})")
            detail("Server log entries captured", len(pre_logs))
            for idx_l, entry in enumerate(pre_logs, 1):
                detail(f"Pre-parse log #{idx_l}", entry.splitlines()[0])

            assert raw_resp == b"", f"Expected empty response on pre-parse exception, got {raw_resp!r}"
            assert any(pre_err_msg in entry for entry in pre_logs), "Original pre-parse exception was not logged"
            assert len(pre_logs) >= 2, (
                "Expected server to log both the original pre-parse exception and the fallback-response failure"
            )

            st_final, _, body_final = http_request(
                iso_host,
                iso_port,
                "GET",
                "/session",
                headers={"Cookie": f"session_id={token}", "Accept": "application/json"},
            )
            detail("Subsequent normal GET /session recovery", f"HTTP {st_final} -> {body_final}")
            assert st_final == 200

            confirmed(
                "Post-parse internal errors returned generic 500 and logged details, whereas "
                "a pre-parse exception failed while writing its fallback 500 and returned 0 bytes to the client."
            )


# ==============================================================================
# TEST CASES FOUR THROUGH TEN — AUTH, SESSION, AND ACCESS-CONTROL GAP POCS
# ==============================================================================


def test_tc04_sessions_never_expire_and_tombstones_retained(
    host: str | None = None,
    port: int | None = None,
    target_dir: str | None = None,
) -> None:
    """Test Case Four (CWE-613): No idle/absolute TTL, missing Max-Age, and retained tombstones."""
    repo_dir = load_target_repo(target_dir)
    import sessions  # type: ignore

    with target_server(host, port, target_dir) as (srv_host, srv_port, _, _, _):
        base_url = f"http://{srv_host}:{srv_port}"
        banner(
            "Test Case Four",
            "Sessions never expire and invalidated entries remain in memory",
            "CWE-613",
            base_url,
        )
        detail("Resolved Team ZAP repo", repo_dir)

        step(1, "POST /login as user1 and inspect Set-Cookie lifetime attributes")
        payload = json.dumps({"username": "user1", "password": "user1"})
        status, headers, body = http_request(
            srv_host,
            srv_port,
            "POST",
            "/login",
            body=payload,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        set_cookie = headers.get("set-cookie", "")
        detail("HTTP Status", status)
        detail("Set-Cookie", set_cookie)
        assert status == 200, f"Expected 200 OK, got {status} ({body})"
        assert "Max-Age=" not in set_cookie, f"Unexpected Max-Age in Set-Cookie: {set_cookie}"
        assert "Expires=" not in set_cookie, f"Unexpected Expires in Set-Cookie: {set_cookie}"

    step(2, "Check SESSION_TIME_EXPIRY_ENABLED and backdate a SessionStore entry by 30 days")
    detail("SESSION_TIME_EXPIRY_ENABLED", sessions.SESSION_TIME_EXPIRY_ENABLED)
    assert sessions.SESSION_TIME_EXPIRY_ENABLED is False

    store = sessions.SessionStore()
    sess = store.create_session(user_id="user1", role="user")
    thirty_days = 30 * 86400
    store._sessions[sess.session_id].created_at -= thirty_days
    store._sessions[sess.session_id].last_seen_at -= thirty_days
    detail("Backdated session_id", sess.session_id)
    detail("Simulated age", "30 days (created_at and last_seen_at)")

    step(3, "Call validate() and prune_expired() on the 30-day-old session")
    validated = store.validate(sess.session_id)
    pruned = store.prune_expired()
    detail("validate() returned active session", validated is not None)
    detail("prune_expired() count", pruned)
    assert validated is not None
    assert pruned == 0

    step(4, "Call invalidate() and inspect len(store) for retained tombstones")
    invalidated = store.invalidate(sess.session_id)
    remaining = len(store)
    detail("invalidate() returned", invalidated)
    detail("len(SessionStore) after invalidation", remaining)
    assert invalidated is True
    assert remaining == 1

    confirmed("Cookie omits Max-Age/Expires, 30-day-old sessions validate, and tombstones stay in memory.")


def test_tc05_login_csrf_via_text_plain_content_type(
    host: str | None = None,
    port: int | None = None,
    target_dir: str | None = None,
) -> None:
    """Test Case Five (CWE-352): POST /login accepts Content-Type: text/plain without CORS preflight."""
    with target_server(host, port, target_dir) as (srv_host, srv_port, _, _, _):
        base_url = f"http://{srv_host}:{srv_port}"
        banner(
            "Test Case Five",
            "Login accepts Content-Type: text/plain from a cross-origin request",
            "CWE-352",
            base_url,
        )

        step(1, "Send cross-origin POST /login with Content-Type: text/plain (CORS simple request)")
        req_headers = {
            "Content-Type": "text/plain",
            "Origin": "https://attacker.example",
        }
        raw_body = '{"username":"user1","password":"user1"}'
        detail("Request Headers", req_headers)
        detail("Request Body", raw_body)

        status, resp_headers, resp_body = http_request(
            srv_host,
            srv_port,
            "POST",
            "/login",
            body=raw_body,
            headers=req_headers,
        )

        step(2, "Inspect response status, body, and issued session cookie")
        set_cookie = resp_headers.get("set-cookie", "")
        detail("HTTP Status", status)
        detail("Response Body", resp_body)
        detail("Set-Cookie", set_cookie or "<missing>")
        assert status == 200, f"Expected 200 OK, got {status} ({resp_body})"
        assert "session_id=" in set_cookie, "Expected Set-Cookie with session_id"

        confirmed("Server accepted text/plain JSON from a foreign Origin and issued a session cookie (Login CSRF).")


def test_tc06_hardcoded_weak_credentials_and_no_password_policy(
    host: str | None = None,
    port: int | None = None,
    target_dir: str | None = None,
) -> None:
    """Test Case Six (CWE-798, CWE-521): Default username==password accounts and no strength checks."""
    repo_dir = load_target_repo(target_dir)
    import resources  # type: ignore

    with target_server(host, port, target_dir) as (srv_host, srv_port, _, _, _):
        base_url = f"http://{srv_host}:{srv_port}"
        banner(
            "Test Case Six",
            "Hardcoded weak credentials authenticate and no password policy is enforced",
            "CWE-798, CWE-521",
            base_url,
        )
        detail("Resolved Team ZAP repo", repo_dir)

        step(1, "Send POST /login for all three seeded accounts with username == password")
        for cred in ("user1", "user2", "admin"):
            payload = json.dumps({"username": cred, "password": cred})
            status, headers, body = http_request(
                srv_host,
                srv_port,
                "POST",
                "/login",
                body=payload,
                headers={"Content-Type": "application/json", "Accept": "application/json"},
            )
            detail(f"Login {cred}/{cred}", f"HTTP {status} -> {body}")
            assert status == 200, f"Expected 200 OK for {cred}, got {status}"
            assert "session_id=" in headers.get("set-cookie", "")

    step(2, 'Call resources.UserDirectory.add("a", "1", "user") and verify("a", "1")')
    directory = resources.UserDirectory()
    directory.add("a", "1", "user")
    verified_user = directory.verify("a", "1")
    detail(
        "Stored & verified weak account",
        f"user_id={verified_user.user_id!r}, role={verified_user.role!r}" if verified_user else None,
    )
    assert verified_user is not None

    confirmed("All seeded username==password accounts authenticated, and a 1-char password was accepted.")


def test_tc07_cleartext_cookie_missing_secure_flag(
    host: str | None = None,
    port: int | None = None,
    target_dir: str | None = None,
) -> None:
    """Test Case Seven (CWE-319, CWE-614): Session cookie is issued over plain HTTP without Secure flag."""
    with target_server(host, port, target_dir) as (srv_host, srv_port, _, _, _):
        base_url = f"http://{srv_host}:{srv_port}"
        banner(
            "Test Case Seven",
            "Session cookies are issued over cleartext HTTP without the Secure flag",
            "CWE-319, CWE-614",
            base_url,
        )

        step(1, f"Send POST {base_url}/login for user1 over plain HTTP")
        payload = json.dumps({"username": "user1", "password": "user1"})
        status, headers, body = http_request(
            srv_host,
            srv_port,
            "POST",
            "/login",
            body=payload,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        set_cookie = headers.get("set-cookie", "")

        step(2, "Inspect Set-Cookie attributes for the Secure flag")
        detail("HTTP Status", status)
        detail("Set-Cookie", set_cookie)
        detail("Contains 'Secure' flag", "Secure" in set_cookie)
        assert status == 200, f"Expected 200 OK, got {status} ({body})"
        assert "session_id=" in set_cookie
        assert "Secure" not in set_cookie

        confirmed("Session cookie was transmitted over cleartext HTTP without the Secure attribute.")


def test_tc08_cookie_parsing_dos_and_duplicate_ambiguity(
    host: str | None = None,
    port: int | None = None,
    target_dir: str | None = None,
) -> None:
    """Test Case Eight (CWE-436): Malformed sibling cookie causes auth DoS; duplicate cookie uses last."""
    with target_server(host, port, target_dir) as (srv_host, srv_port, _, _, _):
        base_url = f"http://{srv_host}:{srv_port}"
        banner(
            "Test Case Eight",
            "Malformed sibling cookies break valid sessions and duplicate session_id cookies resolve silently",
            "CWE-436",
            base_url,
        )

        step(1, "Sign in as user1 to obtain a valid session_id token")
        valid_token, _ = login_token(srv_host, srv_port, "user1", "user1")
        detail("Valid session_id", valid_token)

        step(2, "Send GET /session with a malformed sibling cookie before the valid session_id")
        malformed_cookie = f"broken[cookie=1; session_id={valid_token}"
        detail("Cookie Header Sent", malformed_cookie)
        status_dos, _, body_dos = http_request(
            srv_host,
            srv_port,
            "GET",
            "/session",
            headers={"Cookie": malformed_cookie, "Accept": "application/json"},
        )
        detail("Response", f"HTTP {status_dos} -> {body_dos}")
        assert status_dos == 401, f"Expected 401 Auth DoS, got {status_dos}"

        step(3, "Send GET /session with duplicate session_id cookies (valid first, bogus last)")
        dup_cookie = f"session_id={valid_token}; session_id=bogus_trailing_token"
        detail("Cookie Header Sent", dup_cookie)
        status_dup, _, body_dup = http_request(
            srv_host,
            srv_port,
            "GET",
            "/session",
            headers={"Cookie": dup_cookie, "Accept": "application/json"},
        )
        detail("Response", f"HTTP {status_dup} -> {body_dup}")
        assert status_dup == 401, f"Expected 401 when bogus token trails, got {status_dup}"

        step(4, "Send GET /session with reversed duplicate session_id cookies (bogus first, valid last)")
        rev_cookie = f"session_id=bogus_leading_token; session_id={valid_token}"
        detail("Cookie Header Sent", rev_cookie)
        status_rev, _, body_rev = http_request(
            srv_host,
            srv_port,
            "GET",
            "/session",
            headers={"Cookie": rev_cookie, "Accept": "application/json"},
        )
        detail("Response", f"HTTP {status_rev} -> {body_rev}")
        assert status_rev == 200, f"Expected 200 under last-wins behavior, got {status_rev}"

        confirmed(
            "Malformed sibling cookie caused CookieError (401 DoS), and duplicate session_id "
            "cookies silently resolved to the trailing value."
        )


def test_tc09_sequential_record_id_enumeration_oracle(
    host: str | None = None,
    port: int | None = None,
    target_dir: str | None = None,
) -> None:
    """Test Case Nine (CWE-639, CWE-200): 403 vs 404 on sequential IDs leaks valid record existence."""
    with target_server(host, port, target_dir) as (srv_host, srv_port, _, _, _):
        base_url = f"http://{srv_host}:{srv_port}"
        banner(
            "Test Case Nine",
            "Sequential record IDs and 403 versus 404 responses create an existence oracle",
            "CWE-639, CWE-200",
            base_url,
        )

        step(1, "Sign in as standard user user1 (owner of seeded records 1 and 2)")
        token, _ = login_token(srv_host, srv_port, "user1", "user1")
        detail("user1 session_id", token)
        auth_headers = {"Cookie": f"session_id={token}", "Accept": "application/json"}

        step(2, "Request another user's existing record via GET /records/3")
        status_other, _, body_other = http_request(
            srv_host, srv_port, "GET", "/records/3", headers=auth_headers
        )
        detail("GET /records/3", f"HTTP {status_other} -> {body_other}")
        assert status_other == 403, f"Expected 403 Forbidden, got {status_other}"

        step(3, "Request a non-existent record via GET /records/9999")
        status_missing, _, body_missing = http_request(
            srv_host, srv_port, "GET", "/records/9999", headers=auth_headers
        )
        detail("GET /records/9999", f"HTTP {status_missing} -> {body_missing}")
        assert status_missing == 404, f"Expected 404 Not Found, got {status_missing}"

        confirmed("Distinct 403 (exists, unauthorized) vs 404 (absent) responses expose valid record IDs.")


def test_tc10_toctou_deleted_user_creates_orphaned_record(
    host: str | None = None,
    port: int | None = None,
    target_dir: str | None = None,
    delay: float = 0.1,
) -> None:
    """Test Case Ten (CWE-362, CWE-613): User deleted mid-request still creates orphaned record."""
    payload = b'{"title":"ghost","body":"orphaned"}'

    with target_server(host, port, target_dir) as (srv_host, srv_port, _, _, _):
        base_url = f"http://{srv_host}:{srv_port}"
        banner(
            "Test Case Ten",
            "Mid-request user deletion allows a stale session snapshot to create an orphaned record",
            "CWE-362, CWE-613",
            base_url,
        )

        step(1, "Sign in as both user2 and admin")
        user2_token, _ = login_token(srv_host, srv_port, "user2", "user2")
        admin_token, _ = login_token(srv_host, srv_port, "admin", "admin")
        detail("user2 session_id", user2_token)
        detail("admin session_id", admin_token)

        with socket.create_connection((srv_host, srv_port), timeout=5) as sock:
            step(2, "Transmit POST /records headers only as user2 and pause before body")
            raw_headers = (
                f"POST /records HTTP/1.1\r\n"
                f"Host: {srv_host}:{srv_port}\r\n"
                f"Cookie: session_id={user2_token}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(payload)}\r\n"
                f"Connection: close\r\n"
                f"\r\n"
            ).encode("utf-8")
            sock.sendall(raw_headers)
            time.sleep(delay)
            detail("Socket state", f"Headers flushed; paused {int(delay * 1000)} ms with socket open")

            step(3, "Send DELETE /admin/users/user2 as admin while user2's request is in flight")
            del_status, _, del_body = http_request(
                srv_host,
                srv_port,
                "DELETE",
                "/admin/users/user2",
                headers={"Cookie": f"session_id={admin_token}", "Accept": "application/json"},
            )
            detail("DELETE /admin/users/user2", f"HTTP {del_status} -> {del_body}")
            assert del_status == 200, f"Expected 200 OK deleting user2, got {del_status} ({del_body})"

            step(4, f"Transmit remaining {len(payload)}-byte JSON body over user2's open socket")
            sock.sendall(payload)
            raw_response = recv_all(sock)
            status_line = raw_response.splitlines()[0] if raw_response else "<empty>"
            response_body = raw_response.split("\r\n\r\n", 1)[-1]
            detail("Raw HTTP Status", status_line)
            detail("Raw Response Body", response_body)
            assert "201 Created" in raw_response, f"Expected 201 Created, got {status_line}"

        step(5, "Verify via admin GET /records that the orphaned record persists for deleted user2")
        rec_status, _, rec_body = http_request(
            srv_host,
            srv_port,
            "GET",
            "/records",
            headers={"Cookie": f"session_id={admin_token}", "Accept": "application/json"},
        )
        records = json.loads(rec_body).get("records", [])
        orphaned = [
            rec for rec in records if rec.get("owner") == "user2" and rec.get("title") == "ghost"
        ]
        detail("GET /records (admin)", f"HTTP {rec_status}")
        detail("Orphaned record(s) found", orphaned)
        assert len(orphaned) == 1, f"Expected 1 orphaned record, found {orphaned}"

        confirmed("Deleted user2 bypassed revocation using a stale Session snapshot and created an orphaned record.")


# ==============================================================================
# STANDALONE CLI RUNNER
# ==============================================================================


ALL_TESTS: list[Tuple[str, Callable[..., None]]] = [
    ("TC01 (Logout & Redirect)", test_tc01_logout_invalidates_session_but_browser_redirect_is_broken),
    ("TC01 (Login Rate Limiting)", test_tc01_login_rate_limiting_enforced),
    ("TC02 (Cross-User Access)", test_tc02_cross_user_record_access_denied_and_logged),
    ("TC03 (Error Handling)", test_tc03_error_handling_depends_on_when_failure_occurs),
    ("TC04 (Session Expiration)", test_tc04_sessions_never_expire_and_tombstones_retained),
    ("TC05 (Login CSRF)", test_tc05_login_csrf_via_text_plain_content_type),
    ("TC06 (Weak Credentials)", test_tc06_hardcoded_weak_credentials_and_no_password_policy),
    ("TC07 (Cleartext Cookie)", test_tc07_cleartext_cookie_missing_secure_flag),
    ("TC08 (Cookie Ambiguity)", test_tc08_cookie_parsing_dos_and_duplicate_ambiguity),
    ("TC09 (Record ID Oracle)", test_tc09_sequential_record_id_enumeration_oracle),
    ("TC10 (TOCTOU User Deletion)", test_tc10_toctou_deleted_user_creates_orphaned_record),
]


def parse_cli_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="CS456 MGP2 Full Audit Suite (Test Cases One through Ten + Login Rate Limiting)"
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Optional running server host (default: auto-start isolated ephemeral local Team ZAP server per test)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Optional running server port when --host is specified (default: 8000)",
    )
    parser.add_argument(
        "--target-dir",
        default=None,
        help="Optional path to Team ZAP's MGP2 repo (default: auto-discovered in sibling directory)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_cli_args()
    results: list[Tuple[str, str, str]] = []

    for label, fn in ALL_TESTS:
        try:
            fn(host=args.host, port=args.port, target_dir=args.target_dir)
            results.append((label, "PASSED", ""))
        except AssertionError as exc:
            results.append((label, "FAILED", str(exc)))
        except Exception as exc:
            results.append((label, "ERROR", f"{type(exc).__name__}: {exc}"))

    print(f"\n{DIVIDER}")
    print("FULL AUDIT SUMMARY (TC01 - TC10 + Login Rate Limiting)")
    print(DIVIDER)
    passed = 0
    failed = 0
    for label, status, msg in results:
        if status == "PASSED":
            passed += 1
            print(f"  [{status}] {label}")
        else:
            failed += 1
            print(f"  [{status}] {label} -> {msg}")
    print(DIVIDER)
    print(f"Total: {len(results)} | Passed: {passed} | Failed/Error: {failed}")
    print(DIVIDER)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
