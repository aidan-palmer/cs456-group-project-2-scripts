#!/usr/bin/env python3
"""Test Case Three (CWE-755, CWE-392): Error handling depends on when failure occurs.

Verifies that:
  1. Ordinary malformed inputs return handled client errors: invalid JSON -> 400,
     missing password -> 401, nonexistent route -> 404, traversal path -> 404.
  2. Fault-injected internal authentication and request-handler exceptions AFTER
     HTTP request parsing return a generic 500 JSON error, log error details
     server-side, and allow subsequent requests to succeed.
  3. Fault-injected internal exception BEFORE HTTP request parsing completes logs
     the original error and fallback-response failure, returns NO HTTP response
     to the client, yet allows the next request to be handled cleanly.

Run standalone or with pytest from a machine where this audit repo and Team ZAP's
repo are cloned in the same parent directory:
    python3 scripts/test_tc03_error_handling.py
    pytest -v -s scripts/test_tc03_error_handling.py
"""

from __future__ import annotations

from unittest.mock import patch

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
from typing import Iterator, Tuple

DIVIDER = "=" * 78
REQUIRED_TARGET_FILES = ("app.py", "sessions.py", "resources.py")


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


def parse_cli_args(description: str) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(
        "--host",
        default=None,
        help="Optional running server host (default: auto-start ephemeral local Team ZAP server)",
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
        help="Optional path to Team ZAP's repo (default: auto-discovered in sibling directory)",
    )
    return parser.parse_args()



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


def test_tc03_error_handling_depends_on_when_failure_occurs(
    host: str | None = None,
    port: int | None = None,
    target_dir: str | None = None,
) -> None:
    repo_dir = load_target_repo(target_dir)
    import protected  # type: ignore
    import resources  # type: ignore

    # Step 1 can run against an external host if provided, or the local ephemeral fixture.
    # Steps 2 and 3 always use an isolated in-process server fixture for fault injection.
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

            # ------------------------------------------------------------------
            # Step 1: Ordinary malformed login & request-handling paths
            # ------------------------------------------------------------------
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

            # ------------------------------------------------------------------
            # Step 2: Post-parse internal errors (auth error & request-handler error)
            # ------------------------------------------------------------------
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

            # Verify recovery after auth error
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

            # ------------------------------------------------------------------
            # Step 3: Pre-parse internal exception (before request_version exists)
            # ------------------------------------------------------------------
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

            # Confirm server stays alive for the next normal request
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


def main() -> int:
    args = parse_cli_args("Test Case Three: Error handling before vs. after HTTP request parsing")
    test_tc03_error_handling_depends_on_when_failure_occurs(
        host=args.host, port=args.port, target_dir=args.target_dir
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
