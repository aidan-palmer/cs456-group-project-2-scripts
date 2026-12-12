#!/usr/bin/env python3
"""Test Case One (CWE-1068): Logout invalidates the session, but browser redirect is broken.

Verifies that:
  1. A seeded standard user can authenticate and read GET /session.
  2. After POST /logout, replaying the ended session cookie to GET /session with
     Accept: application/json returns 401 Unauthorized (server-side invalidation holds).
  3. Sending the same ended session cookie without Accept: application/json receives
     303 See Other -> Location: /login, and following GET /login returns 404 Not Found.

Run standalone or with pytest from a machine where this audit repo and Team ZAP's
repo are cloned in the same parent directory:
    python3 scripts/test_tc01_logout_redirect.py
    pytest -v -s scripts/test_tc01_logout_redirect.py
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



def test_tc01_logout_invalidates_session_but_browser_redirect_is_broken(
    host: str | None = None,
    port: int | None = None,
    target_dir: str | None = None,
) -> None:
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
        detail("GET /session (after logout, Accept: application/json)", f"HTTP {status_after_json} -> {body_after_json}")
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
        detail("GET /session (browser Accept: text/html)", f"HTTP {status_redirect} | Location: {location!r} | Body: {body_redirect!r}")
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


def main() -> int:
    args = parse_cli_args("Test Case One: Logout session invalidation and broken browser redirect")
    test_tc01_logout_invalidates_session_but_browser_redirect_is_broken(
        host=args.host, port=args.port, target_dir=args.target_dir
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
