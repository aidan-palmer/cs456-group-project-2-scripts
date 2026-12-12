#!/usr/bin/env python3
"""Additional Finding (CWE-307): Login throttling was absent in the tested sequence.

Updated verbose version of the login rate-limiting regression test. Sends 15
consecutive invalid POST /login attempts for user1 and asserts that the server
enforces throttling (HTTP 429 Too Many Requests).

Expected outcome against Team ZAP's final commit:
  FAILS — all 15 attempts return HTTP 401 Unauthorized because no login rate
  limiter or lockout policy is implemented in _handle_login().

Run standalone or with pytest from a machine where this audit repo and Team ZAP's
repo are cloned in the same parent directory:
    python3 scripts/test_tc01_login_rate_limiting.py
    pytest -v -s scripts/test_tc01_login_rate_limiting.py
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



MAX_ALLOWED_ATTEMPTS = 15


def test_login_rate_limiting_enforced(
    host: str | None = None,
    port: int | None = None,
    target_dir: str | None = None,
) -> None:
    """Sends repeated invalid login attempts and checks whether HTTP 429 is enforced."""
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


def main() -> int:
    args = parse_cli_args("Additional Finding: Login rate-limiting regression test (15-attempt threshold)")
    try:
        test_login_rate_limiting_enforced(
            host=args.host, port=args.port, target_dir=args.target_dir
        )
    except AssertionError as exc:
        print(f"AssertionError: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
