#!/usr/bin/env python3
"""Test Case Two: Cross-user record access was denied and logged.

Verifies that:
  1. Both seeded standard users (user1 and user2) can read their own records.
  2. Single cross-user ownership check returns 403 Forbidden.
  3. Supplemental 60-request matrix (reads, updates, deletes in both directions)
     returns 403 on all 60 requests, logs an ownership-violation entry for every
     denial (when running in-process), measures in-process denial latency, and
     leaves both owners' records completely intact.

Run standalone or with pytest from a machine where this audit repo and Team ZAP's
repo are cloned in the same parent directory:
    python3 scripts/test_tc02_cross_user_access.py
    pytest -v -s scripts/test_tc02_cross_user_access.py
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



def test_tc02_cross_user_record_access_denied_and_logged(
    host: str | None = None,
    port: int | None = None,
    target_dir: str | None = None,
) -> None:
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


def main() -> int:
    args = parse_cli_args("Test Case Two: Cross-user access control denial and logging verification")
    test_tc02_cross_user_record_access_denied_and_logged(
        host=args.host, port=args.port, target_dir=args.target_dir
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
