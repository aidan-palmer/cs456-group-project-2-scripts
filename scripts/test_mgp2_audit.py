import socket
import time

import requests

import resources
import sessions

BASE_URL = "http://localhost:8000"
HOST = "127.0.0.1"
PORT = 8000


def login(username: str, password: str, headers: dict | None = None) -> requests.Session:
    s = requests.Session()
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    r = s.post(
        f"{BASE_URL}/login",
        data=f'{{"username":"{username}","password":"{password}"}}',
        headers=req_headers,
    )
    assert r.status_code == 200, f"Login failed: {r.status_code} {r.text}"
    return s


# ==============================================================================
# AUTHENTICATION, SESSION, AND ACCESS-CONTROL GAP PROOFS OF CONCEPT
# ==============================================================================


def test_gap01_repeated_auth_failures_no_rate_limit():
    """Gap 1 (CWE-307): 25 rapid failed logins trigger no 429 lockout; attempt 26 succeeds."""
    for i in range(25):
        r = requests.post(
            f"{BASE_URL}/login",
            json={"username": "admin", "password": f"wrong_{i}"},
        )
        assert r.status_code == 401

    valid = requests.post(
        f"{BASE_URL}/login",
        json={"username": "admin", "password": "admin"},
    )
    assert valid.status_code == 200


def test_gap02_sessions_never_expire_and_tombstones_retained():
    """Gap 2 (CWE-613): No idle/absolute TTL, missing Max-Age, and invalidated tombstones retained."""
    r = requests.post(f"{BASE_URL}/login", json={"username": "user1", "password": "user1"})
    set_cookie = r.headers.get("Set-Cookie", "")
    assert "Max-Age=" not in set_cookie
    assert "Expires=" not in set_cookie

    assert sessions.SESSION_TIME_EXPIRY_ENABLED is False
    store = sessions.SessionStore()
    sess = store.create_session(user_id="user1", role="user")

    # Backdate creation and last activity by 30 days
    store._sessions[sess.session_id].created_at -= 30 * 86400
    store._sessions[sess.session_id].last_seen_at -= 30 * 86400

    assert store.validate(sess.session_id) is not None
    assert store.prune_expired() == 0

    # Invalidated sessions remain in memory forever
    assert store.invalidate(sess.session_id) is True
    assert len(store) == 1


def test_gap03_browser_redirect_to_nonexistent_login_page():
    """Gap 3: Unauthenticated GET /session without Accept: application/json redirects to 404."""
    r = requests.get(f"{BASE_URL}/session", allow_redirects=False)
    assert r.status_code == 303
    assert r.headers.get("Location") == "/login"

    followed = requests.get(f"{BASE_URL}/login")
    assert followed.status_code == 404


def test_gap04_login_csrf_via_text_plain_content_type():
    """Gap 4 (CWE-352): POST /login accepts Content-Type: text/plain without CORS preflight."""
    s = requests.Session()
    r = s.post(
        f"{BASE_URL}/login",
        data='{"username":"user1","password":"user1"}',
        headers={"Content-Type": "text/plain", "Origin": "https://attacker.example"},
    )
    assert r.status_code == 200
    assert "session_id" in s.cookies


def test_gap05_hardcoded_weak_credentials_and_no_password_policy():
    """Gap 5 (CWE-798, CWE-521): Default username==password accounts and no strength checks."""
    for cred in ("user1", "user2", "admin"):
        r = requests.post(f"{BASE_URL}/login", json={"username": cred, "password": cred})
        assert r.status_code == 200

    directory = resources.UserDirectory()
    directory.add("a", "1", "user")
    assert directory.verify("a", "1") is not None


def test_gap06_cleartext_cookie_missing_secure_flag():
    """Gap 6 (CWE-319, CWE-614): Session cookie is issued over plain HTTP without Secure flag."""
    r = requests.post(f"{BASE_URL}/login", json={"username": "user1", "password": "user1"})
    set_cookie = r.headers.get("Set-Cookie", "")
    assert "session_id=" in set_cookie
    assert "Secure" not in set_cookie


def test_gap07_cookie_parsing_dos_and_duplicate_ambiguity():
    """Gap 7 (CWE-436): Malformed sibling cookie causes auth DoS; duplicate cookie uses last."""
    s1 = login("user1", "user1")
    valid_token = s1.cookies.get("session_id")

    # Malformed sibling cookie causes SimpleCookie.load() CookieError -> 401
    r_dos = requests.get(
        f"{BASE_URL}/session",
        headers={
            "Cookie": f"broken[cookie=1; session_id={valid_token}",
            "Accept": "application/json",
        },
    )
    assert r_dos.status_code == 401

    # Duplicate session_id cookies silently resolve to the last occurrence
    r_dup = requests.get(
        f"{BASE_URL}/session",
        headers={
            "Cookie": f"session_id={valid_token}; session_id=bogus_trailing_token",
            "Accept": "application/json",
        },
    )
    assert r_dup.status_code == 401


def test_gap08_sequential_record_id_enumeration_oracle():
    """Gap 8 (CWE-639, CWE-200): 403 vs 404 on sequential IDs leaks valid record existence."""
    s1 = login("user1", "user1")
    exists_other_user = s1.get(f"{BASE_URL}/records/3", headers={"Accept": "application/json"})
    does_not_exist = s1.get(f"{BASE_URL}/records/9999", headers={"Accept": "application/json"})

    assert exists_other_user.status_code == 403
    assert does_not_exist.status_code == 404


def test_gap09_toctou_deleted_user_creates_orphaned_record():
    """Gap 9 (CWE-362, CWE-613): User deleted mid-request still creates orphaned record."""
    s_user2 = login("user2", "user2")
    s_admin = login("admin", "admin")
    token = s_user2.cookies.get("session_id")
    payload = b'{"title":"ghost","body":"orphaned"}'

    with socket.create_connection((HOST, PORT), timeout=5) as sock:
        headers = (
            f"POST /records HTTP/1.1\r\n"
            f"Host: localhost:8000\r\n"
            f"Cookie: session_id={token}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n\r\n"
        ).encode("utf-8")
        sock.sendall(headers)
        time.sleep(0.1)

        # Admin deletes user2 while request body is in flight
        del_resp = s_admin.delete(f"{BASE_URL}/admin/users/user2")
        assert del_resp.status_code == 200

        # Complete body transmission; stale session snapshot still writes record
        sock.sendall(payload)
        raw_response = sock.recv(4096).decode("utf-8", errors="replace")

    assert "201 Created" in raw_response