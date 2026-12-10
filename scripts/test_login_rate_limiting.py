import pytest
import requests

BASE_URL = "http://localhost:8000"
MAX_ALLOWED_ATTEMPTS = 15


def test_login_rate_limiting_enforced():
    """
    Sends repeated invalid login attempts with dummy passwords and checks
    whether the server enforces throttling (HTTP 429) or lockout.
    """
    statuses = []
    for i in range(MAX_ALLOWED_ATTEMPTS):
        res = requests.post(
            f"{BASE_URL}/login",
            json={"username": "user1", "password": f"invalid_attempt_{i}"},
        )
        statuses.append(res.status_code)
        if res.status_code == 429:
            break

    assert 429 in statuses, (
        f"Expected HTTP 429 (Too Many Requests) within {MAX_ALLOWED_ATTEMPTS} "
        f"failed login attempts, but got only: {set(statuses)}"
    )
