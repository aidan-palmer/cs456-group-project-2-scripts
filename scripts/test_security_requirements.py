import pytest
import requests

BASE_URL = "http://localhost:8000"
JSON_HEADERS = {"Accept": "application/json"}

# --- Helper functions to simplify testing ---
def get_login_response(username, password):
    url = f"{BASE_URL}/login"
    data = {"username": username, "password": password}
    return requests.post(url, json=data)

# --- Test Cases ---

def test_requirement_1_session_invalidation():
    """
    Requirement: 0% of ended sessions' associated tokens will be accepted by the server.
    Verification: Log in, log out, and attempt to access a protected route with the old session.
    """
    # 1. Login as user1
    login_res = get_login_response("user1", "user1")
    assert login_res.status_code == 200, "Failed to log in initially"

    original_cookies = login_res.cookies
    session_url = f"{BASE_URL}/session"
    before = requests.get(session_url, cookies=original_cookies, headers=JSON_HEADERS)
    assert before.status_code == 200
    assert before.json()["user_id"] == "user1"

    logout = requests.post(f"{BASE_URL}/logout", cookies=original_cookies, headers=JSON_HEADERS)
    assert logout.status_code == 200

    # Send the original cookie again, even though logout told the client to clear it.
    after = requests.get(session_url, cookies=original_cookies, headers=JSON_HEADERS)
    assert after.status_code == 401


def test_requirement_2_malformed_input_handling():
    """
    Requirement: 0% of user input can cause the program to outright crash (500 error).
    Verification: Send malformed JSON or invalid data to the login endpoint.
    """
    # Send completely broken JSON (missing quotes, etc.)
    bad_json = "Not a JSON string"
    response = requests.post(f"{BASE_URL}/login", data=bad_json)

    # The requirement says it should be caught by try/except and result in a 400 or handled error, NOT a 500.
    assert response.status_code != 500, "System crashed (500) on malformed input"

    # Test with valid JSON but missing required fields (e.g., no password)
    incomplete_data = {"username": "user1"} # Missing 'password' key
    response_incomplete = requests.post(f"{BASE_URL}/login", json=incomplete_data)
    assert response_incomplete.status_code != 500, "System crashed (500) on missing field"


def test_requirement_3_general_loop_protection():
    """
    Requirement: No tampering with URLs or tags can result in a full application crash.
    Verification: Attempt to access non-existent routes and malformed paths.
    """
    # 1. Request a route that doesn't exist (e.g., /nonexistent_page)
    response = requests.get(f"{BASE_URL}/this_route_does_not_exist")
    # Per Citation 3, this should be caught by handle_one_request() and return 404 or a handled error.
    assert response.status_code != 500, "System crashed (500) on invalid route access"

    # 2. Request a malformed URL path
    response = requests.get(f"{BASE_URL}/../secret_file") # Attempting directory traversal or malformed paths
    assert response.status_code != 500, "System crashed (500) on malformed URL path"


def test_requirement_4_access_control_idor():
    """
    Requirement: 100% of unauthorized cross-user requests are blocked with HTTP 403.
    Verification: Log in as User A and attempt to access a resource belonging to User B.
    """
    login_res = get_login_response("user1", "user1")
    assert login_res.status_code == 200

    # MGP2's seeded record 3 belongs to user2.
    response = requests.get(f"{BASE_URL}/records/3", cookies=login_res.cookies, headers=JSON_HEADERS)
    assert response.status_code == 403, f"Expected 403 for cross-user access, but got {response.status_code}"
