# CS456 Mini Group Project 2 (Part 2) — Security Audit & PoC Scripts

**Auditing Team:** Team Planet Express (Aidan Palmer, Reese Edens, Evan Zamore, Ethan Sheffield)  
**Target Application:** Team ZAP — [`https://github.com/pinecakes/MGP2`](https://github.com/pinecakes/MGP2) (`app.py`, `sessions.py`, `resources.py`, `auth.py`, `protected.py`)  
**License:** See [`LICENSE`](LICENSE)

This repository contains the automated requirements-verification script, standalone Proof-of-Concept (PoC) scripts for Test Cases One through Ten (plus the login rate-limiting regression check), the combined full-audit suite, and captured execution evidence supporting our **Security Assessment & Audit Report**.

---

## Repository Structure

```text
cs456-group-project-2-scripts/
├── LICENSE
├── README.md
├── requirements.txt
├── .gitignore
├── evidence/
|   ├── test_security_requirements.txt              # Captured output: Requirements Compliance
│   ├── test_tc_all_full_audit.txt                  # Combined audit output
│   ├── test_tc01_logout_redirect.txt               # Captured output: Test Case One
│   ├── test_tc01_login_rate_limiting.txt           # Captured output: Additional Finding (Login Throttling)
│   ├── test_tc02_cross_user_access.txt             # Captured output: Test Case Two
│   ├── test_tc03_error_handling.txt                # Captured output: Test Case Three
│   ├── test_tc04_session_expiration_output.txt     # Captured output: Test Case Four
│   ├── test_tc05_login_csrf_output.txt             # Captured output: Test Case Five
│   ├── test_tc06_weak_credentials_output.txt       # Captured output: Test Case Six
│   ├── test_tc07_cleartext_cookie_output.txt       # Captured output: Test Case Seven
│   ├── test_tc08_cookie_ambiguity_output.txt       # Captured output: Test Case Eight
│   ├── test_tc09_record_id_oracle_output.txt       # Captured output: Test Case Nine
│   └── test_tc10_toctou_user_deletion_output.txt   # Captured output: Test Case Ten
└── scripts/
    ├── test_security_requirements.py               # Requirements Compliance Matrix checks (Reqs 1–4)
    ├── test_tc_all_full_audit.py                   # Combined suite: Test Cases One–Ten + Login Rate Limiting
    ├── test_tc01_logout_redirect.py                # Standalone PoC: Test Case One (CWE-1068 / CWE-613)
    ├── test_tc01_login_rate_limiting.py            # Standalone PoC: Additional Finding — Login Throttling (CWE-307)
    ├── test_tc02_cross_user_access.py              # Standalone PoC: Test Case Two (IDOR / Ownership Defense)
    ├── test_tc03_error_handling.py                 # Standalone PoC: Test Case Three (CWE-755, CWE-392)
    ├── test_tc04_session_expiration.py             # Standalone PoC: Test Case Four (CWE-613)
    ├── test_tc05_login_csrf.py                     # Standalone PoC: Test Case Five (CWE-352)
    ├── test_tc06_weak_credentials.py               # Standalone PoC: Test Case Six (CWE-798, CWE-521)
    ├── test_tc07_cleartext_cookie.py               # Standalone PoC: Test Case Seven (CWE-319, CWE-614)
    ├── test_tc08_cookie_ambiguity.py               # Standalone PoC: Test Case Eight (CWE-436)
    ├── test_tc09_record_id_oracle.py               # Standalone PoC: Test Case Nine (CWE-639, CWE-200)
    └── test_tc10_toctou_user_deletion.py           # Standalone PoC: Test Case Ten (CWE-362, CWE-613)
```

---

## Prerequisites & Directory Layout

Clone both this audit repository and Team ZAP's target repository ([`https://github.com/pinecakes/MGP2`](https://github.com/pinecakes/MGP2)) into the **same parent directory** so the scripts automatically locate Team ZAP's modules without copying their source files into this repo:

```bash
git clone https://github.com/pinecakes/MGP2.git
git clone https://github.com/aidan-palmer/cs456-group-project-2-scripts.git
```

```text
parent-dir/
├── cs456-group-project-2-scripts/
└── MGP2/
    ├── app.py
    ├── sessions.py
    └── resources.py
```

Install Python dependencies (`pytest` and `requests`) if you want to run `scripts/test_security_requirements.py` or invoke the suite via `pytest`:

```bash
cd cs456-group-project-2-scripts
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

*(Note: `scripts/test_tc_all_full_audit.py` and all eleven `scripts/test_tc01_*.py`–`scripts/test_tc10_*.py` scripts use only the Python standard library and can be executed directly with `python3` without installing `requirements.txt`.)*

---

## 1. Running the Full Audit Suite (Test Cases One–Ten + Login Rate Limiting)

`scripts/test_tc_all_full_audit.py` runs all 11 audit checks in one execution. Each test automatically discovers Team ZAP's sibling `MGP2` directory, starts an isolated ephemeral `SessionHTTPServer` on `127.0.0.1:0`, prints step-by-step HTTP requests and verdicts, and shuts down cleanly—no `PYTHONPATH` export or manual server restart is required.

```bash
# Run via pytest with verbose terminal output
pytest -v -s scripts/test_tc_all_full_audit.py

# Or run directly with Python (zero pip dependencies required)
python3 scripts/test_tc_all_full_audit.py
```

* **Expected result against Team ZAP's final commit:** **10 PASSED, 1 FAILED.**
  * The 10 passing tests confirm the documented defenses and reproduced vulnerabilities across Test Cases One–Ten.
  * `test_tc01_login_rate_limiting_enforced` **FAILS** as expected because Team ZAP returns `401` for all 15 invalid login attempts instead of enforcing `429 Too Many Requests` (`CWE-307`).

---

## 2. Running Individual Standalone Test Cases

Each test case can be executed independently with either `python3` or `pytest -v -s`:

```bash
python3 scripts/test_tc01_logout_redirect.py
python3 scripts/test_tc01_login_rate_limiting.py
python3 scripts/test_tc02_cross_user_access.py
python3 scripts/test_tc03_error_handling.py
python3 scripts/test_tc04_session_expiration.py
python3 scripts/test_tc05_login_csrf.py
python3 scripts/test_tc06_weak_credentials.py
python3 scripts/test_tc07_cleartext_cookie.py
python3 scripts/test_tc08_cookie_ambiguity.py
python3 scripts/test_tc09_record_id_oracle.py
python3 scripts/test_tc10_toctou_user_deletion.py
```

### Optional CLI Flags & Environment Overrides

* **Target an already-running or remote server** (e.g., for Burp Suite inspection or cross-VM testing):
  ```bash
  python3 scripts/test_tc05_login_csrf.py --host 127.0.0.1 --port 8000
  python3 scripts/test_tc10_toctou_user_deletion.py --host 192.168.10.98 --port 8000
  ```
  *(Note: When targeting an external server with `--host`, restart `python3 app.py` between runs of `test_tc10` because it deletes `user2` from in-memory state. Also note that `test_tc02` log assertions and `test_tc03` fault-injection checks run against an in-process fixture.)*
* **Specify a non-sibling Team ZAP repo path:**
  ```bash
  python3 scripts/test_tc04_session_expiration.py --target-dir /path/to/MGP2
  # or
  MGP2_TARGET_DIR=/path/to/MGP2 pytest -v -s scripts/test_tc_all_full_audit.py
  ```

---

## 3. Running the Requirements Compliance Matrix Script

`scripts/test_security_requirements.py` targets a live Team ZAP server listening on `http://localhost:8000`.

**Terminal 1 — Start Team ZAP's server:**
```bash
cd ../MGP2
python3 app.py
```

**Terminal 2 — Run the requirements compliance tests:**
```bash
cd cs456-group-project-2-scripts
pytest -v scripts/test_security_requirements.py
```

* **Expected result:** All 4 tests **PASS** (confirming session invalidation on JSON `/session`, non-`500` responses on malformed login/routes, and `403` on cross-user `GET /records/3`).

---

## Script-to-Report Mapping

| Script | Captured Evidence | Report Section / Test Case | CWE | Expected Outcome vs. Target |
| :--- | :--- | :--- | :--- | :--- |
| `scripts/test_security_requirements.py` | `evidence/test_security_requirements.txt` | Requirements Compliance Matrix (Reqs 1–4) | — | **PASS** (4/4 defensive checks pass) |
| `scripts/test_tc_all_full_audit.py` | `evidence/test_tc_all_full_audit.txt` | Combined Suite: Test Cases One–Ten + Login Rate Limiting | Multiple | **10 PASS / 1 FAIL** (rate limit fails as expected) |
| `scripts/test_tc01_logout_redirect.py` | `evidence/test_tc01_logout_redirect.txt` | Test Case One: Logout invalidates session, broken `/login` redirect | CWE-1068, CWE-613 | **PASS** (defense holds; `303 -> 404` reproduced) |
| `scripts/test_tc01_login_rate_limiting.py` | `evidence/test_tc01_login_rate_limiting.txt` | Additional Finding: Login throttling absent (15 attempts) | CWE-307 | **FAIL** (no `429` within 15 attempts) |
| `scripts/test_tc02_cross_user_access.py` | `evidence/test_tc02_cross_user_access.txt` | Test Case Two: Cross-user record access denied & logged (60 reqs) | CWE-639 / CWE-284 | **PASS** (60/60 `403` + logged; defense holds) |
| `scripts/test_tc03_error_handling.py` | `evidence/test_tc03_error_handling.txt` | Test Case Three: Error handling before vs. after HTTP parsing | CWE-755, CWE-392 | **PASS** (post-parse `500`; pre-parse 0 bytes) |
| `scripts/test_tc04_session_expiration.py` | `evidence/test_tc04_session_expiration_output.txt` | Test Case Four: Sessions never expire / tombstones retained | CWE-613 | **PASS** (gap reproduced) |
| `scripts/test_tc05_login_csrf.py` | `evidence/test_tc05_login_csrf_output.txt` | Test Case Five: Cross-origin `text/plain` Login CSRF | CWE-352 | **PASS** (gap reproduced) |
| `scripts/test_tc06_weak_credentials.py` | `evidence/test_tc06_weak_credentials_output.txt` | Test Case Six: Hardcoded weak credentials & no password policy | CWE-798, CWE-521 | **PASS** (gap reproduced) |
| `scripts/test_tc07_cleartext_cookie.py` | `evidence/test_tc07_cleartext_cookie_output.txt` | Test Case Seven: Cleartext HTTP cookie without `Secure` | CWE-319, CWE-614 | **PASS** (gap reproduced) |
| `scripts/test_tc08_cookie_ambiguity.py` | `evidence/test_tc08_cookie_ambiguity_output.txt` | Test Case Eight: Cookie parsing DoS & duplicate `session_id` | CWE-436 | **PASS** (gap reproduced) |
| `scripts/test_tc09_record_id_oracle.py` | `evidence/test_tc09_record_id_oracle_output.txt` | Test Case Nine: Sequential record ID `403`/`404` oracle | CWE-639, CWE-200 | **PASS** (gap reproduced) |
| `scripts/test_tc10_toctou_user_deletion.py` | `evidence/test_tc10_toctou_user_deletion_output.txt` | Test Case Ten: Mid-request user deletion TOCTOU race | CWE-362, CWE-613 | **PASS** (gap reproduced) |
