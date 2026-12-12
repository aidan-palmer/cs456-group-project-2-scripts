# CS456 Mini Group Project 2 (Part 2) — Security Audit & PoC Scripts

**Auditing Team:** Team Planet Express (Aidan Palmer, Reese Edens, Evan Zamore, Ethan Sheffield)

**Target Application:** Team ZAP — [`https://github.com/pinecakes/MGP2`](https://github.com/pinecakes/MGP2) (`app.py`, `sessions.py`, `resources.py`, `auth.py`, `protected.py`)

**License:** See [`LICENSE`](LICENSE)

This repository contains the automated requirements-verification scripts, standalone Proof-of-Concept (PoC) scripts, combined audit suite, and captured execution evidence supporting our **Security Assessment & Audit Report**.

## Repository Structure

```text
cs456-group-project-2-scripts/
├── LICENSE
├── README.md
├── requirements.txt
├── .gitignore
├── evidence/
│   └── test_mgp2_audit_output.txt            # Captured verbose pytest output for Test Cases 4–10
└── scripts/
    ├── test_security_requirements.py         # Requirements Compliance Matrix checks (Reqs 1–4)
    ├── test_login_rate_limiting.py           # Login throttling check (Additional Finding / CWE-307)
    ├── test_mgp2_tc04-tc10_full_audit.py     # Combined pytest suite for Test Cases Four–Ten
    ├── test_tc04_session_expiration.py       # Standalone PoC: Test Case Four (CWE-613)
    ├── test_tc05_login_csrf.py               # Standalone PoC: Test Case Five (CWE-352)
    ├── test_tc06_weak_credentials.py         # Standalone PoC: Test Case Six (CWE-798, CWE-521)
    ├── test_tc07_cleartext_cookie.py         # Standalone PoC: Test Case Seven (CWE-319, CWE-614)
    ├── test_tc08_cookie_ambiguity.py         # Standalone PoC: Test Case Eight (CWE-436)
    ├── test_tc09_record_id_oracle.py         # Standalone PoC: Test Case Nine (CWE-639, CWE-200)
    └── test_tc10_toctou_user_deletion.py     # Standalone PoC: Test Case Ten (CWE-362, CWE-613)
```

## Prerequisites & Directory Layout

Clone both this audit repository and Team ZAP's target repository ([`https://github.com/pinecakes/MGP2`](https://github.com/pinecakes/MGP2)) into the **same parent directory** so the scripts can locate Team ZAP's modules without copying their source files into this repo:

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

Install Python dependencies for the `pytest` / `requests` scripts (`test_security_requirements.py`, `test_login_rate_limiting.py`, and `test_mgp2_tc04-tc10_full_audit.py`):

```bash
cd cs456-group-project-2-scripts
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

*(Note: The seven standalone scripts `scripts/test_tc04_*.py` through `scripts/test_tc10_*.py` use only the Python standard library and can be run directly with `python3` without installing `requirements.txt`.)*

## 1. Running the Requirements Compliance & Rate-Limiting Scripts

`scripts/test_security_requirements.py` and `scripts/test_login_rate_limiting.py` target a live Team ZAP server listening on `http://localhost:8000`.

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

**Terminal 2 — Run the login rate-limiting test:**

```bash
pytest -v scripts/test_login_rate_limiting.py
```

* **Expected result:** **FAILS** against Team ZAP's implementation. The test sends 15 invalid login attempts for `user1` and asserts that `429 Too Many Requests` is returned; Team ZAP returns `401` for all 15 attempts, demonstrating the absence of login throttling (`CWE-307`).

## 2. Running the Combined Audit Suite (Test Cases Four–Ten)

`scripts/test_mgp2_tc04-tc10_full_audit.py` runs all seven gap PoCs in a single verbose `pytest` run against a live Team ZAP server (`http://127.0.0.1:8000` by default). Because Test Cases Four and Six inspect `sessions.py` and `resources.py` directly, pass Team ZAP's repository path via `PYTHONPATH`:

```bash
# With python3 app.py running in another terminal:
PYTHONPATH=../MGP2 pytest -v -s scripts/test_mgp2_tc04-tc10_full_audit.py
```

* **Expected result:** All 7 tests **PASS**, confirming each documented vulnerability or design gap reproduced.
* **Important:** Restart `python3 app.py` between full runs because `test_tc10` deletes the seeded `user2` account from in-memory state.
* **Remote / VM targeting:** Override the target host/port with `MGP2_HOST` and `MGP2_PORT` (e.g., `MGP2_HOST=192.168.10.98 PYTHONPATH=../MGP2 pytest -v -s scripts/test_mgp2_tc04-tc10_full_audit.py`).

A complete captured run of this suite is saved in [`evidence/test_mgp2_audit_output.txt`](evidence/test_mgp2_audit_output.txt).

## 3. Running the Standalone Gap PoCs (Test Cases Four–Ten)

Each standalone script (`scripts/test_tc04_*.py` through `scripts/test_tc10_*.py`) automatically discovers Team ZAP's sibling `MGP2` repository, launches a fresh ephemeral `SessionHTTPServer` on `127.0.0.1:0`, prints step-by-step HTTP requests and verdicts, and shuts down cleanly—no `PYTHONPATH` export or manual server restart required.

### Run an Individual Test Case with `python3`

```bash
python3 scripts/test_tc04_session_expiration.py
python3 scripts/test_tc05_login_csrf.py
python3 scripts/test_tc06_weak_credentials.py
python3 scripts/test_tc07_cleartext_cookie.py
python3 scripts/test_tc08_cookie_ambiguity.py
python3 scripts/test_tc09_record_id_oracle.py
python3 scripts/test_tc10_toctou_user_deletion.py
```

### Run All Seven Standalone Scripts via `pytest`

```bash
pytest -v -s scripts/test_tc*.py
```

### Optional CLI Flags & Environment Overrides

* **Target an already-running or remote server** (e.g., for Burp Suite inspection or cross-VM testing):

  ```bash
  python3 scripts/test_tc05_login_csrf.py --host 127.0.0.1 --port 8000
  python3 scripts/test_tc10_toctou_user_deletion.py --host 192.168.10.98 --port 8000
  ```

  *(Restart `python3 app.py` between runs of `test_tc10` when using `--host`.)*

* **Specify a non-sibling Team ZAP repo path:**

  ```bash
  python3 scripts/test_tc04_session_expiration.py --target-dir /path/to/MGP2
  # or
  MGP2_TARGET_DIR=/path/to/MGP2 pytest -v -s scripts/test_tc*.py
  ```

## Script-to-Report Mapping

| Artifact | Report Section / Test Case | CWE | Expected Outcome Against Target |
| :--- | :--- | :--- | :--- |
| `scripts/test_security_requirements.py` | Requirements Compliance Matrix (Reqs 1–4) | — | **PASS** (4/4 defensive checks pass) |
| `scripts/test_login_rate_limiting.py` | Additional Finding: Login Throttling | CWE-307 | **FAIL** (no `429` within 15 attempts) |
| `scripts/test_mgp2_tc04-tc10_full_audit.py` | Combined Suite: Test Cases Four–Ten | Multiple | **PASS** (7/7 gaps reproduced) |
| `scripts/test_tc04_session_expiration.py` | Test Case Four: Sessions never expire / tombstones retained | CWE-613 | **PASS** (gap reproduced) |
| `scripts/test_tc05_login_csrf.py` | Test Case Five: Cross-origin `text/plain` Login CSRF | CWE-352 | **PASS** (gap reproduced) |
| `scripts/test_tc06_weak_credentials.py` | Test Case Six: Hardcoded weak credentials & no password policy | CWE-798, CWE-521 | **PASS** (gap reproduced) |
| `scripts/test_tc07_cleartext_cookie.py` | Test Case Seven: Cleartext HTTP cookie without `Secure` | CWE-319, CWE-614 | **PASS** (gap reproduced) |
| `scripts/test_tc08_cookie_ambiguity.py` | Test Case Eight: Cookie parsing DoS & duplicate `session_id` | CWE-436 | **PASS** (gap reproduced) |
| `scripts/test_tc09_record_id_oracle.py` | Test Case Nine: Sequential record ID `403`/`404` oracle | CWE-639, CWE-200 | **PASS** (gap reproduced) |
| `scripts/test_tc10_toctou_user_deletion.py` | Test Case Ten: Mid-request user deletion TOCTOU race | CWE-362, CWE-613 | **PASS** (gap reproduced) |
| `evidence/test_mgp2_audit_output.txt` | Captured terminal evidence for Test Cases Four–Ten | Multiple | Saved `pytest -v -s` log |