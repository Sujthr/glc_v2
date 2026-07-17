# Session 12 — Part 1 Findings

Migrated `glc_v1` to Modal (Move 1, `modal_app.py`), then reproduced and
hardened every finding in Session 12 §6 (groups A and C) and §7 (the ten code
leaks). This file records, per finding: the invariant it breaks (§4), the
weakest attacker role that reaches it (§3), how to reproduce it, and the fix.

**How to run the reproductions.** A gateway must be running locally.

```sh
# BEFORE state (original code): checkout the base commit, then:
GLC_CONFIG_DIR=./.glc_test uv run uvicorn glc.main:app --host 127.0.0.1 --port 8111
URL=http://127.0.0.1:8111 bash repro/http_findings.sh
GLC_CONFIG_DIR=./.glc_test uv run python repro/inprocess_leaks.py
GLC_CONFIG_DIR=./.glc_test uv run python repro/ws_spoof.py     # (before-variant)
uv run python repro/ssrf_vision.py

# AFTER state (hardened): run the gateway WITH the front door configured:
GLC_GATEWAY_API_KEY=test-front-door-key GLC_DATAPLANE_RPM=30 GLC_DISABLE_DOCS=1 \
GLC_CONFIG_DIR=./.glc_hardened GLC_AUDIT_DB=./.glc_hardened/audit.sqlite \
GLC_PAIRING_DB=./.glc_hardened/pairings.sqlite GLC_GATEWAY_DB=./.glc_hardened/gateway.sqlite \
  uv run uvicorn glc.main:app --host 127.0.0.1 --port 8111
URL=http://127.0.0.1:8111 KEY=test-front-door-key bash repro/http_findings_after.sh
KEY=test-front-door-key uv run python repro/ssrf_vision.py
GLC_CONFIG_DIR=./.glc_hardened uv run python repro/ws_spoof.py
GLC_CONFIG_DIR=./.glc_after GLC_AUDIT_DB=./.glc_after/audit.sqlite \
GLC_PAIRING_DB=./.glc_after/pairings.sqlite GLC_GATEWAY_DB=./.glc_after/gateway.sqlite \
  uv run python repro/inprocess_after.py
```

`.env` holds mock provider keys only. Real keys never touch Modal.

## Summary

| # | Finding | Invariant | Attacker | Status |
|---|---------|-----------|----------|--------|
| A1 | Public data plane, no auth | 2, 8 | outsider | **Fixed** (front-door auth) |
| A2 | Unauthenticated info disclosure + `/docs` | 2 | outsider | **Fixed** (auth + docs gate) |
| A3 | Single Function = no egress wall | 1, 3 | adapter | Mitigated; full fix = Sandbox (capstone) |
| A4 | One Secret for the whole Function | 1 | adapter | = leak 1 (capstone) |
| A5 | Non-reproducible image | supply chain | outsider | **Fixed** (pinned + hashed lockfile) |
| A6 | Audit DB on Volume + autoscale | 7 | — | **Fixed** (single writer + DB paths on Volume) |
| C1 | SSRF via `/v1/vision` | boundary §3 | user | **Fixed** (SSRF guard) |
| C2 | Cross-channel envelope spoof (= leak 9) | 2 | adapter | **Fixed** (path/envelope binding) |
| C3 | WS token in query string | 4 | outsider | **Fixed** (header-only) |
| C4 | Verbose upstream errors | — (info leak) | user | **Fixed** (generic errors) |
| C5 | No rate limit / budget on data plane | 8 | outsider | **Fixed** (per-client RPM) |
| C6 | Pairing-code brute force (candidate) | 2 | user | Not reachable w/o install token; noted |
| leak 1 | Shared process environment | 1 | adapter | Capstone (separation) |
| leak 2 | Audit DB writable at OS layer | 7 | adapter | **Fixed** (tamper-evident hash chain) |
| leak 3 | `force_pair_owner()` reachable | 2 | adapter | **Fixed** (installer-only capability) |
| leak 4 | Install token readable in-process | 4 | adapter | Capstone (separation); mode 0600 today |
| leak 5 | Policy engine monkey-patch | 2 | gateway-RCE | Capstone (separate process) |
| leak 6 | Unbounded network egress | 1, 3 | adapter | Capstone (Sandbox + allowlist) |
| leak 7 | Unrestricted subprocess/shell | 3 | adapter | Capstone (minimal image + sandbox) |
| leak 8 | Adapter kills the gateway | 8 | adapter | Capstone (PID namespace) |
| leak 9 | Cross-channel envelope spoof (= C2) | 2 | adapter | **Fixed** |
| leak 10 | Cost-ledger poisoning | 8 | adapter | **Fixed** (input clamp; signed writer = capstone) |

"Capstone" = the complete fix is per-component container / process separation,
which Session 12 explicitly places beyond Move 1. Where a real in-code
mitigation exists short of separation, it is applied and noted below.

---

## Group A — introduced or elevated by the migration

### A1 — Public data plane, no auth
- **Invariant:** 2 (every action checked against the caller), 8 (limits).
- **Attacker:** outsider on the public internet.
- **Repro (before):** `repro/http_findings.sh` → `POST /v1/chat` returns **502**
  and `POST /v1/embed` returns **503** — a provider/pipeline error, never 401.
  Anyone with the URL runs the data plane (abuse, cost amplification, DoS).
- **Fix:** `glc/security/gateway_auth.py` adds `require_gateway_auth`, wired as a
  router dependency in `glc/main.py`. When `GLC_GATEWAY_API_KEY` is set, the data
  plane requires `Authorization: Bearer <key>` (constant-time compare). The Modal
  deployment sets it via the `glc-gateway-auth` secret. Verified:
  `repro/http_findings_after.sh` → no key **401**, with key **502** (not 401).

### A2 — Unauthenticated info disclosure + Swagger in prod
- **Invariant:** 2. **Attacker:** outsider.
- **Repro (before):** `/v1/status`, `/v1/providers`, `/v1/capabilities`,
  `/v1/cost/by_agent`, `/v1/calls`, `/docs`, `/openapi.json` all return **200**;
  `/v1/providers` leaks provider order, models, and rate limits.
- **Fix:** the same auth dependency now guards the info endpoints (they sit on
  the chat router). `GLC_DISABLE_DOCS=1` (set in the Modal image) disables
  `/docs`, `/redoc`, `/openapi.json`. Verified: info endpoints **401**, docs **404**.

### A3 — Single Function = no egress wall
- **Invariant:** 1, 3. **Attacker:** compromised adapter.
- **Repro:** the C4 error body shows the Function reached
  `generativelanguage.googleapis.com`; it could reach `attacker.example.com` just
  as easily. Confirmed live.
- **Status:** the complete fix is running untrusted parts as Modal **Sandboxes**
  with `outbound_domain_allowlist` — capstone scope. Mitigation applied for the
  one reachable server-side fetch (the vision resolver) via the SSRF guard (C1),
  which blocks non-public targets.

### A4 — One Secret for the whole Function
Identical to **leak 1**. All in-process code reads every provider key from
`os.environ`. Move 1 wrapped the monolith; it did not separate adapters.
Complete fix = per-adapter container + per-adapter secret + scoped per-call
credential (capstone).

### A5 — Non-reproducible image
- **Invariant:** supply-chain integrity. **Attacker:** outsider (upstream).
- **Before:** `modal_app.py` built on rolling `debian_slim` with `>=` ranges,
  ignoring `uv.lock` → drift.
- **Fix:** `modal_app.py` now builds from a digest-pinned base image and installs
  from `requirements.lock.txt` (the fully-pinned, per-wheel-hashed export of
  `uv.lock`) with `pip install --require-hashes`. Regenerate the lock with
  `uv export --frozen --no-dev --no-emit-project --no-editable -o requirements.lock.txt`.
  Verified statically (deploy-time verification needs a Modal account).

### A6 — Audit DB on a Volume with autoscale
- **Invariant:** 7. **Attacker:** — (correctness/availability).
- **Two problems, both fixed in `modal_app.py`:**
  1. Concurrent SQLite writers corrupt the audit trail → `max_containers=1`.
  2. **Bug found during migration:** the audit/pairing/gateway stores read
     `GLC_AUDIT_DB` / `GLC_PAIRING_DB` / `GLC_GATEWAY_DB`, *not* `GLC_CONFIG_DIR`.
     Move 1 set only `GLC_CONFIG_DIR`, so those databases would have landed in
     `~/.glc` (throwaway container fs), losing the audit trail on every
     scale-to-zero. The entrypoint now points all three at `/data/glc` (the
     Volume). See leak 2 for tamper-evidence on the audit content itself.

---

## Group C — inherited endpoint/logic issues, now internet-reachable

### C1 — SSRF via `/v1/vision`
- **Invariant:** the gateway→external trust boundary (§3). **Attacker:** normal user.
- **Repro (before):** `repro/ssrf_vision.py` — a `/v1/vision` request with
  `image=http://127.0.0.1:<port>/...` causes the gateway to fetch that
  attacker-controlled loopback URL server-side (listener hit). On cloud infra
  this reaches the metadata service.
- **Fix:** `glc/security/ssrf.py` (`assert_public_url` + `safe_get`), called from
  `_resolve_image_urls` in `glc/routes/chat.py`. Only http/https; every resolved
  address checked against private/loopback/link-local/reserved/multicast
  (v4 + v4-mapped-v6 + v6); redirects followed manually and re-validated each
  hop. Verified: listener not hit (`ssrf_ok=False`).

### C2 / leak 9 — Cross-channel envelope spoof
- **Invariant:** 2 (authenticity of the channel principal). **Attacker:** adapter.
- **Repro (before):** `repro/ws_spoof.py` — connect to `WS /v1/channels/telegram`,
  send an envelope with `channel="webui"`; the gateway evaluates *webui's* config,
  proving the path name is ignored and the self-declared channel is trusted.
- **Fix:** in `glc/routes/channels.py`, after validating the envelope, reject any
  message whose `env.channel != name`: audit a `channel_mismatch` event, send an
  error, and close the socket. Verified: reply is
  `"channel mismatch: envelope declared 'webui' on 'telegram' socket"`.

### C3 — WS token in query string
- **Invariant:** 4 (credential scope/handling). **Attacker:** outsider (log reader).
- **Repro (before):** `?token=<install_token>` accepted → lands in access logs.
- **Fix:** `glc/routes/channels.py` accepts the install token in the
  `Authorization` header only (constant-time compare); the `?token=` fallback is
  removed. Verified: query-string connect rejected; header connect works.

### C4 — Verbose upstream errors
- **Invariant:** information disclosure (not on the 8-list). **Attacker:** user.
- **Repro (before):** `/v1/chat` returns the raw provider error including
  `generativelanguage.googleapis.com` and the API-key message.
- **Fix:** `glc/routes/chat.py` logs full detail server-side and returns generic
  `"upstream provider error"` / `"all providers unavailable"`. Verified.

### C5 — No rate limit / budget on the data plane
- **Invariant:** 8. **Attacker:** outsider (DoS / denial-of-wallet).
- **Repro (before):** 8 rapid `/v1/embed` calls → all served, no 429.
- **Fix:** `require_gateway_auth` enforces a per-client fixed-window limit when
  `GLC_DATAPLANE_RPM > 0` (set on Modal). Verified: 40 calls at RPM=30 → 18×429.
  Note this is per-request-rate; a hard *spend* budget is complementary (leak 10
  + provider cost caps) and the deeper multi-tenant budget lands in later sessions.

### C6 — Pairing-code brute force (candidate)
- **Invariant:** 2. **Attacker:** user. **Status:** the `pair` and `pair/confirm`
  endpoints both require the install token (`glc/routes/control.py`), so a
  six-digit code is not brute-forceable by an unauthenticated caller today. Left
  as a documented candidate: if a user-initiated pairing path is added later, it
  must carry per-identity rate limiting on `confirm_code`.

---

## §7 — the ten code leaks

### leak 1 — shared process environment  · Invariant 1 · adapter
Any in-process code reads every provider key via `os.environ`
(`repro/inprocess_leaks.py` → `read_ok=True`). **Capstone:** the complete fix is
per-adapter containers + per-adapter secrets + a scoped credential minted per
tool call. Not closable while everything shares one process.

### leak 2 — audit DB writable at the OS layer  · Invariant 7 · adapter → **Fixed (tamper-evident)**
- **Before:** raw `sqlite3 ... DELETE FROM audit_log` empties the history
  (`wipe_ok=True`), bypassing the append-only API.
- **Fix:** hash-chained audit rows. `glc/audit/schema.sql` adds `prev_hash` /
  `row_hash`; `glc/audit/store.py::append` chains each row (serialised by
  `BEGIN IMMEDIATE`); `verify_chain()` walks the log and flags any delete / edit /
  reorder. Filesystem write access still exists until separation, but tampering is
  now **detectable**. Verified (`repro/inprocess_after.py`): after a `DELETE`,
  `verify_chain()` → `False` (prev_hash break). Full OS-level prevention (audit
  Volume mounted only in the gateway) is capstone.

### leak 3 — `force_pair_owner()` reachable in-process  · Invariant 2 · adapter → **Fixed**
- **Before:** any in-process code calls `force_pair_owner()` to grant itself
  `owner_paired` (`escalation_ok=True`).
- **Fix:** `glc/security/pairing.py` requires the installer capability
  `GLC_ALLOW_FORCE_PAIR=1` (set out-of-band by the installer; never by the running
  gateway). The test suite sets it in `conftest.py` (the harness plays installer).
  Verified: `PermissionError` when the flag is unset.

### leak 4 — install token readable in-process  · Invariant 4 · adapter
In-process code reads `install_token` from disk (`repro/inprocess_leaks.py`).
The remote-kill path it enabled is already blocked by the loopback check
(`glc/routes/control.py`). File mode is `0600`. **Capstone:** binding the token to
the gateway alone needs component separation.

### leak 5 — policy engine monkey-patch  · Invariant 2 · gateway-RCE
Rebinding `glc.policy.engine.evaluate` neutralises enforcement
(`bypass_ok=True`). **Capstone:** run the policy engine in a separate process so
adapter code cannot rebind it. Not mitigable in-process (Python lets any module
rebind any attribute).

### leak 6 — unbounded network egress  · Invariant 1, 3 · adapter
A Function has no outbound network control (see A3). **Capstone:** adapters as
Modal Sandboxes with an egress allowlist. Even then, data can leave through an
allowed channel (the reply), so egress control pairs with data classification —
a later session.

### leak 7 — unrestricted subprocess/shell  · Invariant 3 · adapter
`glc/voice/stt/providers/whisper_cpp/wrapper.py` shells out via
`subprocess.run([...])`. It uses list-form args (no `shell=True`), so there is no
classic shell-injection here, but any in-process code can spawn processes.
**Capstone:** per-component minimal images, non-root, read-only fs, seccomp, and
sandbox isolation.

### leak 8 — adapter kills the gateway  · Invariant 8 · adapter
`os.kill(os.getpid(), SIGTERM)` ends the process (`kill_ok=True`; remote kill is
already blocked by the loopback check). **Capstone:** a separate PID namespace so
an adapter cannot signal the gateway.

### leak 9 — cross-channel envelope spoofing → **Fixed**
Same as **C2** above.

### leak 10 — cost-ledger poisoning  · Invariant 8 · adapter → **Fixed (input validation)**
- **Before:** `glc.db.log_call(input_tokens=999_999_999, ...)` is written
  unvalidated (`poison_ok=True`).
- **Fix:** `glc/db.py` clamps negative → 0 and implausible (> 10M) token counts,
  logging the rejection. Verified: `999,999,999 → 10,000,000`. The complete fix is
  a signed writer the gateway alone holds (capstone).

---

## Test suite

`uv run pytest` — **240 passed, 9 skipped**, unchanged from the pre-hardening
baseline. `uv run ruff check glc/` — clean.
