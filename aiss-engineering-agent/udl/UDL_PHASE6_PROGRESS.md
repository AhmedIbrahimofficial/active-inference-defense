# UDL Phase 6 — Hardening, API Authentication & Context-Aware Security

**Date:** 2026-11-22
**Engineer:** Principal Security Systems Engineer

## 6.1 API Key Authentication

### Implementation: `udl/auth.py`

All UDL FastAPI routes now require a valid API key. The key is loaded from:

1. **Environment variable** `AISS_UDL_API_KEY` (highest priority)
2. **Key file** `~/.aiss/udl_api_key` (auto-generated on first run, 0600 permissions)
3. **In-memory generation** (fallback if file cannot be written)

**Authentication methods supported:**
- Header: `X-AISS-UDL-Key: <key>`
- Query: `?udl_key=<key>`

**Security properties:**
- Uses `secrets.compare_digest()` for constant-time comparison (prevents timing attacks)
- Key is never logged in plaintext (only first 8 chars as fingerprint)
- Key file has 0600 permissions on POSIX
- Router-level dependency: all routes automatically require the key — no route is left unprotected

**API endpoints:**
- `GET /api/udl/auth/info` — returns key metadata (source, fingerprint, header/query names)

### Node.js Bridge Update

`agent/src/server.js` updated to:
- Read the UDL API key from `AISS_UDL_API_KEY` env var or `~/.aiss/udl_api_key` file
- Include `X-AISS-UDL-Key` header in ALL proxy calls to the Python backend
- Include the key in SSE bridge polling requests (state, events, health reporting)
- Include the key in intelligence stream polling

## 6.2 ZTAC Context-Aware Rule Engine

### Implementation: `udl/subsystems/ztac/policy_rules.py`

Extends ZTAC with rich context-aware access rules that evaluate process
identity, executable name, executable hash, and parent process — beyond
the basic PolicyStore permission-level evaluation.

**Rule types:**

| Type | Matches Against | Example |
|------|-----------------|---------|
| identity | Username/identity | Deny "mallory" from /etc/passwd |
| process | Process name (with wildcard `*` suffix) | Deny `curl*` from any resource |
| hash | Executable SHA-256 hash prefix | Require specific hash for access |
| parent | Parent process name | Deny access from processes spawned by `nc` |

**Rule evaluation:**
- Rules ordered by priority (lower number = higher priority)
- Resource-specific rules evaluated alongside wildcard rules by priority
- First matching rule wins (allow or deny)
- If no rule matches, evaluation defers to PolicyStore
- Disabled rules are skipped

**ZTAC integration:**
- Rule engine evaluation runs BEFORE PolicyStore in `ZeroTrustAccessControl.evaluate()`
- If a rule says "deny" → access denied immediately (no PolicyStore call)
- If a rule says "allow" → access allowed immediately (bypasses PolicyStore)
- If no rule matches → falls through to PolicyStore evaluation as before

**API endpoints:**
- `GET /api/udl/ztac/rules` — list configured rules
- `POST /api/udl/ztac/rules` — add a new rule

## 6.3 NDI DNS Observation

### Implementation: `udl/subsystems/ndi/engine.py` — `collect_dns()`

Resolves DNS for given hostnames using `socket.getaddrinfo()`. Results are
persisted to `ndi_connections` with `protocol='dns'` and `status='DNS_RESOLVED'`.
Failed resolutions are handled gracefully (no crash, returns error in result).

**API:** Called programmatically by USR or monitoring code. Not exposed as a
REST endpoint (internal capability).

## 6.4 DRR Backup Retention

### Implementation: `udl/subsystems/drr/engine.py` — `apply_retention()`

Implements backup retention policy (M-SUB-22): keeps only the N most recent
backups per asset, deleting older backup files and their DB records.

**Parameters:**
- `max_backups_per_asset`: maximum backups to retain per asset (default: 10)

**Behavior:**
- Queries all assets, gets all backups per asset ordered by `created_at DESC`
- Deletes backups beyond the limit: removes the backup file, integrity records,
  and the backup record from the database
- Writes an audit entry for the retention operation
- Returns counts of deleted records and files

## 6.5 Thread-Safety Hardening (Confirmed from Phase 3)

All SQLite-accessing components use `threading.RLock`:

| Component | Lock | Scope |
|-----------|------|-------|
| EventBus | `threading.Lock` | publish, query, purge, close |
| PolicyStore | `threading.RLock` | evaluate, audit, permissions, close |
| UDLStore | `threading.RLock` | incidents, state, health, emergency, close |
| USR | `threading.Lock` | `_health_track` dict |
| ZTACRuleEngine | (SQLite-level via ZTAC) | add_rule, evaluate, disable |

## 6.6 Phase 6 Test Files

| Test File | Tests | Coverage |
|-----------|-------|----------|
| test_phase6_api_workflows.py | 10 | API key auth, workflow endpoints, event purge, subsystem status |
| test_phase6_ztac.py | 15 | Rule engine basic, priority, process matching, disable, ZTAC integration |

## 6.7 Files Created/Modified in Phase 6

| File | Action | Purpose |
|------|--------|---------|
| `udl/auth.py` | Created | API key authentication module |
| `udl/subsystems/ztac/policy_rules.py` | Created | Context-aware rule engine |
| `udl/api/routes.py` | Modified | Router-level auth dependency, workflow/ztac/auth/purge/subsystem endpoints |
| `udl/subsystems/ztac/engine.py` | Modified | Rule engine integration in evaluate() |
| `udl/subsystems/ndi/engine.py` | Modified | collect_dns() method |
| `udl/subsystems/drr/engine.py` | Modified | apply_retention() method |
| `agent/src/server.js` | Modified | UDL API key in all proxy calls |
| `udl/tests/conftest.py` | Modified | Test API key setup |
| `udl/tests/test_api_routes.py` | Modified | Authenticated test client |
| `udl/tests/test_phase6_api_workflows.py` | Created | 10 API auth + workflow tests |
| `udl/tests/test_phase6_ztac.py` | Created | 15 rule engine tests |
| `udl/tests/test_phase4_drr.py` | Modified | Added retention tests |
| `udl/tests/test_phase4_ndi.py` | Modified | Added DNS observation tests |
