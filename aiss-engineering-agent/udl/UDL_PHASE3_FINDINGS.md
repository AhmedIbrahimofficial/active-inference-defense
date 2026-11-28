# UDL Phase 3 — Findings

**Date:** 2026-11-22

## Critical Findings (Resolved)

### F3-01: Concurrent SQLite Access Caused InterfaceError

**Severity:** Critical (runtime crash under concurrent load)
**Root cause:** `PolicyStore`, `UDLStore`, and `EventBus` used
`sqlite3.connect(check_same_thread=False)` but had no locking around
concurrent `.execute()` calls. When multiple background threads (ETD, NDI,
ISP, ATAE) called `policy_store.evaluate()` simultaneously, SQLite raised
`InterfaceError: bad parameter or other API misuse`.

**Evidence:** 3 of 10 concurrency tests failed before the fix. After adding
`threading.RLock` around all SQLite access, all 10 pass.

**Impact without fix:** Under real runtime load with multiple subsystems
active, the UDL would crash within seconds of starting background monitoring.

### F3-02: EventBus Idempotency Race

**Severity:** High (duplicate event delivery under concurrency)
**Root cause:** The `publish()` method checked `_delivered_ids` in one
`with self._lock` block, then added to it in a *different* block. Two
threads publishing the same event_id concurrently could both pass the check
before either added to the set, resulting in double delivery.

**Evidence:** `test_concurrent_duplicate_injection_no_double_delivery` failed
intermittently. After consolidating check+persist+add into a single lock
section, the test passes consistently.

### F3-03: ISP Privilege Escalation Detection Was a No-Op

**Severity:** Medium (missing security capability)
**Root cause:** `check_privilege_escalation()` iterated processes looking for
SYSTEM/root processes but used `pass` — never emitted any findings.

**Fix:** Implemented real detection: identifies non-standard elevated
processes (SYSTEM/root) whose parent is not a known system process. Maintains
a `_KNOWN_SYSTEM_PROCS` allowlist of legitimate system processes.

### F3-04: DRR Verification Flag Never Updated

**Severity:** Medium (stale verification state)
**Root cause:** `verify_all_backups()` checked hashes but never updated the
`verified` column in `drr_backup_records`. A tampered backup would remain
marked `verified=1` even after the verification loop detected the mismatch.

**Fix:** `verify_all_backups()` now writes `verified=0` or `verified=1` after
each check. Failed verifications are persisted.

### F3-05: ATAE Missing USR Subscription

**Severity:** Medium (incomplete threat picture)
**Root cause:** ATAE subscribed to 8 subsystems but not USR. It missed
`SECURITY_STATE_UPDATED` and `MODULE_HEALTH` events — the threat analysis
engine couldn't incorporate security state degradation or module health
failures into its hypotheses.

**Fix:** ATAE now subscribes to all 10 subsystems (including USR and itself).

### F3-06: ASM Software Inventory Duplication

**Severity:** High (unbounded table growth)
**Root cause:** `scan_software()` used `INSERT OR REPLACE` with a new UUID
per entry per scan. The same package appeared as a new row each scan cycle.
After 100 scans, the table had 100× the actual package count.

**Fix:** Check for existing `(name, source)` pair. If exists, UPDATE the
version and last_scanned. If not, INSERT a new row.

### F3-07: TCE Risk Level Not Action-Aware

**Severity:** Medium (overly restrictive authorization)
**Root cause:** `authorize_action()` sent `risk_level="high"` for every action
type — even non-destructive `alert`. Under `assisted` permission, this meant
every TCE action (including alerts) required human approval.

**Fix:** Action-type-aware risk mapping: `alert=low`, `block_network=medium`,
`quarantine_file=medium`, `suspend_process=high`, `terminate_process=high`,
`isolate_endpoint=high`.

## Non-Critical Observations

### O3-01: Windows psutil+pytest Conflict

5 lifecycle tests that call `start()` (which launches psutil background threads)
are skipped on Windows. This is a known platform limitation, not a defect.
The underlying behavior is verified through lifecycle state machine tests,
UDLCore integration tests, and concurrency tests that don't use psutil.

### O3-02: Performance Under Full-Suite Load

Performance test bounds are set generously (2x observed maximum) to accommodate
full-suite execution where system resources are contended. Individual test
runs show 30–50% better performance than full-suite runs.

### O3-03: SSE Polling Latency

The 5-second polling interval between Node.js and Python introduces latency.
For a local-first security monitoring system this is acceptable. A push-based
Python SSE endpoint could reduce this but adds complexity without proportional
benefit at current event volumes (~14 events/second).
