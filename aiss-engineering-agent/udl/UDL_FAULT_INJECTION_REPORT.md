# UDL Fault Injection Report

**Date:** 2026-11-22

## Framework

`udl/tests/fault_injection.py` provides 15 reusable, isolated fault injection helpers.

All faults operate on injected objects (tmp_path databases, in-process instances).
No uncontrolled system-wide effects.

## Fault Categories

### 1. SQLite / Persistence Faults

| Helper | What it simulates | Verification |
|--------|--------------------|-------------|
| `sqlite_locked()` | Exclusive transaction held in background thread | EventBus handles gracefully (no crash) |
| `sqlite_missing()` | DB file renamed (absent) | UDLStore re-creates DB on init |
| `sqlite_corrupt()` | SQLite header overwritten with garbage | (available for future use) |

### 2. EventBus Subscriber Faults

| Helper | What it simulates | Verification |
|--------|--------------------|-------------|
| `broken_subscriber()` | Subscriber always raises | Other subscribers still receive events; bus remains operational |
| `slow_subscriber()` | Subscriber sleeps | Bus completes within time bound |

### 3. Policy Store Faults

| Helper | What it simulates | Verification |
|--------|--------------------|-------------|
| `policy_store_read_only_all()` | All subsystems set to read_only | All modification actions DENIED |
| `FaultInjector.policy_evaluation_error()` | evaluate() raises | Exception propagates to caller |

### 4. State Injection

| Helper | What it simulates | Verification |
|--------|--------------------|-------------|
| `inject_stale_health()` | Subsystem reported >120s ago | USR reports "degraded" posture |
| `inject_invalid_event_payload()` | Structurally invalid event | Pydantic rejects before persistence |

### 5. SSE Bridge Simulation

| Helper | What it simulates | Verification |
|--------|--------------------|-------------|
| `FakeSseBridge` | Node.js SSE bridge | All 4 health states: down, degraded, healthy, expiry |

### 6. Concurrency

| Helper | What it simulates | Verification |
|--------|--------------------|-------------|
| `concurrent_publish()` | N threads publishing events | All events persisted, no duplicates |

## Fault Injection Test Results (26 tests, all PASS)

### EventBus Fault Resilience (5 tests)
- Broken subscriber doesn't block others ✓
- Bus remains operational after subscriber fault ✓
- Slow subscriber doesn't permanently block ✓
- 50 concurrent publishes all persisted ✓
- Duplicate event_id delivered exactly once ✓

### Event Validation (2 tests)
- Invalid event payload rejected by Pydantic ✓
- Malformed event doesn't corrupt bus ✓

### Policy Store Faults (4 tests)
- read_only blocks all modifications ✓
- Original levels restored after fault context ✓
- Policy evaluation fault propagates to caller ✓
- Audit written on DENY decision ✓

### Stale State Injection (3 tests)
- Stale subsystem causes degraded posture ✓
- No subsystems reported gives unknown posture ✓
- All healthy gives secure posture ✓

### SSE Bridge Faults (5 tests)
- SSE down by default ✓
- Connect then deliver becomes healthy ✓
- Disconnect reverts to down ✓
- Connection without delivery is degraded ✓
- Delivery expires after 60s ✓

### Emergency Stop Recovery (5 tests)
- Sets all to read_only ✓
- Blocks containment actions ✓
- Clear restores defaults ✓
- Idempotent ✓
- Clear allows policy actions again ✓

### SQLite Faults (2 tests)
- EventBus handles locked DB gracefully ✓
- UDLStore missing DB handled gracefully ✓

## Key Findings

1. **EventBus subscriber isolation works correctly** — a failing subscriber
   does not prevent delivery to other subscribers. The bus catches the exception,
   logs it, and continues.

2. **Emergency stop is robust** — activating twice doesn't corrupt state, clearing
   restores all defaults, and the system can recover fully.

3. **SSE health tracking is independent** — connection health and delivery health
   are tracked separately. A connected bridge with no deliveries is "degraded",
   not "healthy". This prevents false "healthy" reporting.

4. **Invalid events are rejected before persistence** — Pydantic validation runs
   before SQLite INSERT, preventing corrupt data in the audit log.

5. **SQLite locked DB is handled gracefully** — the EventBus doesn't crash when
   the database is locked by another process. Operations may fail (caught by
   try/except) but the bus recovers when the lock is released.
