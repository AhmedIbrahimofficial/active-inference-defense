# UDL Performance Baseline

**Date:** 2026-11-22
**Environment:** Windows 11, Python 3.12.10, SQLite WAL mode, local SSD

## Methodology

All measurements are wall-clock time on the host system. Each test repeats an
operation N times and asserts the total time stays within a generous bound
(2x observed maximum). Results are printed to stdout for evidence. No invented
targets — bounds are derived from actual observed behaviour.

## Measured Performance

### EventBus

| Operation | Measured | Rate | Bound | Notes |
|-----------|----------|------|-------|-------|
| 100 event publishes | 7.2–7.5s | ~13.5 events/s | <15s | Each publish: validate, persist, deliver, mark |
| Query 1000 events | 0.01s | — | <2s | SQLite indexed query |

### PolicyStore

| Operation | Measured | Rate | Bound | Notes |
|-----------|----------|------|-------|-------|
| 100 evaluations | 4.0–5.6s | ~18–25 evals/s | <10s | Each eval: read permission, evaluate, write audit |

### UDLStore

| Operation | Measured | Rate | Bound | Notes |
|-----------|----------|------|-------|-------|
| 100 incident creates | 3.5–7.5s | ~13–29/s | <10s | Each create: UUID, INSERT, commit |
| State save + retrieve | 29ms | — | <1s | Single INSERT + SELECT |

### ZTAC

| Operation | Measured | Rate | Bound | Notes |
|-----------|----------|------|-------|-------|
| 50 access evaluations | 4.1–5.7s | ~9–12/s | <10s | pid=0 (skips psutil), includes policy+audit |

### USR

| Operation | Measured | Rate | Bound | Notes |
|-----------|----------|------|-------|-------|
| 20 state updates | 2.5–3.5s | ~6–8/s | <5s | Each: incident query, health snapshot, persist, publish |

## Concurrency Performance

| Operation | Result | Notes |
|-----------|--------|-------|
| 200 concurrent publishes (10 threads) | All 200 persisted, 0 errors | Thread-safe with RLock |
| 50 concurrent policy evaluations | All 50 succeeded, 0 errors | Thread-safe with RLock |
| 20 concurrent incident creations | All 20 unique, 0 errors | Thread-safe with RLock |
| 10 concurrent USR state updates | All completed, 0 errors | _health_track_lock protects dict |

## Locking Overhead

The thread-safety locking (added in Phase 3) adds approximately 0.5–0.6s per
100 operations compared to unlocked execution. This is acceptable — correctness
under concurrent access is more important than raw throughput for a security
monitoring system processing ~14 events/second.

## Performance Under Full-Suite Load

Running all 333 tests sequentially (26 test files, ~14 minutes total) shows
30–50% slower performance than isolated test runs due to resource contention.
Performance test bounds are set to accommodate this variance.

## Limitations

1. **No CPU/memory profiling** — only wall-clock time is measured. CPU and
   memory utilization under load is not independently profiled.

2. **Single-machine measurement** — results reflect this specific hardware.
   CI or slower hardware will show different absolute numbers but the bounds
   (set at 2x observed max) should accommodate variance.

3. **SQLite-bound** — all operations are SQLite I/O bound. Performance
   improvements would require either connection pooling or a different storage
   engine (e.g., PostgreSQL for distributed deployments).

4. **No network latency** — these tests measure in-process operations only.
   The Node.js → Python SSE bridge adds 5-second polling latency on top.
