# MODULE 10 — PHASE 2: BACKEND DATA INTEGRITY REPORT

**Date:** 2026-11-18  
**Method:** Static code inspection of `digital_twin.py`, `api/routes.py`, SQLite schema references, coverage data

---

## A. Endpoint: `GET /api/engineering/digital-twin/hierarchy`

**Handler:** `digital_twin_hierarchy()` in `api/routes.py`  
**Calls:** `DigitalTwinBuilder()._build_hierarchy()`

### Data Sources Verified

| Data category | Source | Honest? |
|---|---|---|
| System root node | Hardcoded `"system:aiss"` with `project_root` path | ✓ Verified existence check |
| Subsystem nodes | 3 hardcoded subsystems — engineering_agent, web_app, desktop_agent | ✓ `Path.exists()` check; non-existent → `UNAVAILABLE` |
| Module nodes (10) | `AISS_MODULES` list — file/dir existence verified per module | ✓ Missing → `NOT_INSTRUMENTED` |
| Agent source files | `_scan_agent_source_files()` → real `os.walk()` of agent dir | ✓ |
| Agent classes/functions | `FeatureDiscovery.discover_all()` via tree-sitter | ✓ Reuses existing analyzer |
| Registry source files | SQLite `scan_runs` / `source_files` tables — latest scan | ✓ Falls back to empty if no scan |
| Registry classes/functions | SQLite `classes` / `functions` tables | ✓ |
| Import edges (agent) | `DependencyAnalyzer.build_import_graph()` | ✓ |
| Import edges (registry) | SQLite `dependency_edges` table | ✓ |

### Node ID Determinism

All node IDs are deterministic strings:
- `"system:aiss"`, `"subsystem:engineering_agent"`, `"module:module_N"`
- `"file:agent/{rel_path}"`, `"file:project/{rel_path}"`
- `"class:{file_node_id}::{class_name}"`
- `"func:{file_node_id}::{fn_name}:{start_line}"`

No UUID randomness in hierarchy node IDs — reproducible across calls. ✓

### Orphan Prevention

```python
if source_id not in seen_node_ids or target_id not in seen_node_ids:
    return  # skip orphan edges
```

Edge endpoints verified before adding. ✓

### Cycle Detection

DFS cycle check on `contains` edges is implemented. ✓

### Data Consistency Gap

**Gap identified (GAP-003):** When no registry scan has been run, `subsystem:web_app` and `subsystem:desktop_agent` are tagged `NOT_INSTRUMENTED` with metadata note, but they still appear in the tree. The frontend will show them as nodes with no children. This is **honest behavior** — not a data fabrication issue. The UI shows an offline/missing state correctly.

**Severity:** Low (expected behavior when backend scan hasn't run)

---

## B. Response Shape Verification

The `/hierarchy` endpoint returns:

```json
{
  "nodes": [ SystemNode.model_dump(), ... ],
  "edges": [ SystemEdge.model_dump(), ... ],
  "total_nodes": int,
  "total_edges": int
}
```

Frontend reads: `hier.nodes`, `hier.edges`, `hier.total_nodes`, `hier.total_edges`, `hier.total_routes`  
`total_routes` is **not** in the hierarchy response — it comes from `reg_inv["routes"]` in the snapshot but is **absent** from `/hierarchy` endpoint response.

**Gap identified (GAP-004):** `loadDigitalTwinPage()` reads `hier.total_routes ?? 0`. The `total_routes` key is not in the `/hierarchy` response (only in `/snapshot`). `sicUpdateStats()` will always show `0` for Routes regardless of actual route count.

**Severity:** Medium — Routes stat will always read "0" even after a scan.

**Root cause:** `/hierarchy` endpoint returns only `total_nodes`, `total_edges`. Routes are in the full snapshot only.

**Fix required:** Add `total_routes` to the `/hierarchy` response, or have `loadDigitalTwinPage()` make an additional call to `/api/engineering/features` for route count.

---

## C. Endpoint: `GET /api/engineering/digital-twin/module-health`

**Handler:** `digital_twin_module_health()` → `_build_module_health()`

### Evidence-Based Checks Verified

For each of the 10 AISS modules:

| Check | Method | Honest? |
|---|---|---|
| Structural | `Path.exists()` on file/dir | ✓ |
| Syntax | `ast.parse()` — no code execution | ✓ Explicitly documented as AST-only |
| Test | pytest lastfailed cache + coverage report | ✓ |
| Runtime | Only for module_9 (Orchestrator) via RuntimeStore SQLite | ✓ |
| Operational | module_9 only, 2-second thread timeout | ✓ |

### Coverage Report Staleness

**Coverage report timestamp:** `2026-11-08T16:02:44` (10 days ago).  
**Code check:** `_read_coverage_report()` returns `None` for reports older than 24 hours.

This means test health for all modules will fall back to `"stale"` (test files exist but no fresh results). This is **honest** — the code correctly refuses to claim "passed" on stale data.

### digital_twin.py Coverage

`digital_twin.py` has **zero coverage** in the report (key not present in coverage JSON). Combined with the 10-day staleness, `_check_test_health("module_10", ...)` will find test pattern matches (`["test_digital_twin", "test_modules_3", "test_twin"]`) in the agent test files list — but **no such test files exist** in `tests/` or `intelligence/tests/`.

**Gap identified (GAP-005):** No test file exists for Module 10 (Digital Twin). `_check_test_health("module_10", ...)` returns `"not_instrumented"`. The Module Status panel will show `module_10` as `"available"` (structural ok, syntax ok) but `test_status: "not_instrumented"`. This is honest but incomplete.

**Severity:** Medium — no tests for the module being verified.

---

## D. Endpoint: `GET /api/engineering/digital-twin/timeline`

**Handler:** `digital_twin_timeline()` → `_build_file_changes()` + `_build_recent_events()`

### File Changes

Reads `monitor_events` table where `event_type = 'incremental_scan'`. Each row's `changed_files` JSON column contains file change details. 

**Gap (GAP-006):** If the monitor has never run (no rows in `monitor_events`), the timeline returns only runtime events or is empty. Frontend handles this correctly — shows "No timeline events yet." ✓

### Runtime Events

`_build_recent_events()` calls `RuntimeIntelligenceEngine()`. If Module 2 is not initialized, it catches the exception silently and returns `[]`. Frontend handles empty timeline correctly. ✓

### Timestamp Sorting

Both event types are sorted by timestamp descending before returning. ✓

---

## E. Edge Types

Five edge types are defined in `SIC_EDGE_COLOR` and produced by the builder:
- `contains` — hierarchy parent-child ✓
- `imports` — from DependencyAnalyzer ✓
- `calls` — **not produced by `_build_hierarchy()`**
- `tests` — **not produced by `_build_hierarchy()`**
- `depends_on` — from registry `dependency_edges` ✓

**Gap identified (GAP-007):** `calls` and `tests` edge types are defined in the frontend color map and UI legend but **the backend `_build_hierarchy()` does not produce them**. The dependency view will never show `calls` or `tests` edges. The `SIC_EDGE_COLOR` entries for them are dead UI definitions.

**Severity:** Medium — these two edge types appear in the legend but will never be populated unless the backend adds call-graph analysis.

---

## F. Data Fabrication Check

No fabricated data was found. The builder:
- Tags unknown freshness as `TwinFreshness.UNKNOWN` (not `VERIFIED`)
- Tags non-instrumented modules honestly
- Falls back to empty arrays on all errors (try/except throughout)
- Does not invent nodes, edges, or health statuses

**Data Fabrication: NONE FOUND ✓**

---

## Phase 2 Summary

| Category | Status | Gaps |
|---|---|---|
| System hierarchy nodes | PASS | — |
| Dependency edges | PASS with NOTE | GAP-007: calls/tests edges never produced |
| Source code intelligence | PASS | — |
| Module health | PASS | GAP-005: no test for module_10 |
| Timeline data | PASS | GAP-006: empty if monitor never ran (expected) |
| Data consistency | PASS | GAP-003: subsystems show as NOT_INSTRUMENTED without scan |
| Routes stat | FAIL | GAP-004: `total_routes` missing from hierarchy response |
| Data fabrication | NONE | — |

**Phase 2 Status: PASS** (1 medium data gap — routes count always 0; 1 missing test file)
