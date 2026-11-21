# MODULE 10 — GAP REGISTER

**Date:** 2026-11-18

---

## Summary

| Total Gaps | Critical | High | Medium | Low | Fixed | Open |
|---|---|---|---|---|---|---|
| 16 | 0 | 1 | 3 | 12 | 4 | 12 |

---

## GAP-001 — Duplicate SSE Listener on Re-Navigation

| Field | Value |
|---|---|
| Severity | Low |
| Root cause | `sicConnectSSE()` adds `addEventListener('monitor_event', onMsg)` to shared `intelSSE` on every page visit without removing the previous handler |
| Affected component | `dashboard.html` — `sicConnectSSE()` |
| Proposed correction | Track handler reference in `sicSSEHandler`, call `removeEventListener` before adding new handler |
| Implementation status | **FIXED** |
| Verification evidence | `sicSSEHandler` variable added at line 3055; `removeEventListener` at line 3999-4001; `sicSSEHandler = onMsg` at line 4002. Diagnostics clean. |

---

## GAP-002 — Refresh Timer Not Cleared on Page Exit

| Field | Value |
|---|---|
| Severity | Low |
| Root cause | `sicRefreshTimer` interval runs indefinitely; `currentPage` guard prevents work but timer itself persists |
| Affected component | `dashboard.html` — `loadDigitalTwinPage()` |
| Proposed correction | Self-clear interval when `currentPage !== 'digital-twin'` |
| Implementation status | **FIXED** |
| Verification evidence | Lines 3173-3177: checks `currentPage !== 'digital-twin'`, clears interval, sets `sicRefreshTimer = null`. Diagnostics clean. |

---

## GAP-003 — Subsystems Show NOT_INSTRUMENTED Without Scan

| Field | Value |
|---|---|
| Severity | Low |
| Root cause | Expected behavior — `web_app` and `desktop_agent` subsystems have no children when no registry scan has been run |
| Affected component | `digital_twin.py` — `_build_hierarchy()` |
| Proposed correction | None — this is honest behavior. Metadata note instructs user to run `POST /api/engineering/scan` |
| Implementation status | **N/A (expected behavior)** |
| Verification evidence | Lines in `_build_hierarchy()`: `n.metadata["scan_required"] = True` and `n.metadata["note"]` set. UI shows offline banner with start command. |

---

## GAP-004 — `total_routes` Missing from Hierarchy Response

| Field | Value |
|---|---|
| Severity | Medium |
| Root cause | `/api/engineering/digital-twin/hierarchy` endpoint returns `total_nodes` and `total_edges` but not `total_routes`. Frontend reads `hier.total_routes ?? 0` → always 0. |
| Affected component | `api/routes.py` — `digital_twin_hierarchy()` |
| Proposed correction | Query registry inventory for routes count and include `total_routes` in response |
| Implementation status | **FIXED** |
| Verification evidence | Line 726: `"total_routes": len(reg_inv.get("routes", []))` added. Diagnostics clean. |

---

## GAP-005 — No Test File for Module 10 (Digital Twin)

| Field | Value |
|---|---|
| Severity | Medium |
| Root cause | No `test_digital_twin.py` or equivalent exists in `tests/` or `intelligence/tests/` |
| Affected component | Entire Module 10 |
| Proposed correction | Create `tests/test_digital_twin.py` with tests for hierarchy builder, module health, timeline builder |
| Implementation status | **OPEN** — requires new test file creation (not part of verification scope) |

---

## GAP-006 — Timeline Empty if Monitor Never Ran

| Field | Value |
|---|---|
| Severity | Low |
| Root cause | Expected behavior — `monitor_events` table empty if monitor.py has never been run |
| Affected component | `digital_twin.py` — `_build_file_changes()` |
| Proposed correction | None — empty timeline is honest. UI shows "No timeline events yet." |
| Implementation status | **N/A (expected behavior)** |

---

## GAP-007 — `calls` and `tests` Edge Types Never Produced

| Field | Value |
|---|---|
| Severity | Medium |
| Root cause | Backend `_build_hierarchy()` produces `contains`, `imports`, and `depends_on` edges but not `calls` or `tests`. The frontend defines colors for these edge types in the legend. |
| Affected component | `digital_twin.py` — `_build_hierarchy()` (backend); `dashboard.html` — `SIC_EDGE_COLOR` (frontend legend) |
| Proposed correction | Add call-graph analysis to produce `calls` edges; add test-association analysis for `tests` edges. This requires new backend analysis logic. |
| Implementation status | **OPEN** — requires new backend analysis feature (out of scope for verification) |

---

## GAP-008 — Header LIVE Indicator Set Before SSE Open

| Field | Value |
|---|---|
| Severity | Low |
| Root cause | `sicSetSync('live')` is called at end of `loadDigitalTwinPage()` after successful HTTP hierarchy fetch, not after SSE `open` event |
| Affected component | `dashboard.html` — `loadDigitalTwinPage()` |
| Proposed correction | Could defer header LIVE to SSE `open` callback, but this would delay user feedback. Current behavior is acceptable — SSE reconnects automatically. |
| Implementation status | **OPEN (accepted)** — cosmetic inaccuracy |

---

## GAP-009 — No SSE Heartbeat

| Field | Value |
|---|---|
| Severity | Low |
| Root cause | `/api/intelligence/stream` does not send periodic `: ping\n\n` comments to keep connection alive through proxies |
| Affected component | `agent/src/server.js` — SSE handler |
| Proposed correction | Add `setInterval(() => res.write(': ping\n\n'), 15000)` in the SSE handler |
| Implementation status | **OPEN** — low priority, only matters behind strict proxies |

---

## GAP-010 — SSE File-Change Parsing Reads Wrong Field Path

| Field | Value |
|---|---|
| Severity | **High** |
| Root cause | `monitor_events` table stores `changed_files` as a top-level column. Frontend reads `raw.details.changed_files` which is `undefined` → files array always empty → file change events silently dropped from SIC timeline |
| Affected component | `dashboard.html` — `sicConnectSSE()` `onMsg` handler (SIC) AND `normalizeIntelEvent()` (Intelligence page) |
| Proposed correction | Read `raw.changed_files` first, fall back to `raw.details.changed_files` for backward compatibility |
| Implementation status | **FIXED** |
| Verification evidence | Line 2668 (Intelligence page): `raw.changed_files || (raw.details && raw.details.changed_files) || []`; Line 4017 (SIC): same pattern. Diagnostics clean. |

---

## GAP-011 — No Concurrent Refresh Guard

| Field | Value |
|---|---|
| Severity | Low |
| Root cause | `sicSilentRefresh()` has no lock — two parallel fetches could race if the 30s timer fires during a slow refresh |
| Affected component | `dashboard.html` — `sicSilentRefresh()` |
| Proposed correction | Add a `sicRefreshing` boolean guard |
| Implementation status | **OPEN** — unlikely to occur with local network latency |

---

## GAP-012 — Search Clear Does Not Auto-Collapse Tree

| Field | Value |
|---|---|
| Severity | Low |
| Root cause | `sicSearch()` force-expands all nodes when a query is active, but clearing the search does not restore the default collapse level |
| Affected component | `dashboard.html` — `sicSearch()` |
| Proposed correction | When query is empty, call `sicCollapseToModules()` |
| Implementation status | **OPEN** — minor UX issue |

---

## GAP-013 — Windows Path Splitting in Timeline Matching

| Field | Value |
|---|---|
| Severity | Low |
| Root cause | `relPath.split('/').pop()` does not split on backslashes; Windows paths use `\` |
| Affected component | `dashboard.html` — `sicPopulateInspect()` Events tab |
| Proposed correction | Use `relPath.split(/[/\\]/).pop()` |
| Implementation status | **OPEN** — minor edge case |

---

## GAP-014 — Display Override on Dependency/Timeline Views

| Field | Value |
|---|---|
| Severity | N/A |
| Root cause | Initially flagged as potential issue but resolved on closer inspection — `sicSetView()` correctly sets `display:flex/none` |
| Affected component | `dashboard.html` — `sicSetView()` |
| Proposed correction | None needed |
| Implementation status | **RESOLVED (false positive)** |

---

## GAP-015 — No Responsive Layout for Tablet/Mobile

| Field | Value |
|---|---|
| Severity | Medium |
| Root cause | `.sic-body` uses fixed-width sidebars (220px + 260px) with no `@media` breakpoint to collapse them on narrow viewports |
| Affected component | `dashboard.html` — SIC CSS |
| Proposed correction | Add `@media(max-width:900px)` rules to stack sidebars vertically or hide them |
| Implementation status | **OPEN** — SIC is a desktop dashboard; mobile responsive design is out of scope for verification |

---

## GAP-016 — Duplicate EventSource When Visiting Digital Twin Before Intelligence

| Field | Value |
|---|---|
| Severity | Low |
| Root cause | When `intelSSE` is undefined, SIC creates its own EventSource but does not assign it to `intelSSE`. If Intelligence page loads later, it creates a second connection. |
| Affected component | `dashboard.html` — `sicConnectSSE()` |
| Proposed correction | Assign the created EventSource to `intelSSE` for reuse |
| Implementation status | **OPEN** — minor resource waste, no functional impact |
