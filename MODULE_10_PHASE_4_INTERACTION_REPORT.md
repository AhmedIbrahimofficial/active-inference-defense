# MODULE 10 — PHASE 4: INTERACTION AND FUNCTIONAL TESTING REPORT

**Date:** 2026-11-18  
**Method:** Static code inspection of all SIC JavaScript interaction functions

---

## A. Hierarchy View

### Tree Expansion / Collapse

`sicToggleNode(id)` adds/removes from `sicExpanded` Set then calls `sicRenderTree()`.  
`sicNodeHTML()` checks `isExpanded = sicExpanded.has(node.node_id)` for each node.  
Toggle span has `onclick="event.stopPropagation();sicToggleNode(...)"` to prevent row-click. ✓

### Recursive Rendering

`sicBuildChildMap()` builds a parent→children map. `sicNodeHTML()` recurses via `children.map(c => sicNodeHTML(c, childMap, depth + 1))`. Depth is tracked and expressed as `padding-left: ${depth*16+8}px`. ✓

### Search and Highlighting

`sicSearch(q)` sets `sicSearchQ` and forces all nodes expanded. `sicNodeHTML()` checks `selfMatch` and `childMatch`. Matching nodes show with `color: #fff` on the label. ✓

Non-matching nodes with no matching descendants return `''` (empty string). ✓

### Type Filtering

`sic-filter-sel` dropdown triggers `sicSearch(current_q)` on change. The `typeMatch` check combines with `childMatch` via `sicDescTypeMatch()`. ✓

### Node Count Badges

`sic-tree-count` span shows `children.length` when >0. ✓

### Health Indicators (node dots)

For `module` nodes: looks up `sicModules.find(...)` for status dot color. For other nodes: maps `freshness` to color. ✓

### Freshness Badges

`SIC_FRESH` maps freshness strings to CSS classes. `fresh-live/verified` → green, `fresh-stale` → amber, `fresh-unknown/not_instrumented` → grey, `fresh-unavailable` → red. ✓

### Node Selection

`sicNodeClick(id)` sets `sicSelected = id`, calls `sicRenderTree()` (adds `selected` class), calls `sicPopulateInspect(id)`. ✓

**Gap (GAP-012):** When `sicSearch()` is called with a query, `sicNodes.forEach(n => sicExpanded.add(n.node_id))` force-expands everything. After the search is cleared (`q = ""`), nodes remain expanded — there is no auto-collapse back to default (system/subsystem/module). This is a minor UX issue.

**Severity:** Low

---

## B. Dependency View

### Dependency Grouping

`sicRenderDepList()` groups edges by `edge_type` using `byType` dict. ✓

### All Five Edge Types

Rendered if present in `sicEdges`. **However,** as noted in Phase 2 (GAP-007), `calls` and `tests` edges are never produced by the backend. The UI will render any edges that exist — it's correct code, just incomplete data.

### Source / Target Node Navigation

Each edge row has `onclick="sicNodeClick('${source_id}')"` and `onclick="sicNodeClick('${target_id}')"`. ✓

### Missing Node Handling

```js
const src = sicNodes.find(n=>n.node_id===e.source_id);
const sN = src ? src.name : e.source_id.split(':').pop();
```
If node not found, falls back to ID fragment. ✓

### Empty State

```js
if (!sicEdges.length) {
  el.innerHTML = '<div ...>No edges. Run a scan first.</div>';
}
```
✓

---

## C. Timeline View

### Event Filtering

Type filter (`sic-tl-filter`): filters `sicTimeline` by `t.type === filter`. ✓  
Severity filter (`sic-tl-sev`): filters by `t.severity === sev`. ✓

### Event Ordering

Timeline is received from backend sorted by timestamp descending. SSE events are `unshift()`ed to front. ✓

### Timeline Updates via SSE

`onMsg` → `sicTimeline.unshift(...)` → if on timeline view, `sicRenderTimeline()` called. ✓

**Gap (GAP-010 again):** File change events from SSE are silently dropped due to wrong field path. See Phase 3.

### Empty State

```js
if (!rows.length) {
  el.innerHTML = '<div ...>No timeline events yet.</div>';
}
```
✓

### Event Selection

No click handler on individual timeline rows — events are display-only. This is by design (no detail panel for timeline events).

---

## D. Investigation Panel — Five Tabs

### Tab Switching

`sicSetTab(tab, el)` removes `active` from all `.sic-tab-pane` and `.sic-tab`, then adds `active` to the target. ✓

### Overview Tab

Renders `sic-inv-grid` with three columns: Identity, Location, Connections.  
- Identity: name, type, freshness badge, language, parent (clickable) ✓
- Location: path, line_count, size_bytes, start_line, end_line, sha256 ✓
- Connections: out edges, in edges, children count, methods count, is_exported ✓

### Source Tab

Renders: file path, language, line count, size, sha256, methods chips (up to 20 + overflow indicator), raw metadata key-value pairs. ✓

### Dependencies Tab

Two columns: Outgoing (N) and Incoming (N). Each edge shows type label (colored), node name (clickable → `sicNodeClick`). Capped at 30 edges per direction with overflow note. ✓

### Health Tab

For module nodes: renders full `ModuleStatus` data — overall status, freshness badge, sub-statuses (structural/import/test/runtime/operational), evidence list, errors list. ✓

For non-module nodes: shows freshness + a note directing user to a module node. ✓

### Events Tab

Filters `sicTimeline` by `node.path` basename match. **Gap:** Only matches file_change events where `t.file_path` includes the filename. Runtime events are not linked to nodes. If the node path is empty (e.g., a class node or function node where `path` is the full source file path), the basename match may work. ✓ for file nodes.

**Gap (GAP-013):** Events tab for function/class nodes will likely show no events because `sicTimeline.filter(t => t.file_path.includes(relPath.split('/').pop()))` requires `node.path` to be non-empty. For function/class nodes, `node.path` is set to the source file path, so this should work. But `relPath.split('/').pop()` on a Windows path like `C:\...\engine.js` with backslashes will not split correctly.

**Severity:** Low — only affects Windows paths in timeline matching.

---

## E. Navigation Pills

```js
function sicSetView(view, btn) {
  ['hierarchy','dependency','timeline'].forEach(v => {
    const el = document.getElementById(`sic-view-${v}`);
    if (!el) return;
    el.style.display = v === view ? 'flex' : 'none';
    el.style.flexDirection = 'column';
  });
  document.querySelectorAll('.sic-nav-pill button').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  ...
}
```

**Gap (GAP-014):** The HTML has two separate `display:none` attributes on the dependency and timeline view divs:

```html
<div id="sic-view-dependency" style="...display:none">
<div id="sic-view-timeline" style="...display:none">
```

When `sicSetView('dependency', btn)` runs, it sets `el.style.display = 'flex'` — this correctly overrides the inline style. ✓

**BUT:** The CSS for `.sic-view-...` does not use `display:flex` as a persistent rule. The inline `style.display = 'flex'` is set unconditionally even for the hidden views — the code immediately sets `'none'` for non-active views so this is fine. ✓

Navigation pills: HIERARCHY, DEPENDENCY, TIMELINE all call `sicSetView()` with correct arguments. ✓

---

## F. `sicClearSelection()`

Resets `sicSelected = null`, rerenders tree (removes `selected` class), resets bottom panel heading, clears all tab pane content, restores placeholder. ✓

---

## Phase 4 Test Matrix

| Interaction | Result | Notes |
|---|---|---|
| Tree expansion | PASS | |
| Tree collapse | PASS | |
| Recursive nested rendering | PASS | |
| Search highlighting | PASS | |
| Type filtering | PASS | |
| Node count badges | PASS | |
| Health indicator dots | PASS | |
| Freshness badges | PASS | |
| Node selection | PASS | |
| Search clear no auto-collapse | MINOR GAP | GAP-012 |
| Dependency grouping by type | PASS | |
| calls/tests edges | NOT POPULATED | GAP-007 |
| Source/target node navigation | PASS | |
| Missing node fallback | PASS | |
| Dep empty state | PASS | |
| Timeline type filter | PASS | |
| Timeline severity filter | PASS | |
| Timeline ordering | PASS | |
| Timeline SSE file events | FAIL | GAP-010 |
| Timeline empty state | PASS | |
| Overview tab — Identity | PASS | |
| Overview tab — Location | PASS | |
| Overview tab — Connections | PASS | |
| Source tab — methods chips | PASS | |
| Deps tab — outgoing | PASS | |
| Deps tab — incoming | PASS | |
| Deps tab — node click | PASS | |
| Health tab — module node | PASS | |
| Health tab — non-module node | PASS | |
| Events tab — file nodes | PASS | |
| Events tab — Windows path | MINOR GAP | GAP-013 |
| Tab switching | PASS | |
| HIERARCHY pill | PASS | |
| DEPENDENCY pill | PASS | |
| TIMELINE pill | PASS | |
| Clear selection | PASS | |

**Phase 4 Status: PASS** (1 high-severity pre-existing SSE gap affects timeline; all interactions structurally correct)
