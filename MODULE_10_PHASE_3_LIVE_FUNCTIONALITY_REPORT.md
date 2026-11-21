# MODULE 10 — PHASE 3: LIVE FUNCTIONALITY REPORT

**Date:** 2026-11-18  
**Method:** Static code inspection of `sicConnectSSE()`, `sicSilentRefresh()`, `server.js` SSE handler

---

## A. SSE Connection — `sicConnectSSE()`

### Source

```js
function sicConnectSSE() {
  const source = (typeof intelSSE !== 'undefined' && intelSSE) || (() => {
    try { return new EventSource(`/api/intelligence/stream?t=${encodeURIComponent(TOKEN)}`); }
    catch (_) { return null; }
  })();
  ...
}
```

### Authentication

The SSE endpoint `/api/intelligence/stream` is protected by the standard `auth !== token` check in `server.js`. The token is passed as a URL query param `?t=TOKEN`. ✓

### SSE Reuse

SIC reuses `intelSSE` if the Intelligence page has already opened it. This avoids a duplicate EventSource. ✓

**Gap (GAP-001 — previously noted):** When the user navigates away from Digital Twin and back, `addEventListener('monitor_event', onMsg)` is added again to the same EventSource without removing the previous one. After N navigations, N handler instances fire on each event, causing N duplicate timeline insertions.

### Connection State Indicator Accuracy

`sicConnectSSE()` sets the timeline dot to green (`#00cc88`) on the `open` event and amber on `error`. However:

- The **header sync dot** (`sic-sync-dot` / `sic-sync-label`) is set to LIVE by `sicSetSync('live')` at the end of `loadDigitalTwinPage()` — this happens regardless of whether the SSE connection actually opened.
- If the Python engineering agent is offline, the hierarchy fetch fails → `sicSetSync('offline')` is called correctly. ✓
- If the hierarchy succeeds but SSE fails (e.g., `/api/intelligence/stream` has a problem), the header shows LIVE but the timeline dot shows amber. This is a minor inconsistency.

**Gap (GAP-008):** The header LIVE indicator is set after a successful HTTP hierarchy fetch, not after confirmed SSE open. These are two different connections. Header says LIVE while SSE may be disconnected.

**Severity:** Low — cosmetic inaccuracy.

---

## B. Server-Side SSE — `/api/intelligence/stream` in `server.js`

```js
if (p === "/api/intelligence/stream") {
  res.writeHead(200, { "content-type": "text/event-stream", ... });
  res.write(": connected\n\n");
  let lastEventId = 0;
  const intervalMs = 3000;
  const poll = () => { ... http.request to :8180 ... };
  const timer = setInterval(() => {
    if (res.destroyed) { clearInterval(timer); return; }
    poll();
  }, intervalMs);
  poll();
  req.on("close", () => clearInterval(timer));
  return;
}
```

### Event Parsing

The server polls `/api/engineering/monitor/events?limit=20` every 3 seconds. It tracks `lastEventId` to send only new events. Events are emitted as `event: monitor_event\ndata: ...\n\n`. ✓

### Reconnection Behavior

If the Python server is not running, `poll()` catches the error silently and keeps the SSE connection open to the browser. The browser stays connected but receives no data — no spurious disconnects. ✓

### Resource Cleanup

`req.on('close', () => clearInterval(timer))` — cleanup on client disconnect. ✓

**Gap (GAP-009):** `res.destroyed` check prevents writes to closed responses, but there is no explicit SSE heartbeat (no `: ping\n\n` sent on idle). Some proxies/firewalls close idle SSE connections after 60-90 seconds. The engineering agent server not running does not send heartbeats, so the browser may consider the connection dropped after a proxy timeout.

**Severity:** Low — only matters behind strict proxies.

---

## C. File Change Events

Frontend `onMsg` handler in `sicConnectSSE()`:

```js
const files = (raw.details && raw.details.changed_files) || [];
files.forEach(f => {
  const fp = typeof f === 'string' ? f : (f.path || '');
  if (!fp) return;
  sicTimeline.unshift({ type:'file_change', ... file_path: fp });
});
```

The monitor event structure from `monitor.py` stores `changed_files` in the `details` column as JSON. The `/monitor/events` endpoint returns `details` as a parsed dict. So `raw.details.changed_files` would need to be an array.

**Gap (GAP-010):** The monitor event `details` field structure is `{ "changed_files": [...], ... }` per `monitor.py`'s `_record_event()`. However, the Node.js SSE bridge reads from `/api/engineering/monitor/events` and emits the entire row as `data`. The `details` field inside `raw` is the parsed dict. So `raw.details.changed_files` is correct — **if** the Python `details` JSON has a `changed_files` key.

Inspection of `monitor.py` `record_event()` shows the event stores:
```python
"changed_files": [{"path": f.relative_path, "type": f.change_type.value, ...}]
```

This is stored as a top-level column (`changed_files`), not inside `details`. The SSE bridge emits the whole row, so the frontend receives `raw.changed_files` as an array — **not** `raw.details.changed_files`.

**This is a confirmed bug:** File change events from SSE will never populate file paths in the SIC timeline, because the frontend reads `raw.details.changed_files` but the data is at `raw.changed_files`.

**Gap (GAP-010):** SSE file-change parsing reads wrong field path.  
**Severity:** High — live file change events silently dropped from SIC timeline.

---

## D. Silent Refresh — `sicSilentRefresh()`

```js
async function sicSilentRefresh() {
  try {
    const hier = await api('/api/engineering/digital-twin/hierarchy');
    if (!hier || hier.error) return;
    sicNodes = hier.nodes || [];
    sicEdges = hier.edges || [];
    sicUpdateStats(hier);
    sicRenderTree();
    try { sicModules = await api('/api/engineering/digital-twin/module-health'); } catch (_) {}
    await sicFetchTimeline();
    // ... render all panels
    sicSetSync('live', new Date().toLocaleTimeString());
  } catch (_) {}
}
```

### All Endpoints Refreshed

- Hierarchy ✓
- Module health ✓
- Timeline ✓
- All render functions called ✓

### No Loading Flash

Refresh replaces state variables then rerenders — no spinner shown. ✓

### Failed Requests

If hierarchy fails: outer `catch` swallows silently, existing data remains. ✓  
If module health fails: inner `try/catch` swallows, existing `sicModules` retained. ✓

### Concurrent Refresh Safety

**Gap (GAP-011):** No concurrency guard. If the 30-second timer fires while a previous refresh is still running (slow network), two parallel hierarchy fetches will race. The last one to complete wins. With typical local latency this is unlikely but possible.

**Severity:** Low

---

## E. Automatic Refresh Timer

```js
if (sicRefreshTimer) clearInterval(sicRefreshTimer);
sicRefreshTimer = setInterval(() => {
  if (currentPage === 'digital-twin') sicSilentRefresh();
}, 30000);
```

- Clears previous timer before starting new ✓
- Guards with `currentPage` check ✓
- **Not cleared on page exit** (GAP-002, previously noted) ✓

---

## F. Live Synchronization Indicator vs. Connection State

| Scenario | Header Dot | Timeline Dot | Accurate? |
|---|---|---|---|
| Engineering agent offline | Offline (red) | — | ✓ |
| Agent online, SSE open | LIVE (green) | LIVE (green) | ✓ |
| Agent online, SSE error | LIVE (green) | Reconnecting (amber) | ✗ — header wrong |
| Agent online, SSE not yet opened | LIVE (green) | Connecting | ✗ — header premature |

Header indicator is set by HTTP hierarchy success, not SSE open. This is GAP-008.

---

## Phase 3 Summary

| Check | Status | Gap |
|---|---|---|
| SSE connection establishment | PASS | — |
| Token authentication | PASS | — |
| SSE reuse with Intelligence page | PASS | — |
| Duplicate listener on re-navigation | FAIL | GAP-001 |
| File change events — field path | FAIL | GAP-010 (High) |
| Runtime events display | PASS | — |
| Silent refresh completeness | PASS | — |
| Silent refresh no-flash | PASS | — |
| Failed request data preservation | PASS | — |
| 30-second timer no duplicates | PASS | — |
| Timer cleanup on exit | FAIL | GAP-002 (Low) |
| Header indicator accuracy | PARTIAL | GAP-008 (Low) |
| Concurrent refresh safety | PARTIAL | GAP-011 (Low) |
| Resource cleanup on close | PASS | — |

**Phase 3 Status: FAIL** — GAP-010 (High): file change events from SSE never reach SIC timeline due to wrong field path (`raw.details.changed_files` instead of `raw.changed_files`).
