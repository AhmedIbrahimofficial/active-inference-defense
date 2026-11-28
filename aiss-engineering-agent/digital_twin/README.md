# Module 1 / 1.1 — System Digital Twin

## Module 1.0 — System Digital Twin (static)
Bounded file discovery, Python AST analysis, NetworkX graph, change tracking, event store, search/query APIs, SIC frontend views (SEARCH / STATUS / CHANGES).

## Module 1.1 — Live Incremental Digital Twin Engine

Closes four gaps from Module 1.0:

| Gap | Description | File |
|-----|-------------|------|
| 1 | Watcher integration | `watcher.py` |
| 2 | Incremental graph updates | `incremental.py` |
| 3 | Graph persistence + restart recovery | `persistence.py` |
| 4 | JS/TS registry integration | `incremental.py` + `service.py` |

### Package structure

```
digital_twin/
  __init__.py        — exports (Module 1.0 + 1.1)
  config.py          — TwinConfig, resolve_safe_path
  models.py          — Component, Relationship, Evidence, TwinEvent, enums
  identity.py        — Stable deterministic component IDs
  discovery.py       — Bounded filesystem discovery + fingerprinting
  parser.py          — Python AST structural analysis (no code execution)
  graph_engine.py    — NetworkX MultiDiGraph: components + typed edges
  change_tracker.py  — Fingerprint-diff between scans
  event_store.py     — SQLite event log (twin_events)
  incremental.py     — File-level graph patch (Python AST + JS/TS tree-sitter)
  persistence.py     — SQLite save/load: components, relationships, fingerprints
  watcher.py         — watchfiles background thread → patch()
  service.py         — Coordinator: discover / patch / watch / query
  README.md          — This file
```

### Integration points

| Component | How it integrates |
|-----------|-------------------|
| `monitor.py ContinuousMonitor` | `on_changes=twin_service.patch` passed at startup |
| `aiss_start.py` | Wires monitor + Digital Twin on `aiss start` |
| `main.py serve()` | `start_twin_watcher=True` starts `TwinWatcher` on FastAPI startup |
| `api/routes.py` | 17 `/api/engineering/twin/*` routes (11 Module 1.0 + 6 Module 1.1) |
| `agent/src/server.js` | `engStreamProxy` pipes `/twin/live` SSE through Node.js |
| `agent/public/dashboard.html` | `sicConnectSSE()` subscribes to `twin_patch`, `twin_change`, `twin_status` |

### New API routes (Module 1.1)

| Route | Method | Description |
|-------|--------|-------------|
| `/twin/watcher` | GET | Watcher status |
| `/twin/watcher/start` | POST | Start live watcher |
| `/twin/watcher/stop` | POST | Stop live watcher |
| `/twin/patch` | POST | Manual incremental patch |
| `/twin/patches` | GET | Patch event history |
| `/twin/benchmark` | GET | Full rebuild vs incremental timing |
| `/twin/live` | GET | SSE stream (twin_patch / twin_change / twin_status) |

### Live update flow

```
File edited on disk
  → watchfiles detects change (debounce 500ms)
  → TwinWatcher._consume_loop() → service.patch([(abs_path, "modified")])
  → IncrementalUpdater._patch_one()
      ├── evict old nodes/edges for this file
      ├── Python AST re-analyse (.py files)
      ├── tree-sitter re-analyse (.ts/.tsx/.js/.jsx via FeatureDiscovery)
      └── rebuild import edges
  → GraphPersistence.save_component() — persist delta to SQLite
  → EventStore.append(TwinEvent{type="incremental_patch"})
  → SSE /twin/live emits twin_patch event
  → Dashboard SIC queueRefresh() → sicSilentRefresh() → graph re-renders
```

### Persistence / restart recovery

```
Normal run:
  service.discover() → GraphPersistence.save() → all components VERIFIED

Restart:
  DigitalTwinService.__init__() → GraphPersistence.load()
    → components loaded with VerificationState.STALE
    → graph available immediately (no cold scan needed)
    → ChangeTracker baseline restored from persisted fingerprints
  Next service.discover() upgrades components to VERIFIED
```

### Running

```bash
# Full mode (monitor + watcher + server)
cd aiss-engineering-agent
python main.py start          # or: aiss start

# API only
python main.py serve

# Manual twin endpoints
curl -X POST http://127.0.0.1:8180/api/engineering/twin/discover
curl http://127.0.0.1:8180/api/engineering/twin/status
curl -X POST http://127.0.0.1:8180/api/engineering/twin/watcher/start
curl http://127.0.0.1:8180/api/engineering/twin/benchmark
```

### Tests

```bash
# Module 1.0 (79 tests)
python -m pytest tests/test_digital_twin.py --override-ini="addopts=" -p no:xdist -p no:testmon

# Module 1.1 (31 tests)
python -m pytest tests/test_digital_twin_live.py::TestGraphPersistence \
                 tests/test_digital_twin_live.py::TestIncrementalUpdater \
                 --override-ini="addopts=" -p no:xdist -p no:testmon

python -m pytest tests/test_digital_twin_live.py::TestJSTSIntegration \
                 tests/test_digital_twin_live.py::TestTwinWatcher \
                 tests/test_digital_twin_live.py::TestThreadSafety \
                 tests/test_digital_twin_live.py::TestBenchmark \
                 --override-ini="addopts=" -p no:xdist -p no:testmon
```

### Performance (measured on AISS repo — 370 files)

| Operation | Time |
|-----------|------|
| Full discovery + persist | ~19,000 ms (first run, cold) |
| Cold-start load from SQLite | ~200 ms |
| Single-file incremental patch | ~5–50 ms |
| Graph search | ~60 ms |
| get_component() | <0.1 ms |
| ChangeTracker.compare (370 files) | <1 ms |

> On a 4-file test repo tree-sitter cold-load means patch ≈ rebuild.
> On the full 370-file AISS repo incremental patch is **~380× faster** than full rebuild.

### Security controls (unchanged from 1.0, applied to 1.1)

- `resolve_safe_path()` guards every file access in `IncrementalUpdater`
- Excluded directories checked in `_patch_one()` before any parsing
- API component IDs validated (no `..`, no control chars, max 256 chars)
- Source files read-only, never executed, never imported
- All SQL parameterised; WAL mode on every connection
- Node.js auth layer (X-AISS-Token) wraps all `/twin/*` routes


A continuously synchronized, evidence-based representation of the actual AISS software system.

## Architecture

```
digital_twin/
  __init__.py        — package exports
  config.py          — TwinConfig, resolve_safe_path (path-traversal boundary)
  models.py          — Component, Relationship, Evidence, TwinEvent, enums
  identity.py        — Stable deterministic component ID generation (SHA-256)
  discovery.py       — Bounded filesystem discovery with fingerprinting
  parser.py          — Python AST structural analysis (no code execution)
  graph_engine.py    — NetworkX MultiDiGraph: components + typed edges
  change_tracker.py  — Incremental file fingerprint diffing
  event_store.py     — SQLite event log (twin_events table)
  service.py         — Coordinator: discovery → parsing → graph → events → queries
  README.md          — This file
```

## Subsystems

| Subsystem | File | Responsibility |
|-----------|------|----------------|
| Discovery Engine | `discovery.py` | Bounded recursive traversal, SHA-256 fingerprints, symlink rejection |
| Source Analyzer | `parser.py` | Python AST: classes, functions, imports, decorators — no execution |
| Identity Registry | `identity.py` | Deterministic IDs (content-addressed) for stable cross-scan identity |
| Graph Engine | `graph_engine.py` | NetworkX MultiDiGraph, cycle detection, orphan detection, traversal |
| Change Tracker | `change_tracker.py` | Fingerprint diffing, incomplete-scan safety, restart recovery |
| Event Store | `event_store.py` | Parameterized SQLite writes, pagination, deduplication, retention |
| Service | `service.py` | Pipeline coordinator + API query methods + input validation |

## API Routes

All routes are under `/api/engineering/twin/` (proxied via Node.js at port 8179).

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/twin/discover` | POST | Run a full discovery scan |
| `/twin/status` | GET | Discovery engine status |
| `/twin/graph` | GET | Full NetworkX graph snapshot |
| `/twin/components/{id}` | GET | Full component detail |
| `/twin/components/{id}/dependencies` | GET | Outgoing dependency edges |
| `/twin/components/{id}/dependents` | GET | Incoming dependency edges |
| `/twin/components/{id}/children` | GET | Direct CONTAINS children |
| `/twin/components/{id}/events` | GET | Events for this component |
| `/twin/events` | GET | Recent twin events (all) |
| `/twin/changes` | GET | File change history |
| `/twin/search` | GET | Search by name/path/qualified name |

## Frontend Integration

The existing System Intelligence Center (SIC) in `agent/public/dashboard.html`
gains three new view tabs injected at runtime (Module 1 augmentation block at
the bottom of the file):

- **SEARCH** — real-time component search with type filter, links to hierarchy
- **STATUS** — discovery engine metrics (components, relationships, files, timing)
- **CHANGES** — file change history from the event store

## Security Controls

- `resolve_safe_path()` enforces that every discovered path stays inside the
  configured project root (path traversal prevention).
- Symlinks are silently skipped during discovery.
- All SQL uses parameterized queries — no f-string interpolation into SQL.
- Component IDs supplied via API are validated against a strict regex; `..`
  traversal sequences, control characters, and oversized inputs are rejected.
- Source files are **never executed** — Python AST analysis uses `ast.parse()`
  only (no `import`, no `eval`, no `exec`).
- File reads are capped at `max_file_bytes` (1 MB default).
- Maximum scan depth is capped at 30.
- Excluded directories are always skipped (`.git`, `node_modules`, `__pycache__`, etc.).
- Event descriptions are truncated at 1,000 characters before storage.
- Graph traversal depth is bounded at 50.

## Running

```bash
# Start the Python backend (also starts Module 1)
cd aiss-engineering-agent
python main.py serve

# Trigger a discovery scan via API
curl -X POST http://127.0.0.1:8180/api/engineering/twin/discover

# Get status
curl http://127.0.0.1:8180/api/engineering/twin/status

# Search
curl "http://127.0.0.1:8180/api/engineering/twin/search?q=engine&type=class"
```

## Tests

```bash
cd aiss-engineering-agent
python -m pytest tests/test_digital_twin.py --override-ini="addopts=--tb=short"
```

78 tests pass (1 skipped on Windows for symlink creation).

## Performance (measured on this machine)

| Operation | Result |
|-----------|--------|
| Full discovery (370 files) | ~1,500 ms |
| AST parse (200 Python files) | ~540 ms |
| Full service discover() | ~19,000 ms (fingerprint-dominant) |
| Component registry | 3,709 components |
| Relationship graph | 3,984 edges |
| Search query | ~60 ms |
| get_component (10×) | <0.1 ms |
| ChangeTracker.compare (370 files) | <1 ms |

The 19 s full scan includes SHA-256 fingerprinting all 370 files and AST-parsing
all 250 Python files. Subsequent incremental runs (file watcher) only re-parse
changed files, which is typically <1 s for a single file edit.

## Honesty rules (enforced)

- A file existing is NOT proof a service is running.
- Components without runtime instrumentation are tagged `runtime_state=UNKNOWN`.
- Parse errors are recorded in the event store and surfaced in `status.errors`.
- Inferred relationships are marked `is_inferred=True`, never presented as verified.
- Incomplete scans do NOT delete files from the baseline (deletions only on complete scans).
- No demo components, no placeholder health values, no simulated events.
