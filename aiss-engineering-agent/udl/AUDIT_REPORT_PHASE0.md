# AISS UDL — Phase 0 Independent Baseline Audit Report

**Auditor:** Principal Security Systems Engineer (AI-assisted)
**Date:** 2026-11-21
**Scope:** Complete UDL implementation, Node.js integration, dashboard SSE path, tests, configuration, lifecycle.
**Method:** Direct source inspection of every UDL file, Node.js server.js, store.js, server-attacks.js, all test files, config.py, main.py, monitor.py, orchestrator.py, pyproject.toml, requirements.txt, and the coverage report.

---

## 1. Architecture Inventory

### 1.1 Core Infrastructure

| Component | File | Tables | Purpose |
|-----------|------|--------|---------|
| UDLCore | `udl/udl_core.py` | — | Orchestrator: creates, wires, and manages all 10 subsystems. Lifecycle (start/stop), emergency stop, status. |
| UDLStore | `udl/store.py` | `udl_incidents`, `udl_incident_correlations`, `udl_security_state`, `udl_response_workflows`, `udl_module_health`, `udl_emergency_stop` | Shared SQLite persistence for cross-subsystem data. |
| EventBus | `udl/events/bus.py` | `udl_events` | SQLite-backed append-only event transport with in-process pub/sub. |
| Event Models | `udl/events/models.py` | — | `UnifiedSecurityEvent`, `SecurityState`, `ModuleHealthRecord`, enums. Schema v1.0.0. |
| PolicyStore | `udl/policy/store.py` | `udl_policy_audit`, `udl_permissions` | Central policy evaluation with 4 permission levels and immutable audit trail. |
| Policy Models | `udl/policy/models.py` | — | `PolicyRequest`, `PolicyDecision`, `AuditRecord`. |
| API Routes | `udl/api/routes.py` | — | 12 FastAPI endpoints under `/api/udl/`. |

### 1.2 Subsystems

| # | ID | Name | File | Background Thread | SQLite Tables |
|---|-----|------|------|-------------------|--------------|
| 1 | ZTAC | Zero-Trust Access Control | `subsystems/ztac/engine.py` | No (passive) | `ztac_protected_resources`, `ztac_access_audit` |
| 2 | ETD | Endpoint Threat Defense | `subsystems/etd/engine.py` | Yes (monitor + health) | `etd_process_observations`, `etd_behavior_findings`, `etd_sensor_health` |
| 3 | DPPG | Data Protection & Privacy Guard | `subsystems/dppg/engine.py` | Yes (scan loop, conditional) | `dppg_data_assets`, `dppg_integrity_records`, `dppg_access_events`, `dppg_exposure_findings` |
| 4 | NDI | Network Defense Intelligence | `subsystems/ndi/engine.py` | Yes (monitor loop) | `ndi_connections`, `ndi_findings`, `ndi_enforcement_records` |
| 5 | ISP | Identity & Session Protection | `subsystems/isp/engine.py` | Yes (monitor loop) | `isp_auth_events`, `isp_sessions`, `isp_findings` |
| 6 | ASM | Attack Surface Management | `subsystems/asm/engine.py` | Yes (scan loop) | `asm_software_inventory`, `asm_service_inventory`, `asm_vulnerability_findings`, `asm_config_findings` |
| 7 | ATAE | AI Threat Analysis Engine | `subsystems/atae/engine.py` | Yes (analysis loop) | `atae_normalized_events`, `atae_hypotheses` |
| 8 | TCE | Threat Containment Engine | `subsystems/tce/engine.py` | No (passive) | `tce_incidents`, `tce_containment_plans`, `tce_containment_actions` |
| 9 | DRR | Data Recovery & Resilience | `subsystems/drr/engine.py` | Yes (verify loop) | `drr_assets`, `drr_backup_records`, `drr_integrity_records`, `drr_recovery_points`, `drr_restore_authorizations`, `drr_restore_executions`, `drr_audit` |
| 10 | USR | Unified Security Response | `subsystems/usr/engine.py` | No (event-driven) | Uses shared UDLStore tables |

### 1.3 Node.js Integration

| Component | File | Purpose |
|-----------|------|---------|
| HTTP Server | `agent/src/server.js` | Express-free HTTP server on configurable port. SSE streams, API routes, engineering proxy, UDL SSE bridge. |
| JSON Store | `agent/src/store.js` | Append-only JSON file store (`~/.aiss/db.json`). 4-second save interval. |
| Attack Simulator | `agent/src/server-attacks.js` | Attack simulation endpoints (port scan, process injection, etc.). |

---

## 2. Execution and Dependency Map

### 2.1 Startup Sequence (main.py → serve())

```
main.py serve()
  → UDLCore() __init__
    → EventBus(db_path)
    → PolicyStore(db_path, event_bus)
    → UDLStore(db_path)
    → ZeroTrustAccessControl(db_path, event_bus, policy_store)
    → EndpointThreatDefense(db_path, event_bus, policy_store)
    → DataProtectionPrivacyGuard(db_path, event_bus, policy_store, watched_dirs)
    → NetworkDefenseIntelligence(db_path, event_bus, policy_store)
    → IdentitySessionProtection(db_path, event_bus, policy_store)
    → AttackSurfaceManagement(db_path, event_bus, policy_store)
    → AIThreatAnalysisEngine(db_path, event_bus, policy_store)
    → ThreatContainmentEngine(db_path, event_bus, policy_store)
    → DataRecoveryResilience(db_path, event_bus, policy_store)
    → UnifiedSecurityResponse(event_bus, policy_store, udl_store)
  → UDLCore.start()
    → ETD.start()       [background thread: process monitoring]
    → NDI.start()       [background thread: connection monitoring]
    → ISP.start()       [background thread: privilege + credential checks]
    → DPPG.start()      [conditional: only if watched_dirs non-empty]
    → ASM.start()       [background thread: inventory scanning]
    → DRR.start()       [background thread: backup verification]
    → ATAE.start()      [background thread: analysis + subscribes to all 9 subsystems]
    → USR.start()       [subscribes to all 9 subsystems + self]
    → USR.update_security_state()  [initial SecurityState snapshot]
  → init_udl(event_bus, policy_store, udl_store)  [module-level globals for API routes]
  → app.include_router(udl_router)
  → app.state.udl = udl
  → @app.on_event("shutdown") → udl.stop()
```

**Note:** ZTAC and TCE are not started (no `start()` called in `UDLCore.start()`). They are passive/policy-only subsystems. ZTAC has no `start()` method. TCE has no `start()` method.

### 2.2 Event Flow

```
Subsystem Engine → EventBus.publish(UnifiedSecurityEvent)
  → Pydantic re-validation
  → Idempotency check (in-memory set, max 10,000)
  → SQLite INSERT OR IGNORE (append-only audit log)
  → In-process delivery to subscribers
    → ATAE._on_event()     [buffers for analysis]
    → USR._handle_event()  [correlation, incident creation, security state update]
```

### 2.3 SSE Integration Path

```
Python UDL (port 8180)
  /api/udl/state    → UDLStore.get_latest_security_state()
  /api/udl/events   → EventBus.get_events()
      ↑ polled every 5 seconds by Node.js
Node.js (configurable port, e.g., 3210)
  /api/udl/stream   → polls Python /api/udl/state + /api/udl/events
    → emits SSE: event: udl_state / event: udl_event
    → tracks udlConnected flag (connection health)
    → tracks udlStateDelivered flag (delivery health)
Dashboard (browser)
  EventSource("/api/udl/stream") → receives udl_state + udl_event SSE
```

### 2.4 Dependency Graph

```
config.py ← (imported by every component for db_path)
EventBus ← PolicyStore, all 10 subsystems
PolicyStore ← all 10 subsystems
UDLStore ← USR, shared persistence
psutil ← ZTAC, ETD, NDI, ISP, ASM, TCE
networkx ← NDI, ATAE (optional, degrades gracefully)
```

---

## 3. Feature Implementation Classification

### Maturity Level Definitions
- **LEVEL 0** — Missing: no code exists.
- **LEVEL 1** — Scaffold: interface or stub only, no functional behavior.
- **LEVEL 2** — Basic implementation: functional code but not integrated.
- **LEVEL 3** — Functionally integrated: wired into the system, produces/consumes events.
- **LEVEL 4** — Resilience and security verified: tested under fault conditions, verified behavior.
- **LEVEL 5** — Evidence-backed advanced maturity: independently verified with runtime evidence.

### 3.1 Core Infrastructure

| Component | Level | Assessment |
|-----------|-------|------------|
| EventBus | **3** | Real SQLite-backed pub/sub with Pydantic validation, idempotency, append-only audit log. Persists before delivery. In-memory idempotency cache bounded at 10,000. Thread-safe with locks. No SSE streaming endpoint (events are polled via REST). No replay mechanism. No backpressure handling. No subscriber failure isolation beyond try/except logging. |
| PolicyStore | **3** | Real 4-level permission system (read_only, assisted, controlled_auto, restricted). Audit-first design (writes audit record before returning decision). Publishes POLICY_VIOLATION events. However: no policy versioning, no policy conflict detection beyond risk_level checks, no OPA integration despite docstring claim, `ESCALATE` decision type is defined but never produced by `evaluate()`. |
| UDLStore | **3** | Real SQLite persistence for incidents, security state, module health, emergency stop. WAL mode. Proper JSON serialization. No retention policy. No state reconciliation. No corruption detection. |
| UDLCore | **3** | Real orchestrator with lifecycle management, emergency stop, status. Each subsystem start is wrapped in try/except (fail-safe). However: no partial startup recovery, no restart-from-failed-state, stop() calls drr.close() twice (once in loop, once in cleanup). |

### 3.2 Subsystems

| # | Subsystem | Level | Assessment |
|---|-----------|-------|------------|
| 1 | ZTAC | **3** | Real default-deny access control. Protected resource registry, psutil process context collection, executable hash verification, policy evaluation integration, full audit trail, event publishing. **Defect:** creates a new `UDLStore(self._db_path)` on every `evaluate()` call and never closes it (resource leak). No policy versioning. No context-aware authorization beyond PID/identity/exe_path. `access_type` is passed as `access_{type}` to PolicyStore, which is not in `_MODIFICATION_ACTIONS`, so ZTAC policy evaluations always bypass the modification-action check. |
| 2 | ETD | **3** | Real continuous monitoring with two background threads (monitor + health). 7 built-in content detection rules (PowerShell encoded, download-execute, reverse shell, ransomware note, keylogger, double extension, hardcoded secret). Process observation collection via psutil. Behavior finding persistence and event publishing. Sensor health tracking with consecutive failure counting and graceful degradation (emits sensor failure after 3 failures). File scanning limited to 512KB text files. No YARA-X integration despite docstring claim (uses built-in regex rules only). Only persists top 50 processes by memory. |
| 3 | DPPG | **3** | Real data classification and integrity monitoring. 5 classification rules (password/secret patterns, .env/.pem/.key extensions, SSN/credit card patterns, .db/.sqlite extensions, internal/confidential markers). SHA-256 integrity checking with mismatch detection. Access event recording. Exposure finding emission for unauthorized access to confidential/secret data. Background scan loop (5-minute interval). Conditional startup (only if watched_dirs provided). No data retention policy. No redaction of sensitive data in events (only hash truncation in integrity mismatch events). |
| 4 | NDI | **3** | Real network connection monitoring via psutil. Suspicious port detection (6 known C2/RAT ports). NetworkX relationship graph for topology. Connection deduplication (bounded set at 5,000). Finding persistence and event publishing. **Limitations:** No DNS observation (despite EventType.DNS_OBSERVED defined). No outbound traffic baselining. No threat feed integration. The benign-process unusual-port check is a no-op (pass statement). No actual network enforcement (enforcement records table exists but is never written). |
| 5 | ISP | **3** | Real identity and session monitoring. Authentication event recording with brute-force detection (5 failures in 60 seconds). Credential exposure detection (scans process cmdline for password/token patterns, never stores the credential value). Session management (register, end, list active). Privilege escalation checking exists but is essentially a no-op (tracks elevated processes but does not emit findings). Finding persistence and event publishing. No session expiration enforcement. No session token validation. No concurrent session limit. |
| 6 | ASM | **3** | Real attack surface inventory. Software inventory via `pip list --format=json`. Service inventory via psutil listening ports. Vulnerability assessment via `pip-audit` (gracefully handles missing pip-audit). Configuration assessment: firewall status (Windows netsh), admin/root check. Finding persistence and event publishing. **Limitations:** No OSV integration (docstring claims it). pip-audit CVSS extraction is incomplete (always 0.0). Config assessment is basic (2 controls only). No asset ownership tracking. No inventory freshness tracking. Uses `INSERT OR REPLACE` with new UUID each scan (duplicates software entries across scans). |
| 7 | ATAE | **3** | Real threat correlation and hypothesis generation. Subscribes to all 8 other subsystems (not USR or self). Event buffering with bounded lock. NetworkX threat graph (bounded at 10,000 nodes with eviction). Correlation by correlation_id. Hypothesis generation with confidence scoring (source count × 0.3 + high-severity count × 0.15, capped at 1.0). Explanation building requires ≥2 evidence records. Status tracking (active, explained, unexplained, resolved). **Key safety rule respected:** no ContainmentAction triggered automatically. **Limitations:** Confidence formula is simplistic. No hypothesis contradiction detection. No model dependency isolation (deterministic only, no AI model used despite name). No hallucination risk (no AI model). No decision reproducibility (confidence depends on event buffer timing). |
| 8 | TCE | **3** | Real typed containment with policy authorization. 6 action types in catalogue (suspend_process, terminate_process, quarantine_file, block_network, alert, isolate_endpoint). No arbitrary shell commands. Policy evaluation before authorization. Pre-action state capture for rollback. Post-action verification. Reversal support (resume process, restore quarantined file). Full event publishing (executing, completed, failed, escalate, released). **Limitations:** `MAX_AUTO_PROCESSES = 1` is defined but never enforced. No timeout on action execution. No partial completion handling. `block_network` and `isolate_endpoint` are no-ops (record only, no actual enforcement). `isolate_endpoint` always returns success without doing anything. No human authorization workflow (authorize_action just checks policy). |
| 9 | DRR | **3** | Real backup and recovery system. Asset registration. Backup creation with SHA-256 integrity verification. Recovery point grouping. Background verification loop (24-hour interval). Restore with authorization (consumable, one-time). Post-restore hash verification. Immutable audit log. Event publishing. **Limitations:** No backup retention policy (backups accumulate indefinitely). No backup encryption. No corruption detection beyond hash mismatch. No recovery checkpoint system. No recovery test reproducibility. `verify_all_backups` runs every 24 hours but doesn't update the `verified` flag in `drr_backup_records`. |
| 10 | USR | **3** | Real coordination layer. Subscribes to all 9 subsystems + self. Event correlation by correlation_id. Incident creation for HIGH/CRITICAL findings (with duplicate prevention). SecurityState calculation (posture: secure/elevated/critical, risk_level: low/medium/high/critical). SSE integration health tracking (connection + delivery tracked separately per spec). Module health persistence. Emergency stop awareness. **Limitations:** No response workflow orchestration (table exists but never written). No incident aggregation beyond correlation_id matching. No contradictory subsystem report handling. No failure propagation handling. SecurityState can report "secure" when subsystems haven't reported (health_track starts empty). |

### 3.3 SSE Integration

| Component | Level | Assessment |
|-----------|-------|------------|
| Python UDL API | **3** | REST endpoints for state and events exist. No SSE endpoint in Python (Node.js polls REST). No WebSocket. |
| Node.js UDL Bridge | **3** | Polls Python `/api/udl/state` and `/api/udl/events` every 5 seconds. Emits `udl_state` and `udl_event` SSE events. Tracks `udlConnected` (connection health) and `udlStateDelivered` (delivery health). Emits `udl_disconnected` events on connection loss. **Limitations:** Polling, not push (5-second latency). No event ordering guarantees. Event deduplication uses `event_id` but event_ids are UUIDs (string), not incrementing numbers — the numeric comparison `eid > udlLastEventId` is always false, so ALL events are re-sent every poll cycle. No backoff on connection failure. No retry logic. Does NOT call `usr.set_sse_active()` or `usr.mark_sse_delivered()` — the SSE health tracking in USR is never activated from the Node.js side. |
| Dashboard | **2** | Dashboard HTML exists but SSE consumption not independently verified. |

---

## 4. Defect and Risk Register

### 4.1 Critical Defects

| ID | Component | Defect | Impact |
|----|-----------|--------|--------|
| D-CRIT-01 | EventBus | `delivered` column in `udl_events` table is never set to 1 after delivery. Events are persisted with `delivered=0` and never updated. The `idx_ue_undelivered` index is useless. | No delivery tracking. Cannot distinguish delivered from undelivered events. No replay capability. |
| D-CRIT-02 | ZTAC | `evaluate()` creates a new `UDLStore(self._db_path)` on every call and never closes it. Each call opens a new SQLite connection. | Resource leak. Under load, will exhaust file descriptors / SQLite connections. |
| D-CRIT-03 | Node.js UDL Bridge | Event deduplication compares `typeof eid === "number" && eid > udlLastEventId`, but `event_id` is a UUID string. The numeric check always fails. | Every poll cycle re-sends ALL events from the last 20 to the dashboard. Dashboard receives duplicate events every 5 seconds. |
| D-CRIT-04 | Node.js UDL Bridge | The bridge never calls `usr.set_sse_active(true)` or `usr.mark_sse_delivered()` on the Python backend. | USR's SSE integration health always reports "down" because `_sse_active` is never set to True and `_sse_state_published_count` is always 0. The spec requirement for tracking connection health and delivery health separately is implemented in USR but never activated. |
| D-CRIT-05 | pyproject.toml | `udl` is missing from `[tool.coverage.run]` source list. | UDL code coverage is never measured even if tests are written. |
| D-CRIT-06 | requirements.txt | `psutil` is missing from declared dependencies. | ZTAC, ETD, NDI, ISP, ASM, TCE all import psutil. Installation without psutil will fail at runtime. |

### 4.2 High Severity Defects

| ID | Component | Defect | Impact |
|----|-----------|--------|--------|
| D-HIGH-01 | UDLCore.stop() | Calls `self.drr.close()` in the subsystem stop loop AND in the cleanup block. DRR is stopped and closed twice. | Double-close may cause SQLite errors. The second close is caught by try/except but is still a defect. |
| D-HIGH-02 | ZTAC | `action_type` sent to PolicyStore is `access_{type}` (e.g., `access_read`), which is not in `_MODIFICATION_ACTIONS`. | ZTAC policy evaluations always fall through to the default allow path, bypassing the read_only/assisted/restricted permission checks for ZTAC. The ZTAC permission level (controlled_auto) is effectively meaningless. |
| D-HIGH-03 | PolicyStore | `ESCALATE` decision type is defined in `PolicyDecisionType` but never produced by `evaluate()`. | The escalate path is dead code. Subsystems checking for ESCALATE will never see it. |
| D-HIGH-04 | TCE | `MAX_AUTO_PROCESSES = 1` is defined but never checked or enforced. | There is no programmatic limit on the number of processes affected per automated response cycle. The safety constraint described in the docstring is not implemented. |
| D-HIGH-05 | NDI | `ndi_enforcement_records` table exists but is never written to. `_RFC1918` list is empty. | Enforcement is not implemented. The table is dead schema. |
| D-HIGH-06 | USR | `update_security_state()` sets posture to "secure" when no incidents are active and no subsystems have reported health. | A system where all subsystems are down or haven't started yet reports "secure" posture. A stale or partially unavailable system silently reports a fully healthy state. |
| D-HIGH-07 | EventBus | Idempotency cache trimming keeps "most recent half" using `list(set)[-N:]`, but sets are unordered. The "most recent" claim is incorrect. | After cache trimming, arbitrary events are evicted, not the oldest ones. Duplicate delivery may occur for evicted IDs. |
| D-HIGH-08 | ASM | `scan_software()` uses `INSERT OR REPLACE` with a new UUID per entry per scan. | Software inventory accumulates duplicates across scans. The table grows unbounded. No deduplication by name+version. |
| D-HIGH-09 | main.py | References `aiss_start.py` in CLI commands (`start` and `analyze`), but this file does not exist. | The `start` CLI command and `analyze` command will fail with `ModuleNotFoundError` / `FileNotFoundError`. |

### 4.3 Medium Severity Defects

| ID | Component | Defect | Impact |
|----|-----------|--------|--------|
| D-MED-01 | DRR | `verify_all_backups()` checks hashes but does not update the `verified` flag in `drr_backup_records`. | The `verified` column is set to 1 on creation but never updated by the verification loop. Failed verifications are not persisted. |
| D-MED-02 | ISP | `check_privilege_escalation()` identifies elevated processes but the `pass` statement means no finding is emitted. | Privilege escalation detection is a no-op. The method runs but never produces alerts. |
| D-MED-03 | ATAE | Subscribes to 8 subsystems but not to USR. USR publishes `SECURITY_STATE_UPDATED` and `MODULE_HEALTH` events. | ATAE misses USR coordination events. Threat analysis doesn't incorporate security state updates or module health degradation. |
| D-MED-04 | EventBus | `import time` and `import uuid` are imported but never used. | Dead imports. |
| D-MED-05 | DPPG | `import os` is imported twice (at top and commented at bottom). | Redundant import. Not harmful but indicates code hygiene issue. |
| D-MED-06 | NDI | `import socket` is imported but never used. | Dead import. |
| D-MED-07 | UDLCore | Uses deprecated `@app.on_event("shutdown")` in main.py. | Deprecated FastAPI pattern. Should use lifespan context manager. |
| D-MED-08 | API Routes | Module-level globals (`_event_bus`, `_policy_store`, `_udl_store`) make testing difficult. | Routes cannot be tested without monkeypatching module state. Not thread-safe for multiple app instances. |
| D-MED-09 | monitor.py | `AGENT_TEST_MAP` does not include mappings for `udl/`, `orchestrator.py`, `intelligence/`, `repair/`, `policies/`, `validation/`, or `diagnosis/`. | Changes to these files won't trigger relevant test selection in the continuous monitor. |

---

## 5. Missing Capability Register

### 5.1 Core Infrastructure Gaps

| ID | Gap | Priority |
|----|-----|----------|
| M-CORE-01 | No SSE endpoint in Python backend (Node.js polls REST) | High |
| M-CORE-02 | No event replay mechanism (cannot replay events after restart) | Medium |
| M-CORE-03 | No event retention policy (events accumulate indefinitely) | Medium |
| M-CORE-04 | No backpressure handling (slow subscribers block delivery thread) | Medium |
| M-CORE-05 | No policy versioning (policies are permission levels only, no rule versioning) | Medium |
| M-CORE-06 | No policy conflict detection (only risk_level check) | Low |
| M-CORE-07 | No state reconciliation after restart (SecurityState is recalculated from incidents only) | High |
| M-CORE-08 | No SQLite migration system (schema is CREATE IF NOT EXISTS only) | Medium |
| M-CORE-09 | No structured logging with correlation IDs | Medium |
| M-CORE-10 | No performance metrics collection | Low |

### 5.2 Subsystem Gaps

| ID | Subsystem | Gap | Priority |
|----|-----------|-----|----------|
| M-SUB-01 | ZTAC | No policy versioning for access decisions | Medium |
| M-SUB-02 | ZTAC | No request validation beyond resource path check | High |
| M-SUB-03 | ETD | No YARA-X integration (docstring claims it) | Low |
| M-SUB-04 | ETD | No file-system event monitoring (watchfiles) despite docstring implying it | Medium |
| M-SUB-05 | DPPG | No data retention policy | Medium |
| M-SUB-06 | DPPG | No sensitive data redaction in telemetry (only hash truncation) | High |
| M-SUB-07 | NDI | No DNS observation (EventType defined but never used) | Medium |
| M-SUB-08 | NDI | No outbound traffic baselining or anomaly detection | Medium |
| M-SUB-09 | NDI | No actual network enforcement (table exists, never written) | High |
| M-SUB-10 | ISP | No session expiration enforcement | High |
| M-SUB-11 | ISP | No session token validation | Medium |
| M-SUB-12 | ISP | No concurrent session limit | Medium |
| M-SUB-13 | ASM | No OSV integration (docstring claims it) | Low |
| M-SUB-14 | ASM | No asset ownership tracking | Low |
| M-SUB-15 | ASM | No inventory freshness tracking | Low |
| M-SUB-16 | ATAE | No hypothesis contradiction detection | Medium |
| M-SUB-17 | ATAE | No decision reproducibility (confidence depends on event buffer timing) | Medium |
| M-SUB-18 | TCE | No action timeout | High |
| M-SUB-19 | TCE | No partial completion handling | Medium |
| M-SUB-20 | TCE | No human authorization workflow (just policy check) | High |
| M-SUB-21 | TCE | `block_network` and `isolate_endpoint` are no-ops | High |
| M-SUB-22 | DRR | No backup retention policy | Medium |
| M-SUB-23 | DRR | No backup encryption | High |
| M-SUB-24 | DRR | No recovery test reproducibility | Medium |
| M-SUB-25 | USR | No response workflow orchestration (table exists, never written) | High |
| M-SUB-26 | USR | No incident aggregation beyond correlation_id | Medium |
| M-SUB-27 | USR | No contradictory subsystem report handling | Medium |
| M-SUB-28 | USR | No failure propagation handling | Medium |

### 5.3 SSE Integration Gaps

| ID | Gap | Priority |
|----|-----|----------|
| M-SSE-01 | USR SSE health tracking never activated from Node.js side | Critical |
| M-SSE-02 | Event deduplication broken (UUID vs numeric comparison) | Critical |
| M-SSE-03 | No reconnection retry with backoff | High |
| M-SSE-04 | No event ordering guarantees | Medium |
| M-SSE-05 | 5-second polling latency (not real-time push) | Medium |
| M-SSE-06 | No stale state detection on dashboard side | Medium |

---

## 6. Existing Test Coverage Assessment

### 6.1 Summary

- **Total existing tests:** ~119 (across 8 test files)
- **UDL test count:** 0
- **UDL coverage in pyproject.toml:** Not listed (excluded from coverage measurement)
- **Coverage report confirms:** api/routes.py at 0%, coverage_analyzer.py at 0%, no UDL files in report

### 6.2 What IS Tested

| Module | Test File | ~Tests | Coverage |
|--------|-----------|--------|----------|
| discovery/ (SourceScanner, FeatureDiscovery, RouteDiscovery, DependencyAnalyzer) | test_discovery.py | ~30 | source_scanner 65%, route_discovery 93%, feature_discovery 3.9%, dependency_analyzer 7% |
| registry/ (FeatureRegistry) | test_registry.py | ~10 | 79% |
| testing/ (TestOrchestrator, APITestRunner, BrowserTestRunner) | test_orchestrator.py, test_api_browser.py | ~21 | test_orchestrator 9%, api_test_runner 45%, browser_test_runner 25% |
| reporting/ (HealthReporter, EngineeringMemory) | test_reporting.py | ~20 | health_reporter 4.5%, engineering_memory 27.6% |
| datasets/ (Manifest, SyntheticGenerator, Extractor, LeakagePrevention) | test_datasets.py | ~18 | Not in coverage report |
| benchmark/ (BugsInPyExtractor, BenchmarkRunner) | test_benchmark.py | ~20 | Not in coverage report |
| config.py | (indirect) | — | 91.9% |

### 6.3 What Is NOT Tested (Zero Coverage)

- **Entire UDL package** (10 subsystems + EventBus + PolicyStore + UDLStore + API routes + UDLCore)
- **orchestrator.py** (17-state incident lifecycle state machine)
- **monitor.py** (only exercised by acceptance_test.py, not pytest)
- **api/routes.py** (155 statements, 0 covered — confirmed in coverage report)
- **intelligence/** (IntelligenceCore, context building, pipeline)
- **repair/** (planner, patch generator, rollback, learning)
- **policies/** (RepairPolicyEngine)
- **validation/** (ValidationEngine)
- **diagnosis/** (log analysis, root cause)
- **discovery/coverage_analyzer.py** (123 statements, 0 covered)

### 6.4 Test Infrastructure Issues

- No UDL-specific conftest.py or fixtures
- No UDL test markers in pyproject.toml
- `udl` not in coverage source list
- `psutil` not in requirements.txt (test imports will fail without it)
- acceptance_test.py is a standalone script, not part of pytest suite

---

## 7. Integration Gaps

| ID | Gap | Components Affected |
|----|-----|-------------------|
| IG-01 | USR SSE health tracking is implemented but never activated by Node.js bridge | USR, Node.js server.js |
| IG-02 | ATAE subscribes to 8 subsystems but not USR | ATAE, USR |
| IG-03 | ZTAC action_type (`access_read`) doesn't match PolicyStore's `_MODIFICATION_ACTIONS` | ZTAC, PolicyStore |
| IG-04 | EventBus `delivered` flag never updated | EventBus, all subsystems |
| IG-05 | Node.js UDL bridge event deduplication is broken (UUID vs numeric) | Node.js server.js, EventBus |
| IG-06 | TCE has no background thread and is never called by USR | TCE, USR |
| IG-07 | DRR backup verification doesn't update `verified` flag | DRR |
| IG-08 | `udl_response_workflows` table exists but is never written | UDLStore, USR |
| IG-09 | `ndi_enforcement_records` table exists but is never written | NDI |
| IG-10 | No Python SSE endpoint — Node.js must poll REST | EventBus, API routes, Node.js |
| IG-11 | Dashboard SSE consumption not independently verified | Dashboard, Node.js |

---

## 8. Technical Debt

| ID | Category | Debt Item | Effort |
|----|----------|-----------|--------|
| TD-01 | Testing | Zero UDL tests | High |
| TD-02 | Testing | No UDL test fixtures or conftest | Medium |
| TD-03 | Testing | `udl` missing from coverage source | Low |
| TD-04 | Dependencies | `psutil` missing from requirements.txt | Low |
| TD-05 | Code Quality | Dead imports in EventBus, NDI, DPPG | Low |
| TD-06 | Code Quality | Deprecated FastAPI shutdown event handler | Low |
| TD-07 | Code Quality | Module-level globals in API routes | Medium |
| TD-08 | Architecture | No SQLite migration system | Medium |
| TD-09 | Architecture | No structured logging with correlation IDs | Medium |
| TD-10 | Architecture | No backup retention policy (DRR) | Medium |
| TD-11 | Architecture | No event retention policy (EventBus) | Medium |
| TD-12 | Security | No backup encryption (DRR) | High |
| TD-13 | Security | TCE MAX_AUTO_PROCESSES not enforced | High |
| TD-14 | Security | USR reports "secure" when subsystems haven't reported | High |
| TD-15 | Integration | SSE health tracking never activated | Medium |
| TD-16 | Integration | Event deduplication broken in Node.js bridge | Medium |
| TD-17 | Integration | ZTAC bypasses policy modification checks | High |
| TD-18 | Integration | DRR double-close in UDLCore.stop() | Low |
| TD-19 | Defect | main.py references non-existent aiss_start.py | Low |
| TD-20 | Design | ASM duplicates software entries across scans | Medium |

---

## 9. Prioritized Deepening Roadmap

### Phase 1 — Critical Defects and Safety (Must Fix Before Any Further Development)

1. **D-CRIT-02:** Fix ZTAC UDLStore resource leak — inject shared UDLStore instead of creating per-call
2. **D-CRIT-03:** Fix Node.js UDL bridge event deduplication — use string comparison or track delivered event_ids in a Set
3. **D-CRIT-04:** Activate USR SSE health tracking — Node.js bridge must call `usr.set_sse_active(true)` on connect and `usr.mark_sse_delivered()` on each `udl_state` delivery; call `usr.set_sse_active(false)` on disconnect
4. **D-HIGH-02:** Fix ZTAC action_type mapping — use `access_type` values that align with `_MODIFICATION_ACTIONS` or add ZTAC-specific action types
5. **D-HIGH-04:** Enforce TCE `MAX_AUTO_PROCESSES` — add programmatic check before action execution
6. **D-HIGH-06:** Fix USR "secure" posture when subsystems haven't reported — require at least one healthy subsystem before reporting "secure"; default to "unknown"
7. **D-CRIT-05:** Add `udl` to pyproject.toml coverage source list
8. **D-CRIT-06:** Add `psutil` to requirements.txt and pyproject.toml

### Phase 2 — Test Infrastructure (Must Establish Before Any Deepening)

1. Create `udl/tests/conftest.py` with fixtures for EventBus, PolicyStore, UDLStore (using tmp_path databases)
2. Write EventBus unit tests: publish, subscribe, idempotency, validation rejection, persistence, query
3. Write PolicyStore unit tests: evaluate for each permission level, audit trail integrity, violation publishing
4. Write UDLStore unit tests: incident lifecycle, security state, module health, emergency stop
5. Write ZTAC tests: default-deny, protected resource check, hash mismatch, policy integration, audit trail
6. Write ETD tests: content rule detection, process observation, sensor health, finding emission
7. Write remaining subsystem tests (DPPG, NDI, ISP, ASM, ATAE, TCE, DRR, USR)
8. Write API route tests using FastAPI TestClient
9. Write UDLCore lifecycle tests: start, stop, emergency stop, partial startup failure
10. Write SSE integration tests: connection, delivery, disconnection, reconnection

### Phase 3 — Subsystem Deepening (Per Subsystem)

1. **ZTAC:** Add request validation, context-aware authorization, policy versioning for access decisions
2. **ETD:** Add file-system event monitoring, investigate YARA-X integration feasibility
3. **DPPG:** Add data retention policy, sensitive data redaction in all telemetry
4. **NDI:** Implement DNS observation, outbound traffic baselining, actual enforcement record writing
5. **ISP:** Add session expiration enforcement, session token validation, concurrent session limits, fix privilege escalation detection
6. **ASM:** Add OSV integration, fix duplicate entry issue, add inventory freshness tracking
7. **ATAE:** Add USR subscription, hypothesis contradiction detection, decision reproducibility
8. **TCE:** Add action timeouts, partial completion handling, human authorization workflow, implement block_network and isolate_endpoint
9. **DRR:** Add backup retention policy, backup encryption, fix verification flag update, recovery test reproducibility
10. **USR:** Implement response workflow orchestration, incident aggregation, contradictory report handling, failure propagation

### Phase 4 — Cross-Subsystem Infrastructure

1. Add Python SSE endpoint (StreamingResponse) for real-time push instead of polling
2. Implement event replay mechanism (mark `delivered=1`, support replay of undelivered events)
3. Add event retention policy with automatic cleanup
4. Add backpressure handling (bounded subscriber queues with overflow policy)
5. Add SQLite migration system (versioned schema changes)
6. Add structured logging with correlation IDs
7. Implement state reconciliation after restart
8. Add performance metrics collection

### Phase 5 — Verification Program

1. Integration tests: full event flow from subsystem → EventBus → USR → SecurityState → SSE → dashboard
2. Concurrency tests: parallel EventBus publishes, concurrent SQLite access
3. Fault injection: subscriber failure, SQLite corruption, partial startup
4. Persistence tests: restart with existing database, schema migration
5. Lifecycle tests: repeated start/stop, partial startup failure recovery
6. Contract tests: event schema validation, API response schema validation
7. Security-focused tests: policy enforcement under all permission levels, emergency stop behavior, containment action authorization
8. SSE end-to-end tests: Python → Node.js → dashboard with actual connections

---

## 10. Summary Assessment

The UDL implementation is a **genuinely functional Level 3 system** — not a scaffold or mock. All 10 subsystems have real implementations with SQLite persistence, event publishing, policy integration, and audit trails. The core infrastructure (EventBus, PolicyStore, UDLStore, UDLCore) is well-structured with appropriate safety patterns (audit-first, default-deny, append-only event log).

However, the system has **zero test coverage**, several **critical defects** that undermine its stated capabilities (SSE health tracking never activated, event deduplication broken, ZTAC bypasses policy checks), and significant **missing capabilities** (no Python SSE endpoint, no event replay, no backup encryption, no TCE action timeouts, no response workflow orchestration).

The SSE integration between Python and Node.js is implemented as a polling bridge rather than a push-based SSE stream, introducing 5-second latency and breaking event deduplication. The USR's carefully designed SSE health tracking (connection health + delivery health tracked separately per spec) is rendered useless because the Node.js bridge never activates it.

**The system should not be considered production-ready.** It is a solid engineering baseline that requires the Phase 1 critical fixes and Phase 2 test infrastructure before any further deepening work begins.
