# Requirements Document

## Introduction

The Universal Defense Layer (UDL) is a 10-subsystem integrated defensive architecture for the AISS (Active Inference Security System) project. It protects the user's device, data, identity, applications, network activity, and critical resources as one coordinated system — not 10 separate tools.

The UDL extends the existing AISS codebase: the Node.js/Electron agent (`agent/`) provides real-time host sensor data, and the Python backend (`aiss-engineering-agent/`) provides the intelligence pipeline, policy engine, rollback engine, and orchestrator. The UDL adds 10 new subsystems that share event infrastructure, policy coordination, cross-module intelligence, coordinated response, and verified audit and recovery through those existing foundations.

The UDL follows the operational cycle: **Prevention → Detection → Decision → Containment → Recovery → Learning**.

---

## Glossary

- **UDL**: Universal Defense Layer — the 10-subsystem integrated defensive architecture defined in this document.
- **AISS**: Active Inference Security System — the parent project containing the existing Node.js agent and Python backend.
- **ZTAC**: Zero-Trust Access Control — UDL Subsystem 1.
- **ETD**: Endpoint Threat Defense — UDL Subsystem 2.
- **DPPG**: Data Protection & Privacy Guard — UDL Subsystem 3.
- **NDI**: Network Defense Intelligence — UDL Subsystem 4.
- **ISP**: Identity & Session Protection — UDL Subsystem 5.
- **ASM**: Attack Surface Management — UDL Subsystem 6.
- **ATAE**: AI Threat Analysis Engine — UDL Subsystem 7.
- **TCE**: Threat Containment Engine — UDL Subsystem 8.
- **DRR**: Data Recovery & Resilience — UDL Subsystem 9.
- **USR**: Unified Security Response — UDL Subsystem 10.
- **Event_Bus**: The NATS JetStream instance used as shared event transport across all UDL subsystems.
- **Policy_Store**: The shared policy database that all subsystems query for authorization decisions.
- **SSE_Bridge**: The server-sent events bridge that connects the Python UDL backend (port 8180) to the Node.js agent (port variable) so the dashboard receives live UDL events.
- **SecurityState**: A data model expressing the current overall security posture of the protected device, published as SSE events by the USR subsystem.
- **AccessRequest**: A data model representing a request by a subject (process or user) to access a protected resource.
- **IdentityContext**: A data model holding the verified identity attributes of a requester at the time of an access decision.
- **ProcessContext**: A data model holding runtime attributes of a process (PID, path, parent, hash, start time) used in access evaluation.
- **ProtectedResource**: A data model describing a resource (file, registry key, network socket, database row) under ZTAC protection.
- **AccessPolicy**: A data model expressing allow/deny rules evaluated by OPA against an AccessRequest and IdentityContext.
- **PolicyDecision**: A data model recording the outcome (ALLOW / DENY / REQUIRE_MFA / ESCALATE) of a single policy evaluation.
- **AccessAuditRecord**: An immutable audit record written for every PolicyDecision.
- **EndpointEvent**: A normalized event emitted by an ETD sensor (process, file, or OS security event).
- **ProcessObservation**: A data model for a snapshot of a running process including PID, path, parent, hash, and resource usage.
- **FileObservation**: A data model for a file-system event including path, change type, before-hash, and after-hash.
- **BehaviorFinding**: A data model recording a suspicious behavioral pattern detected by ETD analysis.
- **EndpointRisk**: A data model expressing the aggregated risk score and contributing findings for the endpoint at a point in time.
- **ResponseAction**: A data model for a single defensive action (isolate process, quarantine file, alert, etc.) authorized by policy.
- **SensorHealth**: A data model expressing the operational status of each ETD sensor.
- **DataAsset**: A data model representing a file or storage object inventoried by DPPG.
- **DataClassification**: A data model expressing the sensitivity label (PUBLIC / INTERNAL / CONFIDENTIAL / SECRET) assigned to a DataAsset.
- **FileIntegrityRecord**: An immutable record holding the expected hash of a protected file at a point in time.
- **DataAccessEvent**: A data model for a single access to a DataAsset (read, write, copy, delete).
- **ExposureFinding**: A data model recording detected unauthorized exposure or policy violation for a DataAsset.
- **ProtectionPolicy**: A data model expressing the encryption, access, and retention rules for a DataAsset classification tier.
- **RecoveryReference**: A pointer from a DataAsset to its most recent verified backup in the DRR subsystem.
- **NetworkEvent**: A normalized event emitted by NDI for a connection, DNS query, or flow.
- **ConnectionObservation**: A data model for a single observed TCP/UDP connection including local address, remote address, owning process, and protocol.
- **DNSObservation**: A data model for a single observed DNS query and its response.
- **NetworkFinding**: A data model recording a suspicious network pattern detected by NDI analysis.
- **NetworkRisk**: A data model expressing the aggregated network risk score at a point in time.
- **NetworkPolicy**: A data model expressing allow/deny/alert rules for network communications evaluated by NDI.
- **EnforcementRecord**: An immutable record for every network enforcement action taken by NDI.
- **IdentityEvent**: A normalized event emitted by ISP for an authentication attempt, session change, or privilege change.
- **AuthenticationObservation**: A data model for a single authentication attempt including method, outcome, and context.
- **SessionObservation**: A data model for the current state of an active session including token reference and expiry.
- **PrivilegeChangeEvent**: A data model recording a detected change in process or user privilege level.
- **IdentityFinding**: A data model recording a suspicious identity or session pattern detected by ISP.
- **IdentityRisk**: A data model expressing the aggregated identity risk score at a point in time.
- **IdentityPolicy**: A data model expressing authentication strength and session rules.
- **IdentityIncident**: A data model for an identity-related incident requiring investigation or response.
- **Asset**: A data model for a device, software package, service, or configuration item inventoried by ASM.
- **SoftwareInventoryEntry**: A data model for a single installed software package including name, version, source, and known CVEs.
- **ServiceInventoryEntry**: A data model for a single running service including name, listen address, process, and exposure status.
- **ConfigurationFinding**: A data model recording a detected misconfiguration relative to a CIS Benchmark control.
- **VulnerabilityFinding**: A data model for a known vulnerability in a SoftwareInventoryEntry, sourced from OSV or pip-audit.
- **AssetRisk**: A data model expressing the aggregated attack surface risk score for an Asset.
- **RemediationPlan**: A data model for a proposed remediation action generated by ASM for a ConfigurationFinding or VulnerabilityFinding.
- **RemediationVerification**: A data model recording the outcome of verifying that a RemediationPlan was applied.
- **NormalizedSecurityEvent**: A common envelope schema for all events flowing through the ATAE, normalizing fields from all 9 other subsystems.
- **Evidence**: A data model for a piece of evidence (indicator, observation, finding) associated with a ThreatHypothesis.
- **ThreatEntity**: A node in the threat graph representing a process, file, network address, identity, or asset involved in a threat.
- **ThreatRelationship**: An edge in the threat graph connecting two ThreatEntities with a typed relationship.
- **ThreatHypothesis**: A data model for a candidate explanation of a security threat, ranked by confidence.
- **ConfidenceAssessment**: A data model expressing how confident the ATAE is in a ThreatHypothesis, with supporting evidence.
- **RiskAssessment**: A data model expressing the overall risk level of a ThreatHypothesis to the protected system.
- **AnalysisExplanation**: A human-readable explanation of an ATAE analysis result, required for every consequential output.
- **SecurityIncident**: A data model for a confirmed threat that has entered the containment workflow in TCE.
- **ContainmentPlan**: A data model for the set of ContainmentActions proposed to contain a SecurityIncident.
- **ContainmentAction**: A single atomic defensive action within a ContainmentPlan (e.g., suspend process, block network address, isolate file).
- **ActionAuthorization**: A data model recording human or policy authorization for a ContainmentAction before execution.
- **ActionExecutionRecord**: An immutable record of a ContainmentAction execution attempt and its outcome.
- **ActionVerification**: A data model recording the verification that a ContainmentAction achieved its intended effect.
- **RollbackRecord**: A data model recording the reversal of a ContainmentAction, used when containment must be undone.
- **ReleaseApproval**: A data model recording human approval to release a contained entity from containment.
- **RecoveryAsset**: A data model for a file or data item that has a registered backup under DRR protection.
- **BackupRecord**: A data model for a single backup copy of a RecoveryAsset, including storage location and creation time.
- **BackupIntegrityRecord**: An immutable record holding the expected hash of a BackupRecord at verification time.
- **RecoveryPoint**: A data model for a named, verified restore point representing a consistent state across multiple RecoveryAssets.
- **RecoveryPlan**: A data model for the ordered set of restore operations needed to recover from an incident.
- **RestoreAuthorization**: A data model recording human authorization to execute a RecoveryPlan.
- **RestoreExecution**: A data model tracking the progress and outcome of a RecoveryPlan execution.
- **RecoveryVerification**: A data model recording post-restore hash verification and integrity checks.
- **UnifiedSecurityEvent**: The top-level event envelope published to the Event_Bus by any UDL subsystem.
- **IncidentCorrelation**: A data model linking related SecurityIncidents detected across multiple subsystems into a single campaign.
- **ResponseWorkflow**: A data model for the coordinated multi-subsystem response to a SecurityIncident.
- **ModuleHealthRecord**: A data model expressing the operational health of each UDL subsystem.
- **AuditRecord**: An immutable record written for every consequential action taken by any UDL subsystem.
- **OPA**: Open Policy Agent — the policy evaluation engine used by ZTAC and other subsystems.
- **YARA_X**: A YARA rule engine used by ETD for file content detection.
- **ETW**: Event Tracing for Windows — OS-level security event collection used by ETD on Windows.
- **CIS_Benchmarks**: Center for Internet Security Benchmarks — the configuration baseline standard used by ASM.
- **OSV_Scanner**: Open Source Vulnerability Scanner — used by ASM for vulnerability detection.
- **WFP**: Windows Filtering Platform — used by NDI for network enforcement on Windows.
- **IntelligenceCore**: The existing AISS intelligence pipeline in `aiss-engineering-agent/intelligence/pipeline.py`.
- **RepairPolicyEngine**: The existing AISS policy engine in `aiss-engineering-agent/policies/repair_policy_engine.py`.
- **RollbackEngine**: The existing AISS rollback engine in `aiss-engineering-agent/repair/rollback_engine.py`.
- **PermissionLevel**: The existing AISS permission levels: READ_ONLY, ASSISTED, CONTROLLED_AUTO, RESTRICTED.

---

## Requirements

### Requirement 1: Shared Event Infrastructure

**User Story:** As a security engineer, I want all UDL subsystems to communicate through a single event bus, so that every subsystem benefits from cross-module visibility without tight coupling.

#### Acceptance Criteria

1. THE Event_Bus SHALL transport UnifiedSecurityEvent messages between all 10 UDL subsystems using NATS JetStream as the message broker.
2. WHEN a UDL subsystem publishes an event, THE Event_Bus SHALL deliver that event to all subscribed subsystems within 500ms under normal load conditions.
3. THE UDL SHALL define a UnifiedSecurityEvent schema using Pydantic that includes: event_id, source_subsystem, event_type, severity, timestamp, payload, correlation_id, and schema_version fields.
4. IF the Event_Bus connection is unavailable, THEN each UDL subsystem SHALL continue local operations and buffer events locally until the connection is restored.
5. THE Event_Bus SHALL enforce schema validation on every published UnifiedSecurityEvent and reject malformed events with a structured error.
6. WHEN the Event_Bus receives a UnifiedSecurityEvent, THE Event_Bus SHALL persist the event to an append-only audit log before delivering it to subscribers.
7. FOR ALL UnifiedSecurityEvent instances published across a correlated sequence, THE Event_Bus SHALL preserve insertion order per NATS JetStream stream subject.
8. THE UDL SHALL define a stable set of NATS JetStream stream subjects, one per UDL subsystem, following the naming convention `udl.{subsystem_id}.events`.

---

### Requirement 2: Central Policy Coordination

**User Story:** As a security administrator, I want all UDL subsystems to evaluate actions against shared policies, so that authorization decisions are consistent and auditable across the entire defense layer.

#### Acceptance Criteria

1. THE Policy_Store SHALL provide a single policy evaluation interface that all 10 UDL subsystems call before executing any consequential action.
2. WHEN a subsystem requests a policy evaluation, THE Policy_Store SHALL return a PolicyDecision containing: decision (ALLOW / DENY / REQUIRE_APPROVAL / ESCALATE), reason, applicable policy identifiers, and a decision timestamp.
3. THE Policy_Store SHALL use OPA as the evaluation engine and load policies expressed as Rego rules from a versioned policy bundle.
4. WHEN a PolicyDecision is produced, THE Policy_Store SHALL write an immutable AuditRecord to PostgreSQL before returning the decision to the requesting subsystem.
5. IF a subsystem attempts to perform a consequential action without a recorded PolicyDecision, THEN THE Policy_Store SHALL treat that action as a policy violation and emit a UnifiedSecurityEvent with severity CRITICAL.
6. THE Policy_Store SHALL support per-subsystem PermissionLevel configuration (READ_ONLY / ASSISTED / CONTROLLED_AUTO / RESTRICTED) consistent with the existing RepairPolicyEngine model.
7. WHILE a subsystem operates at PermissionLevel READ_ONLY, THE Policy_Store SHALL deny all modification and containment actions for that subsystem.
8. THE Policy_Store SHALL expose a policy reload endpoint that updates live Rego rules without restarting any UDL subsystem.
9. FOR ALL PolicyDecision records stored in PostgreSQL, THE Policy_Store SHALL ensure that existing records cannot be modified or deleted by any UDL subsystem.

---

### Requirement 3: Zero-Trust Access Control (ZTAC)

**User Story:** As a security engineer, I want every access request to protected resources verified against context and policy before access is granted, so that no process or user gains implicit trust based on identity alone.

#### Acceptance Criteria

1. THE ZTAC SHALL evaluate every AccessRequest against the current AccessPolicy before permitting access to any ProtectedResource.
2. WHEN an AccessRequest arrives, THE ZTAC SHALL collect a ProcessContext (PID, executable path, parent PID, executable hash, start time) and an IdentityContext (user SID/UID, group memberships, authentication method) before invoking OPA.
3. THE ZTAC SHALL apply default-deny: WHEN no AccessPolicy explicitly permits an AccessRequest, THE ZTAC SHALL produce a PolicyDecision of DENY.
4. WHEN the ZTAC produces a PolicyDecision, THE ZTAC SHALL write an AccessAuditRecord to PostgreSQL containing: request_id, subject identity, resource path, decision, reason, process_context, and timestamp.
5. IF an executable hash in a ProcessContext does not match the registered hash for that executable path, THEN THE ZTAC SHALL produce a PolicyDecision of DENY and emit a UnifiedSecurityEvent with severity HIGH.
6. THE ZTAC SHALL enforce OS-native ACLs on ProtectedResources to prevent access that bypasses ZTAC policy evaluation.
7. THE ZTAC SHALL evaluate psutil-sourced ProcessContext attributes as untrusted inputs subject to policy rules, not as implicit proof of legitimacy.
8. WHEN a DENY decision is produced for a ProtectedResource, THE ZTAC SHALL publish a UnifiedSecurityEvent to the Event_Bus within 1 second of the decision.
9. THE ZTAC SHALL support dynamic registration of new ProtectedResources without requiring a restart.
10. FOR ALL AccessAuditRecord entries written to PostgreSQL, THE ZTAC SHALL ensure records are immutable after creation.

---

### Requirement 4: Endpoint Threat Defense (ETD)

**User Story:** As a security analyst, I want the system to continuously monitor host activity and detect suspicious behavior, so that threats are identified before they can cause significant harm.

#### Acceptance Criteria

1. THE ETD SHALL collect ProcessObservation records for all running processes at a configurable polling interval, with a default of 5 seconds.
2. THE ETD SHALL collect FileObservation records for all file-system events in monitored directories using watchdog, capturing path, change type, before-hash, and after-hash.
3. WHEN running on Windows, THE ETD SHALL ingest security events from ETW to supplement process and file observations with OS-level telemetry.
4. THE ETD SHALL apply YARA_X rules to file content when a FileObservation is recorded for a file in a monitored path, and SHALL produce a BehaviorFinding for each matching rule.
5. WHEN a BehaviorFinding is produced, THE ETD SHALL calculate an EndpointRisk score and SHALL publish a UnifiedSecurityEvent with that score and the contributing findings to the Event_Bus.
6. IF the ETD detects a process whose executable hash does not match any registered hash in the ZTAC ProtectedResource inventory, THEN THE ETD SHALL produce a BehaviorFinding with severity HIGH.
7. THE ETD SHALL report SensorHealth for each active sensor (process monitor, file monitor, ETW collector) to the USR subsystem on a configurable interval with a default of 60 seconds.
8. THE ETD SHALL record ResponseAction proposals in a pending queue and SHALL require a PolicyDecision of ALLOW before executing any ResponseAction.
9. THE ETD SHALL NOT terminate any process without a PolicyDecision of ALLOW and a recorded ActionAuthorization.
10. WHEN an ETD sensor fails its health check for 3 consecutive intervals, THE ETD SHALL emit a UnifiedSecurityEvent with severity HIGH indicating the sensor failure.
11. FOR ALL BehaviorFinding records produced by ETD, THE ETD SHALL include the YARA_X rule identifier or ETW event ID that triggered the finding.

---

### Requirement 5: Data Protection & Privacy Guard (DPPG)

**User Story:** As a user, I want my sensitive data classified, encrypted, and monitored for unauthorized access, so that confidential information remains protected even if other defenses are bypassed.

#### Acceptance Criteria

1. THE DPPG SHALL maintain a DataAsset inventory by scanning configured directories and assigning a DataClassification (PUBLIC / INTERNAL / CONFIDENTIAL / SECRET) to each file based on content patterns and path rules.
2. WHEN a DataAsset is inventoried, THE DPPG SHALL compute a SHA-256 hash of the file content and store it as a FileIntegrityRecord in PostgreSQL.
3. WHEN a FileIntegrityRecord exists for a DataAsset and the current file hash does not match the stored hash, THE DPPG SHALL emit a UnifiedSecurityEvent with severity HIGH within 30 seconds of detecting the mismatch.
4. THE DPPG SHALL apply the ProtectionPolicy for each DataClassification tier, including: encryption requirements (using the cryptography library), OS-native ACL restrictions, and retention limits.
5. WHEN a DataAccessEvent is recorded for a DataAsset classified as CONFIDENTIAL or SECRET, THE DPPG SHALL write that event to an immutable audit log in PostgreSQL.
6. IF a DataAccessEvent indicates that a CONFIDENTIAL or SECRET DataAsset was accessed by a process not in the approved AccessPolicy for that resource, THEN THE DPPG SHALL produce an ExposureFinding and publish a UnifiedSecurityEvent with severity HIGH.
7. THE DPPG SHALL create a RecoveryReference linking each DataAsset classified CONFIDENTIAL or SECRET to its most recent verified backup in the DRR subsystem.
8. THE DPPG SHALL NOT overwrite or delete any DataAsset without a PolicyDecision of ALLOW and a recorded AuditRecord.
9. WHEN a new DataClassification rule is added to the ProtectionPolicy, THE DPPG SHALL re-evaluate all existing DataAssets against the new rule within the next scheduled scan cycle.
10. FOR ALL ExposureFinding records, THE DPPG SHALL include the DataAsset path, DataClassification tier, accessing process identity, and timestamp.

---

### Requirement 6: Network Defense Intelligence (NDI)

**User Story:** As a security engineer, I want the system to monitor all host network activity, detect suspicious communications, and coordinate with the existing firewall, so that threats using the network are identified and contained without replacing existing network security controls.

#### Acceptance Criteria

1. THE NDI SHALL collect ConnectionObservation records for all TCP and UDP connections on the host using OS-native APIs, capturing local address, remote address, owning process PID, and protocol.
2. THE NDI SHALL collect DNSObservation records for all DNS queries and responses observable at the host level.
3. THE NDI SHALL evaluate each ConnectionObservation against the NetworkPolicy using OPA and SHALL produce a NetworkFinding for any connection that violates a NetworkPolicy rule.
4. WHEN a NetworkFinding is produced, THE NDI SHALL calculate a NetworkRisk score and SHALL publish a UnifiedSecurityEvent to the Event_Bus within 1 second.
5. THE NDI SHALL build a NetworkX relationship graph from ConnectionObservation and DNSObservation records to identify patterns such as lateral movement, beaconing, and data exfiltration indicators.
6. WHERE the Windows Filtering Platform is available, THE NDI SHALL coordinate enforcement actions with WFP rather than replacing or duplicating firewall rules.
7. THE NDI SHALL NOT modify firewall rules without a PolicyDecision of ALLOW and a recorded EnforcementRecord.
8. WHEN an EnforcementRecord is written, THE NDI SHALL include the NetworkFinding reference, the specific WFP filter or rule applied, the target address or process, and the timestamp.
9. IF the NDI detects a connection to a known-malicious IP address from the threat intelligence feed, THEN THE NDI SHALL emit a UnifiedSecurityEvent with severity CRITICAL within 500ms of detecting the connection.
10. THE NDI SHALL provide a read-only network topology view to the USR subsystem, updated on each ConnectionObservation collection cycle.
11. FOR ALL EnforcementRecord entries, THE NDI SHALL ensure immutability after creation.

---

### Requirement 7: Identity & Session Protection (ISP)

**User Story:** As a user, I want my authentication context, sessions, and privilege levels monitored and protected, so that credential theft and session hijacking are detected and contained quickly.

#### Acceptance Criteria

1. THE ISP SHALL monitor authentication events using OS-native authentication APIs and SHALL produce AuthenticationObservation records for every authentication attempt, capturing method, outcome, identity, and timestamp.
2. THE ISP SHALL monitor active sessions and SHALL produce SessionObservation records capturing session token reference (never plaintext), creation time, expiry, and associated identity.
3. WHEN a PrivilegeChangeEvent is detected for any process, THE ISP SHALL evaluate that event against the IdentityPolicy and SHALL produce an IdentityFinding if the change is unauthorized or anomalous.
4. THE ISP SHALL detect credential exposure by monitoring for plaintext credential patterns in memory-mapped files and process arguments, without storing the credential content.
5. WHEN an IdentityFinding is produced, THE ISP SHALL calculate an IdentityRisk score and SHALL publish a UnifiedSecurityEvent to the Event_Bus within 1 second.
6. THE ISP SHALL NEVER store plaintext credentials in any persistent store, including PostgreSQL, SQLite, or file system.
7. IF the ISP detects more than 5 consecutive failed authentication attempts for a single identity within 60 seconds, THEN THE ISP SHALL create an IdentityIncident and publish a UnifiedSecurityEvent with severity HIGH.
8. WHEN a session token expires, THE ISP SHALL record the session end in an immutable AuditRecord and SHALL remove the SessionObservation from active tracking.
9. THE ISP SHALL monitor for privilege escalation patterns (e.g., a non-privileged process acquiring SYSTEM or root-equivalent capabilities) and SHALL emit a UnifiedSecurityEvent with severity CRITICAL when such a pattern is detected.
10. FOR ALL IdentityFinding records, THE ISP SHALL include the identity reference, the specific policy rule violated, the evidence source (OS API event ID or memory scan result), and the timestamp.

---

### Requirement 8: Attack Surface Management (ASM)

**User Story:** As a security engineer, I want a continuous inventory of the device's software, services, and configurations assessed against known vulnerabilities and security benchmarks, so that weaknesses are identified before attackers exploit them.

#### Acceptance Criteria

1. THE ASM SHALL maintain a SoftwareInventoryEntry for every installed application and package on the host, updated on each scan cycle.
2. THE ASM SHALL run pip-audit against installed Python environments and SHALL produce VulnerabilityFinding records for each CVE found, including CVSS score and affected package version.
3. THE ASM SHALL run OSV_Scanner against the host software inventory and SHALL produce VulnerabilityFinding records for each vulnerability found in non-Python software.
4. THE ASM SHALL evaluate the host configuration against CIS_Benchmarks controls and SHALL produce ConfigurationFinding records for each control that fails, including the control ID, expected state, and observed state.
5. WHEN a VulnerabilityFinding with CVSS score ≥ 7.0 is produced, THE ASM SHALL publish a UnifiedSecurityEvent with severity HIGH within the scan cycle that detected it.
6. WHEN a ConfigurationFinding is produced, THE ASM SHALL generate a RemediationPlan describing the specific configuration change required, the affected Asset, and the CIS control reference.
7. THE ASM SHALL operate in read-only assessment mode by default and SHALL NOT remove, modify, or disable any software or service without a PolicyDecision of ALLOW and a recorded AuditRecord.
8. THE ASM SHALL produce an AssetRisk score for each Asset combining VulnerabilityFinding severity, ConfigurationFinding count, and service exposure status.
9. WHEN a RemediationPlan is applied, THE ASM SHALL perform RemediationVerification by re-running the relevant assessment check and SHALL record the verification outcome in an immutable record.
10. THE ASM SHALL update the SoftwareInventoryEntry and ServiceInventoryEntry records within 60 seconds of detecting a software install, uninstall, or service state change.
11. FOR ALL VulnerabilityFinding records, THE ASM SHALL include the CVE identifier, CVSS score, affected package name and version, and the data source (pip-audit or OSV_Scanner).

---

### Requirement 9: AI Threat Analysis Engine (ATAE)

**User Story:** As a security analyst, I want cross-subsystem evidence correlated into ranked threat hypotheses with human-readable explanations, so that I can make informed decisions without being overwhelmed by individual alerts.

#### Acceptance Criteria

1. THE ATAE SHALL consume UnifiedSecurityEvent messages from all 9 other UDL subsystems via the Event_Bus and SHALL normalize them into NormalizedSecurityEvent records before analysis.
2. THE ATAE SHALL build a threat graph using NetworkX where ThreatEntity nodes represent processes, files, network addresses, identities, and assets, and ThreatRelationship edges represent observed relationships between them.
3. WHEN sufficient Evidence is accumulated for a threat pattern, THE ATAE SHALL produce a ThreatHypothesis with a ConfidenceAssessment and an AnalysisExplanation that cites the specific Evidence records supporting it.
4. THE ATAE SHALL rank all active ThreatHypothesis records by their RiskAssessment score and SHALL publish the ranked list as a UnifiedSecurityEvent to the Event_Bus on each analysis cycle.
5. THE ATAE SHALL use the existing IntelligenceCore from `aiss-engineering-agent/intelligence/pipeline.py` as a foundation and SHALL extend it with UDL-specific evidence normalization rather than replacing it.
6. THE ATAE SHALL NOT trigger any ContainmentAction based solely on ATAE confidence scores — consequential actions require human approval via ActionAuthorization or a PolicyDecision of ALLOW from the Policy_Store.
7. WHEN a ThreatHypothesis is produced, THE ATAE SHALL generate an AnalysisExplanation that a non-expert user can understand, citing at minimum 2 Evidence records.
8. THE ATAE SHALL bound its in-memory threat graph to a configurable maximum node count (default: 10,000 nodes) and SHALL evict the oldest, lowest-risk ThreatEntity nodes when the limit is reached.
9. IF the ATAE cannot produce an AnalysisExplanation for a ThreatHypothesis, THEN THE ATAE SHALL mark that hypothesis as UNEXPLAINED and SHALL NOT promote it to the active threat list.
10. THE ATAE SHALL use scikit-learn models only for scoring and clustering Evidence; model outputs SHALL be one input among multiple into the ConfidenceAssessment and SHALL NOT be the sole basis for a PolicyDecision.
11. FOR ALL ThreatHypothesis records, THE ATAE SHALL include: hypothesis_id, evidence_ids, confidence_score, risk_level, analysis_explanation, and created_at timestamp.

---

### Requirement 10: Threat Containment Engine (TCE)

**User Story:** As a security engineer, I want confirmed threats contained through controlled, policy-authorized, reversible actions, so that damage is limited without causing unnecessary disruption to legitimate operations.

#### Acceptance Criteria

1. THE TCE SHALL accept a SecurityIncident from the ATAE or USR subsystem and SHALL produce a ContainmentPlan listing the minimum ContainmentActions needed to contain the threat.
2. WHEN a ContainmentPlan is produced, THE TCE SHALL require an ActionAuthorization for each ContainmentAction before execution. Human authorization is required for any action that is not explicitly pre-approved by an ALLOW PolicyDecision.
3. THE TCE SHALL execute ContainmentActions at the least privilege required for each action type, using OS-native APIs rather than arbitrary command execution.
4. WHEN a ContainmentAction is executed, THE TCE SHALL write an ActionExecutionRecord to PostgreSQL before the action begins, capturing: action_id, incident_id, action_type, target, authorization_id, and start_timestamp.
5. THE TCE SHALL perform ActionVerification after each ContainmentAction execution and SHALL write an ActionVerification record to PostgreSQL capturing the observed post-action state.
6. WHEN ActionVerification determines that a ContainmentAction did not achieve its intended effect, THE TCE SHALL escalate the SecurityIncident to the USR subsystem via a UnifiedSecurityEvent with severity CRITICAL.
7. THE TCE SHALL implement reversal logic for each ContainmentAction type where reversal is technically feasible, storing the pre-action state in a RollbackRecord.
8. WHEN a ReleaseApproval is received for a contained entity, THE TCE SHALL execute the reversal using the stored RollbackRecord and SHALL verify the post-reversal state before closing the containment workflow.
9. THE TCE SHALL NOT execute a host-wide shutdown, mass process termination, or any action affecting more than a configurable maximum number of processes (default: 1) without an explicit ActionAuthorization from a human operator.
10. THE TCE SHALL NOT generate or execute arbitrary shell commands or scripts as ContainmentActions; all actions SHALL be typed operations from a predefined action catalogue.
11. IF a ContainmentAction execution fails, THEN THE TCE SHALL attempt reversal using the RollbackRecord and SHALL emit a UnifiedSecurityEvent with severity HIGH regardless of reversal outcome.
12. FOR ALL ActionExecutionRecord entries, THE TCE SHALL ensure immutability after creation.

---

### Requirement 11: Data Recovery & Resilience (DRR)

**User Story:** As a user, I want verified backups of critical data and a tested recovery process, so that data can be restored quickly and correctly after an incident or corruption event.

#### Acceptance Criteria

1. THE DRR SHALL create BackupRecord entries for all RecoveryAssets on a configurable schedule, storing backup content in an access-controlled location separate from the source data.
2. WHEN a BackupRecord is created, THE DRR SHALL compute a SHA-256 hash of the backup content using hashlib and store it as a BackupIntegrityRecord in PostgreSQL.
3. THE DRR SHALL verify BackupIntegrityRecord hashes against stored BackupRecord content on a configurable schedule (default: every 24 hours) and SHALL emit a UnifiedSecurityEvent with severity HIGH if any integrity check fails.
4. THE DRR SHALL group verified BackupRecords into named RecoveryPoint snapshots, where each RecoveryPoint represents a consistent, verified state across all RecoveryAssets in a protection group.
5. WHEN a recovery is requested, THE DRR SHALL require a RestoreAuthorization before executing any RestoreExecution.
6. WHEN a RestoreExecution completes, THE DRR SHALL perform RecoveryVerification by hashing each restored file and comparing it to the BackupIntegrityRecord, and SHALL report any mismatch as a failure.
7. THE DRR SHALL use the existing RollbackEngine from `aiss-engineering-agent/repair/rollback_engine.py` as the restore mechanism for files managed by the engineering agent, extending it rather than replacing it.
8. THE DRR SHALL NOT overwrite any healthy (hash-verified) file during a RestoreExecution without an explicit RestoreAuthorization that names the specific file.
9. WHEN a RecoveryPoint is verified as healthy, THE DRR SHALL publish a UnifiedSecurityEvent confirming the verified state so other subsystems (particularly DPPG) can update their RecoveryReference records.
10. THE DRR SHALL support both SQLite (for local-first operations during network outage) and PostgreSQL (for primary storage) as backend stores, switching to SQLite when PostgreSQL is unavailable.
11. FOR ALL BackupIntegrityRecord entries and RecoveryVerification records, THE DRR SHALL ensure immutability after creation.
12. FOR ALL RecoveryAsset backup and restore operations, THE DRR SHALL write an immutable AuditRecord to PostgreSQL capturing: asset_path, operation_type, outcome, operator_identity, authorization_id, and timestamp.

---

### Requirement 12: Unified Security Response (USR)

**User Story:** As a security engineer, I want all 9 UDL subsystems and existing AISS modules coordinated through a single response layer, so that the system responds to threats as one coherent defense rather than 9 independent tools.

#### Acceptance Criteria

1. THE USR SHALL subscribe to UnifiedSecurityEvent messages from all 9 other UDL subsystems via the Event_Bus and SHALL correlate related events into IncidentCorrelation records using shared correlation_id fields.
2. WHEN related SecurityIncidents are detected across multiple subsystems, THE USR SHALL create an IncidentCorrelation linking them and SHALL track the combined risk as a unified SecurityIncident.
3. THE USR SHALL maintain a SecurityState record representing the current overall security posture, updated within 5 seconds of receiving any HIGH or CRITICAL severity UnifiedSecurityEvent.
4. THE USR SHALL produce ResponseWorkflow records that coordinate actions across multiple subsystems for a single SecurityIncident, ensuring that ContainmentActions from different subsystems do not conflict.
5. WHEN a ResponseWorkflow is initiated, THE USR SHALL sequence ContainmentActions so that ZTAC and NDI enforcement actions precede TCE process-level actions, unless the SecurityIncident type requires a different sequence.
6. THE USR SHALL collect ModuleHealthRecord status from all 10 UDL subsystems and SHALL emit a UnifiedSecurityEvent with severity HIGH when any subsystem reports a health failure for more than 2 consecutive health check intervals.
7. THE USR SHALL expose a FastAPI endpoint under `/api/udl/` that provides: current SecurityState, active SecurityIncidents, active ResponseWorkflows, and ModuleHealthRecord status for all subsystems.
8. THE USR SHALL integrate with the existing AISS Node.js agent via the SSE_Bridge, publishing SecurityState updates as SSE events on the existing `/api/intelligence/stream` endpoint in `agent/src/server.js`. This integration SHALL require BOTH an active SSE connection AND successful publishing of at least one SecurityState update event before the USR reports its SSE integration as healthy.
9. THE USR SHALL write an immutable AuditRecord to PostgreSQL for every ResponseWorkflow state transition, capturing: workflow_id, incident_id, previous_state, new_state, trigger_event_id, and timestamp.
10. WHEN the USR initiates a coordinated response involving the TCE, THE USR SHALL ensure that the ATAE has produced at least one ThreatHypothesis with an AnalysisExplanation before any ContainmentAction is authorized.
11. THE USR SHALL NOT authorize any ResponseWorkflow action that would affect the existing AISS RepairPolicyEngine, RollbackEngine, or IntelligenceCore modules without first obtaining a PolicyDecision of ALLOW from the Policy_Store.
12. FOR ALL AuditRecord entries written by the USR, THE USR SHALL ensure immutability after creation.

---

### Requirement 13: SSE Integration Between UDL and Dashboard

**User Story:** As a user, I want the AISS dashboard to show live UDL security status updates in real time, so that I can see the current SecurityState, active threats, and subsystem health without manually refreshing.

#### Acceptance Criteria

1. THE SSE_Bridge SHALL extend the existing `/api/intelligence/stream` endpoint in `agent/src/server.js` to also poll the UDL `/api/udl/state` FastAPI endpoint on port 8180 and forward SecurityState updates as SSE events with event type `udl_state`.
2. WHEN the USR publishes a SecurityState update, THE SSE_Bridge SHALL deliver that update as an SSE event to all connected dashboard clients within 5 seconds.
3. THE SSE_Bridge SHALL report its own health status as a named field (`sse_integration`) within the USR ModuleHealthRecord, and that field SHALL be set to `healthy` only when BOTH conditions are true: the SSE connection from the Node.js server to port 8180 is active AND at least one `udl_state` SSE event has been successfully delivered to a connected client in the last 60 seconds.
4. WHEN the SSE_Bridge loses its connection to the Python UDL backend, THE SSE_Bridge SHALL attempt reconnection at 5-second intervals and SHALL deliver a `udl_disconnected` SSE event to dashboard clients within 10 seconds of detecting the disconnect.
5. THE SSE_Bridge SHALL NOT block or delay existing AISS SSE events (metric, threat, event types) while polling for UDL SecurityState updates; both streams SHALL operate concurrently on the same SSE connection.
6. WHEN the dashboard receives a `udl_state` SSE event, THE dashboard SHALL update the UDL status panel without requiring a full page reload.
7. FOR ALL `udl_state` SSE events, THE SSE_Bridge SHALL include: security_posture (the overall SecurityState risk level), active_incident_count, active_subsystems (list of subsystem IDs currently reporting healthy), and event_timestamp.
8. THE SSE_Bridge SHALL require that the Python UDL backend has responded successfully to at least one `/api/udl/state` poll before emitting any `udl_state` event; it SHALL NOT fabricate or extrapolate SecurityState data.

---

### Requirement 14: Cross-Subsystem Correctness Properties

**User Story:** As a developer, I want property-based tests for the UDL's core correctness invariants, so that the system behaves correctly across the full range of valid inputs and cannot be put into an inconsistent state.

#### Acceptance Criteria

1. FOR ALL AccessAuditRecord, ActionExecutionRecord, BackupIntegrityRecord, and AuditRecord instances written by any UDL subsystem, THE UDL SHALL guarantee that re-reading the record from PostgreSQL produces the same field values that were written (round-trip persistence property).
2. FOR ALL PolicyDecision instances produced by the Policy_Store, THE UDL SHALL guarantee that evaluating the same AccessRequest with the same AccessPolicy returns a PolicyDecision with the same decision value (determinism property).
3. WHEN a UnifiedSecurityEvent is serialized to JSON and deserialized back to a UnifiedSecurityEvent, THE UDL SHALL guarantee that all required fields are preserved without mutation (round-trip serialization property).
4. FOR ALL ContainmentAction instances where a RollbackRecord was created before execution, THE UDL SHALL guarantee that applying the reversal from the RollbackRecord and then verifying with ActionVerification produces a system state consistent with the pre-action state (reversibility invariant).
5. FOR ALL BackupRecord instances, THE UDL SHALL guarantee that the hash stored in the corresponding BackupIntegrityRecord equals the SHA-256 hash of the backup content accessible at the stored storage location immediately after creation (integrity invariant).
6. THE UDL SHALL provide Hypothesis property tests (using Python Hypothesis library) for: UnifiedSecurityEvent serialization round-trip, PolicyDecision determinism, and AuditRecord immutability.
7. WHEN the same UnifiedSecurityEvent is published to the Event_Bus more than once with the same event_id, THE Event_Bus SHALL deliver it to subscribers exactly once (idempotency property).

---

### Requirement 15: Operational Safety Boundaries

**User Story:** As a user, I want hard limits on what the UDL can do automatically without my involvement, so that the system cannot accidentally disrupt legitimate operations or take irreversible actions on my device.

#### Acceptance Criteria

1. THE UDL SHALL NEVER execute any action that modifies, deletes, or encrypts user data files without a PolicyDecision of ALLOW and a recorded ActionAuthorization that identifies the specific files.
2. THE UDL SHALL NEVER terminate more than 1 process in a single automated response cycle without explicit human ActionAuthorization naming each process.
3. THE UDL SHALL NEVER issue or execute arbitrary shell commands or scripts generated by any AI component; all automated actions SHALL be typed operations from a predefined action catalogue.
4. THE UDL SHALL NEVER store plaintext credentials, session tokens, or private key material in PostgreSQL, SQLite, log files, or any event payload.
5. WHEN any UDL subsystem encounters an error that prevents it from completing its safety checks, THE UDL SHALL default to a safe state (no action) rather than proceeding with the intended operation.
6. THE UDL SHALL provide a global emergency stop mechanism that, when activated, halts all automated ResponseWorkflow executions and places all subsystems in READ_ONLY PermissionLevel within 5 seconds.
7. WHILE the global emergency stop is active, THE UDL SHALL continue monitoring and publishing UnifiedSecurityEvent messages but SHALL NOT execute any ContainmentAction or modification.
8. THE UDL SHALL log every PolicyDecision of DENY or ESCALATE to the existing AISS event log readable by the Node.js dashboard within 2 seconds of the decision.
