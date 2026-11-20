# ALGOSAFE Database Architecture & Entity Specifications
**Target Database:** Supabase PostgreSQL (PostgreSQL 15+)  
**Version:** 1.0.0 (Milestone: Database Foundation)  
**Standard:** Strict Multi-Tenant Isolation with Row Level Security (RLS)  

---

## 1. Overview & Architectural Principles

The ALGOSAFE database schema is engineered specifically for autonomous infrastructure and network observability with uncompromising privacy guarantees. The foundational database tenets are:

1. **Strict Multi-Tenancy:** All operational entities maintain a foreign key to `organizations(id)` and are guarded by PostgreSQL Row Level Security (RLS). Cross-tenant queries are structurally blocked at the database engine level.
2. **Zero-Raw-Data Storage:** Cloud tables store strictly aggregated, normalized metadata, gauges, counters, latencies, and SHA-256 cryptographic proof hashes. No raw payloads, process command-line arguments, queries, or raw log strings are stored.
3. **Deterministic Idempotency:** The `telemetry_events` table enforces a compound unique constraint `(organization_id, batch_id, client_event_id)`. Retried batches or duplicate submissions from offline buffer flushes never corrupt telemetry baselines or result in duplicated records.
4. **UTC Microsecond Precision & Out-of-Order Handling:** All temporal data types are `TIMESTAMPTZ` evaluated in UTC. Events distinguish `recorded_at_utc` (the edge event time) from `ingested_at_utc` (the cloud arrival time), allowing accurate reconstruction of delayed telemetry streams without skewing statistical baselines.
5. **Cryptographic Egress Auditability:** Every telemetry batch is linked to a SHA-256 frame hash in `egress_proofs`, enabling mathematical verification between what left the local collector and what entered cloud storage.
6. **Append-Only Immutability:** Audit logs, telemetry events, heartbeats, evidence records, and cryptographic proofs do not possess `UPDATE` or `DELETE` RLS policies, ensuring high compliance and non-repudiation.

---

## 2. Entity-Relationship Diagram (ERD)

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ MEMBERSHIPS : has
    ORGANIZATIONS ||--o{ COLLECTORS : registers
    ORGANIZATIONS ||--o{ PRIVACY_POLICIES : configures
    ORGANIZATIONS ||--o{ INCIDENTS : tracks
    ORGANIZATIONS ||--o{ AUDIT_LOGS : records
    
    USER_PROFILES ||--o{ MEMBERSHIPS : holds
    
    COLLECTORS ||--o{ COLLECTOR_HEARTBEATS : emits
    COLLECTORS ||--o{ TELEMETRY_EVENTS : streams
    COLLECTORS ||--o{ EGRESS_PROOFS : proves
    COLLECTORS ||--o{ INCIDENTS : associates
    
    INCIDENTS ||--o{ INCIDENT_EVIDENCE : contains
    TELEMETRY_EVENTS ||--o{ INCIDENT_EVIDENCE : references
    
    ORGANIZATIONS {
        uuid id PK
        text slug UK
        text name
        int data_retention_days
        timestamptz created_at
        timestamptz updated_at
    }

    USER_PROFILES {
        uuid id PK
        text email UK
        text full_name
        text avatar_url
        timestamptz created_at
        timestamptz updated_at
    }

    MEMBERSHIPS {
        uuid id PK
        uuid organization_id FK
        uuid user_id FK
        text role
        timestamptz created_at
        timestamptz updated_at
    }

    COLLECTORS {
        uuid id PK
        uuid organization_id FK
        text name
        text hostname_hash
        text os_type
        text agent_version
        text api_key_hash
        text api_key_prefix
        text status
        text current_health_state
        timestamptz last_heartbeat_at
        timestamptz created_at
        timestamptz updated_at
    }

    COLLECTOR_HEARTBEATS {
        uuid id PK
        uuid organization_id FK
        uuid collector_id FK
        timestamptz sent_at_utc
        timestamptz received_at_utc
        int clock_skew_ms
        numeric agent_cpu_pct
        numeric agent_memory_mb
        int buffer_queue_depth
        text status
    }

    TELEMETRY_EVENTS {
        uuid id PK
        uuid organization_id FK
        uuid collector_id FK
        uuid batch_id
        text client_event_id
        text event_type
        timestamptz recorded_at_utc
        timestamptz ingested_at_utc
        text health_state
        numeric composite_score
        jsonb metrics_payload
        char egress_proof_hash
    }

    INCIDENTS {
        uuid id PK
        uuid organization_id FK
        uuid collector_id FK
        bigint incident_number
        text title
        text severity
        text status
        text health_state_impact
        text root_cause_category
        text deterministic_summary
        text ai_explanation
        jsonb recommendation_playbook
        timestamptz started_at_utc
        timestamptz resolved_at_utc
        timestamptz created_at
        timestamptz updated_at
    }

    INCIDENT_EVIDENCE {
        uuid id PK
        uuid organization_id FK
        uuid incident_id FK
        uuid telemetry_event_id FK
        text signal_name
        numeric baseline_value
        numeric observed_value
        numeric z_score
        text evidence_type
        timestamptz detected_at_utc
        timestamptz created_at
    }

    PRIVACY_POLICIES {
        uuid id PK
        uuid organization_id FK
        int policy_version
        boolean mask_hostnames
        boolean mask_ip_addresses
        boolean drop_process_args
        boolean drop_raw_payloads
        text_array allowed_metric_keys
        int max_payload_bytes
        boolean enforce_strict_schema
        boolean is_active
        timestamptz created_at
        timestamptz updated_at
    }

    EGRESS_PROOFS {
        uuid id PK
        uuid organization_id FK
        uuid collector_id FK
        uuid batch_id
        timestamptz transmitted_at_utc
        int payload_byte_size
        char sha256_checksum
        int item_count
        text privacy_compliance_status
        jsonb audit_metadata
        timestamptz verified_at_utc
    }

    AUDIT_LOGS {
        uuid id PK
        uuid organization_id FK
        text actor_type
        uuid actor_id
        text action
        text target_resource
        uuid target_id
        jsonb details
        char ip_address_hash
        timestamptz created_at
    }
```

---

## 3. Detailed Entity Specifications

### 1. `organizations`
Defines the top-level tenant boundaries. Every operational resource in the platform is isolated by `organization_id`.
* **Primary Key:** `id UUID` (generated via `gen_random_uuid()`).
* **Constraints:** `uq_organizations_slug UNIQUE (slug)`.
* **Triggers:** Automatic UTC timestamp update on mutation.

### 2. `user_profiles`
Maintains user identity metadata synchronized with Supabase `auth.users`.
* **Primary Key:** `id UUID REFERENCES auth.users(id) ON DELETE CASCADE`.
* **Constraints:** `uq_user_profiles_email UNIQUE (email)`.

### 3. `memberships`
Implements multi-tenant Role-Based Access Control (RBAC).
* **Roles:** `owner`, `admin`, `analyst`, `viewer`.
* **Constraints:** `UNIQUE(organization_id, user_id)`.
* **Index:** `(organization_id, role)` and `(user_id)` for high-throughput tenant lookup.

### 4. `collectors`
Registers local privacy-preserving telemetry daemons installed on infrastructure nodes.
* **Security:** Plaintext API keys are **never stored**. Only `api_key_hash` (SHA-256) and a non-sensitive prefix `api_key_prefix` (e.g. `as_live_...`) are persisted.
* **Privacy:** Hostnames are hashed (`hostname_hash`) prior to storage if required by privacy policy.
* **Health States:** Four discrete states: `excellent`, `good`, `fair`, `poor`.
* **Constraints:** `UNIQUE(organization_id, name)`.

### 5. `collector_heartbeats`
Liveness monitoring and agent operational diagnostics.
* **Clock Skew Tracking:** Calculates `clock_skew_ms` between `sent_at_utc` and `received_at_utc` to identify local time drifting.
* **Buffer Queue Monitoring:** Tracks `buffer_queue_depth` to signal offline buffering backlogs.
* **Immutability:** Append-only table without mutation policies.

### 6. `telemetry_events`
Stores scrubbed, metadata-only time-series metric packets.
* **Idempotency Guarantee:** `UNIQUE (organization_id, batch_id, client_event_id)` ensures duplicate deliveries from offline buffer flushes are silently de-duplicated.
* **Health Scoring:** Stores the calculated `health_state` (`excellent`, `good`, `fair`, `poor`) and exact `composite_score` (0.00–100.00).
* **Payload Structure:** `metrics_payload JSONB` contains strictly numeric metric dimensions (CPU %, memory %, disk I/O bytes/sec, TCP socket counts, packet drop rate, probe latencies).
* **Proof Linkage:** Carries `egress_proof_hash` referencing the local audit frame.

### 7. `incidents`
Tracks correlated AIOps anomalies grouped into unified operational incidents.
* **Root Cause Categories:** `cpu_saturation`, `memory_exhaustion`, `disk_io_bottleneck`, `network_socket_churn`, `packet_loss`, `latency_degradation`, `composite_cascade`, `unknown`.
* **Explainability:** Stores `deterministic_summary` (rule-based causal diagnostics) and optional `ai_explanation` (Groq AI-generated contextual root cause analysis).
* **Playbook:** `recommendation_playbook JSONB` holds step-by-step mitigation actions.

### 8. `incident_evidence`
Mathematical and statistical proof attributing telemetry anomalies to an incident.
* **Statistical Metrics:** Records `baseline_value`, `observed_value`, and standard deviation multiplier `z_score`.
* **Evidence Types:** `statistical_anomaly`, `threshold_breach`, `temporal_correlation`.

### 9. `privacy_policies`
Tenant-configurable privacy parameters and redaction enforcement rules.
* **Settings:** `mask_hostnames`, `mask_ip_addresses`, `drop_process_args`, `drop_raw_payloads`.
* **Whitelist:** `allowed_metric_keys TEXT[]` restricts ingestion to authorized dimensions.
* **Max Payload:** Hard constraint `max_payload_bytes <= 262144` (256 KB) prevents buffer stuffing.

### 10. `egress_proofs`
Cryptographic proof receipts published by the local collector and verified during ingestion.
* **Verification:** `sha256_checksum CHAR(64)` matching the exact byte stream transmitted over the wire.
* **Status:** `certified_metadata_only`, `suspicious_payload_detected`, or `rejected`.
* **Immutability:** Append-only ledger accessible via the Egress Proof Panel.

### 11. `audit_logs`
Cryptographically auditable and immutable compliance activity log.
* **Actor Classification:** `user`, `collector`, `system`, `api_key`.
* **Privacy:** Captures `ip_address_hash` rather than raw client IP addresses.
* **Immutability:** Pure append-only log with zero update/delete permissions.

---

## 4. Query Performance Strategy

Indexes are intentionally placed to optimize high-throughput multi-tenant time-series read and write paths:
* `(organization_id, recorded_at_utc DESC)`: Primary timeline range queries for charts and dashboards.
* `(organization_id, collector_id, recorded_at_utc DESC)`: Fast drill-down into specific node metrics.
* `(organization_id, health_state, recorded_at_utc DESC)`: Rapid filtration of unhealthy infrastructure.
* `(organization_id, status, started_at_utc DESC)`: Immediate incident status queries.
* `(organization_id, sha256_checksum)`: Sub-millisecond verification lookups on the Egress Proof Panel.
