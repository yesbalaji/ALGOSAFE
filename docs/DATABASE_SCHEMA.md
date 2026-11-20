# ALGOSAFE Database Architecture & Entity Specifications
**Target Database:** Supabase PostgreSQL (PostgreSQL 15+)
**Version:** 2.0.0 (Hardened Production Schema)
**Standard:** Strict Multi-Tenant Isolation with Row Level Security (RLS) & Defense-in-Depth

---

## 1. Overview & Architectural Principles

The ALGOSAFE database schema is engineered specifically for autonomous infrastructure and network observability with uncompromising privacy guarantees. The foundational database tenets are:

1. **Strict Multi-Tenancy & Composite Foreign Keys:** All operational entities maintain an `organization_id` foreign key and are guarded by PostgreSQL Row Level Security (RLS). To prevent cross-tenant component linking, child tables enforce composite foreign keys `(organization_id, parent_id) REFERENCES parent_table(organization_id, id)`.
2. **Supabase-Managed Authentication:** User authentication is managed natively by Supabase `auth.users`. No mock or redundant `auth` schemas exist in production migrations. The `public.user_profiles` table maintains a cascading foreign key to `auth.users(id)`.
3. **Safe Transactional Onboarding:** Direct unauthenticated or unmanaged insertions into `organizations` are structurally prohibited. New organizations and their initial owner membership are provisioned atomically via the hardened `public.create_organization_with_owner(name, slug)` `SECURITY DEFINER` function.
4. **Role Escalation Protection:** Role transitions and membership additions are governed by strict RLS policies and the `trg_memberships_enforce_hierarchy` trigger. Administrators cannot create owners, promote themselves, or modify/demote existing owners. The platform enforces an invariant preventing removal or demotion of the final organization owner.
5. **Trusted Ingestion Boundary:** Ordinary authenticated dashboard users cannot manufacture or forge telemetry, heartbeats, egress proofs, incident evidence, or audit records. The FastAPI backend authenticates collectors independently via hashed tokens, validates payloads against approved metadata schemas, and ingests records using a protected server-side `service_role` credential.
6. **Zero-Raw-Data Storage & Data Minimization:** Cloud tables store strictly aggregated, normalized metadata, gauges, counters, latencies, and SHA-256 cryptographic proof hashes. Database check constraints reject records containing sensitive keys (e.g. `password`, `token`, `secret`, `raw_log`). Raw logs and commands remain exclusively on the edge host.
7. **Deterministic Idempotency:** The `telemetry_events` table enforces a compound unique constraint `(organization_id, batch_id, client_event_id)`. Retried batches or duplicate submissions from offline buffer flushes never corrupt telemetry baselines or result in duplicated records.
8. **UTC Microsecond Precision & Timezone Isolation:** All temporal fields use `TIMESTAMPTZ` with `DEFAULT now()`. Fragile conversions like `timezone('utc', now())` are eliminated to prevent implicit timezone casting distortion across non-UTC client sessions. Source node timezones are preserved in dedicated `source_timezone` metadata columns.
9. **Cryptographic Egress Auditability:** Every telemetry batch is linked to a SHA-256 frame hash in `egress_proofs`, enabling mathematical verification between what left the local collector and what entered cloud storage.
10. **Append-Only Immutability:** Audit logs, telemetry events, heartbeats, evidence records, and cryptographic proofs do not possess `UPDATE` or `DELETE` RLS policies, ensuring high compliance and non-repudiation.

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
        uuid id PK_FK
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
        text api_key_hash UK
        varchar api_key_prefix
        text status
        text current_health_state
        text source_timezone
        timestamptz last_heartbeat_at
        timestamptz created_at
        timestamptz updated_at
    }

    COLLECTOR_HEARTBEATS {
        uuid id PK
        uuid organization_id FK
        uuid collector_id FK
        text source_timezone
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
        text source_timezone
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
        text source_timezone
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
Defines top-level tenant boundaries. Every operational resource in the platform is isolated by `organization_id`.
* **Primary Key:** `id UUID` (generated via `gen_random_uuid()`).
* **Constraints:** `CONSTRAINT uq_organizations_slug UNIQUE (slug)`, `CHECK (data_retention_days >= 7 AND data_retention_days <= 365)`.
* **Onboarding Policy:** Direct `INSERT` by authenticated users is disabled. Tenants are provisioned exclusively via the transactional `SECURITY DEFINER` function `public.create_organization_with_owner(name, slug)`.
* **Triggers:** `trg_organizations_updated_at` (sets `updated_at = now()`) and `trg_organizations_before_delete` (sets transactional deletion context).

### 2. `user_profiles`
Maintains user identity metadata synchronized with Supabase `auth.users`.
* **Primary Key:** `id UUID REFERENCES auth.users(id) ON DELETE CASCADE`.
* **Constraints:** `CONSTRAINT uq_user_profiles_email UNIQUE (email)`.
* **RLS:** Users can view their own profile and profiles of peers within their shared organizations; mutation is restricted to the user themselves (`id = auth.uid()`).

### 3. `memberships`
Implements multi-tenant Role-Based Access Control (RBAC).
* **Roles:** `owner`, `admin`, `analyst`, `viewer`.
* **Constraints:** `CONSTRAINT uq_memberships_org_user UNIQUE (organization_id, user_id)`.
* **Triggers:** `trg_memberships_enforce_hierarchy` enforces:
  - Initial membership for an organization must be `owner`.
  - Administrators cannot assign or invite `owner` roles.
  - Members cannot alter their own roles or self-promote.
  - Administrators cannot modify, demote, or delete `owner` accounts.
  - The final remaining owner of an organization cannot be deleted or demoted.

### 4. `collectors`
Registers local privacy-preserving telemetry daemons installed on infrastructure nodes.
* **Security:** Plaintext API keys are **never stored**. Only `api_key_hash` (SHA-256) and a non-sensitive prefix `api_key_prefix` (e.g. `as_live_...`) are persisted.
* **Timezone Safety:** Captures `source_timezone TEXT NOT NULL DEFAULT 'UTC'`.
* **Composite Integrity:** `CONSTRAINT uq_collectors_org_id UNIQUE (organization_id, id)` enables downstream composite foreign key enforcement.
* **Constraints:** `CONSTRAINT uq_collectors_org_name UNIQUE (organization_id, name)`, `CONSTRAINT uq_collectors_api_key_hash UNIQUE (api_key_hash)`.

### 5. `collector_heartbeats`
Liveness monitoring, health auditing, and agent operational diagnostics.
* **Composite Foreign Key:** `CONSTRAINT fk_heartbeats_collector FOREIGN KEY (organization_id, collector_id) REFERENCES public.collectors(organization_id, id) ON DELETE CASCADE`. Prevents associating heartbeats with collectors of a foreign tenant.
* **Ingestion Gate:** RLS `INSERT` policy restricted strictly to `auth.role() = 'service_role'`. Dashboard users cannot forge heartbeat records.
* **Immutability:** Append-only ledger with zero `UPDATE` or `DELETE` policies.

### 6. `telemetry_events`
Stores scrubbed, metadata-only time-series metric packets.
* **Composite Foreign Key:** `CONSTRAINT fk_telemetry_collector FOREIGN KEY (organization_id, collector_id) REFERENCES public.collectors(organization_id, id) ON DELETE CASCADE`.
* **Idempotency Guarantee:** `CONSTRAINT uq_telemetry_idempotency UNIQUE (organization_id, batch_id, client_event_id)` ensures duplicate deliveries from offline buffer flushes are silently rejected.
* **Data Minimization:** `CONSTRAINT chk_telemetry_payload_no_secrets` uses the PostgreSQL JSONB key existence operator (`?|`) to reject payloads containing sensitive keys (`password`, `secret`, `token`, `auth`, `authorization`, `cookie`, `raw_log`, `raw_payload`, `cmdline`, `args`).
* **Ingestion Gate:** RLS `INSERT` restricted strictly to `auth.role() = 'service_role'`.

### 7. `incidents`
Tracks correlated AIOps anomalies grouped into unified operational incidents.
* **Composite Foreign Key:** `CONSTRAINT fk_incidents_collector FOREIGN KEY (organization_id, collector_id) REFERENCES public.collectors(organization_id, id) ON DELETE SET NULL`.
* **Composite Unique Constraint:** `CONSTRAINT uq_incidents_org_id UNIQUE (organization_id, id)` supports child evidence linkage.
* **Lifecycle:** `severity IN ('low', 'medium', 'high', 'critical')`, `status IN ('open', 'investigating', 'mitigated', 'resolved', 'dismissed')`.

### 8. `incident_evidence`
Statistical and anomaly evidence attributing telemetry signals to an incident.
* **Composite Foreign Keys:**
  - `CONSTRAINT fk_incident_evidence_incident FOREIGN KEY (organization_id, incident_id) REFERENCES public.incidents(organization_id, id) ON DELETE CASCADE`.
  - `CONSTRAINT fk_incident_evidence_telemetry FOREIGN KEY (organization_id, telemetry_event_id) REFERENCES public.telemetry_events(organization_id, id) ON DELETE SET NULL`.
* **Ingestion Gate:** Insertions restricted to `auth.role() = 'service_role'`.

### 9. `privacy_policies`
Tenant-configurable privacy parameters and boundary rules.
* **Configuration:** `mask_hostnames`, `mask_ip_addresses`, `drop_process_args`, `drop_raw_payloads`.
* **Constraints:** `CONSTRAINT uq_privacy_policies_org_version UNIQUE (organization_id, policy_version)`, `CHECK (max_payload_bytes > 0 AND max_payload_bytes <= 262144)`.

### 10. `egress_proofs`
Cryptographic proof receipts published by the local collector and verified during ingestion.
* **Composite Foreign Key:** `CONSTRAINT fk_egress_proofs_collector FOREIGN KEY (organization_id, collector_id) REFERENCES public.collectors(organization_id, id) ON DELETE CASCADE`.
* **Data Minimization & Verification:** `CONSTRAINT chk_egress_checksum_format CHECK (sha256_checksum ~* '^[a-f0-9]{64}$')`, `CONSTRAINT chk_egress_metadata_no_secrets CHECK (NOT (audit_metadata ?| ...))`.
* **Ingestion Gate:** RLS `INSERT` restricted to `auth.role() = 'service_role'`.

### 11. `audit_logs`
Cryptographically auditable and immutable compliance activity log.
* **Data Minimization:** `CONSTRAINT chk_audit_logs_details_no_secrets CHECK (NOT (details ?| ARRAY['password', 'secret', 'token', 'auth', 'authorization', 'cookie']))`.
* **Ingestion Gate:** Insertions strictly restricted to `auth.role() = 'service_role'`.
* **Immutability:** Pure append-only log with zero update/delete permissions.

---

## 4. Query Performance Strategy

Indexes are intentionally placed to optimize high-throughput multi-tenant time-series read and write paths:
* `(organization_id, recorded_at_utc DESC)`: Primary timeline range queries for charts and dashboards.
* `(organization_id, collector_id, recorded_at_utc DESC)`: Fast drill-down into specific node metrics.
* `(organization_id, health_state, recorded_at_utc DESC)`: Rapid filtration of unhealthy infrastructure.
* `(organization_id, status, started_at_utc DESC)`: Immediate incident status queries.
* `(organization_id, sha256_checksum)`: Sub-millisecond verification lookups on the Egress Proof Panel.
* `(organization_id, role)` & `(user_id)`: Instantaneous membership and authorization evaluation for RLS helper functions.
