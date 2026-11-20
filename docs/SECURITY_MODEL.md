# ALGOSAFE Security Model & Tenant Isolation Architecture
**Project:** ALGOSAFE (CICADA HACKATHON 2026)
**Standard:** Zero-Trust, Zero-Raw-Data Telemetry, Defense-in-Depth
**Revision:** 2.0.0 (Hardened Production Security Model)

---

## 1. Security Philosophy & Threat Model

ALGOSAFE is engineered around the core principle of **"Privacy-Preserving Infrastructure Observability"**. In traditional monitoring stacks, raw application logs, database queries, environment variables, credentials, and customer personal data (PII) frequently cross network boundaries into third-party SaaS cloud platforms.

ALGOSAFE breaks this vulnerability vector by establishing an absolute privacy boundary at the local edge:

```
[ Edge Infrastructure ]                             [ FastAPI Ingestion Gateway ]           [ Centralized Supabase SaaS ]
+----------------------+                                 +-----------------------+               +-----------------------+
|  Local Applications  |                                 |                       |               |                       |
|  & Host OS Metrics   |                                 |  Verify Collector     |               |  Row Level Security   |
+----------------------+                                 |  Token (SHA-256)      |               |  (Tenant Isolation)   |
           |                                             +-----------------------+               +-----------------------+
           v                                                         |                                       ^
+----------------------+     HTTPS / Bearer Collector Token          |  Server-Side Supabase Client          |
|  ALGOSAFE Collector  |-------------------------------------------->|  (service_role Credential)           |
|  - Scrub PII & Args  |     Strict Metadata Payload                 |  Insert Verified Tenant ID            |
|  - Compute SHA-256   |     + Egress Frame Checksum                 +-------------------------------------->+
|  - Local Audit Log   |                                                                                     |
+----------------------+                                                                                     v
                                                                                                 +-----------------------+
                                                                                                 |  PostgreSQL Engine    |
                                                                                                 |  - Composite FKs      |
                                                                                                 |  - Check Constraints  |
                                                                                                 |  - Hierarchy Triggers |
                                                                                                 +-----------------------+
```

### Threat Vectors Defeated
1. **Accidental PII / Credential Leakage:** Scrubbed at source by the edge collector daemon and enforced by database check constraints (`chk_telemetry_payload_no_secrets`) rejecting payloads containing sensitive keys.
2. **Cross-Tenant Data Exposure:** Blocked by PostgreSQL Row Level Security (RLS) on all tenant-bearing tables and fortified by composite foreign keys `(organization_id, parent_id)`.
3. **Privilege Escalation:** Structural trigger `trg_memberships_enforce_hierarchy` and restrictive RLS policies prevent administrators from promoting themselves, creating owners, or modifying/demoting owners.
4. **Forged Telemetry / Proof Manufacturing:** Ordinary dashboard users have zero `INSERT` privileges on telemetry, heartbeats, evidence, egress proofs, and audit logs. Only the backend ingestion gateway running with `service_role` credentials can insert verified telemetry.
5. **Replay & Offline Burst Duplication:** Defeated by deterministic `(organization_id, batch_id, client_event_id)` uniqueness constraints and idempotency checking.
6. **Compromise of Agent Credentials:** Plaintext API keys and tokens are **never stored** in the database. Only SHA-256 hashes are persisted.
7. **Service-Role Key Exposure:** The Supabase `service_role` key is strictly a backend secret. It is never bundled in frontend clients or used as the collector authentication credential.
8. **Tampering with Audit Logs / Proofs:** Prohibited by structural absence of `UPDATE` and `DELETE` RLS policies on audit and proof tables.

---

## 2. Safe Organization Onboarding Flow

To eliminate circular deadlocks between organization creation and owner membership insertion, direct `INSERT` operations on `public.organizations` are blocked for authenticated users.

Onboarding executes via a hardened transactional `SECURITY DEFINER` function:

```sql
public.create_organization_with_owner(p_name TEXT, p_slug TEXT) RETURNS UUID
```

### Onboarding Security Specifications:
1. **Session-Derived Ownership:** The function derives the initial owner strictly from `auth.uid()`. Callers cannot pass an arbitrary user ID or role.
2. **Input Validation:** Enforces strict slug validation (`^[a-z0-9]+(?:-[a-z0-9]+)*$`, 3–64 characters) and organization name constraints (1–255 characters).
3. **Atomic Execution:** Inserts the organization record and the first `owner` membership in a single atomic database transaction. Any failure rolls back both insertions.
4. **Search Path Hardening:** Executed with `SET search_path = ''` to prevent search path hijacking.
5. **Least Privilege:** Function execution is explicitly revoked from `PUBLIC` and `anon`, and granted only to `authenticated` and `service_role`.

---

## 3. Row Level Security (RLS) Policy Matrix

All database operations execute under strict Row Level Security. Tenant isolation is enforced inside the database engine:

| Table | SELECT Policy | INSERT Policy | UPDATE Policy | DELETE Policy |
| :--- | :--- | :--- | :--- | :--- |
| `organizations` | Tenant members | **BLOCKED** (Use `create_organization_with_owner`) | `owner`, `admin` | `owner` only |
| `user_profiles` | Self or Org peers | Self (`auth.uid()`) | Self (`auth.uid()`) | Blocked |
| `memberships` | Org members | `owner` (any role) / `admin` (non-owner, no self) | `owner` (any) / `admin` (non-owner, no self) | `owner` / `admin` (non-owner) / Self (non-owner) |
| `collectors` | Org members | `owner`, `admin`, `analyst` | `owner`, `admin` | `owner` only |
| `collector_heartbeats` | Org members | `service_role` only | **BLOCKED (Immutable)** | **BLOCKED (Immutable)** |
| `telemetry_events` | Org members | `service_role` only | **BLOCKED (Immutable)** | **BLOCKED (Immutable)** |
| `incidents` | Org members | `owner`, `admin`, `analyst` or `service_role` | `owner`, `admin`, `analyst` | `owner` only |
| `incident_evidence` | Org members | `service_role` only | **BLOCKED (Immutable)** | **BLOCKED (Immutable)** |
| `privacy_policies` | Org members | `owner`, `admin` | `owner`, `admin` | `owner` only |
| `egress_proofs` | Org members | `service_role` only | **BLOCKED (Immutable)** | **BLOCKED (Immutable)** |
| `audit_logs` | `owner`, `admin`, `analyst` | `service_role` only | **BLOCKED (Immutable)** | **BLOCKED (Immutable)** |

### Security Definer Helper Functions
All tenant context evaluation functions operate with pinned empty search paths:
* `public.current_user_tenant_ids()`: Returns all active tenant IDs for `auth.uid()`.
* `public.has_tenant_role(p_organization_id, p_roles)`: Evaluates whether the caller holds authorized roles within a tenant.

---

## 4. Role-Based Access Control (RBAC) & Escalation Protections

ALGOSAFE defines four distinct organizational roles:
* **Owner (`owner`):** Full tenant authority, billing, membership management, collector registration, privacy policy authoring, tenant deletion.
* **Admin (`admin`):** Operational management: manages collectors, configures privacy policies, manages non-owner team memberships.
* **Analyst (`analyst`):** Observability investigator: registers collectors, updates incident lifecycle states, reviews telemetry and audit logs.
* **Viewer (`viewer`):** Read-only stakeholder: inspects fleet health states, telemetry charts, incident reports, and the Egress Proof Panel.

### Invariants Enforced by `trg_memberships_enforce_hierarchy`:
1. **No Owner Creation by Admins:** Administrators cannot invite, create, or promote users to the `owner` role.
2. **No Self-Promotion:** Users cannot update their own membership row to elevate privileges.
3. **Admin Subordination:** Administrators cannot alter, demote, or delete an `owner` membership.
4. **Last Owner Preservation:** The final remaining owner of an active organization cannot be demoted or deleted. Attempting to remove the sole owner raises an `integrity_constraint_violation` exception.
5. **Initial Member Invariant:** The first member added to an organization must hold the `owner` role.

---

## 5. Backend Collector Authentication & Service-Role Separation

### Critical Architectural Separation:
* **Collector Token (`as_live_...`):** High-entropy bearer token deployed with the edge collector. Authenticates the collector to the FastAPI Ingestion Gateway.
* **Supabase `service_role` Key:** Server-side administrative secret held strictly within the FastAPI environment. Bypasses RLS to insert verified, sanitized records.

```
[ Edge Collector ]                     [ FastAPI Gateway ]                      [ Supabase PostgreSQL ]
        |                                       |                                         |
        |--- 1. POST /api/v1/telemetry -------->|                                         |
        |    Header: Bearer as_live_xxx         |                                         |
        |    Payload: Metadata + Checksum       |                                         |
        |                                       |--- 2. Hash token (SHA-256)              |
        |                                       |--- 3. Lookup collector in DB ---------->|
        |                                       |<-- Returns organization_id & status ----|
        |                                       |                                         |
        |                                       |--- 4. Verify token & active status      |
        |                                       |--- 5. Validate schema & sanitize        |
        |                                       |--- 6. Verify SHA-256 payload checksum   |
        |                                       |                                         |
        |                                       |--- 7. INSERT via service_role credential|
        |                                       |       (Sets validated organization_id)->|
        |<-- 8. 200 OK (Batch Certified) -------|                                         |
```

### Ingestion Hygiene Rules:
1. Collectors **never receive or use** the Supabase `service_role` key.
2. The frontend web application **never receives** the Supabase `service_role` key.
3. The database rejects any direct insertion into `telemetry_events`, `collector_heartbeats`, `incident_evidence`, `egress_proofs`, and `audit_logs` that originates from an authenticated frontend session (`auth.role() <> 'service_role'`).

---

## 6. Cryptographic Egress Evidence Integrity

To mathematically guarantee that no sensitive data leaves the host:

1. **Local Frame Hashing:** When the edge collector packages a telemetry batch, it canonicalizes the JSON payload and computes a SHA-256 checksum:
   $$\text{Checksum} = \text{SHA256}(\text{CanonicalJSON}(\text{batch}))$$
2. **Local Ledger:** The agent writes the exact outbound byte size, timestamp, item count, and checksum to its local immutable audit file.
3. **Gateway Verification:** The FastAPI backend recalculates `SHA256(received_payload)`:
   * If the hash matches and the payload adheres to the strict metadata schema, an `egress_proofs` record is stored with `privacy_compliance_status = 'certified_metadata_only'`.
   * If hash mismatch or forbidden attributes are detected, the payload is rejected and marked `suspicious_payload_detected`.
4. **Verification Proof Panel:** Operators can independently compare the hash in their local host logs against the `egress_proofs` ledger in the dashboard.

---

## 7. Known Limitations & Operational Considerations

1. **Clock Skew:** Edge collectors with severe system clock drift (> 300 seconds) will register elevated `clock_skew_ms` in `collector_heartbeats`. While the database stores `received_at_utc` accurately using `now()`, extreme skew may affect time-series correlation windows until NTP synchronization is restored.
2. **Local Buffer Capacity:** If the edge collector is partitioned from the network, telemetry is buffered locally up to the configured SQLite queue depth. Upon reconnection, idempotency constraints `(organization_id, batch_id, client_event_id)` prevent duplicates during burst flushes.
3. **Database Connection Limits:** High collector counts require connection pooling (e.g. Supabase PgBouncer / Supavisor) in front of PostgreSQL, as each active FastAPI worker process maintains a pool of server connections.
