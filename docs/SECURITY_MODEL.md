# ALGOSAFE Security Model & Tenant Isolation Architecture
**Project:** ALGOSAFE (CICADA HACKATHON 2026)  
**Standard:** Zero-Trust, Zero-Raw-Data Telemetry, Defense-in-Depth  

---

## 1. Security Philosophy & Threat Model

ALGOSAFE is designed around the core principle of **"Privacy-Preserving Infrastructure Observability"**. In conventional observability platforms, raw server logs, request bodies, stack traces, and database connection strings frequently leak across enterprise network boundaries into SaaS cloud providers. 

ALGOSAFE breaks this vulnerability vector by establishing an impenetrable privacy boundary at the local edge:

```
[ Local Infrastructure ]                           [ Cloud SaaS Boundary ]
  +--------------------+                               +------------------+
  | Application Logs   |  X  BLOCKED AT SOURCE         |                  |
  | Customer Data/PII  |  X  (Never Leaves Host)       |                  |
  | Database Queries   |  X                            |                  |
  +--------------------+                               |                  |
           |                                           |                  |
           v                                           |                  |
  +--------------------+      Strict Metadata          |                  |
  | Privacy Scrubber   |------------------------------>| Centralized SaaS |
  | & SHA-256 Auditor  |    Aggregated Gauges Only     | Ingestion Gate   |
  +--------------------+    + Cryptographic Proof      +------------------+
```

### Threat Vectors Addressed
1. **Accidental PII / Credential Leakage:** Eliminated at source via the Local Scrubber and verified via the Outbound Egress Proof.
2. **Cross-Tenant Data Exposure:** Prevented by PostgreSQL Row Level Security (RLS) on all tenant-bearing tables.
3. **Replay & Offline Burst Duplication:** Defeated by deterministic `(organization_id, batch_id, client_event_id)` uniqueness constraints and idempotency checking.
4. **Cloud Compromise of Agent Credentials:** Plaintext API keys and tokens are **never stored** in the database. Only SHA-256 hashes are persisted.
5. **Tampering with Audit Logs / Proofs:** Prohibited by structural absence of `UPDATE` and `DELETE` RLS policies on audit and proof tables.

---

## 2. Tenant Isolation & Row Level Security (RLS)

All database operations execute under strict Row Level Security. Tenant isolation is enforced inside the database engine, ensuring that application code bugs cannot cause cross-tenant data leakage.

### Security Definer Helper Functions
Two hardened, security-definer helper functions govern tenant access:

```sql
-- 1. Evaluates all valid tenant IDs accessible to the session
public.current_user_tenant_ids() RETURNS TABLE (organization_id UUID)

-- 2. Checks role membership within a specific organization
public.has_tenant_role(p_organization_id UUID, p_roles TEXT[]) RETURNS BOOLEAN
```
Both functions execute with `SECURITY DEFINER` and have their search paths pinned to `public` to prevent search path poisoning.

### Row Level Security Policy Matrix

| Table | SELECT Policy | INSERT Policy | UPDATE Policy | DELETE Policy |
| :--- | :--- | :--- | :--- | :--- |
| `organizations` | Org members | Authenticated users | `owner`, `admin` | `owner` only |
| `user_profiles` | Self or Org peers | Self (`auth.uid()`) | Self (`auth.uid()`) | Blocked |
| `memberships` | Org members | `owner`, `admin` | `owner`, `admin` | `owner`, `admin` or Self leave |
| `collectors` | Org members | `owner`, `admin`, `analyst` | `owner`, `admin` | `owner` only |
| `collector_heartbeats` | Org members | Org members or `service_role` | **BLOCKED (Immutable)** | **BLOCKED (Immutable)** |
| `telemetry_events` | Org members | Org members or `service_role` | **BLOCKED (Immutable)** | **BLOCKED (Immutable)** |
| `incidents` | Org members | `owner`, `admin`, `analyst` or `service_role` | `owner`, `admin`, `analyst` | `owner` only |
| `incident_evidence` | Org members | `owner`, `admin`, `analyst` or `service_role` | **BLOCKED (Immutable)** | **BLOCKED (Immutable)** |
| `privacy_policies` | Org members | `owner`, `admin` | `owner`, `admin` | `owner` only |
| `egress_proofs` | Org members | Org members or `service_role` | **BLOCKED (Immutable)** | **BLOCKED (Immutable)** |
| `audit_logs` | `owner`, `admin`, `analyst` | Org members or `service_role` | **BLOCKED (Immutable)** | **BLOCKED (Immutable)** |

---

## 3. Role-Based Access Control (RBAC)

ALGOSAFE defines four distinct organizational roles:

1. **Owner (`owner`):** Complete authority over the organization, billing, membership invitations/demotions, collector enrollment/revocation, policy overrides, and tenant deletion.
2. **Admin (`admin`):** Full operational control: manages collectors, configures privacy policies, adjusts alerting thresholds, and manages team memberships (excluding owner deletion).
3. **Analyst (`analyst`):** Technical investigator: registers collector nodes, updates incident lifecycle states, reviews telemetry, and analyzes correlated root cause reports. Cannot modify privacy policies or remove users.
4. **Viewer (`viewer`):** Read-only stakeholder: inspects fleet health states, views telemetry charts, reviews incident reports, and audits the Egress Proof Panel. Cannot modify configuration or operational states.

---

## 4. Collector Credential & Token Hygiene

Local telemetry collectors authenticate to the centralized SaaS ingestion gateway via high-entropy tokens:

1. **Token Generation:** The collector agent token is generated upon enrollment (e.g. `as_live_8f3a9d21...`).
2. **Hashing at Rest:** The cloud database **never** receives or stores the raw token string. It stores:
   * `api_key_hash`: Hex-encoded SHA-256 hash of the token.
   * `api_key_prefix`: The first 12 characters of the token (e.g. `as_live_8f3a`), allowing operators to identify which token is deployed without exposing secret material.
3. **Verification:** Ingestion requests transmit the token in the `Authorization: Bearer <token>` header. The gateway computes `SHA256(token)` in constant time and compares it against `collectors.api_key_hash`.
4. **Revocation:** Changing a collector's status to `revoked` immediately invalidates ingestion requests from that node.

---

## 5. Cryptographic Egress Proof Audit Trail

To provide verifiable mathematical certainty that raw data never exits the local infrastructure:

1. **Local Frame Hashing:** When the local collector agent prepares a telemetry batch, it canonicalizes the JSON payload and computes a SHA-256 checksum:
   $$\text{Checksum} = \text{SHA256}(\text{CanonicalJSON}(\text{batch}))$$
2. **Audit Receipt Creation:** The local agent writes the exact outbound byte size, timestamp, item count, and hash to its local audit log.
3. **SaaS Verification:** Upon ingestion, the backend recalculates the SHA-256 checksum across the received payload:
   * If the hashes match and the payload strictly adheres to the metadata whitelist, an `egress_proofs` record is stored with status `certified_metadata_only`.
   * If non-whitelisted attributes are present, the payload is rejected with status `suspicious_payload_detected`.
4. **Egress Proof Panel:** Operators can view both the received hash and inspect the canonical metadata payload on the dashboard to verify zero sensitive data transmission.
