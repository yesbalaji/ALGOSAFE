-- =============================================================================
-- Migration: 20261121000001_initial_schema.sql
-- Project: ALGOSAFE - Privacy-First Infrastructure Observability & AIOps
-- Target: Supabase PostgreSQL (PostgreSQL 15+)
-- Description: Core hardened schema definition with 11 entities, composite tenant
--              foreign keys, UTC timestamp defaults, performance indexes, and
--              strict data minimization constraints.
-- =============================================================================

-- Ensure required PostgreSQL extensions are enabled
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Common trigger function to automatically refresh updated_at on record mutation
-- Pinned search_path prevents search_path poisoning attacks
CREATE OR REPLACE FUNCTION public.set_current_timestamp_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = '';

REVOKE ALL ON FUNCTION public.set_current_timestamp_updated_at() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.set_current_timestamp_updated_at() TO authenticated, service_role;

-- =============================================================================
-- 1. ORGANIZATIONS (Tenant Boundary)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    data_retention_days INTEGER NOT NULL DEFAULT 30 CHECK (data_retention_days >= 7 AND data_retention_days <= 365),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_organizations_slug UNIQUE (slug)
);

CREATE TRIGGER trg_organizations_updated_at
    BEFORE UPDATE ON public.organizations
    FOR EACH ROW
    EXECUTE FUNCTION public.set_current_timestamp_updated_at();

-- =============================================================================
-- 2. USER PROFILES (Synchronized with Supabase auth.users)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.user_profiles (
    id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    full_name TEXT,
    avatar_url TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_user_profiles_email UNIQUE (email)
);

CREATE TRIGGER trg_user_profiles_updated_at
    BEFORE UPDATE ON public.user_profiles
    FOR EACH ROW
    EXECUTE FUNCTION public.set_current_timestamp_updated_at();

-- =============================================================================
-- 3. MEMBERSHIPS (Role-Based Tenant Access)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.memberships (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES public.user_profiles(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'analyst', 'viewer')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_memberships_org_user UNIQUE (organization_id, user_id)
);

CREATE TRIGGER trg_memberships_updated_at
    BEFORE UPDATE ON public.memberships
    FOR EACH ROW
    EXECUTE FUNCTION public.set_current_timestamp_updated_at();

-- =============================================================================
-- 4. COLLECTORS (Registered Local Telemetry Daemons)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.collectors (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    hostname_hash TEXT NOT NULL,
    os_type TEXT NOT NULL CHECK (os_type IN ('linux', 'windows', 'darwin', 'container')),
    agent_version TEXT NOT NULL,
    api_key_hash TEXT NOT NULL,
    api_key_prefix VARCHAR(16) NOT NULL,
    status TEXT NOT NULL DEFAULT 'enrolled' CHECK (status IN ('enrolled', 'active', 'degraded', 'offline', 'revoked')),
    current_health_state TEXT NOT NULL DEFAULT 'good' CHECK (current_health_state IN ('excellent', 'good', 'fair', 'poor')),
    source_timezone TEXT NOT NULL DEFAULT 'UTC',
    last_heartbeat_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_collectors_org_id UNIQUE (organization_id, id),
    CONSTRAINT uq_collectors_org_name UNIQUE (organization_id, name),
    CONSTRAINT uq_collectors_api_key_hash UNIQUE (api_key_hash)
);

CREATE TRIGGER trg_collectors_updated_at
    BEFORE UPDATE ON public.collectors
    FOR EACH ROW
    EXECUTE FUNCTION public.set_current_timestamp_updated_at();

-- =============================================================================
-- 5. COLLECTOR HEARTBEATS (Liveness, Health & Clock Skew Auditing)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.collector_heartbeats (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    collector_id UUID NOT NULL,
    source_timezone TEXT NOT NULL DEFAULT 'UTC',
    sent_at_utc TIMESTAMPTZ NOT NULL,
    received_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    clock_skew_ms INTEGER NOT NULL DEFAULT 0,
    agent_cpu_pct NUMERIC(5, 2) CHECK (agent_cpu_pct >= 0 AND agent_cpu_pct <= 100),
    agent_memory_mb NUMERIC(9, 2) CHECK (agent_memory_mb >= 0),
    buffer_queue_depth INTEGER NOT NULL DEFAULT 0 CHECK (buffer_queue_depth >= 0),
    status TEXT NOT NULL DEFAULT 'healthy' CHECK (status IN ('healthy', 'degraded', 'offline')),
    CONSTRAINT fk_heartbeats_collector FOREIGN KEY (organization_id, collector_id)
        REFERENCES public.collectors(organization_id, id) ON DELETE CASCADE
);

-- =============================================================================
-- 6. TELEMETRY EVENTS (Strict Metadata-Only Time-Series Stream)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.telemetry_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    collector_id UUID NOT NULL,
    batch_id UUID NOT NULL,
    client_event_id TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type IN ('system_metrics', 'network_metrics', 'service_probe', 'health_summary')),
    source_timezone TEXT NOT NULL DEFAULT 'UTC',
    recorded_at_utc TIMESTAMPTZ NOT NULL,
    ingested_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    health_state TEXT NOT NULL CHECK (health_state IN ('excellent', 'good', 'fair', 'poor')),
    composite_score NUMERIC(5, 2) NOT NULL CHECK (composite_score >= 0.00 AND composite_score <= 100.00),
    metrics_payload JSONB NOT NULL,
    egress_proof_hash CHAR(64) NOT NULL,
    CONSTRAINT fk_telemetry_collector FOREIGN KEY (organization_id, collector_id)
        REFERENCES public.collectors(organization_id, id) ON DELETE CASCADE,
    CONSTRAINT uq_telemetry_events_org_id UNIQUE (organization_id, id),
    CONSTRAINT uq_telemetry_idempotency UNIQUE (organization_id, batch_id, client_event_id),
    CONSTRAINT chk_telemetry_payload_no_secrets CHECK (
        NOT (metrics_payload ?| ARRAY['password', 'secret', 'token', 'auth', 'authorization', 'cookie', 'raw_log', 'raw_payload', 'cmdline', 'args'])
    ),
    CONSTRAINT chk_telemetry_payload_size CHECK (pg_column_size(metrics_payload) <= 65536)
);

-- =============================================================================
-- 7. INCIDENTS (Correlated AIOps Incidents & Explanations)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    collector_id UUID,
    incident_number BIGINT GENERATED ALWAYS AS IDENTITY,
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'investigating', 'mitigated', 'resolved', 'dismissed')),
    health_state_impact TEXT NOT NULL CHECK (health_state_impact IN ('excellent', 'good', 'fair', 'poor')),
    root_cause_category TEXT NOT NULL CHECK (root_cause_category IN (
        'cpu_saturation',
        'memory_exhaustion',
        'disk_io_bottleneck',
        'network_socket_churn',
        'packet_loss',
        'latency_degradation',
        'composite_cascade',
        'unknown'
    )),
    deterministic_summary TEXT NOT NULL,
    ai_explanation TEXT,
    recommendation_playbook JSONB NOT NULL DEFAULT '[]'::jsonb,
    started_at_utc TIMESTAMPTZ NOT NULL,
    resolved_at_utc TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_incidents_collector FOREIGN KEY (organization_id, collector_id)
        REFERENCES public.collectors(organization_id, id) ON DELETE SET NULL (collector_id),
    CONSTRAINT uq_incidents_org_id UNIQUE (organization_id, id),
    CONSTRAINT chk_incident_resolution CHECK (resolved_at_utc IS NULL OR resolved_at_utc >= started_at_utc)
);

CREATE TRIGGER trg_incidents_updated_at
    BEFORE UPDATE ON public.incidents
    FOR EACH ROW
    EXECUTE FUNCTION public.set_current_timestamp_updated_at();

-- =============================================================================
-- 8. INCIDENT EVIDENCE (Statistical Anomalies Linked to Incidents)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.incident_evidence (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    incident_id UUID NOT NULL,
    telemetry_event_id UUID,
    signal_name TEXT NOT NULL,
    baseline_value NUMERIC(14, 4) NOT NULL,
    observed_value NUMERIC(14, 4) NOT NULL,
    z_score NUMERIC(9, 4) NOT NULL,
    evidence_type TEXT NOT NULL CHECK (evidence_type IN ('statistical_anomaly', 'threshold_breach', 'temporal_correlation')),
    detected_at_utc TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_incident_evidence_incident FOREIGN KEY (organization_id, incident_id)
        REFERENCES public.incidents(organization_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_incident_evidence_telemetry FOREIGN KEY (organization_id, telemetry_event_id)
        REFERENCES public.telemetry_events(organization_id, id) ON DELETE SET NULL (telemetry_event_id)
);

-- =============================================================================
-- 9. PRIVACY POLICIES (Tenant Scrubbing & Boundary Rules)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.privacy_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    policy_version INTEGER NOT NULL DEFAULT 1 CHECK (policy_version > 0),
    mask_hostnames BOOLEAN NOT NULL DEFAULT true,
    mask_ip_addresses BOOLEAN NOT NULL DEFAULT true,
    drop_process_args BOOLEAN NOT NULL DEFAULT true,
    drop_raw_payloads BOOLEAN NOT NULL DEFAULT true,
    allowed_metric_keys TEXT[] NOT NULL DEFAULT ARRAY['cpu', 'memory', 'disk', 'network', 'sockets', 'service_probe'],
    max_payload_bytes INTEGER NOT NULL DEFAULT 65536 CHECK (max_payload_bytes > 0 AND max_payload_bytes <= 262144),
    enforce_strict_schema BOOLEAN NOT NULL DEFAULT true,
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_privacy_policies_org_version UNIQUE (organization_id, policy_version)
);

CREATE TRIGGER trg_privacy_policies_updated_at
    BEFORE UPDATE ON public.privacy_policies
    FOR EACH ROW
    EXECUTE FUNCTION public.set_current_timestamp_updated_at();

-- =============================================================================
-- 10. EGRESS PROOFS (Cryptographic Egress Audit Receipts)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.egress_proofs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    collector_id UUID NOT NULL,
    batch_id UUID NOT NULL,
    source_timezone TEXT NOT NULL DEFAULT 'UTC',
    transmitted_at_utc TIMESTAMPTZ NOT NULL,
    payload_byte_size INTEGER NOT NULL CHECK (payload_byte_size > 0 AND payload_byte_size <= 262144),
    sha256_checksum CHAR(64) NOT NULL,
    item_count INTEGER NOT NULL CHECK (item_count > 0),
    privacy_compliance_status TEXT NOT NULL DEFAULT 'certified_metadata_only'
        CHECK (privacy_compliance_status IN ('certified_metadata_only', 'suspicious_payload_detected', 'rejected')),
    audit_metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    verified_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_egress_proofs_collector FOREIGN KEY (organization_id, collector_id)
        REFERENCES public.collectors(organization_id, id) ON DELETE CASCADE,
    CONSTRAINT uq_egress_proofs_org_batch UNIQUE (organization_id, batch_id),
    CONSTRAINT chk_egress_checksum_format CHECK (sha256_checksum ~* '^[a-f0-9]{64}$'),
    CONSTRAINT chk_egress_metadata_no_secrets CHECK (
        NOT (audit_metadata ?| ARRAY['password', 'secret', 'token', 'auth', 'authorization', 'cookie', 'raw_log', 'raw_payload'])
    )
);

-- =============================================================================
-- 11. AUDIT LOGS (Immutable Operational & Security Audit Trail)
-- =============================================================================
CREATE TABLE IF NOT EXISTS public.audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'collector', 'system', 'api_key')),
    actor_id UUID,
    action TEXT NOT NULL,
    target_resource TEXT NOT NULL,
    target_id UUID,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip_address_hash CHAR(64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_audit_logs_details_no_secrets CHECK (
        NOT (details ?| ARRAY['password', 'secret', 'token', 'auth', 'authorization', 'cookie'])
    )
);

-- =============================================================================
-- PERFORMANCE INDEXES (Optimized for Multi-Tenant Time-Series Access)
-- =============================================================================

-- Memberships
CREATE INDEX IF NOT EXISTS idx_memberships_user_id
    ON public.memberships (user_id);
CREATE INDEX IF NOT EXISTS idx_memberships_org_role
    ON public.memberships (organization_id, role);

-- Collectors
CREATE INDEX IF NOT EXISTS idx_collectors_org_status
    ON public.collectors (organization_id, status);
CREATE INDEX IF NOT EXISTS idx_collectors_api_key_hash
    ON public.collectors (api_key_hash);

-- Collector Heartbeats (Descending liveness checks)
CREATE INDEX IF NOT EXISTS idx_heartbeats_collector_received
    ON public.collector_heartbeats (organization_id, collector_id, received_at_utc DESC);

-- Telemetry Events (Core Time-Series Query Engine)
CREATE INDEX IF NOT EXISTS idx_telemetry_org_recorded_at
    ON public.telemetry_events (organization_id, recorded_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_telemetry_collector_recorded_at
    ON public.telemetry_events (organization_id, collector_id, recorded_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_telemetry_org_health_state
    ON public.telemetry_events (organization_id, health_state, recorded_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_telemetry_batch_id
    ON public.telemetry_events (organization_id, batch_id);

-- Incidents
CREATE INDEX IF NOT EXISTS idx_incidents_org_status_started
    ON public.incidents (organization_id, status, started_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_collector_id
    ON public.incidents (organization_id, collector_id, started_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_severity
    ON public.incidents (organization_id, severity);

-- Incident Evidence
CREATE INDEX IF NOT EXISTS idx_evidence_incident_id
    ON public.incident_evidence (organization_id, incident_id);
CREATE INDEX IF NOT EXISTS idx_evidence_telemetry_event_id
    ON public.incident_evidence (organization_id, telemetry_event_id);

-- Egress Proofs
CREATE INDEX IF NOT EXISTS idx_egress_proofs_org_collector
    ON public.egress_proofs (organization_id, collector_id, transmitted_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_egress_proofs_checksum
    ON public.egress_proofs (organization_id, sha256_checksum);

-- Audit Logs (Chronological compliance filtering)
CREATE INDEX IF NOT EXISTS idx_audit_logs_org_created_at
    ON public.audit_logs (organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_target
    ON public.audit_logs (organization_id, target_resource, target_id);
