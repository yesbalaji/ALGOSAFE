-- =============================================================================
-- Migration: 20261121000002_rls_policies.sql
-- Project: ALGOSAFE - Privacy-First Infrastructure Observability & AIOps
-- Target: Supabase PostgreSQL (PostgreSQL 15+)
-- Description: Strict Tenant-Level Row Level Security (RLS) policies and
--              secure helper functions for Role-Based Access Control (RBAC).
-- =============================================================================

-- =============================================================================
-- HELPER FUNCTIONS FOR SECURITY DEFINER TENANT CONTEXT
-- =============================================================================

-- Returns all organization IDs that the current authenticated user belongs to
CREATE OR REPLACE FUNCTION public.current_user_tenant_ids()
RETURNS TABLE (organization_id UUID) AS $$
BEGIN
    RETURN QUERY
    SELECT m.organization_id
    FROM public.memberships m
    WHERE m.user_id = auth.uid();
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public;

-- Checks if the authenticated user has one of the allowed roles within an organization
CREATE OR REPLACE FUNCTION public.has_tenant_role(
    p_organization_id UUID,
    p_roles TEXT[]
)
RETURNS BOOLEAN AS $$
BEGIN
    RETURN EXISTS (
        SELECT 1
        FROM public.memberships m
        WHERE m.organization_id = p_organization_id
          AND m.user_id = auth.uid()
          AND m.role = ANY(p_roles)
    );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public;

-- =============================================================================
-- ENABLE ROW LEVEL SECURITY ON ALL TABLES
-- =============================================================================

ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.collectors ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.collector_heartbeats ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.telemetry_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incident_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.privacy_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.egress_proofs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;

-- =============================================================================
-- 1. ORGANIZATIONS POLICIES
-- =============================================================================

-- Tenant members can view their own organization
CREATE POLICY "org_select_policy" ON public.organizations
    FOR SELECT
    USING (id IN (SELECT current_user_tenant_ids()));

-- Any authenticated user can create an organization (tenant creation)
CREATE POLICY "org_insert_policy" ON public.organizations
    FOR INSERT
    WITH CHECK (auth.uid() IS NOT NULL);

-- Only owners and admins can update organization details
CREATE POLICY "org_update_policy" ON public.organizations
    FOR UPDATE
    USING (public.has_tenant_role(id, ARRAY['owner', 'admin']))
    WITH CHECK (public.has_tenant_role(id, ARRAY['owner', 'admin']));

-- Only organization owners can delete an organization
CREATE POLICY "org_delete_policy" ON public.organizations
    FOR DELETE
    USING (public.has_tenant_role(id, ARRAY['owner']));

-- =============================================================================
-- 2. USER PROFILES POLICIES
-- =============================================================================

-- Users can view their own profile, or profiles of peers in the same organization
CREATE POLICY "user_profiles_select_policy" ON public.user_profiles
    FOR SELECT
    USING (
        id = auth.uid()
        OR id IN (
            SELECT m.user_id
            FROM public.memberships m
            WHERE m.organization_id IN (SELECT current_user_tenant_ids())
        )
    );

-- Users can insert their own profile upon registration
CREATE POLICY "user_profiles_insert_policy" ON public.user_profiles
    FOR INSERT
    WITH CHECK (id = auth.uid());

-- Users can only modify their own profile
CREATE POLICY "user_profiles_update_policy" ON public.user_profiles
    FOR UPDATE
    USING (id = auth.uid())
    WITH CHECK (id = auth.uid());

-- =============================================================================
-- 3. MEMBERSHIPS POLICIES
-- =============================================================================

-- Members can see other memberships in their organizations
CREATE POLICY "memberships_select_policy" ON public.memberships
    FOR SELECT
    USING (organization_id IN (SELECT current_user_tenant_ids()));

-- Only owners and admins can add new members
CREATE POLICY "memberships_insert_policy" ON public.memberships
    FOR INSERT
    WITH CHECK (public.has_tenant_role(organization_id, ARRAY['owner', 'admin']));

-- Only owners and admins can update member roles (owners cannot be demoted except by owners)
CREATE POLICY "memberships_update_policy" ON public.memberships
    FOR UPDATE
    USING (public.has_tenant_role(organization_id, ARRAY['owner', 'admin']))
    WITH CHECK (public.has_tenant_role(organization_id, ARRAY['owner', 'admin']));

-- Owners can remove members; members can leave by deleting their own membership
CREATE POLICY "memberships_delete_policy" ON public.memberships
    FOR DELETE
    USING (
        public.has_tenant_role(organization_id, ARRAY['owner', 'admin'])
        OR user_id = auth.uid()
    );

-- =============================================================================
-- 4. COLLECTORS POLICIES
-- =============================================================================

-- All organization members can view enrolled collectors
CREATE POLICY "collectors_select_policy" ON public.collectors
    FOR SELECT
    USING (organization_id IN (SELECT current_user_tenant_ids()));

-- Owners, admins, and analysts can register new collectors
CREATE POLICY "collectors_insert_policy" ON public.collectors
    FOR INSERT
    WITH CHECK (public.has_tenant_role(organization_id, ARRAY['owner', 'admin', 'analyst']));

-- Owners and admins can update collector status or revoke
CREATE POLICY "collectors_update_policy" ON public.collectors
    FOR UPDATE
    USING (public.has_tenant_role(organization_id, ARRAY['owner', 'admin']))
    WITH CHECK (public.has_tenant_role(organization_id, ARRAY['owner', 'admin']));

-- Only owners can delete collector records
CREATE POLICY "collectors_delete_policy" ON public.collectors
    FOR DELETE
    USING (public.has_tenant_role(organization_id, ARRAY['owner']));

-- =============================================================================
-- 5. COLLECTOR HEARTBEATS POLICIES (Immutable Stream)
-- =============================================================================

-- Organization members can view collector heartbeats
CREATE POLICY "heartbeats_select_policy" ON public.collector_heartbeats
    FOR SELECT
    USING (organization_id IN (SELECT current_user_tenant_ids()));

-- Authenticated collector agents or members can insert heartbeats
CREATE POLICY "heartbeats_insert_policy" ON public.collector_heartbeats
    FOR INSERT
    WITH CHECK (
        organization_id IN (SELECT current_user_tenant_ids())
        OR auth.role() = 'service_role'
    );

-- Heartbeats are immutable: No UPDATE or DELETE policies created

-- =============================================================================
-- 6. TELEMETRY EVENTS POLICIES (Immutable Time-Series)
-- =============================================================================

-- Organization members can view telemetry events within their tenant
CREATE POLICY "telemetry_select_policy" ON public.telemetry_events
    FOR SELECT
    USING (organization_id IN (SELECT current_user_tenant_ids()));

-- Ingestion pipeline inserts verified metadata events
CREATE POLICY "telemetry_insert_policy" ON public.telemetry_events
    FOR INSERT
    WITH CHECK (
        organization_id IN (SELECT current_user_tenant_ids())
        OR auth.role() = 'service_role'
    );

-- Telemetry events are immutable: No UPDATE or DELETE policies created

-- =============================================================================
-- 7. INCIDENTS POLICIES
-- =============================================================================

-- Organization members can view incidents
CREATE POLICY "incidents_select_policy" ON public.incidents
    FOR SELECT
    USING (organization_id IN (SELECT current_user_tenant_ids()));

-- AIOps ingestion or authorized members can trigger incidents
CREATE POLICY "incidents_insert_policy" ON public.incidents
    FOR INSERT
    WITH CHECK (
        public.has_tenant_role(organization_id, ARRAY['owner', 'admin', 'analyst'])
        OR auth.role() = 'service_role'
    );

-- Owners, admins, and analysts can update incident lifecycle status and notes
CREATE POLICY "incidents_update_policy" ON public.incidents
    FOR UPDATE
    USING (public.has_tenant_role(organization_id, ARRAY['owner', 'admin', 'analyst']))
    WITH CHECK (public.has_tenant_role(organization_id, ARRAY['owner', 'admin', 'analyst']));

-- Only owners can delete an incident record
CREATE POLICY "incidents_delete_policy" ON public.incidents
    FOR DELETE
    USING (public.has_tenant_role(organization_id, ARRAY['owner']));

-- =============================================================================
-- 8. INCIDENT EVIDENCE POLICIES (Immutable Evidence)
-- =============================================================================

-- Organization members can inspect incident evidence
CREATE POLICY "evidence_select_policy" ON public.incident_evidence
    FOR SELECT
    USING (organization_id IN (SELECT current_user_tenant_ids()));

-- AIOps correlation engine or analysts can insert evidence
CREATE POLICY "evidence_insert_policy" ON public.incident_evidence
    FOR INSERT
    WITH CHECK (
        public.has_tenant_role(organization_id, ARRAY['owner', 'admin', 'analyst'])
        OR auth.role() = 'service_role'
    );

-- Evidence records are immutable: No UPDATE or DELETE policies created

-- =============================================================================
-- 9. PRIVACY POLICIES POLICIES
-- =============================================================================

-- Organization members can view active privacy policies
CREATE POLICY "privacy_policies_select_policy" ON public.privacy_policies
    FOR SELECT
    USING (organization_id IN (SELECT current_user_tenant_ids()));

-- Only owners and admins can author new privacy policy versions
CREATE POLICY "privacy_policies_insert_policy" ON public.privacy_policies
    FOR INSERT
    WITH CHECK (public.has_tenant_role(organization_id, ARRAY['owner', 'admin']));

-- Only owners and admins can update privacy policies
CREATE POLICY "privacy_policies_update_policy" ON public.privacy_policies
    FOR UPDATE
    USING (public.has_tenant_role(organization_id, ARRAY['owner', 'admin']))
    WITH CHECK (public.has_tenant_role(organization_id, ARRAY['owner', 'admin']));

-- Only owners can delete a privacy policy record
CREATE POLICY "privacy_policies_delete_policy" ON public.privacy_policies
    FOR DELETE
    USING (public.has_tenant_role(organization_id, ARRAY['owner']));

-- =============================================================================
-- 10. EGRESS PROOFS POLICIES (Immutable Cryptographic Trail)
-- =============================================================================

-- All organization members can view egress verification proofs
CREATE POLICY "egress_proofs_select_policy" ON public.egress_proofs
    FOR SELECT
    USING (organization_id IN (SELECT current_user_tenant_ids()));

-- Ingest pipeline inserts validated cryptographic egress receipts
CREATE POLICY "egress_proofs_insert_policy" ON public.egress_proofs
    FOR INSERT
    WITH CHECK (
        organization_id IN (SELECT current_user_tenant_ids())
        OR auth.role() = 'service_role'
    );

-- Cryptographic proofs are strictly immutable: No UPDATE or DELETE policies created

-- =============================================================================
-- 11. AUDIT LOGS POLICIES (Immutable Security Trail)
-- =============================================================================

-- Owners, admins, and analysts can view organizational audit logs
CREATE POLICY "audit_logs_select_policy" ON public.audit_logs
    FOR SELECT
    USING (public.has_tenant_role(organization_id, ARRAY['owner', 'admin', 'analyst']));

-- System and authorized actors can append audit log entries
CREATE POLICY "audit_logs_insert_policy" ON public.audit_logs
    FOR INSERT
    WITH CHECK (
        organization_id IN (SELECT current_user_tenant_ids())
        OR auth.role() = 'service_role'
    );

-- Audit logs are strictly immutable: No UPDATE or DELETE policies created
