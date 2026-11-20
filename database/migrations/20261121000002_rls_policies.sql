-- =============================================================================
-- Migration: 20261121000002_rls_policies.sql
-- Project: ALGOSAFE - Privacy-First Infrastructure Observability & AIOps
-- Target: Supabase PostgreSQL (PostgreSQL 15+)
-- Description: Hardened Tenant-Level Row Level Security (RLS) policies,
--              transactional onboarding, role escalation guards, and
--              trusted backend-only telemetry ingestion gates.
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
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = '';

REVOKE ALL ON FUNCTION public.current_user_tenant_ids() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.current_user_tenant_ids() TO authenticated, service_role;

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
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = '';

REVOKE ALL ON FUNCTION public.has_tenant_role(UUID, TEXT[]) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.has_tenant_role(UUID, TEXT[]) TO authenticated, service_role;

-- =============================================================================
-- TRANSACTIONAL SAFE ORGANIZATION ONBOARDING
-- =============================================================================

-- Atomically creates an organization and sets the authenticated caller as the first owner.
-- Prevents unauthenticated execution, validates input, and eliminates deadlock.
CREATE OR REPLACE FUNCTION public.create_organization_with_owner(
    p_name TEXT,
    p_slug TEXT
)
RETURNS UUID AS $$
DECLARE
    v_user_id UUID;
    v_org_id UUID;
    v_trimmed_name TEXT;
    v_trimmed_slug TEXT;
BEGIN
    -- 1. Derive initial owner strictly from authenticated session
    v_user_id := auth.uid();
    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'Authentication required: caller must be an authenticated user'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- 2. Validate organization name
    v_trimmed_name := trim(p_name);
    IF v_trimmed_name IS NULL OR length(v_trimmed_name) < 1 OR length(v_trimmed_name) > 255 THEN
        RAISE EXCEPTION 'Invalid organization name: must be between 1 and 255 characters'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    -- 3. Validate organization slug
    v_trimmed_slug := lower(trim(p_slug));
    IF v_trimmed_slug IS NULL OR length(v_trimmed_slug) < 3 OR length(v_trimmed_slug) > 64 THEN
        RAISE EXCEPTION 'Invalid organization slug: length must be between 3 and 64 characters'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    IF NOT (v_trimmed_slug ~ '^[a-z0-9]+(?:-[a-z0-9]+)*$') THEN
        RAISE EXCEPTION 'Invalid organization slug format: must contain only lowercase alphanumeric characters and single hyphens'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    -- 4. Ensure public.user_profiles row exists for foreign key constraint
    IF NOT EXISTS (SELECT 1 FROM public.user_profiles WHERE id = v_user_id) THEN
        INSERT INTO public.user_profiles (id, email)
        SELECT u.id, coalesce(u.email, 'user@example.com')
        FROM auth.users u
        WHERE u.id = v_user_id
        ON CONFLICT (id) DO NOTHING;
    END IF;

    -- 5. Atomically insert organization
    INSERT INTO public.organizations (name, slug)
    VALUES (v_trimmed_name, v_trimmed_slug)
    RETURNING id INTO v_org_id;

    -- 6. Atomically insert owner membership in the same transaction
    INSERT INTO public.memberships (organization_id, user_id, role)
    VALUES (v_org_id, v_user_id, 'owner');

    RETURN v_org_id;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = '';

REVOKE ALL ON FUNCTION public.create_organization_with_owner(TEXT, TEXT) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.create_organization_with_owner(TEXT, TEXT) TO authenticated, service_role;

-- =============================================================================
-- MEMBERSHIP ROLE ESCALATION & INTEGRITY CONTROLS
-- =============================================================================

-- Flag active organization deletion to permit cascading membership cleanup
CREATE OR REPLACE FUNCTION public.set_deleting_organization_flag()
RETURNS TRIGGER AS $$
BEGIN
    PERFORM set_config('algosafe.deleting_organization_id', OLD.id::text, true);
    RETURN OLD;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = '';

CREATE TRIGGER trg_organizations_before_delete
    BEFORE DELETE ON public.organizations
    FOR EACH ROW
    EXECUTE FUNCTION public.set_deleting_organization_flag();

REVOKE ALL ON FUNCTION public.set_deleting_organization_flag() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.set_deleting_organization_flag() TO authenticated, service_role;

-- Enforces role hierarchy, self-promotion protection, and prevents removing last owner
CREATE OR REPLACE FUNCTION public.enforce_membership_hierarchy()
RETURNS TRIGGER AS $$
DECLARE
    v_caller_id UUID;
    v_caller_role TEXT;
    v_owner_count INTEGER;
    v_existing_members INTEGER;
BEGIN
    v_caller_id := auth.uid();

    -- Service role bypass with last-owner safety checks
    IF auth.role() = 'service_role' THEN
        IF TG_OP IN ('UPDATE', 'DELETE') AND OLD.role = 'owner' THEN
            -- Allow cascade if parent organization is being deleted
            IF current_setting('algosafe.deleting_organization_id', true) = OLD.organization_id::text THEN
                RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
            END IF;

            IF (TG_OP = 'UPDATE' AND NEW.role <> 'owner') OR (TG_OP = 'DELETE') THEN
                SELECT COUNT(*) INTO v_owner_count
                FROM public.memberships
                WHERE organization_id = OLD.organization_id
                  AND role = 'owner'
                  AND id <> OLD.id;
                IF v_owner_count = 0 THEN
                    RAISE EXCEPTION 'Cannot remove or demote the last owner of the organization'
                        USING ERRCODE = 'integrity_constraint_violation';
                END IF;
            END IF;
        END IF;
        RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
    END IF;

    -- Allow cascade if organization is currently being deleted
    IF TG_OP = 'DELETE' AND current_setting('algosafe.deleting_organization_id', true) = OLD.organization_id::text THEN
        RETURN OLD;
    END IF;

    IF TG_OP = 'INSERT' THEN
        -- Check total members currently in this organization
        SELECT COUNT(*) INTO v_existing_members
        FROM public.memberships
        WHERE organization_id = NEW.organization_id;

        IF v_existing_members = 0 THEN
            -- First member must be owner
            IF NEW.role <> 'owner' THEN
                RAISE EXCEPTION 'Initial organization member must be assigned the owner role'
                    USING ERRCODE = 'invalid_parameter_value';
            END IF;
            RETURN NEW;
        END IF;

        IF v_caller_id IS NULL THEN
            RAISE EXCEPTION 'Unauthenticated membership creation rejected'
                USING ERRCODE = 'insufficient_privilege';
        END IF;

        SELECT m.role INTO v_caller_role
        FROM public.memberships m
        WHERE m.organization_id = NEW.organization_id
          AND m.user_id = v_caller_id;

        IF v_caller_role IS NULL THEN
            RAISE EXCEPTION 'Caller is not a member of this organization'
                USING ERRCODE = 'insufficient_privilege';
        END IF;

        IF v_caller_role = 'owner' THEN
            RETURN NEW;
        ELSIF v_caller_role = 'admin' THEN
            IF NEW.role = 'owner' THEN
                RAISE EXCEPTION 'Administrators cannot create or invite owners'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF NEW.user_id = v_caller_id THEN
                RAISE EXCEPTION 'Administrators cannot alter their own membership'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            RETURN NEW;
        ELSE
            RAISE EXCEPTION 'Only owners and administrators can add members'
                USING ERRCODE = 'insufficient_privilege';
        END IF;

    ELSIF TG_OP = 'UPDATE' THEN
        IF NEW.organization_id <> OLD.organization_id THEN
            RAISE EXCEPTION 'Cannot transfer membership across organizations'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;

        IF NEW.user_id <> OLD.user_id THEN
            RAISE EXCEPTION 'Cannot transfer membership to a different user'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;

        -- Members cannot alter their own role (self-promotion protection)
        IF v_caller_id = OLD.user_id AND OLD.role <> NEW.role THEN
            RAISE EXCEPTION 'Members cannot alter their own role or promote themselves'
                USING ERRCODE = 'insufficient_privilege';
        END IF;

        -- If role unchanged, allow metadata/timestamp updates
        IF OLD.role = NEW.role THEN
            RETURN NEW;
        END IF;

        SELECT m.role INTO v_caller_role
        FROM public.memberships m
        WHERE m.organization_id = OLD.organization_id
          AND m.user_id = v_caller_id;

        IF v_caller_role IS NULL THEN
            RAISE EXCEPTION 'Caller is not a member of this organization'
                USING ERRCODE = 'insufficient_privilege';
        END IF;

        IF v_caller_role = 'owner' THEN
            -- If demoting an owner, ensure at least one other owner remains
            IF OLD.role = 'owner' AND NEW.role <> 'owner' THEN
                SELECT COUNT(*) INTO v_owner_count
                FROM public.memberships
                WHERE organization_id = OLD.organization_id
                  AND role = 'owner'
                  AND id <> OLD.id;
                IF v_owner_count = 0 THEN
                    RAISE EXCEPTION 'Cannot demote the last owner of the organization'
                        USING ERRCODE = 'integrity_constraint_violation';
                END IF;
            END IF;
            RETURN NEW;
        ELSIF v_caller_role = 'admin' THEN
            IF OLD.role = 'owner' THEN
                RAISE EXCEPTION 'Administrators cannot modify or demote owners'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF NEW.role = 'owner' THEN
                RAISE EXCEPTION 'Administrators cannot promote members to owner'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            RETURN NEW;
        ELSE
            RAISE EXCEPTION 'Only owners and administrators can modify member roles'
                USING ERRCODE = 'insufficient_privilege';
        END IF;

    ELSIF TG_OP = 'DELETE' THEN
        IF OLD.role = 'owner' THEN
            SELECT m.role INTO v_caller_role
            FROM public.memberships m
            WHERE m.organization_id = OLD.organization_id
              AND m.user_id = v_caller_id;

            IF v_caller_role = 'admin' THEN
                RAISE EXCEPTION 'Administrators cannot remove owners'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;

            SELECT COUNT(*) INTO v_owner_count
            FROM public.memberships
            WHERE organization_id = OLD.organization_id
              AND role = 'owner'
              AND id <> OLD.id;
            IF v_owner_count = 0 THEN
                RAISE EXCEPTION 'Cannot remove the last owner of the organization'
                    USING ERRCODE = 'integrity_constraint_violation';
            END IF;
        END IF;

        RETURN OLD;
    END IF;

    RETURN NULL;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = '';

CREATE TRIGGER trg_memberships_enforce_hierarchy
    BEFORE INSERT OR UPDATE OR DELETE ON public.memberships
    FOR EACH ROW
    EXECUTE FUNCTION public.enforce_membership_hierarchy();

REVOKE ALL ON FUNCTION public.enforce_membership_hierarchy() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.enforce_membership_hierarchy() TO authenticated, service_role;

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
    USING (id IN (SELECT public.current_user_tenant_ids()));

-- Direct INSERT on organizations is revoked. Organizations must be created
-- via the transactional SECURITY DEFINER function public.create_organization_with_owner().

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
            WHERE m.organization_id IN (SELECT public.current_user_tenant_ids())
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
    USING (organization_id IN (SELECT public.current_user_tenant_ids()));

-- Role-restricted insert: Owners can add any role; Admins cannot add owners or self-promote
CREATE POLICY "memberships_insert_policy" ON public.memberships
    FOR INSERT
    WITH CHECK (
        public.has_tenant_role(organization_id, ARRAY['owner'])
        OR (
            public.has_tenant_role(organization_id, ARRAY['admin'])
            AND role IN ('admin', 'analyst', 'viewer')
            AND user_id <> auth.uid()
        )
    );

-- Role-restricted update: Admins cannot touch owners or self-promote
CREATE POLICY "memberships_update_policy" ON public.memberships
    FOR UPDATE
    USING (
        public.has_tenant_role(organization_id, ARRAY['owner'])
        OR (
            public.has_tenant_role(organization_id, ARRAY['admin'])
            AND role <> 'owner'
            AND user_id <> auth.uid()
        )
    )
    WITH CHECK (
        public.has_tenant_role(organization_id, ARRAY['owner'])
        OR (
            public.has_tenant_role(organization_id, ARRAY['admin'])
            AND role IN ('admin', 'analyst', 'viewer')
            AND user_id <> auth.uid()
        )
    );

-- Removal policy: Owners manage members; Admins remove non-owners; Members can self-leave (non-owners)
CREATE POLICY "memberships_delete_policy" ON public.memberships
    FOR DELETE
    USING (
        public.has_tenant_role(organization_id, ARRAY['owner'])
        OR (
            public.has_tenant_role(organization_id, ARRAY['admin'])
            AND role <> 'owner'
            AND user_id <> auth.uid()
        )
        OR (
            user_id = auth.uid()
            AND role <> 'owner'
        )
    );

-- =============================================================================
-- 4. COLLECTORS POLICIES
-- =============================================================================

-- All organization members can view enrolled collectors
CREATE POLICY "collectors_select_policy" ON public.collectors
    FOR SELECT
    USING (organization_id IN (SELECT public.current_user_tenant_ids()));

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
-- 5. COLLECTOR HEARTBEATS POLICIES (Trusted Ingestion Gate)
-- =============================================================================

-- Organization members can view collector heartbeats
CREATE POLICY "heartbeats_select_policy" ON public.collector_heartbeats
    FOR SELECT
    USING (organization_id IN (SELECT public.current_user_tenant_ids()));

-- Only verified backend ingestion service (service_role) can insert heartbeats.
-- Ordinary authenticated users cannot manufacture heartbeats.
CREATE POLICY "heartbeats_insert_policy" ON public.collector_heartbeats
    FOR INSERT
    WITH CHECK (auth.role() = 'service_role');

-- Heartbeats are immutable: No UPDATE or DELETE policies created

-- =============================================================================
-- 6. TELEMETRY EVENTS POLICIES (Trusted Ingestion Gate)
-- =============================================================================

-- Organization members can view telemetry events within their tenant
CREATE POLICY "telemetry_select_policy" ON public.telemetry_events
    FOR SELECT
    USING (organization_id IN (SELECT public.current_user_tenant_ids()));

-- Only verified backend ingestion service (service_role) can insert telemetry events.
-- Ordinary authenticated dashboard users cannot manufacture telemetry events.
CREATE POLICY "telemetry_insert_policy" ON public.telemetry_events
    FOR INSERT
    WITH CHECK (auth.role() = 'service_role');

-- Telemetry events are immutable: No UPDATE or DELETE policies created

-- =============================================================================
-- 7. INCIDENTS POLICIES
-- =============================================================================

-- Organization members can view incidents
CREATE POLICY "incidents_select_policy" ON public.incidents
    FOR SELECT
    USING (organization_id IN (SELECT public.current_user_tenant_ids()));

-- Authorized members or backend correlation service can create incidents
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
-- 8. INCIDENT EVIDENCE POLICIES (Trusted Ingestion Gate)
-- =============================================================================

-- Organization members can inspect incident evidence
CREATE POLICY "evidence_select_policy" ON public.incident_evidence
    FOR SELECT
    USING (organization_id IN (SELECT public.current_user_tenant_ids()));

-- Only backend AIOps correlation engine (service_role) can insert verified evidence
CREATE POLICY "evidence_insert_policy" ON public.incident_evidence
    FOR INSERT
    WITH CHECK (auth.role() = 'service_role');

-- Evidence records are immutable: No UPDATE or DELETE policies created

-- =============================================================================
-- 9. PRIVACY POLICIES POLICIES
-- =============================================================================

-- Organization members can view active privacy policies
CREATE POLICY "privacy_policies_select_policy" ON public.privacy_policies
    FOR SELECT
    USING (organization_id IN (SELECT public.current_user_tenant_ids()));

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
-- 10. EGRESS PROOFS POLICIES (Trusted Ingestion Gate)
-- =============================================================================

-- All organization members can view egress verification proofs
CREATE POLICY "egress_proofs_select_policy" ON public.egress_proofs
    FOR SELECT
    USING (organization_id IN (SELECT public.current_user_tenant_ids()));

-- Only verified backend ingestion service (service_role) can insert cryptographic proofs.
-- Ordinary authenticated users cannot forge egress proofs.
CREATE POLICY "egress_proofs_insert_policy" ON public.egress_proofs
    FOR INSERT
    WITH CHECK (auth.role() = 'service_role');

-- Cryptographic proofs are strictly immutable: No UPDATE or DELETE policies created

-- =============================================================================
-- 11. AUDIT LOGS POLICIES (Trusted Ingestion Gate)
-- =============================================================================

-- Owners, admins, and analysts can view organizational audit logs
CREATE POLICY "audit_logs_select_policy" ON public.audit_logs
    FOR SELECT
    USING (public.has_tenant_role(organization_id, ARRAY['owner', 'admin', 'analyst']));

-- Only backend system service (service_role) can append immutable audit records.
-- Ordinary users cannot forge audit records.
CREATE POLICY "audit_logs_insert_policy" ON public.audit_logs
    FOR INSERT
    WITH CHECK (auth.role() = 'service_role');

-- Audit logs are strictly immutable: No UPDATE or DELETE policies created
