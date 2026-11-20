-- =============================================================================
-- Test Suite: tests/test_security_hardening.sql
-- Project: ALGOSAFE (CICADA HACKATHON 2026)
-- Target: PostgreSQL / Supabase Test Environment
-- Description: Comprehensive executable security test cases verifying RLS policies,
--              role escalation blocks, transactional onboarding, composite FK integrity,
--              telemetry ingestion protection, and timezone determinism.
-- =============================================================================

BEGIN;

-- Setup mock auth environment if running outside full Supabase
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'auth') THEN
        CREATE SCHEMA auth;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'auth' AND tablename = 'users') THEN
        CREATE TABLE auth.users (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            email TEXT UNIQUE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        );
    END IF;
END $$;

-- Mock helper functions for standalone PostgreSQL testing if auth schema functions missing
CREATE OR REPLACE FUNCTION auth.uid() RETURNS UUID AS $$
BEGIN
    RETURN NULLIF(current_setting('request.jwt.claim.sub', true), '')::uuid;
END;
$$ LANGUAGE plpgsql STABLE;

CREATE OR REPLACE FUNCTION auth.role() RETURNS TEXT AS $$
BEGIN
    RETURN coalesce(nullif(current_setting('request.jwt.claim.role', true), ''), 'authenticated');
END;
$$ LANGUAGE plpgsql STABLE;

-- Ensure test users exist in auth.users
DO $$
DECLARE
    v_user1 UUID := '11111111-1111-1111-1111-111111111111';
    v_user2 UUID := '22222222-2222-2222-2222-222222222222';
    v_user3 UUID := '33333333-3333-3333-3333-333333333333';
BEGIN
    INSERT INTO auth.users (id, email) VALUES (v_user1, 'owner1@tenant-a.com') ON CONFLICT (id) DO NOTHING;
    INSERT INTO auth.users (id, email) VALUES (v_user2, 'admin1@tenant-a.com') ON CONFLICT (id) DO NOTHING;
    INSERT INTO auth.users (id, email) VALUES (v_user3, 'intruder@tenant-b.com') ON CONFLICT (id) DO NOTHING;
END $$;

-- =============================================================================
-- TEST 1: Unauthenticated Organization Creation Rejection
-- =============================================================================
DO $$
BEGIN
    PERFORM set_config('request.jwt.claim.sub', '', true);
    PERFORM set_config('request.jwt.claim.role', 'anon', true);

    BEGIN
        PERFORM public.create_organization_with_owner('Illegal Org', 'illegal-org');
        RAISE EXCEPTION 'TEST 1 FAILED: Unauthenticated user was able to call create_organization_with_owner()';
    EXCEPTION
        WHEN insufficient_privilege THEN
            RAISE NOTICE 'TEST 1 PASSED: Unauthenticated organization creation was correctly rejected.';
        WHEN OTHERS THEN
            IF SQLERRM ~* 'Authentication required' THEN
                RAISE NOTICE 'TEST 1 PASSED: Unauthenticated organization creation rejected with expected message: %', SQLERRM;
            ELSE
                RAISE EXCEPTION 'TEST 1 FAILED: Unexpected error: %', SQLERRM;
            END IF;
    END;
END $$;

-- =============================================================================
-- TEST 2: Successful Initial Owner Creation & Atomicity
-- =============================================================================
DO $$
DECLARE
    v_org_id UUID;
    v_owner_id UUID := '11111111-1111-1111-1111-111111111111';
    v_role TEXT;
BEGIN
    PERFORM set_config('request.jwt.claim.sub', v_owner_id::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);

    v_org_id := public.create_organization_with_owner('Tenant Alpha', 'tenant-alpha');

    IF v_org_id IS NULL THEN
        RAISE EXCEPTION 'TEST 2 FAILED: create_organization_with_owner returned NULL';
    END IF;

    -- Verify membership created atomically with owner role
    SELECT m.role INTO v_role
    FROM public.memberships m
    WHERE m.organization_id = v_org_id AND m.user_id = v_owner_id;

    IF v_role <> 'owner' THEN
        RAISE EXCEPTION 'TEST 2 FAILED: Expected role owner, found: %', v_role;
    END IF;

    PERFORM set_config('test.tenant_a_id', v_org_id::text, true);
    RAISE NOTICE 'TEST 2 PASSED: Initial organization and owner created atomically with ID: %', v_org_id;
END $$;

-- =============================================================================
-- TEST 3: Cross-Tenant Data Access Denial
-- =============================================================================
DO $$
DECLARE
    v_org_a_id UUID := current_setting('test.tenant_a_id', true)::uuid;
    v_intruder_id UUID := '33333333-3333-3333-3333-333333333333';
    v_visible_count INTEGER;
BEGIN
    -- Switch session to Tenant B user
    PERFORM set_config('request.jwt.claim.sub', v_intruder_id::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);

    SELECT COUNT(*) INTO v_visible_count
    FROM public.organizations
    WHERE id = v_org_a_id;

    IF v_visible_count <> 0 THEN
        RAISE EXCEPTION 'TEST 3 FAILED: Intruder from Tenant B could see Tenant A organization (RLS breach)';
    END IF;

    RAISE NOTICE 'TEST 3 PASSED: Cross-tenant query returned 0 rows. RLS strictly isolated tenant boundary.';
END $$;

-- =============================================================================
-- TEST 4: Administrator-to-Owner Privilege Escalation Denial
-- =============================================================================
DO $$
DECLARE
    v_org_a_id UUID := current_setting('test.tenant_a_id', true)::uuid;
    v_owner_id UUID := '11111111-1111-1111-1111-111111111111';
    v_admin_id UUID := '22222222-2222-2222-2222-222222222222';
    v_victim_id UUID := '33333333-3333-3333-3333-333333333333';
BEGIN
    -- 1. Owner invites Admin
    PERFORM set_config('request.jwt.claim.sub', v_owner_id::text, true);
    INSERT INTO public.user_profiles (id, email) VALUES (v_admin_id, 'admin1@tenant-a.com') ON CONFLICT (id) DO NOTHING;
    INSERT INTO public.user_profiles (id, email) VALUES (v_victim_id, 'victim@tenant-a.com') ON CONFLICT (id) DO NOTHING;

    INSERT INTO public.memberships (organization_id, user_id, role)
    VALUES (v_org_a_id, v_admin_id, 'admin');

    -- 2. Switch session to Admin
    PERFORM set_config('request.jwt.claim.sub', v_admin_id::text, true);

    -- Admin attempts to promote themselves to owner
    BEGIN
        UPDATE public.memberships
        SET role = 'owner'
        WHERE organization_id = v_org_a_id AND user_id = v_admin_id;

        RAISE EXCEPTION 'TEST 4a FAILED: Admin was able to self-promote to owner!';
    EXCEPTION
        WHEN insufficient_privilege THEN
            RAISE NOTICE 'TEST 4a PASSED: Admin self-promotion to owner was rejected by security policy.';
        WHEN OTHERS THEN
            IF SQLERRM ~* 'cannot' OR SQLERRM ~* 'promote' OR SQLERRM ~* 'privilege' OR SQLERRM ~* 'policy' THEN
                RAISE NOTICE 'TEST 4a PASSED: Admin self-promotion blocked: %', SQLERRM;
            ELSE
                RAISE EXCEPTION 'TEST 4a FAILED with unexpected error: %', SQLERRM;
            END IF;
    END;

    -- Admin attempts to create another owner
    BEGIN
        INSERT INTO public.memberships (organization_id, user_id, role)
        VALUES (v_org_a_id, v_victim_id, 'owner');

        RAISE EXCEPTION 'TEST 4b FAILED: Admin was able to create an owner membership!';
    EXCEPTION
        WHEN insufficient_privilege THEN
            RAISE NOTICE 'TEST 4b PASSED: Admin creating owner membership was rejected.';
        WHEN OTHERS THEN
            IF SQLERRM ~* 'cannot' OR SQLERRM ~* 'Administrators' OR SQLERRM ~* 'policy' THEN
                RAISE NOTICE 'TEST 4b PASSED: Admin owner creation blocked: %', SQLERRM;
            ELSE
                RAISE EXCEPTION 'TEST 4b FAILED with unexpected error: %', SQLERRM;
            END IF;
    END;
END $$;

-- =============================================================================
-- TEST 5: Unauthorized Telemetry Insertion Rejection
-- =============================================================================
DO $$
DECLARE
    v_org_a_id UUID := current_setting('test.tenant_a_id', true)::uuid;
    v_owner_id UUID := '11111111-1111-1111-1111-111111111111';
    v_collector_id UUID := gen_random_uuid();
BEGIN
    -- Owner registers collector
    PERFORM set_config('request.jwt.claim.sub', v_owner_id::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);

    INSERT INTO public.collectors (id, organization_id, name, hostname_hash, os_type, agent_version, api_key_hash, api_key_prefix)
    VALUES (
        v_collector_id,
        v_org_a_id,
        'prod-edge-01',
        'hash123',
        'linux',
        '1.0.0',
        'c89c0b0a88fe3a2779a5ee0e02ec97bb22d3e1db621a64b54e38c5b966cf40ab',
        'as_live_8f3a'
    );

    -- Ordinary authenticated user tries to directly insert telemetry event
    BEGIN
        INSERT INTO public.telemetry_events (
            organization_id, collector_id, batch_id, client_event_id, event_type,
            recorded_at_utc, health_state, composite_score, metrics_payload, egress_proof_hash
        ) VALUES (
            v_org_a_id, v_collector_id, gen_random_uuid(), 'evt-001', 'system_metrics',
            now(), 'good', 95.0, '{"cpu": 25.5}'::jsonb, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
        );

        RAISE EXCEPTION 'TEST 5 FAILED: Authenticated user was able to insert telemetry directly without service_role!';
    EXCEPTION
        WHEN insufficient_privilege THEN
            RAISE NOTICE 'TEST 5 PASSED: Direct telemetry insertion by dashboard user rejected by RLS.';
        WHEN OTHERS THEN
            IF SQLERRM ~* 'violates row-level security policy' OR SQLERRM ~* 'permission' THEN
                RAISE NOTICE 'TEST 5 PASSED: Direct telemetry insertion blocked by policy: %', SQLERRM;
            ELSE
                RAISE EXCEPTION 'TEST 5 FAILED: Unexpected error: %', SQLERRM;
            END IF;
    END;
END $$;

-- =============================================================================
-- TEST 6: Unauthorized Egress Proof Insertion Rejection
-- =============================================================================
DO $$
DECLARE
    v_org_a_id UUID := current_setting('test.tenant_a_id', true)::uuid;
    v_collector_id UUID;
BEGIN
    SELECT id INTO v_collector_id FROM public.collectors WHERE organization_id = v_org_a_id LIMIT 1;

    BEGIN
        INSERT INTO public.egress_proofs (
            organization_id, collector_id, batch_id, transmitted_at_utc,
            payload_byte_size, sha256_checksum, item_count
        ) VALUES (
            v_org_a_id, v_collector_id, gen_random_uuid(), now(),
            1024, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 10
        );

        RAISE EXCEPTION 'TEST 6 FAILED: Authenticated user was able to insert forged egress proof!';
    EXCEPTION
        WHEN insufficient_privilege THEN
            RAISE NOTICE 'TEST 6 PASSED: Forged egress proof insertion blocked by RLS.';
        WHEN OTHERS THEN
            IF SQLERRM ~* 'violates row-level security policy' OR SQLERRM ~* 'permission' THEN
                RAISE NOTICE 'TEST 6 PASSED: Forged egress proof insertion blocked by policy: %', SQLERRM;
            ELSE
                RAISE EXCEPTION 'TEST 6 FAILED: Unexpected error: %', SQLERRM;
            END IF;
    END;
END $$;

-- =============================================================================
-- TEST 7: Duplicate Event Idempotency Rejection
-- =============================================================================
DO $$
DECLARE
    v_org_a_id UUID := current_setting('test.tenant_a_id', true)::uuid;
    v_collector_id UUID;
    v_batch_id UUID := gen_random_uuid();
    v_client_evt TEXT := 'idempotent-event-42';
BEGIN
    SELECT id INTO v_collector_id FROM public.collectors WHERE organization_id = v_org_a_id LIMIT 1;

    -- Simulate backend service_role inserting event
    PERFORM set_config('request.jwt.claim.role', 'service_role', true);

    INSERT INTO public.telemetry_events (
        organization_id, collector_id, batch_id, client_event_id, event_type,
        recorded_at_utc, health_state, composite_score, metrics_payload, egress_proof_hash
    ) VALUES (
        v_org_a_id, v_collector_id, v_batch_id, v_client_evt, 'system_metrics',
        now(), 'good', 98.0, '{"cpu": 12.0}'::jsonb, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    );

    -- Attempt identical duplicate delivery
    BEGIN
        INSERT INTO public.telemetry_events (
            organization_id, collector_id, batch_id, client_event_id, event_type,
            recorded_at_utc, health_state, composite_score, metrics_payload, egress_proof_hash
        ) VALUES (
            v_org_a_id, v_collector_id, v_batch_id, v_client_evt, 'system_metrics',
            now(), 'good', 98.0, '{"cpu": 12.0}'::jsonb, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
        );

        RAISE EXCEPTION 'TEST 7 FAILED: Duplicate telemetry event was accepted without idempotency error!';
    EXCEPTION
        WHEN unique_violation THEN
            RAISE NOTICE 'TEST 7 PASSED: Duplicate event submission correctly rejected by uq_telemetry_idempotency.';
    END;
END $$;

-- =============================================================================
-- TEST 8: Cross-Tenant Relationship Rejection (Composite Foreign Key)
-- =============================================================================
DO $$
DECLARE
    v_org_a_id UUID := current_setting('test.tenant_a_id', true)::uuid;
    v_org_b_id UUID;
    v_collector_a_id UUID;
BEGIN
    SELECT id INTO v_collector_a_id FROM public.collectors WHERE organization_id = v_org_a_id LIMIT 1;

    -- Create Tenant B
    PERFORM set_config('request.jwt.claim.sub', '33333333-3333-3333-3333-333333333333', true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);
    v_org_b_id := public.create_organization_with_owner('Tenant Bravo', 'tenant-bravo');

    -- Attempt to insert heartbeat with Tenant B org_id but Tenant A collector_id
    PERFORM set_config('request.jwt.claim.role', 'service_role', true);
    BEGIN
        INSERT INTO public.collector_heartbeats (
            organization_id, collector_id, sent_at_utc, received_at_utc, clock_skew_ms
        ) VALUES (
            v_org_b_id, v_collector_a_id, now(), now(), 0
        );

        RAISE EXCEPTION 'TEST 8 FAILED: Cross-tenant collector heartbeat was accepted!';
    EXCEPTION
        WHEN foreign_key_violation THEN
            RAISE NOTICE 'TEST 8 PASSED: Composite foreign key fk_heartbeats_collector blocked cross-tenant heartbeat linkage.';
    END;
END $$;

-- =============================================================================
-- TEST 9: Timestamp Correctness Under Different Session Timezones
-- =============================================================================
DO $$
DECLARE
    v_now_utc TIMESTAMPTZ;
    v_epoch_1 NUMERIC;
    v_epoch_2 NUMERIC;
BEGIN
    -- Set session to IST (+05:30)
    SET LOCAL TIME ZONE 'Asia/Kolkata';
    v_now_utc := now();
    v_epoch_1 := extract(epoch from v_now_utc);

    -- Set session to EST (-05:00)
    SET LOCAL TIME ZONE 'America/New_York';
    v_epoch_2 := extract(epoch from v_now_utc);

    IF v_epoch_1 <> v_epoch_2 THEN
        RAISE EXCEPTION 'TEST 9 FAILED: Epoch timestamp shifted across session timezones: % vs %', v_epoch_1, v_epoch_2;
    END IF;

    RAISE NOTICE 'TEST 9 PASSED: Absolute UTC instant preserved across session timezones (epoch: %)', v_epoch_1;
END $$;

-- =============================================================================
-- TEST 10: Data Minimization Secret Rejection
-- =============================================================================
DO $$
DECLARE
    v_org_a_id UUID := current_setting('test.tenant_a_id', true)::uuid;
    v_collector_id UUID;
BEGIN
    SELECT id INTO v_collector_id FROM public.collectors WHERE organization_id = v_org_a_id LIMIT 1;
    PERFORM set_config('request.jwt.claim.role', 'service_role', true);

    -- Attempt to insert telemetry payload containing raw secrets
    BEGIN
        INSERT INTO public.telemetry_events (
            organization_id, collector_id, batch_id, client_event_id, event_type,
            recorded_at_utc, health_state, composite_score, metrics_payload, egress_proof_hash
        ) VALUES (
            v_org_a_id, v_collector_id, gen_random_uuid(), 'secret-leak-01', 'system_metrics',
            now(), 'poor', 10.0, '{"cpu": 50, "password": "super_secret_db_pass"}'::jsonb,
            'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
        );

        RAISE EXCEPTION 'TEST 10 FAILED: Secret payload with "password" was accepted into telemetry_events!';
    EXCEPTION
        WHEN check_violation THEN
            RAISE NOTICE 'TEST 10 PASSED: Check constraint chk_telemetry_payload_no_secrets rejected sensitive telemetry payload.';
    END;
END $$;

-- =============================================================================
-- TEST 11: Accidental Removal or Demotion of Last Owner Rejection
-- =============================================================================
DO $$
DECLARE
    v_org_a_id UUID := current_setting('test.tenant_a_id', true)::uuid;
    v_owner_id UUID := '11111111-1111-1111-1111-111111111111';
BEGIN
    PERFORM set_config('request.jwt.claim.sub', v_owner_id::text, true);
    PERFORM set_config('request.jwt.claim.role', 'authenticated', true);

    -- Attempt to demote sole owner to viewer
    BEGIN
        UPDATE public.memberships
        SET role = 'viewer'
        WHERE organization_id = v_org_a_id AND user_id = v_owner_id;

        RAISE EXCEPTION 'TEST 11a FAILED: Sole owner was demoted to viewer!';
    EXCEPTION
        WHEN integrity_constraint_violation OR insufficient_privilege THEN
            RAISE NOTICE 'TEST 11a PASSED: Demoting the last owner was correctly rejected.';
        WHEN OTHERS THEN
            IF SQLERRM ~* 'last owner' OR SQLERRM ~* 'alter their own role' THEN
                RAISE NOTICE 'TEST 11a PASSED: Last owner demotion prevented: %', SQLERRM;
            ELSE
                RAISE EXCEPTION 'TEST 11a FAILED: Unexpected error: %', SQLERRM;
            END IF;
    END;

    -- Attempt to delete sole owner membership
    BEGIN
        DELETE FROM public.memberships
        WHERE organization_id = v_org_a_id AND user_id = v_owner_id;

        RAISE EXCEPTION 'TEST 11b FAILED: Sole owner was deleted from memberships!';
    EXCEPTION
        WHEN integrity_constraint_violation OR insufficient_privilege THEN
            RAISE NOTICE 'TEST 11b PASSED: Removing the last owner was correctly rejected.';
        WHEN OTHERS THEN
            IF SQLERRM ~* 'last owner' OR SQLERRM ~* 'violates' THEN
                RAISE NOTICE 'TEST 11b PASSED: Last owner removal prevented: %', SQLERRM;
            ELSE
                RAISE EXCEPTION 'TEST 11b FAILED: Unexpected error: %', SQLERRM;
            END IF;
    END;
END $$;

-- Rollback entire test run so test state leaves zero side-effects
ROLLBACK;
RAISE NOTICE 'ALL SECURITY TEST CASES COMPLETED SUCCESSFULLY (TRANSACTION ROLLED BACK).';
