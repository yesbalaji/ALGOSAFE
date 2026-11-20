"""
Migration and Schema Validator for ALGOSAFE (Harden Milestone)
Validates SQL syntax balance, presence of all 11 required tables,
Row Level Security enablement, policy coverage, composite foreign keys,
data minimization constraints, search_path security, UTC timestamp safety,
and prevention of unauthorized schema generation.
"""

import os
import re
import sys

MIGRATIONS_DIR = os.path.join(os.path.dirname(__file__), "..", "database", "migrations")
MIGRATION_FILES = [
    "20261121000001_initial_schema.sql",
    "20261121000002_rls_policies.sql",
]

REQUIRED_TABLES = [
    "organizations",
    "user_profiles",
    "memberships",
    "collectors",
    "collector_heartbeats",
    "telemetry_events",
    "incidents",
    "incident_evidence",
    "privacy_policies",
    "egress_proofs",
    "audit_logs",
]

COMPOSITE_FOREIGN_KEYS = [
    ("collector_heartbeats", "fk_heartbeats_collector"),
    ("telemetry_events", "fk_telemetry_collector"),
    ("incidents", "fk_incidents_collector"),
    ("incident_evidence", "fk_incident_evidence_incident"),
    ("incident_evidence", "fk_incident_evidence_telemetry"),
    ("egress_proofs", "fk_egress_proofs_collector"),
]

DATA_MINIMIZATION_CONSTRAINTS = [
    ("telemetry_events", "chk_telemetry_payload_no_secrets"),
    ("telemetry_events", "chk_telemetry_payload_size"),
    ("egress_proofs", "chk_egress_checksum_format"),
    ("egress_proofs", "chk_egress_metadata_no_secrets"),
    ("audit_logs", "chk_audit_logs_details_no_secrets"),
]


def check_brackets_and_quotes(sql_text: str, filename: str) -> list[str]:
    errors = []
    clean_lines = []
    for line in sql_text.splitlines():
        trimmed = line.strip()
        if trimmed.startswith("--"):
            continue
        clean_lines.append(line)
    clean_sql = "\n".join(clean_lines)

    open_parens = clean_sql.count("(")
    close_parens = clean_sql.count(")")
    if open_parens != close_parens:
        errors.append(f"{filename}: Unbalanced parentheses: {open_parens} '(' vs {close_parens} ')'")

    dollar_quotes = clean_sql.count("$$")
    if dollar_quotes % 2 != 0:
        errors.append(f"{filename}: Unmatched dollar quotes ($$ count = {dollar_quotes})")

    return errors


def validate_schema():
    print("=" * 70)
    print("ALGOSAFE Hardened Migration & Security Model Validator")
    print("=" * 70)

    all_errors = []
    combined_sql = ""

    for fname in MIGRATION_FILES:
        path = os.path.join(MIGRATIONS_DIR, fname)
        if not os.path.exists(path):
            all_errors.append(f"Missing migration file: {fname}")
            continue

        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
            combined_sql += "\n" + content

        print(f"[OK] Found migration: {fname} ({len(content)} bytes)")
        syntax_errs = check_brackets_and_quotes(content, fname)
        if syntax_errs:
            all_errors.extend(syntax_errs)
        else:
            print(f"     -> Syntax & quote balance check passed.")

    # 1. Supabase Authentication Checks
    print("\n--- 1. Supabase Authentication Integrity ---")
    if re.search(r"CREATE\s+SCHEMA\s+(?:IF\s+NOT\s+EXISTS\s+)?auth\b", combined_sql, re.IGNORECASE):
        all_errors.append("PROHIBITED: Migration attempts to create 'auth' schema. Supabase manages auth schema.")
    else:
        print("[OK] No prohibited 'auth' schema creation found.")

    if re.search(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?auth\.users\b", combined_sql, re.IGNORECASE):
        all_errors.append("PROHIBITED: Migration attempts to create 'auth.users' table. Supabase manages auth.users.")
    else:
        print("[OK] No prohibited 'auth.users' table creation found.")

    if re.search(r"public\.user_profiles\s*\([^;]*REFERENCES\s+auth\.users\s*\(id\)", combined_sql, re.IGNORECASE | re.DOTALL):
        print("[OK] 'public.user_profiles' correctly references existing 'auth.users(id)'.")
    else:
        all_errors.append("Missing foreign key reference from 'public.user_profiles' to 'auth.users(id)'.")

    # 2. Required Entities (11 Tables)
    print("\n--- 2. Required Entities (11 Tables) ---")
    created_tables = set(re.findall(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?public\.([a-z_]+)", combined_sql, re.IGNORECASE))
    for tbl in REQUIRED_TABLES:
        if tbl in created_tables:
            print(f"[OK] Table 'public.{tbl}' created.")
        else:
            all_errors.append(f"Missing required table: public.{tbl}")

    # 3. Row Level Security
    print("\n--- 3. Row Level Security (RLS) ---")
    rls_enabled_tables = set(re.findall(r"ALTER\s+TABLE\s+public\.([a-z_]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY", combined_sql, re.IGNORECASE))
    for tbl in REQUIRED_TABLES:
        if tbl in rls_enabled_tables:
            print(f"[OK] RLS enabled on 'public.{tbl}'.")
        else:
            all_errors.append(f"RLS is NOT enabled on 'public.{tbl}'")

    # 4. Safe Onboarding Function & Direct Org Insert Prevention
    print("\n--- 4. Safe Organization Onboarding ---")
    if "create_organization_with_owner" in combined_sql:
        print("[OK] Transactional onboarding function 'create_organization_with_owner' defined.")
    else:
        all_errors.append("Missing function 'create_organization_with_owner'.")

    if re.search(r"CREATE\s+POLICY\s+\"[^\"]*\"\s+ON\s+public\.organizations\s+FOR\s+INSERT", combined_sql, re.IGNORECASE):
        all_errors.append("SECURITY FLAW: Direct INSERT policy exists on 'public.organizations'. Direct inserts must be revoked.")
    else:
        print("[OK] Direct INSERT policy on 'public.organizations' is removed (controlled via create_organization_with_owner).")

    # 5. Role Escalation Protection
    print("\n--- 5. Membership Role Escalation Protection ---")
    if "enforce_membership_hierarchy" in combined_sql:
        print("[OK] Hierarchy & privilege escalation trigger 'enforce_membership_hierarchy' defined.")
    else:
        all_errors.append("Missing trigger function 'enforce_membership_hierarchy'.")

    if "trg_memberships_enforce_hierarchy" in combined_sql:
        print("[OK] Trigger 'trg_memberships_enforce_hierarchy' attached to memberships.")
    else:
        all_errors.append("Missing trigger 'trg_memberships_enforce_hierarchy' on memberships table.")

    # 6. Trusted Telemetry Ingestion Policies
    print("\n--- 6. Trusted Telemetry Ingestion Gates ---")
    restricted_tables = ["collector_heartbeats", "telemetry_events", "incident_evidence", "egress_proofs", "audit_logs"]
    for tbl in restricted_tables:
        pattern = rf"CREATE\s+POLICY\s+\"([^\"]+)\"\s+ON\s+public\.{tbl}\s+FOR\s+INSERT\s+WITH\s+CHECK\s*\(\s*auth\.role\(\)\s*=\s*'service_role'\s*\)"
        if re.search(pattern, combined_sql, re.IGNORECASE):
            print(f"[OK] Table 'public.{tbl}' INSERT policy is strictly gated to 'service_role'.")
        else:
            all_errors.append(f"Security vulnerability: Table 'public.{tbl}' INSERT policy must restrict to auth.role() = 'service_role'.")

    # 7. Security Definer Search Path Security
    print("\n--- 7. SECURITY DEFINER Search Path Hardening ---")
    func_pattern = re.compile(
        r"CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+public\.([a-z_]+)\s*\([^)]*\)(.*?)(?=(?:CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION|ALTER\s+TABLE|\Z))",
        re.IGNORECASE | re.DOTALL,
    )
    checked_funcs = 0
    for match in func_pattern.finditer(combined_sql):
        fn_name = match.group(1)
        fn_block = match.group(2)
        if "SECURITY DEFINER" in fn_block.upper():
            checked_funcs += 1
            if re.search(r"SET\s+search_path\s*=\s*''", fn_block, re.IGNORECASE):
                print(f"[OK] SECURITY DEFINER function 'public.{fn_name}()' has pinned empty search_path = ''.")
            else:
                all_errors.append(f"VULNERABILITY: SECURITY DEFINER function 'public.{fn_name}()' missing 'SET search_path = ''''.")

            # Check permissions revoked from PUBLIC
            if re.search(rf"REVOKE\s+ALL\s+ON\s+FUNCTION\s+public\.{fn_name}[^;]*FROM\s+PUBLIC", combined_sql, re.IGNORECASE):
                print(f"[OK] Function 'public.{fn_name}()' revoked execution from PUBLIC.")
            else:
                all_errors.append(f"VULNERABILITY: Function 'public.{fn_name}()' not revoked from PUBLIC.")

    if checked_funcs == 0:
        all_errors.append("No SECURITY DEFINER functions detected for search_path audit.")

    # 8. UTC Timestamps & Timezone Safety
    print("\n--- 8. UTC Timestamps & Timezone Safety ---")
    if "timezone('utc'" in combined_sql.lower():
        all_errors.append("VULNERABILITY: Found timezone('utc', now()). Use standard now() to prevent implicit casting distortions.")
    else:
        print("[OK] No fragile timezone('utc', now()) conversions found. Absolute UTC now() used consistently.")

    # 9. Tenant Relationship Integrity (Composite Foreign Keys)
    print("\n--- 9. Tenant Relationship Integrity & Composite Keys ---")
    for tbl, fk_name in COMPOSITE_FOREIGN_KEYS:
        if fk_name in combined_sql:
            print(f"[OK] Composite tenant foreign key '{fk_name}' found on 'public.{tbl}'.")
        else:
            all_errors.append(f"Missing composite foreign key constraint '{fk_name}' on 'public.{tbl}'.")

    # 10. Data Minimization Constraints
    print("\n--- 10. Data Minimization & Secret Leakage Prevention ---")
    for tbl, chk_name in DATA_MINIMIZATION_CONSTRAINTS:
        if chk_name in combined_sql:
            print(f"[OK] Data minimization check constraint '{chk_name}' found on 'public.{tbl}'.")
        else:
            all_errors.append(f"Missing data minimization constraint '{chk_name}' on 'public.{tbl}'.")

    print("\n" + "=" * 70)
    if all_errors:
        print(f"VALIDATION FAILED with {len(all_errors)} errors:")
        for err in all_errors:
            print(f"  - {err}")
        sys.exit(1)
    else:
        print("ALL DATABASE FOUNDATION & SECURITY HARDENING CHECKS PASSED.")
        print("=" * 70)


if __name__ == "__main__":
    validate_schema()
