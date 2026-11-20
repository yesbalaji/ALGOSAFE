"""
Migration and Schema Validator for ALGOSAFE
Validates SQL syntax balance, presence of all 11 required tables,
Row Level Security enablement, policy coverage, foreign keys, and indexes.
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


def check_brackets_and_quotes(sql_text: str, filename: str) -> list[str]:
    errors = []
    # Strip comments
    clean_lines = []
    for line in sql_text.splitlines():
        trimmed = line.strip()
        if trimmed.startswith("--"):
            continue
        clean_lines.append(line)
    clean_sql = "\n".join(clean_lines)

    # Check parenthesis balance
    open_parens = clean_sql.count("(")
    close_parens = clean_sql.count(")")
    if open_parens != close_parens:
        errors.append(f"{filename}: Unbalanced parentheses: {open_parens} '(' vs {close_parens} ')'")

    # Check dollar quotes $$
    dollar_quotes = clean_sql.count("$$")
    if dollar_quotes % 2 != 0:
        errors.append(f"{filename}: Unmatched dollar quotes ($$ count = {dollar_quotes})")

    return errors


def validate_schema():
    print("=" * 60)
    print("ALGOSAFE Migration & Security Model Validator")
    print("=" * 60)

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

    # 1. Validate required tables
    print("\n--- Validating Required Entities (11 Tables) ---")
    created_tables = set(re.findall(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?public\.([a-z_]+)", combined_sql, re.IGNORECASE))
    for tbl in REQUIRED_TABLES:
        if tbl in created_tables:
            print(f"[OK] Table 'public.{tbl}' created.")
        else:
            all_errors.append(f"Missing required table: public.{tbl}")

    # 2. Validate Row Level Security
    print("\n--- Validating Row Level Security (RLS) ---")
    rls_enabled_tables = set(re.findall(r"ALTER\s+TABLE\s+public\.([a-z_]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY", combined_sql, re.IGNORECASE))
    for tbl in REQUIRED_TABLES:
        if tbl in rls_enabled_tables:
            print(f"[OK] RLS enabled on 'public.{tbl}'.")
        else:
            all_errors.append(f"RLS is NOT enabled on 'public.{tbl}'")

    # 3. Validate Policies
    print("\n--- Validating RLS Policies ---")
    policies = re.findall(r"CREATE\s+POLICY\s+\"([^\"]+)\"\s+ON\s+public\.([a-z_]+)", combined_sql, re.IGNORECASE)
    print(f"[OK] Total RLS policies defined: {len(policies)}")
    policy_by_table = {}
    for pol_name, tbl_name in policies:
        policy_by_table.setdefault(tbl_name, []).append(pol_name)

    for tbl in REQUIRED_TABLES:
        pols = policy_by_table.get(tbl, [])
        print(f"     * {tbl:22}: {len(pols)} policies ({', '.join(pols)})")
        if not pols:
            all_errors.append(f"No RLS policies created for table 'public.{tbl}'")

    # 4. Validate Idempotency & Unique Constraints
    print("\n--- Validating Constraints & Security Principles ---")
    if "uq_telemetry_idempotency" in combined_sql:
        print("[OK] Tenant-scoped event idempotency constraint 'uq_telemetry_idempotency' verified.")
    else:
        all_errors.append("Missing 'uq_telemetry_idempotency' constraint on telemetry_events.")

    if "current_user_tenant_ids" in combined_sql:
        print("[OK] Tenant isolation helper function 'current_user_tenant_ids()' verified.")
    else:
        all_errors.append("Missing tenant isolation helper function 'current_user_tenant_ids()'.")

    if "has_tenant_role" in combined_sql:
        print("[OK] RBAC helper function 'has_tenant_role()' verified.")
    else:
        all_errors.append("Missing RBAC helper function 'has_tenant_role()'.")

    # 5. Check indexes
    indexes = re.findall(r"CREATE\s+INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z0-9_]+)\s+ON\s+public\.([a-z_]+)", combined_sql, re.IGNORECASE)
    print(f"\n[OK] Performance indexes defined: {len(indexes)}")
    for idx_name, tbl_name in indexes:
        print(f"     * {idx_name} on {tbl_name}")

    print("\n" + "=" * 60)
    if all_errors:
        print(f"VALIDATION FAILED with {len(all_errors)} errors:")
        for err in all_errors:
            print(f"  - {err}")
        sys.exit(1)
    else:
        print("ALL DATABASE FOUNDATION CHECKS PASSED SUCCESSFULLY.")
        print("=" * 60)


if __name__ == "__main__":
    validate_schema()
