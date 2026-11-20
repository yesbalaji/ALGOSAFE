# ALGOSAFE Rapid Demonstration MVP

A small, runnable demonstration path for CICADA 2026: local telemetry source -> local raw retention -> strict metadata allow-list -> local SQLite outbox -> authenticated API ingestion -> tenant-scoped demo dashboard -> transparent anomaly/correlation evidence.

## Important scope and security notes

- This is a **local demonstration build**, not production-ready SaaS.
- Demo API binds to `127.0.0.1` only. Do not expose it to the Internet as-is.
- The default collector token is a local demo credential. Change it before any remote demonstration.
- Dashboard endpoints are intentionally local-demo-only and are not yet authenticated as a production user session.
- Data is stored in local SQLite for predictable overnight testing. The Supabase migrations already in the main repository are not replaced or applied by this package.
- The collector simulator is explicitly a simulator. Replace it with the organiser-provided stream adapter when the exact feed specification is available.
- Raw logs, demo secrets, HMAC key, SQLite outbox and exact local egress evidence are stored in `data/` and should never be committed.
- The server stores approved metadata, event hashes and field names; exact outbound JSON is retained in the local `data/egress_proof_local.jsonl`.
- Anomaly scoring uses transparent configured baselines and hard thresholds. Incident correlation groups related anomalies. This is not an ML model or a verified root-cause engine.

## Run on Windows PowerShell

1. Extract/merge this folder into `C:\Users\rathi\ALGOSAFE` without overwriting the existing `database/` or `docs/` folders. Copy `backend/`, `collector/`, `frontend/`, `requirements.txt`, and the `.ps1` scripts. Merge `.gitignore` entries manually if needed.
2. Open Terminal 1 and run:

   ```powershell
   .\run_backend.ps1
   ```

3. Open Terminal 2 and run:

   ```powershell
   .\run_collector_normal.ps1
   ```

4. Open `http://127.0.0.1:8000` in your browser.
5. For a correlated incident, run:

   ```powershell
   .\run_collector_incident.ps1
   ```

6. For a local-secret demonstration, run:

   ```powershell
   .\run_collector_secret_demo.ps1
   ```

   Inspect `data\raw_local.jsonl` to see the local-only sample secret. Inspect `data\egress_proof_local.jsonl` to see that it is absent from the exact outbound payload.

7. For an outage / recovery demonstration:
   - Stop the API with Ctrl+C in Terminal 1.
   - Run `.
un_collector_offline.ps1` in Terminal 2. Records remain pending in the local SQLite outbox.
   - Restart the API with `.
un_backend.ps1`.
   - Run `.lush_outbox.ps1`.
   - Refresh the dashboard and verify event counts.

## API endpoints

- `GET /api/v1/health`
- `POST /api/v1/ingest` (collector bearer token + SHA-256 body header)
- `GET /api/v1/dashboard?tenant_id=tenant-demo-a` (local demo only)
- `GET /api/v1/egress/{event_id}?tenant_id=tenant-demo-a`
- `GET /docs`

## Tests

From this directory, with the virtual environment active:

```powershell
python -m pytest -q
```

## Before a real organizer-stream evaluation

Implement the organizer's exact stream adapter, use its event-time and source identity fields, align the approved metadata schema to the organizer's specification, measure P95 freshness and alert latency from the shared stream, and conduct cross-tenant authorization tests. Do not claim those validations based on the local simulator.
