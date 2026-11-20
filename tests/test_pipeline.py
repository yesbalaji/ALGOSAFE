import hashlib
import json
from datetime import datetime, timezone

from fastapi.testclient import TestClient

import backend.app as api


def make_payload(metric="cpu_percent", value=45.0, event_id="evt-test-0001", source="SRC_TEST01"):
    return {
        "event_id": event_id,
        "source_id": source,
        "metric_name": metric,
        "metric_value": value,
        "unit": "%" if metric.endswith("percent") else "ms",
        "severity": "critical" if value >= 90 else "info",
        "event_category": "infrastructure" if metric in {"cpu_percent", "memory_percent"} else "network",
        "event_time": datetime.now(timezone.utc).isoformat(),
    }


def post_event(client, payload, token="local-demo-token-change-before-sharing", extra=None):
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json", "X-Payload-SHA256": hashlib.sha256(body).hexdigest()}
    if extra:
        headers.update(extra)
    return client.post("/api/v1/ingest", content=body, headers=headers)


def setup_client(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "DB_PATH", tmp_path / "test.sqlite")
    monkeypatch.setattr(api, "TOKENS", {"local-demo-token-change-before-sharing": "tenant-a", "tenant-b-token": "tenant-b"})
    api.init_db()
    return TestClient(api.app)


def test_health_endpoint(tmp_path, monkeypatch):
    with setup_client(tmp_path, monkeypatch) as client:
        r = client.get("/api/v1/health")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"


def test_ingest_requires_collector_auth(tmp_path, monkeypatch):
    with setup_client(tmp_path, monkeypatch) as client:
        p = make_payload()
        body = json.dumps(p, separators=(",", ":"), sort_keys=True).encode()
        r = client.post("/api/v1/ingest", content=body, headers={"X-Payload-SHA256": hashlib.sha256(body).hexdigest()})
        assert r.status_code == 401


def test_ingest_verifies_exact_body_hash_and_rejects_unknown_fields(tmp_path, monkeypatch):
    with setup_client(tmp_path, monkeypatch) as client:
        p = make_payload()
        p["raw_log"] = "must not be accepted"
        r = post_event(client, p)
        assert r.status_code == 422
        body = json.dumps(make_payload(), separators=(",", ":"), sort_keys=True).encode()
        bad = post_event(client, make_payload(), extra={"X-Payload-SHA256": "0" * 64})
        assert bad.status_code == 400


def test_idempotent_ingestion_and_tenant_separation(tmp_path, monkeypatch):
    with setup_client(tmp_path, monkeypatch) as client:
        p = make_payload()
        first = post_event(client, p)
        second = post_event(client, p)
        assert first.status_code == 200 and first.json()["accepted"] is True
        assert second.status_code == 200 and second.json()["duplicate"] is True
        other = post_event(client, make_payload(event_id="evt-test-0002"), token="tenant-b-token")
        assert other.status_code == 200
        a = client.get("/api/v1/dashboard?tenant_id=tenant-a").json()
        b = client.get("/api/v1/dashboard?tenant_id=tenant-b").json()
        assert a["counts"]["events"] == 1
        assert b["counts"]["events"] == 1
        assert a["tenant_id"] != b["tenant_id"]


def test_correlated_incident_and_egress_proof(tmp_path, monkeypatch):
    with setup_client(tmp_path, monkeypatch) as client:
        assert post_event(client, make_payload("cpu_percent", 94.0, "evt-cpu-0001")).status_code == 200
        assert post_event(client, make_payload("latency_ms", 480.0, "evt-lat-00001")).status_code == 200
        d = client.get("/api/v1/dashboard?tenant_id=tenant-a").json()
        assert len(d["incidents"]) == 1
        assert len(d["incidents"][0]["evidence"]) >= 2
        proof = client.get("/api/v1/egress/evt-cpu-0001?tenant_id=tenant-a")
        assert proof.status_code == 200
        assert len(proof.json()["payload_sha256"]) == 64
