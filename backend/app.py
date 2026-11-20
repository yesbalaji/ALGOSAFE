from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any
import math

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

ROOT = Path(__file__).resolve().parents[1]
DB_PATH = Path(os.getenv("ALGOSAFE_DB_PATH", str(ROOT / "data" / "algosafe_demo.db")))
DASHBOARD = ROOT / "frontend" / "index.html"

BASELINES = {
    "cpu_percent": (45.0, 15.0, "%"),
    "memory_percent": (55.0, 15.0, "%"),
    "disk_percent": (50.0, 20.0, "%"),
    "bandwidth_mbps": (500.0, 250.0, "Mbps"),
    "latency_ms": (40.0, 30.0, "ms"),
    "packet_loss_percent": (0.2, 1.5, "%"),
}

# Demo tokens are deliberately local-only. Replace with per-collector credentials
# and a secret manager before exposing this service beyond localhost.
def load_tokens() -> dict[str, str]:
    raw = os.getenv("ALGOSAFE_TOKENS_JSON")
    if raw:
        value = json.loads(raw)
        if not isinstance(value, dict) or not value:
            raise RuntimeError("ALGOSAFE_TOKENS_JSON must be a non-empty JSON object")
        return {str(k): str(v) for k, v in value.items()}
    return {os.getenv("ALGOSAFE_COLLECTOR_TOKEN", "local-demo-token-change-before-sharing"): os.getenv("ALGOSAFE_DEMO_TENANT", "tenant-demo-a")}

TOKENS = load_tokens()

class TelemetryEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: str = Field(min_length=8, max_length=100)
    source_id: str = Field(min_length=3, max_length=100)
    metric_name: str = Field(pattern=r"^(cpu_percent|memory_percent|disk_percent|bandwidth_mbps|latency_ms|packet_loss_percent|failed_login_count)$")
    metric_value: float
    unit: str = Field(max_length=16)
    severity: str = Field(pattern=r"^(info|low|medium|high|critical)$")
    event_category: str = Field(pattern=r"^(infrastructure|network|security|application)$")
    event_time: datetime

    @field_validator("metric_value")
    @classmethod
    def finite_metric(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("metric_value must be finite")
        return value

    @field_validator("event_time")
    @classmethod
    def timezone_aware_event_time(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("event_time must include a timezone")
        return value

    @classmethod
    def model_validate_bytes(cls, raw: bytes) -> "TelemetryEvent":
        return cls.model_validate_json(raw)

@contextmanager
def db_conn():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with db_conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS telemetry_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id TEXT NOT NULL,
            event_id TEXT NOT NULL,
            source_id TEXT NOT NULL,
            metric_name TEXT NOT NULL,
            metric_value REAL NOT NULL,
            unit TEXT NOT NULL,
            severity TEXT NOT NULL,
            event_category TEXT NOT NULL,
            event_time TEXT NOT NULL,
            received_at TEXT NOT NULL,
            z_score REAL NOT NULL,
            is_anomaly INTEGER NOT NULL,
            UNIQUE(tenant_id, event_id)
        );
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            source_id TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            summary TEXT NOT NULL,
            probable_cause TEXT NOT NULL,
            recommendation TEXT NOT NULL,
            confidence REAL NOT NULL,
            evidence_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(tenant_id, source_id, status)
        );
        CREATE TABLE IF NOT EXISTS egress_proofs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id TEXT NOT NULL,
            event_id TEXT NOT NULL,
            payload_sha256 TEXT NOT NULL,
            field_names_json TEXT NOT NULL,
            decision TEXT NOT NULL,
            transmitted_at TEXT NOT NULL,
            UNIQUE(tenant_id, event_id)
        );
        CREATE INDEX IF NOT EXISTS ix_events_tenant_time ON telemetry_events(tenant_id, event_time DESC);
        CREATE INDEX IF NOT EXISTS ix_events_source_time ON telemetry_events(tenant_id, source_id, event_time DESC);
        CREATE INDEX IF NOT EXISTS ix_incidents_tenant_time ON incidents(tenant_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS ix_egress_tenant_time ON egress_proofs(tenant_id, transmitted_at DESC);
        """)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def score_event(name: str, value: float) -> tuple[float, bool]:
    mean, std, _ = BASELINES.get(name, (0.0, 1.0, ""))
    z = (value - mean) / max(std, 1e-9)
    hard = (
        (name == "cpu_percent" and value >= 90) or
        (name == "memory_percent" and value >= 90) or
        (name == "disk_percent" and value >= 95) or
        (name == "latency_ms" and value >= 250) or
        (name == "packet_loss_percent" and value >= 5) or
        (name == "failed_login_count" and value >= 10)
    )
    return round(z, 3), bool(z >= 2.5 or hard)


def correlate(conn: sqlite3.Connection, tenant: str, source: str) -> None:
    cutoff = (utcnow() - timedelta(seconds=90)).isoformat()
    rows = conn.execute(
        "SELECT metric_name, metric_value, z_score, event_time FROM telemetry_events "
        "WHERE tenant_id=? AND source_id=? AND is_anomaly=1 AND received_at>=? "
        "ORDER BY received_at DESC LIMIT 12", (tenant, source, cutoff)
    ).fetchall()
    names = {r["metric_name"] for r in rows}
    has_resource = bool(names & {"cpu_percent", "memory_percent", "disk_percent"})
    has_network = bool(names & {"latency_ms", "packet_loss_percent"})
    if not rows or not (has_resource and has_network or len(names) >= 2):
        return
    evidence = [{"metric": r["metric_name"], "value": r["metric_value"], "z_score": r["z_score"], "event_time": r["event_time"]} for r in rows]
    title = "Correlated infrastructure degradation" if has_resource and has_network else "Multiple telemetry anomalies"
    summary = f"{len(names)} distinct signals deviated from the configured baseline within a 90-second window."
    cause = "Possible resource pressure with network degradation. This is a hypothesis requiring operator verification."
    recommendation = "Inspect the affected host's resource-intensive processes, memory pressure, network path and dependent service health."
    severity = "critical" if any((r["metric_name"] == "cpu_percent" and r["metric_value"] >= 90) or (r["metric_name"] == "latency_ms" and r["metric_value"] >= 250) or (r["metric_name"] == "packet_loss_percent" and r["metric_value"] >= 5) for r in rows) else "high"
    now = utcnow().isoformat()
    existing = conn.execute("SELECT incident_id FROM incidents WHERE tenant_id=? AND source_id=? AND status='open'", (tenant, source)).fetchone()
    if existing:
        conn.execute("UPDATE incidents SET title=?,severity=?,summary=?,probable_cause=?,recommendation=?,confidence=?,evidence_json=?,updated_at=? WHERE incident_id=?",
                     (title, severity, summary, cause, recommendation, 0.82, json.dumps(evidence), now, existing["incident_id"]))
    else:
        import uuid
        conn.execute("INSERT INTO incidents VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     ("inc_" + uuid.uuid4().hex[:12], tenant, source, title, severity, "open", summary, cause, recommendation, 0.82, json.dumps(evidence), now, now))

app = FastAPI(title="ALGOSAFE Rapid Demonstration API", version="0.1.0", docs_url="/docs")

@app.on_event("startup")
def startup() -> None:
    init_db()

@app.get("/")
def dashboard() -> Any:
    return FileResponse(DASHBOARD)

@app.get("/api/v1/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "service": "algosafe-demo-api", "time_utc": utcnow().isoformat(), "storage": "sqlite-demo"}

@app.post("/api/v1/ingest")
async def ingest(request: Request, authorization: str | None = Header(default=None), x_payload_sha256: str | None = Header(default=None)) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing collector bearer token")
    token = authorization.removeprefix("Bearer ")
    tenant = next((t for k, t in TOKENS.items() if hmac.compare_digest(k, token)), None)
    if not tenant:
        raise HTTPException(401, "Invalid collector identity")
    raw = await request.body()
    digest = hashlib.sha256(raw).hexdigest()
    if not x_payload_sha256 or not hmac.compare_digest(digest, x_payload_sha256):
        raise HTTPException(400, "Payload hash mismatch")
    try:
        event = TelemetryEvent.model_validate_bytes(raw)
    except ValidationError as exc:
        raise HTTPException(422, detail=exc.errors(include_url=False))
    z, anomaly = score_event(event.metric_name, event.metric_value)
    now = utcnow().isoformat()
    with db_conn() as c:
        cur = c.execute("INSERT OR IGNORE INTO telemetry_events(tenant_id,event_id,source_id,metric_name,metric_value,unit,severity,event_category,event_time,received_at,z_score,is_anomaly) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                        (tenant, event.event_id, event.source_id, event.metric_name, event.metric_value, event.unit, event.severity, event.event_category, event.event_time.astimezone(timezone.utc).isoformat(), now, z, int(anomaly)))
        duplicate = cur.rowcount == 0
        if not duplicate:
            fields = list(event.model_dump().keys())
            c.execute("INSERT OR IGNORE INTO egress_proofs(tenant_id,event_id,payload_sha256,field_names_json,decision,transmitted_at) VALUES(?,?,?,?,?,?)",
                      (tenant, event.event_id, digest, json.dumps(fields), "approved_and_received", now))
            correlate(c, tenant, event.source_id)
    return {"accepted": not duplicate, "duplicate": duplicate, "tenant_id": tenant, "event_id": event.event_id, "z_score": z, "anomaly": anomaly, "payload_sha256": digest}

@app.get("/api/v1/dashboard")
def get_dashboard(tenant_id: str = "tenant-demo-a") -> dict[str, Any]:
    # Local demonstration endpoint. Production must derive tenant scope from a verified user session.
    with db_conn() as c:
        rows = c.execute("SELECT * FROM telemetry_events WHERE tenant_id=? ORDER BY received_at DESC LIMIT 200", (tenant_id,)).fetchall()
        incidents = c.execute("SELECT * FROM incidents WHERE tenant_id=? ORDER BY created_at DESC LIMIT 20", (tenant_id,)).fetchall()
        proofs = c.execute("SELECT * FROM egress_proofs WHERE tenant_id=? ORDER BY transmitted_at DESC LIMIT 20", (tenant_id,)).fetchall()
    events = [dict(r) for r in rows]
    latest_by_metric: dict[str, dict[str, Any]] = {}
    for e in events:
        latest_by_metric.setdefault(e["metric_name"], e)
    latest_received = max((e["received_at"] for e in events), default=None)
    stale = True
    if latest_received:
        try:
            stale = (utcnow() - datetime.fromisoformat(latest_received)).total_seconds() > 60
        except ValueError:
            stale = True
    severe = any(e["is_anomaly"] and e["severity"] in ("high", "critical") for e in latest_by_metric.values())
    anomaly_count = sum(1 for e in latest_by_metric.values() if e["is_anomaly"])
    minor_deviation = any(abs(e["z_score"]) >= 1.5 for e in latest_by_metric.values())
    state = "Poor" if stale or severe else "Fair" if anomaly_count else "Good" if minor_deviation else "Excellent" if events else "Unknown"
    # Unknown represents no telemetry yet; after telemetry starts, only the four official states are returned.
    return {
        "tenant_id": tenant_id, "health_state": state, "stale": stale,
        "last_received_at": latest_received,
        "metrics": [{"name": k, "value": v["metric_value"], "unit": v["unit"], "severity": v["severity"], "z_score": v["z_score"], "anomaly": bool(v["is_anomaly"]), "event_time": v["event_time"]} for k, v in latest_by_metric.items()],
        "events": events[:30],
        "incidents": [{**dict(r), "evidence": json.loads(r["evidence_json"])} for r in incidents],
        "egress_proofs": [{**dict(r), "field_names": json.loads(r["field_names_json"])} for r in proofs],
        "counts": {"events": len(events), "incidents": len(incidents), "egress_proofs": len(proofs), "anomalies": sum(1 for e in events if e["is_anomaly"])},
    }

@app.get("/api/v1/egress/{event_id}")
def get_egress_proof(event_id: str, tenant_id: str = "tenant-demo-a") -> dict[str, Any]:
    with db_conn() as c:
        row = c.execute("SELECT * FROM egress_proofs WHERE tenant_id=? AND event_id=?", (tenant_id, event_id)).fetchone()
    if not row:
        raise HTTPException(404, "Egress proof not found")
    result = dict(row)
    result["field_names"] = json.loads(result.pop("field_names_json"))
    return result

# Demo-only: the dashboard is expected to run on localhost, not exposed directly to the public internet.
