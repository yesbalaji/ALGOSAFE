from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
RAW_FILE = DATA / "raw_local.jsonl"
EGRESS_FILE = DATA / "egress_proof_local.jsonl"
QUEUE_DB = DATA / "collector_outbox.sqlite"
ALLOWED_FIELDS = {"event_id", "source_id", "metric_name", "metric_value", "unit", "severity", "event_category", "event_time"}
BASE_URL = os.getenv("ALGOSAFE_API_URL", "http://127.0.0.1:8000")
TOKEN = os.getenv("ALGOSAFE_COLLECTOR_TOKEN", "local-demo-token-change-before-sharing")
TENANT = os.getenv("ALGOSAFE_DEMO_TENANT", "tenant-demo-a")


def utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_hmac_key() -> bytes:
    DATA.mkdir(parents=True, exist_ok=True)
    key_path = DATA / "source_hmac.key"
    if not key_path.exists():
        key_path.write_bytes(os.urandom(32))
    return key_path.read_bytes()


def source_alias(raw_source: str) -> str:
    digest = hmac.new(get_hmac_key(), raw_source.encode(), hashlib.sha256).hexdigest()[:12]
    return "SRC_" + digest.upper()


def init_outbox() -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(QUEUE_DB) as c:
        c.execute("CREATE TABLE IF NOT EXISTS outbox(event_id TEXT PRIMARY KEY, payload TEXT NOT NULL, payload_sha256 TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, last_error TEXT)")


def store_raw_local(raw: dict) -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    with RAW_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(raw, separators=(",", ":")) + "\n")


def build_allowed_payload(raw: dict) -> dict:
    # Construct a fresh object from a strict allow-list; never forward the raw input.
    metric_name = raw["metric_name"]
    metric_value = float(raw["metric_value"])
    if metric_name not in {"cpu_percent", "memory_percent", "disk_percent", "bandwidth_mbps", "latency_ms", "packet_loss_percent", "failed_login_count"}:
        raise ValueError("Metric is not allow-listed")
    if not (-1_000_000 <= metric_value <= 1_000_000):
        raise ValueError("Metric value outside permitted range")
    severity = raw.get("severity", "info")
    if severity not in {"info", "low", "medium", "high", "critical"}:
        severity = "info"
    category = raw.get("event_category", "infrastructure")
    if category not in {"infrastructure", "network", "security", "application"}:
        category = "infrastructure"
    payload = {
        "event_id": str(raw.get("event_id") or uuid.uuid4()),
        "source_id": source_alias(str(raw.get("raw_source", "demo-host-01"))),
        "metric_name": metric_name,
        "metric_value": metric_value,
        "unit": str(raw.get("unit", ""))[:16],
        "severity": severity,
        "event_category": category,
        "event_time": str(raw.get("event_time") or utc_iso()),
    }
    if set(payload) != ALLOWED_FIELDS:
        raise ValueError("Outbound schema mismatch")
    return payload


def enqueue(payload: dict) -> tuple[str, str]:
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    digest = hashlib.sha256(body.encode()).hexdigest()
    with sqlite3.connect(QUEUE_DB) as c:
        c.execute("INSERT OR IGNORE INTO outbox(event_id,payload,payload_sha256,status,created_at) VALUES(?,?,?,?,?)",
                  (payload["event_id"], body, digest, "pending", utc_iso()))
    # This is the exact serialized body that will be sent; store it locally before transmission.
    with EGRESS_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"event_id": payload["event_id"], "decision": "allow_list_passed", "payload_sha256": digest, "exact_outbound_body": body, "fields": sorted(payload.keys()), "created_at": utc_iso()}, separators=(",", ":")) + "\n")
    return body, digest


def flush_outbox() -> tuple[int, int]:
    sent = failed = 0
    with sqlite3.connect(QUEUE_DB) as c:
        c.row_factory = sqlite3.Row
        pending = c.execute("SELECT * FROM outbox WHERE status='pending' ORDER BY created_at").fetchall()
    for row in pending:
        try:
            response = httpx.post(
                BASE_URL + "/api/v1/ingest",
                content=row["payload"].encode(),
                headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json", "X-Payload-SHA256": row["payload_sha256"]},
                timeout=3.0,
            )
            response.raise_for_status()
            with sqlite3.connect(QUEUE_DB) as c:
                c.execute("UPDATE outbox SET status='delivered', attempts=attempts+1, last_error=NULL WHERE event_id=?", (row["event_id"],))
            sent += 1
        except Exception as exc:
            with sqlite3.connect(QUEUE_DB) as c:
                c.execute("UPDATE outbox SET attempts=attempts+1, last_error=? WHERE event_id=?", (str(exc)[:300], row["event_id"]))
            failed += 1
    return sent, failed


def make_round(scenario: str, count: int) -> list[dict]:
    metrics = [
        ("cpu_percent", 42.0, "%", "infrastructure"),
        ("memory_percent", 54.0, "%", "infrastructure"),
        ("disk_percent", 48.0, "%", "infrastructure"),
        ("bandwidth_mbps", 420.0, "Mbps", "network"),
        ("latency_ms", 38.0, "ms", "network"),
        ("packet_loss_percent", 0.1, "%", "network"),
    ]
    if scenario == "incident":
        metrics = [
            ("cpu_percent", 94.0, "%", "infrastructure"),
            ("memory_percent", 91.0, "%", "infrastructure"),
            ("disk_percent", 48.0, "%", "infrastructure"),
            ("bandwidth_mbps", 850.0, "Mbps", "network"),
            ("latency_ms", 480.0, "ms", "network"),
            ("packet_loss_percent", 8.0, "%", "network"),
        ]
    events = []
    for _ in range(count):
        for name, value, unit, category in metrics:
            raw = {
                "event_id": str(uuid.uuid4()),
                "raw_source": "demo-prod-host-192.168.1.20",
                "metric_name": name,
                "metric_value": value,
                "unit": unit,
                "event_category": category,
                "severity": "critical" if scenario == "incident" and value >= 90 else "high" if scenario == "incident" and name in {"latency_ms", "packet_loss_percent"} else "info",
                "event_time": utc_iso(),
            }
            if scenario == "secret-demo":
                raw["username"] = "admin"
                raw["password"] = "DEMO-SECRET-MUST-REMAIN-LOCAL"
                raw["api_token"] = "LOCAL-ONLY-EXAMPLE-TOKEN"
            events.append(raw)
    return events


def main() -> None:
    parser = argparse.ArgumentParser(description="ALGOSAFE local privacy-preserving demo collector")
    parser.add_argument("--scenario", choices=["normal", "incident", "secret-demo"], default="normal")
    parser.add_argument("--count", type=int, default=1, help="number of telemetry rounds (6 metrics per round)")
    parser.add_argument("--offline", action="store_true", help="queue locally without attempting SaaS delivery")
    parser.add_argument("--flush", action="store_true", help="deliver all previously queued records")
    args = parser.parse_args()
    init_outbox()
    if args.flush:
        sent, failed = flush_outbox()
        print(f"ALGOSAFE outbox flush: delivered={sent}, pending_failed={failed}")
        return
    raw_events = make_round(args.scenario, max(1, min(args.count, 100)))
    queued = 0
    for raw in raw_events:
        store_raw_local(raw)
        payload = build_allowed_payload(raw)
        enqueue(payload)
        queued += 1
    print(f"Raw events retained locally: {len(raw_events)}")
    print(f"Approved metadata queued: {queued}")
    print(f"Local egress evidence: {EGRESS_FILE}")
    if args.offline:
        print("Offline mode: no network transmission attempted; records remain in persistent outbox.")
        return
    sent, failed = flush_outbox()
    print(f"Delivery result: delivered={sent}, pending_failed={failed}")
    if failed:
        print("Some records remain in the persistent outbox. Start the API and run with --flush to retry.")

if __name__ == "__main__":
    main()
