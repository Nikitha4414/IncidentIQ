"""Realistic fictional production log generator and sample multi-format datasets."""

from __future__ import annotations

import csv
import io
import json
import random
from datetime import datetime, timedelta
from pathlib import Path
from typing import Tuple


def generate_demo_log_text(seed: int = 42) -> str:
    """Generate ~260 realistic production log lines across microservices with 4 incident domains and spikes."""
    rng = random.Random(seed)
    start = datetime(2026, 12, 12, 14, 0, 0)
    lines = []

    def ts(minutes_offset: float, sec_jitter: int = 0) -> str:
        dt = start + timedelta(minutes=minutes_offset, seconds=sec_jitter)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{rng.randint(100, 999)}Z"

    # 1. Baseline healthy traffic across 90 minutes (0..90 min)
    baseline_templates = [
        ("INFO", "api-gateway", "GET /api/v2/catalog 200 OK latency=18ms req_id={req}"),
        ("INFO", "order-service", "Order created order_id=ORD-{num} user=shopper{n}@example.com status=CONFIRMED"),
        ("INFO", "auth-service", "Token verified for session_id=sess_{hex8} role=customer latency=7ms"),
        ("INFO", "inventory-service", "Stock reservation committed sku=SKU-{num} qty=2 warehouse=us-east-1"),
        ("INFO", "recommendation-engine", "Served personalized feed count=24 latency=41ms model=ranker-v3"),
        ("INFO", "analytics-worker", "Flushed metrics batch size=500 partition=2 offset={num}"),
        ("WARN", "api-gateway", "Slow upstream response on /api/v2/search latency=1240ms req_id={req}"),
    ]

    for minute in range(0, 90):
        # 2 baseline events every minute
        for _ in range(2):
            lvl, svc, tmpl = rng.choice(baseline_templates)
            msg = tmpl.format(
                req=f"req-{rng.randint(100000, 999999)}",
                num=rng.randint(1000, 9999),
                n=rng.randint(1, 50),
                hex8=f"{rng.randint(0x10000000, 0xFFFFFFFF):08x}",
            )
            lines.append((start + timedelta(minutes=minute, seconds=rng.randint(0, 55)), lvl, svc, msg))

    # 2. Spike 1 (Minutes 22..27): Database Connection Pool Exhaustion & Deadlocks + leaked DSN secret to test redaction
    for i in range(18):
        m = 22 + (i % 5)
        sec = rng.randint(2, 58)
        svc = "order-service" if i % 3 != 0 else "inventory-service"
        if i % 4 == 0:
            msg = (
                f"ERROR: deadlock detected while updating table inventory_reservations "
                f"tx_id=tx_{rng.randint(10000,99999)} conn=postgres://app_prod:SuperSecretDb99@10.24.8.12:5432/orders"
            )
        else:
            msg = (
                f"HikariPool-1 - Connection is not available, request timed out after {rng.randint(30001, 30450)}ms "
                f"(pool exhausted active=50/50 waiting={rng.randint(14, 42)}) req_id=req-{rng.randint(100000, 999999)}"
            )
        lines.append((start + timedelta(minutes=m, seconds=sec), "ERROR", svc, msg))

    lines.append((
        start + timedelta(minutes=24, seconds=31),
        "CRITICAL",
        "postgres-primary",
        "FATAL: remaining connection slots are reserved for non-replication superuser connections (max_connections=200)",
    ))
    lines.append((
        start + timedelta(minutes=25, seconds=12),
        "CRITICAL",
        "order-service",
        "FATAL: database circuit tripped; checkout writes halted for shard=us-east-a",
    ))

    # 3. Spike 2 (Minutes 45..50): API Gateway 504s & Payment Proxy 429 + Bearer/API Key redaction test
    for i in range(16):
        m = 45 + (i % 5)
        sec = rng.randint(1, 59)
        if i % 3 == 0:
            msg = (
                f"429 Too Many Requests from upstream payment-bridge api_key=sk-live998877665544332211 "
                f"retry_after=30s trace_id=tr-{rng.randint(100000, 999999)}"
            )
            lines.append((start + timedelta(minutes=m, seconds=sec), "ERROR", "payment-proxy", msg))
        else:
            svc = "api-gateway" if i % 2 == 0 else "checkout-api"
            msg = (
                f"504 Gateway Timeout calling upstream payment-proxy after {rng.randint(10001, 10800)}ms "
                f"CircuitBreaker 'payment-gateway' state=OPEN req_id=req-{rng.randint(100000, 999999)}"
            )
            lines.append((start + timedelta(minutes=m, seconds=sec), "ERROR", svc, msg))

    # 4. Spike 3 (Minutes 63..67): Authentication JWT Signature Failures & Credential Stuffing + JWT/Email redaction test
    sample_jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTQyOTAiLCJpc3MiOiJhdXRoLWlxIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    for i in range(15):
        m = 63 + (i % 4)
        sec = rng.randint(1, 59)
        if i % 2 == 0:
            msg = (
                f"401 Unauthorized: JWT signature verification failed for kid=prod-key-2026-12 "
                f"Authorization: Bearer {sample_jwt} trace_id=tr-{rng.randint(100000, 999999)}"
            )
            lines.append((start + timedelta(minutes=m, seconds=sec), "ERROR", "auth-service", msg))
        else:
            msg = (
                f"401 Unauthorized: invalid credentials burst for user=sec.audit{i}@corp-demo.io "
                f"ip=198.51.100.{rng.randint(10, 200)} attempts=12/min"
            )
            lines.append((start + timedelta(minutes=m, seconds=sec), "ERROR", "edge-proxy", msg))

    # 5. Spike 4 (Minutes 76..81): Memory Exhaustion / GC Stalls & OOMKilled
    for i in range(11):
        m = 76 + (i % 5)
        sec = rng.randint(3, 57)
        if i in (3, 7, 10):
            svc = "recommendation-engine" if i != 10 else "analytics-worker"
            msg = (
                f"OOMKilled: container exceeded memory limit 4096MiB (RSS=4092MiB) "
                f"pod={svc}-7d9f-{rng.randint(100, 999)} exit_code=137"
            )
            lines.append((start + timedelta(minutes=m, seconds=sec), "CRITICAL", svc, msg))
        else:
            msg = (
                f"GC pause exceeded {rng.randint(3800, 6200)}ms; JVM heap usage at {rng.randint(94, 99)}% "
                f"(3920MB/4096MB) pod=recommendation-engine-7d9f-{rng.randint(100, 999)}"
            )
            lines.append((start + timedelta(minutes=m, seconds=sec), "ERROR", "recommendation-engine", msg))

    lines.sort(key=lambda item: item[0])
    formatted = [
        f"{dt.strftime('%Y-%m-%dT%H:%M:%S.')}{rng.randint(100, 999)}Z | {lvl} | {svc} | {msg}"
        for dt, lvl, svc, msg in lines
    ]
    return "\n".join(formatted)


def write_sample_datasets(base_dir: Path) -> Tuple[Path, Path, Path]:
    """Write bundled sample LOG, JSON, and CSV datasets into sample_data/."""
    sample_dir = base_dir / "sample_data"
    sample_dir.mkdir(parents=True, exist_ok=True)

    log_text = generate_demo_log_text(seed=42)
    log_path = sample_dir / "prod_outage_sample.log"
    log_path.write_text(log_text, encoding="utf-8")

    # Also build JSON and CSV representations from the same realistic events
    json_records = []
    csv_rows = []
    for line in log_text.splitlines():
        parts = [p.strip() for p in line.split("|", 3)]
        if len(parts) == 4:
            ts, lvl, svc, msg = parts
            json_records.append({"timestamp": ts, "level": lvl, "service": svc, "message": msg})
            csv_rows.append((ts, lvl, svc, msg))

    json_path = sample_dir / "prod_outage_sample.json"
    json_path.write_text(json.dumps({"logs": json_records}, indent=2), encoding="utf-8")

    csv_buf = io.StringIO()
    writer = csv.writer(csv_buf)
    writer.writerow(["timestamp", "level", "service", "message"])
    writer.writerows(csv_rows)
    csv_path = sample_dir / "prod_outage_sample.csv"
    csv_path.write_text(csv_buf.getvalue(), encoding="utf-8")

    return log_path, json_path, csv_path
