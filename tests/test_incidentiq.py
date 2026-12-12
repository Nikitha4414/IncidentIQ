"""Unit tests for IncidentIQ core algorithms (sanitization, parsing, grouping, spike detection, RCA, reporting)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta

from incidentiq.demo_data import generate_demo_log_text
from incidentiq.detector import analyze_logs, classify_severity, normalize_error_signature
from incidentiq.parser import parse_logs
from incidentiq.rca_engine import generate_executive_summary, generate_incident_rca
from incidentiq.reporter import build_incidents_csv, build_json_report, build_markdown_report
from incidentiq.sanitizer import sanitize_text


def test_sanitizer_redacts_secrets_and_pii():
    raw = (
        "Failed auth user=alice@example.com conn=postgres://admin:S3cr3tPass!@10.0.0.5:5432/prod "
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0In0.sig123456789 "
        "api_key=sk-testsecretkey1234567890 ssn=123-45-6789"
    )
    cleaned, report = sanitize_text(raw, mask_ips=True)
    assert "S3cr3tPass!" not in cleaned
    assert "alice@example.com" not in cleaned
    assert "sk-testsecretkey1234567890" not in cleaned
    assert "123-45-6789" not in cleaned
    assert "10.0.0.5" not in cleaned
    assert report.total >= 5


def test_parser_supports_log_txt_csv_json():
    log_sample = "2026-12-12T14:00:01Z | ERROR | order-service | HikariPool-1 timeout req_id=req-11"
    res_log = parse_logs(log_sample, "app.log")
    assert res_log.parsed_count == 1
    assert res_log.df.iloc[0]["service"] == "order-service"
    assert res_log.df.iloc[0]["level"] == "ERROR"

    txt_sample = "2026-12-12 14:00:05 WARN auth-service: Slow token validation"
    res_txt = parse_logs(txt_sample, "notes.txt")
    assert res_txt.parsed_count == 1
    assert res_txt.df.iloc[0]["level"] == "WARN"

    csv_sample = "timestamp,level,service,message\n2026-12-12T14:01:00Z,CRITICAL,payment-proxy,504 Gateway Timeout\n"
    res_csv = parse_logs(csv_sample, "events.csv")
    assert res_csv.parsed_count == 1
    assert res_csv.df.iloc[0]["level"] == "CRITICAL"

    json_sample = json.dumps([{"ts": "2026-12-12T14:02:00Z", "severity": "ERROR", "app": "worker", "msg": "OOMKilled"}])
    res_json = parse_logs(json_sample, "events.json")
    assert res_json.parsed_count == 1
    assert res_json.df.iloc[0]["service"] == "worker"


def test_signature_normalization_clusters_dynamic_ids():
    m1 = "HikariPool-1 - Connection timed out after 30012ms req_id=req-111222"
    m2 = "HikariPool-1 - Connection timed out after 30444ms req_id=req-999888"
    assert normalize_error_signature(m1) == normalize_error_signature(m2)


def test_severity_classification_ranks_critical_higher():
    crit_lvl, crit_score, _ = classify_severity("OOMKilled container exceeded memory", "Memory & Compute", 5, 3, ["rec-engine"], True)
    low_lvl, low_score, _ = classify_severity("Minor cache miss", "Application Runtime", 2, 0, ["catalog"], False)
    assert crit_lvl == "Critical"
    assert crit_score > low_score
    assert low_lvl in ("Low", "Medium")


def test_demo_end_to_end_grouping_spike_detection_and_export():
    demo_text = generate_demo_log_text(seed=42)
    parsed = parse_logs(demo_text, "demo.log")
    assert parsed.parsed_count > 200
    assert parsed.redaction_report.total > 0
    assert "SuperSecretDb99" not in " ".join(parsed.df["message"].tolist())

    detection = analyze_logs(parsed.df)
    assert len(detection.incidents) >= 4
    assert len(detection.spikes) >= 2
    assert detection.kpis["affected_services"] >= 5

    categories = {inc.category for inc in detection.incidents}
    assert "Database" in categories
    assert "Memory & Compute" in categories
    assert "Authentication & Security" in categories
    assert "API & Gateway" in categories

    rcas = {inc.incident_id: generate_incident_rca(inc, use_gemini=False) for inc in detection.incidents}
    exec_sum = generate_executive_summary(detection, rcas, use_gemini=False)
    assert exec_sum["mode"] == "Deterministic Heuristic"

    md = build_markdown_report(detection, rcas, exec_sum)
    js = build_json_report(detection, rcas, exec_sum)
    csv_out = build_incidents_csv(detection)
    assert "Hypotheses" in md
    assert "SuperSecretDb99" not in md
    assert json.loads(js)["kpis"]["active_incidents"] == len(detection.incidents)
    assert "INC-001" in csv_out


def test_spike_detector_flags_burst_over_quiet_baseline():
    start = datetime(2026, 12, 12, 10, 0, 0)
    rows = []
    # 20 quiet 1-minute buckets with INFO logs (and 1 lone error)
    for m in range(20):
        rows.append(f"{(start + timedelta(minutes=m)).isoformat()}Z | INFO | api | Healthy request")
    # 1 burst minute with 12 errors
    for s in range(12):
        rows.append(f"{(start + timedelta(minutes=21, seconds=s)).isoformat()}Z | ERROR | api | Upstream 502 Bad Gateway")

    parsed = parse_logs("\n".join(rows), "burst.log")
    detection = analyze_logs(parsed.df)
    assert len(detection.spikes) >= 1
    assert detection.spikes[0].error_count >= 10
