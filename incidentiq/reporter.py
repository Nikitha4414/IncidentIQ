"""Export incident analysis reports in Markdown, JSON, and CSV formats."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Dict

from incidentiq.detector import DetectionResult
from incidentiq.rca_engine import IncidentRCA


def build_markdown_report(
    detection: DetectionResult,
    rcas: Dict[str, IncidentRCA],
    exec_summary: Dict[str, object],
) -> str:
    """Generate a structured, sanitized Markdown incident analysis & postmortem report."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    kpis = detection.kpis

    lines = [
        "# IncidentIQ — Incident Analysis & RCA Report",
        f"**Generated:** {generated_at}  ",
        f"**Analysis Mode:** {exec_summary.get('mode', 'Deterministic Heuristic')}",
        "",
        "> **Note:** All AI/heuristic root causes listed below are **hypotheses** inferred from sanitized log telemetry and should be validated by engineering teams. Sensitive fields were automatically redacted prior to analysis.",
        "",
        "## 1. Executive Operational Summary",
        f"**{exec_summary.get('headline', '')}**",
        "",
        str(exec_summary.get("narrative", "")),
        "",
        "### Operational KPIs",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Total Log Events | {kpis['total_events']:,} |",
        f"| Error & Critical Events | {kpis['error_events']:,} ({kpis['error_rate_pct']}%) |",
        f"| Grouped Incidents | {kpis['active_incidents']} ({kpis['critical_high_incidents']} Critical/High) |",
        f"| Anomaly Spikes Detected | {kpis['anomaly_spikes']} |",
        f"| Affected Services | {kpis['affected_services']} |",
        f"| Sensitive Tokens Redacted | {kpis['redactions_total']:,} |",
        "",
        "## 2. Priority Triage Actions",
    ]

    for action in exec_summary.get("priority_actions", []):
        lines.append(f"- {action}")

    lines.extend(["", "## 3. Anomaly Spike Windows"])
    if not detection.spikes:
        lines.append("No statistically unusual error spikes detected.")
    else:
        lines.append("| Timestamp | Error Count | Baseline | Modified Z-Score | Top Service | Top Incident |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for sp in detection.spikes:
            lines.append(
                f"| {sp.timestamp} | {sp.error_count} | {sp.baseline:.1f} | {sp.z_score:.2f} | "
                f"{sp.top_service} | {sp.top_incident_id} |"
            )

    lines.extend(["", "## 4. Detected Incidents & Root Cause Hypotheses"])
    if not detection.incidents:
        lines.append("No incidents detected.")
    else:
        for inc in detection.incidents:
            rca = rcas.get(inc.incident_id)
            lines.extend(
                [
                    f"### {inc.incident_id}: {inc.title}",
                    f"- **Severity:** {inc.severity} (Score: {inc.severity_score}/100)",
                    f"- **Category:** {inc.category}",
                    f"- **Affected Services:** {', '.join(inc.affected_services)}",
                    f"- **Occurrences:** {inc.count} (Critical: {inc.critical_count}, Error: {inc.error_count})",
                    f"- **Window:** {inc.first_seen} -> {inc.last_seen} ({inc.duration_minutes} min)",
                    f"- **Anomaly Spike Associated:** {'Yes' if inc.has_anomaly_spike else 'No'}",
                    f"- **Normalized Signature:** `{inc.signature}`",
                    "",
                    "**Severity Rationale:**",
                ]
            )
            for rat in inc.severity_rationale:
                lines.append(f"- {rat}")

            if rca:
                lines.extend(["", f"**Operational Summary ({rca.mode}):** {rca.summary}", "", "**Root Cause Hypotheses (Unverified):**"])
                for h in rca.hypotheses:
                    lines.append(f"- **[{h['confidence']} Confidence]** {h['hypothesis']} *(Evidence: {h['evidence']})*")
                lines.extend(["", "**Recommended Resolutions:**"])
                for idx, step in enumerate(rca.resolutions, start=1):
                    lines.append(f"{idx}. {step}")
                lines.extend(["", "**Preventive Safeguards:**"])
                for prev in rca.preventive_actions:
                    lines.append(f"- {prev}")

            if inc.sample_messages:
                lines.extend(["", "**Sanitized Sample Log(s):**", "```text"])
                lines.extend(inc.sample_messages[:3])
                lines.append("```")
            lines.append("")

    return "\n".join(lines)


def build_json_report(
    detection: DetectionResult,
    rcas: Dict[str, IncidentRCA],
    exec_summary: Dict[str, object],
) -> str:
    """Serialize sanitized incidents, spikes, KPIs, and RCA hypotheses to JSON."""
    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "kpis": detection.kpis,
        "executive_summary": exec_summary,
        "anomaly_spikes": [
            {
                "timestamp": str(s.timestamp),
                "error_count": s.error_count,
                "baseline": s.baseline,
                "z_score": s.z_score,
                "top_service": s.top_service,
                "top_incident_id": s.top_incident_id,
                "reason": s.reason,
            }
            for s in detection.spikes
        ],
        "incidents": [
            {
                "incident_id": inc.incident_id,
                "title": inc.title,
                "severity": inc.severity,
                "severity_score": inc.severity_score,
                "severity_rationale": inc.severity_rationale,
                "category": inc.category,
                "signature": inc.signature,
                "count": inc.count,
                "critical_count": inc.critical_count,
                "error_count": inc.error_count,
                "affected_services": inc.affected_services,
                "first_seen": str(inc.first_seen),
                "last_seen": str(inc.last_seen),
                "duration_minutes": inc.duration_minutes,
                "has_anomaly_spike": inc.has_anomaly_spike,
                "sample_messages": inc.sample_messages,
                "rca_hypotheses": (
                    {
                        "mode": rcas[inc.incident_id].mode,
                        "disclaimer": rcas[inc.incident_id].disclaimer,
                        "summary": rcas[inc.incident_id].summary,
                        "hypotheses": rcas[inc.incident_id].hypotheses,
                        "resolutions": rcas[inc.incident_id].resolutions,
                        "preventive_actions": rcas[inc.incident_id].preventive_actions,
                    }
                    if inc.incident_id in rcas
                    else None
                ),
            }
            for inc in detection.incidents
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def build_incidents_csv(detection: DetectionResult) -> str:
    """Export summarized incident table as CSV."""
    import pandas as pd

    if not detection.incidents:
        return "incident_id,title,severity,severity_score,category,count,affected_services,first_seen,last_seen,has_anomaly_spike\n"

    rows = [
        {
            "incident_id": inc.incident_id,
            "title": inc.title,
            "severity": inc.severity,
            "severity_score": inc.severity_score,
            "category": inc.category,
            "count": inc.count,
            "affected_services": "; ".join(inc.affected_services),
            "first_seen": str(inc.first_seen),
            "last_seen": str(inc.last_seen),
            "has_anomaly_spike": inc.has_anomaly_spike,
            "signature": inc.signature,
        }
        for inc in detection.incidents
    ]
    return pd.DataFrame(rows).to_csv(index=False)
