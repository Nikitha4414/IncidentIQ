"""Root Cause Analysis (RCA) engine: deterministic offline analyzer + optional Gemini API enhancement."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Dict, List, Optional

from incidentiq.detector import DetectionResult, Incident
from incidentiq.sanitizer import sanitize_text


@dataclass
class IncidentRCA:
    """Structured Root Cause Analysis & remediation guidance for an incident."""

    incident_id: str
    mode: str  # "Deterministic Heuristic" or "Gemini AI + Heuristic"
    summary: str
    hypotheses: List[Dict[str, str]]  # [{"hypothesis": ..., "confidence": ..., "evidence": ...}]
    resolutions: List[str]
    preventive_actions: List[str]
    disclaimer: str


_OFFLINE_PLAYBOOKS = [
    {
        "match": ("pool exhausted", "hikari", "too many connections", "remaining connection slots"),
        "summary": "Database connection pool saturation caused cascading request queueing and timeouts across downstream callers.",
        "hypotheses": [
            {
                "hypothesis": "Unclosed or long-running database transactions exhausted the service connection pool.",
                "confidence": "High",
                "evidence": "Recurring pool exhaustion / max-connections errors concentrated during peak load.",
            },
            {
                "hypothesis": "Slow unindexed queries or lock contention held connections open beyond pool acquisition timeout.",
                "confidence": "Medium",
                "evidence": "Concurrent timeouts reported by services sharing the primary database.",
            },
        ],
        "resolutions": [
            "Inspect `pg_stat_activity` / active DB sessions to identify idle-in-transaction or long-running queries.",
            "Increase pooler limits cautiously (e.g., PgBouncer transaction pooling) and enforce `statement_timeout`.",
            "Verify every DB client code path properly releases connections inside `finally` / context managers.",
        ],
        "preventive": [
            "Add connection pool utilization alerts at 75% capacity.",
            "Set strict query execution timeouts and circuit-break slow DB dependencies.",
        ],
    },
    {
        "match": ("deadlock", "lock wait", "serialization failure"),
        "summary": "Concurrent transactions acquired row/table locks in conflicting orders, triggering database deadlocks and aborted writes.",
        "hypotheses": [
            {
                "hypothesis": "Competing batch updates and online checkout/order writes locked rows in inconsistent order.",
                "confidence": "High",
                "evidence": "Deadlock / lock-wait failures appearing repeatedly in transactional write services.",
            },
            {
                "hypothesis": "Missing composite indexes escalated row locks into broader range/table locks.",
                "confidence": "Medium",
                "evidence": "Lock wait timeouts coinciding with elevated write concurrency.",
            },
        ],
        "resolutions": [
            "Capture the database deadlock graph (`log_lock_waits`) to pinpoint conflicting SQL statements.",
            "Standardize lock acquisition ordering across concurrent update handlers and add bounded exponential retry on SQLSTATE 40P01.",
        ],
        "preventive": [
            "Keep transactions short and avoid external network/API calls while holding DB locks.",
            "Add load tests simulating concurrent write contention.",
        ],
    },
    {
        "match": ("oom", "out of memory", "outofmemory", "heap", "gc pause", "killed process"),
        "summary": "Service container or runtime exhausted allocated memory, causing severe GC stalls or kernel OOM termination.",
        "hypotheses": [
            {
                "hypothesis": "Unbounded in-memory caching, large payload buffering, or memory leak caused heap/RSS exhaustion.",
                "confidence": "High",
                "evidence": "Repeated OOMKilled / heap exhaustion / GC overhead messages.",
            },
            {
                "hypothesis": "Sudden traffic or batch-size spike exceeded container memory limits without backpressure.",
                "confidence": "Medium",
                "evidence": "Memory errors correlated with burst activity.",
            },
        ],
        "resolutions": [
            "Capture a heap dump / memory profile before restarting unhealthy pods to isolate retained object graphs.",
            "Apply bounded cache eviction policies (LRU/TTL) and stream large payloads instead of loading full sets into memory.",
            "Right-size container memory limits and JVM/worker heap flags (e.g., `-XX:MaxRAMPercentage`).",
        ],
        "preventive": [
            "Configure memory saturation warnings at 80% RSS/heap and automated horizontal pod autoscaling.",
            "Add soak testing to CI/CD to detect gradual heap growth.",
        ],
    },
    {
        "match": ("jwt", "unauthorized", "401", "403", "signature", "invalid token", "auth"),
        "summary": "Elevated authentication or token validation failures blocked legitimate traffic or indicated key-rotation/abuse issues.",
        "hypotheses": [
            {
                "hypothesis": "JWKS / signing key rotation mismatch or clock skew caused valid tokens to fail signature verification.",
                "confidence": "High",
                "evidence": "Clustered JWT / token verification errors in auth or edge services.",
            },
            {
                "hypothesis": "Automated credential stuffing or misconfigured client retry storm generated a 401/403 spike.",
                "confidence": "Medium",
                "evidence": "High-frequency authentication rejections from edge/auth endpoints.",
            },
        ],
        "resolutions": [
            "Verify identity provider JWKS cache refresh behavior and NTP clock synchronization across auth nodes.",
            "Check recent key rotation events and ensure dual-key grace periods are active.",
            "Enable WAF / IP-level rate limiting on login and token endpoints if abuse is observed.",
        ],
        "preventive": [
            "Automate zero-downtime key rotation tests with overlapping public keys.",
            "Alert separately on 401 spikes vs. token-signature parsing errors.",
        ],
    },
    {
        "match": ("502", "503", "504", "gateway", "upstream", "circuit breaker", "429", "rate limit"),
        "summary": "API gateway or upstream dependency failures triggered 5xx responses, circuit-breaker trips, or rate-limit throttling.",
        "hypotheses": [
            {
                "hypothesis": "Downstream microservice latency or unavailability caused gateway timeouts and open circuit breakers.",
                "confidence": "High",
                "evidence": "502/504 upstream errors or circuit-breaker open logs in gateway/proxy services.",
            },
            {
                "hypothesis": "Missing request hedging, tight timeouts, or burst traffic exceeded downstream API quotas (429).",
                "confidence": "Medium",
                "evidence": "Gateway errors aligned with error-rate spike windows.",
            },
        ],
        "resolutions": [
            "Check health and pod readiness of upstream targets referenced in gateway error logs.",
            "Verify retry budgets and jittered backoff so failing upstreams are not overwhelmed by retry storms.",
            "Inspect upstream API quota utilization and enable graceful degradation / cached fallback responses.",
        ],
        "preventive": [
            "Tune timeout hierarchy (client > gateway > service > DB) consistently.",
            "Implement adaptive concurrency limits and rate-limit awareness.",
        ],
    },
    {
        "match": ("redis", "cache", "kafka", "broker", "timeout", "connection refused"),
        "summary": "Transient or sustained connectivity failures to a shared backing store/broker disrupted dependent services.",
        "hypotheses": [
            {
                "hypothesis": "Network partition, DNS resolution failure, or overloaded backing store caused connection timeouts.",
                "confidence": "High",
                "evidence": "Connection timeout/refused errors targeting shared infrastructure.",
            },
            {
                "hypothesis": "Failover event or ephemeral port exhaustion interrupted persistent client connections.",
                "confidence": "Medium",
                "evidence": "Repeated connection drops across one or more services.",
            },
        ],
        "resolutions": [
            "Verify backing service health, replication failover status, and network security group / DNS rules.",
            "Enable connection keepalive, DNS caching refresh, and graceful fallback when non-critical cache fails.",
        ],
        "preventive": [
            "Ensure application degrades gracefully on cache misses without failing core requests.",
            "Monitor connection latency P99 and socket saturation.",
        ],
    },
]


def _generate_offline_incident_rca(incident: Incident) -> IncidentRCA:
    lower_sig = f"{incident.signature} {' '.join(incident.sample_messages)}".lower()
    matched = None
    for pb in _OFFLINE_PLAYBOOKS:
        if any(term in lower_sig for term in pb["match"]):
            matched = pb
            break

    if matched:
        return IncidentRCA(
            incident_id=incident.incident_id,
            mode="Deterministic Heuristic",
            summary=(
                f"{matched['summary']} Observed {incident.count} occurrence(s) across "
                f"{', '.join(incident.affected_services)}."
            ),
            hypotheses=matched["hypotheses"],
            resolutions=matched["resolutions"],
            preventive_actions=matched["preventive"],
            disclaimer="Hypothesis Notice: Root causes are inferred heuristics from log patterns and must be validated by on-call engineers.",
        )

    return IncidentRCA(
        incident_id=incident.incident_id,
        mode="Deterministic Heuristic",
        summary=(
            f"Recurring {incident.category} failure detected {incident.count} time(s) in "
            f"{', '.join(incident.affected_services)} ({incident.severity} severity)."
        ),
        hypotheses=[
            {
                "hypothesis": f"Recent deployment, configuration change, or resource contention in {incident.primary_service} triggered recurring {incident.category.lower()} exceptions.",
                "confidence": "Medium",
                "evidence": f"Pattern `{incident.signature[:90]}` recurred {incident.count} time(s).",
            },
            {
                "hypothesis": "Downstream dependency degradation or malformed input payload triggered unhandled error paths.",
                "confidence": "Low",
                "evidence": "Correlated error timestamps within the incident window.",
            },
        ],
        resolutions=[
            f"Inspect recent commits, feature flags, and config changes for `{incident.primary_service}` around {incident.first_seen}.",
            "Correlate trace IDs from sample sanitized logs with upstream/downstream service metrics.",
            "Add defensive error handling and rollback recent changes if error rate remains elevated.",
        ],
        preventive_actions=[
            "Add synthetic monitoring and alert thresholds for this error signature.",
            "Include regression test coverage for the observed failure condition.",
        ],
        disclaimer="Hypothesis Notice: Root causes are inferred heuristics from log patterns and must be validated by on-call engineers.",
    )


def _call_gemini_for_incident(
    incident: Incident,
    api_key: str,
    model_name: str = "gemini-2.5-flash",
) -> Optional[IncidentRCA]:
    """Call Google Gemini API using ONLY sanitized incident metadata and redacted log samples."""
    try:
        from google import genai
        from google.genai import types
    except ImportError:
        return None

    sanitized_samples = [sanitize_text(s, mask_ips=True)[0] for s in incident.sample_messages[:4]]
    sanitized_sig = sanitize_text(incident.signature, mask_ips=True)[0]

    prompt = (
        "You are a senior SRE / DevOps incident commander. Analyze this sanitized production incident and respond strictly in JSON.\n"
        "IMPORTANT: Do NOT state root causes as absolute facts — frame every root cause strictly as a testable hypothesis.\n\n"
        f"Incident ID: {incident.incident_id}\n"
        f"Severity: {incident.severity} (Score {incident.severity_score}/100)\n"
        f"Category: {incident.category}\n"
        f"Affected Services: {', '.join(incident.affected_services)}\n"
        f"Occurrences: {incident.count} (Critical: {incident.critical_count}, Error: {incident.error_count})\n"
        f"Time Window: {incident.first_seen} to {incident.last_seen}\n"
        f"Anomaly Spike Detected: {incident.has_anomaly_spike}\n"
        f"Normalized Signature: {sanitized_sig}\n"
        f"Redacted Sample Logs:\n" + "\n".join(f"- {s}" for s in sanitized_samples) + "\n\n"
        "Return JSON with this exact schema:\n"
        "{\n"
        '  "summary": "2-sentence operational summary",\n'
        '  "hypotheses": [{"hypothesis": "...", "confidence": "High|Medium|Low", "evidence": "..."}],\n'
        '  "resolutions": ["actionable step 1", "actionable step 2", "actionable step 3"],\n'
        '  "preventive_actions": ["long-term safeguard 1", "long-term safeguard 2"]\n'
        "}"
    )

    try:
        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(
            model=model_name,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                temperature=0.2,
            ),
        )
        data = json.loads(response.text)
        hypotheses = data.get("hypotheses") or []
        clean_hyps = [
            {
                "hypothesis": str(h.get("hypothesis", "Unverified root cause hypothesis")),
                "confidence": str(h.get("confidence", "Medium")),
                "evidence": str(h.get("evidence", "Observed in sanitized log samples.")),
            }
            for h in hypotheses[:4]
            if isinstance(h, dict)
        ]
        if not clean_hyps:
            return None

        return IncidentRCA(
            incident_id=incident.incident_id,
            mode="Gemini AI + Heuristic",
            summary=str(data.get("summary", "")),
            hypotheses=clean_hyps,
            resolutions=[str(x) for x in (data.get("resolutions") or [])[:5]],
            preventive_actions=[str(x) for x in (data.get("preventive_actions") or [])[:4]],
            disclaimer="AI Hypothesis Notice: Generated via Gemini API from sanitized/redacted logs. Validate all hypotheses against live telemetry before taking destructive actions.",
        )
    except Exception:
        return None


def generate_incident_rca(
    incident: Incident,
    gemini_api_key: Optional[str] = None,
    use_gemini: bool = False,
) -> IncidentRCA:
    """Generate RCA for a single incident (offline heuristic by default, Gemini optional)."""
    key = (gemini_api_key or os.environ.get("GEMINI_API_KEY", "")).strip()
    if use_gemini and key:
        ai_res = _call_gemini_for_incident(incident, key)
        if ai_res is not None:
            return ai_res
    return _generate_offline_incident_rca(incident)


def generate_executive_summary(
    detection: DetectionResult,
    rcas: Dict[str, IncidentRCA],
    gemini_api_key: Optional[str] = None,
    use_gemini: bool = False,
) -> Dict[str, object]:
    """Generate an executive platform-wide incident summary (works offline and optionally with Gemini)."""
    kpis = detection.kpis
    incidents = detection.incidents
    spikes = detection.spikes

    if not incidents:
        return {
            "mode": "Deterministic Heuristic",
            "headline": "No recurring error incidents detected in the analyzed log window.",
            "narrative": (
                f"Analyzed {kpis['total_events']} log events across {len(detection.service_health_df)} service(s). "
                "System error rate remained within normal operational bounds with no recurring incident clusters."
            ),
            "priority_actions": ["Continue routine monitoring and log retention."],
        }

    top_inc = incidents[0]
    crit_count = sum(1 for i in incidents if i.severity == "Critical")
    high_count = sum(1 for i in incidents if i.severity == "High")
    affected = sorted({svc for i in incidents for svc in i.affected_services})

    offline_narrative = (
        f"Detected {len(incidents)} distinct incident(s) ({crit_count} Critical, {high_count} High) across "
        f"{len(affected)} service(s) from {kpis['total_events']} log events (overall error rate: {kpis['error_rate_pct']}%). "
        f"Statistical anomaly detection flagged {len(spikes)} unusual error-rate spike window(s). "
        f"Highest-priority incident is {top_inc.incident_id} ({top_inc.title}) impacting {', '.join(top_inc.affected_services)} "
        f"with {top_inc.count} occurrences."
    )

    priority_actions = []
    for inc in incidents[:3]:
        rca = rcas.get(inc.incident_id)
        first_step = rca.resolutions[0] if rca and rca.resolutions else f"Triage {inc.primary_service}"
        priority_actions.append(f"[{inc.incident_id} | {inc.severity}] {first_step}")

    key = (gemini_api_key or os.environ.get("GEMINI_API_KEY", "")).strip()
    if use_gemini and key:
        try:
            from google import genai
            from google.genai import types

            digest = [
                {
                    "id": inc.incident_id,
                    "severity": inc.severity,
                    "category": inc.category,
                    "services": inc.affected_services,
                    "count": inc.count,
                    "spike": inc.has_anomaly_spike,
                    "signature": sanitize_text(inc.signature, mask_ips=True)[0],
                }
                for inc in incidents[:8]
            ]
            prompt = (
                "Summarize this DevOps incident triage run for an engineering incident commander in JSON.\n"
                "Label any root-cause statements as hypotheses. Keep strictly operational (no financial/cost claims).\n"
                f"KPIs: {json.dumps(kpis)}\n"
                f"Incidents: {json.dumps(digest)}\n"
                'Return JSON: {"headline": "...", "narrative": "3-4 concise sentences", "priority_actions": ["..."]}'
            )
            client = genai.Client(api_key=key)
            resp = client.models.generate_content(
                model="gemini-2.5-flash",
                contents=prompt,
                config=types.GenerateContentConfig(response_mime_type="application/json", temperature=0.2),
            )
            parsed = json.loads(resp.text)
            if parsed.get("narrative"):
                return {
                    "mode": "Gemini AI + Heuristic",
                    "headline": str(parsed.get("headline", f"{len(incidents)} Operational Incidents Detected")),
                    "narrative": str(parsed["narrative"]),
                    "priority_actions": [str(a) for a in (parsed.get("priority_actions") or priority_actions)[:4]],
                }
        except Exception:
            pass

    return {
        "mode": "Deterministic Heuristic",
        "headline": f"{len(incidents)} Active Incident(s) | Top Priority: {top_inc.incident_id} ({top_inc.severity})",
        "narrative": offline_narrative,
        "priority_actions": priority_actions,
    }
