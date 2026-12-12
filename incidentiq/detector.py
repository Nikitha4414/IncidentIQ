"""Log normalization, incident grouping, severity classification, and anomaly spike detection."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd


_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b|\b[0-9a-fA-F]{16,}\b")
_IP_PORT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b")
_NOISY_KV_RE = re.compile(
    r"\b(request_?id|req_?id|trace_?id|span_?id|correlation_?id|session_?id|pod|container|pid|tid|conn_?id|tx_?id|user_?id|order_?id)"
    r"(=|:)\s*[^\s,;\]\)]+",
    re.IGNORECASE,
)
_DURATION_RE = re.compile(r"\b\d+(?:\.\d+)?\s*(?:ms|us|ns|s|sec|secs|seconds|m|min)\b", re.IGNORECASE)
_PERCENT_RE = re.compile(r"\b\d+(?:\.\d+)?%")
_MEMORY_RE = re.compile(r"\b\d+(?:\.\d+)?\s*(?:KB|MB|GB|TB|MiB|GiB|bytes)\b", re.IGNORECASE)
_NUM_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
_WHITESPACE_RE = re.compile(r"\s+")

SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}


@dataclass
class AnomalySpike:
    """Represents a statistically anomalous spike in error rate."""

    timestamp: pd.Timestamp
    error_count: int
    baseline: float
    z_score: float
    top_service: str
    top_incident_id: str
    reason: str


@dataclass
class Incident:
    """Grouped recurring error pattern forming an operational incident."""

    incident_id: str
    title: str
    category: str
    signature: str
    severity: str
    severity_score: int
    severity_rationale: List[str]
    count: int
    critical_count: int
    error_count: int
    warn_count: int
    affected_services: List[str]
    primary_service: str
    first_seen: pd.Timestamp
    last_seen: pd.Timestamp
    duration_minutes: float
    has_anomaly_spike: bool = False
    spike_count: int = 0
    spike_timestamps: List[pd.Timestamp] = field(default_factory=list)
    sample_messages: List[str] = field(default_factory=list)
    event_indices: List[int] = field(default_factory=list)


@dataclass
class DetectionResult:
    """Complete output of incident detection and anomaly analysis."""

    df: pd.DataFrame
    incidents: List[Incident]
    timeseries_df: pd.DataFrame
    spikes: List[AnomalySpike]
    service_health_df: pd.DataFrame
    bucket_label: str
    kpis: Dict[str, object]


def normalize_error_signature(message: str) -> str:
    """Reduce a concrete log message to a canonical error template signature."""
    sig = message.strip()
    sig = _ISO_TS_RE.sub("<TS>", sig)
    sig = _UUID_RE.sub("<UUID>", sig)
    sig = _IP_PORT_RE.sub("<IP>", sig)
    sig = _NOISY_KV_RE.sub(r"\1\2<ID>", sig)
    sig = _HEX_RE.sub("<HEX>", sig)
    sig = _DURATION_RE.sub("<DURATION>", sig)
    sig = _MEMORY_RE.sub("<SIZE>", sig)
    sig = _PERCENT_RE.sub("<PCT>", sig)
    sig = _NUM_RE.sub("<NUM>", sig)
    sig = _WHITESPACE_RE.sub(" ", sig)
    return sig[:220]


def infer_category(signature: str, service: str = "") -> str:
    """Classify incident into a practical DevOps failure domain."""
    text = f"{signature} {service}".lower()
    if any(k in text for k in ("postgres", "mysql", "sql", "deadlock", "connection pool", "pg_", "db_", "database", "replication", "lock wait", "hikari")):
        return "Database"
    if any(k in text for k in ("oom", "outofmemory", "out of memory", "heap", "gc pause", "memory", "killed process", "rss", "malloc")):
        return "Memory & Compute"
    if any(k in text for k in ("jwt", "auth", "token", "unauthorized", "401", "403", "forbidden", "credential", "signature invalid", "login", "oauth", "rbac")):
        return "Authentication & Security"
    if any(k in text for k in ("502", "503", "504", "429", "gateway", "upstream", "circuit breaker", "rate limit", "http", "endpoint", "api", "grpc", "timeout")):
        return "API & Gateway"
    if any(k in text for k in ("redis", "kafka", "queue", "broker", "cache", "dns", "socket", "tls", "ssl", "disk")):
        return "Infrastructure & Messaging"
    return "Application Runtime"


def build_incident_title(signature: str, category: str) -> str:
    """Generate a concise human-readable title from a normalized error signature."""
    cleaned = re.sub(r"\b[A-Za-z0-9_.-]+=<[A-Z_]+>", "", signature)
    cleaned = re.sub(r"<[A-Z_]+>", "", cleaned)
    cleaned = re.sub(r"[\[\]{}|()]+", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" :-.,;")
    if len(cleaned) > 72:
        cleaned = cleaned[:69].rsplit(" ", 1)[0] + "..."
    if not cleaned:
        return f"{category} Recurring Failure"
    return cleaned


def _choose_bucket_freq(df: pd.DataFrame) -> Tuple[str, str]:
    if df.empty or len(df) < 2:
        return "5min", "5 minutes"
    span = df["timestamp"].max() - df["timestamp"].min()
    total_mins = max(span.total_seconds() / 60.0, 1.0)
    if total_mins <= 30:
        return "1min", "1 minute"
    if total_mins <= 180:
        return "5min", "5 minutes"
    if total_mins <= 720:
        return "15min", "15 minutes"
    if total_mins <= 2880:
        return "30min", "30 minutes"
    return "1h", "1 hour"


def _signature_similarity(a: str, b: str) -> float:
    if a == b:
        return 1.0
    tokens_a = set(a.lower().split())
    tokens_b = set(b.lower().split())
    if not tokens_a or not tokens_b:
        return 0.0
    jaccard = len(tokens_a & tokens_b) / len(tokens_a | tokens_b)
    if jaccard < 0.55:
        return jaccard
    return SequenceMatcher(None, a.lower(), b.lower()).ratio()


def classify_severity(
    signature: str,
    category: str,
    count: int,
    critical_count: int,
    affected_services: List[str],
    has_spike: bool,
) -> Tuple[str, int, List[str]]:
    """Compute severity level, score (0-100), and transparent rationale."""
    score = 0
    rationale: List[str] = []
    lower_sig = signature.lower()

    if critical_count > 0:
        score += 36
        rationale.append(f"Contains {critical_count} CRITICAL/FATAL event(s) (+36)")
    else:
        score += 18
        rationale.append("Triggered by ERROR-level events (+18)")

    high_impact_terms = (
        "oomkilled", "out of memory", "outofmemory", "deadlock", "pool exhausted",
        "connection refused", "circuit breaker", "502", "503", "504", "panic",
        "jwt", "signature", "replication", "corrupt", "crashloop",
    )
    med_impact_terms = ("timeout", "429", "401", "403", "retry", "slow", "gc pause", "heap")

    if any(t in lower_sig for t in high_impact_terms):
        score += 24
        rationale.append(f"High-impact {category} failure signature (+24)")
    elif any(t in lower_sig for t in med_impact_terms):
        score += 14
        rationale.append(f"Degraded performance / failure pattern in {category} (+14)")

    freq_pts = min(22, int(round(math.log1p(count) * 5.8)))
    score += freq_pts
    rationale.append(f"Recurrence volume: {count} matching event(s) (+{freq_pts})")

    svc_pts = min(14, len(affected_services) * 5)
    score += svc_pts
    if len(affected_services) > 1:
        rationale.append(f"Cross-service blast radius across {len(affected_services)} services (+{svc_pts})")
    else:
        rationale.append(f"Scoped to {affected_services[0]} (+{svc_pts})")

    if has_spike:
        score += 12
        rationale.append("Coincides with statistical error-rate anomaly spike (+12)")

    score = max(1, min(100, score))
    if score >= 75:
        level = "Critical"
    elif score >= 52:
        level = "High"
    elif score >= 30:
        level = "Medium"
    else:
        level = "Low"

    return level, score, rationale


def detect_error_spikes(df: pd.DataFrame) -> Tuple[pd.DataFrame, List[AnomalySpike], str]:
    """Detect statistically unusual error spikes using MAD Modified Z-score + rolling baseline."""
    freq, bucket_label = _choose_bucket_freq(df)
    if df.empty:
        empty_ts = pd.DataFrame(
            columns=["bucket", "total_events", "error_events", "warn_events", "baseline", "z_score", "is_spike", "spike_reason"]
        )
        return empty_ts, [], bucket_label

    work = df.copy()
    work["bucket"] = work["timestamp"].dt.floor(freq)
    min_b, max_b = work["bucket"].min(), work["bucket"].max()
    full_index = pd.date_range(min_b, max_b, freq=freq)

    total_counts = work.groupby("bucket").size().reindex(full_index, fill_value=0)
    error_counts = (
        work[work["level"].isin(["CRITICAL", "ERROR"])]
        .groupby("bucket")
        .size()
        .reindex(full_index, fill_value=0)
    )
    warn_counts = (
        work[work["level"] == "WARN"]
        .groupby("bucket")
        .size()
        .reindex(full_index, fill_value=0)
    )

    err_arr = error_counts.to_numpy(dtype=float)
    median = float(np.median(err_arr))
    abs_dev = np.abs(err_arr - median)
    mad = float(np.median(abs_dev))

    # Compute a spike-resistant quiet baseline from the lower 75% of buckets
    # so multiple severe outage spikes do not mask each other.
    q75 = float(np.percentile(err_arr, 75))
    quiet_arr = err_arr[err_arr <= max(q75, median + 1.0)]
    quiet_mean = float(np.mean(quiet_arr)) if len(quiet_arr) > 0 else median
    quiet_std = float(np.std(quiet_arr)) if len(quiet_arr) > 0 else 0.0

    # Trailing rolling median for chart visualization
    rolling_med = error_counts.rolling(window=5, min_periods=1, center=True).median()

    z_scores: List[float] = []
    is_spike: List[bool] = []
    reasons: List[str] = []

    scale = mad if mad > 0 else max(1.0, quiet_std)
    baseline_ref = max(median, quiet_mean, 0.5)

    for val in err_arr:
        z = max(0.0, float(0.6745 * (val - median) / scale))
        flagged = bool(val >= 3 and z >= 2.8 and val > baseline_ref * 1.75)

        if flagged:
            reason = f"{int(val)} errors vs {baseline_ref:.1f} quiet baseline (Modified Z={z:.2f})"
        else:
            reason = ""
        z_scores.append(round(z, 2))
        is_spike.append(flagged)
        reasons.append(reason)

    ts_df = pd.DataFrame(
        {
            "bucket": full_index,
            "total_events": total_counts.to_numpy(dtype=int),
            "error_events": error_counts.to_numpy(dtype=int),
            "warn_events": warn_counts.to_numpy(dtype=int),
            "baseline": [round(max(baseline_ref, min(float(b), baseline_ref * 1.5)), 2) for b in rolling_med.to_numpy(dtype=float)],
            "z_score": z_scores,
            "is_spike": is_spike,
            "spike_reason": reasons,
        }
    )

    spikes: List[AnomalySpike] = []
    for _, row in ts_df[ts_df["is_spike"]].iterrows():
        b_ts = row["bucket"]
        bucket_errs = work[(work["bucket"] == b_ts) & (work["level"].isin(["CRITICAL", "ERROR"]))]
        top_svc = str(bucket_errs["service"].mode().iloc[0]) if not bucket_errs.empty else "unknown"
        top_inc = (
            str(bucket_errs["incident_id"].mode().iloc[0])
            if ("incident_id" in bucket_errs.columns and not bucket_errs["incident_id"].dropna().empty)
            else "N/A"
        )
        spikes.append(
            AnomalySpike(
                timestamp=b_ts,
                error_count=int(row["error_events"]),
                baseline=float(row["baseline"]),
                z_score=float(row["z_score"]),
                top_service=top_svc,
                top_incident_id=top_inc,
                reason=str(row["spike_reason"]),
            )
        )

    return ts_df, spikes, bucket_label


def analyze_logs(df: pd.DataFrame) -> DetectionResult:
    """Run full incident grouping, spike detection, severity classification, and KPI computation."""
    if df.empty:
        empty_ts = pd.DataFrame(
            columns=["bucket", "total_events", "error_events", "warn_events", "baseline", "z_score", "is_spike", "spike_reason"]
        )
        empty_svc = pd.DataFrame(
            columns=["service", "total_events", "error_events", "warn_events", "error_rate_pct", "incident_count", "max_severity", "health_status"]
        )
        return DetectionResult(
            df=df.copy(),
            incidents=[],
            timeseries_df=empty_ts,
            spikes=[],
            service_health_df=empty_svc,
            bucket_label="5 minutes",
            kpis={
                "total_events": 0,
                "error_events": 0,
                "error_rate_pct": 0.0,
                "active_incidents": 0,
                "critical_high_incidents": 0,
                "anomaly_spikes": 0,
                "affected_services": 0,
                "redactions_total": 0,
            },
        )

    work = df.copy()
    work["signature"] = work["message"].apply(normalize_error_signature)
    work["incident_id"] = pd.NA

    # Candidate events for incident grouping: CRITICAL & ERROR (fallback to WARN if no errors at all)
    err_mask = work["level"].isin(["CRITICAL", "ERROR"])
    if not err_mask.any():
        err_mask = work["level"] == "WARN"

    err_df = work[err_mask]

    # Cluster normalized signatures (exact match first, then fuzzy merge for near-identical templates)
    sig_groups: List[Dict[str, object]] = []
    for sig, grp in err_df.groupby("signature", sort=False):
        cat = infer_category(str(sig), str(grp["service"].mode().iloc[0]))
        matched_cluster = None
        for cluster in sig_groups:
            if cluster["category"] == cat and _signature_similarity(str(cluster["signature"]), str(sig)) >= 0.84:
                matched_cluster = cluster
                break
        if matched_cluster is None:
            sig_groups.append(
                {
                    "signature": str(sig),
                    "category": cat,
                    "indices": list(grp.index),
                }
            )
        else:
            matched_cluster["indices"].extend(list(grp.index))

    # First run preliminary spike detection to know which buckets are anomalous
    freq, _ = _choose_bucket_freq(work)
    work["_bucket"] = work["timestamp"].dt.floor(freq)
    prelim_ts, _, _ = detect_error_spikes(work)
    spike_bucket_set = set(prelim_ts.loc[prelim_ts["is_spike"], "bucket"].tolist())

    # Build Incident objects
    raw_incidents: List[Incident] = []
    for cluster in sig_groups:
        idxs = cluster["indices"]
        sub = work.loc[idxs]
        crit_cnt = int((sub["level"] == "CRITICAL").sum())
        err_cnt = int((sub["level"] == "ERROR").sum())
        warn_cnt = int((sub["level"] == "WARN").sum())
        total_cnt = len(sub)

        # Keep recurring errors (count >= 2) OR single CRITICAL/high-impact failures
        sig_str = str(cluster["signature"])
        cat_str = str(cluster["category"])
        if total_cnt < 2 and crit_cnt == 0 and not any(
            k in sig_str.lower() for k in ("oom", "deadlock", "panic", "pool exhausted", "502", "504")
        ):
            continue

        svcs = sub["service"].value_counts().index.tolist()
        primary_svc = svcs[0] if svcs else "core-platform"
        first_ts = sub["timestamp"].min()
        last_ts = sub["timestamp"].max()
        dur_mins = round(max(0.0, (last_ts - first_ts).total_seconds() / 60.0), 1)

        inc_spikes = sorted(set(sub["_bucket"]).intersection(spike_bucket_set))
        sev_label, sev_score, rationale = classify_severity(
            sig_str, cat_str, total_cnt, crit_cnt, svcs, has_spike=len(inc_spikes) > 0
        )

        samples = []
        for m in sub["message"].tolist():
            if m not in samples:
                samples.append(m)
            if len(samples) >= 5:
                break

        raw_incidents.append(
            Incident(
                incident_id="",  # assigned after sorting
                title=build_incident_title(sig_str, cat_str),
                category=cat_str,
                signature=sig_str,
                severity=sev_label,
                severity_score=sev_score,
                severity_rationale=rationale,
                count=total_cnt,
                critical_count=crit_cnt,
                error_count=err_cnt,
                warn_count=warn_cnt,
                affected_services=svcs,
                primary_service=primary_svc,
                first_seen=first_ts,
                last_seen=last_ts,
                duration_minutes=dur_mins,
                has_anomaly_spike=len(inc_spikes) > 0,
                spike_count=len(inc_spikes),
                spike_timestamps=inc_spikes,
                sample_messages=samples,
                event_indices=list(idxs),
            )
        )

    # Sort incidents by severity score desc, then count desc
    raw_incidents.sort(key=lambda inc: (inc.severity_score, inc.count), reverse=True)
    for idx, inc in enumerate(raw_incidents, start=1):
        inc.incident_id = f"INC-{idx:03d}"
        work.loc[inc.event_indices, "incident_id"] = inc.incident_id

    # Re-run spike detection with incident_id populated on work df
    ts_df, spikes, bucket_label = detect_error_spikes(work)
    work = work.drop(columns=["_bucket"], errors="ignore")

    # Compute per-service health breakdown
    svc_rows = []
    for svc, grp in work.groupby("service"):
        tot = len(grp)
        errs = int(grp["level"].isin(["CRITICAL", "ERROR"]).sum())
        warns = int((grp["level"] == "WARN").sum())
        err_rate = round((errs / tot) * 100.0, 1) if tot else 0.0
        svc_incs = [inc for inc in raw_incidents if svc in inc.affected_services]
        max_sev = (
            max((inc.severity for inc in svc_incs), key=lambda s: SEVERITY_ORDER.get(s, 0))
            if svc_incs
            else "None"
        )
        if max_sev == "Critical" or err_rate >= 25.0:
            health = "Critical"
        elif max_sev in ("High", "Medium") or err_rate >= 8.0 or errs >= 3:
            health = "Degraded"
        else:
            health = "Healthy"

        svc_rows.append(
            {
                "service": svc,
                "total_events": tot,
                "error_events": errs,
                "warn_events": warns,
                "error_rate_pct": err_rate,
                "incident_count": len(svc_incs),
                "max_severity": max_sev,
                "health_status": health,
            }
        )

    service_health_df = pd.DataFrame(svc_rows).sort_values(
        by=["error_events", "error_rate_pct"], ascending=[False, False]
    ).reset_index(drop=True)

    total_events = len(work)
    total_errors = int(work["level"].isin(["CRITICAL", "ERROR"]).sum())
    crit_high = sum(1 for inc in raw_incidents if inc.severity in ("Critical", "High"))
    affected_svcs = len({svc for inc in raw_incidents for svc in inc.affected_services})
    redactions_total = int(work["redactions"].sum()) if "redactions" in work.columns else 0

    kpis = {
        "total_events": total_events,
        "error_events": total_errors,
        "error_rate_pct": round((total_errors / total_events) * 100.0, 1) if total_events else 0.0,
        "active_incidents": len(raw_incidents),
        "critical_high_incidents": crit_high,
        "anomaly_spikes": len(spikes),
        "affected_services": affected_svcs,
        "redactions_total": redactions_total,
    }

    return DetectionResult(
        df=work,
        incidents=raw_incidents,
        timeseries_df=ts_df,
        spikes=spikes,
        service_health_df=service_health_df,
        bucket_label=bucket_label,
        kpis=kpis,
    )
