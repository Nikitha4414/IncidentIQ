"""Multi-format application log parser (LOG, TXT, CSV, JSON)."""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd

from incidentiq.sanitizer import RedactionReport, sanitize_text

VALID_LEVELS = {"FATAL", "CRITICAL", "ERROR", "WARN", "WARNING", "INFO", "DEBUG", "TRACE"}

_LEVEL_MAP = {
    "FATAL": "CRITICAL",
    "CRITICAL": "CRITICAL",
    "CRIT": "CRITICAL",
    "EMERGENCY": "CRITICAL",
    "ALERT": "CRITICAL",
    "ERROR": "ERROR",
    "ERR": "ERROR",
    "SEVERE": "ERROR",
    "WARN": "WARN",
    "WARNING": "WARN",
    "INFO": "INFO",
    "NOTICE": "INFO",
    "DEBUG": "DEBUG",
    "TRACE": "DEBUG",
}

# Common log patterns ordered from most structured to general
_PIPE_OR_BRACKET_RE = re.compile(
    r"^\s*"
    r"(?P<ts>\d{4}[-/]\d{2}[-/]\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s*(?:\||-|\s)\s*"
    r"[\[\(]?(?P<level>FATAL|CRITICAL|CRIT|ERROR|ERR|WARN(?:ING)?|INFO|DEBUG|TRACE)[\]\)]?"
    r"\s*(?:\||-|:|\s)\s*"
    r"(?:[\[\(]?(?P<service>[A-Za-z0-9_.-]{2,48})[\]\)]?\s*(?:\||-|:|\s)\s*)?"
    r"(?P<msg>.+?)\s*$",
    re.IGNORECASE,
)

_SYSLOG_RE = re.compile(
    r"^\s*(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>[A-Za-z0-9_.-]+)\s+"
    r"(?P<service>[A-Za-z0-9_.-]+?)(?:\[\d+\])?:\s*"
    r"(?:(?P<level>FATAL|CRITICAL|ERROR|WARN(?:ING)?|INFO|DEBUG)[:\s-]+)?(?P<msg>.+)$",
    re.IGNORECASE,
)

_KV_PAIR_RE = re.compile(r"""(\b[A-Za-z0-9_@.-]+)=("([^"\\]*(\\.[^"\\]*)*)"|'([^']*)'|([^\s]+))""")

_TIMESTAMP_KEYS = ("timestamp", "ts", "time", "@timestamp", "datetime", "date", "created_at", "logged_at")
_LEVEL_KEYS = ("level", "severity", "lvl", "log_level", "loglevel", "priority")
_SERVICE_KEYS = ("service", "service_name", "app", "component", "logger", "source", "microservice", "module")
_MESSAGE_KEYS = ("message", "msg", "error", "err", "event", "description", "detail", "log")


@dataclass
class ParseResult:
    """Normalized log DataFrame and parsing diagnostics."""

    df: pd.DataFrame
    source_format: str
    total_lines: int
    parsed_count: int
    redaction_report: RedactionReport
    warnings: List[str]


def normalize_level(raw_level: Optional[str], message: str = "") -> str:
    """Normalize log severity levels with message-based fallback inference."""
    if raw_level:
        cleaned = str(raw_level).strip().upper()
        if cleaned in _LEVEL_MAP:
            return _LEVEL_MAP[cleaned]

    upper_msg = message.upper()
    if any(tok in upper_msg for tok in ("OOMKILLED", "OUT OF MEMORY", "FATAL", "PANIC:", "SEGFAULT")):
        return "CRITICAL"
    if any(tok in upper_msg for tok in ("EXCEPTION", "ERROR", "FAILED", "TIMEOUT", "DEADLOCK", "502 ", "503 ", "504 ", "500 ")):
        return "ERROR"
    if any(tok in upper_msg for tok in ("WARN", "RETRY", "SLOW QUERY", "DEGRADED", "HIGH LATENCY")):
        return "WARN"
    return "INFO"


def _parse_timestamp(val: Any) -> Tuple[Optional[pd.Timestamp], bool]:
    if val is None or (isinstance(val, float) and pd.isna(val)):
        return None, False
    s = str(val).strip()
    if not s:
        return None, False

    # Epoch seconds / ms
    if re.fullmatch(r"\d{10}(?:\.\d+)?", s):
        return pd.to_datetime(float(s), unit="s", utc=True).tz_convert(None), True
    if re.fullmatch(r"\d{13}", s):
        return pd.to_datetime(int(s), unit="ms", utc=True).tz_convert(None), True

    # Replace comma decimal in Python/Java log timestamps e.g. 2026-12-12 10:15:32,456
    s_norm = re.sub(r"(\d{2}:\d{2}:\d{2}),(\d+)", r"\1.\2", s)

    # Syslog month day without year -> assume current year
    if re.match(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}$", s_norm):
        year = datetime.now(timezone.utc).year
        try:
            dt = datetime.strptime(f"{year} {s_norm}", "%Y %b %d %H:%M:%S")
            return pd.Timestamp(dt), True
        except ValueError:
            pass

    try:
        ts = pd.to_datetime(s_norm, utc=True, errors="raise")
        return ts.tz_convert(None), True
    except Exception:
        try:
            ts = pd.to_datetime(s_norm, errors="raise")
            if getattr(ts, "tzinfo", None) is not None:
                ts = ts.tz_convert(None)
            return ts, True
        except Exception:
            return None, False


def _pick_field(record: Dict[str, Any], candidates: Tuple[str, ...]) -> Optional[Any]:
    lower_map = {str(k).lower(): v for k, v in record.items()}
    for key in candidates:
        if key in lower_map and lower_map[key] not in (None, ""):
            return lower_map[key]
    return None


def _parse_kv_line(line: str) -> Optional[Dict[str, str]]:
    matches = list(_KV_PAIR_RE.finditer(line))
    if len(matches) < 2:
        return None
    result: Dict[str, str] = {}
    for m in matches:
        key = m.group(1)
        val = m.group(3) if m.group(3) is not None else (m.group(5) if m.group(5) is not None else m.group(6))
        result[key] = val or ""
    return result


def _extract_service_from_message(msg: str) -> Optional[str]:
    m = re.search(r"\b(?:service|svc|app|component)=([A-Za-z0-9_.-]+)", msg, re.IGNORECASE)
    if m:
        return m.group(1)
    m2 = re.match(r"^\[([A-Za-z0-9_.-]{2,40})\]\s+(.+)$", msg)
    if m2:
        return m2.group(1)
    return None


def _build_record(
    idx: int,
    raw_ts: Any,
    raw_level: Any,
    raw_service: Any,
    raw_message: Any,
    source_format: str,
    extra: Optional[Dict[str, Any]] = None,
    mask_ips: bool = False,
) -> Tuple[Dict[str, Any], RedactionReport]:
    msg_str = "" if raw_message is None else str(raw_message).strip()
    sanitized_msg, redaction = sanitize_text(msg_str, mask_ips=mask_ips)

    service = str(raw_service).strip() if raw_service not in (None, "") else ""
    if not service:
        service = _extract_service_from_message(sanitized_msg) or "core-platform"

    ts, valid_ts = _parse_timestamp(raw_ts)
    level = normalize_level(str(raw_level) if raw_level is not None else None, sanitized_msg)

    meta_str = ""
    if extra:
        clean_extra = {}
        for k, v in extra.items():
            if v is not None and str(v).strip() != "":
                val_s, r2 = sanitize_text(str(v), mask_ips=mask_ips)
                redaction.merge(r2)
                clean_extra[str(k)] = val_s
        if clean_extra:
            meta_str = json.dumps(clean_extra, ensure_ascii=False)

    return {
        "event_id": idx,
        "timestamp": ts,
        "has_valid_timestamp": valid_ts,
        "level": level,
        "service": service,
        "message": sanitized_msg,
        "redactions": redaction.total,
        "source_format": source_format,
        "metadata": meta_str,
    }, redaction


def _parse_text_lines(lines: List[str], fmt: str, mask_ips: bool) -> Tuple[List[Dict[str, Any]], RedactionReport, List[str]]:
    records: List[Dict[str, Any]] = []
    total_redaction = RedactionReport()
    warnings: List[str] = []

    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line:
            continue

        # Support JSON lines embedded in .log/.txt files
        if line.startswith("{") and line.endswith("}"):
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    rec, rep = _record_from_dict(idx, obj, fmt, mask_ips)
                    records.append(rec)
                    total_redaction.merge(rep)
                    continue
            except json.JSONDecodeError:
                pass

        m = _PIPE_OR_BRACKET_RE.match(line)
        if m:
            rec, rep = _build_record(
                idx,
                m.group("ts"),
                m.group("level"),
                m.group("service"),
                m.group("msg"),
                fmt,
                mask_ips=mask_ips,
            )
            records.append(rec)
            total_redaction.merge(rep)
            continue

        m_sys = _SYSLOG_RE.match(line)
        if m_sys:
            rec, rep = _build_record(
                idx,
                m_sys.group("ts"),
                m_sys.group("level"),
                m_sys.group("service"),
                m_sys.group("msg"),
                fmt,
                extra={"host": m_sys.group("host")},
                mask_ips=mask_ips,
            )
            records.append(rec)
            total_redaction.merge(rep)
            continue

        kv = _parse_kv_line(line)
        if kv:
            rec, rep = _record_from_dict(idx, kv, fmt, mask_ips, fallback_msg=line)
            records.append(rec)
            total_redaction.merge(rep)
            continue

        # Fallback: extract leading timestamp if present
        ts_match = re.match(
            r"^(?P<ts>\d{4}[-/]\d{2}[-/]\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<rest>.+)$",
            line,
        )
        if ts_match:
            rec, rep = _build_record(idx, ts_match.group("ts"), None, None, ts_match.group("rest"), fmt, mask_ips=mask_ips)
        else:
            # Append continuation stacktrace lines onto previous error if no timestamp
            if records and (line.startswith(("Traceback", "at ", "Caused by:", "File \"")) or raw_line.startswith((" ", "\t"))):
                san_cont, rep_cont = sanitize_text(line, mask_ips=mask_ips)
                total_redaction.merge(rep_cont)
                records[-1]["message"] = f"{records[-1]['message']} | {san_cont}"
                records[-1]["redactions"] += rep_cont.total
                continue
            rec, rep = _build_record(idx, None, None, None, line, fmt, mask_ips=mask_ips)

        records.append(rec)
        total_redaction.merge(rep)

    if records and not any(r["has_valid_timestamp"] for r in records):
        warnings.append("No parseable timestamps detected; synthesized sequential event timestamps for timeline analysis.")

    return records, total_redaction, warnings


def _record_from_dict(
    idx: int,
    obj: Dict[str, Any],
    fmt: str,
    mask_ips: bool,
    fallback_msg: Optional[str] = None,
) -> Tuple[Dict[str, Any], RedactionReport]:
    raw_ts = _pick_field(obj, _TIMESTAMP_KEYS)
    raw_lvl = _pick_field(obj, _LEVEL_KEYS)
    raw_svc = _pick_field(obj, _SERVICE_KEYS)
    raw_msg = _pick_field(obj, _MESSAGE_KEYS) or fallback_msg or json.dumps(obj, ensure_ascii=False)

    known_keys = set(_TIMESTAMP_KEYS + _LEVEL_KEYS + _SERVICE_KEYS + _MESSAGE_KEYS)
    extra = {k: v for k, v in obj.items() if str(k).lower() not in known_keys}
    return _build_record(idx, raw_ts, raw_lvl, raw_svc, raw_msg, fmt, extra=extra, mask_ips=mask_ips)


def parse_logs(content: str | bytes, filename: str = "logs.log", mask_ips: bool = False) -> ParseResult:
    """Parse uploaded log content in LOG, TXT, CSV, or JSON format into a clean DataFrame."""
    if isinstance(content, bytes):
        text = content.decode("utf-8", errors="replace")
    else:
        text = content

    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else "log"
    fmt = {"log": "LOG", "txt": "TXT", "csv": "CSV", "json": "JSON", "jsonl": "JSON", "ndjson": "JSON"}.get(ext, "LOG")

    records: List[Dict[str, Any]] = []
    total_redaction = RedactionReport()
    warnings: List[str] = []
    lines = text.splitlines()

    if fmt == "JSON":
        stripped = text.strip()
        if not stripped:
            warnings.append("Uploaded JSON file is empty.")
        else:
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    # Check common wrapper keys like {"logs": [...]} or {"events": [...]}
                    list_val = None
                    for key in ("logs", "events", "records", "items", "data"):
                        if isinstance(parsed.get(key), list):
                            list_val = parsed[key]
                            break
                    items = list_val if list_val is not None else [parsed]
                elif isinstance(parsed, list):
                    items = parsed
                else:
                    items = [{"message": str(parsed)}]

                for idx, item in enumerate(items, start=1):
                    if isinstance(item, dict):
                        rec, rep = _record_from_dict(idx, item, "JSON", mask_ips)
                    else:
                        rec, rep = _build_record(idx, None, None, None, str(item), "JSON", mask_ips=mask_ips)
                    records.append(rec)
                    total_redaction.merge(rep)
            except json.JSONDecodeError:
                # Try NDJSON line-by-line
                for idx, line in enumerate(lines, start=1):
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        obj = json.loads(s)
                        if isinstance(obj, dict):
                            rec, rep = _record_from_dict(idx, obj, "JSON", mask_ips)
                        else:
                            rec, rep = _build_record(idx, None, None, None, str(obj), "JSON", mask_ips=mask_ips)
                    except json.JSONDecodeError:
                        rec, rep = _build_record(idx, None, None, None, s, "JSON", mask_ips=mask_ips)
                        warnings.append(f"Line {idx} was not valid JSON and was parsed as raw text.")
                    records.append(rec)
                    total_redaction.merge(rep)

    elif fmt == "CSV":
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames:
            warnings.append("CSV file has no headers; falling back to line parser.")
            records, total_redaction, w2 = _parse_text_lines(lines, "CSV", mask_ips)
            warnings.extend(w2)
        else:
            for idx, row in enumerate(reader, start=1):
                rec, rep = _record_from_dict(idx, row, "CSV", mask_ips)
                records.append(rec)
                total_redaction.merge(rep)
    else:
        records, total_redaction, w2 = _parse_text_lines(lines, fmt, mask_ips)
        warnings.extend(w2)

    if not records:
        empty_df = pd.DataFrame(
            columns=["event_id", "timestamp", "has_valid_timestamp", "level", "service", "message", "redactions", "source_format", "metadata"]
        )
        return ParseResult(empty_df, fmt, len(lines), 0, total_redaction, warnings)

    df = pd.DataFrame(records)
    # Fill missing timestamps safely by interpolating or synthesizing monotonic sequence around median/now
    if df["has_valid_timestamp"].any():
        df["timestamp"] = pd.to_datetime(df["timestamp"])
        df["timestamp"] = df["timestamp"].ffill().bfill()
    else:
        base = pd.Timestamp.utcnow().tz_localize(None).floor("s") - pd.Timedelta(minutes=len(df))
        df["timestamp"] = [base + pd.Timedelta(seconds=i * 30) for i in range(len(df))]

    df = df.sort_values("timestamp").reset_index(drop=True)
    df["is_error"] = df["level"].isin(["CRITICAL", "ERROR"])
    return ParseResult(
        df=df,
        source_format=fmt,
        total_lines=len(lines),
        parsed_count=len(df),
        redaction_report=total_redaction,
        warnings=warnings,
    )
