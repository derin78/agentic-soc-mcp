"""SQLite Threat Intelligence cache, SOC triage audit ledger, and Markdown report exporter."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = Path(os.getenv("SOC_AUDIT_DB_PATH") or (PROJECT_ROOT / "data" / "soc_audit.db"))
DEFAULT_REPORTS_DIR = PROJECT_ROOT / "reports"


def resolve_db_path(db_path: str | Path | None = None) -> Path:
    """Resolve the SQLite DB path, honoring SOC_AUDIT_DB_PATH when no explicit path is provided."""
    if db_path is not None:
        return Path(db_path)
    env_path = os.getenv("SOC_AUDIT_DB_PATH", "").strip()
    return Path(env_path) if env_path else DEFAULT_DB_PATH

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS ti_cache (
    indicator_type TEXT NOT NULL,
    indicator TEXT NOT NULL,
    response_json TEXT NOT NULL,
    source TEXT NOT NULL,
    cached_at TEXT NOT NULL,
    PRIMARY KEY (indicator_type, indicator)
);

CREATE TABLE IF NOT EXISTS triage_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    verdict TEXT NOT NULL,
    confidence INTEGER NOT NULL,
    mitre_techniques TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    hitl_decision TEXT NOT NULL,
    isolation_executed INTEGER NOT NULL,
    rationale TEXT NOT NULL
);
"""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso_utc(raw: str) -> datetime:
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_indicator(indicator_type: str, indicator: str) -> str:
    cleaned = indicator.strip()
    if indicator_type.strip().lower() in {"hash", "file_hash", "md5", "sha256"}:
        return cleaned.lower()
    return cleaned


def _parse_mitre_list(raw: str) -> list[str]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [str(item) for item in parsed]
    except (json.JSONDecodeError, TypeError):
        pass
    return [part.strip() for part in raw.split(",") if part.strip()]


class AuditDB:
    """SQLite-backed TI cache and SOC triage audit store."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = resolve_db_path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def get_cached_ti(
        self,
        indicator_type: str,
        indicator: str,
        ttl_hours: float = 24,
    ) -> dict[str, Any] | None:
        """Return cached TI JSON payload if present and within TTL, else None."""
        if ttl_hours <= 0:
            return None
        norm_type = indicator_type.strip().lower()
        norm_ind = _normalize_indicator(norm_type, indicator)

        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT response_json, source, cached_at
                FROM ti_cache
                WHERE indicator_type = ? AND indicator = ?
                """,
                (norm_type, norm_ind),
            ).fetchone()

        if row is None:
            return None

        try:
            cached_dt = _parse_iso_utc(row["cached_at"])
        except ValueError:
            return None

        if _utc_now() - cached_dt > timedelta(hours=ttl_hours):
            return None

        try:
            payload = json.loads(row["response_json"])
        except (json.JSONDecodeError, TypeError):
            return None

        if isinstance(payload, dict):
            payload.setdefault("source", row["source"])
            return payload
        return None

    def set_cached_ti(
        self,
        indicator_type: str,
        indicator: str,
        response: dict[str, Any] | str,
        source: str,
        cached_at: str | None = None,
    ) -> None:
        """Upsert a TI lookup result into the SQLite cache."""
        norm_type = indicator_type.strip().lower()
        norm_ind = _normalize_indicator(norm_type, indicator)
        response_json = (
            response
            if isinstance(response, str)
            else json.dumps(response, separators=(",", ":"))
        )
        ts = cached_at or _utc_now().isoformat()

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO ti_cache (indicator_type, indicator, response_json, source, cached_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(indicator_type, indicator) DO UPDATE SET
                    response_json = excluded.response_json,
                    source = excluded.source,
                    cached_at = excluded.cached_at
                """,
                (norm_type, norm_ind, response_json, source, ts),
            )

    def log_triage_result(
        self,
        alert_id: str,
        hostname: str,
        verdict: str,
        confidence: int,
        mitre_techniques: list[str] | str,
        recommended_action: str,
        hitl_decision: str,
        isolation_executed: bool | int,
        rationale: str,
        timestamp_utc: str | None = None,
    ) -> dict[str, Any]:
        """Insert a completed alert triage record and return the stored audit dict."""
        ts = timestamp_utc or _utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")
        if isinstance(mitre_techniques, str):
            techniques_list = _parse_mitre_list(mitre_techniques)
        else:
            techniques_list = [str(t) for t in (mitre_techniques or [])]
        techniques_json = json.dumps(techniques_list, separators=(",", ":"))
        isolated_int = 1 if bool(isolation_executed) else 0

        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO triage_audit (
                    timestamp_utc,
                    alert_id,
                    hostname,
                    verdict,
                    confidence,
                    mitre_techniques,
                    recommended_action,
                    hitl_decision,
                    isolation_executed,
                    rationale
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    str(alert_id),
                    str(hostname),
                    str(verdict),
                    int(confidence),
                    techniques_json,
                    str(recommended_action),
                    str(hitl_decision),
                    isolated_int,
                    str(rationale),
                ),
            )
            row_id = int(cursor.lastrowid or 0)

        return {
            "id": row_id,
            "timestamp_utc": ts,
            "alert_id": str(alert_id),
            "hostname": str(hostname),
            "verdict": str(verdict),
            "confidence": int(confidence),
            "mitre_techniques": techniques_list,
            "recommended_action": str(recommended_action),
            "hitl_decision": str(hitl_decision),
            "isolation_executed": bool(isolated_int),
            "rationale": str(rationale),
        }

    def get_recent_audits(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return the most recent triage audit records ordered newest-first."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, timestamp_utc, alert_id, hostname, verdict, confidence,
                       mitre_techniques, recommended_action, hitl_decision,
                       isolation_executed, rationale
                FROM triage_audit
                ORDER BY id DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            results.append(
                {
                    "id": row["id"],
                    "timestamp_utc": row["timestamp_utc"],
                    "alert_id": row["alert_id"],
                    "hostname": row["hostname"],
                    "verdict": row["verdict"],
                    "confidence": row["confidence"],
                    "mitre_techniques": _parse_mitre_list(row["mitre_techniques"]),
                    "recommended_action": row["recommended_action"],
                    "hitl_decision": row["hitl_decision"],
                    "isolation_executed": bool(row["isolation_executed"]),
                    "rationale": row["rationale"],
                }
            )
        return results


def get_cached_ti(
    indicator_type: str,
    indicator: str,
    ttl_hours: float = 24,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Fetch a cached TI record if present and fresh."""
    return AuditDB(db_path).get_cached_ti(indicator_type, indicator, ttl_hours=ttl_hours)


def set_cached_ti(
    indicator_type: str,
    indicator: str,
    response: dict[str, Any] | str,
    source: str,
    cached_at: str | None = None,
    db_path: str | Path | None = None,
) -> None:
    """Store a TI lookup response in the SQLite cache."""
    AuditDB(db_path).set_cached_ti(
        indicator_type, indicator, response, source=source, cached_at=cached_at
    )


def log_triage_result(
    alert_id: str,
    hostname: str,
    verdict: str,
    confidence: int,
    mitre_techniques: list[str] | str,
    recommended_action: str,
    hitl_decision: str,
    isolation_executed: bool | int,
    rationale: str,
    timestamp_utc: str | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Log a completed triage run into the SQLite audit ledger."""
    return AuditDB(db_path).log_triage_result(
        alert_id=alert_id,
        hostname=hostname,
        verdict=verdict,
        confidence=confidence,
        mitre_techniques=mitre_techniques,
        recommended_action=recommended_action,
        hitl_decision=hitl_decision,
        isolation_executed=isolation_executed,
        rationale=rationale,
        timestamp_utc=timestamp_utc,
    )


def get_recent_audits(
    limit: int = 20,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Retrieve the most recent triage audit records."""
    return AuditDB(db_path).get_recent_audits(limit=limit)


def _safe_filename_part(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip()) or "unknown"


def export_incident_report(
    audit_record: dict[str, Any],
    output_dir: str | Path = DEFAULT_REPORTS_DIR,
) -> Path:
    """Write a human-readable Markdown incident ticket for a triage audit record."""
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    alert_id = str(audit_record.get("alert_id") or "UNKNOWN")
    raw_ts = str(audit_record.get("timestamp_utc") or _utc_now().strftime("%Y-%m-%dT%H:%M:%SZ"))
    file_ts = _safe_filename_part(raw_ts.replace(":", ""))
    filename = f"{_safe_filename_part(alert_id)}_{file_ts}.md"
    report_file = out_path / filename

    mitre_raw = audit_record.get("mitre_techniques") or []
    if isinstance(mitre_raw, str):
        mitre_list = _parse_mitre_list(mitre_raw)
    else:
        mitre_list = [str(t) for t in mitre_raw]
    mitre_display = ", ".join(mitre_list) if mitre_list else "None"

    isolated = bool(audit_record.get("isolation_executed"))
    hitl = str(audit_record.get("hitl_decision") or "not_required")
    action = str(audit_record.get("recommended_action") or "monitor")
    verdict = str(audit_record.get("verdict") or "Suspicious")
    confidence = audit_record.get("confidence", 0)
    hostname = str(audit_record.get("hostname") or "UNKNOWN")
    rationale = str(audit_record.get("rationale") or "No rationale provided.")

    if isolated:
        containment_summary = f"Host `{hostname}` was isolated (simulated EDR containment) following analyst approval."
    elif hitl == "declined":
        containment_summary = f"Host isolation for `{hostname}` was recommended but **declined** by the analyst."
    else:
        containment_summary = f"No host isolation executed; recommended action: `{action}`."

    content = (
        f"# SOC Incident Report: {alert_id}\n\n"
        f"**Generated (UTC):** {raw_ts}  \n"
        f"**Audit Record ID:** {audit_record.get('id', 'N/A')}\n\n"
        f"## Summary\n\n"
        f"| Field | Value |\n"
        f"| --- | --- |\n"
        f"| **Alert ID** | `{alert_id}` |\n"
        f"| **Hostname** | `{hostname}` |\n"
        f"| **Verdict** | **{verdict}** |\n"
        f"| **Confidence** | {confidence}% |\n"
        f"| **MITRE ATT&CK** | {mitre_display} |\n"
        f"| **Recommended Action** | `{action}` |\n"
        f"| **HITL Decision** | `{hitl}` |\n"
        f"| **Isolation Executed** | {'Yes' if isolated else 'No'} |\n\n"
        f"## Analyst Rationale\n\n"
        f"{rationale}\n\n"
        f"## Containment Status\n\n"
        f"{containment_summary}\n"
    )
    report_file.write_text(content, encoding="utf-8")
    return report_file
