"""Tests for SQLite TI cache, audit ledger, Markdown report export, and hybrid TI lookups."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest

import main as cli_main
from agent.audit_db import (
    AuditDB,
    export_incident_report,
    get_cached_ti,
    get_recent_audits,
    log_triage_result,
    set_cached_ti,
)
from mcp_servers import ti_server


def _mock_response(status_code: int, json_body: dict[str, Any] | None = None) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    if json_body is not None:
        resp.json.return_value = json_body
    else:
        resp.json.side_effect = ValueError("No JSON body")
    return resp


def test_ti_cache_hit_miss_and_ttl_expiration(tmp_path: Path) -> None:
    db_path = tmp_path / "soc_audit.db"
    assert get_cached_ti("ip", "1.2.3.4", ttl_hours=24, db_path=db_path) is None

    payload = {"ip": "1.2.3.4", "reputation": "malicious", "confidence": 90, "source": "abuseipdb"}
    set_cached_ti("ip", "1.2.3.4", payload, source="abuseipdb", db_path=db_path)

    hit = get_cached_ti("ip", "1.2.3.4", ttl_hours=24, db_path=db_path)
    assert hit is not None
    assert hit["reputation"] == "malicious"
    assert hit["source"] == "abuseipdb"

    # Expired record (>24h old) should return None
    stale_ts = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
    set_cached_ti("ip", "5.6.7.8", {"ip": "5.6.7.8", "reputation": "benign"}, source="abuseipdb", cached_at=stale_ts, db_path=db_path)
    assert get_cached_ti("ip", "5.6.7.8", ttl_hours=24, db_path=db_path) is None


def test_abuseipdb_live_lookup_and_cache_reuse(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    db_path = tmp_path / "soc_audit.db"
    monkeypatch.setattr(ti_server, "TI_CACHE_DB_PATH", db_path)
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-abuse-key")

    mock_get = MagicMock(
        return_value=_mock_response(
            200,
            {
                "data": {
                    "ipAddress": "185.220.101.4",
                    "abuseConfidenceScore": 98,
                    "countryCode": "DE",
                    "usageType": "Data Center/Web Hosting/Transit",
                    "totalReports": 412,
                }
            },
        )
    )
    monkeypatch.setattr(httpx, "get", mock_get)

    first = ti_server.lookup_ip_reputation("185.220.101.4")
    assert first["source"] == "abuseipdb"
    assert first["reputation"] == "malicious"
    assert first["confidence"] == 98
    assert first["total_reports"] == 412
    assert first["found"] is True
    assert mock_get.call_count == 1
    _, kwargs = mock_get.call_args
    assert kwargs["headers"]["Key"] == "test-abuse-key"
    assert kwargs["params"] == {"ipAddress": "185.220.101.4", "maxAgeInDays": 90}
    assert kwargs["timeout"] == 10.0

    # Second call must hit SQLite cache without calling httpx.get again
    second = ti_server.lookup_ip_reputation("185.220.101.4")
    assert second == first
    assert mock_get.call_count == 1


def test_private_ip_skips_abuseipdb(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(ti_server, "TI_CACHE_DB_PATH", tmp_path / "soc_audit.db")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-abuse-key")

    mock_get = MagicMock()
    monkeypatch.setattr(httpx, "get", mock_get)

    result = ti_server.lookup_ip_reputation("10.0.14.22")
    assert result["source"] == "local_ioc"
    assert result["reputation"] == "benign"
    mock_get.assert_not_called()


def test_abuseipdb_fallback_on_429_network_error_and_missing_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(ti_server, "TI_CACHE_DB_PATH", tmp_path / "soc_audit.db")

    # 1. HTTP 429 rate limit
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-abuse-key")
    monkeypatch.setattr(httpx, "get", MagicMock(return_value=_mock_response(429)))
    res_429 = ti_server.lookup_ip_reputation("185.220.101.4")
    assert res_429["source"] == "local_ioc"
    assert res_429["reputation"] == "malicious"

    # 2. Network error (must not have cached the 429 fallback)
    monkeypatch.setattr(httpx, "get", MagicMock(side_effect=httpx.ConnectError("offline")))
    res_err = ti_server.lookup_ip_reputation("45.155.205.233")
    assert res_err["source"] == "local_ioc"
    assert res_err["reputation"] == "malicious"

    # 3. Missing API key
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    res_nokey = ti_server.lookup_ip_reputation("203.0.113.50")
    assert res_nokey["source"] == "local_ioc"
    assert res_nokey["found"] is False
    assert res_nokey["reputation"] == "unknown"


def test_virustotal_live_lookup_and_cache_reuse(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    db_path = tmp_path / "soc_audit.db"
    monkeypatch.setattr(ti_server, "TI_CACHE_DB_PATH", db_path)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-vt-key")

    mock_get = MagicMock(
        return_value=_mock_response(
            200,
            {
                "data": {
                    "attributes": {
                        "last_analysis_stats": {"malicious": 42, "suspicious": 3, "harmless": 18},
                        "popular_threat_classification": {"suggested_threat_label": "trojan.asyncrat/loader"},
                    }
                }
            },
        )
    )
    monkeypatch.setattr(httpx, "get", mock_get)

    sample_hash = "E99A18C428CB38D5F260853678922E03"
    first = ti_server.lookup_file_hash(sample_hash)
    assert first["source"] == "virustotal"
    assert first["hash"] == sample_hash.lower()
    assert first["reputation"] == "malicious"
    assert first["malware_family"] == "trojan.asyncrat/loader"
    assert first["stats"] == {"malicious": 42, "suspicious": 3, "harmless": 18}
    assert mock_get.call_count == 1
    args, kwargs = mock_get.call_args
    assert args[0].endswith(sample_hash.lower())
    assert kwargs["headers"]["x-apikey"] == "test-vt-key"
    assert kwargs["timeout"] == 10.0

    # Cached hit on lowercase/uppercase match
    second = ti_server.lookup_file_hash(sample_hash.lower())
    assert second == first
    assert mock_get.call_count == 1


def test_virustotal_fallback_on_404_429_and_missing_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(ti_server, "TI_CACHE_DB_PATH", tmp_path / "soc_audit.db")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-vt-key")

    # 1. HTTP 404 falls back to local IoC
    monkeypatch.setattr(httpx, "get", MagicMock(return_value=_mock_response(404)))
    res_404 = ti_server.lookup_file_hash("e99a18c428cb38d5f260853678922e03")
    assert res_404["source"] == "local_ioc"
    assert res_404["reputation"] == "malicious"

    # 2. HTTP 429 falls back to local IoC
    monkeypatch.setattr(httpx, "get", MagicMock(return_value=_mock_response(429)))
    res_429 = ti_server.lookup_file_hash("d41d8cd98f00b204e9800998ecf8427e")
    assert res_429["source"] == "local_ioc"
    assert res_429["reputation"] == "benign"

    # 3. Missing key falls back to local IoC
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    res_nokey = ti_server.lookup_file_hash("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    assert res_nokey["source"] == "local_ioc"
    assert res_nokey["found"] is False


def test_audit_logging_and_markdown_report_export(tmp_path: Path) -> None:
    db_path = tmp_path / "soc_audit.db"
    reports_dir = tmp_path / "reports"

    rec1 = log_triage_result(
        alert_id="ALT-2026-001",
        hostname="FINANCE-PC-04",
        verdict="Malicious",
        confidence=96,
        mitre_techniques=["T1110", "T1059.001"],
        recommended_action="isolate_host",
        hitl_decision="approved",
        isolation_executed=True,
        rationale="Tor brute-force and AsyncRAT PowerShell loader confirmed.",
        timestamp_utc="2026-12-05T00:10:00Z",
        db_path=db_path,
    )
    rec2 = log_triage_result(
        alert_id="ALT-2026-003",
        hostname="LAB-VM-01",
        verdict="Benign",
        confidence=99,
        mitre_techniques=[],
        recommended_action="close_benign",
        hitl_decision="not_required",
        isolation_executed=False,
        rationale="Authorized internal vulnerability scanner.",
        timestamp_utc="2026-12-05T00:12:00Z",
        db_path=db_path,
    )

    recent = get_recent_audits(limit=20, db_path=db_path)
    assert len(recent) == 2
    # Newest-first ordering
    assert recent[0]["alert_id"] == "ALT-2026-003"
    assert recent[1]["alert_id"] == "ALT-2026-001"
    assert recent[1]["mitre_techniques"] == ["T1110", "T1059.001"]
    assert recent[1]["isolation_executed"] is True

    report_path = export_incident_report(rec1, output_dir=reports_dir)
    assert report_path.exists()
    assert report_path.name == "ALT-2026-001_2026-12-05T001000Z.md"
    report_text = report_path.read_text(encoding="utf-8")
    assert "# SOC Incident Report: ALT-2026-001" in report_text
    assert "`FINANCE-PC-04`" in report_text
    assert "**Malicious**" in report_text
    assert "T1110, T1059.001" in report_text
    assert "`approved`" in report_text
    assert "isolated" in report_text.lower()

    # Verify AuditDB class directly as well
    db = AuditDB(db_path)
    assert len(db.get_recent_audits(limit=1)) == 1
    assert rec2["hitl_decision"] == "not_required"


def test_cli_history_flag_renders_without_ollama_or_mcp(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "soc_audit.db"
    log_triage_result(
        alert_id="ALT-HIST-1",
        hostname="DEV-WORKSTATION-02",
        verdict="Malicious",
        confidence=91,
        mitre_techniques=["T1071.001"],
        recommended_action="isolate_host",
        hitl_decision="declined",
        isolation_executed=False,
        rationale="Cobalt Strike C2 beaconing.",
        db_path=db_path,
    )

    monkeypatch.setattr(cli_main, "AUDIT_DB_PATH", db_path)
    monkeypatch.setattr(
        cli_main,
        "async_main",
        MagicMock(side_effect=AssertionError("async_main must not run for --history")),
    )
    rendered: list[Any] = []
    monkeypatch.setattr(cli_main.console, "print", lambda obj, *a, **kw: rendered.append(obj))
    monkeypatch.setattr("sys.argv", ["main.py", "--history"])

    cli_main.main()
    assert len(rendered) == 1
    assert rendered[0].title == "Recent SOC Triage Audit History (Last 10)"
    assert rendered[0].row_count == 1
