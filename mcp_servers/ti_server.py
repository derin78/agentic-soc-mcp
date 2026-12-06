"""Threat Intelligence MCP server with hybrid local IoC fallback, live APIs, and SQLite cache."""

from __future__ import annotations

import ipaddress
import os
import sys
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv
from mcp.server.mcpserver import MCPServer

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.audit_db import DEFAULT_DB_PATH, get_cached_ti, set_cached_ti  # noqa: E402

load_dotenv(PROJECT_ROOT / ".env", override=False)

TI_CACHE_DB_PATH = Path(os.getenv("SOC_AUDIT_DB_PATH") or DEFAULT_DB_PATH)
_INITIAL_TI_CACHE_DB_PATH = TI_CACHE_DB_PATH
HTTP_TIMEOUT_SECONDS = 10.0


def _get_cache_db_path() -> Path:
    """Return the SQLite cache DB path, honoring monkeypatched module or env overrides."""
    if TI_CACHE_DB_PATH != _INITIAL_TI_CACHE_DB_PATH:
        return Path(TI_CACHE_DB_PATH)
    env_path = os.getenv("SOC_AUDIT_DB_PATH", "").strip()
    return Path(env_path) if env_path else Path(TI_CACHE_DB_PATH)


def _is_offline_only() -> bool:
    """Return True when SOC_TI_OFFLINE_ONLY forces offline local_ioc mode."""
    return os.getenv("SOC_TI_OFFLINE_ONLY", "").strip().lower() in {"1", "true", "yes", "on"}

# Initialize the Threat Intelligence MCP Server
mcp = MCPServer("ThreatIntelServer")

# Simulated local Threat Intelligence database (zero API keys required)
KNOWN_MALICIOUS_IPS = {
    "185.220.101.4": {
        "reputation": "malicious",
        "confidence": 96,
        "category": "Tor Exit Node / Brute-Force Infrastructure",
        "asn": "AS205100",
        "country": "DE",
    },
    "45.155.205.233": {
        "reputation": "malicious",
        "confidence": 91,
        "category": "Cobalt Strike C2 Server",
        "asn": "AS49505",
        "country": "RU",
    },
    "10.0.14.22": {
        "reputation": "benign",
        "confidence": 99,
        "category": "Internal IT Vulnerability Scanner",
        "asn": "INTERNAL",
        "country": "LAN",
    },
}

KNOWN_FILE_HASHES = {
    "e99a18c428cb38d5f260853678922e03": {
        "reputation": "malicious",
        "malware_family": "AsyncRAT Loader",
        "mitre_technique": "T1059.001 (PowerShell)",
    },
    "d41d8cd98f00b204e9800998ecf8427e": {
        "reputation": "benign",
        "malware_family": None,
        "mitre_technique": None,
    },
}


def _is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _local_ip_lookup(ip: str) -> dict[str, Any]:
    record = KNOWN_MALICIOUS_IPS.get(ip)
    if record:
        return {"ip": ip, "found": True, **record, "source": "local_ioc"}
    return {
        "ip": ip,
        "found": False,
        "reputation": "unknown",
        "confidence": 0,
        "category": "No threat intelligence hits",
        "source": "local_ioc",
    }


def _local_hash_lookup(file_hash: str) -> dict[str, Any]:
    record = KNOWN_FILE_HASHES.get(file_hash)
    if record:
        return {"hash": file_hash, "found": True, **record, "source": "local_ioc"}
    return {
        "hash": file_hash,
        "found": False,
        "reputation": "unknown",
        "malware_family": None,
        "source": "local_ioc",
    }


def _query_abuseipdb(ip: str, api_key: str) -> dict[str, Any] | None:
    try:
        resp = httpx.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=HTTP_TIMEOUT_SECONDS,
        )
    except httpx.HTTPError:
        return None

    if resp.status_code == 429 or resp.status_code != 200:
        return None

    try:
        data = resp.json().get("data")
    except ValueError:
        return None

    if not isinstance(data, dict):
        return None

    score = int(data.get("abuseConfidenceScore") or 0)
    total_reports = int(data.get("totalReports") or 0)
    if score >= 75:
        reputation = "malicious"
    elif score >= 25:
        reputation = "suspicious"
    else:
        reputation = "benign"

    category = data.get("usageType") or (
        f"AbuseIPDB ({total_reports} reports)" if total_reports > 0 else "No abuse reports"
    )
    return {
        "ip": ip,
        "found": bool(total_reports > 0 or score > 0),
        "reputation": reputation,
        "confidence": score,
        "category": category,
        "country": data.get("countryCode"),
        "total_reports": total_reports,
        "source": "abuseipdb",
    }


def _extract_vt_family(ptc: Any) -> str | None:
    if not isinstance(ptc, dict):
        return None
    label = ptc.get("suggested_threat_label")
    if label:
        return str(label)
    names = ptc.get("popular_threat_name")
    if isinstance(names, list) and names:
        first = names[0]
        if isinstance(first, dict) and first.get("value"):
            return str(first["value"])
    return None


def _query_virustotal(file_hash: str, api_key: str) -> dict[str, Any] | None:
    try:
        resp = httpx.get(
            f"https://www.virustotal.com/api/v3/files/{file_hash}",
            headers={"x-apikey": api_key},
            timeout=HTTP_TIMEOUT_SECONDS,
        )
    except httpx.HTTPError:
        return None

    if resp.status_code in {404, 429} or resp.status_code != 200:
        return None

    try:
        attrs = resp.json().get("data", {}).get("attributes")
    except ValueError:
        return None

    if not isinstance(attrs, dict):
        return None

    stats = attrs.get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    harmless = int(stats.get("harmless") or 0)

    if malicious > 0:
        reputation = "malicious"
    elif suspicious > 0:
        reputation = "suspicious"
    else:
        reputation = "benign"

    family = _extract_vt_family(attrs.get("popular_threat_classification"))
    return {
        "hash": file_hash,
        "found": True,
        "reputation": reputation,
        "malware_family": family,
        "stats": {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
        },
        "source": "virustotal",
    }


@mcp.tool()
def lookup_ip_reputation(ip_address: str) -> dict[str, Any]:
    """Look up threat intelligence reputation, confidence score, and category for an IP address."""
    ip = ip_address.strip()
    if _is_private_ip(ip) or _is_offline_only():
        return _local_ip_lookup(ip)

    db_path = _get_cache_db_path()
    cached = get_cached_ti("ip", ip, ttl_hours=24, db_path=db_path)
    if cached is not None:
        return cached

    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if api_key:
        live = _query_abuseipdb(ip, api_key)
        if live is not None:
            set_cached_ti("ip", ip, live, source="abuseipdb", db_path=db_path)
            return live

    return _local_ip_lookup(ip)


@mcp.tool()
def lookup_file_hash(file_hash: str) -> dict[str, Any]:
    """Check if an MD5 or SHA256 file hash matches known malware families."""
    fh = file_hash.strip().lower()
    if _is_offline_only():
        return _local_hash_lookup(fh)

    db_path = _get_cache_db_path()
    cached = get_cached_ti("hash", fh, ttl_hours=24, db_path=db_path)
    if cached is not None:
        return cached

    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if api_key:
        live = _query_virustotal(fh, api_key)
        if live is not None:
            set_cached_ti("hash", fh, live, source="virustotal", db_path=db_path)
            return live

    return _local_hash_lookup(fh)


if __name__ == "__main__":
    # Runs over standard input/output (stdio) so LangGraph can spawn and talk to it locally
    mcp.run(transport="stdio")
