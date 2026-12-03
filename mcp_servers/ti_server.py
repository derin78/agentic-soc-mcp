from mcp.server.mcpserver import MCPServer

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


@mcp.tool()
def lookup_ip_reputation(ip_address: str) -> dict:
    """Look up threat intelligence reputation, confidence score, and category for an IP address."""
    record = KNOWN_MALICIOUS_IPS.get(ip_address.strip())
    if record:
        return {"ip": ip_address, "found": True, **record}
    return {
        "ip": ip_address,
        "found": False,
        "reputation": "unknown",
        "confidence": 0,
        "category": "No threat intelligence hits",
    }


@mcp.tool()
def lookup_file_hash(file_hash: str) -> dict:
    """Check if an MD5 or SHA256 file hash matches known malware families."""
    record = KNOWN_FILE_HASHES.get(file_hash.strip().lower())
    if record:
        return {"hash": file_hash, "found": True, **record}
    return {
        "hash": file_hash,
        "found": False,
        "reputation": "unknown",
        "malware_family": None,
    }


if __name__ == "__main__":
    # Runs over standard input/output (stdio) so LangGraph can spawn and talk to it locally
    mcp.run(transport="stdio")