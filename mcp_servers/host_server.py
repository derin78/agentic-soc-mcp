from mcp.server.mcpserver import MCPServer

# Initialize the Host Context MCP Server
mcp = MCPServer("HostContextServer")

# Simulated CMDB / EDR host inventory (compact records for local LLM context efficiency)
HOST_CMDB = {
    "FINANCE-PC-04": {
        "hostname": "FINANCE-PC-04",
        "criticality": "HIGH",
        "department": "Finance",
        "owner": "elena.vance@corp.local",
        "os": "Windows 11 Enterprise",
        "ip_address": "10.20.4.18",
        "edr_agent_status": "online",
        "asset_tags": ["pci-scope", "wire-transfer-access"],
        "isolation_status": "not_isolated",
    },
    "DEV-WORKSTATION-02": {
        "hostname": "DEV-WORKSTATION-02",
        "criticality": "MEDIUM",
        "department": "Engineering",
        "owner": "marcus.chen@corp.local",
        "os": "Ubuntu 24.04 LTS",
        "ip_address": "10.30.12.45",
        "edr_agent_status": "online",
        "asset_tags": ["source-code", "staging-ssh-keys"],
        "isolation_status": "not_isolated",
    },
    "LAB-VM-01": {
        "hostname": "LAB-VM-01",
        "criticality": "LOW",
        "department": "Security Lab",
        "owner": "soc-lab@corp.local",
        "os": "Ubuntu 22.04 LTS",
        "ip_address": "10.0.14.99",
        "edr_agent_status": "online",
        "asset_tags": ["sandbox", "isolated-vlan"],
        "isolation_status": "not_isolated",
    },
}

FAILED_LOGIN_SUMMARIES = {
    "FINANCE-PC-04": {
        "hostname": "FINANCE-PC-04",
        "failed_attempts_24h": 47,
        "window_minutes": 30,
        "source_ips": ["185.220.101.4"],
        "targeted_accounts": ["elena.vance", "admin_fin"],
        "bruteforce_suspected": True,
    },
    "DEV-WORKSTATION-02": {
        "hostname": "DEV-WORKSTATION-02",
        "failed_attempts_24h": 2,
        "window_minutes": 1440,
        "source_ips": ["10.30.12.10"],
        "targeted_accounts": ["mchen"],
        "bruteforce_suspected": False,
    },
    "LAB-VM-01": {
        "hostname": "LAB-VM-01",
        "failed_attempts_24h": 6,
        "window_minutes": 60,
        "source_ips": ["10.0.14.22"],
        "targeted_accounts": ["labuser"],
        "bruteforce_suspected": False,
    },
}

ACTIVE_SESSIONS = {
    "FINANCE-PC-04": {
        "hostname": "FINANCE-PC-04",
        "sessions": [
            {
                "user": "elena.vance",
                "type": "console",
                "src_ip": "local",
                "started": "2026-11-30T08:15:00Z",
            },
            {
                "user": "svc_backup_tmp",
                "type": "rdp",
                "src_ip": "185.220.101.4",
                "started": "2026-11-30T19:58:00Z",
            },
        ],
        "suspicious_processes": ["powershell.exe -NoP -NonI -W Hidden -EncodedCommand ..."],
        "outbound_connections": [
            {"dst_ip": "185.220.101.4", "dst_port": 443, "process": "powershell.exe"}
        ],
    },
    "DEV-WORKSTATION-02": {
        "hostname": "DEV-WORKSTATION-02",
        "sessions": [
            {
                "user": "mchen",
                "type": "ssh",
                "src_ip": "10.30.12.10",
                "started": "2026-11-30T14:20:00Z",
            }
        ],
        "suspicious_processes": ["/tmp/.cache/update_daemon"],
        "outbound_connections": [
            {"dst_ip": "45.155.205.233", "dst_port": 443, "process": "update_daemon"}
        ],
    },
    "LAB-VM-01": {
        "hostname": "LAB-VM-01",
        "sessions": [
            {
                "user": "labuser",
                "type": "ssh",
                "src_ip": "10.0.14.5",
                "started": "2026-11-30T18:00:00Z",
            }
        ],
        "suspicious_processes": [],
        "outbound_connections": [],
    },
}


@mcp.tool()
def get_host_context(hostname: str) -> dict:
    """Retrieve CMDB criticality, owner, OS, IP, and EDR status for a hostname."""
    key = hostname.strip().upper()
    record = HOST_CMDB.get(key)
    if record:
        return {"found": True, **record}
    return {
        "found": False,
        "hostname": hostname,
        "criticality": "UNKNOWN",
        "message": "Host not found in CMDB",
    }


@mcp.tool()
def get_failed_login_summary(hostname: str) -> dict:
    """Retrieve 24-hour failed authentication summary and brute-force indicators for a hostname."""
    key = hostname.strip().upper()
    record = FAILED_LOGIN_SUMMARIES.get(key)
    if record:
        return {"found": True, **record}
    return {
        "found": False,
        "hostname": hostname,
        "failed_attempts_24h": 0,
        "bruteforce_suspected": False,
    }


@mcp.tool()
def check_active_sessions(hostname: str) -> dict:
    """Inspect active user sessions, suspicious processes, and outbound connections on a host."""
    key = hostname.strip().upper()
    record = ACTIVE_SESSIONS.get(key)
    if record:
        return {"found": True, **record}
    return {
        "found": False,
        "hostname": hostname,
        "sessions": [],
        "suspicious_processes": [],
        "outbound_connections": [],
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
