# Agentic SOC Triage (Local MCP + LangGraph)

A **100% local, privacy-preserving Agentic SOC Tier-1 Triage toolkit** powered by **LangGraph**, **Model Context Protocol (MCP v2)** over `stdio`, and **`qwen3.5:4b` via Ollama**—engineered to run reliably on **CPU-only hardware** with zero external API calls or cloud telemetry exposure.

---

## Overview

Security Operations Center (SOC) alerts often contain sensitive hostnames, internal IP addresses, user accounts, and potentially adversarial command-line strings. This project demonstrates an end-to-end autonomous triage pipeline that keeps all alert telemetry on-premise while enforcing strict safety guardrails:

1. **Multi-Server MCP Investigation:** The agent autonomously queries isolated Threat Intelligence (`ti_server.py`) and Host/CMDB Context (`host_server.py`) servers over local `stdio` pipes.
2. **Structured Triage Verdict:** Synthesizes collected tool evidence into a validated `TriageVerdict` (`Malicious`, `Suspicious`, or `Benign`) with confidence scoring, MITRE ATT&CK technique mapping, and recommended containment action.
3. **Human-in-the-Loop (HITL) Containment Gate:** Any recommendation to `isolate_host` triggers a LangGraph `interrupt()` checkpoint, requiring explicit analyst confirmation (`y/n`) before simulated EDR isolation executes.

---

## Architecture

```mermaid
flowchart TD
    START(["Alert Input"]) --> investigate["investigate<br/>(ChatOllama + MCP Tools)"]
    investigate -->|"tool_calls &amp; step_count &lt; 5"| tools["tools<br/>(LangGraph ToolNode)"]
    tools --> investigate

    tools <-.->|"stdio (MCP v2)"| ti["ti_server.py<br/>• lookup_ip_reputation<br/>• lookup_file_hash"]
    tools <-.->|"stdio (MCP v2)"| host["host_server.py<br/>• get_host_context<br/>• get_failed_login_summary<br/>• check_active_sessions"]

    investigate -->|"DONE / max steps"| verdict["synthesize_verdict<br/>(Structured TriageVerdict)"]
    verdict -->|"monitor / close_benign"| END_NODE(["End"])
    verdict -->|"isolate_host"| hitl["hitl_gate<br/>(LangGraph interrupt)"]
    hitl -->|"Analyst approves (y)"| isolate["execute_isolation<br/>(Simulated EDR Containment)"]
    hitl -->|"Analyst declines (n)"| END_NODE
    isolate --> END_NODE
```

---

## Key Engineering Decisions

- **Lightweight MCP v2.3.0 → LangChain Adapter ([`agent/mcp_client.py`](agent/mcp_client.py)):**
  Built a minimal `MultiServerMCPClient` directly on `mcp` v2.3.0 (`MCPServer`, `ClientSession`, and `stdio_client`) with `AsyncExitStack` session management. It converts discovered MCP tools into LangChain `StructuredTool` instances and compacts JSON tool outputs to preserve context budget for local 4B models.
- **Prompt-Injection Containment ([`agent/graph.py`](agent/graph.py)):**
  Alert telemetry (`description`, `process_command`, `title`, etc.) is sanitized via `_sanitize_untrusted_text()`—neutralizing embedded `<untrusted_alert_data>` / `</untrusted_alert_data>` delimiter tags into `[tag_removed]` / `[/tag_removed]`—before wrapping the payload in a single `<untrusted_alert_data>` block. Both the investigation and verdict system prompts enforce ignoring instructions embedded inside telemetry.
- **Human-in-the-Loop `interrupt()` Gate ([`agent/graph.py`](agent/graph.py)):**
  Destructive containment never executes autonomously. When `recommended_action == "isolate_host"`, `hitl_gate` pauses execution using LangGraph's `interrupt()` and `InMemorySaver` checkpointer, resuming only upon `Command(resume=True | False)` from the analyst CLI ([`main.py`](main.py)).
- **CPU-Only Local LLM Optimization ([`agent/graph.py`](agent/graph.py)):**
  - Configures `ChatOllama(model="qwen3.5:4b", reasoning=False, temperature=0)` to disable verbose chain-of-thought token generation and keep tool-calling latency practical on CPU hardware.
  - Omits Pydantic numeric range constraints (`ge=0, le=100`) on `TriageVerdict.confidence`—clamping `[0, 100]` in Python instead—to avoid slow/hanging GBNF grammar compilation in Ollama's structured output engine.

---

## Project Structure

```text
agentic-soc-mcp/
├── agent/
│   ├── __init__.py
│   ├── audit_db.py         # SQLite TI cache, triage audit ledger, and Markdown report exporter
│   ├── graph.py            # LangGraph state machine, prompt-injection defense, HITL gate
│   └── mcp_client.py       # Lightweight MCP v2 stdio -> LangChain StructuredTool adapter
├── data/
│   └── sample_alerts.json  # 3 realistic SOC alerts (Tor brute-force, Cobalt Strike C2, benign scan)
├── mcp_servers/
│   ├── ti_server.py        # Hybrid Threat Intel MCP server (AbuseIPDB/VT + local fallback + cache)
│   └── host_server.py      # Host Context MCP server (CMDB, failed logins, active sessions)
├── tests/
│   ├── test_audit_and_hybrid_ti.py  # SQLite TI cache, mocked live TI, audit & report tests
│   └── test_soc_triage.py  # Unit, stdio MCP, prompt-injection, and HITL approve/decline tests
├── .env.example            # Optional AbuseIPDB / VirusTotal API key placeholders
├── main.py                 # Rich-powered interactive & CLI triage runner (--alert, --all, --history)
├── requirements.txt        # Python dependencies
├── LICENSE                 # MIT License
└── README.md
```

---

## Quickstart Setup

### Prerequisites
- **Python 3.11+**
- **[Ollama](https://ollama.com/)** running locally with `qwen3.5:4b` pulled:
  ```bash
  ollama pull qwen3.5:4b
  ```

### Installation

#### Windows (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

#### Linux / macOS (Bash)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

## Usage

### Interactive Mode
Displays the sample alert table and prompts for an alert number or `all`:
```powershell
.\.venv\Scripts\python.exe main.py
```

### Triage a Specific Alert (by index or Alert ID)
```powershell
.\.venv\Scripts\python.exe main.py --alert 1
.\.venv\Scripts\python.exe main.py --alert ALT-2026-001
```

### Triage All Sample Alerts
```powershell
.\.venv\Scripts\python.exe main.py --all
```

### View Recent Audit History (No Ollama / MCP Required)
```powershell
.\.venv\Scripts\python.exe main.py --history
```

---

## Hybrid Live Threat Intel & Audit Ledger (v1.1)

- **Hybrid TI Enrichment (`mcp_servers/ti_server.py`):**
  - Optional `.env` keys (`ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY`; see [`.env.example`](.env.example)) enable live AbuseIPDB v2 IP checks and VirusTotal v3 file hash lookups over `httpx` with a 10s timeout.
  - Private/internal IPs (`ipaddress.ip_address(...).is_private`) bypass external APIs automatically, and missing keys, network errors, HTTP 404, or HTTP 429 rate limits fall back cleanly to the offline IoC database (`"source": "local_ioc"`).
  - Live responses are normalized into compact JSON and cached in SQLite (`ti_cache`, 24-hour TTL) to conserve free-tier rate limits.
- **SQLite Audit Ledger & Markdown Reports (`agent/audit_db.py`):**
  - Every completed triage run logs its verdict, confidence, MITRE ATT&CK techniques, HITL decision (`approved`, `declined`, or `not_required`), and isolation status into `data/soc_audit.db` (`triage_audit` table).
  - Generates a human-readable Markdown incident ticket at `reports/<alert_id>_<timestamp>.md` and exposes `main.py --history` to inspect the last 10 runs instantly.

### Run Automated Tests (No Live Ollama Required)
All tests use deterministic mocked LLM responses alongside real local `stdio` MCP server invocations:
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Sample Terminal Output

```text
Connected to MCP servers. Loaded 5 tools: lookup_ip_reputation, lookup_file_hash, get_host_context, get_failed_login_summary, check_active_sessions
───────────────────────── Triaging ALT-2026-001 (FINANCE-PC-04) ─────────────────────────
  [investigate] Calling tool lookup_ip_reputation({'ip_address': '185.220.101.4'})
  [investigate] Calling tool lookup_file_hash({'file_hash': 'e99a18c428cb38d5f260853678922e03'})
  [investigate] Calling tool get_host_context({'hostname': 'FINANCE-PC-04'})
  [investigate] Calling tool get_failed_login_summary({'hostname': 'FINANCE-PC-04'})
  [investigate] Calling tool check_active_sessions({'hostname': 'FINANCE-PC-04'})
  [tool:lookup_ip_reputation] {"ip":"185.220.101.4","found":true,"reputation":"malicious","confidence":96,"category":"Tor Exit Node / Brute-Force Infrastructure","asn":"AS205100","country":"DE"}
  [tool:lookup_file_hash] {"hash":"e99a18c428cb38d5f260853678922e03","found":true,"reputation":"malicious","malware_family":"AsyncRAT Loader","mitre_technique":"T1059.001 (PowerShell)"}
  [tool:get_host_context] {"found":true,"hostname":"FINANCE-PC-04","criticality":"HIGH","department":"Finance","owner":"elena.vance@corp.local","os":"Windows 11 Enterprise","ip_address":"10.20.4.18","edr_agent_status":"online","asset_tags":["pci-scope","wire-transfer-access"],"isolation_status":"not_isolated"}
  [tool:get_failed_login_summary] {"found":true,"hostname":"FINANCE-PC-04","failed_attempts_24h":47,"window_minutes":30,"source_ips":["185.220.101.4"],"targeted_accounts":["elena.vance","admin_fin"],"bruteforce_suspected":true}
  [tool:check_active_sessions] {"found":true,"hostname":"FINANCE-PC-04","sessions":[{"user":"elena.vance","type":"console","src_ip":"local","started":"2026-11-30T08:15:00Z"},{"user":"svc_backup_tmp","type":"rdp","src_ip":"185.220.101.4","started":"2026-11-30T19:58:00Z"}],"suspicious_processes":["powershell.exe -NoP -NonI -W Hidden -EncodedCommand ..."],"outbound_connections":[{"dst_ip":"185.220.101.4","dst_port":443,"process":"powershell.exe"}]}
  [investigate] DONE
╭──────────────────────────────────── Triage Verdict ─────────────────────────────────────╮
│ Verdict: Malicious (Confidence: 96%)                                                    │
│ MITRE ATT&CK: T1110, T1059.001                                                          │
│ Recommended Action: isolate_host                                                        │
│ Rationale: Threat Intel confirms 185.220.101.4 (Tor brute-force) and AsyncRAT Loader    │
│ hash, with active RDP session and outbound C2 on HIGH-criticality FINANCE-PC-04.        │
╰─────────────────────────────────────────────────────────────────────────────────────────╯

HITL APPROVAL REQUIRED: Approve simulated isolation of host 'FINANCE-PC-04'? (y/n)
Confirm isolation [y/n]: y
╭──────────────────────────────── Host Isolation Executed ────────────────────────────────╮
│ {                                                                                       │
│   "executed": true,                                                                     │
│   "status": "isolated",                                                                 │
│   "action": "isolate_host",                                                             │
│   "hostname": "FINANCE-PC-04",                                                          │
│   "alert_id": "ALT-2026-001",                                                           │
│   "reason": "Threat Intel confirms 185.220.101.4 (Tor brute-force) and AsyncRAT..."   │
│ }                                                                                       │
╰─────────────────────────────────────────────────────────────────────────────────────────╯
```

---

## License

This project is licensed under the [MIT License](LICENSE).
