"""CLI entry point for the Agentic SOC Triage workflow."""

from __future__ import annotations

import argparse
import asyncio
import json
import uuid
from pathlib import Path
from typing import Any

from langchain_core.messages import ToolMessage
from langgraph.types import Command
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from agent.audit_db import (
    DEFAULT_DB_PATH,
    DEFAULT_REPORTS_DIR,
    export_incident_report,
    get_recent_audits,
    log_triage_result,
)
from agent.graph import build_triage_graph, create_mcp_client

ALERTS_PATH = Path(__file__).resolve().parent / "data" / "sample_alerts.json"
AUDIT_DB_PATH = DEFAULT_DB_PATH
REPORTS_DIR = DEFAULT_REPORTS_DIR
console = Console()


def load_alerts(path: Path = ALERTS_PATH) -> list[dict[str, Any]]:
    """Load sample alerts from disk."""
    return json.loads(path.read_text(encoding="utf-8"))


def display_alert_menu(alerts: list[dict[str, Any]]) -> None:
    """Render a summary table of available alerts."""
    table = Table(title="Sample SOC Alerts")
    table.add_column("#", style="cyan", justify="right")
    table.add_column("Alert ID", style="bold")
    table.add_column("Severity")
    table.add_column("Hostname")
    table.add_column("Title")

    for idx, alert in enumerate(alerts, start=1):
        table.add_row(
            str(idx),
            str(alert.get("alert_id", "")),
            str(alert.get("severity", "")),
            str(alert.get("hostname", "")),
            str(alert.get("title", "")),
        )
    console.print(table)


def select_alerts(alerts: list[dict[str, Any]], selection: str | None = None) -> list[dict[str, Any]]:
    """Select one or all alerts from the loaded list."""
    if selection is None:
        display_alert_menu(alerts)
        selection = console.input("\nSelect alert number (1-{n}) or 'all': ".format(n=len(alerts))).strip()

    normalized = selection.strip().lower()
    if normalized == "all":
        return alerts

    if normalized.isdigit():
        idx = int(normalized)
        if 1 <= idx <= len(alerts):
            return [alerts[idx - 1]]

    for alert in alerts:
        if str(alert.get("alert_id", "")).lower() == normalized:
            return [alert]

    raise ValueError(f"Invalid alert selection: {selection!r}")


def _print_stream_update(node_name: str, payload: Any) -> None:
    """Print human-readable progress for each streamed LangGraph node update."""
    if node_name == "investigate" and isinstance(payload, dict):
        messages = payload.get("messages") or []
        last_msg = messages[-1] if messages else None
        tool_calls = getattr(last_msg, "tool_calls", None) or []
        if tool_calls:
            for tc in tool_calls:
                console.print(f"  [cyan][investigate][/cyan] Calling tool [bold]{tc['name']}[/bold]({tc.get('args', {})})")
        elif last_msg is not None:
            text = str(getattr(last_msg, "content", "")).strip()
            if text:
                console.print(f"  [cyan][investigate][/cyan] {text}")
        return

    if node_name == "tools" and isinstance(payload, dict):
        for msg in payload.get("messages") or []:
            if isinstance(msg, ToolMessage):
                console.print(f"  [green][tool:{msg.name}][/green] {msg.content}")
        return

    if node_name == "synthesize_verdict" and isinstance(payload, dict):
        verdict = payload.get("verdict") or {}
        techniques = ", ".join(verdict.get("mitre_techniques") or []) or "None"
        body = (
            f"Verdict: [bold]{verdict.get('verdict')}[/bold] "
            f"(Confidence: {verdict.get('confidence')}%)\n"
            f"MITRE ATT&CK: {techniques}\n"
            f"Recommended Action: [bold]{verdict.get('recommended_action')}[/bold]\n"
            f"Rationale: {verdict.get('rationale')}"
        )
        console.print(Panel(body, title="Triage Verdict", border_style="yellow"))
        return

    if node_name == "hitl_gate" and isinstance(payload, dict):
        result = payload.get("isolation_result")
        if result:
            console.print(f"  [yellow][hitl_gate][/yellow] {result}")
        return

    if node_name == "execute_isolation" and isinstance(payload, dict):
        result = payload.get("isolation_result") or {}
        console.print(
            Panel(
                json.dumps(result, indent=2),
                title="Host Isolation Executed",
                border_style="red",
            )
        )


async def triage_alert(graph: Any, alert: dict[str, Any]) -> dict[str, Any]:
    """Stream triage execution for one alert, handle HITL interrupts, and log/export results."""
    alert_id = str(alert.get("alert_id", "UNKNOWN"))
    hostname = str(alert.get("hostname", "UNKNOWN"))
    console.rule(f"[bold]Triaging {alert_id} ({hostname})[/bold]")

    config = {"configurable": {"thread_id": f"{alert_id}-{uuid.uuid4().hex[:8]}"}}
    pending_input: Any = {
        "alert": alert,
        "messages": [],
        "step_count": 0,
        "verdict": None,
        "isolation_approved": None,
        "isolation_result": None,
    }

    verdict_data: dict[str, Any] = {}
    hitl_decision = "not_required"
    isolation_executed = False

    while True:
        interrupt_payload: Any = None
        async for chunk in graph.astream(pending_input, config=config, stream_mode="updates"):
            for node_name, payload in chunk.items():
                if node_name == "__interrupt__":
                    interrupt_payload = payload[0].value if payload else {}
                else:
                    if node_name == "synthesize_verdict" and isinstance(payload, dict):
                        verdict_data = payload.get("verdict") or verdict_data
                    elif node_name == "execute_isolation" and isinstance(payload, dict):
                        iso = payload.get("isolation_result") or {}
                        isolation_executed = bool(iso.get("executed"))
                    _print_stream_update(node_name, payload)

        if interrupt_payload is None:
            break

        prompt_msg = interrupt_payload.get(
            "message",
            f"Approve isolation of host '{hostname}'? (y/n)",
        )
        console.print(f"\n[bold red]HITL APPROVAL REQUIRED:[/bold red] {prompt_msg}")
        answer = console.input("Confirm isolation [y/n]: ").strip().lower()
        approved = answer in {"y", "yes"}
        hitl_decision = "approved" if approved else "declined"
        pending_input = Command(resume=approved)

    audit_record = log_triage_result(
        alert_id=alert_id,
        hostname=hostname,
        verdict=str(verdict_data.get("verdict", "Suspicious")),
        confidence=int(verdict_data.get("confidence", 0)),
        mitre_techniques=verdict_data.get("mitre_techniques") or [],
        recommended_action=str(verdict_data.get("recommended_action", "monitor")),
        hitl_decision=hitl_decision,
        isolation_executed=isolation_executed,
        rationale=str(verdict_data.get("rationale", "")),
        db_path=AUDIT_DB_PATH,
    )
    report_path = export_incident_report(audit_record, output_dir=REPORTS_DIR)
    console.print(f"  [dim]Audit logged (id={audit_record['id']}) | Report saved: {report_path}[/dim]")
    return audit_record


def display_audit_history(limit: int = 10, db_path: Path | None = None) -> None:
    """Render a Rich table of recent triage audit records without invoking Ollama or MCP."""
    records = get_recent_audits(limit=limit, db_path=db_path or AUDIT_DB_PATH)
    if not records:
        console.print("[yellow]No triage audit records found.[/yellow]")
        return

    table = Table(title=f"Recent SOC Triage Audit History (Last {limit})")
    table.add_column("ID", style="cyan", justify="right")
    table.add_column("Timestamp (UTC)")
    table.add_column("Alert ID", style="bold")
    table.add_column("Hostname")
    table.add_column("Verdict")
    table.add_column("Conf.", justify="right")
    table.add_column("Action")
    table.add_column("HITL")
    table.add_column("Isolated")

    for rec in records:
        table.add_row(
            str(rec["id"]),
            str(rec["timestamp_utc"]),
            str(rec["alert_id"]),
            str(rec["hostname"]),
            str(rec["verdict"]),
            f"{rec['confidence']}%",
            str(rec["recommended_action"]),
            str(rec["hitl_decision"]),
            "Yes" if rec["isolation_executed"] else "No",
        )
    console.print(table)


async def async_main(args: argparse.Namespace) -> None:
    """Load alerts, connect MCP stdio servers, and triage selected alerts."""
    alerts = load_alerts()
    selection = "all" if args.all else args.alert
    chosen = select_alerts(alerts, selection=selection)

    async with create_mcp_client() as mcp_client:
        tools = await mcp_client.get_tools()
        console.print(
            f"Connected to MCP servers. Loaded {len(tools)} tools: "
            f"{', '.join(t.name for t in tools)}"
        )
        graph = build_triage_graph(tools)
        for alert in chosen:
            await triage_alert(graph, alert)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Agentic SOC Triage CLI")
    parser.add_argument("--alert", help="Alert number (1-N) or Alert ID (e.g. ALT-2026-001)")
    parser.add_argument("--all", action="store_true", help="Triage all sample alerts")
    parser.add_argument(
        "--history",
        action="store_true",
        help="Show the last 10 triage runs from the SQLite audit ledger and exit",
    )
    return parser.parse_args()


def main() -> None:
    try:
        args = parse_args()
        if args.history:
            display_audit_history(limit=10)
            return
        asyncio.run(async_main(args))
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted by user.[/yellow]")


if __name__ == "__main__":
    main()
