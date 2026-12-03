"""Lightweight MultiServerMCPClient compatible with mcp SDK v2 (stdio)."""

from __future__ import annotations

import json
from contextlib import AsyncExitStack
from typing import Any

from langchain_core.tools import BaseTool, StructuredTool
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def _extract_tool_output(result: Any) -> str:
    """Convert an MCP CallToolResult into a compact string for the LLM."""
    parts: list[str] = []
    for item in getattr(result, "content", None) or []:
        text = getattr(item, "text", None)
        if text is not None:
            parts.append(text)
        else:
            parts.append(str(item))
    raw = "\n".join(parts).strip()
    if not raw:
        raw = json.dumps({"ok": not bool(getattr(result, "isError", False))})
    # Compact JSON if valid JSON to minimize context usage on local 4B models.
    try:
        parsed = json.loads(raw)
        raw = json.dumps(parsed, separators=(",", ":"))
    except (json.JSONDecodeError, TypeError):
        pass
    if getattr(result, "isError", False):
        return json.dumps({"error": raw}, separators=(",", ":"))
    return raw


class MultiServerMCPClient:
    """Connect to multiple MCP v2 servers over stdio and expose LangChain tools."""

    def __init__(self, connections: dict[str, dict[str, Any]]) -> None:
        self.connections = connections
        self._exit_stack: AsyncExitStack | None = None
        self._sessions: dict[str, ClientSession] = {}

    async def __aenter__(self) -> MultiServerMCPClient:
        self._exit_stack = AsyncExitStack()
        await self._exit_stack.__aenter__()
        try:
            for name, cfg in self.connections.items():
                transport = cfg.get("transport", "stdio")
                if transport != "stdio":
                    raise ValueError(f"Unsupported transport '{transport}' for '{name}'; expected 'stdio'.")
                params = StdioServerParameters(
                    command=cfg["command"],
                    args=list(cfg.get("args", [])),
                    env=cfg.get("env"),
                    cwd=cfg.get("cwd"),
                )
                read, write = await self._exit_stack.enter_async_context(stdio_client(params))
                session = await self._exit_stack.enter_async_context(ClientSession(read, write))
                await session.initialize()
                self._sessions[name] = session
        except Exception:
            await self.__aexit__(None, None, None)
            raise
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._sessions.clear()
        if self._exit_stack is not None:
            await self._exit_stack.__aexit__(exc_type, exc, tb)
            self._exit_stack = None

    async def _call_ephemeral(self, server_name: str, tool_name: str, arguments: dict[str, Any]) -> str:
        cfg = self.connections[server_name]
        params = StdioServerParameters(
            command=cfg["command"],
            args=list(cfg.get("args", [])),
            env=cfg.get("env"),
            cwd=cfg.get("cwd"),
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.call_tool(tool_name, arguments)
                return _extract_tool_output(result)

    def _build_tool(self, server_name: str, mcp_tool: Any) -> StructuredTool:
        tool_name = mcp_tool.name
        schema = getattr(mcp_tool, "input_schema", None) or getattr(mcp_tool, "inputSchema", None) or {
            "type": "object",
            "properties": {},
        }

        async def _coro(**kwargs: Any) -> str:
            session = self._sessions.get(server_name)
            if session is not None:
                result = await session.call_tool(tool_name, kwargs)
                return _extract_tool_output(result)
            return await self._call_ephemeral(server_name, tool_name, kwargs)

        return StructuredTool(
            name=tool_name,
            description=mcp_tool.description or f"MCP tool {tool_name} from {server_name}",
            args_schema=schema,
            coroutine=_coro,
        )

    async def get_tools(self) -> list[BaseTool]:
        """Load LangChain StructuredTool wrappers from all configured stdio MCP servers."""
        tools: list[BaseTool] = []
        if self._sessions:
            for server_name, session in self._sessions.items():
                listed = await session.list_tools()
                for mcp_tool in listed.tools:
                    tools.append(self._build_tool(server_name, mcp_tool))
            return tools

        for server_name, cfg in self.connections.items():
            params = StdioServerParameters(
                command=cfg["command"],
                args=list(cfg.get("args", [])),
                env=cfg.get("env"),
                cwd=cfg.get("cwd"),
            )
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    listed = await session.list_tools()
                    for mcp_tool in listed.tools:
                        tools.append(self._build_tool(server_name, mcp_tool))
        return tools
