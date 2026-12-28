"""Deterministic offline fixtures for the mock transport (demo + tests)."""
import json

SAMPLE_PAGE_URL = "https://example.com/docs"
SAMPLE_PAGE_HTML = """<!DOCTYPE html><html><head><title>Example Docs Home</title></head>
<body><h1>Getting Started Quick Start</h1>
<p>Welcome to the example documentation. This is a Chinese paragraph, used to verify CJK extraction without garbled text.</p>
<h2>Install Installation</h2><p>Run the installer script to begin.</p>
<script>var ignored = 1;</script></body></html>"""

MCP_URL = "https://mcp.example.com/sse"
MCP_INIT = {"jsonrpc": "2.0", "id": 1,
            "result": {"protocolVersion": "2025-11-25",
                       "serverInfo": {"name": "mock-mcp", "version": "1.0"}}}
MCP_TOOLS = {"jsonrpc": "2.0", "id": 2, "result": {"tools": [
    {"name": "search", "description": "Search the index",
     "inputSchema": {"type": "object"}},
    {"name": "fetch", "inputSchema": {"type": "object"}},
    {"name": "ping", "description": "Ping"},
]}}
OAUTH_META = {"issuer": "https://mcp.example.com",
              "authorization_endpoint": "https://mcp.example.com/authorize",
              "token_endpoint": "https://mcp.example.com/token"}
WELL_KNOWN_URL = "https://mcp.example.com/.well-known/oauth-authorization-server"


def _mcp_handler(method, data):
    payload = json.loads(data.decode("utf-8")) if data else {}
    if payload.get("method") == "initialize":
        return 200, json.dumps(MCP_INIT).encode()
    if payload.get("method") == "tools/list":
        return 200, json.dumps(MCP_TOOLS).encode()
    return 400, b"{}"


def routes():
    return {
        SAMPLE_PAGE_URL: (200, SAMPLE_PAGE_HTML.encode("utf-8")),
        MCP_URL: _mcp_handler,
        WELL_KNOWN_URL: (200, json.dumps(OAUTH_META).encode()),
    }
