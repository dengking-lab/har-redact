"""Zero-dependency stdio MCP server for har-redact."""

from __future__ import annotations

import json
import sys
from typing import Any

from . import __version__
from .core import check_leaks, extract_endpoints, redact_har

PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "redact_har_json",
        "description": "Scrub cookies, auth headers, query secrets, JWTs, API keys, emails, and static asset bloat from a HAR JSON object.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "har": {"type": "object"},
                "drop_static": {"type": "boolean", "default": True},
                "redact_emails": {"type": "boolean", "default": True},
            },
            "required": ["har"],
        },
    },
    {
        "name": "extract_endpoints_summary",
        "description": "Deduplicate normalized API endpoints from a HAR JSON object and return compact method, status, and JSON key schemas.",
        "inputSchema": {
            "type": "object",
            "properties": {"har": {"type": "object"}, "drop_static": {"type": "boolean", "default": True}},
            "required": ["har"],
        },
    },
    {
        "name": "check_har_leaks",
        "description": "Inspect a HAR JSON object for unredacted auth headers, cookies, JWTs, or API keys before sharing with coding agents.",
        "inputSchema": {"type": "object", "properties": {"har": {"type": "object"}}, "required": ["har"]},
    },
]


def _text_res(text: str, *, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def handle_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    mid = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if mid is None:
        return None
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": params.get("protocolVersion") or PROTOCOL_VERSION, "capabilities": {"tools": {}}, "serverInfo": {"name": "har-redact", "version": __version__}}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") or {}
        try:
            if name == "redact_har_json":
                cleaned, stats = redact_har(dict(args["har"]), drop_static=bool(args.get("drop_static", True)), redact_emails=bool(args.get("redact_emails", True)))
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps({"stats": stats, "sanitized": cleaned}, indent=2))}
            if name == "extract_endpoints_summary":
                eps = extract_endpoints(dict(args["har"]), drop_static=bool(args.get("drop_static", True)))
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps(eps, indent=2))}
            if name == "check_har_leaks":
                leaks = check_leaks(dict(args["har"]))
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps({"leaks": leaks, "ok": len(leaks) == 0}, indent=2))}
            return {"jsonrpc": "2.0", "id": mid, "result": _text_res(f"Unknown tool: {name}", is_error=True)}
        except (KeyError, ValueError, TypeError) as exc:
            return {"jsonrpc": "2.0", "id": mid, "result": _text_res(str(exc), is_error=True)}
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_stdio() -> int:
    for line in sys.stdin:
        s = line.strip()
        if not s:
            continue
        try:
            msg = json.loads(s)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        if isinstance(msg, dict):
            resp = handle_message(msg)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
    return 0
