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
        "title": "Redact Secrets From HAR JSON",
        "description": (
            "Scrub cookies, authorization headers, sensitive query parameters, JWTs, API keys, optional email addresses, "
            "and static-asset bloat from an HTTP Archive (HAR) JSON object, returning redaction statistics and the sanitized HAR. "
            "Use this to produce a safe HAR copy before sharing; use check_har_leaks to audit without modifying, "
            "or extract_endpoints_summary to compress endpoints into compact schemas. Pure in-memory read-only transform; "
            "returns an error if har is missing or not a JSON object."
        ),
        "annotations": {
            "title": "Redact Secrets From HAR JSON",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "har": {
                    "type": "object",
                    "description": "Parsed HTTP Archive (HAR) JSON object containing a top-level 'log.entries' array.",
                },
                "drop_static": {
                    "type": "boolean",
                    "default": True,
                    "description": "Remove static assets (images, fonts, CSS, JS) to reduce token bloat.",
                },
                "redact_emails": {
                    "type": "boolean",
                    "default": True,
                    "description": "Replace email addresses found in request/response payloads with redaction markers.",
                },
            },
            "required": ["har"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "stats": {
                    "type": "object",
                    "properties": {
                        "entries_in": {"type": "integer"},
                        "entries_out": {"type": "integer"},
                        "dropped_static": {"type": "integer"},
                        "redactions": {"type": "object", "additionalProperties": {"type": "integer"}},
                        "total_redactions": {"type": "integer"},
                        "raw_tokens": {"type": "integer"},
                        "sanitized_tokens": {"type": "integer"},
                        "token_savings_pct": {"type": "number"},
                    },
                    "required": [
                        "entries_in",
                        "entries_out",
                        "dropped_static",
                        "redactions",
                        "total_redactions",
                        "raw_tokens",
                        "sanitized_tokens",
                        "token_savings_pct",
                    ],
                    "description": "Summary counts and estimated token savings from sanitization.",
                },
                "sanitized": {
                    "type": "object",
                    "description": "Sanitized copy of the input HAR JSON object.",
                },
            },
            "required": ["stats", "sanitized"],
        },
    },
    {
        "name": "extract_endpoints_summary",
        "title": "Extract Normalized HAR Endpoint Summary",
        "description": (
            "Deduplicate normalized API endpoints from a HAR JSON object and return compact summaries containing HTTP method, "
            "host, parameterized path template, call count, status codes, query parameter names, and request/response JSON keys. "
            "Use this to map an API surface with minimal tokens; use redact_har_json for a sanitized HAR copy, "
            "or check_har_leaks to detect unredacted credentials. Pure in-memory read-only analysis; returns an error if har is not an object."
        ),
        "annotations": {
            "title": "Extract Normalized HAR Endpoint Summary",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "har": {
                    "type": "object",
                    "description": "Parsed HTTP Archive (HAR) JSON object containing a top-level 'log.entries' array.",
                },
                "drop_static": {
                    "type": "boolean",
                    "default": True,
                    "description": "Exclude static assets (images, fonts, CSS, JS) from endpoint aggregation.",
                },
            },
            "required": ["har"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "endpoints": {
                    "type": "array",
                    "description": "Deduplicated API endpoint summaries.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "method": {"type": "string"},
                            "host": {"type": "string"},
                            "path": {"type": "string"},
                            "calls": {"type": "integer"},
                            "statuses": {"type": "array", "items": {"type": "integer"}},
                            "query_params": {"type": "array", "items": {"type": "string"}},
                            "req_keys": {"type": "array", "items": {"type": "string"}},
                            "resp_keys": {"type": "array", "items": {"type": "string"}},
                        },
                        "required": ["method", "host", "path", "calls", "statuses", "query_params", "req_keys", "resp_keys"],
                    },
                }
            },
            "required": ["endpoints"],
        },
    },
    {
        "name": "check_har_leaks",
        "title": "Check HAR JSON for Credential Leaks",
        "description": (
            "Inspect a HAR JSON object for unredacted sensitive headers, cookies, query parameters, JWTs, or API keys "
            "before sharing traffic captures with coding agents or teammates. Use this to verify a HAR is clean; "
            "use redact_har_json to scrub secrets, or extract_endpoints_summary to summarize API routes. "
            "Pure in-memory read-only check that strips query strings from reported URLs; returns an error if har is not an object."
        ),
        "annotations": {
            "title": "Check HAR JSON for Credential Leaks",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "har": {
                    "type": "object",
                    "description": "Parsed HTTP Archive (HAR) JSON object to audit for unredacted secrets.",
                }
            },
            "required": ["har"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean", "description": "True when zero unredacted credential leaks are found."},
                "leaks": {
                    "type": "array",
                    "description": "Detected unredacted credential locations (secret values and query strings omitted).",
                    "items": {
                        "type": "object",
                        "properties": {
                            "entry": {"type": "string"},
                            "kind": {"type": "string", "enum": ["header", "cookie", "query_param", "jwt", "api_key"]},
                            "field": {"type": "string"},
                            "url": {"type": "string"},
                        },
                        "required": ["entry", "kind", "field", "url"],
                    },
                },
            },
            "required": ["leaks", "ok"],
        },
    },
]


def _require_har_object(args: dict[str, Any]) -> dict[str, Any]:
    har = args["har"]
    if not isinstance(har, dict):
        raise ValueError("Invalid 'har' argument; expected a JSON object.")
    return har


def _text_res(text: str, *, is_error: bool = False, structured: dict[str, Any] | None = None) -> dict[str, Any]:
    res: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": is_error}
    if structured is not None and not is_error:
        res["structuredContent"] = structured
    return res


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
                cleaned, stats = redact_har(_require_har_object(args), drop_static=bool(args.get("drop_static", True)), redact_emails=bool(args.get("redact_emails", True)))
                payload = {"stats": stats, "sanitized": cleaned}
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps(payload, indent=2), structured=payload)}
            if name == "extract_endpoints_summary":
                eps = extract_endpoints(_require_har_object(args), drop_static=bool(args.get("drop_static", True)))
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps(eps, indent=2), structured={"endpoints": eps})}
            if name == "check_har_leaks":
                leaks = check_leaks(_require_har_object(args))
                payload = {"leaks": leaks, "ok": len(leaks) == 0}
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps(payload, indent=2), structured=payload)}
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
