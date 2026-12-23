"""CLI for har-redact."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import check_leaks, extract_endpoints, redact_har, render_endpoints_markdown
from .mcp_server import serve_stdio


def _load_har(path: str) -> dict:
    raw = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8", errors="replace")
    return json.loads(raw)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="har-redact", description="Zero-dependency HAR sanitizer & compact endpoint extractor for AI coding agents.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    san = sub.add_parser("sanitize", help="Redact secrets and strip static bloat from a HAR file.")
    san.add_argument("file", help="Path to .har JSON file, or '-' for stdin.")
    san.add_argument("-o", "--output", help="Optional output file path.")
    san.add_argument("--keep-static", action="store_true")
    san.add_argument("--keep-emails", action="store_true")
    san.add_argument("--stats", action="store_true", help="Print redaction stats JSON to stderr.")

    ep = sub.add_parser("endpoints", help="Deduplicate normalized API endpoints from a HAR file.")
    ep.add_argument("file", help="Path to .har JSON file, or '-' for stdin.")
    ep.add_argument("--keep-static", action="store_true")
    ep.add_argument("--format", choices=["markdown", "json"], default="markdown")
    ep.add_argument("--lang", choices=["en", "zh"], default="en")

    ck = sub.add_parser("check", help="Fail with exit code 2 if unredacted credentials/cookies/JWTs exist in HAR.")
    ck.add_argument("file", help="Path to .har JSON file, or '-' for stdin.")

    sub.add_parser("mcp", help="Run stdio MCP server.")
    args = parser.parse_args(argv)

    try:
        if args.command == "mcp":
            return serve_stdio()
        data = _load_har(args.file)
        if args.command == "sanitize":
            cleaned, stats = redact_har(data, drop_static=not args.keep_static, redact_emails=not args.keep_emails)
            out = json.dumps(cleaned, indent=2, ensure_ascii=False) + "\n"
            if args.output:
                Path(args.output).write_text(out, encoding="utf-8")
            else:
                sys.stdout.write(out)
            if args.stats:
                sys.stderr.write(json.dumps(stats, ensure_ascii=False) + "\n")
            return 0
        if args.command == "endpoints":
            eps = extract_endpoints(data, drop_static=not args.keep_static)
            out = json.dumps(eps, indent=2, ensure_ascii=False) + "\n" if args.format == "json" else render_endpoints_markdown(eps, lang=args.lang)
            sys.stdout.write(out)
            return 0
        if args.command == "check":
            leaks = check_leaks(data)
            sys.stdout.write(json.dumps({"ok": len(leaks) == 0, "leaks": leaks}, indent=2, ensure_ascii=False) + "\n")
            return 2 if leaks else 0
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0
