# har-redact

[English](./README.md) · [中文文档](./README.zh-CN.md) · [Live Browser Sanitizer](https://dengking-lab.github.io/har-redact/)

**Zero-dependency HAR/HTTP traffic sanitizer, secret scrubber & minimal endpoint extractor** for AI coding agents — built in pure Python 3.10+ stdlib with CLI, stdio MCP server, reusable Agent Skill, and a zero-upload browser UI.

## Why

Feeding browser `.har` captures directly into AI coding agents (e.g., to reverse-engineer or debug APIs) routinely leaks `Authorization` tokens, `Cookie`/`Set-Cookie` headers, CSRF tokens, JWTs, query keys, emails, and bloats context windows with static assets or base64 blobs. `har-redact` strips secrets and static noise deterministically **before** traffic leaves your machine or enters an agent prompt.

## Features

- **Pure stdlib Python 3.10+** — zero third-party packages.
- **Secret scrubbing**: sensitive headers, cookies, query params, JSON fields, Bearer tokens, JWTs, API key patterns, and optional emails.
- **Context slimming**: drops static assets (images/fonts/CSS/video) and oversized base64 blobs, reporting estimated token savings.
- **Endpoint deduplication**: normalizes numeric and UUID path segments (`/users/{id}`, `/orders/{uuid}`) into compact Markdown or JSON schemas.
- **CI leak gate**: `check` exits with code `2` if unredacted credentials remain in a fixture `.har`.
- **stdio MCP Server**: 3 tools (`redact_har_json`, `extract_endpoints_summary`, `check_har_leaks`).
- **Zero-upload EN/ZH Web UI**: drop any `.har` file locally in [`site/index.html`](./site/index.html) and download the sanitized JSON.

## Quick Start

```bash
# Scrub secrets and strip static assets, printing token-savings stats to stderr
python3 -m har_redact sanitize capture.har -o capture.sanitized.har --stats

# Generate a compact normalized endpoint table
python3 -m har_redact endpoints capture.har --format markdown --lang en

# Fail CI (exit 2) if a committed .har fixture contains unredacted secrets
python3 -m har_redact check tests/fixtures/sample.har

# Run stdio MCP server
python3 -m har_redact mcp
```

## Part of the `dengking-lab` Agent Reliability Stack

- [`mcp-sandbox-policy`](https://github.com/dengking-lab/mcp-sandbox-policy) — Least-privilege policy engine for AI agents
- [`compose-sec-lint`](https://github.com/dengking-lab/compose-sec-lint) — Zero-dependency Dockerfile & Compose security linter
- [`skill-guard`](https://github.com/dengking-lab/skill-guard) — Prompt-injection & security scanner for `SKILL.md`

## Glama MCP Server Listing

[![dengking-lab/har-redact MCP server](https://glama.ai/mcp/servers/dengking-lab/har-redact/badges/score.svg)](https://glama.ai/mcp/servers/dengking-lab/har-redact)

`har-redact` is listed on [Glama MCP Servers](https://glama.ai/mcp/servers/dengking-lab/har-redact), where you can:

- Browse the server's tools and check its quality score.
- Test the server online using [MCP Inspector](https://glama.ai/mcp/inspector).

A hardened non-root `Dockerfile` and `glama.json` are included in the repository root.

## License

MIT © 2026 [dengking-lab](https://github.com/dengking-lab)
