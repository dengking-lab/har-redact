# AGENTS.md — har-redact

## Hard Constraints
- Runtime: Python 3.10+ standard library only (zero third-party runtime dependencies).
- MCP Server (`python3 -m har_redact mcp`): stdio JSON-RPC only; never print logs to `stdout` (use `stderr`).
- Web UI (`site/index.html`, when present): zero external CDN requests, 100% browser-local execution, English default with live `EN | 中文` switch.
- Security & Integrity: never fabricate benchmark numbers, never commit secrets/tokens, never push to GitHub without explicit user confirmation.

## Verification Before Finishing
1. Run `python3 -m unittest discover -s tests -v` (100% pass, zero warnings).
2. Audit `skills/*/SKILL.md` with `skill-guard` (target: PASS 100/100, 0 findings).
3. Probe `python3 -m har_redact mcp` with `mcp-doctor` (target: PASS, 0 risks, 0 stdout pollution).
4. If `site/index.html` changed, verify zero console errors and EN/ZH switching via Chrome DevTools MCP.
