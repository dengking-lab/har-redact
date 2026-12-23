---
name: har-redact
description: Sanitize captured HAR HTTP traffic files locally by stripping cookies, authorization headers, query secrets, JWTs, API keys, emails, and static asset bloat, and extract deduplicated API endpoint summaries before sharing with coding agents.
---

# har-redact Skill

Use `har-redact` whenever HTTP traffic or `.har` captures must be inspected, documented, or converted into typed API clients without exposing credentials or bloating context windows.

## Quick Commands

```bash
python3 -m har_redact check capture.har
python3 -m har_redact sanitize capture.har -o capture.sanitized.har --stats
python3 -m har_redact endpoints capture.har --format markdown
```

## Workflow Guidelines

1. Always run `check` or `sanitize` before loading any `.har` capture into a model context or committing test fixtures.
2. Prefer `endpoints` output (normalized paths and JSON key names) over raw response bodies when generating client code.
