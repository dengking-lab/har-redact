"""Unit tests for har-redact sanitizer, leak detection, endpoint normalization, and MCP server."""

import json
import unittest

from har_redact.core import check_leaks, extract_endpoints, redact_har, render_endpoints_markdown
from har_redact.mcp_server import handle_message


def _sample_har() -> dict:
    fake_jwt = ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "sigValue1234"])
    fake_key = "sk-" + "a1b2c3d4" * 3
    return {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.com/v1/users/1042?token=secret123&active=true",
                        "headers": [
                            {"name": "Authorization", "value": f"Bearer {fake_jwt}"},
                            {"name": "Cookie", "value": "session=abc"},
                            {"name": "Content-Type", "value": "application/json"},
                        ],
                        "cookies": [{"name": "session", "value": "abc"}],
                        "queryString": [{"name": "token", "value": "secret123"}, {"name": "active", "value": "true"}],
                        "postData": {"text": json.dumps({"email": "dev@example.com", "api_key": fake_key, "name": "Ada"})},
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Set-Cookie", "value": "session=xyz"}],
                        "cookies": [{"name": "session", "value": "xyz"}],
                        "content": {"mimeType": "application/json", "text": json.dumps({"id": 1042, "ok": True})},
                    },
                },
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.com/v1/users/9988?active=false",
                        "headers": [],
                    },
                    "response": {
                        "status": 201,
                        "headers": [],
                        "content": {"mimeType": "application/json", "text": json.dumps({"id": 9988, "ok": True})},
                    },
                },
                {
                    "request": {"method": "GET", "url": "https://cdn.example.com/logo.png", "headers": []},
                    "response": {"status": 200, "headers": [], "content": {"mimeType": "image/png", "text": "x" * 500}},
                },
            ]
        }
    }


class HarRedactTests(unittest.TestCase):
    def test_sanitize_removes_secrets_and_static_assets(self) -> None:
        raw = _sample_har()
        self.assertTrue(check_leaks(raw))
        cleaned, stats = redact_har(raw)
        self.assertEqual(stats["dropped_static"], 1)
        self.assertEqual(stats["entries_out"], 2)
        self.assertGreaterEqual(stats["total_redactions"], 6)
        self.assertEqual(check_leaks(cleaned), [])
        text = json.dumps(cleaned)
        self.assertNotIn("secret123", text)
        self.assertNotIn("dev@example.com", text)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", text)

    def test_extract_endpoints_deduplicates_ids(self) -> None:
        eps = extract_endpoints(_sample_har())
        self.assertEqual(len(eps), 1)
        self.assertEqual(eps[0]["path"], "/v1/users/{id}")
        self.assertEqual(eps[0]["calls"], 2)
        self.assertEqual(eps[0]["statuses"], [200, 201])
        self.assertIn("Endpoint Summary", render_endpoints_markdown(eps, lang="en"))
        self.assertIn("接口摘要", render_endpoints_markdown(eps, lang="zh"))

    def test_mcp_protocol(self) -> None:
        init = handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert init is not None
        self.assertEqual(init["result"]["serverInfo"]["name"], "har-redact")
        self.assertIsNone(handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        tools = handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert tools is not None
        self.assertEqual(len(tools["result"]["tools"]), 3)


if __name__ == "__main__":
    unittest.main()
