"""Deterministic HAR traffic redactor, leak detector, and minimal endpoint schema extractor."""

from __future__ import annotations

import copy
import json
import math
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-id",
    "x-access-token",
    "x-amz-security-token",
}
SENSITIVE_KEYS = {
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "sig",
    "signature",
    "auth",
    "session",
    "sessionid",
    "jwt",
    "csrf",
}
STATIC_EXT_RE = re.compile(r"\.(?:png|jpe?g|gif|webp|svg|ico|woff2?|ttf|otf|css|map|mp4|webm|mp3)(?:\?|$)", re.I)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b")
KEY_RE = re.compile(r"\b(?:sk-ant-[A-Za-z0-9_-]{10,}|sk-[A-Za-z0-9_-]{16,}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]{8,}", re.I)
UUID_SEG_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
INT_SEG_RE = re.compile(r"^\d{2,}$")


def estimate_tokens(text: str) -> int:
    return int(math.ceil(len(text) / 4.0)) if text else 0


def _scrub_text(text: str, counts: dict[str, int], *, redact_emails: bool = True) -> str:
    if not text:
        return text
    text, n = JWT_RE.subn("[REDACTED_JWT]", text)
    if n:
        counts["jwt"] = counts.get("jwt", 0) + n
    text, n = KEY_RE.subn("[REDACTED_KEY]", text)
    if n:
        counts["api_key"] = counts.get("api_key", 0) + n
    text, n = BEARER_RE.subn(r"\1[REDACTED_TOKEN]", text)
    if n:
        counts["bearer"] = counts.get("bearer", 0) + n
    if redact_emails:
        text, n = EMAIL_RE.subn("[REDACTED_EMAIL]", text)
        if n:
            counts["email"] = counts.get("email", 0) + n
    return text


def _scrub_url(raw_url: str, counts: dict[str, int], *, redact_emails: bool = True) -> str:
    try:
        parsed = urlparse(raw_url)
    except ValueError:
        return _scrub_text(raw_url, counts, redact_emails=redact_emails)
    if not parsed.query:
        return _scrub_text(raw_url, counts, redact_emails=redact_emails)
    q_pairs = []
    for k, v in parse_qsl(parsed.query, keep_blank_values=True):
        if k.lower() in SENSITIVE_KEYS and v:
            counts["query_param"] = counts.get("query_param", 0) + 1
            q_pairs.append((k, "[REDACTED]"))
        else:
            q_pairs.append((k, _scrub_text(v, counts, redact_emails=redact_emails)))
    rebuilt = urlunparse(parsed._replace(query=urlencode(q_pairs, doseq=True)))
    return rebuilt


def _scrub_json_obj(obj: Any, counts: dict[str, int], *, redact_emails: bool = True) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).lower() in SENSITIVE_KEYS and v not in (None, "", "[REDACTED]"):
                counts["json_field"] = counts.get("json_field", 0) + 1
                out[k] = "[REDACTED]"
            else:
                out[k] = _scrub_json_obj(v, counts, redact_emails=redact_emails)
        return out
    if isinstance(obj, list):
        return [_scrub_json_obj(item, counts, redact_emails=redact_emails) for item in obj]
    if isinstance(obj, str):
        return _scrub_text(obj, counts, redact_emails=redact_emails)
    return obj


def _is_static_entry(entry: dict[str, Any]) -> bool:
    req = entry.get("request") or {}
    resp = entry.get("response") or {}
    url = str(req.get("url") or "")
    mime = str(((resp.get("content") or {}).get("mimeType")) or "").lower()
    if STATIC_EXT_RE.search(url):
        return True
    if any(mime.startswith(p) for p in ("image/", "font/", "audio/", "video/", "text/css")):
        return True
    return False


def _normalize_path(path: str) -> str:
    segs = []
    for seg in path.split("/"):
        if UUID_SEG_RE.match(seg):
            segs.append("{uuid}")
        elif INT_SEG_RE.match(seg):
            segs.append("{id}")
        else:
            segs.append(seg)
    return "/".join(segs) or "/"


def redact_har(
    har_data: dict[str, Any],
    *,
    drop_static: bool = True,
    redact_emails: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (sanitized_har, stats) with credentials, cookies, and static bloat removed."""
    raw_str = json.dumps(har_data, ensure_ascii=False)
    cleaned = copy.deepcopy(har_data)
    log = cleaned.setdefault("log", {})
    entries = log.get("entries") or []
    counts: dict[str, int] = {}
    kept_entries: list[dict[str, Any]] = []
    dropped_static = 0

    for entry in entries:
        if drop_static and _is_static_entry(entry):
            dropped_static += 1
            continue
        req = entry.get("request") or {}
        resp = entry.get("response") or {}

        if req.get("url"):
            req["url"] = _scrub_url(str(req["url"]), counts, redact_emails=redact_emails)
        for hdr_list in (req.get("headers") or [], resp.get("headers") or []):
            for h in hdr_list:
                name = str(h.get("name") or "").lower()
                if name in SENSITIVE_HEADERS:
                    if h.get("value") not in (None, "", "[REDACTED]"):
                        counts["header"] = counts.get("header", 0) + 1
                    h["value"] = "[REDACTED]"
                elif h.get("value"):
                    h["value"] = _scrub_text(str(h["value"]), counts, redact_emails=redact_emails)

        if req.get("cookies"):
            counts["cookie"] = counts.get("cookie", 0) + len(req["cookies"])
            req["cookies"] = []
        if resp.get("cookies"):
            counts["cookie"] = counts.get("cookie", 0) + len(resp["cookies"])
            resp["cookies"] = []
        if req.get("queryString"):
            for qp in req["queryString"]:
                if str(qp.get("name") or "").lower() in SENSITIVE_KEYS and qp.get("value") not in (None, "", "[REDACTED]"):
                    counts["query_param"] = counts.get("query_param", 0) + 1
                    qp["value"] = "[REDACTED]"
                elif qp.get("value"):
                    qp["value"] = _scrub_text(str(qp["value"]), counts, redact_emails=redact_emails)

        post = req.get("postData") or {}
        if isinstance(post.get("text"), str) and post["text"]:
            try:
                parsed_body = json.loads(post["text"])
                post["text"] = json.dumps(_scrub_json_obj(parsed_body, counts, redact_emails=redact_emails), ensure_ascii=False)
            except json.JSONDecodeError:
                post["text"] = _scrub_text(post["text"], counts, redact_emails=redact_emails)

        content = resp.get("content") or {}
        if isinstance(content.get("text"), str) and content["text"]:
            if content.get("encoding") == "base64" and len(content["text"]) > 256:
                content["text"] = "[STRIPPED_BASE64]"
                counts["base64_blob"] = counts.get("base64_blob", 0) + 1
            else:
                try:
                    parsed_resp = json.loads(content["text"])
                    content["text"] = json.dumps(_scrub_json_obj(parsed_resp, counts, redact_emails=redact_emails), ensure_ascii=False)
                except json.JSONDecodeError:
                    content["text"] = _scrub_text(content["text"], counts, redact_emails=redact_emails)
        kept_entries.append(entry)

    log["entries"] = kept_entries
    clean_str = json.dumps(cleaned, ensure_ascii=False)
    stats = {
        "entries_in": len(entries),
        "entries_out": len(kept_entries),
        "dropped_static": dropped_static,
        "redactions": counts,
        "total_redactions": sum(counts.values()),
        "raw_tokens": estimate_tokens(raw_str),
        "sanitized_tokens": estimate_tokens(clean_str),
        "token_savings_pct": round((1 - estimate_tokens(clean_str) / estimate_tokens(raw_str)) * 100, 1) if estimate_tokens(raw_str) else 0.0,
    }
    return cleaned, stats


def extract_endpoints(har_data: dict[str, Any], *, drop_static: bool = True) -> list[dict[str, Any]]:
    """Deduplicate normalized HTTP endpoints and summarize methods, statuses, and JSON keys."""
    sanitized, _ = redact_har(har_data, drop_static=drop_static)
    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for entry in (sanitized.get("log") or {}).get("entries") or []:
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        method = str(req.get("method") or "GET").upper()
        parsed = urlparse(str(req.get("url") or ""))
        host = parsed.netloc or "unknown"
        norm_path = _normalize_path(parsed.path)
        key = (method, host, norm_path)
        rec = grouped.setdefault(
            key,
            {"method": method, "host": host, "path": norm_path, "calls": 0, "statuses": [], "query_params": [], "req_keys": [], "resp_keys": []},
        )
        rec["calls"] += 1
        st = resp.get("status")
        if st is not None and st not in rec["statuses"]:
            rec["statuses"].append(st)
        for qk, _ in parse_qsl(parsed.query, keep_blank_values=True):
            if qk not in rec["query_params"]:
                rec["query_params"].append(qk)
        post_text = (req.get("postData") or {}).get("text") or ""
        if isinstance(post_text, str) and post_text.strip().startswith("{"):
            try:
                obj = json.loads(post_text)
                if isinstance(obj, dict):
                    for k in obj.keys():
                        if k not in rec["req_keys"]:
                            rec["req_keys"].append(k)
            except json.JSONDecodeError:
                pass
        resp_text = (resp.get("content") or {}).get("text") or ""
        if isinstance(resp_text, str) and resp_text.strip().startswith("{"):
            try:
                obj = json.loads(resp_text)
                if isinstance(obj, dict):
                    for k in obj.keys():
                        if k not in rec["resp_keys"]:
                            rec["resp_keys"].append(k)
            except json.JSONDecodeError:
                pass
    return sorted(grouped.values(), key=lambda r: (r["host"], r["path"], r["method"]))


def check_leaks(har_data: dict[str, Any]) -> list[dict[str, str]]:
    """Detect unredacted credentials, cookies, JWTs, or API keys in a HAR structure."""
    findings: list[dict[str, str]] = []
    for idx, entry in enumerate((har_data.get("log") or {}).get("entries") or []):
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = str(req.get("url") or "")
        parsed = urlparse(url)
        safe_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"[:80] if parsed.scheme else url.split("?", 1)[0][:80]
        for h in (req.get("headers") or []) + (resp.get("headers") or []):
            name = str(h.get("name") or "")
            val = str(h.get("value") or "")
            if name.lower() in SENSITIVE_HEADERS and val and not val.startswith("[REDACTED"):
                findings.append({"entry": str(idx), "kind": "header", "field": name, "url": safe_url})
        if req.get("cookies") or resp.get("cookies"):
            findings.append({"entry": str(idx), "kind": "cookie", "field": "cookies", "url": safe_url})
        for qk, qv in parse_qsl(parsed.query, keep_blank_values=True):
            if qk.lower() in SENSITIVE_KEYS and qv and not qv.startswith("[REDACTED"):
                findings.append({"entry": str(idx), "kind": "query_param", "field": qk, "url": safe_url})
        blob = f"{(req.get('postData') or {}).get('text') or ''} {(resp.get('content') or {}).get('text') or ''}"
        if JWT_RE.search(blob):
            findings.append({"entry": str(idx), "kind": "jwt", "field": "body", "url": safe_url})
        if KEY_RE.search(blob):
            findings.append({"entry": str(idx), "kind": "api_key", "field": "body", "url": safe_url})
    return findings


def render_endpoints_markdown(endpoints: list[dict[str, Any]], *, lang: str = "en") -> str:
    if lang == "zh":
        lines = ["# har-redact 接口摘要", "", "| 方法 | Host | 规范化路径 | 调用次数 | 状态码 | 查询参数 | 请求键 | 响应键 |", "| --- | --- | --- | ---: | --- | --- | --- | --- |"]
    else:
        lines = ["# har-redact Endpoint Summary", "", "| Method | Host | Normalized Path | Calls | Status | Query | Req Keys | Resp Keys |", "| --- | --- | --- | ---: | --- | --- | --- | --- |"]
    for ep in endpoints:
        lines.append(
            f"| `{ep['method']}` | `{ep['host']}` | `{ep['path']}` | {ep['calls']} | "
            f"{', '.join(map(str, ep['statuses'])) or '—'} | "
            f"{', '.join(ep['query_params']) or '—'} | "
            f"{', '.join(ep['req_keys'][:6]) or '—'} | "
            f"{', '.join(ep['resp_keys'][:6]) or '—'} |"
        )
    return "\n".join(lines) + "\n"
