"""Sensitive-data scrubber for ModBox VPN crash and error logs (SPEC.md §4.3)."""

from __future__ import annotations

import re
from typing import Iterable

# 1. JSON / key-value secrets
_SECRET_KEYS = (
    r"private_key_passphrase|private_key|pre_shared_key|proxy-authorization|"
    r"x-modbox-ingest-key|x-api-key|authorization|password|auth_str|api_key|"
    r"apikey|secret|token|uuid|auth"
)

# JSON form: "key": "value" (handles escaped quotes inside value)
_JSON_SECRET_RE = re.compile(
    rf'(["\'](?:{_SECRET_KEYS})["\']\s*:\s*["\'])(?:[^"\'\\]|\\.)*(["\'])',
    re.IGNORECASE,
)

# Header / key=value / key: value form (stops at whitespace, comma, semicolon, quote, or closing brace)
_KV_SECRET_RE = re.compile(
    rf'(\b(?:{_SECRET_KEYS})\b\s*[:=]\s*(?:["\']?)?)([^\s,;"\'\}}\]]+)',
    re.IGNORECASE,
)

# 2. Bearer / Basic / Auth headers & API tokens
_AUTH_HEADER_RE = re.compile(
    r"(\b(?:proxy-authorization|authorization)\b\s*[:=]\s*)(?:(?:Basic|Bearer|Digest|Token)\s+)?[^\s,;\"'\}\]]+",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_BASIC_RE = re.compile(r"\bBasic\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_API_TOKEN_RE = re.compile(
    r"\b(?:ghp_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|sk-[A-Za-z0-9_-]+)\b"
)

# 3. Inline URL credentials: http(s)://user:pass@ -> http(s)://<REDACTED>@
_INLINE_URL_CREDS_RE = re.compile(r"(https?://)[^\s:@]+:[^\s@]+@", re.IGNORECASE)

# 4. Proxy / VPN URIs: <scheme>://... -> <scheme>://<REDACTED>
_PROXY_URI_RE = re.compile(
    r"\b(vless|vmess|trojan|ssr|ss|hysteria2|hy2|tuic|wg|ssh)://[^\s\"'<>\)\]]+",
    re.IGNORECASE,
)

# 5. Email addresses -> <REDACTED_EMAIL>
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

# 6. Windows user profile paths: C:\Users\<name> -> C:\Users\<REDACTED>
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:[/\\]Users[/\\])[^\\/\s\"'<>]+",
    re.IGNORECASE,
)


def scrub_text(text: str | None) -> str:
    """Redact all sensitive data categories from text before disk write or upload."""
    if not text:
        return ""
    out = str(text)
    # Order matters: inline URL creds and proxy URIs before generic email/KV rules
    out = _INLINE_URL_CREDS_RE.sub(r"\1<REDACTED>@", out)
    out = _PROXY_URI_RE.sub(r"\1://<REDACTED>", out)
    out = _AUTH_HEADER_RE.sub(r"\1<REDACTED>", out)
    out = _BEARER_RE.sub("Bearer <REDACTED>", out)
    out = _BASIC_RE.sub("Basic <REDACTED>", out)
    out = _API_TOKEN_RE.sub("<REDACTED>", out)
    out = _JSON_SECRET_RE.sub(r"\1<REDACTED>\2", out)
    out = _KV_SECRET_RE.sub(r"\1<REDACTED>", out)
    out = _EMAIL_RE.sub("<REDACTED_EMAIL>", out)
    out = _WIN_USER_PATH_RE.sub(r"\1<REDACTED>", out)
    return out


def scrub_lines(lines: Iterable[str]) -> list[str]:
    """Scrub a sequence of log lines."""
    return [scrub_text(line) for line in lines]
