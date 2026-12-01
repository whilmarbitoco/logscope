from __future__ import annotations

import re

IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[A-Za-z]{2,}\b")

TIMESTAMP_PATTERNS = [
    re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"),
    re.compile(r"\b\d{2,4}[/-]\d{1,2}[/-]\d{1,4}[ T]\d{2}:\d{2}:\d{2}\b"),
    re.compile(r"\b\d{2}:\d{2}:\d{2}\b"),
]
LEVEL_RE = re.compile(r"\b(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|CRITICAL|ALERT|EMERGENCY)\b", re.IGNORECASE)

def _unique(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))

def extract_fields(raw: str) -> tuple[str | None, str | None, dict[str, list[str]]]:
    timestamp = next((m.group(0) for pattern in TIMESTAMP_PATTERNS if (m := pattern.search(raw))), None)
    level_match = LEVEL_RE.search(raw)
    level = level_match.group(1).upper() if level_match else None
    if level == "WARN":
        level = "WARNING"

    urls = _unique(URL_RE.findall(raw))
    emails = _unique(EMAIL_RE.findall(raw))
    hashes = _unique(HASH_RE.findall(raw))
    ips = _unique(IPV4_RE.findall(raw))
    domains = _unique(DOMAIN_RE.findall(raw))

    # Domains already present inside URLs/emails are retained as indicators but deduplicated.
    fields = {
        "ip_addresses": ips,
        "urls": urls,
        "emails": emails,
        "hashes": hashes,
        "domains": domains,
    }
    return timestamp, level, fields
