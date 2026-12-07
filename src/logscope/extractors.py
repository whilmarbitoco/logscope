from __future__ import annotations

import re
from errno import errorcode as _ERRNO_BY_CODE
from ipaddress import IPv6Address, ip_address
from urllib.parse import parse_qsl, urlsplit

IPV4_RE = re.compile(r"(?<![0-9A-Za-z_.])\d{1,3}(?:\.\d{1,3}){3}(?![0-9A-Za-z_.])")
IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:.])((?:[0-9A-Fa-f]{0,4}:){2,7}(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{0,4})(?:%[A-Za-z0-9_.\-]+)?)(?![0-9A-Fa-f:])"
)
IPV4_PORT_RE = re.compile(r"(?<![0-9A-Za-z_.])(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})(?!\d)")
IPV6_PORT_RE = re.compile(r"\[([0-9A-Fa-f:.]+(?:%[A-Za-z0-9_.\-]+)?)\]:(\d{1,5})(?!\d)")
MAC_RE = re.compile(
    r"(?<![0-9A-Fa-f:.\-])(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:.\-])"
    r"|\b[0-9A-Fa-f]{4}(?:\.[0-9A-Fa-f]{4}){2}\b"
)
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>`\[\]{}]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{128}|[a-fA-F0-9]{96}|[a-fA-F0-9]{64}|[a-fA-F0-9]{56}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[A-Za-z]{2,}\b")
UUID_RE = re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[1-5][0-9A-Fa-f]{3}-[89ABab][0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
HTTP_METHOD_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+(?:https?://|/|\*)")

_MONTH = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)"
TIMESTAMP_PATTERNS = [
    re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"),
    re.compile(r"\b\d{2}/" + _MONTH + r"/\d{4}:\d{2}:\d{2}:\d{2}(?:\s[+-]\d{4})?"),
    re.compile(r"\b" + _MONTH + r"\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"),
    re.compile(r"\b\d{2,4}[/-]\d{1,2}[/-]\d{1,4}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?\b"),
    re.compile(r"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b"),
    re.compile(r"\b\d{4}-\d{2}-\d{2}\b"),
]
EPOCH_RE = re.compile(r"(?<![0-9A-Za-z_])(\d{10}\.\d+|\d{19}|\d{16}|\d{13}|\d{10})(?![0-9A-Za-z_])")

LEVEL_RE = re.compile(r"\b(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|FATAL|SEVERE|ERROR|CRITICAL|ALERT|EMERGENCY)\b", re.IGNORECASE)
_LEVEL_ALIASES = {"WARN": "WARNING", "FATAL": "CRITICAL", "SEVERE": "ERROR"}

HTTP_STATUS_RES = [
    re.compile(r"\b(?:status(?:_code)?|http_status|response_code|response|resp|code)(?:\s*[:=]\s*|\s+)\"?(\d{3})\b", re.IGNORECASE),
    re.compile(r"\bHTTP/\d(?:\.\d)?\s+(\d{3})\b", re.IGNORECASE),
    re.compile(r"\"\s(\d{3})(?=\s|\")"),
]

_ERRNO_RE = re.compile(r"\b(" + "|".join(sorted(set(_ERRNO_BY_CODE.values()), key=len, reverse=True)) + r")\b")
ERROR_CODE_RES = [
    re.compile(r"\b(?:errno|error[_ ]code|err[_ ]?code)\s*[:=]\s*\"?([A-Za-z0-9_.\-]+)", re.IGNORECASE),
    re.compile(r"\bexit(?:\s+code)?\s*(?:[:=]\s*|\s+)(\d{1,3})\b", re.IGNORECASE),
    re.compile(r"\b0x[0-9A-Fa-f]{8}\b"),
    re.compile(r"\bERR_[A-Z0-9]+(?:_[A-Z0-9]+)*\b", re.IGNORECASE),
    re.compile(r"\bE\d{3,5}\b"),
    _ERRNO_RE,
]

# Indicators of possible remote-code-execution / command-execution behaviour in a log line.
# Values are short labels (filterable, e.g. filter rce_indicators contains "pipe_to_shell").
RCE_PATTERNS = [
    ("reverse_shell", re.compile(r"/dev/tcp/|\bbash\s+-[a-z]*i[a-z]*\b[^\n]*>&|\bnc(?:at)?\b[^\n]*(?:\s-[a-z]*e\s|--exec\b)|\bmkfifo\b[^\n]*\bnc\b|\bsocat\b[^\n]*\bexec:", re.IGNORECASE)),
    ("pipe_to_shell", re.compile(r"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python\d*|perl|ruby)\b", re.IGNORECASE)),
    ("powershell_exec", re.compile(r"\bpowershell(?:\.exe)?\b[^\n]*(?:-e(?:ncodedcommand|nc)?\b|-encodedcommand\b|downloadstring|downloadfile|invoke-expression|\biex\b|frombase64string)", re.IGNORECASE)),
    ("interpreter_exec", re.compile(r"\b(?:python\d*|perl|ruby|php|node|osascript)\s+-(?:c|e)\b|\b(?:bash|sh|zsh)\s+-[ci]\b", re.IGNORECASE)),
    ("eval_exec", re.compile(r"\beval\s*\(|\bexec\s*\(|\bsystem\s*\(|\bpopen\s*\(|\bos\.system\s*\(|\bsubprocess\.(?:Popen|call|run|getoutput)\s*\(", re.IGNORECASE)),
    ("decode_exec", re.compile(r"\b(?:base64\s+(?:--decode|-d\b)|certutil\s+-decode\b)[^\n]*(?:\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python\d*|perl)\b|powershell)", re.IGNORECASE)),
    ("command_substitution", re.compile(r"\$\([^)\n]+\)|`[^`\n]+`|\$\{[^}\n]+\}")),
    ("shell_chain", re.compile(r"(?:;|&&|\|\|)\s*(?:sudo\s+)?(?:curl|wget|bash|sh|zsh|python\d*|perl|nc|chmod|chown|whoami|uname)\b", re.IGNORECASE)),
]


def _unique(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))


def _overlaps(span: tuple[int, int], spans: list[tuple[int, int]]) -> bool:
    start, end = span
    return any(start < other_end and other_start < end for other_start, other_end in spans)


def _valid_ipv4(text: str) -> bool:
    parts = text.split(".")
    return len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def _valid_ipv6(text: str) -> bool:
    try:
        return isinstance(ip_address(text), IPv6Address)
    except ValueError:
        if "%" in text:
            try:
                return isinstance(ip_address(text.split("%", 1)[0]), IPv6Address)
            except ValueError:
                return False
        return False


def _valid_epoch(text: str) -> bool:
    try:
        if "." in text:
            seconds = float(text)
        elif len(text) == 10:
            seconds = int(text)
        elif len(text) == 13:
            seconds = int(text) / 1_000
        elif len(text) == 16:
            seconds = int(text) / 1_000_000
        elif len(text) == 19:
            seconds = int(text) / 1_000_000_000
        else:
            return False
    except ValueError:
        return False
    return 946_684_800 <= seconds <= 4_102_444_800  # 2000-01-01 .. 2100-01-01 UTC


def _extract_ips(raw: str, mac_spans: list[tuple[int, int]]) -> tuple[list[str], list[str], list[str]]:
    v6_found: list[tuple[int, int, str]] = []
    for match in IPV6_RE.finditer(raw):
        if _overlaps(match.span(), mac_spans):
            continue
        if _valid_ipv6(match.group(0)):
            v6_found.append((match.start(), 1, match.group(0)))
    v6_spans = [(start, start + len(text)) for start, _, text in v6_found]

    v4_found: list[tuple[int, int, str]] = []
    for match in IPV4_RE.finditer(raw):
        if _overlaps(match.span(), v6_spans):
            continue
        if _valid_ipv4(match.group(0)):
            v4_found.append((match.start(), 0, match.group(0)))

    combined = sorted(v4_found + v6_found, key=lambda item: (item[0], item[1]))
    return (
        _unique([text for _, _, text in combined]),
        _unique([text for _, _, text in v4_found]),
        _unique([text for _, _, text in v6_found]),
    )


def _extract_ip_ports(raw: str) -> list[str]:
    found: list[tuple[int, str]] = []
    for match in IPV4_PORT_RE.finditer(raw):
        ip_text, port_text = match.group(1), match.group(2)
        if _valid_ipv4(ip_text) and 1 <= int(port_text) <= 65_535:
            found.append((match.start(), f"{ip_text}:{port_text}"))
    for match in IPV6_PORT_RE.finditer(raw):
        if _valid_ipv6(match.group(1)) and 1 <= int(match.group(2)) <= 65_535:
            found.append((match.start(), match.group(0)))
    found.sort(key=lambda item: item[0])
    return _unique([text for _, text in found])


def _extract_timestamps(raw: str) -> tuple[str | None, list[str]]:
    matches: list[tuple[int, int, int, str]] = []
    for priority, pattern in enumerate(TIMESTAMP_PATTERNS):
        for match in pattern.finditer(raw):
            matches.append((match.start(), priority, match.end(), match.group(0)))
    for match in EPOCH_RE.finditer(raw):
        if _valid_epoch(match.group(1)):
            matches.append((match.start(), len(TIMESTAMP_PATTERNS), match.end(), match.group(0)))
    matches.sort(key=lambda item: (item[0], item[1], -(item[2] - item[0])))

    accepted: list[tuple[int, str]] = []
    spans: list[tuple[int, int]] = []
    for start, _priority, end, text in matches:
        if _overlaps((start, end), spans):
            continue
        accepted.append((start, text))
        spans.append((start, end))
    accepted.sort(key=lambda item: item[0])
    values = _unique([text for _, text in accepted])
    return (values[0] if values else None), values


def _clean_url(url: str) -> str:
    while url:
        last = url[-1]
        if last in ".,;:!?":
            url = url[:-1]
            continue
        if last == ")" and url.count(")") > url.count("("):
            url = url[:-1]
            continue
        if last == "]" and url.count("]") > url.count("["):
            url = url[:-1]
            continue
        if last == "}" and url.count("}") > url.count("{"):
            url = url[:-1]
            continue
        break
    return url


def _extract_urls(raw: str) -> tuple[list[str], list[str], list[str]]:
    urls = _unique([cleaned for found in URL_RE.findall(raw) if (cleaned := _clean_url(found)) and "://" in cleaned and len(cleaned.split("://", 1)[1]) > 0])
    params: list[str] = []
    keys: list[str] = []
    for url in urls:
        try:
            query = urlsplit(url).query
        except ValueError:
            continue
        for key, value in parse_qsl(query, keep_blank_values=True):
            params.append(f"{key}={value}")
            keys.append(key)
    return urls, _unique(params), _unique(keys)


def _extract_http_status_codes(raw: str) -> list[str]:
    found: list[tuple[int, str]] = []
    for pattern in HTTP_STATUS_RES:
        for match in pattern.finditer(raw):
            code = match.group(1)
            if 100 <= int(code) <= 599:
                found.append((match.start(1), code))
    found.sort(key=lambda item: item[0])
    return _unique([code for _, code in found])


def _extract_error_codes(raw: str) -> list[str]:
    found: list[tuple[int, str]] = []
    for pattern in ERROR_CODE_RES:
        for match in pattern.finditer(raw):
            value = match.group(1) if match.groups() else match.group(0)
            value = value.strip().rstrip(".,;")
            if value:
                found.append((match.start(), value))
    found.sort(key=lambda item: item[0])
    return _unique([value for _, value in found])


def _extract_rce_indicators(raw: str) -> list[str]:
    return [label for label, pattern in RCE_PATTERNS if pattern.search(raw)]


def extract_fields(raw: str) -> tuple[str | None, str | None, dict[str, list[str]]]:
    timestamp, timestamps = _extract_timestamps(raw)

    level_match = LEVEL_RE.search(raw)
    level = level_match.group(1).upper() if level_match else None
    if level is not None:
        level = _LEVEL_ALIASES.get(level, level)

    mac_matches = list(MAC_RE.finditer(raw))
    macs = _unique([match.group(0) for match in mac_matches])
    ips, ipv4s, ipv6s = _extract_ips(raw, [match.span() for match in mac_matches])
    ip_ports = _extract_ip_ports(raw)

    urls, url_params, url_param_keys = _extract_urls(raw)
    emails = _unique(EMAIL_RE.findall(raw))
    hashes = _unique(HASH_RE.findall(raw))
    # Domains already present inside URLs/emails are retained as indicators but deduplicated.
    domains = _unique(DOMAIN_RE.findall(raw))
    uuids = _unique(UUID_RE.findall(raw))
    cves = _unique([match.group(0).upper() for match in CVE_RE.finditer(raw)])
    http_methods = _unique([match.group(1) for match in HTTP_METHOD_RE.finditer(raw)])

    fields = {
        "ip_addresses": ips,
        "ipv4_addresses": ipv4s,
        "ipv6_addresses": ipv6s,
        "ip_ports": ip_ports,
        "urls": urls,
        "url_params": url_params,
        "url_param_keys": url_param_keys,
        "emails": emails,
        "hashes": hashes,
        "domains": domains,
        "timestamps": timestamps,
        "http_status_codes": _extract_http_status_codes(raw),
        "error_codes": _extract_error_codes(raw),
        "rce_indicators": _extract_rce_indicators(raw),
        "uuids": uuids,
        "cve_ids": cves,
        "mac_addresses": macs,
        "http_methods": http_methods,
    }
    return timestamp, level, fields
