from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from datetime import datetime
from errno import errorcode as _ERRNO_BY_CODE
from ipaddress import IPv6Address, ip_address, ip_network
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
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>`{}]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{128}|[a-fA-F0-9]{96}|[a-fA-F0-9]{64}|[a-fA-F0-9]{56}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[A-Za-z]{2,}\b")
UUID_RE = re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[1-5][0-9A-Fa-f]{3}-[89ABab][0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
HTTP_METHOD_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+(?:https?://|/|\*)")
REQUEST_PATH_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+([^\s\"']+)")
COMBINED_LOG_RE = re.compile(r'"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+[^"]*"\s+\d{3}\s+\S+\s+"[^"]*"\s+"([^"]*)"')
CIDR_RE = re.compile(r"(?<![0-9A-Fa-f:.])((?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:.]+)/\d{1,3})(?![0-9A-Fa-f:])")
SYSLOG_PRI_RE = re.compile(r"^\s*<(\d{1,3})>")
_FILE_EXTENSIONS = {
    "exe", "dll", "so", "dylib", "sh", "bash", "zsh", "py", "pyc", "pl", "rb",
    "php", "js", "ts", "java", "class", "jar", "war", "c", "cpp", "h", "go",
    "txt", "log", "json", "xml", "html", "htm", "csv", "md", "pdf", "zip",
    "tar", "gz", "bz2", "xz", "7z", "doc", "docx", "xls", "xlsx", "ppt",
    "pptx", "yml", "yaml", "toml", "ini", "conf", "cfg", "bat", "cmd", "ps1",
    "o", "a", "bin", "dat", "db", "sqlite",
}

_MONTH = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)"
TIMESTAMP_PATTERNS = [
    re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"),
    re.compile(r"\b\d{2}/" + _MONTH + r"/\d{4}:\d{2}:\d{2}:\d{2}(?:\s[+-]\d{4})?"),
    re.compile(r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),?\s+\d{1,2}\s+" + _MONTH + r"\s+\d{4}\s+\d{2}:\d{2}:\d{2}(?:\s+(?:GMT|UTC|[+-]\d{4}))?\b"),
    re.compile(r"\b" + _MONTH + r"\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"),
    re.compile(r"\b\d{2,4}[/.\-]\d{1,2}[/.\-]\d{1,4}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?\b"),
    re.compile(r"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b"),
    re.compile(r"\b\d{4}-\d{2}-\d{2}\b"),
]
EPOCH_RE = re.compile(r"(?<![0-9A-Za-z_])(\d{10}\.\d+|\d{19}|\d{16}|\d{13}|\d{10})(?![0-9A-Za-z_])")

LEVEL_RE = re.compile(r"\b(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|FATAL|SEVERE|ERR|ERROR|CRITICAL|ALERT|EMERGENCY)\b", re.IGNORECASE)
_LEVEL_ALIASES = {"WARN": "WARNING", "ERR": "ERROR", "FATAL": "CRITICAL", "SEVERE": "ERROR"}

HTTP_STATUS_RES = [
    re.compile(r"\b(?:status(?:_code)?|http_status|response_code|response|resp|code)(?:\s*[:=]\s*|\s+)\"?(\d{3})\b", re.IGNORECASE),
    re.compile(r"\bHTTP/\d(?:\.\d)?\s+(\d{3})\b", re.IGNORECASE),
    re.compile(r"\"\s(\d{3})(?=\s|\")"),
]

_ERRNO_RE = re.compile(r"\b(" + "|".join(sorted(set(_ERRNO_BY_CODE.values()), key=len, reverse=True)) + r")\b")
ERROR_CODE_RES = [
    re.compile(r"\b(?:errno|error[_ ]code|err[_ ]?code)(?:\s*[:=]\s*|\s+)\"?([A-Za-z0-9_.\-]+)", re.IGNORECASE),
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


_TIMESTAMP_VALIDATION_FORMATS = [
    "%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S",
    "%a, %d %b %Y %H:%M:%S %z", "%a, %d %b %Y %H:%M:%S",
    "%d %b %Y %H:%M:%S %z", "%d %b %Y %H:%M:%S",
    "%Y/%m/%d %H:%M:%S.%f", "%Y/%m/%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S",
    "%m/%d/%Y %H:%M:%S.%f", "%m/%d/%Y %H:%M:%S",
    "%d/%m/%Y %H:%M:%S.%f", "%d/%m/%Y %H:%M:%S",
    "%Y/%m/%d", "%m/%d/%Y", "%d/%m/%Y",
    "%Y.%m.%d %H:%M:%S", "%Y.%m.%d",
    "%d.%m.%Y %H:%M:%S", "%d.%m.%Y",
    "%m.%d.%Y %H:%M:%S", "%m.%d.%Y",
]
_MONTH_DAYS = {"Jan": 31, "Feb": 29, "Mar": 31, "Apr": 30, "May": 31, "Jun": 30,
               "Jul": 31, "Aug": 31, "Sep": 30, "Oct": 31, "Nov": 30, "Dec": 31}


@lru_cache(maxsize=8192)
def _valid_timestamp_text(text: str) -> bool:
    """Validate a regex timestamp candidate by actually parsing it."""
    value = " ".join(str(text).strip().split())
    if not value:
        return False
    if EPOCH_RE.match(value):
        return _valid_epoch(value)
    time_only = re.fullmatch(r"(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?", value)
    if time_only:
        hour, minute, second = (int(part) for part in time_only.groups())
        return hour <= 23 and minute <= 59 and second <= 59
    syslog = re.fullmatch(_MONTH + r"\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})", value)
    if syslog:
        month_name = value.split()[0].rstrip(",")
        if month_name == "Sept":
            month_name = "Sep"
        day, hour, minute, second = (int(part) for part in syslog.groups())
        return 1 <= day <= _MONTH_DAYS.get(month_name, 31) and hour <= 23 and minute <= 59 and second <= 59
    # No supported timestamp format contains '=' or lacks a digit; bail out
    # before the strptime loop so key=value tokens and plain words are cheap.
    if "=" in value:
        return False
    if not any(char.isdigit() for char in value):
        return False

    iso_candidate = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        datetime.fromisoformat(iso_candidate)
        return True
    except ValueError:
        pass
    normalized = re.sub(r"\bSept\b", "Sep", value)
    normalized = re.sub(r"\s(GMT|UTC)$", " +0000", normalized)
    for fmt in _TIMESTAMP_VALIDATION_FORMATS:
        try:
            datetime.strptime(normalized, fmt)
            return True
        except ValueError:
            continue
    return False


_TIMESTAMP_LABELS = {"ts", "timestamp", "time", "event_time", "eventtime", "created_at", "created", "datetime", "date", "log_time", "epoch"}
_LEVEL_LABELS = {"level", "severity", "sev", "priority", "prio", "log_level", "level_name", "severity_name"}
_STATUS_LABELS = {"status", "status_code", "statuscode", "http_status", "httpstatus", "response_code", "resp_code", "code"}
_ERROR_LABELS = {"error_code", "errorcode", "err_code", "errno", "errorno"}
_IP_LABELS = {"src_ip", "source_ip", "client_ip", "remote_addr", "remote_ip", "clientip", "src", "source", "dst_ip", "dest_ip", "destination_ip", "ip", "host_ip"}
_URL_LABELS = {"url", "uri", "href", "request_uri", "request_url", "target_url"}
_PATH_LABELS = {"path", "request_path", "request_uri", "uri", "url"}
_UA_LABELS = {"user_agent", "useragent", "ua"}
_KNOWN_LABELS = (_TIMESTAMP_LABELS | _LEVEL_LABELS | _STATUS_LABELS | _ERROR_LABELS
                | _IP_LABELS | _URL_LABELS | _PATH_LABELS | _UA_LABELS)

_SYSLOG_LEVELS = ["EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"]
_LEVEL_VALUE_ALIASES = {
    "ERR": "ERROR", "INFORMATION": "INFO", "WARN": "WARNING",
    "FATAL": "CRITICAL", "SEVERE": "ERROR", "CRIT": "CRITICAL", "EMERG": "EMERGENCY",
}
_CANONICAL_LEVELS = {"TRACE", "DEBUG", "INFO", "NOTICE", "WARNING", "ERROR", "CRITICAL", "ALERT", "EMERGENCY"}
_PYTHON_LEVELS = {10: "DEBUG", 20: "INFO", 30: "WARNING", 40: "ERROR", 50: "CRITICAL"}


def _normalize_label(key: str) -> str:
    normalized = str(key).strip().lower().lstrip("@").replace("-", "_")
    return normalized.rsplit(".", 1)[-1].strip()


def _flatten_json(value, prefix: str, out: dict[str, list]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            _flatten_json(item, f"{prefix}.{key}" if prefix else str(key), out)
    elif isinstance(value, list):
        for item in value:
            _flatten_json(item, prefix, out)
    else:
        out.setdefault(prefix, []).append(value)


def _structured_labelled_values(raw: str) -> dict[str, list]:
    """Labelled values from JSON-object lines or logfmt/key=value tokens."""
    structured: dict[str, list] = {}
    stripped = raw.strip()
    parsed = None
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except (json.JSONDecodeError, ValueError):
            parsed = None
    if isinstance(parsed, dict):
        flat: dict[str, list] = {}
        _flatten_json(parsed, "", flat)
        for full_key, values in flat.items():
            label = _normalize_label(full_key)
            if label in _KNOWN_LABELS:
                structured.setdefault(label, []).extend(values)
        return structured
    tokens = _fast_split(raw)
    for token in tokens:
        if "=" not in token:
            continue
        key, _, value = token.partition("=")
        label = _normalize_label(key)
        if label in _KNOWN_LABELS:
            structured.setdefault(label, []).append(value.strip("\"'"))
    return structured


def _normalize_level_value(value, label: str) -> str | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) or (isinstance(value, str) and re.fullmatch(r"-?\d+(?:\.\d+)?", value.strip())):
        try:
            number = int(float(value))
        except (TypeError, ValueError):
            return None
        if label == "priority" and 0 <= number <= 191:
            return _SYSLOG_LEVELS[number % 8]
        if label in {"severity", "sev", "prio"} and 0 <= number <= 7:
            return _SYSLOG_LEVELS[number]
        if label in _LEVEL_LABELS and number in _PYTHON_LEVELS:
            return _PYTHON_LEVELS[number]
        return None
    text = str(value).strip().strip("\"'").upper()
    text = re.split(r"[^A-Z]", text)[0] if text else ""
    if not text:
        return None
    text = _LEVEL_VALUE_ALIASES.get(text, text)
    return text if text in _CANONICAL_LEVELS else None


def _structured_timestamp(structured: dict[str, list]) -> str | None:
    for label, values in structured.items():
        if label not in _TIMESTAMP_LABELS:
            continue
        for value in values:
            if isinstance(value, bool):
                continue
            text = str(value).strip()
            if _valid_timestamp_text(text):
                return text
    return None


def _structured_level(structured: dict[str, list]) -> str | None:
    for label, values in structured.items():
        if label not in _LEVEL_LABELS:
            continue
        for value in values:
            normalized = _normalize_level_value(value, label)
            if normalized is not None:
                return normalized
    return None


def _structured_status_codes(structured: dict[str, list]) -> list[str]:
    codes: list[str] = []
    for label, values in structured.items():
        if label not in _STATUS_LABELS:
            continue
        for value in values:
            match = re.search(r"\b(\d{3})\b", str(value))
            if match and 100 <= int(match.group(1)) <= 599:
                codes.append(match.group(1))
    return _unique(codes)


def _structured_error_codes(structured: dict[str, list]) -> list[str]:
    errno_names = set(_ERRNO_BY_CODE.values())
    codes: list[str] = []
    for label, values in structured.items():
        if label not in _ERROR_LABELS:
            continue
        for value in values:
            text = str(value).strip().strip("\"'")
            if not text:
                continue
            if re.fullmatch(r"\d+|0[xX][0-9A-Fa-f]+|ERR_[A-Z0-9_]+|E\d{3,5}", text, re.IGNORECASE) or text.upper() in errno_names:
                codes.append(text)
    return _unique(codes)


def _structured_user_agents(structured: dict[str, list]) -> list[str]:
    agents: list[str] = []
    for label, values in structured.items():
        if label in _UA_LABELS:
            for value in values:
                text = str(value).strip().strip("\"'")
                if text:
                    agents.append(text)
    return agents



@dataclass
class SourceProfile:
    """Per-source extraction context learned or loaded for one log file."""

    date_order: str | None = None  # "MDY" | "DMY"
    reference_year: int | None = None
    position_hints: dict[str, dict[int, str]] = field(default_factory=dict)
    suppressions: dict[str, set[str]] = field(default_factory=dict)
    extra_patterns: dict[str, list[str]] = field(default_factory=dict)
    _extra_compiled: dict[str, list] = field(default_factory=dict, repr=False)


_STRIP_PROFILE_CHARS = "\"'[](){}<>,;"

_EMPTY_VALUES: list[str] = []


def _rfc5424_match(raw: str):
    match = re.match(r"^\s*<(\d{1,3})>1\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$", raw.strip())
    return match


def _parse_rfc5424(raw: str) -> dict | None:
    match = _rfc5424_match(raw)
    if not match:
        return None
    timestamp = match.group(2)
    if timestamp == "-" or not _valid_timestamp_text(timestamp):
        timestamp = None
    return {"timestamp": timestamp, "level": _SYSLOG_LEVELS[int(match.group(1)) % 8], "labelled": {}}


_CEF_RE = re.compile(r"^CEF:\d+\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|([^|]*)\|([^|]*)\|(.*)$")


def _parse_cef(raw: str) -> dict | None:
    match = _CEF_RE.match(raw.strip())
    if not match:
        return None
    severity_text = match.group(2).strip()
    level = _normalize_level_value(severity_text, "level")
    if level is None:
        number_match = re.search(r"\d+", severity_text)
        if number_match:
            severity = int(number_match.group(0))
            if severity <= 3:
                level = "INFO"
            elif severity <= 6:
                level = "WARNING"
            elif severity <= 8:
                level = "ERROR"
            else:
                level = "CRITICAL"
    labelled: dict[str, list] = {}
    extension = match.group(3)
    for kv in re.finditer(r"([A-Za-z][A-Za-z0-9_]*)=((?:(?!\s[A-Za-z][A-Za-z0-9_]*=).)*?)(?=\s[A-Za-z][A-Za-z0-9_]*=|$)", extension):
        label = _normalize_label(kv.group(1))
        if label in _KNOWN_LABELS:
            labelled.setdefault(label, []).append(kv.group(2).strip())
    return {"timestamp": None, "level": level, "labelled": labelled}


def _special_format(raw: str) -> dict | None:
    return _parse_rfc5424(raw) or _parse_cef(raw)


def _fast_split(raw: str) -> list[str]:
    """Split a log line into tokens, avoiding shlex when there is nothing to quote."""
    if '"' not in raw and "'" not in raw and "\\" not in raw:
        return raw.split()
    try:
        return shlex.split(raw)
    except ValueError:
        return raw.split()


def _profile_tokens(raw: str) -> list[str]:
    return _fast_split(raw)


def _strip_profile_token(token: str) -> str:
    return token.strip(_STRIP_PROFILE_CHARS)


def _profile_token_value(token: str) -> str:
    text = _strip_profile_token(token)
    if "=" in text:
        prefix, _, suffix = text.partition("=")
        if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.\-]*", prefix) and suffix:
            return suffix
    return text


@lru_cache(maxsize=16384)
def _mask_profile_token(token: str) -> str:
    text = _strip_profile_token(token)
    if not text:
        return "<EMPTY>"
    if _valid_ipv4(text) or _valid_ipv6(text):
        return "<IP>"
    if EMAIL_RE.fullmatch(text):
        return "<EMAIL>"
    if UUID_RE.fullmatch(text):
        return "<UUID>"
    if _valid_url(text):
        return "<URL>"
    if _valid_timestamp_text(text):
        return "<TS>"
    if MAC_RE.fullmatch(text):
        return "<MAC>"
    if re.fullmatch(r"[0-9A-Fa-f]{32,128}", text):
        return "<HASH>"
    if re.fullmatch(r"[0-9A-Fa-f]{16,}", text):
        return "<HEX>"
    masked = re.sub(r"\d+", "#", text.lower())
    return masked[:64] or "<EMPTY>"


def _token_field_type(token: str) -> str | None:
    text = _profile_token_value(token)
    if not text:
        return None
    if _valid_ipv4(text):
        return "ipv4_addresses"
    if _valid_ipv6(text):
        return "ipv6_addresses"
    if _valid_timestamp_text(text):
        return "timestamps"
    if _normalize_level_value(text, "level") is not None:
        return "level"
    if _valid_url(text):
        return "urls"
    if EMAIL_RE.fullmatch(text):
        return "emails"
    if UUID_RE.fullmatch(text):
        return "uuids"
    if MAC_RE.fullmatch(text):
        return "mac_addresses"
    if HASH_RE.fullmatch(text):
        return "hashes"
    return None


def _profile_group_key(tokens: list[str]) -> str:
    return "\x1f".join(_mask_profile_token(token) for token in tokens[:4])


def _build_position_hints(raw_lines: list[str]) -> dict[str, dict[int, str]]:
    groups: dict[str, list[list[str]]] = {}
    for raw in raw_lines:
        tokens = _profile_tokens(raw)
        if len(tokens) < 2:
            continue
        groups.setdefault(_profile_group_key(tokens), []).append(tokens)
    hints: dict[str, dict[int, str]] = {}
    for key, token_lists in groups.items():
        if len(token_lists) < 3:
            continue
        max_pos = min(8, min(len(tokens) for tokens in token_lists))
        group_hints: dict[int, str] = {}
        for pos in range(max_pos):
            counts: dict[str, int] = {}
            for tokens in token_lists:
                field_type = _token_field_type(tokens[pos])
                if field_type:
                    counts[field_type] = counts.get(field_type, 0) + 1
            if counts:
                best_type, best_count = max(counts.items(), key=lambda item: item[1])
                if best_count / len(token_lists) >= 0.8:
                    group_hints[pos] = best_type
        if group_hints:
            hints[key] = group_hints
    return hints


def build_source_profile(raw_lines, source_path=None, saved: dict | None = None) -> SourceProfile:
    sample = list(raw_lines)[:5000]
    mdy_votes = dmy_votes = 0
    for raw in sample:
        for match in re.finditer(r"\b(\d{1,2})[/-](\d{1,2})[/-](\d{2,4})\b", raw):
            first, second = int(match.group(1)), int(match.group(2))
            if first > 12 and second <= 12:
                dmy_votes += 1
            elif second > 12 and first <= 12:
                mdy_votes += 1
    date_order = None
    if dmy_votes > mdy_votes:
        date_order = "DMY"
    elif mdy_votes > dmy_votes:
        date_order = "MDY"

    reference_year = None
    if source_path is not None:
        try:
            reference_year = datetime.fromtimestamp(Path(source_path).stat().st_mtime).year
        except OSError:
            reference_year = None
    if reference_year is None:
        reference_year = datetime.now().year

    suppressions: dict[str, set[str]] = {}
    extra_patterns: dict[str, list[str]] = {}
    if saved:
        if saved.get("date_order") in {"MDY", "DMY"}:
            date_order = saved["date_order"]
        if isinstance(saved.get("reference_year"), int):
            reference_year = saved["reference_year"]
        for field_name, values in (saved.get("suppressions") or {}).items():
            if isinstance(values, list):
                suppressions[str(field_name).lower()] = {str(v) for v in values}
        for field_name, patterns in (saved.get("extra_patterns") or {}).items():
            if isinstance(patterns, list):
                extra_patterns[str(field_name)] = [str(pat) for pat in patterns]

    return SourceProfile(
        date_order=date_order,
        reference_year=reference_year,
        position_hints=_build_position_hints(sample),
        suppressions=suppressions,
        extra_patterns=extra_patterns,
    )


def profile_sidecar_path(source_path) -> Path:
    return Path(str(source_path) + ".logscope.json")


def load_saved_profile_data(source_path) -> dict:
    try:
        sidecar = profile_sidecar_path(source_path)
        if sidecar.is_file():
            data = json.loads(sidecar.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}
    return {}


def save_source_profile(source_path, profile: SourceProfile) -> Path | None:
    if source_path is None:
        return None
    sidecar = profile_sidecar_path(source_path)
    data = {
        "date_order": profile.date_order,
        "reference_year": profile.reference_year,
        "suppressions": {key: sorted(values) for key, values in sorted(profile.suppressions.items())},
        "extra_patterns": profile.extra_patterns,
    }
    sidecar.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return sidecar


def default_config_data() -> dict:
    """Starter cwd config (`logscope.json`) generated by --config-gen."""
    return {
        "_comment": (
            "LogScope defaults for logs opened from this directory. "
            'date_order: "MDY" | "DMY" | null (auto-detect per file). '
            "reference_year: int | null (log file modification year). "
            "suppressions: field -> exact values to hide. "
            "extra_patterns: field -> regex list (capture group 1 or whole match is added to that field)."
        ),
        "date_order": None,
        "reference_year": None,
        "suppressions": {},
        "extra_patterns": {},
    }


def write_default_config(path, force: bool = False) -> Path:
    """Write the starter config to *path*, refusing to overwrite unless forced."""
    target = Path(path)
    if target.exists() and not force:
        raise FileExistsError(f"config already exists: {target}")
    target.write_text(json.dumps(default_config_data(), indent=2) + "\n", encoding="utf-8")
    return target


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
            if _valid_timestamp_text(match.group(0)):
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


def _valid_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if parts.scheme.lower() not in {"http", "https", "ftp"}:
        return False
    try:
        hostname = parts.hostname
        _port = parts.port
    except ValueError:
        return False
    if not hostname:
        return False
    host = hostname.lower()
    try:
        ip_address(host)
        return True
    except ValueError:
        pass
    if re.fullmatch(r"[0-9.]+", host):
        return False  # dotted-numeric host that is not a valid IP
    if len(host) > 253:
        return False
    labels = [label for label in host.rstrip(".").split(".") if label]
    return bool(labels) and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?", label) for label in labels)


def _extract_urls(raw: str) -> tuple[list[str], list[str], list[str], list[tuple[int, int]]]:
    urls: list[str] = []
    spans: list[tuple[int, int]] = []
    for match in URL_RE.finditer(raw):
        cleaned = _clean_url(match.group(0))
        if cleaned and "://" in cleaned and _valid_url(cleaned):
            urls.append(cleaned)
            spans.append((match.start(), match.start() + len(cleaned)))
    urls = _unique(urls)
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
    return urls, _unique(params), _unique(keys), spans


def _extract_cidrs(raw: str) -> list[str]:
    found: list[tuple[int, str]] = []
    for match in CIDR_RE.finditer(raw):
        candidate = match.group(1)
        try:
            network = ip_network(candidate, strict=False)
        except ValueError:
            continue
        if int(candidate.rsplit("/", 1)[1]) > network.max_prefixlen:
            continue
        found.append((match.start(), candidate))
    found.sort(key=lambda item: item[0])
    return _unique([text for _, text in found])


def _extract_request_paths(raw: str, structured: dict[str, list]) -> tuple[list[str], list[str], list[str]]:
    paths: list[str] = []
    for match in REQUEST_PATH_RE.finditer(raw):
        token = _clean_url(match.group(2).strip())
        if token.startswith("/") or token == "*" or "://" in token:
            paths.append(token)
    for label, values in structured.items():
        if label not in _PATH_LABELS:
            continue
        for value in values:
            text = str(value).strip().strip("\"'")
            if text.startswith("/") or text == "*" or "://" in text:
                paths.append(_clean_url(text))
    paths = _unique(paths)
    params: list[str] = []
    keys: list[str] = []
    for path in paths:
        try:
            query = urlsplit(path).query
        except ValueError:
            continue
        for key, value in parse_qsl(query, keep_blank_values=True):
            params.append(f"{key}={value}")
            keys.append(key)
    return paths, _unique(params), _unique(keys)


def _extract_user_agents(raw: str, structured: dict[str, list]) -> list[str]:
    agents = list(_structured_user_agents(structured))
    for match in COMBINED_LOG_RE.finditer(raw):
        agent = match.group(1).strip()
        if agent and agent != "-":
            agents.append(agent)
    return _unique(agents)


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


def extract_fields(raw: str, profile: SourceProfile | None = None, meta: dict[str, str] | None = None) -> tuple[str | None, str | None, dict[str, list[str]]]:
    structured = _structured_labelled_values(raw)
    special = _special_format(raw)
    if special and special.get("labelled"):
        for _label, _vals in special["labelled"].items():
            structured.setdefault(_label, []).extend(_vals)
    timestamp, timestamps = _extract_timestamps(raw)
    labelled_timestamp = _structured_timestamp(structured)
    if labelled_timestamp is None and special and special.get("timestamp"):
        labelled_timestamp = special["timestamp"]
    if labelled_timestamp is not None:
        timestamp = labelled_timestamp
        timestamps = [labelled_timestamp] + [text for text in timestamps if text != labelled_timestamp]

    level = _structured_level(structured)
    _level_method = "structured" if level is not None else "regex"
    if level is None and special and special.get("level"):
        level = special["level"]
        _level_method = "structured"
    if level is None:
        level_match = LEVEL_RE.search(raw)
        if level_match:
            level = level_match.group(1).upper()
            level = _LEVEL_ALIASES.get(level, level)
    if level is None:
        pri_match = SYSLOG_PRI_RE.match(raw)
        if pri_match:
            level = _SYSLOG_LEVELS[int(pri_match.group(1)) % 8]
            _level_method = "validated"

    mac_matches = list(MAC_RE.finditer(raw))
    macs = _unique([match.group(0) for match in mac_matches])
    ips, ipv4s, ipv6s = _extract_ips(raw, [match.span() for match in mac_matches])
    ip_ports = _extract_ip_ports(raw)

    urls, url_params, url_param_keys, url_spans = _extract_urls(raw)
    request_paths, path_params, path_param_keys = _extract_request_paths(raw, structured)
    if path_params:
        url_params = _unique(url_params + path_params)
        url_param_keys = _unique(url_param_keys + path_param_keys)
    user_agents = _extract_user_agents(raw, structured)
    cidrs = _extract_cidrs(raw)
    email_matches = list(EMAIL_RE.finditer(raw))
    emails = _unique([match.group(0) for match in email_matches])
    hashes = _unique(HASH_RE.findall(raw))
    # Domains already present inside URLs/emails are retained as indicators but deduplicated.
    # Bare dotted tokens ending in a known file extension (app.py, run.sh) are
    # filenames, not domains, unless they occur inside a URL/email.
    protected_spans = url_spans + [match.span() for match in email_matches]
    domain_values: list[str] = []
    for match in DOMAIN_RE.finditer(raw):
        candidate = match.group(0)
        tld = candidate.rsplit(".", 1)[-1].lower()
        if tld in _FILE_EXTENSIONS and not _overlaps(match.span(), protected_spans):
            continue
        domain_values.append(candidate)
    domains = _unique(domain_values)
    uuids = _unique(UUID_RE.findall(raw))
    cves = _unique([match.group(0).upper() for match in CVE_RE.finditer(raw)])
    http_methods = _unique([match.group(1) for match in HTTP_METHOD_RE.finditer(raw)])

    _template_fields: set[str] = set()
    if profile is not None and profile.position_hints:
        _toks = _profile_tokens(raw)
        if len(_toks) >= 2:
            _hints = profile.position_hints.get(_profile_group_key(_toks), {})
            for _pos, _ftype in sorted(_hints.items()):
                if _pos >= len(_toks):
                    continue
                _tok = _profile_token_value(_toks[_pos])
                if _ftype == "timestamps" and _valid_timestamp_text(_tok):
                    if _tok not in timestamps and not any(_tok in existing for existing in timestamps):
                        timestamps.append(_tok)
                    if timestamp is None:
                        timestamp = _tok
                    _template_fields.add("timestamps")
                elif _ftype == "level" and level is None:
                    _lvl = _normalize_level_value(_tok, "level")
                    if _lvl:
                        level = _lvl
                        _level_method = "template"
                        _template_fields.add("level")
                elif _ftype == "ipv4_addresses" and _valid_ipv4(_tok):
                    ipv4s = _unique(ipv4s + [_tok]); ips = _unique(ips + [_tok])
                    _template_fields.update({"ipv4_addresses", "ip_addresses"})
                elif _ftype == "ipv6_addresses" and _valid_ipv6(_tok):
                    ipv6s = _unique(ipv6s + [_tok]); ips = _unique(ips + [_tok])
                    _template_fields.update({"ipv6_addresses", "ip_addresses"})
                elif _ftype == "urls" and _valid_url(_tok):
                    if _tok not in urls:
                        urls = _unique(urls + [_tok])
                        try:
                            _query = urlsplit(_tok).query
                        except ValueError:
                            _query = ""
                        for _k, _v in parse_qsl(_query, keep_blank_values=True):
                            if f"{_k}={_v}" not in url_params:
                                url_params.append(f"{_k}={_v}")
                            if _k not in url_param_keys:
                                url_param_keys.append(_k)
                    _template_fields.update({"urls", "url_params", "url_param_keys"})
                elif _ftype == "emails" and EMAIL_RE.fullmatch(_tok):
                    emails = _unique(emails + [_tok]); _template_fields.add("emails")
                elif _ftype == "uuids" and UUID_RE.fullmatch(_tok):
                    uuids = _unique(uuids + [_tok]); _template_fields.add("uuids")
                elif _ftype == "mac_addresses" and MAC_RE.fullmatch(_tok):
                    macs = _unique(macs + [_tok]); _template_fields.add("mac_addresses")
                elif _ftype == "hashes" and HASH_RE.fullmatch(_tok):
                    hashes = _unique(hashes + [_tok]); _template_fields.add("hashes")

    _merged_status_codes = _extract_http_status_codes(raw)
    for _code in _structured_status_codes(structured):
        if _code not in _merged_status_codes:
            _merged_status_codes.append(_code)
    _merged_error_codes = _extract_error_codes(raw)
    for _code in _structured_error_codes(structured):
        if _code not in _merged_error_codes:
            _merged_error_codes.append(_code)

    fields = {
        "ip_addresses": ips,
        "ipv4_addresses": ipv4s,
        "ipv6_addresses": ipv6s,
        "ip_ports": ip_ports,
        "cidrs": cidrs,
        "urls": urls,
        "url_params": url_params,
        "url_param_keys": url_param_keys,
        "emails": emails,
        "hashes": hashes,
        "domains": domains,
        "timestamps": timestamps,
        "http_status_codes": _merged_status_codes,
        "error_codes": _merged_error_codes,
        "rce_indicators": _extract_rce_indicators(raw),
        "uuids": uuids,
        "cve_ids": cves,
        "mac_addresses": macs,
        "http_methods": http_methods,
        "request_paths": request_paths,
        "user_agents": user_agents,
    }

    _extra_fields: set[str] = set()
    if profile is not None:
        for _field_name, _patterns in profile.extra_patterns.items():
            _compiled = profile._extra_compiled.get(_field_name)
            if _compiled is None:
                _compiled = []
                for _pat in _patterns:
                    try:
                        _compiled.append(re.compile(_pat))
                    except re.error:
                        continue
                profile._extra_compiled[_field_name] = _compiled
            _values = fields.setdefault(_field_name, [])
            for _pat in _compiled:
                for _match in _pat.finditer(raw):
                    _val = _match.group(1) if _pat.groups else _match.group(0)
                    _val = str(_val).strip()
                    if _val and _val not in _values:
                        _values.append(_val)
                        _extra_fields.add(_field_name)
        for _field_name, _suppressed in profile.suppressions.items():
            if _field_name in fields and isinstance(fields[_field_name], list):
                _suppressed_folded = {str(v).casefold() for v in _suppressed}
                fields[_field_name] = [v for v in fields[_field_name] if str(v).casefold() not in _suppressed_folded]

    for _name, _values in fields.items():
        if not _values:
            fields[_name] = _EMPTY_VALUES

    if meta is not None:
        meta.update({
            "ip_addresses": "validated", "ipv4_addresses": "validated",
            "ipv6_addresses": "validated", "ip_ports": "validated", "cidrs": "validated",
            "urls": "validated", "url_params": "validated", "url_param_keys": "validated",
            "request_paths": "structured", "emails": "regex", "hashes": "regex",
            "domains": "regex", "timestamps": "validated",
            "http_status_codes": "validated", "error_codes": "regex",
            "rce_indicators": "heuristic", "uuids": "validated", "cve_ids": "validated",
            "mac_addresses": "validated", "http_methods": "regex", "user_agents": "structured",
            "level": _level_method,
        })
        if labelled_timestamp is not None:
            meta["timestamps"] = "structured"
        if _structured_status_codes(structured):
            meta["http_status_codes"] = "structured"
        for _f in _template_fields:
            meta[_f] = "template"
        for _f in _extra_fields:
            meta[_f] = "profile"
        for _f in list(meta.keys()):
            if not fields.get(_f) and not (_f == "level" and level):
                del meta[_f]
    return timestamp, level, fields
