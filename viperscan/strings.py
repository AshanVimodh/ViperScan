import re
from pathlib import Path

ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")

URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
REGISTRY_RE = re.compile(
    r"(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU)\\[\\\w.\- ]+",
    re.IGNORECASE,
)

SUSPICIOUS_PATTERNS = [
    "powershell",
    "cmd.exe",
    "wscript",
    "cscript",
    "rundll32",
    "regsvr32",
    "createremotethread",
    "virtualalloc",
    "writeprocessmemory",
    "getprocaddress",
    "loadlibrary",
    "urldownloadtofile",
    "/bin/sh",
    "/bin/bash",
]

MAX_PER_CATEGORY = 50


def _decode_ascii_matches(data: bytes) -> list[str]:
    values = []

    for match in ASCII_RE.finditer(data):
        values.append(match.group().decode("ascii"))

    for match in UTF16_RE.finditer(data):
        values.append(match.group().decode("utf-16le"))

    return values


def extract_strings(file_path: Path) -> dict[str, list[str]]:
    data = file_path.read_bytes()
    extracted = _decode_ascii_matches(data)
    lowered = [value.lower() for value in extracted]

    urls: list[str] = []
    emails: list[str] = []
    ips: list[str] = []
    registry: list[str] = []
    suspicious: list[str] = []

    for value in extracted:
        if len(urls) < MAX_PER_CATEGORY:
            urls.extend(URL_RE.findall(value)[: MAX_PER_CATEGORY - len(urls)])
        if len(emails) < MAX_PER_CATEGORY:
            emails.extend(EMAIL_RE.findall(value)[: MAX_PER_CATEGORY - len(emails)])
        if len(ips) < MAX_PER_CATEGORY:
            candidates = [
                ip
                for ip in IPV4_RE.findall(value)
                if _looks_like_ipv4(ip)
            ]
            ips.extend(candidates[: MAX_PER_CATEGORY - len(ips)])
        if len(registry) < MAX_PER_CATEGORY:
            registry.extend(REGISTRY_RE.findall(value)[: MAX_PER_CATEGORY - len(registry)])

    for pattern in SUSPICIOUS_PATTERNS:
        if any(pattern in value for value in lowered):
            suspicious.append(pattern)

    return {
        "urls": _unique(urls),
        "ips": _unique(ips),
        "emails": _unique(emails),
        "registry": _unique(registry),
        "suspicious": _unique(suspicious),
    }


def _looks_like_ipv4(value: str) -> bool:
    parts = [int(part) for part in value.split(".")]
    if parts[0] == 0 or parts[0] >= 224:
        return False
    if parts[2] == 0 and parts[3] == 0:
        return False
    return True


def _unique(values: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []

    for value in values:
        key = value.lower()
        if key in seen:
            continue
        seen.add(key)
        ordered.append(value)

    return ordered[:MAX_PER_CATEGORY]
