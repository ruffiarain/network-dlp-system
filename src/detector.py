"""Content detectors: Pakistani CNIC, payment cards, API keys, passwords, DNS tunnelling."""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

MAX_SCAN_CHARS = 5 * 1024 * 1024
CONTEXT_CHARS = 60

# First digit of a CNIC is the province/region code (1-7); the last digit encodes gender.
CNIC_HYPHENATED = re.compile(r"(?<![\d-])[1-7]\d{4}-\d{7}-\d(?![\d-])")
# Bare 13 digits are accepted only next to a CNIC keyword, to limit false positives.
CNIC_KEYWORD = re.compile(
    r"(?i)(?<![a-z])(?:cnic|nic|national[ _-]?id(?:entity)?)(?:[ _-]?(?:no|number))?"
    r"[\"']?\s*[:=#]?\s*[\"']?([1-7]\d{12})(?!\d)"
)
CARD_CANDIDATE = re.compile(r"(?<![\w-])\d(?:[ -]?\d){12,18}(?![\w-])")
API_KEY_PATTERNS = [
    re.compile(r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])"),
    re.compile(r"(?<![\w-])AIza[0-9A-Za-z_-]{35}(?![\w-])"),
    re.compile(r"(?<![\w])gh[pousr]_[A-Za-z0-9]{36,}"),
    re.compile(r"(?<![\w])sk_(?:live|test)_[A-Za-z0-9]{16,}"),
    re.compile(r"(?<![\w])xox[baprs]-[A-Za-z0-9-]{10,}"),
]
API_KEY_ASSIGNMENT = re.compile(
    r"(?i)(?:api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?token|client[_-]?secret)"
    r"[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_\-./+]{16,200})"
)
PASSWORD_ASSIGNMENT = re.compile(
    r"(?i)(?<![a-z])(?:password|passwd|pwd|passcode)[\"']?\s*[:=]\s*[\"']?"
    r"([^\s\"'&,;<>{}]{4,128})"
)
PASSWORD_PLACEHOLDERS = {"null", "none", "true", "false", "undefined", "required"}


@dataclass(frozen=True)
class Finding:
    data_type: str
    value: str
    masked: str
    start: int
    end: int
    context: str = ""
    high_confidence: bool = False


def luhn_valid(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if len(digits) < 2:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def is_valid_cnic(value: str) -> bool:
    return bool(re.fullmatch(r"[1-7]\d{4}-\d{7}-\d|[1-7]\d{12}", value))


def is_valid_card(number: str) -> bool:
    digits = re.sub(r"[ -]", "", number)
    return (digits.isdigit() and 13 <= len(digits) <= 19 and digits[0] in "23456"
            and len(set(digits)) > 1 and luhn_valid(digits))


def mask_value(data_type: str, value: str) -> str:
    """Return a display-safe form of a sensitive value."""
    if data_type == "cnic":
        digits = re.sub(r"\D", "", value)
        return f"{digits[:5]}-*******-{digits[-1]}"
    if data_type == "credit_card":
        digits = re.sub(r"\D", "", value)
        return "*" * (len(digits) - 4) + digits[-4:]
    if data_type == "api_key":
        return f"{value[:4]}...{value[-4:]}" if len(value) >= 12 else "********"
    if data_type == "dns_tunnel":
        labels = value.rstrip(".").split(".")
        parent = ".".join(labels[-2:])
        return f"{labels[0][:6]}...({len(value)} chars).{parent}"
    return "********"


def _make(data_type: str, text: str, start: int, end: int) -> Finding:
    value = text[start:end]
    context = text[max(0, start - CONTEXT_CHARS): end + CONTEXT_CHARS]
    return Finding(data_type, value, mask_value(data_type, value), start, end, context)


def scan_text(text: str) -> list[Finding]:
    """Scan text and return non-overlapping findings ordered by position."""
    if not text:
        return []
    text = text[:MAX_SCAN_CHARS]
    spans: list[tuple[int, int, str]] = []

    def add(data_type: str, start: int, end: int) -> None:
        if not any(start < e and s < end for s, e, _ in spans):
            spans.append((start, end, data_type))

    # Order matters: the most specific detectors claim their characters first.
    for match in CNIC_HYPHENATED.finditer(text):
        add("cnic", match.start(), match.end())
    for match in CNIC_KEYWORD.finditer(text):
        add("cnic", match.start(1), match.end(1))
    for pattern in API_KEY_PATTERNS:
        for match in pattern.finditer(text):
            add("api_key", match.start(), match.end())
    for match in API_KEY_ASSIGNMENT.finditer(text):
        add("api_key", match.start(1), match.end(1))
    for match in CARD_CANDIDATE.finditer(text):
        if is_valid_card(match.group()):
            add("credit_card", match.start(), match.end())
    for match in PASSWORD_ASSIGNMENT.finditer(text):
        value = match.group(1)
        if value.lower() not in PASSWORD_PLACEHOLDERS and set(value) != {"*"}:
            add("password", match.start(1), match.end(1))
    return [_make(kind, text, s, e) for s, e, kind in sorted(spans)]


def redact(text: str) -> str:
    """Replace every detected secret in text with its masked form."""
    for finding in reversed(scan_text(text)):
        text = text[:finding.start] + finding.masked + text[finding.end:]
    return text


def shannon_entropy(data: str) -> float:
    """Shannon entropy in bits per character."""
    if not data:
        return 0.0
    length = len(data)
    return -sum((n / length) * math.log2(n / length) for n in Counter(data).values())


def parent_domain(qname: str) -> str:
    """Last two labels. A lab simplification: it does not consult the public suffix list."""
    return ".".join(qname.rstrip(".").lower().split(".")[-2:])


def detect_dns_tunnel(qname: str, thresholds: dict) -> Finding | None:
    name = qname.rstrip(".")
    lowered = name.lower()
    for suffix in thresholds.get("allowlist_suffixes", []):
        if lowered == suffix or lowered.endswith("." + suffix):
            return None
    subdomain = name.split(".")[:-2]
    if not subdomain:
        return None
    longest = max(len(label) for label in subdomain)
    joined = "".join(subdomain)
    entropy = shannon_entropy(joined)
    too_long = longest > int(thresholds.get("max_label_length", 40))
    random_looking = (len(joined) >= int(thresholds.get("min_entropy_length", 24))
                      and entropy >= float(thresholds.get("min_entropy", 3.5)))
    if not (too_long or random_looking):
        return None
    context = f"query={name} longest_label={longest} entropy={entropy:.2f}"
    return Finding("dns_tunnel", name, mask_value("dns_tunnel", name), 0, len(name),
                   context, high_confidence=too_long and random_looking)
