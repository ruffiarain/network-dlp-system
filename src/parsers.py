"""Protocol parsers. Every function tolerates truncated or malformed input."""
from __future__ import annotations

import base64
import binascii
import re
import zlib
from dataclasses import dataclass, field
from email import policy as email_policy
from email.parser import BytesParser
from urllib.parse import parse_qsl, unquote_plus

MAX_DECODED = 5 * 1024 * 1024
MAX_PARTS = 50
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"PATCH ", b"DELETE ", b"HEAD ", b"OPTIONS ")


@dataclass
class HttpRequest:
    method: str
    target: str
    headers: dict[str, str]
    body: bytes
    complete: bool
    texts: list[str] = field(default_factory=list)


def decode_text(data: bytes) -> str:
    try:
        return data[:MAX_DECODED].decode("utf-8")
    except UnicodeDecodeError:
        return data[:MAX_DECODED].decode("latin-1")


def decompress(body: bytes, encoding: str) -> bytes:
    """Bounded gzip/deflate decoding, so a compression bomb cannot exhaust memory."""
    encoding = encoding.strip().lower()
    if encoding not in ("gzip", "x-gzip", "deflate"):
        return body
    try:
        wbits = 16 + zlib.MAX_WBITS if "gzip" in encoding else zlib.MAX_WBITS
        return zlib.decompressobj(wbits).decompress(body, MAX_DECODED)
    except zlib.error:
        return body


def _mime_texts(message) -> list[str]:
    texts: list[str] = []
    for count, part in enumerate(message.walk()):
        if count >= MAX_PARTS:
            break
        if part.is_multipart():
            continue
        try:
            payload = part.get_payload(decode=True) or b""
            filename = part.get_filename()
            name = part.get_param("name", header="content-disposition")
        except Exception:  # the email library raises many types on hostile headers
            continue
        content = decode_text(payload)
        if filename:
            texts.append(f"filename={filename}")
            texts.append(content)
        elif name:
            texts.append(f"{name}={content}")  # keeps form field names such as password
        else:
            texts.append(content)
    return texts


def parse_multipart(content_type: str, body: bytes) -> list[str]:
    try:
        head = b"Content-Type: " + content_type.encode("latin-1", "replace") + b"\r\nMIME-Version: 1.0\r\n\r\n"
        message = BytesParser(policy=email_policy.compat32).parsebytes(head + body[:MAX_DECODED])
        return _mime_texts(message)
    except Exception:
        return [decode_text(body)]


def extract_http_body_texts(content_type: str, body: bytes) -> list[str]:
    if not body:
        return []
    kind = content_type.lower()
    if kind.startswith("multipart/"):
        return parse_multipart(content_type, body) or [decode_text(body)]
    text = decode_text(body)
    if "application/x-www-form-urlencoded" in kind:
        try:
            pairs = parse_qsl(text, keep_blank_values=True, max_num_fields=1000)
        except ValueError:
            return [unquote_plus(text)]
        return ["\n".join(f"{key}={value}" for key, value in pairs) or unquote_plus(text)]
    return [text]


def _decode_chunked(data: bytes) -> tuple[bytes, int, bool]:
    """Return (body, bytes consumed, complete)."""
    body = bytearray()
    pos = 0
    while True:
        line_end = data.find(b"\r\n", pos)
        if line_end < 0:
            return bytes(body), len(data), False
        try:
            size = int(data[pos:line_end].split(b";")[0].strip(), 16)
        except ValueError:
            return bytes(body), len(data), False
        if size < 0 or size > MAX_DECODED:
            return bytes(body), len(data), False
        pos = line_end + 2
        if size == 0:
            end = data.find(b"\r\n", pos)
            return bytes(body), (end + 2 if end >= 0 else len(data)), end >= 0
        body += data[pos:pos + size]
        if len(data) < pos + size + 2:
            return bytes(body), len(data), False
        pos += size + 2


def parse_http_requests(stream: bytes) -> list[HttpRequest]:
    """Parse the client side of a (possibly keep-alive) HTTP/1.x stream."""
    requests: list[HttpRequest] = []
    pos = 0
    while pos < len(stream) and len(requests) < 100:
        head_end = stream.find(b"\r\n\r\n", pos)
        if head_end < 0 or not stream.startswith(HTTP_METHODS, pos):
            break
        lines = stream[pos:head_end].decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) < 3:
            break
        headers: dict[str, str] = {}
        for line in lines[1:]:
            name, sep, value = line.partition(":")
            if sep:
                headers[name.strip().lower()] = value.strip()
        rest = stream[head_end + 4:]
        if "chunked" in headers.get("transfer-encoding", "").lower():
            body, used, complete = _decode_chunked(rest)
        else:
            try:
                length = max(0, int(headers.get("content-length", "0")))
            except ValueError:
                length = len(rest)
            body = rest[:length]
            used, complete = len(body), len(rest) >= length
        request = HttpRequest(parts[0], parts[1], headers, body, complete)
        decoded = decompress(body, headers.get("content-encoding", ""))
        request.texts = [unquote_plus(parts[1])]
        request.texts += extract_http_body_texts(headers.get("content-type", ""), decoded)
        requests.append(request)
        pos = head_end + 4 + used
    return requests


def complete_lines(stream: bytes, final: bool) -> bytes:
    """Only whole lines, so a half-received secret is never evaluated."""
    if final:
        return stream
    cut = stream.rfind(b"\n")
    return stream[:cut + 1] if cut >= 0 else b""


def parse_ftp_commands(stream: bytes) -> list[tuple[str, str]]:
    commands = []
    for line in stream.split(b"\n")[:5000]:
        text = decode_text(line).strip()
        if text:
            verb, _, argument = text.partition(" ")
            commands.append((verb.upper(), argument))
    return commands


def parse_ftp_data_endpoint(line: str) -> tuple[str, int] | None:
    """Read the data endpoint from PORT, EPRT, a 227 reply or a 229 reply.

    For a 229 reply the host is empty: it is the FTP server itself.
    """
    line = line.strip()
    upper = line.upper()
    if upper.startswith("PORT ") or line.startswith("227 "):
        match = re.search(r"(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3})", line)
        if match:
            numbers = [int(n) for n in match.groups()]
            if all(n <= 255 for n in numbers):
                return ".".join(map(str, numbers[:4])), numbers[4] * 256 + numbers[5]
    elif upper.startswith("EPRT "):
        match = re.search(r"\|[12]\|([^|]+)\|(\d{1,5})\|", line)
        if match and int(match.group(2)) <= 65535:
            return match.group(1), int(match.group(2))
    elif line.startswith("229 "):
        match = re.search(r"\|\|\|(\d{1,5})\|", line)
        if match and int(match.group(1)) <= 65535:
            return "", int(match.group(1))
    return None


def decode_base64_lines(text: str) -> list[str]:
    """Decode long standalone base64 blocks that are not inside a MIME part."""
    decoded = []
    pattern = r"(?m)^(?:[A-Za-z0-9+/]{16,}={0,2}\r?\n?)+"
    for count, match in enumerate(re.finditer(pattern, text)):
        if count >= MAX_PARTS:
            break
        blob = re.sub(r"\s", "", match.group())
        blob = blob[:len(blob) - len(blob) % 4]
        try:
            decoded.append(decode_text(base64.b64decode(blob, validate=True)))
        except (binascii.Error, ValueError):
            continue
    return decoded


def extract_smtp_texts(stream: bytes) -> list[str]:
    """Return envelope addresses plus the decoded content of each DATA section.

    AUTH exchanges are skipped on purpose: they are the mail login, not exfiltrated content.
    """
    texts: list[str] = []
    data_lines: list[bytes] = []
    in_data = False

    def flush() -> None:
        if not data_lines:
            return
        raw = b"\r\n".join(data_lines)
        data_lines.clear()
        try:
            message = BytesParser(policy=email_policy.compat32).parsebytes(raw)
            texts.append(f"subject={message.get('subject', '')}")
            parts = _mime_texts(message)
        except Exception:
            parts = [decode_text(raw)]
        texts.extend(parts)
        for part in parts:
            texts.extend(decode_base64_lines(part))

    for line in stream.split(b"\n"):
        line = line.rstrip(b"\r")
        if in_data:
            if line == b".":
                in_data = False
                flush()
            else:
                data_lines.append(line[1:] if line.startswith(b"..") else line)
        elif line.strip().upper() == b"DATA":
            in_data = True
        elif line.upper().startswith((b"MAIL FROM:", b"RCPT TO:")):
            texts.append(decode_text(line))
    flush()
    return texts


def parse_dns_queries(payload: bytes) -> list[tuple[str, int]]:
    """Parse the question section of a DNS query (UDP payload). Responses are ignored."""
    if len(payload) < 12 or payload[2] & 0x80:
        return []
    count = min(int.from_bytes(payload[4:6], "big"), 10)
    pos = 12
    queries = []
    for _ in range(count):
        labels, total = [], 0
        while True:
            if pos >= len(payload):
                return queries
            length = payload[pos]
            pos += 1
            if length == 0:
                break
            # Questions never need compression pointers, so reject them (prevents loops).
            if length > 63 or pos + length > len(payload):
                return queries
            labels.append(payload[pos:pos + length].decode("latin-1"))
            pos += length
            total += length + 1
            if total > 255:
                return queries
        if pos + 4 > len(payload):
            return queries
        qtype = int.from_bytes(payload[pos:pos + 2], "big")
        pos += 4
        if labels:
            queries.append((".".join(labels), qtype))
    return queries
