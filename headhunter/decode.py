"""
Auto-decoding of encoded header and cookie values.

Servers routinely stuff base64, JWTs, URL-encoding, or hex into
headers and cookies. This module spots those and shows the decoded
form so you do not have to paste values into an online decoder (and
leak them) to understand what a site is storing.

Everything here is pure and offline — it never makes a request.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass

import httpx

# Headers whose values are structured but NOT encoded payloads — decoding
# them produces noise, so we skip them
SKIP_HEADERS: frozenset[str] = frozenset({
    "date", "expires", "last-modified", "content-length", "age",
    "content-type", "cache-control", "connection", "vary", "server",
    "strict-transport-security", "content-security-policy", "permissions-policy",
    # Set-Cookie is decoded per-cookie below, not as one giant blob
    "set-cookie",
})

# Percent-escapes that reveal real URL/path structure (not just the +
# and = that show up inside base64-ish tokens)
_STRUCTURAL_PCT = re.compile(r"%(?:2[0fF]|3[aAbBdDfF]|40|26|23)")

_JWT_RE = re.compile(r"^eyJ[\w-]+\.eyJ[\w-]+\.[\w-]*$")
_B64_RE = re.compile(r"^[A-Za-z0-9+/_-]{12,}={0,2}$")
_HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{16,}$")
_PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")


@dataclass(frozen = True, slots = True)
class Decoding:
    source: str          # "header: Name" or "cookie: name"
    original: str
    kind: str            # JWT | base64 | hex | url-encoded
    decoded: str


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\t\n")
    return printable / len(text)


def _b64url_json(segment: str) -> dict | None:
    try:
        padded = segment + "=" * (-len(segment) % 4)
        value = json.loads(base64.urlsafe_b64decode(padded))
    except (ValueError, binascii.Error):
        return None
    return value if isinstance(value, dict) else None


def _try_jwt(value: str) -> str | None:
    if not _JWT_RE.match(value):
        return None
    header = _b64url_json(value.split(".")[0])
    payload = _b64url_json(value.split(".")[1])
    if header is None or payload is None:
        return None
    return (
        f"header:  {json.dumps(header)}\n"
        f"payload: {json.dumps(payload)}"
    )


def _try_base64(value: str) -> str | None:
    # Avoid misfiring on plain words/tokens: require base64 shape and a
    # length that is a plausible multiple once padded
    if not _B64_RE.match(value) or len(value) % 4 == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, binascii.Error):
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    # Only report it if the result looks like real text, otherwise the
    # value was probably random bytes that merely look base64-ish
    if _printable_ratio(text) < 0.9 or len(text) < 3:
        return None
    return text


def _try_hex(value: str) -> str | None:
    cleaned = value[2:] if value.lower().startswith("0x") else value
    if not _HEX_RE.match(value) or len(cleaned) % 2:
        return None
    try:
        raw = bytes.fromhex(cleaned)
        text = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return text if _printable_ratio(text) >= 0.9 and len(text) >= 3 else None


def _try_url(value: str) -> str | None:
    # Only worth showing when the escapes reveal URL/path structure —
    # a lone %2B/%3D inside an opaque token is just noise
    if not _STRUCTURAL_PCT.search(value):
        return None
    from urllib.parse import unquote
    decoded = unquote(value)
    if decoded == value:
        return None
    # Opaque session tokens are often base64 with /, +, = that happen to
    # be percent-escaped. Report only when the result actually looks like
    # a path, URL, or key=value redirect target
    looks_like_url = (
        decoded.startswith(("/", "http://", "https://"))
        or "://" in decoded[:60]
        or re.match(r"^[A-Za-z0-9_.\-]{1,40}=[^=]", decoded) is not None
    )
    return decoded if looks_like_url else None


def decode_value(source: str, value: str) -> Decoding | None:
    """
    Try each decoder in priority order; return the first that fits.
    JWT beats base64 because a JWT is also base64-shaped.
    """
    for kind, decoder in (
        ("JWT", _try_jwt),
        ("url-encoded", _try_url),
        ("base64", _try_base64),
        ("hex", _try_hex),
    ):
        decoded = decoder(value)
        if decoded is not None:
            return Decoding(source, value, kind, decoded)
    return None


def decode_response(response: httpx.Response) -> list[Decoding]:
    """
    Walk every header and Set-Cookie value and collect what decodes.
    """
    out: list[Decoding] = []
    for name in response.headers:
        if name.lower() in SKIP_HEADERS:
            continue
        hit = decode_value(f"header: {name}", response.headers[name])
        if hit:
            out.append(hit)
    for raw in response.headers.get_list("set-cookie"):
        first = raw.split(";", 1)[0]
        cname, _, cvalue = first.partition("=")
        hit = decode_value(f"cookie: {cname.strip()}", cvalue.strip())
        if hit:
            out.append(hit)
    return out
