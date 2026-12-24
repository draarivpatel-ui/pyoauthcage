"""Offline IPv4, IPv6, transition encoding, and SSRF sensitive range analysis."""
from __future__ import annotations

import ipaddress
import re
from typing import Dict, List, Optional

_NUMERIC_DECIMAL = re.compile(r"^[0-9]+$")
_NUMERIC_HEX = re.compile(r"^0[xX][0-9A-Fa-f]*$")
_NUMERIC_OCTAL = re.compile(r"^0[0-7]+$")


def _numeric_token_kind(token: str) -> Optional[str]:
    if _NUMERIC_HEX.match(token):
        return "hex"
    if len(token) > 1 and _NUMERIC_OCTAL.match(token):
        return "octal"
    if _NUMERIC_DECIMAL.match(token):
        return "decimal"
    return None


def _parse_numeric_token(token: str) -> Optional[Dict[str, object]]:
    kind = _numeric_token_kind(token)
    if kind is None:
        return None
    if kind == "hex":
        # WHATWG URL reads a bare "0x" as zero.
        value = int(token[2:] or "0", 16)
    elif kind == "octal":
        value = int(token, 8)
    else:
        value = int(token, 10)
    return {"value": value, "kind": kind}


def _integer_to_ipv4_bytes(integer: int) -> List[int]:
    return [(integer >> 24) & 255, (integer >> 16) & 255, (integer >> 8) & 255, integer & 255]


def ipv4_bytes_to_string(octets: List[int]) -> str:
    return ".".join(str(item) for item in octets)


def parse_ipv4_like(text: object) -> Optional[Dict[str, object]]:
    """Parse dotted and legacy integer IPv4 forms while labeling ambiguity."""
    if not isinstance(text, str) or not text or len(text) > 255 or any(char.isspace() for char in text) or "%" in text:
        return None
    # Browsers read a host as IPv4 only when its last label is a number, so
    # "1.eu.auth.example.com" is an ordinary name and "a.0x7f" is not.
    last = text.rstrip(".").rsplit(".", 1)[-1]
    if text.endswith("."):
        if len(text) > 1 and (last == "" or _numeric_token_kind(last) is not None):
            return {"valid": False, "numeric_like": True, "obfuscated": True, "reason": "trailing-dot"}
        return parse_ipv4_like(text[:-1])
    pieces = text.split(".")
    numeric = [_numeric_token_kind(piece) is not None for piece in pieces]
    # A whole address inside a name, as in "127.0.0.1.example.com", stays refused:
    # wildcard DNS services answer such a name with that address.
    holds_address = any(all(numeric[start : start + 4]) for start in range(len(pieces) - 3))
    empty_label = any(piece == "" for piece in pieces)
    if (
        (numeric[-1] and (len(pieces) > 4 or not all(numeric)))
        or (holds_address and len(pieces) > 4)
        or (empty_label and any(numeric))
    ):
        return {"valid": False, "numeric_like": True, "obfuscated": True, "reason": "malformed-numeric"}
    if len(pieces) > 4 or empty_label:
        return None
    kinds = [_numeric_token_kind(piece) for piece in pieces]
    if any(kind is None for kind in kinds):
        return None
    widths = [8, 8, 8, 8] if len(pieces) == 4 else [8, 8, 16] if len(pieces) == 3 else [8, 24] if len(pieces) == 2 else [32]
    integer = 0
    overflow = False
    for index, piece in enumerate(pieces):
        parsed = _parse_numeric_token(piece)
        assert parsed is not None
        maximum = (1 << widths[index]) - 1
        value = int(parsed["value"])
        if value > maximum:
            overflow = True
        integer = (integer << widths[index]) | (value & maximum)
    strict = len(pieces) == 4 and all(
        _NUMERIC_DECIMAL.match(piece) is not None and not (len(piece) > 1 and piece.startswith("0")) and int(piece) <= 255
        for piece in pieces
    )
    if not strict or overflow or len(pieces) != 4:
        octets = None if overflow else _integer_to_ipv4_bytes(integer)
        if overflow:
            reason = "overflow"
        elif len(pieces) != 4:
            reason = "shorthand"
        elif "hex" in kinds:
            reason = "hex"
        elif "octal" in kinds or any(len(piece) > 1 and piece.startswith("0") for piece in pieces):
            reason = "octal-or-leading-zero"
        else:
            reason = "noncanonical"
        return {
            "valid": not overflow,
            "numeric_like": True,
            "obfuscated": True,
            "bytes": octets,
            "canonical": None if octets is None else ipv4_bytes_to_string(octets),
            "reason": reason,
        }
    octets = [int(piece) for piece in pieces]
    return {"valid": True, "numeric_like": True, "obfuscated": False, "bytes": octets, "canonical": ipv4_bytes_to_string(octets), "reason": None}


def ipv4_scope(octets: List[int]) -> str:
    a, b, c, d = octets
    if a == 169 and b == 254 and c == 169 and d == 254:
        return "metadata"
    if a == 169 and b == 254 and c == 170 and d == 23:
        return "metadata"
    if octets == [168, 63, 129, 16]:
        return "metadata"
    if a == 0:
        return "unspecified"
    if a == 10:
        return "private"
    if a == 100 and 64 <= b <= 127:
        return "cgnat"
    if a == 127:
        return "loopback"
    if a == 169 and b == 254:
        return "link-local"
    if a == 172 and 16 <= b <= 31:
        return "private"
    if a == 192 and b == 168:
        return "private"
    if a == 192 and b == 0 and c == 2:
        return "documentation"
    if a == 198 and b in (18, 19):
        return "benchmark"
    if a == 198 and b == 51 and c == 100:
        return "documentation"
    if a == 203 and b == 0 and c == 113:
        return "documentation"
    if 224 <= a <= 239:
        return "multicast"
    if a >= 240:
        return "reserved"
    if a == 192 and (b, c) in ((0, 0), (31, 196), (52, 193), (88, 99), (175, 48)):
        return "protocol"
    return "public"


def parse_ipv6_literal(text: object) -> Optional[Dict[str, object]]:
    """Parse an IPv6 literal into sixteen bit groups using strict stdlib parsing."""
    if not isinstance(text, str) or not text or len(text) > 255:
        return None
    if any(char.isspace() for char in text) or "%" in text or "[" in text or "]" in text:
        return None
    try:
        address = ipaddress.IPv6Address(text)
    except (ipaddress.AddressValueError, ValueError):
        return {"valid": False, "reason": "invalid-groups"}
    packed = address.packed
    groups = [(packed[index] << 8) | packed[index + 1] for index in range(0, 16, 2)]
    return {
        "valid": True,
        "groups": groups,
        "bytes": list(packed),
        "embedded_ipv4_syntax": "." in text,
        "canonical": address.compressed,
    }


def canonical_ipv6(text: str) -> Optional[str]:
    parsed = parse_ipv6_literal(text)
    if parsed is None or not parsed.get("valid"):
        return None
    return str(parsed["canonical"])


def _ipv4_from_groups(groups: List[int]) -> List[int]:
    return [groups[6] >> 8, groups[6] & 255, groups[7] >> 8, groups[7] & 255]


def ipv6_analysis(groups: List[int]) -> Dict[str, object]:
    all_zero = all(group == 0 for group in groups)
    loopback = all(group == 0 for group in groups[:7]) and groups[7] == 1
    if all_zero:
        return {"scope": "unspecified", "tunnel": None, "embedded_ipv4": None, "embedded_scope": None}
    if loopback:
        return {"scope": "loopback", "tunnel": None, "embedded_ipv4": None, "embedded_scope": None}
    if groups[0] == 0xFD00 and groups[1] == 0x0EC2 and all(group == 0 for group in groups[2:7]) and groups[7] == 0x23:
        return {"scope": "metadata", "tunnel": None, "embedded_ipv4": None, "embedded_scope": None}
    if groups[0] == 0x0064 and groups[1] == 0xFF9B and all(group == 0 for group in groups[2:6]):
        embedded = _ipv4_from_groups(groups)
        return {"scope": "tunnel", "tunnel": "nat64", "embedded_ipv4": embedded, "embedded_scope": ipv4_scope(embedded)}
    if groups[0] == 0x0064 and groups[1] == 0xFF9B and groups[2] == 1:
        return {"scope": "tunnel", "tunnel": "nat64-local", "embedded_ipv4": None, "embedded_scope": None}
    if groups[0] == 0x2002:
        embedded = [groups[1] >> 8, groups[1] & 255, groups[2] >> 8, groups[2] & 255]
        return {"scope": "tunnel", "tunnel": "6to4", "embedded_ipv4": embedded, "embedded_scope": ipv4_scope(embedded)}
    if groups[0] == 0x2001 and groups[1] == 0:
        embedded = [(groups[6] >> 8) ^ 255, (groups[6] & 255) ^ 255, (groups[7] >> 8) ^ 255, (groups[7] & 255) ^ 255]
        return {"scope": "tunnel", "tunnel": "teredo", "embedded_ipv4": embedded, "embedded_scope": ipv4_scope(embedded)}
    if all(group == 0 for group in groups[:5]) and groups[5] == 0xFFFF:
        embedded = _ipv4_from_groups(groups)
        return {"scope": "tunnel", "tunnel": "ipv4-mapped", "embedded_ipv4": embedded, "embedded_scope": ipv4_scope(embedded)}
    if all(group == 0 for group in groups[:4]) and groups[4] == 0xFFFF and groups[5] == 0:
        embedded = _ipv4_from_groups(groups)
        return {"scope": "tunnel", "tunnel": "ipv4-translated", "embedded_ipv4": embedded, "embedded_scope": ipv4_scope(embedded)}
    if all(group == 0 for group in groups[:6]) and not (groups[6] == 0 and groups[7] in (0, 1)):
        embedded = _ipv4_from_groups(groups)
        return {"scope": "tunnel", "tunnel": "ipv4-compatible", "embedded_ipv4": embedded, "embedded_scope": ipv4_scope(embedded)}
    if groups[4] in (0x0000, 0x0200) and groups[5] == 0x5EFE:
        embedded = _ipv4_from_groups(groups)
        return {"scope": "tunnel", "tunnel": "isatap", "embedded_ipv4": embedded, "embedded_scope": ipv4_scope(embedded)}
    if (groups[0] & 0xFE00) == 0xFC00:
        return {"scope": "unique-local", "tunnel": None, "embedded_ipv4": None, "embedded_scope": None}
    if (groups[0] & 0xFFC0) == 0xFE80:
        return {"scope": "link-local", "tunnel": None, "embedded_ipv4": None, "embedded_scope": None}
    if (groups[0] & 0xFF00) == 0xFF00:
        return {"scope": "multicast", "tunnel": None, "embedded_ipv4": None, "embedded_scope": None}
    if (groups[0] == 0x2001 and groups[1] == 0x0DB8) or (groups[0] == 0x3FFF and groups[1] < 0x1000):
        return {"scope": "documentation", "tunnel": None, "embedded_ipv4": None, "embedded_scope": None}
    if groups[0] == 0x2001 and (groups[1] & 0xFE00) == 0:
        return {"scope": "protocol", "tunnel": None, "embedded_ipv4": None, "embedded_scope": None}
    if groups[:3] == [0x2620, 0x004F, 0x8000]:
        return {"scope": "protocol", "tunnel": None, "embedded_ipv4": None, "embedded_scope": None}
    if groups[0] == 0x0100 and all(group == 0 for group in groups[1:]):
        return {"scope": "discard", "tunnel": None, "embedded_ipv4": None, "embedded_scope": None}
    if groups[0] < 0x2000 or groups[0] >= 0x4000:
        return {"scope": "reserved", "tunnel": None, "embedded_ipv4": None, "embedded_scope": None}
    return {"scope": "public", "tunnel": None, "embedded_ipv4": None, "embedded_scope": None}


def internal_hostname(hostname: str) -> bool:
    lower = hostname.lower().rstrip(".")
    if lower == "localhost" or lower.endswith(".localhost"):
        return True
    if lower == "local" or lower.endswith(".local"):
        return True
    if lower == "internal" or lower.endswith(".internal"):
        return True
    return "." not in lower
