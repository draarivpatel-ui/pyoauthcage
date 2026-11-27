"""Shared string validation helpers that produce immutable findings."""
from __future__ import annotations

from typing import List

from .models import OAuthFinding
from .util import contains_whitespace, first_unsafe_character, has_unpaired_surrogate


def collect_string_findings(input_value: object, field: str, max_length: int, findings: List[OAuthFinding]) -> bool:
    """Validate type, length, controls, bidi controls, and whitespace."""
    before = len(findings)
    if not isinstance(input_value, str):
        findings.append(OAuthFinding("PYOAUTHCAGE_INVALID_INPUT", "high", field + " must be a string", field))
        return False
    if not input_value:
        findings.append(OAuthFinding("PYOAUTHCAGE_INVALID_INPUT", "high", field + " must not be empty", field))
        return False
    if len(input_value) > max_length:
        findings.append(OAuthFinding("PYOAUTHCAGE_INPUT_TOO_LONG", "high", field + " exceeds the configured length limit", field))
        return False
    if has_unpaired_surrogate(input_value):
        findings.append(OAuthFinding("PYOAUTHCAGE_UNPAIRED_SURROGATE", "high", field + " contains an unpaired surrogate", field))
    unsafe = first_unsafe_character(input_value)
    if unsafe is not None:
        kind, _index = unsafe
        code = "PYOAUTHCAGE_CONTROL_CHARACTER" if kind == "control" else "PYOAUTHCAGE_BIDI_CONTROL"
        findings.append(OAuthFinding(code, "high", field + " contains a hidden or control character", field))
    if contains_whitespace(input_value):
        findings.append(OAuthFinding("PYOAUTHCAGE_WHITESPACE", "high", field + " contains whitespace", field))
    return len(findings) == before
