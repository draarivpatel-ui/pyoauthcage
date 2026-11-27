"""Duplicate preserving application/x-www-form-urlencoded parameter parsing."""
from __future__ import annotations

from typing import Dict, List, Mapping, Optional, Tuple

from .errors import OAuthCageError
from .models import OAuthFinding
from .policy import OAuthPolicy
from .util import first_unsafe_character, percent_decode
from .validation import collect_string_findings

ParameterValues = Dict[str, List[str]]
ParameterEntry = Tuple[str, str]
_INJECTION_KEYS = {"__proto__", "constructor", "prototype"}


def parse_parameter_string(text: object, policy: OAuthPolicy, field: str):
    findings: List[OAuthFinding] = []
    values: ParameterValues = {}
    entries: List[ParameterEntry] = []
    if not isinstance(text, str):
        findings.append(OAuthFinding("PYOAUTHCAGE_INVALID_INPUT", "high", field + " parameters must be a string", field))
        return {"values": values, "entries": entries, "findings": findings}
    collect_string_findings(text, field, policy.max_input_length, findings)
    if text == "":
        return {"values": values, "entries": entries, "findings": findings}
    pieces = text.split("&")
    if len(pieces) > policy.max_parameter_count:
        findings.append(OAuthFinding("PYOAUTHCAGE_PARAMETER_COUNT_EXCEEDED", "high", field + " exceeds the parameter count limit", field))
    for piece in pieces:
        if piece == "":
            findings.append(OAuthFinding("PYOAUTHCAGE_INVALID_INPUT", "high", field + " contains an empty parameter segment", field))
            continue
        if len(piece) > policy.max_parameter_length:
            findings.append(OAuthFinding("PYOAUTHCAGE_PARAMETER_TOO_LONG", "high", field + " contains an oversized parameter", field))
            continue
        raw_name, separator, raw_value = piece.partition("=")
        if not separator:
            raw_value = ""
        try:
            name = percent_decode(raw_name, plus_as_space=True)
            value = percent_decode(raw_value, plus_as_space=True)
        except OAuthCageError:
            findings.append(OAuthFinding("PYOAUTHCAGE_INVALID_ENCODING", "high", field + " contains malformed percent encoded UTF-8", field))
            continue
        if not name:
            findings.append(OAuthFinding("PYOAUTHCAGE_INVALID_INPUT", "high", field + " contains an empty parameter name", field))
            continue
        if len(name) > 128 or len(value) > policy.max_parameter_length:
            findings.append(OAuthFinding("PYOAUTHCAGE_PARAMETER_TOO_LONG", "high", field + " contains an oversized parameter component", field))
            continue
        if first_unsafe_character(name) is not None or any(char.isspace() for char in name):
            findings.append(OAuthFinding("PYOAUTHCAGE_CONTROL_CHARACTER", "high", field + " contains a control or whitespace character in a parameter name", field))
            continue
        if name in _INJECTION_KEYS:
            findings.append(OAuthFinding("PYOAUTHCAGE_PROTOTYPE_POLLUTION", "critical", field + " contains an object injection key", field))
            continue
        if first_unsafe_character(value) is not None:
            findings.append(OAuthFinding("PYOAUTHCAGE_CONTROL_CHARACTER", "high", field + " contains a control or format character in a parameter value", field))
            continue
        if name in values:
            findings.append(OAuthFinding("PYOAUTHCAGE_DUPLICATE_PARAMETER", "critical", field + " contains a duplicate parameter name", field))
        values.setdefault(name, []).append(value)
        entries.append((name, value))
    return {"values": values, "entries": entries, "findings": findings}


def parse_parameter_object(input_value: object, policy: OAuthPolicy, field: str):
    findings: List[OAuthFinding] = []
    values: ParameterValues = {}
    entries: List[ParameterEntry] = []
    if not isinstance(input_value, Mapping):
        findings.append(OAuthFinding("PYOAUTHCAGE_INVALID_INPUT", "high", field + " parameters must be a mapping or encoded string", field))
        return {"values": values, "entries": entries, "findings": findings}
    keys = list(input_value.keys())
    if len(keys) > policy.max_parameter_count:
        findings.append(OAuthFinding("PYOAUTHCAGE_PARAMETER_COUNT_EXCEEDED", "high", field + " exceeds the parameter count limit", field))
    for raw_name in keys:
        if not isinstance(raw_name, str) or not raw_name or len(raw_name) > 128:
            findings.append(OAuthFinding("PYOAUTHCAGE_INVALID_INPUT", "high", field + " contains an invalid parameter name", field))
            continue
        name = raw_name
        if first_unsafe_character(name) is not None or any(char.isspace() for char in name):
            findings.append(OAuthFinding("PYOAUTHCAGE_CONTROL_CHARACTER", "high", field + " contains whitespace or a control character in a parameter name", field))
            continue
        if name in _INJECTION_KEYS:
            findings.append(OAuthFinding("PYOAUTHCAGE_PROTOTYPE_POLLUTION", "critical", field + " contains an object injection key", field))
            continue
        raw = input_value[raw_name]
        items = list(raw) if isinstance(raw, (list, tuple)) else [raw]
        if len(items) != 1:
            findings.append(OAuthFinding("PYOAUTHCAGE_DUPLICATE_PARAMETER", "critical", field + " contains repeated values for one parameter name", field))
        if not items:
            findings.append(OAuthFinding("PYOAUTHCAGE_INVALID_INPUT", "high", field + " contains an empty repeated parameter", field))
            continue
        for item in items:
            if not isinstance(item, str):
                findings.append(OAuthFinding("PYOAUTHCAGE_INVALID_INPUT", "high", field + " parameter values must be strings", field))
                continue
            if len(item) > policy.max_parameter_length:
                findings.append(OAuthFinding("PYOAUTHCAGE_PARAMETER_TOO_LONG", "high", field + " contains an oversized parameter value", field))
                continue
            if first_unsafe_character(item) is not None:
                findings.append(OAuthFinding("PYOAUTHCAGE_CONTROL_CHARACTER", "high", field + " contains a control or format character in a parameter value", field))
                continue
            values.setdefault(name, []).append(item)
            entries.append((name, item))
    return {"values": values, "entries": entries, "findings": findings}


def first_value(values: ParameterValues, name: str) -> Optional[str]:
    items = values.get(name)
    return items[0] if items else None


def has_parameter(values: ParameterValues, name: str) -> bool:
    return name in values


def split_url_parameters(input_value: object, policy: OAuthPolicy, field: str):
    findings: List[OAuthFinding] = []
    collect_string_findings(input_value, field, policy.max_input_length, findings)
    if not isinstance(input_value, str):
        return {"base": None, "query": None, "fragment": None, "findings": findings}
    text = input_value
    if text.startswith("?"):
        return {"base": None, "query": text[1:], "fragment": None, "findings": findings}
    if text.startswith("#"):
        return {"base": None, "query": None, "fragment": text[1:], "findings": findings}
    fragment = None
    hash_index = text.find("#")
    if hash_index >= 0:
        fragment = text[hash_index + 1 :]
        text = text[:hash_index]
    question = text.find("?")
    if question >= 0:
        return {"base": text[:question], "query": text[question + 1 :], "fragment": fragment, "findings": findings}
    if ":" in text and text.split(":", 1)[0] and all(char.isalnum() or char in "+-." for char in text.split(":", 1)[0]):
        return {"base": text, "query": None, "fragment": fragment, "findings": findings}
    return {"base": None, "query": text, "fragment": fragment, "findings": findings}


def parse_parameters(input_value: object, policy: OAuthPolicy, field: str):
    if isinstance(input_value, str):
        return parse_parameter_string(input_value, policy, field)
    return parse_parameter_object(input_value, policy, field)
