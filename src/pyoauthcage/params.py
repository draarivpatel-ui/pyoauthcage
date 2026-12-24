"""Duplicate preserving application/x-www-form-urlencoded parameter parsing."""
from __future__ import annotations

import re
from typing import Dict, List, Mapping, Optional, Tuple

from .errors import OAuthCageError
from .models import OAuthFinding
from .policy import OAuthPolicy
from .util import SENSITIVE_PARAMETER_NAMES, first_unsafe_character, percent_decode
from .validation import collect_string_findings

ParameterValues = Dict[str, List[str]]
ParameterEntry = Tuple[str, str]
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
_URL_START = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:|/")
_INJECTION_KEYS = {"__proto__", "constructor", "prototype"}


def parse_parameter_string(text: object, policy: OAuthPolicy, field: str):
    findings: List[OAuthFinding] = []
    values: ParameterValues = {}
    entries: List[ParameterEntry] = []
    if not isinstance(text, str):
        findings.append(OAuthFinding("PYOAUTHCAGE_INVALID_INPUT", "high", field + " parameters must be a string", field))
        return {"values": values, "entries": entries, "findings": findings}
    if not collect_string_findings(text, field, policy.max_input_length, findings):
        return {"values": values, "entries": entries, "findings": findings}
    if text == "":
        return {"values": values, "entries": entries, "findings": findings}
    pieces = text.split("&")
    if len(pieces) > policy.max_parameter_count:
        findings.append(OAuthFinding("PYOAUTHCAGE_PARAMETER_COUNT_EXCEEDED", "high", field + " exceeds the parameter count limit", field))
        return {"values": values, "entries": entries, "findings": findings}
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


def decode_percent_layers(text: str, *, plus_as_space: bool = False, max_rounds: int = 16):
    current = text
    for _round in range(max_rounds):
        try:
            next_value = percent_decode(current, plus_as_space=plus_as_space)
        except OAuthCageError:
            return {"text": current, "invalid_encoding": True, "incomplete": False}
        if next_value == current:
            return {"text": current, "invalid_encoding": False, "incomplete": False}
        current = next_value
    return {"text": current, "invalid_encoding": False, "incomplete": True}


def scan_sensitive_query_parameter_names(query: str, *, max_rounds: int = 16):
    sensitive = False
    invalid_encoding = False
    incomplete = False
    current = query
    for _round in range(max_rounds):
        for piece in current.split("&"):
            raw_name = piece.split("=", 1)[0]
            if not raw_name:
                continue
            try:
                name = percent_decode(raw_name, plus_as_space=True).lower()
            except OAuthCageError:
                invalid_encoding = True
                continue
            if name in SENSITIVE_PARAMETER_NAMES or name == "code":
                sensitive = True
        try:
            next_value = percent_decode(current, plus_as_space=True)
        except OAuthCageError:
            invalid_encoding = True
            break
        if next_value == current:
            break
        current = next_value
    else:
        incomplete = True
    return {"sensitive": sensitive, "invalid_encoding": invalid_encoding, "incomplete": incomplete}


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
        return {"values": values, "entries": entries, "findings": findings}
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
    if text.startswith("#"):
        return {"base": None, "query": None, "fragment": text[1:], "findings": findings}
    # In a bare query such as "code=x&next=/a?b" the "?" is part of a value.
    prefix = text.split("?", 1)[0]
    is_url = "&" not in prefix and ("=" not in prefix or _URL_START.match(prefix) is not None)
    fragment = None
    hash_index = text.find("#")
    if hash_index >= 0:
        fragment = text[hash_index + 1 :]
        text = text[:hash_index]
    question = text.find("?") if is_url else -1
    if question >= 0:
        return {"base": text[:question] or None, "query": text[question + 1 :], "fragment": fragment, "findings": findings}
    if is_url and _SCHEME.match(text) is not None:
        return {"base": text, "query": None, "fragment": fragment, "findings": findings}
    return {"base": None, "query": text, "fragment": fragment, "findings": findings}


def parse_parameters(input_value: object, policy: OAuthPolicy, field: str):
    if isinstance(input_value, str):
        return parse_parameter_string(input_value, policy, field)
    return parse_parameter_object(input_value, policy, field)
