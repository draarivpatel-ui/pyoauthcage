"""OIDC discovery metadata, endpoint URL integrity, and offline SSRF checks."""
from __future__ import annotations

import json
import math
import re
from typing import Dict, List, Mapping, Optional, Tuple

from .errors import OAuthCageError, redact_sensitive_text
from .models import FindingCollector, OAuthAuditResult, OAuthFinding, finish_audit, has_blocking_findings
from .network import internal_hostname, ipv4_scope, ipv6_analysis, parse_ipv4_like, parse_ipv6_literal
from .policy import OAuthPolicy, resolve_policy
from .redirect import analyze_uri
from .util import bounded_text_input, reject_unknown_options, scan_object_injection_keys
from .validation import collect_string_findings

ENDPOINT_KEYS = (
    "authorization_endpoint",
    "token_endpoint",
    "jwks_uri",
    "userinfo_endpoint",
    "revocation_endpoint",
    "pushed_authorization_request_endpoint",
    "introspection_endpoint",
    "end_session_endpoint",
    "registration_endpoint",
    "device_authorization_endpoint",
    "backchannel_authentication_endpoint",
    "check_session_iframe",
    "federation_registration_endpoint",
    "signed_jwks_uri",
    "status_list_aggregation_endpoint",
)
REQUIRED_ENDPOINT_KEYS = ("authorization_endpoint", "token_endpoint", "jwks_uri")
ASYMMETRIC_ALGORITHMS = frozenset(
    (
        "RS256",
        "RS384",
        "RS512",
        "ES256",
        "ES384",
        "ES512",
        "PS256",
        "PS384",
        "PS512",
        "EdDSA",
    )
)
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
_HTTPS_REST_RE = re.compile(r"^https:(.*)$", re.IGNORECASE)


class _DuplicateKey(ValueError):
    pass


class _HugeInteger(ValueError):
    pass


class _NonFiniteNumber(ValueError):
    pass


_PARSE_FAILED = object()


def _endpoint_parts(input_value: str, field: str, findings: FindingCollector) -> Optional[Dict[str, object]]:
    if "#" in input_value:
        findings.add("PYOAUTHCAGE_ENDPOINT_FRAGMENT", field + " must not contain a fragment", field, "critical")
    if "\\" in input_value:
        findings.add("PYOAUTHCAGE_ENDPOINT_INVALID", field + " must not contain a backslash", field, "high")
    match = _HTTPS_REST_RE.match(input_value)
    if match is None:
        findings.add("PYOAUTHCAGE_ENDPOINT_SCHEME_DENIED", field + " must use HTTPS", field, "critical")
        return None
    rest = match.group(1).split("#", 1)[0]
    if not rest.startswith("//"):
        findings.add("PYOAUTHCAGE_ENDPOINT_HOST_INVALID", field + " must include an authority host", field, "high")
        return None
    without_slashes = rest[2:]
    path_positions = [position for position in (without_slashes.find("/"), without_slashes.find("?")) if position >= 0]
    path_start = min(path_positions) if path_positions else -1
    authority = without_slashes if path_start < 0 else without_slashes[:path_start]
    suffix = "" if path_start < 0 else without_slashes[path_start:]
    if not authority:
        findings.add("PYOAUTHCAGE_ENDPOINT_HOST_INVALID", field + " has an empty host", field, "high")
        return None
    if "@" in authority:
        findings.add("PYOAUTHCAGE_ENDPOINT_USERINFO", field + " must not contain user information", field, "critical")
        authority = authority.rsplit("@", 1)[1]
    host = ""
    port: Optional[str] = None
    bracketed = authority.startswith("[")
    if bracketed:
        close = authority.find("]")
        if close < 0:
            findings.add("PYOAUTHCAGE_ENDPOINT_HOST_INVALID", field + " has malformed IPv6 brackets", field, "high")
            return None
        host = authority[1:close]
        tail = authority[close + 1 :]
        if tail:
            if not tail.startswith(":"):
                findings.add("PYOAUTHCAGE_ENDPOINT_HOST_INVALID", field + " has malformed text after an IPv6 host", field, "high")
                return None
            port = tail[1:]
    else:
        colon_count = authority.count(":")
        if colon_count > 1:
            findings.add("PYOAUTHCAGE_ENDPOINT_HOST_INVALID", field + " contains an unbracketed IPv6 literal", field, "high")
            return None
        if colon_count == 1:
            host, port = authority.rsplit(":", 1)
        else:
            host = authority
    if port is not None:
        if not (port.isascii() and port.isdigit()) or len(port) > 5 or int(port or "0") > 65535 or int(port or "0") == 0:
            findings.add("PYOAUTHCAGE_ENDPOINT_PORT_DENIED", field + " contains an invalid port", field, "high")
            port = None
        else:
            port = str(int(port))
    query_index = suffix.find("?")
    return {
        "host": host,
        "port": port,
        "bracketed": bracketed,
        "path": suffix if query_index < 0 else suffix[:query_index],
        "query": None if query_index < 0 else suffix[query_index + 1 :],
    }


def _audit_host(parts: Mapping[str, object], policy: OAuthPolicy, field: str, findings: FindingCollector) -> Dict[str, object]:
    if bool(parts["bracketed"]):
        parsed = parse_ipv6_literal(parts["host"])
        if parsed is None or not parsed.get("valid"):
            findings.add("PYOAUTHCAGE_ENDPOINT_HOST_INVALID", field + " has an invalid IPv6 literal", field, "high")
            return {"host_kind": "ipv6", "ip_scope": "invalid", "tunnel": None}
        analysis = ipv6_analysis(list(parsed["groups"]))  # type: ignore[arg-type]
        if analysis["tunnel"] is not None:
            findings.add("PYOAUTHCAGE_ENDPOINT_TUNNEL_DENIED", field + " uses an IPv6 transition or tunnel encoding", field, "critical")
        if analysis["scope"] == "metadata" or analysis.get("embedded_scope") == "metadata":
            findings.add("PYOAUTHCAGE_ENDPOINT_METADATA_DENIED", field + " targets cloud instance metadata infrastructure", field, "critical")
        embedded_scope = analysis.get("embedded_scope")
        effective_scope = embedded_scope if isinstance(embedded_scope, str) and embedded_scope != "public" else analysis["scope"]
        if effective_scope != "public":
            findings.add("PYOAUTHCAGE_ENDPOINT_IP_NOT_PUBLIC", field + " targets a non-public or special-purpose IP range", field, "critical")
        return {"host_kind": "ipv6", "ip_scope": effective_scope, "tunnel": analysis["tunnel"]}

    host = str(parts["host"]).lower()
    if not host or "%" in host:
        findings.add("PYOAUTHCAGE_ENDPOINT_HOST_INVALID", field + " host is empty or percent encoded", field, "high")
        return {"host_kind": "domain", "ip_scope": None, "tunnel": None}
    ipv4 = parse_ipv4_like(host)
    if ipv4 is not None and ipv4.get("numeric_like"):
        if not ipv4.get("valid") or ipv4.get("obfuscated"):
            findings.add("PYOAUTHCAGE_ENDPOINT_IP_OBFUSCATED", field + " uses an ambiguous decimal, octal, hexadecimal, or shorthand IPv4 form", field, "critical")
            return {"host_kind": "ipv4", "ip_scope": "obfuscated", "tunnel": None}
        scope = ipv4_scope(list(ipv4["bytes"]))  # type: ignore[arg-type]
        if scope == "metadata":
            findings.add("PYOAUTHCAGE_ENDPOINT_METADATA_DENIED", field + " targets cloud instance metadata infrastructure", field, "critical")
        if scope != "public":
            findings.add("PYOAUTHCAGE_ENDPOINT_IP_NOT_PUBLIC", field + " targets a non-public or special-purpose IP range", field, "critical")
        return {"host_kind": "ipv4", "ip_scope": scope, "tunnel": None}

    normalized = host.rstrip(".")
    if internal_hostname(normalized):
        findings.add("PYOAUTHCAGE_ENDPOINT_INTERNAL_HOST", field + " targets localhost, a single-label, .local, or .internal name", field, "critical")
    trailing_dot = host.endswith(".")
    core = host[:-1] if trailing_dot else host
    if any(ord(char) > 0x7F for char in core):
        findings.add("PYOAUTHCAGE_ENDPOINT_HOST_INVALID", field + " host must be ASCII or punycode encoded", field, "high")
        return {"host_kind": "domain", "ip_scope": None, "tunnel": None}
    ascii_core = core.lower()
    if len(ascii_core) > 253:
        findings.add("PYOAUTHCAGE_ENDPOINT_HOST_INVALID", field + " host is not a valid DNS name", field, "high")
    else:
        labels = ascii_core.split(".")
        if any(not label or len(label) > 63 or _LABEL_RE.match(label) is None for label in labels):
            findings.add("PYOAUTHCAGE_ENDPOINT_HOST_INVALID", field + " host is not a valid DNS name", field, "high")
    return {"host_kind": "domain", "ip_scope": None, "tunnel": None}


def _canonical_https(value: object, policy: OAuthPolicy, field: str, findings: FindingCollector) -> Optional[str]:
    analyzed = analyze_uri(value, policy, field)
    blocking = has_blocking_findings(analyzed["findings"])
    if blocking:
        findings.add("PYOAUTHCAGE_ENDPOINT_INVALID", field + " is not a valid canonical HTTPS URI", field, "high")
        return None
    meta = analyzed["meta"]
    if meta is None or meta["scheme"] != "https":
        findings.add("PYOAUTHCAGE_ENDPOINT_SCHEME_DENIED", field + " must use HTTPS", field, "critical")
        return None
    return str(analyzed["canonical"])


def audit_endpoint_url(endpoint: object, policy: object = None) -> OAuthAuditResult:
    """Audit one OIDC endpoint URL for HTTPS, canonical form, and SSRF posture."""
    resolved = resolve_policy(policy)
    findings = FindingCollector(resolved.max_findings)
    basic: List[OAuthFinding] = []
    collect_string_findings(endpoint, "endpoint", resolved.max_uri_length, basic)
    findings.extend(basic)
    analyzed = analyze_uri(endpoint, resolved, "endpoint") if isinstance(endpoint, str) else {"canonical": None, "meta": None, "findings": []}
    if has_blocking_findings(analyzed["findings"]):
        findings.add("PYOAUTHCAGE_ENDPOINT_INVALID", "endpoint is not a valid canonical URI", "endpoint", "high")
    parts = _endpoint_parts(endpoint, "endpoint", findings) if isinstance(endpoint, str) else None
    host_result: Dict[str, object] = {"host_kind": None, "ip_scope": None, "tunnel": None}
    effective_port = "443"
    if parts is not None:
        host_result = _audit_host(parts, resolved, "endpoint", findings)
        effective_port = "443" if parts["port"] is None else str(parts["port"])
        if effective_port not in resolved.allowed_endpoint_ports:
            findings.add("PYOAUTHCAGE_ENDPOINT_PORT_DENIED", "endpoint uses a port denied by policy", "endpoint", "high")
        if parts["query"] is not None and not resolved.allow_endpoint_queries:
            findings.add("PYOAUTHCAGE_ENDPOINT_QUERY_DENIED", "endpoint URL must not contain a query component", "endpoint", "high")
    safe_canonical = None if has_blocking_findings(findings.items) or findings.truncated else analyzed["canonical"]
    return finish_audit(
        "endpoint-url",
        resolved.name,
        findings,
        {
            "canonical": None if safe_canonical is None else redact_sensitive_text(safe_canonical),
            "host_kind": host_result["host_kind"],
            "ip_scope": host_result["ip_scope"],
            "tunnel": host_result["tunnel"],
            "port": effective_port,
        },
    )


def _document_stats(value: object, max_depth_limit: int, max_keys_limit: int) -> Dict[str, object]:
    keys = 0
    max_depth = 0
    cyclic = False
    exceeded = False
    stack = [(value, 0, frozenset())]
    seen = set()
    while stack:
        item, depth, path = stack.pop()
        if not isinstance(item, (Mapping, list, tuple)):
            continue
        if depth > max_depth_limit:
            exceeded = True
            break
        identity = id(item)
        if identity in path:
            cyclic = True
            break
        if identity in seen:
            continue
        seen.add(identity)
        max_depth = max(max_depth, depth)
        if isinstance(item, Mapping):
            keys += len(item)
            children = list(item.values())
        else:
            keys += len(item)
            children = list(item)
        if keys > max_keys_limit:
            exceeded = True
            break
        next_path = path | {identity}
        for child in children:
            stack.append((child, depth + 1, next_path))
    return {"keys": keys, "max_depth": max_depth, "cyclic": cyclic, "exceeded": exceeded}


def _parse_int_factory(policy: OAuthPolicy):
    def parse_int(token: str) -> int:
        digits = token[1:] if token.startswith("-") else token
        if len(digits) > policy.max_json_int_digits:
            raise _HugeInteger("integer digit limit exceeded")
        return int(token)

    return parse_int


def _parse_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise _NonFiniteNumber("non finite float")
    return value


def _parse_constant(token: str) -> object:
    raise _NonFiniteNumber("non finite constant")


def _object_pairs_no_duplicates(pairs: List[Tuple[str, object]]) -> Dict[str, object]:
    output: Dict[str, object] = {}
    for key, value in pairs:
        if key in output:
            raise _DuplicateKey("duplicate object key")
        output[key] = value
    return output



def _json_nesting_exceeds(text: str, max_depth: int) -> bool:
    """Measure JSON container nesting without recursive descent."""
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "{[":
            depth += 1
            if depth > max_depth:
                return True
        elif char in "}]":
            depth -= 1
            if depth < 0:
                return False
    return False

def _parse_discovery_input(input_value: object, policy: OAuthPolicy, findings: FindingCollector) -> object:
    if isinstance(input_value, Mapping):
        return input_value
    try:
        text = bounded_text_input(input_value, max_bytes=policy.max_discovery_bytes, field="discovery")
    except OAuthCageError as error:
        findings.add(error.code, error.detail, "discovery", "high")
        return _PARSE_FAILED
    if _json_nesting_exceeds(text, policy.max_discovery_depth):
        findings.add("PYOAUTHCAGE_RESOURCE_LIMIT", "discovery JSON exceeds the configured nesting depth", "discovery", "high")
        return _PARSE_FAILED
    try:
        return json.loads(
            text,
            object_pairs_hook=_object_pairs_no_duplicates,
            parse_int=_parse_int_factory(policy),
            parse_float=_parse_float,
            parse_constant=_parse_constant,
        )
    except _DuplicateKey:
        findings.add("PYOAUTHCAGE_DISCOVERY_DUPLICATE_KEY", "discovery document contains a duplicate object key", "discovery", "critical")
    except _HugeInteger:
        findings.add("PYOAUTHCAGE_RESOURCE_LIMIT", "discovery document contains an integer outside the digit limit", "discovery", "high")
    except (_NonFiniteNumber, ValueError):
        findings.add("PYOAUTHCAGE_DISCOVERY_INVALID_JSON", "discovery document is not valid or finite JSON", "discovery", "high")
    except (json.JSONDecodeError, TypeError):
        findings.add("PYOAUTHCAGE_DISCOVERY_INVALID_JSON", "discovery document is not valid JSON", "discovery", "high")
    return _PARSE_FAILED


def _copy_endpoint_findings(result: object, field: str, findings: FindingCollector) -> None:
    for finding in result.findings:  # type: ignore[attr-defined]
        findings.add(finding.code, finding.message, field, finding.severity)
    if result.truncated:  # type: ignore[attr-defined]
        findings.add("PYOAUTHCAGE_FINDINGS_TRUNCATED", "endpoint finding output was capped and the audit is failed closed", field, "high")


def _audit_algorithm_metadata(document: Mapping[str, object], policy: OAuthPolicy, findings: FindingCollector) -> None:
    algorithms = document.get("id_token_signing_alg_values_supported")
    if not isinstance(algorithms, list) or not algorithms or any(not isinstance(item, str) for item in algorithms):
        findings.add("PYOAUTHCAGE_DISCOVERY_INSECURE_ALGORITHM", "discovery document must publish a non-empty signing algorithm array", "id_token_signing_alg_values_supported", "high")
        return
    if "none" in algorithms:
        findings.add("PYOAUTHCAGE_DISCOVERY_INSECURE_ALGORITHM", "discovery document permits unsigned ID tokens", "id_token_signing_alg_values_supported", "critical")
    if any(re.match(r"^HS(?:256|384|512)$", item) for item in algorithms if isinstance(item, str)):
        findings.add("PYOAUTHCAGE_DISCOVERY_INSECURE_ALGORITHM", "discovery document permits symmetric ID token signatures in an asymmetric flow", "id_token_signing_alg_values_supported", "critical")
    if policy.require_asymmetric_id_token_algorithms and not any(item in ASYMMETRIC_ALGORITHMS for item in algorithms):
        findings.add("PYOAUTHCAGE_DISCOVERY_ASYMMETRIC_REQUIRED", "discovery document does not offer a recognized asymmetric ID token algorithm", "id_token_signing_alg_values_supported", "high")


def _audit_flow_metadata(document: Mapping[str, object], findings: FindingCollector) -> None:
    response_types = document.get("response_types_supported")
    if isinstance(response_types, list):
        for response_type in response_types:
            if isinstance(response_type, str) and re.search(r"(?:^| )(?:token|id_token)(?: |$)", response_type):
                findings.add("PYOAUTHCAGE_DISCOVERY_INSECURE_FLOW", "discovery document advertises implicit or hybrid token flows", "response_types_supported", "critical")
                break
    grants = document.get("grant_types_supported")
    if isinstance(grants, list) and "password" in grants:
        findings.add("PYOAUTHCAGE_DISCOVERY_INSECURE_FLOW", "discovery document advertises the resource owner password credentials grant", "grant_types_supported", "critical")
    if isinstance(grants, list) and "implicit" in grants:
        findings.add("PYOAUTHCAGE_DISCOVERY_INSECURE_FLOW", "discovery document advertises the implicit grant", "grant_types_supported", "critical")


def _audit_pkce_metadata(document: Mapping[str, object], policy: OAuthPolicy, findings: FindingCollector) -> None:
    methods = document.get("code_challenge_methods_supported")
    if not isinstance(methods, list) or not methods:
        if policy.require_s256_in_discovery:
            findings.add("PYOAUTHCAGE_DISCOVERY_PKCE_MISSING", "discovery document does not advertise PKCE methods", "code_challenge_methods_supported", "high")
        return
    if "S256" not in methods:
        findings.add("PYOAUTHCAGE_DISCOVERY_PKCE_MISSING", "discovery document does not advertise S256 PKCE", "code_challenge_methods_supported", "critical")
    if "plain" in methods:
        findings.add("PYOAUTHCAGE_DISCOVERY_INSECURE_FLOW", "discovery document advertises plain PKCE downgrade support", "code_challenge_methods_supported", "critical")


def _mapping_integer_too_large(value: object, limit: int) -> bool:
    if not isinstance(value, int) or isinstance(value, bool):
        return False
    try:
        digits = len(str(abs(value)))
    except (ValueError, OverflowError):
        return True
    return digits > limit


def _scan_mapping_numbers_and_keys(value: object, policy: OAuthPolicy, findings: FindingCollector) -> bool:
    """Scan non-string keys and oversized ints iteratively. Returns True if bad."""
    bad = False
    stack = [value]
    seen = set()
    while stack:
        item = stack.pop()
        if isinstance(item, Mapping):
            identity = id(item)
            if identity in seen:
                continue
            seen.add(identity)
            for key, nested in item.items():
                if not isinstance(key, str):
                    bad = True
                if _mapping_integer_too_large(nested, policy.max_json_int_digits):
                    bad = True
                if isinstance(nested, float) and not math.isfinite(nested):
                    bad = True
                if isinstance(nested, (Mapping, list, tuple)):
                    stack.append(nested)
        elif isinstance(item, (list, tuple)):
            identity = id(item)
            if identity in seen:
                continue
            seen.add(identity)
            for nested in item:
                if _mapping_integer_too_large(nested, policy.max_json_int_digits):
                    bad = True
                if isinstance(nested, float) and not math.isfinite(nested):
                    bad = True
                if isinstance(nested, (Mapping, list, tuple)):
                    stack.append(nested)
    return bad


def _scan_mapping_unpaired_surrogates(value: object) -> bool:
    stack = [value]
    seen = set()
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if any(0xD800 <= ord(char) <= 0xDFFF for char in item):
                return True
            continue
        if isinstance(item, Mapping):
            identity = id(item)
            if identity in seen:
                continue
            seen.add(identity)
            for key, nested in item.items():
                if isinstance(key, str) and any(0xD800 <= ord(char) <= 0xDFFF for char in key):
                    return True
                if isinstance(nested, (str, Mapping, list, tuple)):
                    stack.append(nested)
        elif isinstance(item, (list, tuple)):
            identity = id(item)
            if identity in seen:
                continue
            seen.add(identity)
            for nested in item:
                if isinstance(nested, (str, Mapping, list, tuple)):
                    stack.append(nested)
    return False


def audit_discovery_metadata(input_value: object, expected_issuer: object = None, policy: object = None, **options: object) -> OAuthAuditResult:
    """Audit an OIDC discovery document without network access or JSON recursion."""
    reject_unknown_options(options, {"policy", "expectedIssuer"}, "discovery audit")
    resolved = resolve_policy(policy if policy is not None else options.get("policy"))
    if expected_issuer is None:
        expected_issuer = options.get("expectedIssuer")
    findings = FindingCollector(resolved.max_findings)
    document = _parse_discovery_input(input_value, resolved, findings)
    parse_failed = document is _PARSE_FAILED
    if parse_failed:
        document = None
    usable = isinstance(document, Mapping)
    if not usable and not parse_failed:
        findings.add("PYOAUTHCAGE_DISCOVERY_INVALID_DOCUMENT", "discovery document must be a JSON object", "discovery", "high")
    if usable:
        assert isinstance(document, Mapping)
        injection_key = scan_object_injection_keys(document)
        if injection_key is not None:
            findings.add("PYOAUTHCAGE_PROTOTYPE_POLLUTION", "discovery document contains an object injection key", "discovery", "critical")
            usable = False
        stats = _document_stats(document, resolved.max_discovery_depth, resolved.max_discovery_keys)
        if stats["cyclic"] or stats["exceeded"] or int(stats["max_depth"]) > resolved.max_discovery_depth or int(stats["keys"]) > resolved.max_discovery_keys:
            findings.add("PYOAUTHCAGE_RESOURCE_LIMIT", "discovery document exceeds depth, key count, or structure limits", "discovery", "high")
            usable = False
        if _scan_mapping_numbers_and_keys(document, resolved, findings):
            findings.add("PYOAUTHCAGE_RESOURCE_LIMIT", "discovery document contains non-string keys, non-finite numbers, or oversized integers", "discovery", "high")
            usable = False
        if _scan_mapping_unpaired_surrogates(document):
            findings.add("PYOAUTHCAGE_UNPAIRED_SURROGATE", "discovery document contains an unpaired Unicode surrogate", "discovery", "high")
            usable = False

    issuer_canonical = None
    expected_canonical = None
    if usable:
        assert isinstance(document, Mapping)
        issuer = document.get("issuer")
        if not isinstance(issuer, str) or not issuer:
            findings.add("PYOAUTHCAGE_DISCOVERY_ISSUER_REQUIRED", "discovery document requires issuer", "issuer", "high")
        else:
            issuer_canonical = _canonical_https(issuer, resolved, "issuer", findings)
            issuer_parts = _endpoint_parts(issuer, "issuer", findings)
            if issuer_parts is not None and issuer_parts["query"] is not None:
                findings.add("PYOAUTHCAGE_DISCOVERY_INVALID_DOCUMENT", "issuer must not contain a query component", "issuer", "high")
        if not isinstance(expected_issuer, str) or not expected_issuer:
            findings.add("PYOAUTHCAGE_ISSUER_EXPECTED_REQUIRED", "expected_issuer is required for issuer confusion defense", "expected_issuer", "critical")
        else:
            expected_canonical = _canonical_https(expected_issuer, resolved, "expected_issuer", findings)
        if issuer_canonical is not None and expected_canonical is not None and issuer_canonical != expected_canonical:
            findings.add("PYOAUTHCAGE_DISCOVERY_ISSUER_MISMATCH", "discovery issuer does not exactly match the expected issuer", "issuer", "critical")

        aliases = document.get("mtls_endpoint_aliases")
        if isinstance(aliases, Mapping):
            for key, value in aliases.items():
                if key not in ENDPOINT_KEYS or value is None:
                    continue
                label = "mtls_endpoint_aliases." + key
                if isinstance(value, str):
                    _copy_endpoint_findings(audit_endpoint_url(value, resolved), label, findings)
                else:
                    findings.add("PYOAUTHCAGE_ENDPOINT_INVALID", "discovery endpoint must be a string", label, "high")
        elif aliases is not None:
            findings.add("PYOAUTHCAGE_DISCOVERY_INVALID_DOCUMENT", "mtls_endpoint_aliases must be an object", "mtls_endpoint_aliases", "high")
        for key in ENDPOINT_KEYS:
            value = document.get(key)
            required = key in REQUIRED_ENDPOINT_KEYS
            if value is None:
                if required:
                    findings.add("PYOAUTHCAGE_DISCOVERY_ENDPOINT_REQUIRED", "discovery document lacks a required HTTPS endpoint", key, "high")
                continue
            if not isinstance(value, str):
                findings.add("PYOAUTHCAGE_ENDPOINT_INVALID", "discovery endpoint must be a string", key, "high")
                continue
            endpoint_result = audit_endpoint_url(value, resolved)
            _copy_endpoint_findings(endpoint_result, key, findings)
        _audit_algorithm_metadata(document, resolved, findings)
        _audit_flow_metadata(document, findings)
        _audit_pkce_metadata(document, resolved, findings)

    return finish_audit(
        "discovery-metadata",
        resolved.name,
        findings,
        {
            "issuer_matches": issuer_canonical is not None and expected_canonical is not None and issuer_canonical == expected_canonical,
            "required_endpoints_present": usable and all(isinstance(document.get(key), str) for key in REQUIRED_ENDPOINT_KEYS),
            "endpoints_audited": sum(1 for key in ENDPOINT_KEYS if usable and isinstance(document.get(key), str)),
        },
    )
