"""RFC 3986 aware redirect URI canonicalization and exact-match enforcement."""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Mapping, Optional, Tuple

from .errors import OAuthCageError, redact_sensitive_text
from .models import FindingCollector, OAuthAuditResult, OAuthFinding, finish_audit, has_blocking_findings
from .network import canonical_ipv6, parse_ipv4_like
from .params import decode_percent_layers, scan_sensitive_query_parameter_names
from .policy import OAuthPolicy, resolve_policy
from .util import UNRESERVED_CHARS, first_unsafe_character, freeze_deep, reject_unknown_options
from .validation import collect_string_findings

DANGEROUS_SCHEMES = frozenset(("javascript", "data", "vbscript", "file", "blob", "filesystem"))
FORBIDDEN_ASCII = frozenset(("<", ">", '"', "{", "}", "|", "^", "`"))
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):(.*)$")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")


def _split_scheme(text: str) -> Optional[Tuple[str, str]]:
    match = _SCHEME_RE.match(text)
    if match is None:
        return None
    return match.group(1).lower(), match.group(2)


def _split_query(text: str) -> Tuple[str, Optional[str]]:
    index = text.find("?")
    if index < 0:
        return text, None
    return text[:index], text[index + 1 :]


def _parse_authority(before_query: str, field: str, findings: List[OAuthFinding]) -> Dict[str, object]:
    if not before_query.startswith("//"):
        return {"authority": None, "path": before_query}
    remainder = before_query[2:]
    slash = remainder.find("/")
    authority = remainder if slash < 0 else remainder[:slash]
    path = "" if slash < 0 else remainder[slash:]
    if not authority:
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_HOST_INVALID", "high", field + " has an empty authority", field))
        return {"authority": None, "path": path}
    if "@" in authority:
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_USERINFO", "critical", field + " contains user information", field))
        authority = authority.rsplit("@", 1)[1]
    host_text = ""
    port_text: Optional[str] = None
    bracketed = authority.startswith("[")
    if bracketed:
        close = authority.find("]")
        if close < 0:
            findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_HOST_INVALID", "high", field + " has malformed IPv6 brackets", field))
            host_text = authority
            bracketed = False
        else:
            host_text = authority[1:close]
            suffix = authority[close + 1 :]
            if suffix:
                if not suffix.startswith(":"):
                    findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_HOST_INVALID", "high", field + " has malformed text after an IPv6 host", field))
                else:
                    port_text = suffix[1:]
    else:
        colon_count = authority.count(":")
        if colon_count > 1:
            findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_HOST_INVALID", "high", field + " contains an unbracketed IPv6 literal", field))
            host_text = authority
        elif colon_count == 1:
            host_text, port_text = authority.rsplit(":", 1)
        else:
            host_text = authority
    if not host_text:
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_HOST_INVALID", "high", field + " has an empty host", field))
    port: Optional[str] = None
    if port_text is not None:
        if not (port_text.isascii() and port_text.isdigit()) or len(port_text) > 5 or int(port_text or "0") > 65535 or int(port_text or "0") == 0:
            findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_PORT_INVALID", "high", field + " has an invalid port", field))
        else:
            port = str(int(port_text))
    return {"authority": {"raw_host": host_text, "port": port, "bracketed": bracketed}, "path": path}


def _canonical_host(host_text: str, bracketed: bool, field: str, findings: List[OAuthFinding]) -> Optional[Dict[str, object]]:
    if bracketed:
        canonical = canonical_ipv6(host_text)
        if canonical is None:
            findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_HOST_INVALID", "high", field + " has an invalid IPv6 host", field))
            return None
        return {"text": "[" + canonical + "]", "kind": "ipv6", "loopback": canonical == "::1"}
    if "%" in host_text or "[" in host_text or "]" in host_text:
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_HOST_INVALID", "high", field + " host contains forbidden characters", field))
        return None
    ipv4 = parse_ipv4_like(host_text)
    if ipv4 is not None and ipv4.get("valid") and not ipv4.get("obfuscated"):
        canonical = str(ipv4["canonical"])
        return {"text": canonical, "kind": "ipv4", "loopback": canonical == "127.0.0.1"}
    if ipv4 is not None and ipv4.get("numeric_like"):
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_HOST_INVALID", "high", field + " host uses an ambiguous IPv4 representation", field))
        return None
    if len(host_text) > 253 or not host_text:
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_HOST_INVALID", "high", field + " host is not a valid DNS name", field))
        return None
    trailing_dot = host_text.endswith(".")
    core = host_text[:-1] if trailing_dot else host_text
    if any(ord(char) > 0x7F for char in core):
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_HOST_INVALID", "high", field + " host must be ASCII or punycode encoded", field))
        return None
    ascii_core = core.lower()
    if len(ascii_core) > 253:
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_HOST_INVALID", "high", field + " host is not a valid DNS name", field))
        return None
    labels = ascii_core.split(".")
    if any(not label or len(label) > 63 or _LABEL_RE.match(label) is None for label in labels):
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_HOST_INVALID", "high", field + " host is not a valid DNS name", field))
        return None
    canonical_text = ascii_core + ("." if trailing_dot else "")
    return {"text": canonical_text, "kind": "domain", "loopback": ascii_core == "localhost"}


def _canonicalize_component(text: str, context: str, field: str, findings: List[OAuthFinding]) -> str:
    output: List[str] = []
    index = 0
    while index < len(text):
        char = text[index]
        if char == "%":
            if index + 2 >= len(text) or not all(digit in "0123456789abcdefABCDEF" for digit in text[index + 1 : index + 3]):
                findings.append(OAuthFinding("PYOAUTHCAGE_INVALID_ENCODING", "high", field + " contains malformed percent encoding", field))
                output.append("%")
                index += 1
                continue
            hex_text = text[index + 1 : index + 3]
            byte = int(hex_text, 16)
            decoded = chr(byte)
            if byte <= 0x1F or byte == 0x7F:
                findings.append(OAuthFinding("PYOAUTHCAGE_CONTROL_CHARACTER", "high", field + " contains a percent encoded control character", field))
            if context == "path" and byte == 0x2F:
                findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_PATH_TRAVERSAL", "critical", field + " contains an encoded path separator", field))
            if context == "path" and byte == 0x5C:
                findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_BACKSLASH", "critical", field + " contains an encoded path separator", field))
            if byte < 0x80 and decoded in UNRESERVED_CHARS:
                output.append(decoded)
            else:
                output.append("%" + hex_text.upper())
            index += 3
            continue
        if char == "\\":
            findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_BACKSLASH", "critical", field + " contains a backslash", field))
        elif char in FORBIDDEN_ASCII:
            findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_INVALID", "high", field + " contains a character that must be percent encoded", field))
        code = ord(char)
        if code > 0x7F:
            try:
                for byte in char.encode("utf-8"):
                    output.append("%" + format(byte, "02X"))
            except UnicodeEncodeError:
                output.append("%EF%BF%BD")
        else:
            output.append(char)
        index += 1
    return "".join(output)


def _scan_path(path: str, field: str, findings: List[OAuthFinding]) -> None:
    if "//" in path:
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_DOUBLE_SLASH", "critical", field + " contains a repeated path slash", field))
    for segment in path.split("/"):
        if not segment:
            continue
        layer = decode_percent_layers(segment)
        decoded = str(layer["text"])
        if layer["invalid_encoding"] or layer["incomplete"]:
            findings.append(OAuthFinding("PYOAUTHCAGE_INVALID_ENCODING", "high", field + " path contains invalid or excessively nested percent encoding", field))
        if decoded in (".", "..") or (decoded and all(char == "." for char in decoded)):
            findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_PATH_TRAVERSAL", "critical", field + " path contains a dot traversal segment", field))
        if "/" in decoded:
            findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_PATH_TRAVERSAL", "critical", field + " path contains an encoded slash separator", field))
        if "\\" in decoded:
            findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_BACKSLASH", "critical", field + " path contains an encoded backslash", field))
        unsafe = first_unsafe_character(decoded)
        if unsafe is not None:
            findings.append(OAuthFinding("PYOAUTHCAGE_CONTROL_CHARACTER", "high", field + " path contains an encoded control or format character", field))
        if any(char.isspace() for char in decoded):
            findings.append(OAuthFinding("PYOAUTHCAGE_WHITESPACE", "high", field + " path contains encoded whitespace", field))


def _scan_query(query: Optional[str], field: str, findings: List[OAuthFinding]) -> None:
    if query is None:
        return
    sensitive_scan = scan_sensitive_query_parameter_names(query)
    if sensitive_scan["invalid_encoding"] or sensitive_scan["incomplete"]:
        findings.append(OAuthFinding("PYOAUTHCAGE_INVALID_ENCODING", "high", field + " query contains invalid or excessively nested percent encoding", field))
    if sensitive_scan["sensitive"]:
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_SECRET_IN_QUERY", "critical", field + " query contains a sensitive OAuth parameter name", field))
    layer = decode_percent_layers(query, plus_as_space=True)
    decoded_query = str(layer["text"])
    if layer["invalid_encoding"] or layer["incomplete"]:
        findings.append(OAuthFinding("PYOAUTHCAGE_INVALID_ENCODING", "high", field + " query contains invalid or excessively nested percent encoding", field))
    if "\\" in decoded_query:
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_BACKSLASH", "critical", field + " query contains an encoded backslash", field))
    if first_unsafe_character(decoded_query) is not None:
        findings.append(OAuthFinding("PYOAUTHCAGE_CONTROL_CHARACTER", "high", field + " query contains an encoded control or format character", field))
    if any(char.isspace() for char in decoded_query):
        findings.append(OAuthFinding("PYOAUTHCAGE_WHITESPACE", "high", field + " query contains encoded whitespace", field))


def analyze_uri(input_value: object, policy: OAuthPolicy, field: str = "redirect_uri") -> Dict[str, object]:
    """Analyze and canonically encode one URI without network access."""
    findings: List[OAuthFinding] = []
    if not collect_string_findings(input_value, field, policy.max_uri_length, findings):
        return {"canonical": None, "meta": None, "findings": findings}
    text = str(input_value)
    if "#" in text:
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_FRAGMENT", "critical", field + " must not contain a fragment", field))
    if "\\" in text:
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_BACKSLASH", "critical", field + " must not contain a backslash", field))
    scheme_parts = _split_scheme(text)
    if scheme_parts is None:
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_NOT_ABSOLUTE", "high", field + " must be an absolute URI with a scheme", field))
        return {"canonical": None, "meta": None, "findings": findings}
    scheme, rest = scheme_parts
    rest = rest.split("#", 1)[0]
    if scheme in DANGEROUS_SCHEMES:
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_DANGEROUS_SCHEME", "critical", field + " uses a dangerous URI scheme", field))
    custom = scheme not in ("https", "http")
    if custom:
        explicitly_allowed = policy.allow_custom_schemes and scheme in policy.allowed_custom_schemes
        if not explicitly_allowed:
            findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_CUSTOM_SCHEME", "critical", field + " uses a custom scheme that is not explicitly allowlisted", field))
        elif "." not in scheme:
            findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_CUSTOM_SCHEME", "high", field + " custom scheme is not reverse domain qualified", field))
        else:
            findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_CUSTOM_SCHEME", "medium", field + " uses a custom scheme with platform hijacking risk", field))
    elif scheme not in policy.allowed_redirect_schemes:
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_SCHEME_DENIED", "high", field + " uses a URI scheme denied by policy", field))

    before_query, query = _split_query(rest)
    authority_parts = _parse_authority(before_query, field, findings)
    canonical_authority = ""
    host_info: Optional[Dict[str, object]] = None
    authority = authority_parts["authority"]
    if scheme in ("https", "http") and authority is None:
        findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_HOST_INVALID", "high", field + " requires an authority host", field))
    if authority is not None:
        host_info = _canonical_host(str(authority["raw_host"]), bool(authority["bracketed"]), field, findings)
        if host_info is not None:
            canonical_authority = "//" + str(host_info["text"]) + ("" if authority["port"] is None else ":" + str(authority["port"]))
    if scheme == "http" and host_info is not None:
        host_text = str(host_info["text"])
        exact_loopback = (host_info["kind"] == "ipv4" and host_text == "127.0.0.1") or (host_info["kind"] == "ipv6" and host_text == "[::1]")
        localhost = host_info["kind"] == "domain" and host_text.rstrip(".") == "localhost"
        if exact_loopback:
            if not policy.allow_loopback_http:
                findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_HTTP_NOT_LOOPBACK", "critical", field + " uses HTTP when loopback HTTP is disabled", field))
        elif localhost:
            if not policy.allow_localhost_http:
                findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_LOCALHOST_HTTP", "critical", field + " uses localhost HTTP without explicit localhost enablement", field))
        else:
            findings.append(OAuthFinding("PYOAUTHCAGE_REDIRECT_HTTP_NOT_LOOPBACK", "critical", field + " uses HTTP outside an exact approved loopback redirect", field))

    canonical_path = _canonicalize_component(str(authority_parts["path"]), "path", field, findings)
    _scan_path(canonical_path, field, findings)
    canonical_query = None if query is None else _canonicalize_component(query, "query", field, findings)
    _scan_query(query, field, findings)
    canonical = scheme + ":" + canonical_authority + canonical_path + ("" if canonical_query is None else "?" + canonical_query)
    meta = freeze_deep(
        {
            "scheme": scheme,
            "custom_scheme": custom,
            "has_authority": authority is not None,
            "host_kind": None if host_info is None else host_info["kind"],
            "loopback": False if host_info is None else host_info["loopback"],
            "port": None if authority is None else authority["port"],
            "has_query": query is not None,
        }
    )
    return {"canonical": canonical, "meta": meta, "findings": findings}


def _loopback_ip_without_port(analyzed: Mapping[str, object]) -> Optional[str]:
    """Return an http loopback IP redirect URI without its port, else None.

    RFC 8252 section 7.3 and RFC 9700 section 4.1.3 require any port for
    loopback IP redirect URIs of native apps. Host, path and query stay exact.
    """
    canonical = analyzed["canonical"]
    meta = analyzed["meta"]
    if canonical is None or meta is None or meta["scheme"] != "http" or not meta["loopback"]:
        return None
    if meta["host_kind"] == "ipv4":
        head = "http://127.0.0.1"
    elif meta["host_kind"] == "ipv6":
        head = "http://[::1]"
    else:
        return None
    with_port = head if meta["port"] is None else head + ":" + str(meta["port"])
    text = str(canonical)
    if not text.startswith(with_port):
        return None
    return head + text[len(with_port) :]


def _normalize_registered(value: object) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, Iterable) and not isinstance(value, (bytes, bytearray, memoryview, Mapping)):
        try:
            return [item for item in value]  # type: ignore[union-attr]
        except TypeError:
            return []
    return []


def _effective_policy(policy: object, options: Dict[str, object]) -> OAuthPolicy:
    base = resolve_policy(policy if policy is not None else options.get("policy"))
    patch = {}
    aliases = {
        "allow_loopback_http": "allowLoopbackHttp",
        "allow_localhost_http": "allowLocalhostHttp",
        "allow_custom_schemes": "allowCustomSchemes",
        "allowed_custom_schemes": "allowedCustomSchemes",
        "max_uri_length": "maxUriLength",
    }
    for key, camel in aliases.items():
        if key in options:
            patch[key] = options[key]
        elif camel in options:
            patch[key] = options[camel]
    if patch:
        return base.with_overrides(**patch)
    return base


def audit_redirect_uri(candidate: object, registered_redirect_uris: object = None, policy: object = None, **options: object) -> OAuthAuditResult:
    """Audit a redirect URI and require canonical exact-match registration."""
    allowed_options = {
        "policy",
        "registered_redirect_uris",
        "registeredRedirectUris",
        "allow_loopback_http",
        "allowLoopbackHttp",
        "allow_localhost_http",
        "allowLocalhostHttp",
        "allow_custom_schemes",
        "allowCustomSchemes",
        "allowed_custom_schemes",
        "allowedCustomSchemes",
        "max_uri_length",
        "maxUriLength",
    }
    reject_unknown_options(options, allowed_options, "redirect audit")
    effective = _effective_policy(policy, options)
    registered_input = registered_redirect_uris if registered_redirect_uris is not None else options.get("registered_redirect_uris", options.get("registeredRedirectUris"))
    registered_list = _normalize_registered(registered_input)
    collector = FindingCollector(effective.max_findings)
    if not registered_list:
        collector.add("PYOAUTHCAGE_REDIRECT_ALLOWLIST_REQUIRED", "a registered redirect URI allowlist is required", "registered_redirect_uris", "critical")
    analyzed_candidate = analyze_uri(candidate, effective, "redirect_uri")
    collector.extend(analyzed_candidate["findings"])  # type: ignore[arg-type]
    canonical_registered: List[str] = []
    loopback_registered: List[str] = []
    for item in registered_list:
        analyzed = analyze_uri(item, effective, "registered_redirect_uri")
        for finding in analyzed["findings"]:  # type: ignore[union-attr]
            collector.add(finding.code, "registered redirect URI is unsafe: " + finding.message, "registered_redirect_uris", finding.severity)
        if analyzed["canonical"] is not None and not has_blocking_findings(analyzed["findings"]):  # type: ignore[arg-type]
            canonical_registered.append(str(analyzed["canonical"]))
            portless = _loopback_ip_without_port(analyzed)
            if portless is not None:
                loopback_registered.append(portless)
    candidate_canonical = analyzed_candidate["canonical"]
    candidate_blocking = has_blocking_findings(analyzed_candidate["findings"])  # type: ignore[arg-type]
    matched = candidate_canonical is not None and candidate_canonical in canonical_registered
    if not matched and effective.allow_loopback_http:
        candidate_portless = _loopback_ip_without_port(analyzed_candidate)
        matched = candidate_portless is not None and candidate_portless in loopback_registered
    if not matched and canonical_registered:
        collector.add("PYOAUTHCAGE_REDIRECT_MISMATCH", "redirect URI does not exactly match a registered canonical URI", "redirect_uri", "critical")
    safe_candidate = not candidate_blocking
    return finish_audit(
        "redirect-uri",
        effective.name,
        collector,
        {
            "uri": candidate_canonical if safe_candidate and matched else None,
            "matched": matched,
            "matched_uri": candidate_canonical if safe_candidate and matched else None,
            "meta": analyzed_candidate["meta"],
        },
    )


def validate_redirect_uri(candidate: object, registered_redirect_uris: object = None, policy: object = None, **options: object) -> str:
    """Return the canonical redirect URI or raise the first blocking finding."""
    result = audit_redirect_uri(candidate, registered_redirect_uris, policy, **options)
    if not result.valid:
        first = result.errors[0] if result.errors else (result.findings[0] if result.findings else None)
        if first is None:
            raise OAuthCageError("redirect URI audit failed closed", code="PYOAUTHCAGE_REDIRECT_INVALID", field="redirect_uri")
        raise OAuthCageError(first.message, code=first.code, field=first.field)
    return str(result.uri)
