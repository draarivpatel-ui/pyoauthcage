"""OAuth 2.0 authorization request, callback, token request, and RFC 9207 defenses."""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional
from urllib.parse import unquote_plus

from .errors import OAuthCageError
from .models import FindingCollector, OAuthAuditResult, OAuthFinding, finish_audit, has_blocking_findings
from .params import first_value, has_parameter, parse_parameter_object, parse_parameter_string, parse_parameters, split_url_parameters
from .pkce import validate_nonce_shape, validate_pkce_verifier_shape, validate_state_shape, verify_pkce, verify_state
from .policy import OAuthPolicy, resolve_policy
from .redirect import analyze_uri, audit_redirect_uri
from .util import SENSITIVE_PARAMETER_NAMES, contains_sensitive_parameter, reject_unknown_options

IMPLICIT_RESPONSE_TYPES = frozenset(("token", "id_token", "id_token token", "token id_token"))
SECRET_CALLBACK_KEYS = frozenset(SENSITIVE_PARAMETER_NAMES)
AUTH_REQUEST_OPTIONS = frozenset((
    "policy",
    "registered_redirect_uris",
    "registeredRedirectUris",
    "allowed_scopes",
    "allowedScopes",
    "denied_scopes",
    "deniedScopes",
    "requested_scope",
    "requestedScope",
    "expected_scope",
    "expectedScope",
))
CALLBACK_OPTIONS = frozenset((
    "policy",
    "registered_redirect_uris",
    "registeredRedirectUris",
    "allowed_scopes",
    "allowedScopes",
    "denied_scopes",
    "deniedScopes",
    "requested_scope",
    "requestedScope",
    "expected_scope",
    "expectedScope",
    "expectedState",
    "expectedIssuer",
    "referer",
    "referrer",
))
TOKEN_REQUEST_OPTIONS = frozenset((
    "policy",
    "registered_redirect_uris",
    "registeredRedirectUris",
    "allowed_scopes",
    "allowedScopes",
    "denied_scopes",
    "deniedScopes",
    "requested_scope",
    "requestedScope",
    "expected_scope",
    "expectedScope",
    "expectedCodeChallenge",
))
_VISIBLE_ASCII = re.compile(r"^[\x21-\x7E]+$")
_ERROR_SHAPE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_REQUEST_URI_SHAPE = re.compile(r"^urn:[A-Za-z0-9][A-Za-z0-9-]{1,30}:[A-Za-z0-9._~:-]{8,512}$")
_PATH_ONLY = re.compile(r"^/?[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*/?$")
_S256_CHALLENGE_SHAPE = re.compile(r"^[A-Za-z0-9_-]{43}$")


def _parse_input(input_value: object, policy: OAuthPolicy, field: str):
    if isinstance(input_value, str):
        split = split_url_parameters(input_value, policy, field)
        query = None if split["query"] is None else parse_parameter_string(split["query"], policy, field)
        fragment = None if split["fragment"] is None else parse_parameter_string(split["fragment"], policy, field + " fragment")
        findings = list(split["findings"])
        if query is not None:
            findings.extend(query["findings"])
        if fragment is not None:
            findings.extend(fragment["findings"])
        return {
            "base": split["base"],
            "query_text": split["query"],
            "fragment_text": split["fragment"],
            "values": {} if query is None else query["values"],
            "fragment_values": {} if fragment is None else fragment["values"],
            "findings": findings,
        }
    parsed = parse_parameter_object(input_value, policy, field)
    return {
        "base": None,
        "query_text": None,
        "fragment_text": None,
        "values": parsed["values"],
        "fragment_values": {},
        "findings": parsed["findings"],
    }


def _error_finding(error: BaseException, field: str, fallback_code: str) -> OAuthFinding:
    if isinstance(error, OAuthCageError):
        return OAuthFinding(error.code, "high", error.detail, field)
    return OAuthFinding(fallback_code, "high", "security validation failed", field)


def _validate_client_id(values: Dict[str, List[str]], findings: FindingCollector, required: bool, field: str) -> None:
    client_id = first_value(values, "client_id")
    if client_id is None or client_id == "":
        if required:
            findings.add("PYOAUTHCAGE_CLIENT_ID_INVALID", field + " requires a client_id", "client_id", "high")
        return
    if len(client_id) > 256 or _VISIBLE_ASCII.match(client_id) is None:
        findings.add("PYOAUTHCAGE_CLIENT_ID_INVALID", "client_id must be visible ASCII without whitespace or controls", "client_id", "high")


def _scope_token_valid(token: str) -> bool:
    return bool(token) and len(token) <= 128 and all(ord(char) == 0x21 or 0x23 <= ord(char) <= 0x5B or 0x5D <= ord(char) <= 0x7E for char in token)


def _validate_scope(scope: Optional[str], options: Dict[str, object], policy: OAuthPolicy, findings: FindingCollector, field: str) -> None:
    if scope is None:
        return
    if not isinstance(scope, str) or not scope or len(scope) > 1024 or scope != scope.strip() or "  " in scope:
        findings.add("PYOAUTHCAGE_SCOPE_INVALID", "scope must be a compact space separated token list", field, "high")
        return
    tokens = scope.split(" ")
    if any(not _scope_token_valid(token) for token in tokens):
        findings.add("PYOAUTHCAGE_SCOPE_INVALID", "scope contains a token with forbidden characters", field, "high")
        return
    if len(set(tokens)) != len(tokens):
        findings.add("PYOAUTHCAGE_SCOPE_INVALID", "scope contains duplicate tokens", field, "high")
    explicit_allowed = options.get("allowed_scopes", options.get("allowedScopes"))
    restricted = explicit_allowed is not None or bool(policy.allowed_scopes)
    if explicit_allowed is None:
        allowed = set(policy.allowed_scopes)
    elif isinstance(explicit_allowed, str):
        allowed = {explicit_allowed}
    else:
        try:
            allowed = set(str(item) for item in explicit_allowed)  # type: ignore[union-attr]
        except TypeError:
            allowed = set()
            findings.add("PYOAUTHCAGE_SCOPE_INVALID", "allowed scopes must be a string or a list of strings", field, "high")
    if restricted:
        for token in tokens:
            if token not in allowed:
                findings.add("PYOAUTHCAGE_SCOPE_DENIED", "scope token is outside the configured allowlist", field, "high")
    explicit_denied = options.get("denied_scopes", options.get("deniedScopes"))
    denied = set(policy.denied_scopes)
    if explicit_denied is not None:
        if isinstance(explicit_denied, str):
            denied.update(piece for piece in explicit_denied.split(" ") if piece)
        else:
            try:
                if isinstance(explicit_denied, (bytes, bytearray)):
                    raise TypeError
                denied.update(str(item) for item in explicit_denied)  # type: ignore[union-attr]
            except TypeError:
                findings.add("PYOAUTHCAGE_SCOPE_INVALID", "denied scopes must be a string or a list of strings", field, "high")
    for token in tokens:
        if token in denied:
            findings.add("PYOAUTHCAGE_SCOPE_DENIED", "scope token is explicitly denied", field, "critical")
    requested_text = options.get("requested_scope", options.get("expected_scope", options.get("requestedScope", options.get("expectedScope"))))
    if requested_text is not None:
        requested = set()
        if isinstance(requested_text, str):
            requested.update(piece for piece in requested_text.split(" ") if piece)
        elif isinstance(requested_text, (list, tuple, set, frozenset)):
            requested.update(piece for piece in requested_text if isinstance(piece, str))
        else:
            findings.add("PYOAUTHCAGE_SCOPE_INVALID", "requested scope must be a string or a list of strings", field, "high")
        for token in tokens:
            if token not in requested:
                findings.add("PYOAUTHCAGE_SCOPE_ESCALATION", "returned scope exceeds the originally requested scope", field, "critical")


def _scan_sensitive_keys(values: Dict[str, List[str]], field: str, findings: FindingCollector, include_code: bool) -> None:
    for name in values:
        if str(name).lower() in SECRET_CALLBACK_KEYS or (include_code and name == "code"):
            findings.add("PYOAUTHCAGE_SECRET_LEAK", field + " carries a secret or token parameter in an unsafe location", field, "critical")


def _validate_challenge_shape(challenge: str, method: Optional[str], findings: FindingCollector) -> None:
    if method is None or method == "":
        findings.add("PYOAUTHCAGE_PKCE_PLAIN_DOWNGRADE", "missing code_challenge_method defaults to plain PKCE and is denied", "code_challenge_method", "critical")
        return
    if method == "plain":
        findings.add("PYOAUTHCAGE_PKCE_PLAIN_DOWNGRADE", "plain PKCE is a downgrade and is denied", "code_challenge_method", "critical")
        return
    if method != "S256":
        findings.add("PYOAUTHCAGE_PKCE_METHOD_DENIED", "only S256 PKCE is accepted", "code_challenge_method", "high")
        return
    if _S256_CHALLENGE_SHAPE.match(challenge) is None:
        findings.add("PYOAUTHCAGE_PKCE_INVALID_CHALLENGE", "code_challenge must be a 43 character unpadded base64url SHA-256 value", "code_challenge", "high")


def _validate_shape(function, value: object, field: str, findings: FindingCollector, fallback_code: str) -> None:
    try:
        function(value)
    except Exception as error:
        findings.add(_error_finding(error, field, fallback_code).code, _error_finding(error, field, fallback_code).message, field, "high")


def _audit_redirect_value(redirect_uri: object, options: Dict[str, object], policy: OAuthPolicy, findings: FindingCollector, field: str) -> None:
    if not isinstance(redirect_uri, str) or redirect_uri == "":
        return
    registered = options.get("registered_redirect_uris", options.get("registeredRedirectUris"))
    has_registered = isinstance(registered, str) or (isinstance(registered, Iterable) and not isinstance(registered, (bytes, bytearray, memoryview)))
    if not has_registered:
        if policy.require_redirect_allowlist:
            findings.add("PYOAUTHCAGE_REDIRECT_ALLOWLIST_REQUIRED", "redirect URI validation requires the registered allowlist", field, "critical")
        else:
            analyzed = analyze_uri(redirect_uri, policy, field)
            findings.extend(analyzed["findings"])
        return
    nested = audit_redirect_uri(redirect_uri, registered, policy)
    findings.extend(nested.findings)
    if nested.truncated:
        findings.add("PYOAUTHCAGE_FINDINGS_TRUNCATED", "redirect finding output was capped and the audit is failed closed", field, "high")


def _audit_authorization_base(base: object, policy: OAuthPolicy, findings: FindingCollector) -> None:
    if not isinstance(base, str) or not base:
        findings.add("PYOAUTHCAGE_ENDPOINT_INVALID", "authorization endpoint must be an absolute HTTPS URI", "authorization_endpoint", "critical")
        return
    analyzed = analyze_uri(base, policy, "authorization_endpoint")
    findings.extend(analyzed["findings"])
    meta = analyzed["meta"]
    if meta is None or meta["scheme"] != "https":
        findings.add("PYOAUTHCAGE_ENDPOINT_SCHEME_DENIED", "authorization endpoint must use HTTPS", "authorization_endpoint", "critical")


def _audit_callback_base(base: object, options: Dict[str, object], policy: OAuthPolicy, findings: FindingCollector) -> None:
    if not isinstance(base, str) or not base:
        findings.add("PYOAUTHCAGE_REDIRECT_INVALID", "callback base must be an absolute redirect URI", "redirect_uri", "critical")
        return
    registered = options.get("registered_redirect_uris", options.get("registeredRedirectUris"))
    if registered is not None:
        _audit_redirect_value(base, options, policy, findings, "redirect_uri")
        return
    if _PATH_ONLY.match(base) is not None:
        # Web frameworks report the request as "/callback?code=...".
        return
    analyzed = analyze_uri(base, policy, "redirect_uri")
    findings.extend(analyzed["findings"])


def _validate_issuer_text(value: object, policy: OAuthPolicy, field: str, findings: FindingCollector) -> Optional[str]:
    if not isinstance(value, str) or not value:
        findings.add("PYOAUTHCAGE_ISSUER_INVALID", field + " issuer must be a non-empty string", field, "high")
        return None
    analyzed = analyze_uri(value, policy, field)
    errors = [finding for finding in analyzed["findings"] if finding.blocking]
    if errors:
        findings.add("PYOAUTHCAGE_ISSUER_INVALID", field + " issuer is not a valid canonical HTTPS URI", field, "high")
    meta = analyzed["meta"]
    if meta is None or meta["scheme"] != "https":
        findings.add("PYOAUTHCAGE_ISSUER_INVALID", field + " issuer must use HTTPS", field, "critical")
        return None
    if meta["has_query"]:
        findings.add("PYOAUTHCAGE_ISSUER_INVALID", field + " issuer must not contain a query", field, "high")
        return None
    return str(analyzed["canonical"]) if not errors else None


def _compare_issuer(actual: object, expected: object, policy: OAuthPolicy, findings: FindingCollector) -> None:
    actual_canonical = _validate_issuer_text(actual, policy, "iss", findings)
    expected_canonical = _validate_issuer_text(expected, policy, "expected_issuer", findings)
    if actual_canonical is not None and expected_canonical is not None and actual_canonical != expected_canonical:
        findings.add("PYOAUTHCAGE_ISSUER_MISMATCH", "callback issuer does not exactly match the expected issuer", "iss", "critical")


def _scan_referer(referer: object, policy: OAuthPolicy, findings: FindingCollector) -> None:
    if referer is None:
        return
    if not isinstance(referer, str):
        findings.add("PYOAUTHCAGE_INVALID_INPUT", "Referer header must be a string", "referer", "high")
        return
    split = split_url_parameters(referer, policy, "referer")
    findings.extend(split["findings"])
    for encoded in (split["query"], split["fragment"]):
        # The Referer is the address of another page, so only a secret counts, not its form.
        text = encoded or ""
        for _round in range(16):
            names = {unquote_plus(piece.split("=", 1)[0]).lower() for piece in text.split("&")}
            if "code" in names or not names.isdisjoint(SENSITIVE_PARAMETER_NAMES):
                findings.add("PYOAUTHCAGE_SECRET_IN_REFERER", "sensitive OAuth material appears in a Referer header", "referer", "critical")
                break
            decoded = unquote_plus(text)
            if decoded == text:
                break
            text = decoded
        else:
            findings.add("PYOAUTHCAGE_INVALID_ENCODING", "Referer contains excessively nested percent encoding", "referer", "high")


def audit_auth_request(input_value: object, policy: object = None, **options: object) -> OAuthAuditResult:
    """Audit an authorization request for RFC 9700 conforming code flow use."""
    reject_unknown_options(options, AUTH_REQUEST_OPTIONS, "authorization request audit")
    resolved = resolve_policy(policy if policy is not None else options.get("policy"))
    parsed = _parse_input(input_value, resolved, "authorization request")
    findings = FindingCollector(resolved.max_findings)
    findings.extend(parsed["findings"])
    values = parsed["values"]
    if parsed["base"] is not None:
        _audit_authorization_base(parsed["base"], resolved, findings)
    if parsed["fragment_text"] is not None and len(str(parsed["fragment_text"])) > 0:
        findings.add("PYOAUTHCAGE_RESPONSE_MODE_DENIED", "authorization request URL must not carry response parameters in a fragment", "fragment", "critical")

    request_uri = first_value(values, "request_uri")
    # RFC 9126: the server already holds the other parameters of a pushed request.
    pushed = resolved.require_par and request_uri is not None and _REQUEST_URI_SHAPE.match(request_uri) is not None
    response_type = first_value(values, "response_type")
    if response_type is None:
        if not pushed:
            findings.add("PYOAUTHCAGE_RESPONSE_TYPE_REQUIRED", "authorization request requires response_type", "response_type", "high")
    else:
        response_tokens = set(response_type.split(" "))
        if response_type in IMPLICIT_RESPONSE_TYPES or "token" in response_tokens or "id_token" in response_tokens:
            findings.add("PYOAUTHCAGE_IMPLICIT_GRANT_DENIED", "implicit and hybrid token response types are denied by RFC 9700 policy", "response_type", "critical")
        elif response_type not in resolved.allowed_response_types:
            findings.add("PYOAUTHCAGE_RESPONSE_TYPE_DENIED", "response_type is denied by policy", "response_type", "high")

    _validate_client_id(values, findings, True, "authorization request")
    redirect_uri = first_value(values, "redirect_uri")
    if not redirect_uri:
        if not pushed:
            findings.add("PYOAUTHCAGE_REDIRECT_INVALID", "authorization request requires redirect_uri", "redirect_uri", "high")
    else:
        _audit_redirect_value(redirect_uri, options, resolved, findings, "redirect_uri")

    _validate_scope(first_value(values, "scope"), options, resolved, findings, "scope")

    state = first_value(values, "state")
    if state is None:
        if resolved.require_state and not pushed:
            findings.add("PYOAUTHCAGE_STATE_REQUIRED", "authorization request requires a high entropy state value", "state", "critical")
    else:
        _validate_shape(lambda value: validate_state_shape(value, resolved.min_state_length), state, "state", findings, "PYOAUTHCAGE_STATE_INVALID")
    nonce = first_value(values, "nonce")
    if nonce is not None:
        _validate_shape(lambda value: validate_nonce_shape(value, resolved.min_nonce_length), nonce, "nonce", findings, "PYOAUTHCAGE_NONCE_INVALID")

    challenge = first_value(values, "code_challenge")
    challenge_method = first_value(values, "code_challenge_method")
    if challenge is None:
        if resolved.require_pkce and not pushed:
            findings.add("PYOAUTHCAGE_PKCE_REQUIRED", "authorization code flow requires an S256 PKCE challenge", "code_challenge", "critical")
    else:
        _validate_challenge_shape(challenge, challenge_method, findings)
    if challenge is None and challenge_method is not None:
        findings.add("PYOAUTHCAGE_PKCE_INVALID_CHALLENGE", "code_challenge_method without code_challenge is invalid", "code_challenge_method", "high")

    if resolved.require_par and request_uri is None:
        findings.add("PYOAUTHCAGE_PAR_REQUIRED", "confidential client policy requires a pushed authorization request URI", "request_uri", "high")
    if request_uri is not None and _REQUEST_URI_SHAPE.match(request_uri) is None:
        findings.add("PYOAUTHCAGE_REQUEST_URI_INVALID", "request_uri must be a bounded opaque URN", "request_uri", "high")
    response_mode = first_value(values, "response_mode")
    if response_mode in ("fragment", "fragment.jwt"):
        findings.add("PYOAUTHCAGE_RESPONSE_MODE_DENIED", "fragment response mode is denied", "response_mode", "critical")
    _scan_sensitive_keys(values, "authorization request", findings, False)

    return finish_audit(
        "authorization-request",
        resolved.name,
        findings,
        {
            "flow": "authorization_code" if response_type == "code" else None,
            "uses_par": request_uri is not None,
            "has_pkce": challenge is not None,
            "has_state": state is not None,
        },
    )


def audit_callback(
    input_value: object,
    policy: object = None,
    expected_state: object = None,
    expected_issuer: object = None,
    referer: object = None,
    **options: object,
) -> OAuthAuditResult:
    """Audit an authorization callback including RFC 9207 issuer verification."""
    reject_unknown_options(options, CALLBACK_OPTIONS, "callback audit")
    resolved = resolve_policy(policy if policy is not None else options.get("policy"))
    if expected_state is None:
        expected_state = options.get("expectedState")
    if expected_issuer is None:
        expected_issuer = options.get("expectedIssuer")
    if referer is None:
        referer = options.get("referrer", options.get("referer"))
    parsed = _parse_input(input_value, resolved, "authorization callback")
    findings = FindingCollector(resolved.max_findings)
    findings.extend(parsed["findings"])
    values = parsed["values"]
    fragment_values = parsed["fragment_values"]
    if parsed["base"] is not None:
        _audit_callback_base(parsed["base"], options, resolved, findings)

    if parsed["fragment_text"] is not None:
        findings.add("PYOAUTHCAGE_RESPONSE_MODE_DENIED", "callback uses fragment response mode, which is denied", "fragment", "critical")
        if contains_sensitive_parameter(fragment_values):
            findings.add("PYOAUTHCAGE_TOKEN_IN_FRAGMENT", "token material appears in the callback fragment", "fragment", "critical")
    _scan_sensitive_keys(values, "authorization callback query", findings, False)

    error = first_value(values, "error")
    code = first_value(values, "code")
    if error is not None and code is not None:
        findings.add("PYOAUTHCAGE_CALLBACK_ERROR_AND_CODE", "callback cannot contain both error and code", "code", "critical")
    if error is not None and _ERROR_SHAPE.match(error) is None:
        findings.add("PYOAUTHCAGE_CALLBACK_INVALID", "OAuth error value has an invalid shape", "error", "high")
    if error is None and code is None:
        findings.add("PYOAUTHCAGE_CALLBACK_CODE_REQUIRED", "successful authorization callback requires exactly one code", "code", "critical")
    if code is not None and (len(code) < resolved.min_authorization_code_length or len(code) > resolved.max_authorization_code_length or _VISIBLE_ASCII.match(code) is None):
        findings.add("PYOAUTHCAGE_CALLBACK_CODE_INVALID", "authorization code must be bounded visible ASCII", "code", "high")

    state = first_value(values, "state")
    if state is None:
        if resolved.require_state or expected_state is not None:
            findings.add("PYOAUTHCAGE_STATE_REQUIRED", "authorization callback requires state for CSRF protection", "state", "critical")
    elif expected_state is not None and expected_state != "":
        try:
            verify_state(expected_state, state, resolved.min_state_length)
        except Exception as shape_error:
            shaped = _error_finding(shape_error, "state", "PYOAUTHCAGE_STATE_MISMATCH")
            findings.add(shaped.code, shaped.message, "state", "critical" if shaped.code == "PYOAUTHCAGE_STATE_MISMATCH" else "high")
    else:
        _validate_shape(lambda value: validate_state_shape(value, resolved.min_state_length), state, "state", findings, "PYOAUTHCAGE_STATE_INVALID")
        if resolved.require_state or expected_state is not None:
            findings.add("PYOAUTHCAGE_STATE_EXPECTED_REQUIRED", "a non-empty expected state is required to bind the callback to the original authorization request", "expected_state", "critical")

    nonce = first_value(values, "nonce")
    if nonce is not None:
        _validate_shape(lambda value: validate_nonce_shape(value, resolved.min_nonce_length), nonce, "nonce", findings, "PYOAUTHCAGE_NONCE_INVALID")

    issuer = first_value(values, "iss")
    if issuer is None:
        if resolved.require_issuer_in_callback:
            findings.add("PYOAUTHCAGE_ISSUER_REQUIRED", "RFC 9207 issuer parameter is required on the callback", "iss", "critical")
    elif not isinstance(expected_issuer, str) or expected_issuer == "":
        if resolved.require_issuer_in_callback or expected_issuer is not None:
            findings.add("PYOAUTHCAGE_ISSUER_EXPECTED_REQUIRED", "an expected issuer is required to validate RFC 9207 iss", "expected_issuer", "critical")
    else:
        _compare_issuer(issuer, expected_issuer, resolved, findings)
    if issuer is None and expected_issuer is not None and not resolved.require_issuer_in_callback:
        findings.add("PYOAUTHCAGE_ISSUER_REQUIRED", "issuer validation was configured but no iss value was returned", "iss", "high")

    _validate_scope(first_value(values, "scope"), options, resolved, findings, "scope")
    _scan_referer(referer, resolved, findings)

    return finish_audit(
        "authorization-callback",
        resolved.name,
        findings,
        {
            "error_response": error is not None,
            "has_code": code is not None,
            "has_issuer": issuer is not None,
            "has_state": state is not None,
        },
    )


def audit_token_request(
    input_value: object,
    policy: object = None,
    expected_code_challenge: object = None,
    code_challenge_method: object = "S256",
    registered_redirect_uris: object = None,
    **options: object,
) -> OAuthAuditResult:
    """Audit a token request and reject ROPC, missing PKCE, and unsafe grants."""
    reject_unknown_options(options, TOKEN_REQUEST_OPTIONS, "token request audit")
    resolved = resolve_policy(policy if policy is not None else options.get("policy"))
    if expected_code_challenge is None:
        expected_code_challenge = options.get("expectedCodeChallenge")
    if registered_redirect_uris is not None:
        options["registered_redirect_uris"] = registered_redirect_uris
    # A request body is not a URL: "?" and "#" in it are ordinary data.
    parsed = parse_parameters(input_value, resolved, "token request")
    findings = FindingCollector(resolved.max_findings)
    findings.extend(parsed["findings"])
    values = parsed["values"]
    if isinstance(input_value, str):
        # A URL given by mistake would hide its first query parameter.
        first_name = input_value.partition("&")[0].partition("=")[0]
        if any(mark in first_name for mark in "?#/"):
            findings.add("PYOAUTHCAGE_INVALID_INPUT", "token request must be a form body, not a URL", "token request", "high")

    grant_type = first_value(values, "grant_type")
    if grant_type is None:
        findings.add("PYOAUTHCAGE_GRANT_TYPE_REQUIRED", "token request requires grant_type", "grant_type", "high")
    elif grant_type == "password" or has_parameter(values, "password") or has_parameter(values, "username"):
        findings.add("PYOAUTHCAGE_ROPC_GRANT_DENIED", "resource owner password credentials grant is denied by RFC 9700 policy", "grant_type", "critical")
    elif grant_type not in resolved.allowed_grant_types:
        findings.add("PYOAUTHCAGE_GRANT_TYPE_DENIED", "grant_type is denied by policy", "grant_type", "high")

    _validate_client_id(values, findings, False, "token request")
    if first_value(values, "client_id") is None:
        findings.add("PYOAUTHCAGE_CLIENT_ID_INVALID", "client_id is absent from the token request body; client authentication must use a controlled channel", "client_id", "low")

    if grant_type == "authorization_code":
        code = first_value(values, "code")
        if code is None or len(code) < resolved.min_authorization_code_length or len(code) > resolved.max_authorization_code_length or _VISIBLE_ASCII.match(code) is None:
            findings.add("PYOAUTHCAGE_CALLBACK_CODE_INVALID", "authorization code must be bounded visible ASCII", "code", "high")
        redirect_uri = first_value(values, "redirect_uri")
        if not redirect_uri:
            findings.add("PYOAUTHCAGE_REDIRECT_INVALID", "authorization code token request requires redirect_uri", "redirect_uri", "high")
        else:
            _audit_redirect_value(redirect_uri, options, resolved, findings, "redirect_uri")
        verifier = first_value(values, "code_verifier")
        has_expected_challenge = isinstance(expected_code_challenge, str) and expected_code_challenge != ""
        if (resolved.require_pkce or expected_code_challenge is not None) and not has_expected_challenge:
            findings.add("PYOAUTHCAGE_PKCE_EXPECTED_REQUIRED", "a non-empty expected S256 code challenge is required to bind the PKCE verifier to the original authorization request", "expected_code_challenge", "critical")
        if verifier is None:
            if resolved.require_pkce or has_expected_challenge:
                findings.add("PYOAUTHCAGE_PKCE_REQUIRED", "authorization code token request requires a PKCE verifier", "code_verifier", "critical")
        else:
            _validate_shape(validate_pkce_verifier_shape, verifier, "code_verifier", findings, "PYOAUTHCAGE_PKCE_INVALID_VERIFIER")
            if has_expected_challenge:
                try:
                    verify_pkce(verifier, expected_code_challenge, code_challenge_method, resolved)
                except Exception as pkce_error:
                    shaped = _error_finding(pkce_error, "code_verifier", "PYOAUTHCAGE_PKCE_MISMATCH")
                    findings.add(shaped.code, shaped.message, "code_verifier", "critical" if shaped.code in ("PYOAUTHCAGE_PKCE_MISMATCH", "PYOAUTHCAGE_PKCE_PLAIN_DOWNGRADE") else "high")

    if grant_type == "refresh_token":
        refresh_token = first_value(values, "refresh_token")
        if refresh_token is None or len(refresh_token) < 16 or len(refresh_token) > 4096 or _VISIBLE_ASCII.match(refresh_token) is None:
            findings.add("PYOAUTHCAGE_INVALID_INPUT", "refresh_token must be bounded visible ASCII", "refresh_token", "high")

    if has_parameter(values, "client_secret") and not resolved.allow_client_secret:
        findings.add("PYOAUTHCAGE_CLIENT_SECRET_DENIED", "public client policy denies client_secret", "client_secret", "critical")
    _validate_scope(first_value(values, "scope"), options, resolved, findings, "scope")

    return finish_audit(
        "token-request",
        resolved.name,
        findings,
        {
            "grant_type": grant_type if grant_type in resolved.allowed_grant_types else None,
            "uses_pkce": first_value(values, "code_verifier") is not None,
            "uses_client_secret": has_parameter(values, "client_secret"),
        },
    )
