"""Immutable security policy model and presets for pyoauthcage."""
from __future__ import annotations

import collections
from types import MappingProxyType
from typing import Any, Iterable, Mapping, Optional, Tuple

from .errors import OAuthPolicyError

_POLICY_FIELDS = (
    "name",
    "allow_loopback_http",
    "allow_localhost_http",
    "allow_custom_schemes",
    "allowed_redirect_schemes",
    "allowed_custom_schemes",
    "require_pkce",
    "allowed_pkce_methods",
    "require_state",
    "min_state_length",
    "min_nonce_length",
    "require_issuer_in_callback",
    "require_redirect_allowlist",
    "require_par",
    "allow_client_secret",
    "allowed_response_types",
    "allowed_grant_types",
    "max_uri_length",
    "max_parameter_count",
    "max_parameter_length",
    "max_input_length",
    "min_authorization_code_length",
    "max_authorization_code_length",
    "allowed_endpoint_ports",
    "allow_endpoint_queries",
    "max_discovery_bytes",
    "max_discovery_depth",
    "max_discovery_keys",
    "max_json_int_digits",
    "require_s256_in_discovery",
    "require_asymmetric_id_token_algorithms",
    "allowed_scopes",
    "denied_scopes",
    "max_findings",
)

_PolicyBase = collections.namedtuple("_PolicyBase", list(_POLICY_FIELDS))

_BOOLEAN_FIELDS = (
    "allow_loopback_http",
    "allow_localhost_http",
    "allow_custom_schemes",
    "require_pkce",
    "require_state",
    "require_issuer_in_callback",
    "require_redirect_allowlist",
    "require_par",
    "allow_client_secret",
    "allow_endpoint_queries",
    "require_s256_in_discovery",
    "require_asymmetric_id_token_algorithms",
)

_INTEGER_RANGES = {
    "min_state_length": (22, 512),
    "min_nonce_length": (22, 512),
    "max_uri_length": (32, 16384),
    "max_parameter_count": (1, 512),
    "max_parameter_length": (32, 65536),
    "max_input_length": (64, 262144),
    "min_authorization_code_length": (8, 256),
    "max_authorization_code_length": (64, 8192),
    "max_discovery_bytes": (1024, 1048576),
    "max_discovery_depth": (2, 64),
    "max_discovery_keys": (16, 4096),
    "max_json_int_digits": (128, 10000),
    "max_findings": (0, 1000),
}

_STRING_TUPLE_FIELDS = (
    "allowed_redirect_schemes",
    "allowed_custom_schemes",
    "allowed_pkce_methods",
    "allowed_response_types",
    "allowed_grant_types",
    "allowed_endpoint_ports",
    "allowed_scopes",
    "denied_scopes",
)


def _string_tuple(value: Iterable[str], field: str, *, lowercase: bool = False) -> Tuple[str, ...]:
    if isinstance(value, (str, bytes, bytearray, memoryview)):
        raise OAuthPolicyError("policy field must be an iterable of strings, not one string", field=field)
    try:
        items = list(value)
    except TypeError as exc:
        raise OAuthPolicyError("policy field must be an iterable of strings", field=field) from exc
    output = []
    seen = set()
    for item in items:
        if not isinstance(item, str) or not item or len(item) > 256 or any(ord(char) < 0x21 or ord(char) > 0x7E for char in item):
            raise OAuthPolicyError("policy string field contains an invalid value", field=field)
        cleaned = item.lower() if lowercase else item
        if cleaned not in seen:
            seen.add(cleaned)
            output.append(cleaned)
    return tuple(output)


class OAuthPolicy(_PolicyBase):
    """Tuple backed immutable OAuth security policy.

    Because instances are tuples with no writable instance attributes, even a
    direct object.__setattr__ attempt cannot weaken an already constructed
    policy. Use with_overrides to derive a validated replacement.
    """

    __slots__ = ()

    def __new__(
        cls,
        *,
        name: str = "custom",
        allow_loopback_http: bool = False,
        allow_localhost_http: bool = False,
        allow_custom_schemes: bool = False,
        allowed_redirect_schemes: Iterable[str] = ("https",),
        allowed_custom_schemes: Iterable[str] = (),
        require_pkce: bool = True,
        allowed_pkce_methods: Iterable[str] = ("S256",),
        require_state: bool = True,
        min_state_length: int = 22,
        min_nonce_length: int = 22,
        require_issuer_in_callback: bool = True,
        require_redirect_allowlist: bool = True,
        require_par: bool = False,
        allow_client_secret: bool = True,
        allowed_response_types: Iterable[str] = ("code",),
        allowed_grant_types: Iterable[str] = ("authorization_code", "refresh_token"),
        max_uri_length: int = 2048,
        max_parameter_count: int = 64,
        max_parameter_length: int = 4096,
        max_input_length: int = 65536,
        min_authorization_code_length: int = 16,
        max_authorization_code_length: int = 2048,
        allowed_endpoint_ports: Iterable[str] = ("443",),
        allow_endpoint_queries: bool = False,
        max_discovery_bytes: int = 131072,
        max_discovery_depth: int = 10,
        max_discovery_keys: int = 256,
        max_json_int_digits: int = 4300,
        require_s256_in_discovery: bool = True,
        require_asymmetric_id_token_algorithms: bool = True,
        allowed_scopes: Iterable[str] = (),
        denied_scopes: Iterable[str] = (),
        max_findings: int = 150,
    ) -> "OAuthPolicy":
        values = {
            "name": name,
            "allow_loopback_http": allow_loopback_http,
            "allow_localhost_http": allow_localhost_http,
            "allow_custom_schemes": allow_custom_schemes,
            "allowed_redirect_schemes": allowed_redirect_schemes,
            "allowed_custom_schemes": allowed_custom_schemes,
            "require_pkce": require_pkce,
            "allowed_pkce_methods": allowed_pkce_methods,
            "require_state": require_state,
            "min_state_length": min_state_length,
            "min_nonce_length": min_nonce_length,
            "require_issuer_in_callback": require_issuer_in_callback,
            "require_redirect_allowlist": require_redirect_allowlist,
            "require_par": require_par,
            "allow_client_secret": allow_client_secret,
            "allowed_response_types": allowed_response_types,
            "allowed_grant_types": allowed_grant_types,
            "max_uri_length": max_uri_length,
            "max_parameter_count": max_parameter_count,
            "max_parameter_length": max_parameter_length,
            "max_input_length": max_input_length,
            "min_authorization_code_length": min_authorization_code_length,
            "max_authorization_code_length": max_authorization_code_length,
            "allowed_endpoint_ports": allowed_endpoint_ports,
            "allow_endpoint_queries": allow_endpoint_queries,
            "max_discovery_bytes": max_discovery_bytes,
            "max_discovery_depth": max_discovery_depth,
            "max_discovery_keys": max_discovery_keys,
            "max_json_int_digits": max_json_int_digits,
            "require_s256_in_discovery": require_s256_in_discovery,
            "require_asymmetric_id_token_algorithms": require_asymmetric_id_token_algorithms,
            "allowed_scopes": allowed_scopes,
            "denied_scopes": denied_scopes,
            "max_findings": max_findings,
        }
        if not isinstance(name, str) or not name or len(name) > 64 or not all(char.isalnum() or char in "_-" for char in name):
            raise OAuthPolicyError("policy name must be a bounded alphanumeric identifier", field="name")
        for field in _BOOLEAN_FIELDS:
            if not isinstance(values[field], bool):
                raise OAuthPolicyError("policy option must be boolean: " + field, field=field)
        for field, (minimum, maximum) in _INTEGER_RANGES.items():
            item = values[field]
            if not isinstance(item, int) or isinstance(item, bool) or item < minimum or item > maximum:
                raise OAuthPolicyError("policy integer field is outside its supported range: " + field, field=field)
        if values["min_authorization_code_length"] >= values["max_authorization_code_length"]:
            raise OAuthPolicyError("minimum authorization code length must be below the maximum", field="min_authorization_code_length")
        for field in _STRING_TUPLE_FIELDS:
            lowercase = field in {"allowed_redirect_schemes", "allowed_custom_schemes"}
            values[field] = _string_tuple(values[field], field, lowercase=lowercase)
        for port in values["allowed_endpoint_ports"]:
            if not (port.isascii() and port.isdigit()) or int(port) < 1 or int(port) > 65535:
                raise OAuthPolicyError("policy endpoint port is invalid", field="allowed_endpoint_ports")
        if values["allow_localhost_http"] and not values["allow_loopback_http"]:
            raise OAuthPolicyError("localhost HTTP cannot be enabled without loopback HTTP", field="allow_localhost_http")
        if "plain" in values["allowed_pkce_methods"] and len(values["allowed_pkce_methods"]) != 1:
            raise OAuthPolicyError("plain PKCE cannot be combined with secure methods", field="allowed_pkce_methods")
        if not values["allowed_pkce_methods"]:
            raise OAuthPolicyError("at least one PKCE method policy entry is required", field="allowed_pkce_methods")
        if not values["allowed_response_types"]:
            raise OAuthPolicyError("at least one response type policy entry is required", field="allowed_response_types")
        if not values["allowed_grant_types"]:
            raise OAuthPolicyError("at least one grant type policy entry is required", field="allowed_grant_types")
        return _PolicyBase.__new__(cls, *[values[field] for field in _POLICY_FIELDS])

    def with_overrides(self, **overrides: Any) -> "OAuthPolicy":
        unknown = sorted(set(overrides) - set(_POLICY_FIELDS))
        if unknown:
            raise OAuthPolicyError("unknown policy option: " + unknown[0], field=unknown[0])
        values = self._asdict()
        values.update(overrides)
        return OAuthPolicy(**values)

    def to_dict(self) -> dict:
        return {field: (list(value) if isinstance(value, tuple) else value) for field, value in self._asdict().items()}


STRICT_POLICY = OAuthPolicy(name="strict")

SPA_POLICY = OAuthPolicy(
    name="spa",
    allow_client_secret=False,
    allowed_grant_types=("authorization_code", "refresh_token"),
)

CONFIDENTIAL_POLICY = OAuthPolicy(
    name="confidential",
    require_par=True,
    allow_client_secret=True,
    allowed_grant_types=("authorization_code", "refresh_token", "client_credentials"),
)

NATIVE_POLICY = OAuthPolicy(
    name="native",
    allow_loopback_http=True,
    allow_localhost_http=False,
    allow_client_secret=False,
    allowed_redirect_schemes=("https", "http"),
)

PYOAUTHCAGE_POLICIES = MappingProxyType(
    {
        "strict": STRICT_POLICY,
        "spa": SPA_POLICY,
        "confidential": CONFIDENTIAL_POLICY,
        "native": NATIVE_POLICY,
    }
)


def get_policy(name: object = "strict") -> OAuthPolicy:
    """Return a named immutable policy preset or validate an existing policy."""
    if isinstance(name, OAuthPolicy):
        return name
    key = str(name).lower()
    try:
        return PYOAUTHCAGE_POLICIES[key]
    except KeyError:
        raise OAuthPolicyError("unknown OAuth policy preset: " + str(name), code="PYOAUTHCAGE_POLICY_UNKNOWN", field="policy") from None


def create_oauth_policy(base: object = "strict", overrides: Optional[Mapping[str, Any]] = None) -> OAuthPolicy:
    """Derive a validated immutable policy from a named preset."""
    preset = get_policy(base)
    if overrides is None:
        return preset
    if not isinstance(overrides, Mapping):
        raise OAuthPolicyError("policy overrides must be a mapping", field="overrides")
    return preset.with_overrides(**dict(overrides))


def resolve_policy(value: object = None) -> OAuthPolicy:
    """Resolve None, a preset name, a policy, or a policy mapping."""
    if value is None:
        return STRICT_POLICY
    if isinstance(value, OAuthPolicy):
        return value
    if isinstance(value, str):
        return get_policy(value)
    if isinstance(value, Mapping):
        base = value.get("name", "strict")
        if base not in PYOAUTHCAGE_POLICIES:
            base = "strict"
        patch = {key: item for key, item in value.items() if key != "name"}
        return create_oauth_policy(base, patch)
    raise OAuthPolicyError("policy must be a preset name, mapping, or OAuthPolicy", field="policy")
