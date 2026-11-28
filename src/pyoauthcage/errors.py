"""Typed exceptions and machine readable error codes for pyoauthcage."""
from __future__ import annotations

import re
from typing import Any, Dict, Optional

PYOAUTHCAGE_ERROR_CODES = frozenset(
    {
        "PYOAUTHCAGE_INVALID_INPUT",
        "PYOAUTHCAGE_INVALID_OPTIONS",
        "PYOAUTHCAGE_RESOURCE_LIMIT",
        "PYOAUTHCAGE_INPUT_TOO_LONG",
        "PYOAUTHCAGE_CONTROL_CHARACTER",
        "PYOAUTHCAGE_BIDI_CONTROL",
        "PYOAUTHCAGE_UNPAIRED_SURROGATE",
        "PYOAUTHCAGE_WHITESPACE",
        "PYOAUTHCAGE_INVALID_ENCODING",
        "PYOAUTHCAGE_PARAMETER_COUNT_EXCEEDED",
        "PYOAUTHCAGE_PARAMETER_TOO_LONG",
        "PYOAUTHCAGE_DUPLICATE_PARAMETER",
        "PYOAUTHCAGE_PROTOTYPE_POLLUTION",
        "PYOAUTHCAGE_POLICY_INVALID",
        "PYOAUTHCAGE_POLICY_UNKNOWN",
        "PYOAUTHCAGE_FINDINGS_TRUNCATED",
        "PYOAUTHCAGE_REDIRECT_INVALID",
        "PYOAUTHCAGE_REDIRECT_NOT_ABSOLUTE",
        "PYOAUTHCAGE_REDIRECT_SCHEME_DENIED",
        "PYOAUTHCAGE_REDIRECT_DANGEROUS_SCHEME",
        "PYOAUTHCAGE_REDIRECT_CUSTOM_SCHEME",
        "PYOAUTHCAGE_REDIRECT_USERINFO",
        "PYOAUTHCAGE_REDIRECT_FRAGMENT",
        "PYOAUTHCAGE_REDIRECT_HOST_INVALID",
        "PYOAUTHCAGE_REDIRECT_PORT_INVALID",
        "PYOAUTHCAGE_REDIRECT_BACKSLASH",
        "PYOAUTHCAGE_REDIRECT_DOUBLE_SLASH",
        "PYOAUTHCAGE_REDIRECT_PATH_TRAVERSAL",
        "PYOAUTHCAGE_REDIRECT_HTTP_NOT_LOOPBACK",
        "PYOAUTHCAGE_REDIRECT_LOCALHOST_HTTP",
        "PYOAUTHCAGE_REDIRECT_MISMATCH",
        "PYOAUTHCAGE_REDIRECT_ALLOWLIST_REQUIRED",
        "PYOAUTHCAGE_REDIRECT_SECRET_IN_QUERY",
        "PYOAUTHCAGE_PKCE_INVALID_VERIFIER",
        "PYOAUTHCAGE_PKCE_INVALID_CHALLENGE",
        "PYOAUTHCAGE_PKCE_METHOD_DENIED",
        "PYOAUTHCAGE_PKCE_PLAIN_DOWNGRADE",
        "PYOAUTHCAGE_PKCE_MISMATCH",
        "PYOAUTHCAGE_PKCE_REQUIRED",
        "PYOAUTHCAGE_PKCE_EXPECTED_REQUIRED",
        "PYOAUTHCAGE_STATE_INVALID",
        "PYOAUTHCAGE_STATE_TOO_SHORT",
        "PYOAUTHCAGE_STATE_PREDICTABLE",
        "PYOAUTHCAGE_STATE_MISMATCH",
        "PYOAUTHCAGE_STATE_REQUIRED",
        "PYOAUTHCAGE_STATE_EXPECTED_REQUIRED",
        "PYOAUTHCAGE_NONCE_INVALID",
        "PYOAUTHCAGE_NONCE_TOO_SHORT",
        "PYOAUTHCAGE_NONCE_PREDICTABLE",
        "PYOAUTHCAGE_NONCE_MISMATCH",
        "PYOAUTHCAGE_RESPONSE_TYPE_REQUIRED",
        "PYOAUTHCAGE_RESPONSE_TYPE_DENIED",
        "PYOAUTHCAGE_IMPLICIT_GRANT_DENIED",
        "PYOAUTHCAGE_ROPC_GRANT_DENIED",
        "PYOAUTHCAGE_GRANT_TYPE_REQUIRED",
        "PYOAUTHCAGE_GRANT_TYPE_DENIED",
        "PYOAUTHCAGE_CLIENT_ID_INVALID",
        "PYOAUTHCAGE_CLIENT_SECRET_DENIED",
        "PYOAUTHCAGE_PAR_REQUIRED",
        "PYOAUTHCAGE_REQUEST_URI_INVALID",
        "PYOAUTHCAGE_RESPONSE_MODE_DENIED",
        "PYOAUTHCAGE_CALLBACK_INVALID",
        "PYOAUTHCAGE_CALLBACK_CODE_REQUIRED",
        "PYOAUTHCAGE_CALLBACK_CODE_INVALID",
        "PYOAUTHCAGE_CALLBACK_ERROR_AND_CODE",
        "PYOAUTHCAGE_ISSUER_REQUIRED",
        "PYOAUTHCAGE_ISSUER_EXPECTED_REQUIRED",
        "PYOAUTHCAGE_ISSUER_INVALID",
        "PYOAUTHCAGE_ISSUER_MISMATCH",
        "PYOAUTHCAGE_SECRET_LEAK",
        "PYOAUTHCAGE_SECRET_IN_REFERER",
        "PYOAUTHCAGE_TOKEN_IN_FRAGMENT",
        "PYOAUTHCAGE_SCOPE_INVALID",
        "PYOAUTHCAGE_SCOPE_DENIED",
        "PYOAUTHCAGE_SCOPE_ESCALATION",
        "PYOAUTHCAGE_ENDPOINT_INVALID",
        "PYOAUTHCAGE_ENDPOINT_SCHEME_DENIED",
        "PYOAUTHCAGE_ENDPOINT_USERINFO",
        "PYOAUTHCAGE_ENDPOINT_FRAGMENT",
        "PYOAUTHCAGE_ENDPOINT_QUERY_DENIED",
        "PYOAUTHCAGE_ENDPOINT_HOST_INVALID",
        "PYOAUTHCAGE_ENDPOINT_PORT_DENIED",
        "PYOAUTHCAGE_ENDPOINT_IP_NOT_PUBLIC",
        "PYOAUTHCAGE_ENDPOINT_IP_OBFUSCATED",
        "PYOAUTHCAGE_ENDPOINT_TUNNEL_DENIED",
        "PYOAUTHCAGE_ENDPOINT_METADATA_DENIED",
        "PYOAUTHCAGE_ENDPOINT_INTERNAL_HOST",
        "PYOAUTHCAGE_DISCOVERY_INVALID_JSON",
        "PYOAUTHCAGE_DISCOVERY_INVALID_DOCUMENT",
        "PYOAUTHCAGE_DISCOVERY_DUPLICATE_KEY",
        "PYOAUTHCAGE_DISCOVERY_ISSUER_REQUIRED",
        "PYOAUTHCAGE_DISCOVERY_ISSUER_MISMATCH",
        "PYOAUTHCAGE_DISCOVERY_ENDPOINT_REQUIRED",
        "PYOAUTHCAGE_DISCOVERY_INSECURE_ALGORITHM",
        "PYOAUTHCAGE_DISCOVERY_ASYMMETRIC_REQUIRED",
        "PYOAUTHCAGE_DISCOVERY_INSECURE_FLOW",
        "PYOAUTHCAGE_DISCOVERY_PKCE_MISSING",
    }
)

CODE = {code: code for code in sorted(PYOAUTHCAGE_ERROR_CODES)}
ERROR = CODE

_SECRET_ASSIGNMENT = re.compile(
    r"(?i)(\b(?:access_token|id_token|refresh_token|client_secret|code_verifier|code|password|assertion|token)\b\s*[=:]\s*)[^\s&,#]+"
)


def redact_sensitive_text(value: object) -> str:
    """Redact key assigned OAuth secrets without exposing terminal controls."""
    text = str(value)
    text = _SECRET_ASSIGNMENT.sub(lambda match: match.group(1) + "[REDACTED]", text)
    if len(text) > 600:
        text = text[:600]
    return text


def _clean_detail(detail: object) -> str:
    if detail is None:
        return "OAuth security validation failed"
    text = redact_sensitive_text(detail)
    return text if text else "OAuth security validation failed"


class OAuthCageError(Exception):
    """Base class for all pyoauthcage errors.

    The public attributes are code, detail, and field. detail is redacted and
    length bounded before it is stored or stringified.
    """

    default_code = "PYOAUTHCAGE_INVALID_INPUT"

    def __init__(
        self,
        detail: object = "OAuth security validation failed",
        *,
        code: Optional[str] = None,
        field: Optional[str] = None,
        **context: Any,
    ) -> None:
        selected = code or self.default_code
        self.code = selected if selected in PYOAUTHCAGE_ERROR_CODES else "PYOAUTHCAGE_INVALID_INPUT"
        self.detail = _clean_detail(detail)
        self.field = field if isinstance(field, str) else None
        safe_context = {str(key): redact_sensitive_text(value) for key, value in context.items() if isinstance(value, (str, int, bool))}
        self.context = safe_context
        message = self.code + ": " + self.detail
        if self.field is not None:
            message += " (field: " + self.field + ")"
        super().__init__(message)

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {"code": self.code, "detail": self.detail}
        if self.field is not None:
            result["field"] = self.field
        if self.context:
            result["context"] = dict(self.context)
        return result


class OAuthInputError(OAuthCageError):
    default_code = "PYOAUTHCAGE_INVALID_INPUT"


class OAuthPolicyError(OAuthCageError):
    default_code = "PYOAUTHCAGE_POLICY_INVALID"


class OAuthResourceError(OAuthCageError):
    default_code = "PYOAUTHCAGE_RESOURCE_LIMIT"


class OAuthVerificationError(OAuthCageError):
    default_code = "PYOAUTHCAGE_INVALID_INPUT"
