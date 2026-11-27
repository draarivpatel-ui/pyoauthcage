"""pyoauthcage: zero-dependency OAuth 2.0 and OpenID Connect security firewall."""
from __future__ import annotations

__version__ = "1.0.0"
PYOAUTHCAGE_VERSION = __version__

from .discovery import audit_discovery_metadata, audit_endpoint_url
from .errors import (
    CODE,
    ERROR,
    PYOAUTHCAGE_ERROR_CODES,
    OAuthCageError,
    OAuthInputError,
    OAuthPolicyError,
    OAuthResourceError,
    OAuthVerificationError,
    redact_sensitive_text,
)
from .flows import audit_auth_request, audit_callback, audit_token_request
from .models import OAuthAuditResult, OAuthFinding
from .pkce import (
    PKCEPair,
    create_pkce_pair,
    generate_nonce,
    generate_state,
    validate_nonce_shape,
    validate_pkce_verifier_shape,
    validate_state_shape,
    verify_nonce,
    verify_pkce,
    verify_state,
)
from .policy import (
    CONFIDENTIAL_POLICY,
    NATIVE_POLICY,
    PYOAUTHCAGE_POLICIES,
    SPA_POLICY,
    STRICT_POLICY,
    OAuthPolicy,
    create_oauth_policy,
    get_policy,
)
from .redirect import analyze_uri, audit_redirect_uri, validate_redirect_uri
from .util import neutralize_terminal_text

__all__ = [
    "CODE",
    "CONFIDENTIAL_POLICY",
    "ERROR",
    "NATIVE_POLICY",
    "PYOAUTHCAGE_ERROR_CODES",
    "PYOAUTHCAGE_POLICIES",
    "PYOAUTHCAGE_VERSION",
    "PKCEPair",
    "OAuthAuditResult",
    "OAuthCageError",
    "OAuthFinding",
    "OAuthInputError",
    "OAuthPolicy",
    "OAuthPolicyError",
    "OAuthResourceError",
    "OAuthVerificationError",
    "SPA_POLICY",
    "STRICT_POLICY",
    "__version__",
    "analyze_uri",
    "audit_auth_request",
    "audit_callback",
    "audit_discovery_metadata",
    "audit_endpoint_url",
    "audit_redirect_uri",
    "audit_token_request",
    "create_oauth_policy",
    "create_pkce_pair",
    "generate_nonce",
    "generate_state",
    "get_policy",
    "neutralize_terminal_text",
    "redact_sensitive_text",
    "validate_nonce_shape",
    "validate_pkce_verifier_shape",
    "validate_redirect_uri",
    "validate_state_shape",
    "verify_nonce",
    "verify_pkce",
    "verify_state",
]
