"""RFC 7636 PKCE and CSRF token generation and verification."""
from __future__ import annotations

import base64
import collections
import hashlib
import hmac
import secrets
from typing import Dict

from .errors import OAuthCageError
from .policy import resolve_policy
from .util import BASE64URL_CHARS, constant_time_equal, predictable_token

_VERIFIER_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_S256_CHALLENGE_LENGTH = 43

_PKCEPairBase = collections.namedtuple("_PKCEPairBase", ["verifier", "challenge", "method"])


class PKCEPair(_PKCEPairBase):
    """Immutable generated PKCE verifier, challenge, and method."""

    __slots__ = ()

    def __new__(cls, verifier: str, challenge: str, method: str = "S256") -> "PKCEPair":
        return _PKCEPairBase.__new__(cls, str(verifier), str(challenge), str(method))

    def __getitem__(self, key):
        if isinstance(key, str):
            if key == "code_verifier":
                return self.verifier
            if key == "code_challenge":
                return self.challenge
            return getattr(self, key)
        return _PKCEPairBase.__getitem__(self, key)

    @property
    def code_verifier(self) -> str:
        return self.verifier

    @property
    def code_challenge(self) -> str:
        return self.challenge

    def to_dict(self) -> Dict[str, str]:
        return {"verifier": self.verifier, "challenge": self.challenge, "method": self.method}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _s256_challenge(verifier: str) -> str:
    return _b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def assert_verifier_shape(verifier: object) -> None:
    if not isinstance(verifier, str) or not 43 <= len(verifier) <= 128 or any(char not in _VERIFIER_CHARS for char in verifier):
        raise OAuthCageError(
            "PKCE verifier must be 43 to 128 RFC 7636 unreserved characters",
            code="PYOAUTHCAGE_PKCE_INVALID_VERIFIER",
            field="code_verifier",
        )


def validate_pkce_verifier_shape(verifier: object) -> bool:
    assert_verifier_shape(verifier)
    return True


def _assert_challenge_shape(challenge: object, method: str) -> None:
    if method == "plain":
        if not isinstance(challenge, str) or not 43 <= len(challenge) <= 128 or any(char not in _VERIFIER_CHARS for char in challenge):
            raise OAuthCageError(
                "plain PKCE challenge must use the RFC 7636 verifier alphabet",
                code="PYOAUTHCAGE_PKCE_INVALID_CHALLENGE",
                field="code_challenge",
            )
        return
    if not isinstance(challenge, str) or not challenge or len(challenge) > 512 or any(char not in BASE64URL_CHARS for char in challenge):
        raise OAuthCageError(
            "PKCE challenge must be unpadded base64url text",
            code="PYOAUTHCAGE_PKCE_INVALID_CHALLENGE",
            field="code_challenge",
        )
    if method == "S256" and len(challenge) != _S256_CHALLENGE_LENGTH:
        raise OAuthCageError(
            "S256 PKCE challenge must be a 43 character SHA-256 base64url value",
            code="PYOAUTHCAGE_PKCE_INVALID_CHALLENGE",
            field="code_challenge",
        )


def create_pkce_pair() -> PKCEPair:
    """Create a 384 bit entropy verifier and its S256 challenge."""
    verifier = _b64url(secrets.token_bytes(48))
    return PKCEPair(verifier, _s256_challenge(verifier), "S256")


def verify_pkce(verifier: object, challenge: object, method: object = "S256", policy: object = None) -> bool:
    """Verify a PKCE verifier using constant time comparison.

    strict, spa, confidential, and native presets allow only S256. plain is
    always treated as a downgrade unless a deliberately custom policy allows it
    as the sole method.
    """
    if method not in ("S256", "plain"):
        raise OAuthCageError("PKCE method is not recognized", code="PYOAUTHCAGE_PKCE_METHOD_DENIED", field="code_challenge_method")
    resolved = resolve_policy(policy)
    methods = resolved.allowed_pkce_methods
    if method == "plain" and "plain" not in methods:
        raise OAuthCageError("plain PKCE is a downgrade and is denied by policy", code="PYOAUTHCAGE_PKCE_PLAIN_DOWNGRADE", field="code_challenge_method")
    if method not in methods:
        raise OAuthCageError("PKCE method is denied by policy", code="PYOAUTHCAGE_PKCE_METHOD_DENIED", field="code_challenge_method")
    assert_verifier_shape(verifier)
    _assert_challenge_shape(challenge, str(method))
    verifier_text = str(verifier)
    challenge_text = str(challenge)
    expected = _s256_challenge(verifier_text) if method == "S256" else verifier_text
    if len(expected) != len(challenge_text) or not hmac.compare_digest(expected.encode("ascii"), challenge_text.encode("ascii")):
        raise OAuthCageError("PKCE verifier does not match the challenge", code="PYOAUTHCAGE_PKCE_MISMATCH", field="code_verifier")
    return True


def generate_state() -> str:
    """Generate 256 bits of unpadded base64url state entropy."""
    return _b64url(secrets.token_bytes(32))


def generate_nonce() -> str:
    """Generate 256 bits of unpadded base64url nonce entropy."""
    return _b64url(secrets.token_bytes(32))


def _assert_token_shape(value: object, field: str, minimum_length: int, prefix: str) -> None:
    if not isinstance(value, str) or not value:
        raise OAuthCageError(field + " must be a non-empty string", code=prefix + "_INVALID", field=field)
    if len(value) < minimum_length:
        raise OAuthCageError(field + " does not carry enough encoded entropy", code=prefix + "_TOO_SHORT", field=field)
    if len(value) > 512 or any(char not in BASE64URL_CHARS for char in value):
        raise OAuthCageError(field + " must be ASCII unpadded base64url without whitespace", code=prefix + "_INVALID", field=field)
    if predictable_token(value):
        raise OAuthCageError(field + " has a predictable structure", code=prefix + "_PREDICTABLE", field=field)


def validate_state_shape(value: object, minimum_length: int = 22) -> bool:
    _assert_token_shape(value, "state", int(minimum_length), "PYOAUTHCAGE_STATE")
    return True


def validate_nonce_shape(value: object, minimum_length: int = 22) -> bool:
    _assert_token_shape(value, "nonce", int(minimum_length), "PYOAUTHCAGE_NONCE")
    return True


def verify_state(expected: object, actual: object, minimum_length: int = 22) -> bool:
    validate_state_shape(expected, minimum_length)
    validate_state_shape(actual, minimum_length)
    if not constant_time_equal(str(expected), str(actual)):
        raise OAuthCageError("state values do not match", code="PYOAUTHCAGE_STATE_MISMATCH", field="state")
    return True


def verify_nonce(expected: object, actual: object, minimum_length: int = 22) -> bool:
    validate_nonce_shape(expected, minimum_length)
    validate_nonce_shape(actual, minimum_length)
    if not constant_time_equal(str(expected), str(actual)):
        raise OAuthCageError("nonce values do not match", code="PYOAUTHCAGE_NONCE_MISMATCH", field="nonce")
    return True
