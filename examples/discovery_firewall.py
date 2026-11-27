"""Audit OIDC discovery metadata and cloud metadata SSRF targets offline."""
from __future__ import annotations

from pyoauthcage import audit_discovery_metadata, audit_endpoint_url

issuer = "https://issuer.example"
document = {
    "issuer": issuer,
    "authorization_endpoint": "https://issuer.example/auth",
    "token_endpoint": "https://issuer.example/token",
    "jwks_uri": "https://issuer.example/jwks",
    "id_token_signing_alg_values_supported": ["RS256"],
    "code_challenge_methods_supported": ["S256"],
    "response_types_supported": ["code"],
    "grant_types_supported": ["authorization_code"],
}
result = audit_discovery_metadata(document, expected_issuer=issuer)
assert result.valid, result.to_dict()

metadata_target = audit_endpoint_url("https://169.254.170.23/v1/credentials")
assert not metadata_target.valid
assert "PYOAUTHCAGE_ENDPOINT_METADATA_DENIED" in metadata_target.codes()

hostile = dict(document)
hostile["jwks_uri"] = "https://127.0.0.1/jwks"
hostile_result = audit_discovery_metadata(hostile, expected_issuer=issuer)
assert not hostile_result.valid
print("discovery firewall validated a safe document and rejected SSRF targets")
