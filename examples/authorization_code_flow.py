"""Audit a complete authorization code flow boundary with PKCE and issuer validation."""
from __future__ import annotations

from urllib.parse import urlencode

from pyoauthcage import (
    audit_auth_request,
    audit_callback,
    audit_token_request,
    create_pkce_pair,
    generate_state,
    verify_pkce,
)

issuer = "https://issuer.example"
client_id = "example-client"
redirect_uri = "https://client.example/callback"
registered = [redirect_uri]

pair = create_pkce_pair()
state = generate_state()
request_url = "https://issuer.example/authorize?" + urlencode(
    {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": "openid profile",
        "state": state,
        "code_challenge": pair.challenge,
        "code_challenge_method": "S256",
    }
)
request_result = audit_auth_request(request_url, registered_redirect_uris=registered)
assert request_result.valid, request_result.to_dict()

callback_url = redirect_uri + "?" + urlencode(
    {
        "code": "abcdef0123456789",
        "state": state,
        "iss": issuer,
    }
)
callback_result = audit_callback(callback_url, expected_state=state, expected_issuer=issuer)
assert callback_result.valid, callback_result.to_dict()

assert verify_pkce(pair.verifier, pair.challenge, "S256")
token_body = urlencode(
    {
        "grant_type": "authorization_code",
        "client_id": client_id,
        "code": "abcdef0123456789",
        "redirect_uri": redirect_uri,
        "code_verifier": pair.verifier,
    }
)
token_result = audit_token_request(token_body, expected_code_challenge=pair.challenge, registered_redirect_uris=registered)
assert token_result.valid, token_result.to_dict()
print("authorization code flow boundaries are valid")
