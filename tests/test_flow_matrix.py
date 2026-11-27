from __future__ import annotations

import json
import unittest
import urllib.parse

import pyoauthcage as cage
from tests.matrixutil import add_matrix_tests

REDIRECT = "https://client.example/callback"
ISSUER = "https://issuer.example"
RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
STATE = "x7K9v2mQp4Rs8Tz1Lw6Ny3Hb5Ca0Df2Gj9Mk4Pq8Rs"


def auth_params(**overrides):
    params = {
        "response_type": "code",
        "client_id": "client123",
        "redirect_uri": REDIRECT,
        "scope": "openid profile",
        "state": STATE,
        "code_challenge": RFC_CHALLENGE,
        "code_challenge_method": "S256",
    }
    for key, value in overrides.items():
        if value is None:
            params.pop(key, None)
        else:
            params[key] = value
    return params


def auth_url(**overrides):
    return "https://issuer.example/authorize?" + urllib.parse.urlencode(auth_params(**overrides))


def callback_url(**overrides):
    params = {"code": "abcdef0123456789", "state": STATE, "iss": ISSUER}
    for key, value in overrides.items():
        if value is None:
            params.pop(key, None)
        else:
            params[key] = value
    return REDIRECT + "?" + urllib.parse.urlencode(params)


def token_params(**overrides):
    params = {
        "grant_type": "authorization_code",
        "client_id": "client123",
        "code": "abcdef0123456789",
        "redirect_uri": REDIRECT,
        "code_verifier": RFC_VERIFIER,
    }
    for key, value in overrides.items():
        if value is None:
            params.pop(key, None)
        else:
            params[key] = value
    return params


def token_body(**overrides):
    return urllib.parse.urlencode(token_params(**overrides))


def auth_attack(self, url, expected_code, options=None):
    opts = {"registered_redirect_uris": [REDIRECT]}
    if options:
        opts.update(options)
    result = cage.audit_auth_request(url, **opts)
    self.assertFalse(result.valid, result.to_dict())
    self.assertIn(expected_code, result.codes(), result.to_dict())


def callback_attack(self, url, expected_code, options=None):
    opts = {"expected_state": STATE, "expected_issuer": ISSUER}
    if options:
        opts.update(options)
    result = cage.audit_callback(url, **opts)
    self.assertFalse(result.valid, result.to_dict())
    self.assertIn(expected_code, result.codes(), result.to_dict())


def token_attack(self, body, expected_code, options=None):
    opts = {"expected_code_challenge": RFC_CHALLENGE, "registered_redirect_uris": [REDIRECT]}
    if options:
        opts.update(options)
    result = cage.audit_token_request(body, **opts)
    self.assertFalse(result.valid, result.to_dict())
    self.assertIn(expected_code, result.codes(), result.to_dict())


response_type_cases = []
for response_type in (
    "token",
    "id_token",
    "id_token token",
    "token id_token",
    "code token",
    "code id_token",
    "code id_token token",
    "none token",
):
    response_type_cases.append((auth_url(response_type=response_type), "PYOAUTHCAGE_IMPLICIT_GRANT_DENIED", None))

missing_cases = [
    (auth_url(response_type=None), "PYOAUTHCAGE_RESPONSE_TYPE_REQUIRED", None),
    (auth_url(client_id=None), "PYOAUTHCAGE_CLIENT_ID_INVALID", None),
    (auth_url(redirect_uri=None), "PYOAUTHCAGE_REDIRECT_INVALID", None),
    (auth_url(state=None), "PYOAUTHCAGE_STATE_REQUIRED", None),
    (auth_url(code_challenge=None), "PYOAUTHCAGE_PKCE_REQUIRED", None),
]

state_cases = [
    (auth_url(state="a" * 21), "PYOAUTHCAGE_STATE_TOO_SHORT", None),
    (auth_url(state="a" * 43), "PYOAUTHCAGE_STATE_PREDICTABLE", None),
    (auth_url(state="abcdefghijklmnopqrstuv"), "PYOAUTHCAGE_STATE_PREDICTABLE", None),
    (auth_url(state="1234567890123456789012"), "PYOAUTHCAGE_STATE_PREDICTABLE", None),
    (auth_url(state="state"), "PYOAUTHCAGE_STATE_TOO_SHORT", None),
    (auth_url(state="x" * 21 + " "), "PYOAUTHCAGE_STATE_INVALID", None),
    (auth_url(state="é" + "x" * 42), "PYOAUTHCAGE_STATE_INVALID", None),
    (auth_url(state="x" * 42 + "="), "PYOAUTHCAGE_STATE_INVALID", None),
]

pkce_cases = [
    (auth_url(code_challenge_method=None), "PYOAUTHCAGE_PKCE_PLAIN_DOWNGRADE", None),
    (auth_url(code_challenge_method="plain"), "PYOAUTHCAGE_PKCE_PLAIN_DOWNGRADE", None),
    (auth_url(code_challenge_method="S512"), "PYOAUTHCAGE_PKCE_METHOD_DENIED", None),
    (auth_url(code_challenge="A" * 42), "PYOAUTHCAGE_PKCE_INVALID_CHALLENGE", None),
    (auth_url(code_challenge="A" * 44), "PYOAUTHCAGE_PKCE_INVALID_CHALLENGE", None),
    (auth_url(code_challenge="A" * 42 + "="), "PYOAUTHCAGE_PKCE_INVALID_CHALLENGE", None),
    (auth_url(code_challenge=None, code_challenge_method="S256"), "PYOAUTHCAGE_PKCE_REQUIRED", None),
]

scope_cases = [
    (auth_url(scope="openid openid"), "PYOAUTHCAGE_SCOPE_INVALID", None),
    (auth_url(scope="openid  profile"), "PYOAUTHCAGE_SCOPE_INVALID", None),
    (auth_url(scope=" openid"), "PYOAUTHCAGE_SCOPE_INVALID", None),
    (auth_url(scope="openid "), "PYOAUTHCAGE_SCOPE_INVALID", None),
    (auth_url(scope="openid admin"), "PYOAUTHCAGE_SCOPE_DENIED", {"allowed_scopes": ["openid", "profile"]}),
    (auth_url(scope="openid admin"), "PYOAUTHCAGE_SCOPE_DENIED", {"denied_scopes": ["admin"]}),
    (auth_url(scope="openid\x01"), "PYOAUTHCAGE_CONTROL_CHARACTER", None),
]

secret_auth_cases = []
for name in ("access_token", "id_token", "refresh_token", "client_secret", "code_verifier", "password", "assertion", "token"):
    secret_auth_cases.append((auth_url() + "&" + name + "=secretvalue", "PYOAUTHCAGE_SECRET_LEAK", None))

duplicate_auth_cases = []
for key in ("response_type", "client_id", "redirect_uri", "state", "code_challenge"):
    duplicate_auth_cases.append((auth_url() + "&" + key + "=second", "PYOAUTHCAGE_DUPLICATE_PARAMETER", None))

control_state_cases = []
for byte in list(range(0x00, 0x20)) + [0x7F]:
    value = "x" * 42 + chr(byte)
    control_state_cases.append((auth_url(state=value), "PYOAUTHCAGE_CONTROL_CHARACTER", None))

callback_secret_cases = []
for name in ("access_token", "id_token", "refresh_token", "client_secret", "code_verifier", "password", "assertion", "token"):
    callback_secret_cases.append((callback_url() + "&" + name + "=secretvalue", "PYOAUTHCAGE_SECRET_LEAK", None))

callback_duplicate_cases = []
for key in ("code", "state", "iss"):
    callback_duplicate_cases.append((callback_url() + "&" + key + "=second", "PYOAUTHCAGE_DUPLICATE_PARAMETER", None))
callback_duplicate_cases.append((callback_url(scope="openid") + "&scope=profile", "PYOAUTHCAGE_DUPLICATE_PARAMETER", None))
callback_duplicate_cases.append((callback_url(nonce=STATE) + "&nonce=" + STATE, "PYOAUTHCAGE_DUPLICATE_PARAMETER", None))

callback_shape_cases = [
    (callback_url(code=None, error=None), "PYOAUTHCAGE_CALLBACK_CODE_REQUIRED", None),
    (callback_url(code="short"), "PYOAUTHCAGE_CALLBACK_CODE_INVALID", None),
    (callback_url(code="abcdef0123456789\n"), "PYOAUTHCAGE_CONTROL_CHARACTER", None),
    (callback_url(error="access_denied", code="abcdef0123456789"), "PYOAUTHCAGE_CALLBACK_ERROR_AND_CODE", None),
    (callback_url(error="bad error"), "PYOAUTHCAGE_CALLBACK_INVALID", None),
    (callback_url(state=None), "PYOAUTHCAGE_STATE_REQUIRED", None),
    (callback_url(state="a" * 21), "PYOAUTHCAGE_STATE_TOO_SHORT", None),
    (callback_url(state="a" * 43), "PYOAUTHCAGE_STATE_PREDICTABLE", None),
    (callback_url(iss=None), "PYOAUTHCAGE_ISSUER_REQUIRED", None),
    (callback_url(), "PYOAUTHCAGE_STATE_MISMATCH", {"expected_state": STATE[:-1] + ("A" if STATE[-1] != "A" else "B")}),
]

callback_issuer_cases = [
    (callback_url(iss="https://other.example"), "PYOAUTHCAGE_ISSUER_MISMATCH", None),
    (callback_url(iss="https://issuer.example/"), "PYOAUTHCAGE_ISSUER_MISMATCH", None),
    (callback_url(iss="http://issuer.example"), "PYOAUTHCAGE_ISSUER_INVALID", None),
    (callback_url(iss="https://user@issuer.example"), "PYOAUTHCAGE_ISSUER_INVALID", None),
    (callback_url(iss="https://issuer.example?x=1"), "PYOAUTHCAGE_ISSUER_INVALID", None),
    (callback_url(iss="https://issuer.example#x"), "PYOAUTHCAGE_ISSUER_INVALID", None),
    (callback_url(iss="issuer.example"), "PYOAUTHCAGE_ISSUER_INVALID", None),
]

callback_fragment_cases = [
    (callback_url() + "#access_token=secretvalue", "PYOAUTHCAGE_RESPONSE_MODE_DENIED", None),
    (callback_url() + "#id_token=secretvalue", "PYOAUTHCAGE_TOKEN_IN_FRAGMENT", None),
    (callback_url() + "#token=secretvalue", "PYOAUTHCAGE_TOKEN_IN_FRAGMENT", None),
    (callback_url() + "#", "PYOAUTHCAGE_RESPONSE_MODE_DENIED", None),
]

callback_referer_cases = []
for name in ("code", "access_token", "id_token", "client_secret", "refresh_token"):
    callback_referer_cases.append((callback_url(), "PYOAUTHCAGE_SECRET_IN_REFERER", {"referer": "https://client.example/ref?" + name + "=secretvalue"}))
callback_referer_cases.append((callback_url(), "PYOAUTHCAGE_SECRET_IN_REFERER", {"referer": "https://client.example/ref#access_token=secretvalue"}))
callback_referer_cases.append((callback_url(), "PYOAUTHCAGE_SECRET_IN_REFERER", {"referer": "https://client.example/ref?%61ccess_token=secretvalue"}))

callback_scope_cases = [
    (callback_url(scope="openid admin"), "PYOAUTHCAGE_SCOPE_ESCALATION", {"requested_scope": "openid"}),
    (callback_url(scope="openid admin"), "PYOAUTHCAGE_SCOPE_DENIED", {"denied_scopes": ["admin"]}),
    (callback_url(scope="openid openid"), "PYOAUTHCAGE_SCOPE_INVALID", None),
]

ropc_cases = []
ropc_bodies = [
    "grant_type=password&username=u&password=p&client_id=client123",
    "grant_type=authorization_code&username=u&code=abcdef0123456789&redirect_uri=" + urllib.parse.quote(REDIRECT, safe="") + "&code_verifier=" + RFC_VERIFIER,
    "grant_type=authorization_code&password=p&code=abcdef0123456789&redirect_uri=" + urllib.parse.quote(REDIRECT, safe="") + "&code_verifier=" + RFC_VERIFIER,
]
for body in ropc_bodies:
    ropc_cases.append((body, "PYOAUTHCAGE_ROPC_GRANT_DENIED", None))

token_shape_cases = [
    (urllib.parse.urlencode({"code": "abcdef0123456789"}), "PYOAUTHCAGE_GRANT_TYPE_REQUIRED", None),
    (token_body(grant_type="client_credentials"), "PYOAUTHCAGE_GRANT_TYPE_DENIED", None),
    (token_body(grant_type="urn:example:custom"), "PYOAUTHCAGE_GRANT_TYPE_DENIED", None),
    (token_body(code=None), "PYOAUTHCAGE_CALLBACK_CODE_INVALID", None),
    (token_body(code="short"), "PYOAUTHCAGE_CALLBACK_CODE_INVALID", None),
    (token_body(code="abcdef0123456789\n"), "PYOAUTHCAGE_CONTROL_CHARACTER", None),
    (token_body(redirect_uri=None), "PYOAUTHCAGE_REDIRECT_INVALID", None),
    (token_body(redirect_uri="https://client.example/other"), "PYOAUTHCAGE_REDIRECT_MISMATCH", None),
    (token_body(code_verifier=None), "PYOAUTHCAGE_PKCE_REQUIRED", None),
    (token_body(code_verifier="a" * 42), "PYOAUTHCAGE_PKCE_INVALID_VERIFIER", {"expected_code_challenge": None}),
    (token_body(code_verifier="a" * 129), "PYOAUTHCAGE_PKCE_INVALID_VERIFIER", {"expected_code_challenge": None}),
    (token_body(code_verifier=RFC_VERIFIER + "A"), "PYOAUTHCAGE_PKCE_MISMATCH", None),
    (token_body(code_verifier=RFC_VERIFIER), "PYOAUTHCAGE_PKCE_PLAIN_DOWNGRADE", {"code_challenge_method": "plain"}),
    (token_body() + "&client_secret=secretvalue", "PYOAUTHCAGE_CLIENT_SECRET_DENIED", {"policy": "spa"}),
]

token_duplicate_cases = []
for key in ("grant_type", "code", "redirect_uri", "code_verifier", "client_id"):
    token_duplicate_cases.append((token_body() + "&" + key + "=second", "PYOAUTHCAGE_DUPLICATE_PARAMETER", None))

token_scope_cases = [
    (token_body(scope="openid admin"), "PYOAUTHCAGE_SCOPE_ESCALATION", {"requested_scope": "openid"}),
    (token_body(scope="openid admin"), "PYOAUTHCAGE_SCOPE_DENIED", {"denied_scopes": ["admin"]}),
    (token_body(scope="openid openid"), "PYOAUTHCAGE_SCOPE_INVALID", None),
]


class FlowMatrixTests(unittest.TestCase):
    def test_valid_authorization_request_matrix_baseline(self):
        result = cage.audit_auth_request(auth_url(), registered_redirect_uris=[REDIRECT])
        self.assertTrue(result.valid, result.to_dict())

    def test_valid_authorization_request_with_nonce(self):
        result = cage.audit_auth_request(auth_url(nonce=STATE), registered_redirect_uris=[REDIRECT])
        self.assertTrue(result.valid, result.to_dict())

    def test_valid_confidential_par_request(self):
        result = cage.audit_auth_request(auth_url(request_uri="urn:example:abc12345"), policy="confidential", registered_redirect_uris=[REDIRECT])
        self.assertTrue(result.valid, result.to_dict())

    def test_confidential_par_required(self):
        result = cage.audit_auth_request(auth_url(), policy="confidential", registered_redirect_uris=[REDIRECT])
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_PAR_REQUIRED", result.codes())

    def test_valid_callback_baseline(self):
        result = cage.audit_callback(callback_url(), expected_state=STATE, expected_issuer=ISSUER)
        self.assertTrue(result.valid, result.to_dict())

    def test_valid_error_callback(self):
        result = cage.audit_callback(callback_url(code=None, error="access_denied"), expected_state=STATE, expected_issuer=ISSUER)
        self.assertTrue(result.valid, result.to_dict())

    def test_valid_token_request_baseline(self):
        result = cage.audit_token_request(token_body(), expected_code_challenge=RFC_CHALLENGE, registered_redirect_uris=[REDIRECT])
        self.assertTrue(result.valid, result.to_dict())

    def test_valid_refresh_token_request(self):
        body = urllib.parse.urlencode({"grant_type": "refresh_token", "client_id": "client123", "refresh_token": "refresh-token-1234567890"})
        result = cage.audit_token_request(body)
        self.assertTrue(result.valid, result.to_dict())

    def test_secret_values_not_in_matrix_outputs(self):
        secret = "highly-sensitive-token-value-123456"
        result = cage.audit_callback(callback_url() + "&access_token=" + secret, expected_state=STATE, expected_issuer=ISSUER)
        self.assertFalse(result.valid)
        self.assertNotIn(secret, json.dumps(result.to_dict()))


add_matrix_tests(FlowMatrixTests, "auth_response", response_type_cases, auth_attack)
add_matrix_tests(FlowMatrixTests, "auth_missing", missing_cases, auth_attack)
add_matrix_tests(FlowMatrixTests, "auth_state", state_cases, auth_attack)
add_matrix_tests(FlowMatrixTests, "auth_pkce", pkce_cases, auth_attack)
add_matrix_tests(FlowMatrixTests, "auth_scope", scope_cases, auth_attack)
add_matrix_tests(FlowMatrixTests, "auth_secret", secret_auth_cases, auth_attack)
add_matrix_tests(FlowMatrixTests, "auth_duplicate", duplicate_auth_cases, auth_attack)
add_matrix_tests(FlowMatrixTests, "auth_control", control_state_cases, auth_attack)
add_matrix_tests(FlowMatrixTests, "callback_secret", callback_secret_cases, callback_attack)
add_matrix_tests(FlowMatrixTests, "callback_duplicate", callback_duplicate_cases, callback_attack)
add_matrix_tests(FlowMatrixTests, "callback_shape", callback_shape_cases, callback_attack)
add_matrix_tests(FlowMatrixTests, "callback_issuer", callback_issuer_cases, callback_attack)
add_matrix_tests(FlowMatrixTests, "callback_fragment", callback_fragment_cases, callback_attack)
add_matrix_tests(FlowMatrixTests, "callback_referer", callback_referer_cases, callback_attack)
add_matrix_tests(FlowMatrixTests, "callback_scope", callback_scope_cases, callback_attack)
add_matrix_tests(FlowMatrixTests, "token_ropc", ropc_cases, token_attack)
add_matrix_tests(FlowMatrixTests, "token_shape", token_shape_cases, token_attack)
add_matrix_tests(FlowMatrixTests, "token_duplicate", token_duplicate_cases, token_attack)
add_matrix_tests(FlowMatrixTests, "token_scope", token_scope_cases, token_attack)

if __name__ == "__main__":
    unittest.main()
