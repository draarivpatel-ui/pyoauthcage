from __future__ import annotations

import json
import typing
import unittest
import urllib.parse

import pyoauthcage as cage
from pyoauthcage.util import neutralize_terminal_text

RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
REDIRECT = "https://client.example/callback"
ISSUER = "https://issuer.example"


def good_state():
    return "x7K9v2mQp4Rs8Tz1Lw6Ny3Hb5Ca0Df2Gj9Mk4Pq8Rs"


def valid_auth_url(state=None, challenge=RFC_CHALLENGE):
    state = state or good_state()
    query = urllib.parse.urlencode(
        {
            "response_type": "code",
            "client_id": "client123",
            "redirect_uri": REDIRECT,
            "scope": "openid profile",
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    return "https://issuer.example/authorize?" + query


def valid_callback(state=None):
    state = state or good_state()
    query = urllib.parse.urlencode({"code": "abcdef0123456789", "state": state, "iss": ISSUER})
    return REDIRECT + "?" + query


def valid_token_body():
    return urllib.parse.urlencode(
        {
            "grant_type": "authorization_code",
            "client_id": "client123",
            "code": "abcdef0123456789",
            "redirect_uri": REDIRECT,
            "code_verifier": RFC_VERIFIER,
        }
    )


def valid_discovery():
    return {
        "issuer": ISSUER,
        "authorization_endpoint": "https://issuer.example/auth",
        "token_endpoint": "https://issuer.example/token",
        "jwks_uri": "https://issuer.example/jwks",
        "id_token_signing_alg_values_supported": ["RS256"],
        "code_challenge_methods_supported": ["S256"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
    }


class PublicApiTests(unittest.TestCase):
    def test_version_and_export_shape(self):
        self.assertEqual(cage.__version__, "1.1.3")
        self.assertEqual(cage.PYOAUTHCAGE_VERSION, cage.__version__)
        self.assertIn("audit_redirect_uri", cage.__all__)
        self.assertIn("audit_discovery_metadata", cage.__all__)
        self.assertIn("create_pkce_pair", cage.__all__)

    def test_error_codes_are_prefixed(self):
        self.assertTrue(cage.PYOAUTHCAGE_ERROR_CODES)
        self.assertTrue(all(code.startswith("PYOAUTHCAGE_") for code in cage.PYOAUTHCAGE_ERROR_CODES))
        self.assertIn("PYOAUTHCAGE_REDIRECT_MISMATCH", cage.PYOAUTHCAGE_ERROR_CODES)

    def test_error_typed_fields(self):
        error = cage.OAuthCageError("detail", code="PYOAUTHCAGE_INVALID_INPUT", field="state")
        self.assertEqual(error.code, "PYOAUTHCAGE_INVALID_INPUT")
        self.assertEqual(error.detail, "detail")
        self.assertEqual(error.field, "state")
        self.assertEqual(error.to_dict()["field"], "state")

    def test_error_unknown_code_fails_safe(self):
        error = cage.OAuthCageError("detail", code="NOT_A_CODE")
        self.assertEqual(error.code, "PYOAUTHCAGE_INVALID_INPUT")

    def test_error_redacts_secret_assignments(self):
        error = cage.OAuthCageError("failed access_token=secretvalue123")
        self.assertNotIn("secretvalue123", str(error))
        self.assertIn("[REDACTED]", str(error))

    def test_rfc7636_vector(self):
        self.assertTrue(cage.verify_pkce(RFC_VERIFIER, RFC_CHALLENGE, "S256"))

    def test_create_pkce_pair_shape(self):
        pair = cage.create_pkce_pair()
        self.assertEqual(pair.method, "S256")
        self.assertGreaterEqual(len(pair.verifier), 43)
        self.assertLessEqual(len(pair.verifier), 128)
        self.assertEqual(len(pair.challenge), 43)
        self.assertTrue(cage.verify_pkce(pair.verifier, pair.challenge))

    def test_pkce_pair_mapping_access(self):
        pair = cage.create_pkce_pair()
        self.assertEqual(pair["verifier"], pair.verifier)
        self.assertEqual(pair["challenge"], pair.challenge)
        self.assertEqual(pair.to_dict()["method"], "S256")

    def test_pkce_pair_immutable(self):
        pair = cage.create_pkce_pair()
        with self.assertRaises(AttributeError):
            object.__setattr__(pair, "verifier", "x" * 43)

    def test_pkce_mismatch_rejected(self):
        other = cage.create_pkce_pair()
        with self.assertRaises(cage.OAuthCageError) as caught:
            cage.verify_pkce(RFC_VERIFIER, other.challenge)
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_PKCE_MISMATCH")

    def test_pkce_plain_downgrade_strict(self):
        with self.assertRaises(cage.OAuthCageError) as caught:
            cage.verify_pkce(RFC_VERIFIER, RFC_VERIFIER, "plain", cage.STRICT_POLICY)
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_PKCE_PLAIN_DOWNGRADE")

    def test_pkce_plain_downgrade_each_preset(self):
        for policy in (cage.STRICT_POLICY, cage.SPA_POLICY, cage.CONFIDENTIAL_POLICY, cage.NATIVE_POLICY):
            with self.subTest(policy=policy.name):
                with self.assertRaises(cage.OAuthCageError):
                    cage.verify_pkce(RFC_VERIFIER, RFC_VERIFIER, "plain", policy)

    def test_pkce_custom_plain_policy_explicit(self):
        policy = cage.STRICT_POLICY.with_overrides(allowed_pkce_methods=("plain",))
        self.assertTrue(cage.verify_pkce(RFC_VERIFIER, RFC_VERIFIER, "plain", policy))

    def test_pkce_unknown_method(self):
        with self.assertRaises(cage.OAuthCageError) as caught:
            cage.verify_pkce(RFC_VERIFIER, RFC_CHALLENGE, "S512")
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_PKCE_METHOD_DENIED")

    def test_pkce_invalid_verifier_short(self):
        with self.assertRaises(cage.OAuthCageError) as caught:
            cage.verify_pkce("a" * 42, RFC_CHALLENGE)
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_PKCE_INVALID_VERIFIER")

    def test_pkce_invalid_challenge_character(self):
        with self.assertRaises(cage.OAuthCageError) as caught:
            cage.verify_pkce(RFC_VERIFIER, "A" * 42 + "=")
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_PKCE_INVALID_CHALLENGE")

    def test_generate_state_shape(self):
        state = cage.generate_state()
        self.assertEqual(len(state), 43)
        self.assertTrue(cage.validate_state_shape(state))
        self.assertTrue(cage.verify_state(state, state))

    def test_generate_nonce_shape(self):
        nonce = cage.generate_nonce()
        self.assertEqual(len(nonce), 43)
        self.assertTrue(cage.validate_nonce_shape(nonce))
        self.assertTrue(cage.verify_nonce(nonce, nonce))

    def test_state_mismatch(self):
        state = good_state()
        other = state[:-1] + ("A" if state[-1] != "A" else "B")
        with self.assertRaises(cage.OAuthCageError) as caught:
            cage.verify_state(state, other)
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_STATE_MISMATCH")

    def test_nonce_mismatch(self):
        nonce = good_state()
        other = nonce[:-1] + ("A" if nonce[-1] != "A" else "B")
        with self.assertRaises(cage.OAuthCageError) as caught:
            cage.verify_nonce(nonce, other)
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_NONCE_MISMATCH")

    def test_state_short_rejected(self):
        with self.assertRaises(cage.OAuthCageError) as caught:
            cage.validate_state_shape("a" * 21)
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_STATE_TOO_SHORT")

    def test_nonce_short_rejected(self):
        with self.assertRaises(cage.OAuthCageError) as caught:
            cage.validate_nonce_shape("a" * 21)
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_NONCE_TOO_SHORT")

    def test_state_predictable_rejected(self):
        with self.assertRaises(cage.OAuthCageError) as caught:
            cage.validate_state_shape("a" * 43)
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_STATE_PREDICTABLE")

    def test_nonce_non_ascii_rejected(self):
        with self.assertRaises(cage.OAuthCageError):
            cage.validate_nonce_shape("é" + "a" * 42)

    def test_policy_presets_exist(self):
        self.assertEqual(cage.get_policy("strict"), cage.STRICT_POLICY)
        self.assertEqual(cage.get_policy("spa"), cage.SPA_POLICY)
        self.assertEqual(cage.get_policy("confidential"), cage.CONFIDENTIAL_POLICY)
        self.assertEqual(cage.get_policy("native"), cage.NATIVE_POLICY)

    def test_policy_unknown(self):
        with self.assertRaises(cage.OAuthPolicyError) as caught:
            cage.get_policy("missing")
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_POLICY_UNKNOWN")

    def test_policy_object_setattr_blocked(self):
        with self.assertRaises(AttributeError):
            object.__setattr__(cage.STRICT_POLICY, "max_findings", 999)

    def test_policy_with_overrides_validated(self):
        policy = cage.STRICT_POLICY.with_overrides(max_findings=10)
        self.assertEqual(policy.max_findings, 10)
        self.assertEqual(policy.name, "strict")
        with self.assertRaises(cage.OAuthPolicyError):
            cage.STRICT_POLICY.with_overrides(no_such_option=True)

    def test_policy_rejects_plain_combination(self):
        with self.assertRaises(cage.OAuthPolicyError):
            cage.OAuthPolicy(allowed_pkce_methods=("S256", "plain"))

    def test_policy_max_findings_zero_accepted(self):
        policy = cage.STRICT_POLICY.with_overrides(max_findings=0)
        self.assertEqual(policy.max_findings, 0)

    def test_max_findings_zero_fails_closed_on_finding(self):
        policy = cage.STRICT_POLICY.with_overrides(max_findings=0)
        result = cage.audit_redirect_uri("javascript:alert(1)", [REDIRECT], policy)
        self.assertFalse(result.valid)
        self.assertTrue(result.truncated)
        self.assertEqual(result.findings, ())
        self.assertGreater(result.total_findings, 0)

    def test_result_stats_immutable(self):
        result = cage.audit_redirect_uri(REDIRECT, [REDIRECT])
        with self.assertRaises(TypeError):
            result.stats["matched"] = False

    def test_result_object_setattr_blocked(self):
        result = cage.audit_redirect_uri(REDIRECT, [REDIRECT])
        with self.assertRaises(AttributeError):
            object.__setattr__(result, "valid", False)

    def test_finding_object_setattr_blocked(self):
        result = cage.audit_redirect_uri("javascript:alert(1)", [REDIRECT])
        self.assertTrue(result.findings)
        with self.assertRaises(AttributeError):
            object.__setattr__(result.findings[0], "severity", "info")

    def test_redirect_valid_exact(self):
        result = cage.audit_redirect_uri(REDIRECT, [REDIRECT])
        self.assertTrue(result.valid)
        self.assertTrue(result.matched)
        self.assertEqual(result.uri, REDIRECT)

    def test_validate_redirect_returns_canonical(self):
        self.assertEqual(cage.validate_redirect_uri("https://CLIENT.EXAMPLE/callback", [REDIRECT]), REDIRECT)

    def test_redirect_mismatch(self):
        result = cage.audit_redirect_uri("https://client.example/other", [REDIRECT])
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_REDIRECT_MISMATCH", result.codes())

    def test_redirect_percent_unreserved_canonical_match(self):
        result = cage.audit_redirect_uri("https://client.example/%7Eteam", ["https://client.example/~team"])
        self.assertTrue(result.valid)
        self.assertTrue(result.matched)

    def test_redirect_prefix_is_not_accepted(self):
        result = cage.audit_redirect_uri(REDIRECT + "/extra", [REDIRECT])
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_REDIRECT_MISMATCH", result.codes())

    def test_auth_request_valid(self):
        result = cage.audit_auth_request(valid_auth_url(), registered_redirect_uris=[REDIRECT])
        self.assertTrue(result.valid, result.to_dict())
        self.assertEqual(result.flow, "authorization_code")
        self.assertTrue(result.has_pkce)

    def test_auth_request_rejects_implicit(self):
        url = valid_auth_url().replace("response_type=code", "response_type=token")
        result = cage.audit_auth_request(url, registered_redirect_uris=[REDIRECT])
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_IMPLICIT_GRANT_DENIED", result.codes())

    def test_auth_request_requires_pkce(self):
        url = valid_auth_url().replace("&code_challenge=" + RFC_CHALLENGE, "").replace("&code_challenge_method=S256", "")
        result = cage.audit_auth_request(url, registered_redirect_uris=[REDIRECT])
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_PKCE_REQUIRED", result.codes())

    def test_callback_valid(self):
        state = good_state()
        result = cage.audit_callback(valid_callback(state), expected_state=state, expected_issuer=ISSUER)
        self.assertTrue(result.valid, result.to_dict())

    def test_callback_duplicate_code_rejected(self):
        state = good_state()
        base = valid_callback(state)
        result = cage.audit_callback(base + "&code=secondvalue123456", expected_state=state, expected_issuer=ISSUER)
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_DUPLICATE_PARAMETER", result.codes())

    def test_callback_issuer_mismatch(self):
        state = good_state()
        result = cage.audit_callback(valid_callback(state), expected_state=state, expected_issuer="https://other.example")
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_ISSUER_MISMATCH", result.codes())

    def test_callback_missing_state(self):
        url = REDIRECT + "?code=abcdef0123456789&iss=" + urllib.parse.quote(ISSUER, safe="")
        result = cage.audit_callback(url, expected_issuer=ISSUER)
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_STATE_REQUIRED", result.codes())

    def test_callback_missing_expected_state_fails_closed(self):
        state = good_state()
        for expected in (None, ""):
            with self.subTest(expected=expected):
                kwargs = {"expected_issuer": ISSUER}
                if expected is not None:
                    kwargs["expected_state"] = expected
                result = cage.audit_callback(valid_callback(state), **kwargs)
                self.assertFalse(result.valid, result.to_dict())
                self.assertIn("PYOAUTHCAGE_STATE_EXPECTED_REQUIRED", result.codes())

    def test_callback_state_shape_check_requires_explicit_policy_opt_out(self):
        state = good_state()
        policy = cage.STRICT_POLICY.with_overrides(require_state=False)
        result = cage.audit_callback(valid_callback(state), policy=policy, expected_issuer=ISSUER)
        self.assertTrue(result.valid, result.to_dict())

    def test_token_request_valid(self):
        result = cage.audit_token_request(valid_token_body(), expected_code_challenge=RFC_CHALLENGE, registered_redirect_uris=[REDIRECT])
        self.assertTrue(result.valid, result.to_dict())

    def test_token_request_missing_expected_code_challenge_fails_closed(self):
        for expected in (None, ""):
            with self.subTest(expected=expected):
                kwargs = {"registered_redirect_uris": [REDIRECT]}
                if expected is not None:
                    kwargs["expected_code_challenge"] = expected
                result = cage.audit_token_request(valid_token_body(), **kwargs)
                self.assertFalse(result.valid, result.to_dict())
                self.assertIn("PYOAUTHCAGE_PKCE_EXPECTED_REQUIRED", result.codes())

    def test_token_request_pkce_shape_check_requires_explicit_policy_opt_out(self):
        policy = cage.STRICT_POLICY.with_overrides(require_pkce=False)
        result = cage.audit_token_request(valid_token_body(), policy=policy, registered_redirect_uris=[REDIRECT])
        self.assertTrue(result.valid, result.to_dict())

    def test_token_request_rejects_ropc(self):
        body = "grant_type=password&username=user&password=pass&client_id=client123"
        result = cage.audit_token_request(body)
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_ROPC_GRANT_DENIED", result.codes())

    def test_token_request_pkce_mismatch(self):
        result = cage.audit_token_request(valid_token_body(), expected_code_challenge=cage.create_pkce_pair().challenge, registered_redirect_uris=[REDIRECT])
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_PKCE_MISMATCH", result.codes())

    def test_endpoint_valid_public(self):
        result = cage.audit_endpoint_url("https://issuer.example/jwks.json")
        self.assertTrue(result.valid, result.to_dict())

    def test_endpoint_loopback_blocked(self):
        result = cage.audit_endpoint_url("https://127.0.0.1/jwks.json")
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_ENDPOINT_IP_NOT_PUBLIC", result.codes())

    def test_endpoint_metadata_blocked(self):
        result = cage.audit_endpoint_url("https://169.254.169.254/latest/meta-data")
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_ENDPOINT_METADATA_DENIED", result.codes())

    def test_discovery_valid(self):
        result = cage.audit_discovery_metadata(valid_discovery(), expected_issuer=ISSUER)
        self.assertTrue(result.valid, result.to_dict())
        self.assertTrue(result.issuer_matches)

    def test_discovery_issuer_mismatch(self):
        result = cage.audit_discovery_metadata(valid_discovery(), expected_issuer="https://other.example")
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_DISCOVERY_ISSUER_MISMATCH", result.codes())

    def test_discovery_json_string_valid(self):
        result = cage.audit_discovery_metadata(json.dumps(valid_discovery()), expected_issuer=ISSUER)
        self.assertTrue(result.valid, result.to_dict())

    def test_discovery_duplicate_json_key(self):
        text = '{"issuer":"https://issuer.example","issuer":"https://issuer.example"}'
        result = cage.audit_discovery_metadata(text, expected_issuer=ISSUER)
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_DISCOVERY_DUPLICATE_KEY", result.codes())

    def test_discovery_injection_key(self):
        document = valid_discovery()
        document["__proto__"] = {"polluted": True}
        result = cage.audit_discovery_metadata(document, expected_issuer=ISSUER)
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_PROTOTYPE_POLLUTION", result.codes())

    def test_discovery_bytes_valid(self):
        result = cage.audit_discovery_metadata(json.dumps(valid_discovery()).encode(), expected_issuer=ISSUER)
        self.assertTrue(result.valid, result.to_dict())

    def test_discovery_memoryview_valid(self):
        data = memoryview(json.dumps(valid_discovery()).encode())
        result = cage.audit_discovery_metadata(data, expected_issuer=ISSUER)
        self.assertTrue(result.valid, result.to_dict())

    def test_discovery_memoryview_precopy_bound(self):
        policy = cage.STRICT_POLICY.with_overrides(max_discovery_bytes=1024)
        data = memoryview(b" " * 1025)
        result = cage.audit_discovery_metadata(data, expected_issuer=ISSUER, policy=policy)
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_INPUT_TOO_LONG", result.codes())

    def test_secret_not_echoed_in_callback_result(self):
        secret = "secret-token-value-1234567890"
        state = good_state()
        url = valid_callback(state) + "&access_token=" + secret
        result = cage.audit_callback(url, expected_state=state, expected_issuer=ISSUER)
        rendered = json.dumps(result.to_dict(), sort_keys=True)
        self.assertNotIn(secret, rendered)
        self.assertFalse(result.valid)

    def test_secret_not_echoed_in_token_error(self):
        secret = "verifiersecretvalue123456789012345678901234567890123456789012345678"
        try:
            cage.verify_pkce(secret, RFC_CHALLENGE)
        except cage.OAuthCageError as error:
            self.assertNotIn(secret, str(error))
        else:
            self.fail("mismatched verifier should fail")

    def test_neutralize_terminal_text(self):
        hostile = "safe\x1b[2J\u202e\u2028end"
        cleaned = neutralize_terminal_text(hostile)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\u202e", cleaned)
        self.assertNotIn("\u2028", cleaned)
        self.assertIn("\\x1B", cleaned)
        self.assertIn("\\u202E", cleaned)
        self.assertIn("\\u2028", cleaned)


class ModelTypeTests(unittest.TestCase):
    def test_every_audit_names_its_result(self):
        for audit in (cage.audit_redirect_uri, cage.audit_auth_request, cage.audit_callback, cage.audit_token_request, cage.audit_endpoint_url, cage.audit_discovery_metadata):
            self.assertIs(typing.get_type_hints(audit).get("return"), cage.OAuthAuditResult, audit.__name__)

    def test_result_fields_have_types(self):
        for model in (cage.OAuthAuditResult, cage.OAuthFinding):
            hints = typing.get_type_hints(model)
            for field in model._fields:
                self.assertIn(field, hints, model.__name__)
                self.assertIsNot(hints[field], typing.Any, model.__name__ + "." + field)


if __name__ == "__main__":
    unittest.main()
