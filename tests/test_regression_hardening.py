from __future__ import annotations

import contextlib
import io
import json
import unittest
import urllib.parse

import pyoauthcage as cage
from pyoauthcage import cli
from pyoauthcage.util import freeze_deep, json_safe

STATE = "x7K9v2mQp4Rs8Tz1Lw6Ny3Hb5Ca0Df2Gj9Mk4Pq8Rs"
CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
REDIRECT = "https://client.example/callback"
ISSUER = "https://issuer.example"


class Input:
    def __init__(self, data):
        self.buffer = io.BytesIO(data)


def run_cli(args, stdin=b""):
    out = io.StringIO()
    err = io.StringIO()
    old = cli.sys.stdin
    cli.sys.stdin = Input(stdin)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(args)
    finally:
        cli.sys.stdin = old
    return code, out.getvalue(), err.getvalue()


class RegressionHardeningTests(unittest.TestCase):
    def test_double_encoded_slash_in_path_rejected(self):
        uri = "https://client.example/a%252fb"
        result = cage.audit_redirect_uri(uri, [uri])
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_REDIRECT_PATH_TRAVERSAL", result.codes())

    def test_encoded_backslash_in_query_rejected(self):
        uri = "https://client.example/callback?x=%5c"
        result = cage.audit_redirect_uri(uri, [uri])
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_REDIRECT_BACKSLASH", result.codes())

    def test_double_encoded_backslash_in_query_rejected(self):
        uri = "https://client.example/callback?x=%255c"
        result = cage.audit_redirect_uri(uri, [uri])
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_REDIRECT_BACKSLASH", result.codes())

    def test_standard_par_urn_accepted(self):
        params = {
            "response_type": "code",
            "client_id": "client",
            "redirect_uri": REDIRECT,
            "state": STATE,
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
            "request_uri": "urn:ietf:params:oauth:request_uri:abcdefgh123456",
        }
        result = cage.audit_auth_request(urllib.parse.urlencode(params), policy="confidential", registered_redirect_uris=[REDIRECT])
        self.assertTrue(result.valid, result.to_dict())

    def test_unknown_redirect_option_rejected(self):
        with self.assertRaises(cage.OAuthCageError) as caught:
            cage.audit_redirect_uri(REDIRECT, [REDIRECT], unexpected=True)
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_INVALID_OPTIONS")

    def test_unknown_auth_option_rejected(self):
        with self.assertRaises(cage.OAuthCageError) as caught:
            cage.audit_auth_request("response_type=code", unexpected=True)
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_INVALID_OPTIONS")

    def test_unknown_callback_option_rejected(self):
        with self.assertRaises(cage.OAuthCageError) as caught:
            cage.audit_callback("code=abcdef0123456789", unexpected=True)
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_INVALID_OPTIONS")

    def test_unknown_token_option_rejected(self):
        with self.assertRaises(cage.OAuthCageError) as caught:
            cage.audit_token_request("grant_type=password", unexpected=True)
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_INVALID_OPTIONS")

    def test_unknown_discovery_option_rejected(self):
        with self.assertRaises(cage.OAuthCageError) as caught:
            cage.audit_discovery_metadata({}, unexpected=True)
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_INVALID_OPTIONS")

    def test_nested_redirect_truncation_fails_auth_closed(self):
        policy = cage.STRICT_POLICY.with_overrides(max_findings=0)
        params = {
            "response_type": "code",
            "client_id": "client",
            "redirect_uri": "https://client.example/evil",
            "state": STATE,
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
        }
        result = cage.audit_auth_request(urllib.parse.urlencode(params), policy=policy, registered_redirect_uris=[REDIRECT])
        self.assertFalse(result.valid)
        self.assertTrue(result.truncated)

    def test_deeply_nested_json_returns_failed_audit(self):
        raw = "{\"x\":" + ("[" * 1000) + "0" + ("]" * 1000) + "}"
        result = cage.audit_discovery_metadata(raw, expected_issuer=ISSUER)
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_RESOURCE_LIMIT", result.codes())

    def test_endpoint_secret_query_is_redacted_from_stats(self):
        secret = "supersecretendpointtokenvalue"
        result = cage.audit_endpoint_url("https://issuer.example/token?access_token=" + secret)
        self.assertFalse(result.valid)
        self.assertNotIn(secret, json.dumps(result.to_dict()))
        self.assertIsNone(result.canonical)

    def test_uppercase_secret_parameter_detected_in_callback(self):
        query = "code=abcdef0123456789&state=" + STATE + "&iss=" + urllib.parse.quote(ISSUER, safe="") + "&ACCESS_TOKEN=secret"
        result = cage.audit_callback(query, expected_state=STATE, expected_issuer=ISSUER)
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_SECRET_LEAK", result.codes())

    def test_pkce_pair_protocol_aliases(self):
        pair = cage.PKCEPair(VERIFIER, CHALLENGE)
        self.assertEqual(pair.code_verifier, VERIFIER)
        self.assertEqual(pair.code_challenge, CHALLENGE)
        self.assertEqual(pair["code_verifier"], VERIFIER)
        self.assertEqual(pair["code_challenge"], CHALLENGE)

    def test_cli_verify_pkce_flag_form(self):
        code, out, err = run_cli(["verify-pkce", "--verifier", VERIFIER, "--challenge", CHALLENGE, "--json"])
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(json.loads(out)["valid"])
        self.assertNotIn(VERIFIER, out)

    def test_cli_verify_pkce_stdin_preserves_hostile_whitespace(self):
        code, out, err = run_cli(["verify-pkce", "--verifier-stdin", "--challenge", CHALLENGE, "--json"], (VERIFIER + "\n").encode())
        self.assertEqual(code, 1)
        self.assertNotIn(VERIFIER, out + err)

    def test_cli_gen_pkce_has_legacy_and_protocol_key_names(self):
        code, out, _ = run_cli(["gen-pkce", "--json"])
        item = json.loads(out)
        self.assertEqual(item["challenge"], item["code_challenge"])
        self.assertEqual(item["verifier"], item["code_verifier"])

    def test_freeze_deep_rejects_cycles(self):
        value = []
        value.append(value)
        with self.assertRaises(cage.OAuthCageError) as caught:
            freeze_deep(value)
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_RESOURCE_LIMIT")

    def test_memoryview_json_safe_copies_only_bounded_prefix(self):
        view = memoryview(b"x" * 200000)
        self.assertEqual(json_safe(view), (b"x" * 96).hex())

    def test_oversized_memoryview_freeze_fails_closed(self):
        view = memoryview(b"x" * 70000)
        with self.assertRaises(cage.OAuthCageError):
            freeze_deep({"bytes": view})

if __name__ == "__main__":
    unittest.main()
