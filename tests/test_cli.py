from __future__ import annotations

import contextlib
import io
import json
import unittest

import pyoauthcage as cage
from pyoauthcage import cli

REDIRECT = "https://client.example/callback"
STATE = "x7K9v2mQp4Rs8Tz1Lw6Ny3Hb5Ca0Df2Gj9Mk4Pq8Rs"
VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


class Input:
    def __init__(self, data=b""):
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


def payload(output):
    return json.loads(output)


def discovery_doc():
    return json.dumps({
        "issuer": "https://issuer.example",
        "authorization_endpoint": "https://issuer.example/auth",
        "token_endpoint": "https://issuer.example/token",
        "jwks_uri": "https://issuer.example/jwks",
        "id_token_signing_alg_values_supported": ["RS256"],
        "code_challenge_methods_supported": ["S256"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
    }).encode()


def callback_url():
    return REDIRECT + "?code=abcdef0123456789&state=" + STATE + "&iss=https%3A%2F%2Fissuer.example"


class CliTests(unittest.TestCase):
    def test_audit_redirect_success_json(self):
        code, out, err = run_cli(["audit-redirect", REDIRECT, "--registered", REDIRECT, "--json"])
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(payload(out)["valid"])

    def test_audit_redirect_success_positional(self):
        code, out, err = run_cli(["audit-redirect", REDIRECT, REDIRECT])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("valid", out)

    def test_audit_redirect_multiple_registered(self):
        code, out, _ = run_cli(["audit-redirect", REDIRECT, "https://client.example/other", REDIRECT])
        self.assertEqual(code, 0)

    def test_audit_redirect_invalid_exit(self):
        code, out, _ = run_cli(["audit-redirect", "javascript:alert(1)", "--registered", REDIRECT, "--json"])
        self.assertEqual(code, 1)
        self.assertFalse(payload(out)["valid"])

    def test_audit_redirect_missing_registered_exit1(self):
        code, out, _ = run_cli(["audit-redirect", REDIRECT, "--json"])
        self.assertEqual(code, 1)
        self.assertIn("ALLOWLIST", out)

    def test_audit_redirect_long_uri_fail_closed(self):
        long_uri = REDIRECT + "/" + ("a" * (cage.STRICT_POLICY.max_uri_length + 10))
        code, out, _ = run_cli(["audit-redirect", long_uri, long_uri, "--json"])
        self.assertEqual(code, 1)
        self.assertIn("PYOAUTHCAGE_INPUT_TOO_LONG", out)

    def test_audit_auth_url_success(self):
        url = "https://issuer.example/auth?response_type=code&client_id=client&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&state=" + STATE + "&code_challenge=" + CHALLENGE + "&code_challenge_method=S256"
        code, out, _ = run_cli(["audit-auth-url", url, "--registered", REDIRECT, "--json"])
        self.assertEqual(code, 0)
        self.assertTrue(payload(out)["valid"])

    def test_audit_auth_url_invalid(self):
        code, out, _ = run_cli(["audit-auth-url", "https://issuer.example/auth?response_type=token&client_id=client", "--json"])
        self.assertEqual(code, 1)

    def test_audit_callback_success(self):
        args = ["audit-callback", callback_url(), "--expected-state", STATE, "--expected-issuer", "https://issuer.example", "--json"]
        code, out, _ = run_cli(args)
        self.assertEqual(code, 0)

    def test_audit_callback_invalid(self):
        args = ["audit-callback", REDIRECT + "?code=a&code=b", "--expected-state", STATE, "--expected-issuer", "https://issuer.example", "--json"]
        code, out, _ = run_cli(args)
        self.assertEqual(code, 1)

    def test_audit_callback_referer_secret(self):
        args = ["audit-callback", callback_url(), "--expected-state", STATE, "--expected-issuer", "https://issuer.example", "--referer", "https://x/?access_token=secret", "--json"]
        code, out, _ = run_cli(args)
        self.assertEqual(code, 1)
        self.assertNotIn("secret", out)

    def test_audit_discovery_success(self):
        args = ["audit-discovery", "-", "--expected-issuer", "https://issuer.example", "--json"]
        code, out, _ = run_cli(args, discovery_doc())
        self.assertEqual(code, 0)
        self.assertTrue(payload(out)["valid"])

    def test_audit_discovery_invalid_json(self):
        args = ["audit-discovery", "-", "--expected-issuer", "https://issuer.example", "--json"]
        code, out, _ = run_cli(args, b"not json")
        self.assertEqual(code, 1)
        self.assertIn("PYOAUTHCAGE_DISCOVERY_INVALID_JSON", out)

    def test_audit_discovery_missing_issuer(self):
        code, out, _ = run_cli(["audit-discovery", "-", "--json"], b"{}")
        self.assertEqual(code, 1)
        self.assertIn("ISSUER", out)

    def test_audit_discovery_bounded_stdin(self):
        args = ["audit-discovery", "-", "--expected-issuer", "https://issuer.example", "--json"]
        code, out, err = run_cli(args, b"x" * (cage.STRICT_POLICY.max_discovery_bytes + 2))
        self.assertEqual(code, 2)
        self.assertIn("PYOAUTHCAGE_INPUT_TOO_LONG", err)

    def test_audit_discovery_whitespace_not_stripped(self):
        args = ["audit-discovery", "-", "--expected-issuer", "https://issuer.example", "--json"]
        code, out, _ = run_cli(args, b" \r\n\t")
        self.assertEqual(code, 1)

    def test_verify_pkce_positional_challenge_with_verifier_stdin(self):
        code, out, _ = run_cli(["verify-pkce", "--verifier-stdin", CHALLENGE, "--json"], (VERIFIER + "\n").encode())
        self.assertEqual(code, 0, out)
        self.assertTrue(payload(out)["valid"])

    def test_verify_pkce_success_json(self):
        code, out, _ = run_cli(["verify-pkce", VERIFIER, CHALLENGE, "--json"])
        self.assertEqual(code, 0)
        self.assertTrue(payload(out)["valid"])
        self.assertNotIn(VERIFIER, out)

    def test_verify_pkce_success_human(self):
        code, out, _ = run_cli(["verify-pkce", VERIFIER, CHALLENGE])
        self.assertEqual(code, 0)
        self.assertIn("valid", out)
        self.assertNotIn(VERIFIER, out)

    def test_verify_pkce_invalid(self):
        bad = CHALLENGE[:-1] + ("A" if CHALLENGE[-1] != "A" else "B")
        code, out, err = run_cli(["verify-pkce", VERIFIER, bad, "--json"])
        self.assertEqual(code, 1)
        self.assertNotIn(VERIFIER, out + err)

    def test_verify_pkce_plain_rejected(self):
        code, out, err = run_cli(["verify-pkce", VERIFIER, VERIFIER, "--method", "plain", "--json"])
        self.assertEqual(code, 1)
        self.assertIn("PLAIN", out)

    def test_gen_pkce_json(self):
        code, out, _ = run_cli(["gen-pkce", "--json"])
        self.assertEqual(code, 0)
        item = payload(out)
        self.assertTrue(cage.verify_pkce(item["verifier"], item["challenge"]))

    def test_gen_pkce_human(self):
        code, out, _ = run_cli(["gen-pkce"])
        self.assertEqual(code, 0)
        self.assertIn("code_verifier=", out)
        self.assertIn("code_challenge=", out)

    def test_gen_pkce_randomized(self):
        first = payload(run_cli(["gen-pkce", "--json"])[1])
        second = payload(run_cli(["gen-pkce", "--json"])[1])
        self.assertNotEqual(first["verifier"], second["verifier"])

    def test_each_policy_redirect(self):
        for policy in ("strict", "spa", "confidential", "native"):
            with self.subTest(policy=policy):
                self.assertEqual(run_cli(["audit-redirect", REDIRECT, REDIRECT, "--policy", policy, "--json"])[0], 0)

    def test_each_policy_auth(self):
        for policy in ("strict", "spa", "confidential", "native"):
            with self.subTest(policy=policy):
                self.assertEqual(run_cli(["gen-pkce", "--policy", policy, "--json"])[0], 0)

    def test_invalid_policy_parser_error(self):
        with self.assertRaises(SystemExit) as caught:
            cli.main(["audit-redirect", REDIRECT, REDIRECT, "--policy", "bad"])
        self.assertEqual(caught.exception.code, 2)

    def test_terminal_neutralization_contract(self):
        hostile = "\x1b[31m\x00\x80\ufeff\u2028\u2029x\u200e"
        cleaned = cage.neutralize_terminal_text(hostile)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertNotIn("\x80", cleaned)
        self.assertNotIn("\ufeff", cleaned)
        self.assertNotIn("\u2028", cleaned)
        self.assertNotIn("\u2029", cleaned)
        self.assertNotIn("\u200e", cleaned)
        self.assertIn("x", cleaned)

    def test_result_json_output_is_neutralized(self):
        url = REDIRECT + "?x=%1b%5b31m"
        code, out, _ = run_cli(["audit-redirect", url, REDIRECT, "--json"])
        self.assertEqual(code, 1)
        self.assertNotIn("\x1b", out)

    def test_main_module_exists(self):
        import pyoauthcage.__main__ as module
        self.assertTrue(callable(module.main))

if __name__ == "__main__":
    unittest.main()
