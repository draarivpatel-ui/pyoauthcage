"""Values the caller passes that must count, and requests that real servers and apps send."""

import contextlib
import io
import unittest
from urllib.parse import urlencode

from pyoauthcage import (
    CONFIDENTIAL_POLICY,
    NATIVE_POLICY,
    STRICT_POLICY,
    audit_auth_request,
    audit_callback,
    audit_endpoint_url,
    audit_token_request,
    create_pkce_pair,
    generate_state,
)
from pyoauthcage.cli import main

PAIR = create_pkce_pair()
STATE = generate_state()
ISSUER = "https://issuer.example"
CODE = "abcdefghijklmnopqr"
OPEN = STRICT_POLICY.with_overrides(require_state=False, require_pkce=False, require_issuer_in_callback=False)
QUERY = urlencode({"code": CODE, "state": STATE, "iss": ISSUER})


def codes(result):
    return {finding.code for finding in result.findings}


def callback(text, **options):
    return audit_callback(text, expected_state=STATE, expected_issuer=ISSUER, **options)


class ExpectedValueTests(unittest.TestCase):
    def test_expected_values_of_another_type_or_empty_never_pass(self):
        for wrong in (STATE.encode(), 5, "", [STATE], False):
            with self.subTest(value=wrong):
                self.assertFalse(audit_callback("?" + QUERY, OPEN, expected_state=wrong).valid)
                self.assertFalse(audit_callback("?" + QUERY, OPEN, expected_issuer=wrong).valid)
                self.assertFalse(audit_callback("?code=" + CODE, OPEN, expected_state=wrong).valid)
                self.assertFalse(audit_callback("?code=" + CODE, OPEN, expected_issuer=wrong).valid)
                for verifier in (PAIR.verifier, None):
                    body = {
                        "grant_type": "authorization_code",
                        "code": CODE,
                        "redirect_uri": "https://client.example/cb",
                        "client_id": "c1",
                    }
                    if verifier:
                        body["code_verifier"] = verifier
                    options = {"registered_redirect_uris": ["https://client.example/cb"]}
                    self.assertTrue(audit_token_request(body, OPEN, **options).valid)
                    self.assertFalse(audit_token_request(body, OPEN, expected_code_challenge=wrong, **options).valid)
        self.assertTrue(audit_callback("?" + QUERY, OPEN).valid)

    def test_empty_scope_allowlist_allows_nothing(self):
        text = "?" + QUERY + "&scope=openid"
        self.assertTrue(callback(text).valid)
        for empty in ([], (), ""):
            with self.subTest(allowed=empty):
                self.assertIn("PYOAUTHCAGE_SCOPE_DENIED", codes(callback(text, allowed_scopes=empty)))


class PushedRequestTests(unittest.TestCase):
    PUSHED = {"client_id": "c1", "request_uri": "urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22c"}

    def test_request_with_only_client_id_and_request_uri(self):
        # The example of RFC 9126 section 4.
        self.assertEqual(codes(audit_auth_request(self.PUSHED, CONFIDENTIAL_POLICY)), set())

    def test_other_requests_stay_refused(self):
        self.assertFalse(audit_auth_request(self.PUSHED, STRICT_POLICY).valid)
        for change in ({"request_uri": "https://evil.example/r"}, {"response_type": "token"}, {"state": "x"}):
            with self.subTest(change=change):
                self.assertFalse(audit_auth_request(dict(self.PUSHED, **change), CONFIDENTIAL_POLICY).valid)


class CallbackTextTests(unittest.TestCase):
    def test_bare_query_and_path_forms(self):
        for text in (QUERY + "&x=a?b", "?" + QUERY + "&x=a?b", "/cb?" + QUERY, "cb?" + QUERY, "/cb?" + QUERY + "&x=/a?b=c"):
            with self.subTest(text=text):
                self.assertEqual(codes(callback(text)), set())

    def test_question_mark_in_a_value_hides_nothing(self):
        self.assertIn("PYOAUTHCAGE_DUPLICATE_PARAMETER", codes(callback(QUERY + "&x=?y=1&code=" + CODE)))
        self.assertIn("PYOAUTHCAGE_TOKEN_IN_FRAGMENT", codes(callback("?" + QUERY + "#access_token=x")))

    def test_path_form_does_not_match_a_registered_uri(self):
        result = callback("/cb?" + QUERY, registered_redirect_uris=["https://client.example/cb"])
        self.assertFalse(result.valid)
        self.assertFalse(callback("//evil.example/cb?" + QUERY).valid)

    def test_harmless_referer(self):
        for query in ("q=a%00b", "q=100%", "a=1&a=2", "&q=1", "q=%ff", "constructor=1"):
            with self.subTest(query=query):
                self.assertEqual(codes(callback("?" + QUERY, referer="https://client.example/?" + query)), set())

    def test_referer_with_a_secret(self):
        for query in ("%zz&code=x", "a=100%&%2561ccess_token=x", "a=1&a=2&id_token=x"):
            with self.subTest(query=query):
                found = codes(callback("?" + QUERY, referer="https://client.example/?" + query))
                self.assertIn("PYOAUTHCAGE_SECRET_IN_REFERER", found)


class RangeTests(unittest.TestCase):
    def test_special_purpose_addresses(self):
        for host in ("168.63.129.16", "192.88.99.1", "192.31.196.1", "192.52.193.1", "192.175.48.1", "[3fff::1]", "[3fff:fff::1]", "[2620:4f:8000::1]"):
            with self.subTest(host=host):
                self.assertFalse(audit_endpoint_url("https://" + host + "/token").valid)
        for host in ("168.63.129.17", "192.88.100.1", "[3ffe::1]", "[2620:4f:8001::1]", "[2606:4700::1]"):
            with self.subTest(host=host):
                self.assertTrue(audit_endpoint_url("https://" + host + "/token").valid)


class CommandLineTests(unittest.TestCase):
    def test_repeated_single_value_option_is_an_error(self):
        args = ["audit-callback", "?" + QUERY, "--expected-issuer", ISSUER, "--expected-state", "x" * 40]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as caught:
                main(args + ["--state", STATE])
            self.assertEqual(caught.exception.code, 2)
            self.assertEqual(main(["audit-auth-url", "?x=1", "--allowed-scope", "a", "--allowed-scope", "b"]), 1)


class UrlOrQueryTests(unittest.TestCase):
    REGISTERED = ["https://client.example/callback"]

    def test_ampersand_before_the_query_does_not_hide_the_address(self):
        for text in (
            "https://evil.example/&x=1?y&",
            "http://evil.example/&",
            "https://evil.example/cb;a&b?z&",
            "https://evil.example&",
            "javascript:alert(1)//&",
            " javascript:alert(1)//&",
            "//evil.example/&",
            "/\\evil.example/&",
            "\\\\evil.example&",
            "/cb&",
            "evil.example/&x?",
        ):
            # Without a registered address only the shape of a URL with a query can be checked.
            for options in ({"registered_redirect_uris": self.REGISTERED},) + (() if "?" in text else ({},)):
                with self.subTest(text=text, options=options):
                    self.assertFalse(callback(text + QUERY, **options).valid)

    def test_registered_uri_with_an_ampersand_in_the_path(self):
        uri = "https://app.example/t&c/callback"
        self.assertEqual(codes(callback(uri + "?" + QUERY, registered_redirect_uris=[uri])), set())
        self.assertFalse(callback(uri + "x?" + QUERY, registered_redirect_uris=[uri]).valid)

    def test_authorization_endpoint_with_an_ampersand_is_checked(self):
        query = urlencode({
            "response_type": "code",
            "client_id": "abc",
            "redirect_uri": self.REGISTERED[0],
            "state": STATE,
            "code_challenge": PAIR.challenge,
            "code_challenge_method": "S256",
        })
        for base, valid in (("https://as.example/a&b", True), ("http://as.example/a&b", False)):
            for extra in ("?", "?x=1&"):
                with self.subTest(base=base, extra=extra):
                    result = audit_auth_request(base + extra + query, registered_redirect_uris=self.REGISTERED)
                    self.assertEqual(result.valid, valid)

    def test_referer_with_an_ampersand_in_the_path(self):
        for name in ("code", "access_token", "refresh_token", "client_secret"):
            for base in ("https://a.example/t&c?", "https://a.example/&?", "/t&c?", "t&c?"):
                with self.subTest(name=name, base=base):
                    found = codes(callback("?" + QUERY, referer=base + name + "=SECRETSECRET"))
                    self.assertIn("PYOAUTHCAGE_SECRET_IN_REFERER", found)


if __name__ == "__main__":
    unittest.main()
