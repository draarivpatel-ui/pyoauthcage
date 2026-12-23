"""Token request bodies, omitted values, numeric hosts and unaudited endpoints."""

import unittest
from urllib.parse import urlencode

from pyoauthcage import (
    NATIVE_POLICY,
    STRICT_POLICY,
    audit_auth_request,
    audit_callback,
    audit_discovery_metadata,
    audit_endpoint_url,
    audit_redirect_uri,
    audit_token_request,
    create_pkce_pair,
    generate_state,
)

REDIRECT = "https://client.example/callback"
PAIR = create_pkce_pair()
STATE = generate_state()
ISSUER = "https://issuer.example"


def codes(result):
    return {finding.code for finding in result.findings}


def token_body(**changes):
    values = {
        "grant_type": "authorization_code",
        "code": "abcdefghijklmnopqr",
        "redirect_uri": REDIRECT,
        "client_id": "c1",
        "code_verifier": PAIR.verifier,
    }
    values.update(changes)
    return urlencode({key: value for key, value in values.items() if value is not None})


def audit_token(body, **options):
    options.setdefault("expected_code_challenge", PAIR.challenge)
    return audit_token_request(body, registered_redirect_uris=[REDIRECT], **options)


def auth_url(**changes):
    values = {
        "response_type": "code",
        "client_id": "c1",
        "redirect_uri": REDIRECT,
        "scope": "openid",
        "state": STATE,
        "code_challenge": PAIR.challenge,
        "code_challenge_method": "S256",
    }
    values.update(changes)
    return ISSUER + "/authorize?" + urlencode(values)


def audit_auth(url, **options):
    return audit_auth_request(url, registered_redirect_uris=[REDIRECT], **options)


def discovery(**extra):
    document = {
        "issuer": ISSUER,
        "authorization_endpoint": ISSUER + "/a",
        "token_endpoint": ISSUER + "/t",
        "jwks_uri": ISSUER + "/j",
        "id_token_signing_alg_values_supported": ["RS256"],
        "code_challenge_methods_supported": ["S256"],
    }
    document.update(extra)
    return audit_discovery_metadata(document, ISSUER)


class TokenBodyTests(unittest.TestCase):
    def test_plain_body_passes(self):
        self.assertTrue(audit_token(token_body()).valid)

    def test_text_around_url_characters_is_audited(self):
        body = token_body()
        for hostile in (
            "grant_type=password&username=a&password=b&x=?" + body,
            body + "#x=1&grant_type=password&username=a&password=b",
            "http://other.example/token?" + body,
        ):
            with self.subTest(body=hostile[:40]):
                self.assertFalse(audit_token(hostile).valid)

    def test_question_mark_and_hash_are_data(self):
        body = token_body(redirect_uri=None) + "&redirect_uri=" + REDIRECT
        self.assertTrue(audit_token(body + "&note=a?b#c").valid)


class OmittedValueTests(unittest.TestCase):
    def test_empty_redirect_uri_is_missing(self):
        self.assertIn("PYOAUTHCAGE_REDIRECT_INVALID", codes(audit_auth(auth_url(redirect_uri=""))))
        self.assertIn("PYOAUTHCAGE_REDIRECT_INVALID", codes(audit_token(token_body(redirect_uri=""))))

    def test_expected_values_are_enforced_when_the_policy_makes_them_optional(self):
        policy = STRICT_POLICY.with_overrides(require_pkce=False, require_state=False)
        self.assertIn("PYOAUTHCAGE_PKCE_REQUIRED", codes(audit_token(token_body(code_verifier=None), policy=policy)))
        self.assertTrue(
            audit_token(token_body(code_verifier=None), policy=policy, expected_code_challenge=None).valid
        )
        callback = REDIRECT + "?" + urlencode({"code": "abcdefghijklmnop", "iss": ISSUER})
        result = audit_callback(callback, policy=policy, expected_state=STATE, expected_issuer=ISSUER)
        self.assertIn("PYOAUTHCAGE_STATE_REQUIRED", codes(result))
        self.assertTrue(audit_callback(callback, policy=policy, expected_issuer=ISSUER).valid)

    def test_requested_scope_list(self):
        for requested in (["openid"], ("openid",), {"openid"}, "openid"):
            with self.subTest(requested=requested):
                self.assertTrue(audit_auth(auth_url(), requested_scope=requested).valid)
                wide = audit_auth(auth_url(scope="openid admin"), requested_scope=requested)
                self.assertIn("PYOAUTHCAGE_SCOPE_ESCALATION", codes(wide))
        self.assertFalse(audit_auth(auth_url(), requested_scope=7).valid)

    def test_denied_and_allowed_scope_options(self):
        for denied in ("admin", "root admin", ["root", "admin"]):
            with self.subTest(denied=denied):
                self.assertIn("PYOAUTHCAGE_SCOPE_DENIED", codes(audit_auth(auth_url(scope="openid admin"), denied_scopes=denied)))
                self.assertTrue(audit_auth(auth_url(), denied_scopes=denied).valid)
        self.assertFalse(audit_auth(auth_url(), denied_scopes=7).valid)
        self.assertFalse(audit_auth(auth_url(), denied_scopes=b"admin").valid)
        self.assertFalse(audit_auth(auth_url(), allowed_scopes=7).valid)

    def test_jwt_fragment_response_mode(self):
        self.assertFalse(audit_auth(auth_url(response_mode="fragment.jwt")).valid)
        self.assertTrue(audit_auth(auth_url(response_mode="query.jwt")).valid)


class NumericHostTests(unittest.TestCase):
    def test_bare_hex_prefix_and_numeric_last_label(self):
        for host in ("127.0.0x.1", "0x7f.0x.0x.1", "0x.0x.0x.0x", "0x", "a.0x7f", "a.0x7f.", "abc.1.", "a.b.c.d.1", "127.0.0.1.example.com", "127.0.0.1.example.com."):
            with self.subTest(host=host):
                self.assertFalse(audit_endpoint_url("https://" + host + "/x").valid)

    def test_names_with_a_numeric_label_pass(self):
        for host in ("1.auth.example.com", "1.eu.auth.example.com", "login.0.eu.example.com", "0x.example.com", "1.eu.auth.example.com."):
            with self.subTest(host=host):
                self.assertTrue(audit_endpoint_url("https://" + host + "/x").valid)


class DiscoveryTests(unittest.TestCase):
    KEYS = (
        "registration_endpoint",
        "device_authorization_endpoint",
        "backchannel_authentication_endpoint",
        "check_session_iframe",
        "federation_registration_endpoint",
        "signed_jwks_uri",
        "status_list_aggregation_endpoint",
    )

    def test_every_endpoint_is_audited(self):
        for key in self.KEYS:
            with self.subTest(key=key):
                self.assertFalse(discovery(**{key: "http://169.254.169.254/latest"}).valid)
                self.assertTrue(discovery(**{key: ISSUER + "/e"}).valid)

    def test_mtls_aliases(self):
        self.assertFalse(discovery(mtls_endpoint_aliases={"token_endpoint": "http://169.254.169.254/"}).valid)
        self.assertFalse(discovery(mtls_endpoint_aliases={"token_endpoint": 1}).valid)
        self.assertFalse(discovery(mtls_endpoint_aliases="x").valid)
        self.assertTrue(discovery(mtls_endpoint_aliases={"token_endpoint": None}).valid)
        self.assertTrue(discovery(mtls_endpoint_aliases={"token_endpoint": "https://mtls.issuer.example/t"}).valid)

    def test_implicit_grant(self):
        self.assertFalse(discovery(grant_types_supported=["authorization_code", "implicit"]).valid)
        self.assertTrue(discovery(grant_types_supported=["authorization_code"]).valid)


class DerivedPolicyTests(unittest.TestCase):
    def test_an_option_keeps_the_rest_of_the_policy(self):
        policy = NATIVE_POLICY.with_overrides(allow_loopback_http=False)
        uri = "http://127.0.0.1/cb"
        self.assertFalse(audit_redirect_uri(uri, [uri], policy, max_uri_length=2048).valid)

    def test_a_named_policy_takes_options(self):
        policy = STRICT_POLICY.with_overrides(name="acme")
        self.assertTrue(audit_redirect_uri(REDIRECT, [REDIRECT], policy, max_uri_length=2048).valid)



class UrlInsteadOfBodyTests(unittest.TestCase):
    def test_url_or_leading_mark_is_refused_and_a_body_is_not(self):
        body = "client_id=abc&grant_type=refresh_token&refresh_token=abcdefghijklmnopqrst"
        self.assertTrue(audit_token_request(body).valid)
        for prefix in ("?", "#", "/token?", "https://as.example/token?", "https://as.example/token?x=1&"):
            self.assertFalse(audit_token_request(prefix + body).valid, prefix)


if __name__ == "__main__":
    unittest.main()
