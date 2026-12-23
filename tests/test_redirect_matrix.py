from __future__ import annotations

import unittest

import pyoauthcage as cage
from tests.matrixutil import add_matrix_tests

REDIRECT = "https://client.example/callback"


def audit_case(self, uri, expected_code):
    result = cage.audit_redirect_uri(uri, [REDIRECT])
    self.assertFalse(result.valid, uri)
    self.assertIn(expected_code, result.codes(), (uri, result.to_dict()))


def canonical_case(self, candidate, registered, expected):
    result = cage.audit_redirect_uri(candidate, [registered])
    self.assertEqual(result.matched, expected, (candidate, registered, result.to_dict()))
    if expected:
        self.assertTrue(result.valid, result.to_dict())
    else:
        self.assertFalse(result.valid, result.to_dict())
        self.assertIn("PYOAUTHCAGE_REDIRECT_MISMATCH", result.codes())


def valid_case(self, uri, policy=None):
    result = cage.audit_redirect_uri(uri, [uri], policy)
    self.assertTrue(result.valid, result.to_dict())
    self.assertTrue(result.matched)


def invalid_loopback_case(self, uri, policy=None):
    result = cage.audit_redirect_uri(uri, [uri], policy)
    self.assertFalse(result.valid, result.to_dict())


dangerous_cases = [
    ("javascript:alert(1)", "PYOAUTHCAGE_REDIRECT_DANGEROUS_SCHEME"),
    ("JavaScript:alert(1)", "PYOAUTHCAGE_REDIRECT_DANGEROUS_SCHEME"),
    ("data:text/html;base64,AAAA", "PYOAUTHCAGE_REDIRECT_DANGEROUS_SCHEME"),
    ("vbscript:msgbox(1)", "PYOAUTHCAGE_REDIRECT_DANGEROUS_SCHEME"),
    ("file:///etc/passwd", "PYOAUTHCAGE_REDIRECT_DANGEROUS_SCHEME"),
    ("blob:https://client.example/id", "PYOAUTHCAGE_REDIRECT_DANGEROUS_SCHEME"),
    ("/callback", "PYOAUTHCAGE_REDIRECT_NOT_ABSOLUTE"),
    ("//client.example/callback", "PYOAUTHCAGE_REDIRECT_NOT_ABSOLUTE"),
    ("client.example/callback", "PYOAUTHCAGE_REDIRECT_NOT_ABSOLUTE"),
    ("https://client.example/callback#fragment", "PYOAUTHCAGE_REDIRECT_FRAGMENT"),
    ("https://client.example/callback#", "PYOAUTHCAGE_REDIRECT_FRAGMENT"),
    ("https://user@client.example/callback", "PYOAUTHCAGE_REDIRECT_USERINFO"),
    ("https://user:pass@client.example/callback", "PYOAUTHCAGE_REDIRECT_USERINFO"),
    ("https://client.example\\evil.example/callback", "PYOAUTHCAGE_REDIRECT_BACKSLASH"),
    ("https://client.example/callback\\x", "PYOAUTHCAGE_REDIRECT_BACKSLASH"),
    ("https://client.example/callback/%5C", "PYOAUTHCAGE_REDIRECT_BACKSLASH"),
    ("https://client.example/callback/%5c", "PYOAUTHCAGE_REDIRECT_BACKSLASH"),
    ("https://client.example/callback/%255C", "PYOAUTHCAGE_REDIRECT_BACKSLASH"),
    ("https://client.example/callback/../admin", "PYOAUTHCAGE_REDIRECT_PATH_TRAVERSAL"),
    ("https://client.example/callback/./admin", "PYOAUTHCAGE_REDIRECT_PATH_TRAVERSAL"),
    ("https://client.example/callback/%2e%2e/admin", "PYOAUTHCAGE_REDIRECT_PATH_TRAVERSAL"),
    ("https://client.example/callback/%2E%2E/admin", "PYOAUTHCAGE_REDIRECT_PATH_TRAVERSAL"),
    ("https://client.example/callback/%2e./admin", "PYOAUTHCAGE_REDIRECT_PATH_TRAVERSAL"),
    ("https://client.example/callback/.%2e/admin", "PYOAUTHCAGE_REDIRECT_PATH_TRAVERSAL"),
    ("https://client.example/callback/%252e%252e/admin", "PYOAUTHCAGE_REDIRECT_PATH_TRAVERSAL"),
    ("https://client.example//callback", "PYOAUTHCAGE_REDIRECT_DOUBLE_SLASH"),
    ("https://client.example/callback//x", "PYOAUTHCAGE_REDIRECT_DOUBLE_SLASH"),
    ("https://client.example/callback/%2Fadmin", "PYOAUTHCAGE_REDIRECT_PATH_TRAVERSAL"),
    ("https://client.example/call back", "PYOAUTHCAGE_WHITESPACE"),
    ("https://client.example/callback%20x", "PYOAUTHCAGE_WHITESPACE"),
    ("https://client.example/callback?next=a+b", "PYOAUTHCAGE_WHITESPACE"),
    ("https://client.example/callback%0d%0a", "PYOAUTHCAGE_CONTROL_CHARACTER"),
    ("https://client.example/callback\u202e", "PYOAUTHCAGE_BIDI_CONTROL"),
    ("https://client.example/callback/%E2%80%AE", "PYOAUTHCAGE_CONTROL_CHARACTER"),
    ("https://client.example:0/callback", "PYOAUTHCAGE_REDIRECT_PORT_INVALID"),
    ("https://client.example:65536/callback", "PYOAUTHCAGE_REDIRECT_PORT_INVALID"),
    ("https://client.example:abc/callback", "PYOAUTHCAGE_REDIRECT_PORT_INVALID"),
    ("https://2001:4860:4860::8888/callback", "PYOAUTHCAGE_REDIRECT_HOST_INVALID"),
    ("https://[2001:4860:4860::8888/callback", "PYOAUTHCAGE_REDIRECT_HOST_INVALID"),
    ("https:///callback", "PYOAUTHCAGE_REDIRECT_HOST_INVALID"),
    ("https://client.example/callback/%zz", "PYOAUTHCAGE_INVALID_ENCODING"),
    ("https://client.example/callback/%", "PYOAUTHCAGE_INVALID_ENCODING"),
    ("https://client.example/callback/%0", "PYOAUTHCAGE_INVALID_ENCODING"),
]

control_cases = [
    ("https://client.example/callback/%" + format(byte, "02X") + "x", "PYOAUTHCAGE_CONTROL_CHARACTER")
    for byte in list(range(0x00, 0x20)) + [0x7F]
]

traversal_cases = []
for encoding in ("%2e", "%2E", "%252e", "%252E"):
    for pattern in (encoding + encoding, encoding + ".", "." + encoding):
        traversal_cases.append(("https://client.example/" + pattern + "/x", "PYOAUTHCAGE_REDIRECT_PATH_TRAVERSAL"))
for encoding in ("%5c", "%5C", "%255c", "%255C"):
    traversal_cases.append(("https://client.example/a" + encoding + "b", "PYOAUTHCAGE_REDIRECT_BACKSLASH"))

secret_cases = [
    ("https://client.example/callback?" + name + "=secret", "PYOAUTHCAGE_REDIRECT_SECRET_IN_QUERY")
    for name in ("access_token", "id_token", "refresh_token", "client_secret", "code_verifier", "password", "assertion", "token", "code")
]
secret_cases += [
    ("https://client.example/callback?%61ccess_token=secret", "PYOAUTHCAGE_REDIRECT_SECRET_IN_QUERY"),
    ("https://client.example/callback?x=1&access_token=secret", "PYOAUTHCAGE_REDIRECT_SECRET_IN_QUERY"),
    ("https://client.example/callback?ACCESS_TOKEN=secret", "PYOAUTHCAGE_REDIRECT_SECRET_IN_QUERY"),
]

hostile_host_cases = [
    ("https://127.1/callback", "PYOAUTHCAGE_REDIRECT_HOST_INVALID"),
    ("https://2130706433/callback", "PYOAUTHCAGE_REDIRECT_HOST_INVALID"),
    ("https://0x7f000001/callback", "PYOAUTHCAGE_REDIRECT_HOST_INVALID"),
    ("https://0177.0.0.1/callback", "PYOAUTHCAGE_REDIRECT_HOST_INVALID"),
    ("https://127.00.0.1/callback", "PYOAUTHCAGE_REDIRECT_HOST_INVALID"),
    ("https://127.0.0.256/callback", "PYOAUTHCAGE_REDIRECT_HOST_INVALID"),
    ("https://999.1.1.1/callback", "PYOAUTHCAGE_REDIRECT_HOST_INVALID"),
    ("https://exa_mple.com/callback", "PYOAUTHCAGE_REDIRECT_HOST_INVALID"),
    ("https://-example.com/callback", "PYOAUTHCAGE_REDIRECT_HOST_INVALID"),
    ("https://example-.com/callback", "PYOAUTHCAGE_REDIRECT_HOST_INVALID"),
    ("https://example..com/callback", "PYOAUTHCAGE_REDIRECT_HOST_INVALID"),
    ("https://%65xample.com/callback", "PYOAUTHCAGE_REDIRECT_HOST_INVALID"),
]

canonical_cases = [
    ("HTTPS://client.example/callback", REDIRECT, True),
    ("https://CLIENT.EXAMPLE/callback", REDIRECT, True),
    ("https://client.example/%7Eteam", "https://client.example/~team", True),
    ("https://client.example/%7eteam", "https://client.example/~team", True),
    ("https://client.example/a%62c", "https://client.example/abc", True),
    ("https://client.example/callback", "https://client.example:443/callback", False),
    ("https://client.example:443/callback", REDIRECT, False),
    ("https://client.example/callback/", REDIRECT, False),
    ("https://client.example/Callback", REDIRECT, False),
    ("https://client.example/callback?a=1&b=2", "https://client.example/callback?b=2&a=1", False),
    ("https://client.example/callback?", REDIRECT, False),
    ("https://client.example./callback", REDIRECT, False),
    ("https://client.example/callback?a=1&a=1", "https://client.example/callback?a=1&a=1", True),
    ("https://client.example/caf%C3%A9", "https://client.example/caf%c3%a9", True),
    ("https://client.example/café", "https://client.example/caf%C3%A9", True),
]

valid_public_cases = [
    "https://example.com",
    "https://example.com/",
    "https://example.com:8443/cb",
    "https://sub.example.co.uk/a/b?x=1",
    "https://xn--bcher-kva.example/cb",
    "https://8.8.8.8/cb",
    "https://[2606:4700:4700::1111]/cb",
]

native_loopback_valid = [
    "http://127.0.0.1/cb",
    "http://127.0.0.1:1/cb",
    "http://127.0.0.1:80/cb",
    "http://127.0.0.1:443/cb",
    "http://127.0.0.1:8080/cb",
    "http://127.0.0.1:65535/cb",
    "http://[::1]/cb",
    "http://[::1]:8080/cb",
]

native_loopback_invalid = [
    "http://127.0.0.2/cb",
    "http://127.255.255.255/cb",
    "http://localhost/cb",
    "http://example.com/cb",
    "http://10.0.0.8/cb",
    "http://[::2]/cb",
]


class RedirectMatrixTests(unittest.TestCase):
    def test_registered_allowlist_required(self):
        result = cage.audit_redirect_uri(REDIRECT, [])
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_REDIRECT_ALLOWLIST_REQUIRED", result.codes())

    def test_registered_hostile_uri_fails_closed(self):
        result = cage.audit_redirect_uri(REDIRECT, [REDIRECT, "javascript:alert(1)"])
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_REDIRECT_DANGEROUS_SCHEME", result.codes())

    def test_custom_scheme_warning_when_explicitly_allowed(self):
        policy = cage.STRICT_POLICY.with_overrides(allow_custom_schemes=True, allowed_custom_schemes=("com.example.app",))
        uri = "com.example.app:/callback"
        result = cage.audit_redirect_uri(uri, [uri], policy)
        self.assertTrue(result.valid, result.to_dict())
        self.assertIn("PYOAUTHCAGE_REDIRECT_CUSTOM_SCHEME", result.codes())
        self.assertEqual(result.highest_severity, "medium")

    def test_custom_scheme_not_reverse_domain_rejected(self):
        policy = cage.STRICT_POLICY.with_overrides(allow_custom_schemes=True, allowed_custom_schemes=("myapp",))
        result = cage.audit_redirect_uri("myapp:/callback", ["myapp:/callback"], policy)
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_REDIRECT_CUSTOM_SCHEME", result.codes())

    def test_localhost_explicitly_enabled(self):
        policy = cage.NATIVE_POLICY.with_overrides(allow_localhost_http=True)
        uri = "http://localhost:8080/cb"
        result = cage.audit_redirect_uri(uri, [uri], policy)
        self.assertTrue(result.valid, result.to_dict())

    def test_loopback_ip_redirect_allows_any_request_port(self):
        for registered, candidate in (
            ("http://127.0.0.1/callback", "http://127.0.0.1:51004/callback"),
            ("http://127.0.0.1:8080/callback", "http://127.0.0.1:51004/callback"),
            ("http://[::1]/callback", "http://[::1]:51004/callback"),
            ("http://127.0.0.1:8080/callback?x=1", "http://127.0.0.1/callback?x=1"),
        ):
            with self.subTest(candidate=candidate):
                result = cage.audit_redirect_uri(candidate, [registered], cage.NATIVE_POLICY)
                self.assertTrue(result.valid, result.to_dict())
                self.assertEqual(result.uri, candidate)

    def test_loopback_port_freedom_keeps_host_path_and_policy_exact(self):
        cases = (
            ("http://127.0.0.1/callback", "http://127.0.0.1:51004/other", cage.NATIVE_POLICY),
            ("http://127.0.0.1/callback", "http://[::1]:51004/callback", cage.NATIVE_POLICY),
            ("http://[::1]/callback", "http://127.0.0.1:51004/callback", cage.NATIVE_POLICY),
            ("http://127.0.0.1/callback", "http://127.0.0.1:51004/callback?x=1", cage.NATIVE_POLICY),
            ("https://client.example/callback", "https://client.example:8443/callback", cage.NATIVE_POLICY),
            ("http://127.0.0.1/callback", "http://127.0.0.1:51004/callback", cage.STRICT_POLICY),
        )
        localhost_policy = cage.NATIVE_POLICY.with_overrides(allow_localhost_http=True)
        cases += (("http://localhost/callback", "http://localhost:51004/callback", localhost_policy),)
        for registered, candidate, policy in cases:
            with self.subTest(candidate=candidate, policy=policy.name):
                result = cage.audit_redirect_uri(candidate, [registered], policy)
                self.assertFalse(result.valid)
                self.assertIsNone(result.uri)

    def test_redirect_port_must_be_ascii_digits(self):
        for port in ("\uff18\uff10", "\u0665", "\u00b9"):
            with self.subTest(port=port):
                candidate = "http://127.0.0.1:" + port + "/callback"
                result = cage.audit_redirect_uri(candidate, ["http://127.0.0.1/callback"], cage.NATIVE_POLICY)
                self.assertFalse(result.valid)
                self.assertIn("PYOAUTHCAGE_REDIRECT_PORT_INVALID", result.codes())


add_matrix_tests(RedirectMatrixTests, "dangerous", dangerous_cases, audit_case)
add_matrix_tests(RedirectMatrixTests, "control", control_cases, audit_case)
add_matrix_tests(RedirectMatrixTests, "traversal", traversal_cases, audit_case)
add_matrix_tests(RedirectMatrixTests, "secret", secret_cases, audit_case)
add_matrix_tests(RedirectMatrixTests, "host", hostile_host_cases, audit_case)
add_matrix_tests(RedirectMatrixTests, "canonical", canonical_cases, canonical_case)
add_matrix_tests(RedirectMatrixTests, "valid_public", valid_public_cases, valid_case)
add_matrix_tests(RedirectMatrixTests, "native_valid", native_loopback_valid, lambda self, uri: valid_case(self, uri, cage.NATIVE_POLICY))
add_matrix_tests(RedirectMatrixTests, "native_invalid", native_loopback_invalid, lambda self, uri: invalid_loopback_case(self, uri, cage.NATIVE_POLICY))

if __name__ == "__main__":
    unittest.main()
