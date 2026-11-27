from __future__ import annotations

import json
import unittest

import pyoauthcage as cage
from tests.matrixutil import add_matrix_tests

ISSUER = "https://issuer.example"


def doc(**overrides):
    value = {
        "issuer": ISSUER,
        "authorization_endpoint": "https://issuer.example/auth",
        "token_endpoint": "https://issuer.example/token",
        "jwks_uri": "https://issuer.example/jwks",
        "id_token_signing_alg_values_supported": ["RS256"],
        "code_challenge_methods_supported": ["S256"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
    }
    value.update(overrides)
    return value


def endpoint_bad(self, url, expected):
    result = cage.audit_endpoint_url(url)
    self.assertFalse(result.valid, result.to_dict())
    self.assertIn(expected, result.codes(), result.to_dict())


def endpoint_good(self, url):
    result = cage.audit_endpoint_url(url)
    self.assertTrue(result.valid, result.to_dict())


def discovery_bad(self, value, expected):
    result = cage.audit_discovery_metadata(value, expected_issuer=ISSUER)
    self.assertFalse(result.valid, result.to_dict())
    self.assertIn(expected, result.codes(), result.to_dict())


def discovery_bad_policy(self, value, expected, policy):
    result = cage.audit_discovery_metadata(value, expected_issuer=ISSUER, policy=policy)
    self.assertFalse(result.valid, result.to_dict())
    self.assertIn(expected, result.codes(), result.to_dict())


blocked_ips = []
blocked_ips += ["10.%d.%d.%d" % (a, b, c) for a, b, c in ((0, 0, 1), (1, 2, 3), (10, 20, 30), (127, 0, 1), (255, 255, 255))]
blocked_ips += ["172.%d.0.1" % b for b in range(16, 32)]
blocked_ips += ["192.168.%d.%d" % (a, b) for a, b in ((0, 1), (1, 1), (255, 255))]
blocked_ips += ["127.%d.%d.%d" % x for x in ((0, 0, 0), (0, 0, 1), (1, 2, 3), (127, 127, 127), (255, 255, 255))]
blocked_ips += ["169.254.%d.%d" % x for x in ((0, 1), (1, 1), (169, 254), (170, 23), (255, 255))]
blocked_ips += ["100.%d.0.1" % b for b in (64, 65, 96, 127)]
blocked_ips += ["192.0.2.%d" % d for d in (1, 128, 254)]
blocked_ips += ["198.51.100.%d" % d for d in (1, 128, 254)]
blocked_ips += ["203.0.113.%d" % d for d in (1, 128, 254)]
blocked_ips += ["198.%d.0.1" % b for b in (18, 19)]
blocked_ips += ["%d.0.0.1" % a for a in (0, 192, 224, 239, 240, 255)]
ipv4_cases = [("https://" + ip + "/jwks", "PYOAUTHCAGE_ENDPOINT_IP_NOT_PUBLIC") for ip in blocked_ips]


def ipv4int(parts):
    a, b, c, d = parts
    return (a << 24) | (b << 16) | (c << 8) | d


obfuscated_cases = []
for parts in ((127, 0, 0, 1), (169, 254, 169, 254), (10, 0, 0, 1)):
    integer = ipv4int(parts)
    dotted = ".".join(str(x) for x in parts)
    forms = {
        str(integer),
        hex(integer),
        "0x%x.0x%x.0x%x.0x%x" % parts,
        "0%o.0%o.0%o.0%o" % parts,
        "%d.%d" % (parts[0], (parts[1] << 16) | (parts[2] << 8) | parts[3]),
        "%d.%d.%d" % (parts[0], parts[1], (parts[2] << 8) | parts[3]),
        "%04d.%04d.%04d.%04d" % parts,
    }
    for form in sorted(forms):
        obfuscated_cases.append(("https://" + form + "/jwks", "PYOAUTHCAGE_ENDPOINT_IP_OBFUSCATED"))

transition_cases = []
for dotted in ("127.0.0.1", "169.254.169.254", "169.254.170.23", "10.0.0.1", "192.168.1.1", "8.8.8.8"):
    octets = [int(x) for x in dotted.split(".")]
    hi = "%02x%02x" % (octets[0], octets[1])
    lo = "%02x%02x" % (octets[2], octets[3])
    literals = (
        "::ffff:" + dotted,
        "::ffff:0:" + dotted,
        "::" + dotted,
        "64:ff9b::" + dotted,
        "2002:" + hi + ":" + lo + "::",
    )
    for literal in literals:
        transition_cases.append(("https://[" + literal + "]/jwks", "PYOAUTHCAGE_ENDPOINT_TUNNEL_DENIED"))

ipv6_cases = [
    ("https://[::1]/jwks", "PYOAUTHCAGE_ENDPOINT_IP_NOT_PUBLIC"),
    ("https://[::]/jwks", "PYOAUTHCAGE_ENDPOINT_IP_NOT_PUBLIC"),
    ("https://[fc00::1]/jwks", "PYOAUTHCAGE_ENDPOINT_IP_NOT_PUBLIC"),
    ("https://[fd00::1]/jwks", "PYOAUTHCAGE_ENDPOINT_IP_NOT_PUBLIC"),
    ("https://[fe80::1]/jwks", "PYOAUTHCAGE_ENDPOINT_IP_NOT_PUBLIC"),
    ("https://[ff02::1]/jwks", "PYOAUTHCAGE_ENDPOINT_IP_NOT_PUBLIC"),
    ("https://[2001:db8::1]/jwks", "PYOAUTHCAGE_ENDPOINT_IP_NOT_PUBLIC"),
    ("https://[fd00:ec2::23]/jwks", "PYOAUTHCAGE_ENDPOINT_METADATA_DENIED"),
    ("https://[64:ff9b:1::1]/jwks", "PYOAUTHCAGE_ENDPOINT_TUNNEL_DENIED"),
    ("https://[100::]/jwks", "PYOAUTHCAGE_ENDPOINT_IP_NOT_PUBLIC"),
]

hostname_cases = []
for host in (
    "localhost",
    "x.localhost",
    "service.local",
    "x.service.local",
    "internal",
    "service.internal",
    "x.service.internal",
    "singlelabel",
    "localhost.",
    "service.local.",
    "service.internal.",
):
    hostname_cases.append(("https://" + host + "/jwks", "PYOAUTHCAGE_ENDPOINT_INTERNAL_HOST"))

endpoint_shape_cases = [
    ("http://issuer.example/jwks", "PYOAUTHCAGE_ENDPOINT_SCHEME_DENIED"),
    ("issuer.example/jwks", "PYOAUTHCAGE_ENDPOINT_SCHEME_DENIED"),
    ("https:///jwks", "PYOAUTHCAGE_ENDPOINT_HOST_INVALID"),
    ("https://user@issuer.example/jwks", "PYOAUTHCAGE_ENDPOINT_USERINFO"),
    ("https://user:pass@issuer.example/jwks", "PYOAUTHCAGE_ENDPOINT_USERINFO"),
    ("https://issuer.example/jwks#x", "PYOAUTHCAGE_ENDPOINT_FRAGMENT"),
    ("https://issuer.example/jwks?x=1", "PYOAUTHCAGE_ENDPOINT_QUERY_DENIED"),
    ("https://issuer.example:444/jwks", "PYOAUTHCAGE_ENDPOINT_PORT_DENIED"),
    ("https://issuer.example:0/jwks", "PYOAUTHCAGE_ENDPOINT_PORT_DENIED"),
    ("https://issuer.example:65536/jwks", "PYOAUTHCAGE_ENDPOINT_PORT_DENIED"),
    ("https://issuer.example\\evil/jwks", "PYOAUTHCAGE_ENDPOINT_INVALID"),
    ("https://2001:db8::1/jwks", "PYOAUTHCAGE_ENDPOINT_HOST_INVALID"),
    ("https://[2001:db8::1/jwks", "PYOAUTHCAGE_ENDPOINT_HOST_INVALID"),
    ("https://exa_mple.com/jwks", "PYOAUTHCAGE_ENDPOINT_HOST_INVALID"),
    ("https://%65xample.com/jwks", "PYOAUTHCAGE_ENDPOINT_HOST_INVALID"),
    ("https://issuer.example/jwks/%zz", "PYOAUTHCAGE_ENDPOINT_INVALID"),
]

valid_endpoint_cases = [
    "https://example.com/jwks",
    "https://issuer.example",
    "https://issuer.example/",
    "https://issuer.example:443/jwks",
    "https://sub.example.co.uk/a/b",
    "https://8.8.8.8/jwks",
    "https://1.1.1.1/jwks",
    "https://[2606:4700:4700::1111]/jwks",
    "https://[2001:4860:4860::8888]/jwks",
    "https://xn--bcher-kva.example/jwks",
]

metadata_attack_cases = [
    (doc(issuer=None), "PYOAUTHCAGE_DISCOVERY_ISSUER_REQUIRED"),
    (doc(issuer=""), "PYOAUTHCAGE_DISCOVERY_ISSUER_REQUIRED"),
    (doc(issuer="https://other.example"), "PYOAUTHCAGE_DISCOVERY_ISSUER_MISMATCH"),
    (doc(issuer="https://issuer.example/"), "PYOAUTHCAGE_DISCOVERY_ISSUER_MISMATCH"),
    (doc(issuer="http://issuer.example"), "PYOAUTHCAGE_ENDPOINT_INVALID"),
    (doc(issuer="https://issuer.example?x=1"), "PYOAUTHCAGE_DISCOVERY_INVALID_DOCUMENT"),
    (doc(authorization_endpoint=None), "PYOAUTHCAGE_DISCOVERY_ENDPOINT_REQUIRED"),
    (doc(token_endpoint=None), "PYOAUTHCAGE_DISCOVERY_ENDPOINT_REQUIRED"),
    (doc(jwks_uri=None), "PYOAUTHCAGE_DISCOVERY_ENDPOINT_REQUIRED"),
    (doc(authorization_endpoint="http://issuer.example/auth"), "PYOAUTHCAGE_ENDPOINT_SCHEME_DENIED"),
    (doc(token_endpoint="https://127.0.0.1/token"), "PYOAUTHCAGE_ENDPOINT_IP_NOT_PUBLIC"),
    (doc(jwks_uri="https://169.254.169.254/jwks"), "PYOAUTHCAGE_ENDPOINT_METADATA_DENIED"),
    (doc(jwks_uri="https://[fd00:ec2::23]/jwks"), "PYOAUTHCAGE_ENDPOINT_METADATA_DENIED"),
    (doc(userinfo_endpoint="https://10.0.0.1/userinfo"), "PYOAUTHCAGE_ENDPOINT_IP_NOT_PUBLIC"),
    (doc(revocation_endpoint="https://localhost/revoke"), "PYOAUTHCAGE_ENDPOINT_INTERNAL_HOST"),
    (doc(pushed_authorization_request_endpoint="https://service.internal/par"), "PYOAUTHCAGE_ENDPOINT_INTERNAL_HOST"),
]

algorithm_cases = []
for algorithms in (["none"], ["HS256"], ["HS384"], ["HS512"], ["none", "RS256"], ["HS256", "RS256"]):
    algorithm_cases.append((doc(id_token_signing_alg_values_supported=algorithms), "PYOAUTHCAGE_DISCOVERY_INSECURE_ALGORITHM"))
for algorithms in ([], [123], None):
    algorithm_cases.append((doc(id_token_signing_alg_values_supported=algorithms), "PYOAUTHCAGE_DISCOVERY_INSECURE_ALGORITHM"))
for algorithms in (["bad"], ["unknown"]):
    algorithm_cases.append((doc(id_token_signing_alg_values_supported=algorithms), "PYOAUTHCAGE_DISCOVERY_ASYMMETRIC_REQUIRED"))

flow_cases = []
for response_types in (["token"], ["id_token"], ["id_token token"], ["code token"], ["code", "token"]):
    flow_cases.append((doc(response_types_supported=response_types), "PYOAUTHCAGE_DISCOVERY_INSECURE_FLOW"))
flow_cases += [
    (doc(grant_types_supported=["password"]), "PYOAUTHCAGE_DISCOVERY_INSECURE_FLOW"),
    (doc(grant_types_supported=["authorization_code", "password"]), "PYOAUTHCAGE_DISCOVERY_INSECURE_FLOW"),
    (doc(code_challenge_methods_supported=["plain"]), "PYOAUTHCAGE_DISCOVERY_PKCE_MISSING"),
    (doc(code_challenge_methods_supported=["S256", "plain"]), "PYOAUTHCAGE_DISCOVERY_INSECURE_FLOW"),
    (doc(code_challenge_methods_supported=[]), "PYOAUTHCAGE_DISCOVERY_PKCE_MISSING"),
    (doc(code_challenge_methods_supported=None), "PYOAUTHCAGE_DISCOVERY_PKCE_MISSING"),
]

json_bad_cases = [
    ("", "PYOAUTHCAGE_INVALID_INPUT"),
    ("not json", "PYOAUTHCAGE_DISCOVERY_INVALID_JSON"),
    ("[]", "PYOAUTHCAGE_DISCOVERY_INVALID_DOCUMENT"),
    ("null", "PYOAUTHCAGE_DISCOVERY_INVALID_DOCUMENT"),
    ("1", "PYOAUTHCAGE_DISCOVERY_INVALID_DOCUMENT"),
    ('{"issuer":}', "PYOAUTHCAGE_DISCOVERY_INVALID_JSON"),
    ('{"issuer":"x",}', "PYOAUTHCAGE_DISCOVERY_INVALID_JSON"),
    ('{"x":NaN}', "PYOAUTHCAGE_DISCOVERY_INVALID_JSON"),
    ('{"x":Infinity}', "PYOAUTHCAGE_DISCOVERY_INVALID_JSON"),
    ('{"x":1e9999}', "PYOAUTHCAGE_DISCOVERY_INVALID_JSON"),
]

duplicate_json_cases = []
for key in ("issuer", "jwks_uri", "x"):
    duplicate_json_cases.append(('{"%s":1,"%s":2}' % (key, key), "PYOAUTHCAGE_DISCOVERY_DUPLICATE_KEY"))
duplicate_json_cases.append(('{"outer":{"issuer":1,"issuer":2}}', "PYOAUTHCAGE_DISCOVERY_DUPLICATE_KEY"))
duplicate_json_cases.append(('{"outer":[{"x":1,"x":2}]}', "PYOAUTHCAGE_DISCOVERY_DUPLICATE_KEY"))

injection_cases = []
for key in ("__proto__", "constructor", "prototype"):
    injection_cases.append((doc(**{key: {}}), "PYOAUTHCAGE_PROTOTYPE_POLLUTION"))
    nested = doc()
    nested["nested"] = {key: True}
    injection_cases.append((nested, "PYOAUTHCAGE_PROTOTYPE_POLLUTION"))

huge_integer_cases = []
for digits in (4301, 4302, 5000):
    huge_integer_cases.append(('{"x":' + ("9" * digits) + "}", "PYOAUTHCAGE_RESOURCE_LIMIT"))

resource_cases = []
for depth in (11, 12, 20):
    nested = {}
    cur = nested
    for _ in range(depth):
        cur["x"] = {}
        cur = cur["x"]
    hostile = doc()
    hostile["nested"] = nested
    resource_cases.append((hostile, "PYOAUTHCAGE_RESOURCE_LIMIT", cage.STRICT_POLICY))
for count in (257, 300):
    hostile = doc()
    hostile.update(("k" + str(i), i) for i in range(count - 8))
    resource_cases.append((hostile, "PYOAUTHCAGE_RESOURCE_LIMIT", cage.STRICT_POLICY))


class DiscoveryMatrixTests(unittest.TestCase):
    def test_valid_baseline(self):
        result = cage.audit_discovery_metadata(doc(), expected_issuer=ISSUER)
        self.assertTrue(result.valid, result.to_dict())

    def test_valid_binary_types(self):
        raw = json.dumps(doc()).encode()
        for value in (raw, bytearray(raw), memoryview(raw)):
            with self.subTest(type=type(value).__name__):
                self.assertTrue(cage.audit_discovery_metadata(value, expected_issuer=ISSUER).valid)

    def test_expected_issuer_required(self):
        result = cage.audit_discovery_metadata(doc())
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_ISSUER_EXPECTED_REQUIRED", result.codes())

    def test_cyclic_mapping_fails_closed(self):
        hostile = doc()
        hostile["self"] = hostile
        result = cage.audit_discovery_metadata(hostile, expected_issuer=ISSUER)
        self.assertFalse(result.valid)
        self.assertIn("PYOAUTHCAGE_RESOURCE_LIMIT", result.codes())

    def test_max_findings_zero_discovery(self):
        policy = cage.STRICT_POLICY.with_overrides(max_findings=0)
        result = cage.audit_discovery_metadata(doc(jwks_uri="https://127.0.0.1/jwks"), expected_issuer=ISSUER, policy=policy)
        self.assertFalse(result.valid)
        self.assertTrue(result.truncated)


add_matrix_tests(DiscoveryMatrixTests, "ipv4", ipv4_cases, endpoint_bad)
add_matrix_tests(DiscoveryMatrixTests, "obfuscated", obfuscated_cases, endpoint_bad)
add_matrix_tests(DiscoveryMatrixTests, "transition", transition_cases, endpoint_bad)
add_matrix_tests(DiscoveryMatrixTests, "ipv6", ipv6_cases, endpoint_bad)
add_matrix_tests(DiscoveryMatrixTests, "hostname", hostname_cases, endpoint_bad)
add_matrix_tests(DiscoveryMatrixTests, "endpoint_shape", endpoint_shape_cases, endpoint_bad)
add_matrix_tests(DiscoveryMatrixTests, "endpoint_valid", valid_endpoint_cases, endpoint_good)
add_matrix_tests(DiscoveryMatrixTests, "metadata", metadata_attack_cases, discovery_bad)
add_matrix_tests(DiscoveryMatrixTests, "algorithms", algorithm_cases, discovery_bad)
add_matrix_tests(DiscoveryMatrixTests, "flows", flow_cases, discovery_bad)
add_matrix_tests(DiscoveryMatrixTests, "json_bad", json_bad_cases, discovery_bad)
add_matrix_tests(DiscoveryMatrixTests, "json_duplicates", duplicate_json_cases, discovery_bad)
add_matrix_tests(DiscoveryMatrixTests, "injection", injection_cases, discovery_bad)
add_matrix_tests(DiscoveryMatrixTests, "huge_int", huge_integer_cases, discovery_bad)
add_matrix_tests(DiscoveryMatrixTests, "resources", resource_cases, discovery_bad_policy)

if __name__ == "__main__":
    unittest.main()
