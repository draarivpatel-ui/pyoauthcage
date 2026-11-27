from __future__ import annotations

import unittest

import pyoauthcage as cage
from tests.matrixutil import add_matrix_tests

RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
STATE = "x7K9v2mQp4Rs8Tz1Lw6Ny3Hb5Ca0Df2Gj9Mk4Pq8Rs"


def verifier_bad(self, verifier):
    with self.assertRaises(cage.OAuthCageError) as caught:
        cage.verify_pkce(verifier, RFC_CHALLENGE)
    self.assertEqual(caught.exception.code, "PYOAUTHCAGE_PKCE_INVALID_VERIFIER")


def challenge_bad(self, challenge):
    with self.assertRaises(cage.OAuthCageError) as caught:
        cage.verify_pkce(RFC_VERIFIER, challenge)
    self.assertEqual(caught.exception.code, "PYOAUTHCAGE_PKCE_INVALID_CHALLENGE")


def token_bad(self, value, expected):
    with self.assertRaises(cage.OAuthCageError) as caught:
        cage.validate_state_shape(value)
    self.assertEqual(caught.exception.code, expected)


def nonce_bad(self, value, expected):
    with self.assertRaises(cage.OAuthCageError) as caught:
        cage.validate_nonce_shape(value)
    self.assertEqual(caught.exception.code, expected)


def token_good(self, value):
    self.assertTrue(cage.validate_state_shape(value))
    self.assertTrue(cage.verify_state(value, value))


verifier_cases = []
for length in (0, 1, 10, 42, 129, 130, 256):
    verifier_cases.append("a" * length)
for char in ("=", "+", "/", " ", "\t", "\n", "\r", "\x00", "\x7f", "é", "\u202e"):
    verifier_cases.append("a" * 42 + char)
for index in (0, 21, 42):
    value = list("a" * 43)
    value[index] = "="
    verifier_cases.append("".join(value))
verifier_cases += [None, 123, b"a" * 43, bytearray(b"a" * 43)]

challenge_cases = []
for length in (0, 1, 42, 44, 45, 100, 513):
    challenge_cases.append("A" * length)
for char in ("=", "+", "/", " ", "\t", "\n", "\x00", "é", "\u202e"):
    challenge_cases.append("A" * 42 + char)
challenge_cases += [None, 123, b"A" * 43]

state_cases = []
for length in range(0, 22):
    expected = "PYOAUTHCAGE_STATE_INVALID" if length == 0 else "PYOAUTHCAGE_STATE_TOO_SHORT"
    state_cases.append(("a" * length, expected))
for value, expected in (
    ("a" * 43, "PYOAUTHCAGE_STATE_PREDICTABLE"),
    ("ab" * 22, "PYOAUTHCAGE_STATE_PREDICTABLE"),
    ("abcdefghijklmnopqrstuv", "PYOAUTHCAGE_STATE_PREDICTABLE"),
    ("1234567890123456789012", "PYOAUTHCAGE_STATE_PREDICTABLE"),
    ("0000000000000000000000", "PYOAUTHCAGE_STATE_PREDICTABLE"),
    ("x" * 22 + " ", "PYOAUTHCAGE_STATE_INVALID"),
    ("x" * 22 + "\t", "PYOAUTHCAGE_STATE_INVALID"),
    ("x" * 22 + "=", "PYOAUTHCAGE_STATE_INVALID"),
    ("x" * 22 + "+", "PYOAUTHCAGE_STATE_INVALID"),
    ("x" * 22 + "/", "PYOAUTHCAGE_STATE_INVALID"),
    ("é" + "x" * 42, "PYOAUTHCAGE_STATE_INVALID"),
    ("\u202e" + "x" * 42, "PYOAUTHCAGE_STATE_INVALID"),
):
    state_cases.append((value, expected))
state_cases += [(None, "PYOAUTHCAGE_STATE_INVALID"), (123, "PYOAUTHCAGE_STATE_INVALID"), (b"x" * 43, "PYOAUTHCAGE_STATE_INVALID")]

nonce_cases = []
for length in (0, 1, 21):
    expected = "PYOAUTHCAGE_NONCE_INVALID" if length == 0 else "PYOAUTHCAGE_NONCE_TOO_SHORT"
    nonce_cases.append(("a" * length, expected))
for value, expected in (
    ("a" * 43, "PYOAUTHCAGE_NONCE_PREDICTABLE"),
    ("abcdefghijklmnopqrstuv", "PYOAUTHCAGE_NONCE_PREDICTABLE"),
    ("x" * 22 + " ", "PYOAUTHCAGE_NONCE_INVALID"),
    ("x" * 22 + "=", "PYOAUTHCAGE_NONCE_INVALID"),
    ("é" + "x" * 42, "PYOAUTHCAGE_NONCE_INVALID"),
):
    nonce_cases.append((value, expected))

valid_token_cases = [
    STATE,
    STATE[::-1],
    "A" + STATE[1:],
    "z" + STATE[1:],
    "0" + STATE[1:],
    "_" + STATE[1:],
    "-" + STATE[1:],
]


class CryptoMatrixTests(unittest.TestCase):
    def test_compare_digest_path_success(self):
        self.assertTrue(cage.verify_pkce(RFC_VERIFIER, RFC_CHALLENGE))

    def test_compare_digest_path_mismatch_same_length(self):
        challenge = RFC_CHALLENGE[:-1] + ("A" if RFC_CHALLENGE[-1] != "A" else "B")
        with self.assertRaises(cage.OAuthCageError) as caught:
            cage.verify_pkce(RFC_VERIFIER, challenge)
        self.assertEqual(caught.exception.code, "PYOAUTHCAGE_PKCE_MISMATCH")

    def test_generated_pairs_repeat_invariant(self):
        seen = set()
        for _ in range(10):
            pair = cage.create_pkce_pair()
            self.assertNotIn(pair.verifier, seen)
            seen.add(pair.verifier)
            self.assertTrue(cage.verify_pkce(pair.verifier, pair.challenge))

    def test_generated_states_repeat_invariant(self):
        values = {cage.generate_state() for _ in range(10)}
        self.assertEqual(len(values), 10)
        for value in values:
            self.assertTrue(cage.validate_state_shape(value))

    def test_generated_nonces_repeat_invariant(self):
        values = {cage.generate_nonce() for _ in range(10)}
        self.assertEqual(len(values), 10)
        for value in values:
            self.assertTrue(cage.validate_nonce_shape(value))


add_matrix_tests(CryptoMatrixTests, "verifier", verifier_cases, verifier_bad)
add_matrix_tests(CryptoMatrixTests, "challenge", challenge_cases, challenge_bad)
add_matrix_tests(CryptoMatrixTests, "state", state_cases, token_bad)
add_matrix_tests(CryptoMatrixTests, "nonce", nonce_cases, nonce_bad)
add_matrix_tests(CryptoMatrixTests, "valid_state", valid_token_cases, token_good)

if __name__ == "__main__":
    unittest.main()
