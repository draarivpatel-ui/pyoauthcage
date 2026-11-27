"""Demonstrate exact-match redirect validation and common open redirect bypasses."""
from __future__ import annotations

from pyoauthcage import audit_redirect_uri

registered = ["https://client.example/callback"]
good = audit_redirect_uri("https://client.example/callback", registered)
assert good.valid

attacks = [
    "https://client.example/callback/../admin",
    "https://client.example.evil.example/callback",
    "https://client.example/callback#fragment",
    "https://user@client.example/callback",
    "https://client.example//callback",
    "javascript:alert(1)",
]
for candidate in attacks:
    result = audit_redirect_uri(candidate, registered)
    assert not result.valid
    assert result.codes()

print("redirect firewall accepted the exact URI and rejected " + str(len(attacks)) + " bypasses")
