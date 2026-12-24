# pyoauthcage

`pyoauthcage` is a zero-dependency Python 3.9+ security firewall for OAuth 2.0 and OpenID Connect boundary validation. It implements offline, deterministic checks for RFC 9700, RFC 7636 PKCE, RFC 9207 issuer validation, redirect URI exact matching, OIDC discovery metadata, endpoint URL integrity, and SSRF-sensitive network targets.

The library never performs network access. Discovery documents and endpoint URLs are audited as attacker-controlled data. Runtime dependencies are intentionally absent.

## Security capabilities

- Redirect URI firewall with canonical RFC 3986 exact matching. No prefix matching, wildcard host matching, fragment acceptance, userinfo acceptance, path traversal acceptance, backslash confusion, or open redirect behavior.
- RFC 8252 aware native redirect rules. HTTP is accepted only for exact `127.0.0.1` or `[::1]` loopback redirects when `allow_loopback_http` is enabled. For those loopback IP redirects the port may differ from the registered one, as RFC 8252 section 7.3 requires; scheme, host, path and query must still match exactly. `localhost` remains rejected unless independently enabled, and its port is always matched exactly. The server must still check that the token request names the same redirect URI as the authorization request.
- RFC 7636 PKCE generation and verification. Presets accept S256 only and reject plain PKCE downgrade attempts. Verification uses `hmac.compare_digest`.
- High entropy state and nonce generation with strict shape, entropy length, predictability, whitespace, ASCII, and constant-time equality checks.
- Authorization request, callback, and token request audits that reject implicit and hybrid token flows, ROPC, missing PKCE, missing state, fragment response modes, duplicate parameters, malformed scopes, and scope escalation.
- RFC 9207 authorization server mix-up defense through exact canonical `iss` comparison.
- Detection of token and secret material in callback query strings, fragments, and Referer URLs without echoing secret values into findings or logs.
- OIDC discovery document validation with exact issuer matching, duplicate JSON key rejection, object injection key rejection, endpoint requirements, signing algorithm policy, PKCE metadata policy, and insecure flow detection.
- Offline SSRF perimeter checks for loopback, RFC 1918, link-local, CGNAT, multicast, reserved, documentation, cloud metadata, EKS Pod Identity, NAT64, 6to4, Teredo, IPv4-mapped IPv6, IPv4-compatible IPv6, obfuscated decimal, octal, hexadecimal, and shorthand IPv4 forms.
- Immutable tuple-backed policies, findings, and audit results. Recursive result containers are immutable. Binary discovery input is size checked before copy or decode.
- Secret redaction. Findings and errors never echo raw authorization codes, verifiers, client secrets, access tokens, or refresh tokens.

## Install

```bash
python3 -m pip install pyoauthcage
```

For a source checkout, use `python3 -m pip install .`.

## Quick start

```python
from pyoauthcage import (
    audit_auth_request,
    audit_callback,
    audit_redirect_uri,
    audit_token_request,
    create_pkce_pair,
    generate_state,
    verify_pkce,
)

registered = ["https://client.example/callback"]
redirect = audit_redirect_uri("https://client.example/callback", registered)
assert redirect.valid

pair = create_pkce_pair()
state = generate_state()

# Audit the authorization request before sending the user agent to it.
request_url = (
    "https://issuer.example/authorize"
    "?response_type=code"
    "&client_id=client123"
    "&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback"
    "&scope=openid"
    + "&state=" + state
    + "&code_challenge=" + pair.challenge
    + "&code_challenge_method=S256"
)
request_result = audit_auth_request(request_url, registered_redirect_uris=registered)
assert request_result.valid

# Verify the verifier later at the token endpoint boundary.
assert verify_pkce(pair.verifier, pair.challenge, "S256")
```

## RFC 9207 callback validation

```python
from pyoauthcage import audit_callback

result = audit_callback(
    "https://client.example/callback?code=abcdefghijklmnop&state=..."
    "&iss=https%3A%2F%2Fissuer.example",
    expected_state="the exact original state",
    expected_issuer="https://issuer.example",
)
if not result.valid:
    for finding in result.findings:
        print(finding.code, finding.field, finding.message)
```

The callback audit rejects duplicate parameters such as `?code=a&code=b`, missing `state`, issuer mismatch, fragment response modes, token material in fragments, and secret material in Referer URLs. Under the default policy, a callback that contains `state` must be audited with the exact non-empty `expected_state` from the original authorization request. Omitting it or passing an empty value produces the critical `PYOAUTHCAGE_STATE_EXPECTED_REQUIRED` finding and an invalid result. Shape-only state validation is available only through an explicit policy opt out with `require_state=False`. An `expected_state` or `expected_issuer` you pass is always enforced, also when the policy makes it optional. `None` counts as not passed: if a session has lost its state, do not call the audit with a policy that makes state optional.

## Token request PKCE binding

`audit_token_request` must receive the original non-empty S256 challenge as `expected_code_challenge` for an authorization-code token request under the default policy. Omitting it or passing an empty value produces the critical `PYOAUTHCAGE_PKCE_EXPECTED_REQUIRED` finding and an invalid result, even when the verifier itself has valid syntax. Shape-only verifier validation is available only through an explicit policy opt out with `require_pkce=False`.

Pass the request body as form encoded text or as a mapping, not as a URL. A challenge you pass is always enforced, also when the policy makes PKCE optional. `None` counts as not passed.

## Discovery and endpoint validation

```python
from pyoauthcage import audit_discovery_metadata, audit_endpoint_url

endpoint = audit_endpoint_url("https://issuer.example/jwks.json")
assert endpoint.valid

document = {
    "issuer": "https://issuer.example",
    "authorization_endpoint": "https://issuer.example/auth",
    "token_endpoint": "https://issuer.example/token",
    "jwks_uri": "https://issuer.example/jwks",
    "id_token_signing_alg_values_supported": ["RS256"],
    "code_challenge_methods_supported": ["S256"],
}
result = audit_discovery_metadata(document, expected_issuer="https://issuer.example")
assert result.valid
```

Discovery audit is offline. It does not resolve DNS or fetch JWKS documents. A syntactically valid public hostname can still resolve to an internal address later, so deployment code should reapply egress IP checks after DNS resolution and before connecting.

## Policies

Presets are immutable and tuple-backed:

- `STRICT_POLICY`: default high assurance policy for server-side clients.
- `SPA_POLICY`: public browser client policy without client secrets.
- `CONFIDENTIAL_POLICY`: confidential client policy that requires pushed authorization requests.
- `NATIVE_POLICY`: native application policy with HTTP redirects to loopback IP addresses enabled, any port and client secrets disabled.

```python
from pyoauthcage import NATIVE_POLICY, get_policy

policy = get_policy("native")
custom = NATIVE_POLICY.with_overrides(max_findings=50)
```

A policy cannot be weakened after construction, including through `object.__setattr__`. Derive a replacement with `with_overrides` instead.

## Command line

```bash
pyoauthcage audit-redirect https://client.example/callback \
  --registered https://client.example/callback --json

pyoauthcage audit-auth-url 'https://issuer.example/authorize?...' \
  --registered https://client.example/callback --json

pyoauthcage audit-callback 'https://client.example/callback?...' \
  --expected-state VALUE --expected-issuer https://issuer.example --json

pyoauthcage audit-discovery openid-configuration.json \
  --expected-issuer https://issuer.example --json

pyoauthcage verify-pkce VERIFIER CHALLENGE --method S256
pyoauthcage gen-pkce --json
```

Audit commands exit 0 when valid, 1 when security findings block the input, and 2 for operational or input reading failures. Standard input is bounded by the selected policy. PKCE stdin removes at most one trailing line ending while preserving every other whitespace character for validation. Output is terminal neutralized against ANSI control, C0, C1, Unicode format characters, bidi controls, U+2028, and U+2029.

## Error model

All typed exceptions derive from `OAuthCageError` and expose:

- `code`, a stable `PYOAUTHCAGE_*` machine-readable code.
- `detail`, a bounded and redacted human-readable message.
- `field`, the affected protocol field when known.

Audit APIs return immutable `OAuthAuditResult` objects rather than raising for ordinary security findings. `validate_redirect_uri` raises when exact-match validation fails.

## Threat model and limits

`pyoauthcage` is a validation firewall, not a complete OAuth client. It does not replace TLS, certificate validation, JWT signature verification, token expiry validation, secure server-side session storage, DNS resolution controls, or authorization server configuration review. It deliberately rejects insecure protocol features even when a provider still offers them.

## Verification

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 examples/authorization_code_flow.py
PYTHONPATH=src python3 examples/redirect_firewall.py
PYTHONPATH=src python3 examples/discovery_firewall.py
python3 -m build
python3 scripts/check_dist.py dist
```
