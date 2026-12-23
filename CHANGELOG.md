# Changelog

## Unreleased

- Loopback IP redirect URIs (`http://127.0.0.1` and `http://[::1]`) now match a registered loopback redirect with any port when `allow_loopback_http` is enabled, as RFC 8252 section 7.3 and RFC 9700 section 4.1.3 require. Host, path and query still match exactly.

## 1.0.0

Initial release.

- RFC 3986 canonical redirect URI exact-match firewall.
- RFC 7636 S256 PKCE generation and constant-time verification.
- High entropy state and nonce generation and verification.
- RFC 9700 authorization request, callback, and token request audits.
- RFC 9207 issuer mix-up defense.
- OIDC discovery document and endpoint integrity firewall with offline SSRF range detection.
- Immutable tuple-backed policies, findings, and audit results.
- Secret-redacting errors, findings, and command line output.
- Zero-runtime-dependency Python 3.9 through 3.13 packaging.
