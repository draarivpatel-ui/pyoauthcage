# Changelog

## Unreleased

- Public result objects now carry field type annotations so mypy strict mode can check code that reads them. Before this change their fields were untyped tuples and mypy reported every field access as Any.

## 1.1.3 - 2026-12-29

- `pyoauthcage verify-pkce CHALLENGE --verifier-stdin` works. Before, the challenge was taken for the verifier and the command refused both.

## 1.1.2 - 2026-12-24

- Security: `expected_state`, `expected_issuer` and `expected_code_challenge` are enforced whatever you pass. A value that is empty or not a string was ignored when the policy makes it optional; it now fails the audit.
- Security: an empty list passed as the `allowed_scopes` argument allows no scope. It used to allow every scope.
- Security: the Azure platform address `168.63.129.16`, `192.88.99.0/24`, `3fff::/20` and the AS112 and AMT ranges are refused as endpoint addresses.
- The `confidential` policy accepts an authorization request that carries only `client_id` and a pushed `request_uri`, as in RFC 9126 section 4.
- `audit_callback` reads a bare query with a question mark in a value, and accepts the `/callback?code=...` form that web frameworks report. Such a path is not a match for `registered_redirect_uris`. Text with `:`, `/`, `?` or a backslash before the first `=` is read as an address, so its base is checked.
- The parameters of a Referer are checked for secrets only. Repeated names, `100%` or `%00` in them no longer fail the callback, and a name encoded twice is found beside a malformed value.
- The CLI refuses a repeated single value option instead of taking the last one.

## 1.1.1 - 2026-12-24

- Corrected the README installation instructions for the published package.
- Fixed string concatenation in the README quick-start example.

## 1.1.0

- Loopback IP redirect URIs (`http://127.0.0.1` and `http://[::1]`) now match a registered loopback redirect with any port when `allow_loopback_http` is enabled, as RFC 8252 section 7.3 and RFC 9700 section 4.1.3 require. Host, path and query still match exactly.
- `audit_token_request` reads a string as a form body, so `?` and `#` in it are data and every parameter is checked. A full URL or a body with a leading `?` is now refused.
- An empty `redirect_uri` counts as missing.
- Discovery audits also check the registration, device authorization, backchannel authentication, federation registration and status list endpoints, `signed_jwks_uri`, `check_session_iframe` and the endpoints in `mtls_endpoint_aliases`, and report the `implicit` grant.
- `requested_scope` also accepts a list, tuple or set. `denied_scopes` given as one string may name several scopes. Scope options of another type are refused instead of ignored.
- `response_mode=fragment.jwt` is refused like `fragment`.
- An `expected_state` or `expected_code_challenge` you pass is enforced even when the policy makes state or PKCE optional.
- Host names with a numeric label, such as `1.eu.auth.example.com`, are accepted. A host whose last label is a number must be a plain IPv4 address, and a bare `0x` label counts as zero.
- Options of `audit_redirect_uri` keep the other settings of a derived or custom policy.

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
