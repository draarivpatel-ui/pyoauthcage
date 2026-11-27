# Security policy

pyoauthcage is a security library. Please report vulnerabilities privately through the GitHub repository security advisory flow rather than opening a public issue with exploit details.

## Supported versions

Only the latest published minor version receives security fixes.

## Reporting guidelines

Include the affected version, a minimal input or generator, the observed behavior, the expected behavior, and whether the issue is a redirect bypass, PKCE downgrade, issuer confusion, duplicate parameter ambiguity, discovery parsing bypass, SSRF bypass, resource exhaustion, secret disclosure, or unsafe output. Do not include real secrets, private provider metadata, personal documents, or third-party private data in a report.

## Security model

pyoauthcage treats all input as hostile. It does not resolve DNS, fetch URLs, or use network access. Audit decisions are bounded by the selected immutable policy. Validation fails closed when structure, resource, or output limits are exceeded. Secret-bearing values are never echoed into findings, exceptions, or CLI output.

## Deployment responsibility

The library validates security boundaries but does not complete an OAuth implementation. Callers remain responsible for TLS, certificate validation, token signature validation, expiry checks, secure session storage, DNS resolution controls, and correct authorization server configuration.
