# Security policy

## Supported versions

Security fixes are applied to the latest public `main` branch and the latest published minor release. Older release lines are not maintained unless a release note explicitly says otherwise.

| Version | Supported |
| --- | --- |
| 1.x current minor | yes |
| Older minors | no |

## Reporting a vulnerability

Report suspected vulnerabilities privately through the private security advisory for this repository:

https://github.com/draarivpatel-ui/pyoauthcage/security/advisories/new

Do not open a public issue for an unpatched vulnerability. Include the affected version, the Python version and operating system, a minimal input or reproduction, the expected behavior, the observed behavior, and a short assessment of security impact and preconditions.

Do not include real credentials, tokens, cookies, private keys, session data, production data, personal data, private infrastructure addresses, or real incident data in a report. Use synthetic examples and redact secrets, account names, hostnames, and exact secret values.

## Acknowledgment and coordinated disclosure timeline

- We aim to acknowledge a vulnerability report within 3 business days.
- We aim to complete initial triage and severity assessment within 14 days.
- We aim to release a fix or documented mitigation within 90 days of confirming a vulnerability, sooner for high severity issues when practical.
- We coordinate public disclosure with the reporter. A public advisory is normally published after a fixed release is available or on a mutually agreed date.
- Credit is given in release notes and the advisory unless the reporter prefers otherwise.
- If a report is not accepted as a vulnerability, we will explain the reasoning before closing the advisory.

## Vulnerability handling process

1. Receive the private report through the GitHub security advisory.
2. Reproduce the issue, determine affected versions, and assess severity.
3. Develop a fix with regression tests.
4. Publish the fixed state and prepare the advisory.
5. Publish coordinated disclosure notes with affected and fixed versions.

## Scope

In scope:

- redirect validation or registered redirect comparison bypasses
- PKCE downgrade, verifier confusion, or challenge validation bypasses
- issuer confusion, discovery parsing bypasses, or metadata validation mistakes
- duplicate parameter ambiguity or unsafe parameter serialization
- SSRF boundary bypasses in network policy helpers
- resource exhaustion inside documented input limits
- secret disclosure in findings, exceptions, or CLI output

Out of scope:

- TLS, certificate validation, token signature validation, expiry checks, and session storage in the calling application
- DNS resolution controls in the calling application
- incorrect authorization server configuration outside the documented validation model
- vulnerabilities in applications that disable secure defaults
