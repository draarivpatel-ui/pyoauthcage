# Contributing

Contributions are welcome for protocol correctness, security coverage, deterministic tests, packaging, documentation, and performance.

## Ground rules

- Keep runtime dependencies at zero.
- Support Python 3.9 through 3.13.
- Keep all validation offline and deterministic. Never resolve DNS, fetch metadata, or perform network access.
- Preserve exact-match redirect semantics. Do not add wildcard, prefix, suffix, or substring matching.
- Preserve S256-only policy presets. A weakening change needs an explicit policy design review and deterministic downgrade tests.
- Never print or return raw authorization codes, code verifiers, client secrets, access tokens, refresh tokens, or ID tokens in findings, exceptions, logs, or CLI output.
- Add deterministic tests for every security fix and parser change.
- Do not include real secrets, private provider metadata, or proprietary documents in tests.

## Verification

Run these commands before submitting a change:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 examples/authorization_code_flow.py
PYTHONPATH=src python3 examples/redirect_firewall.py
PYTHONPATH=src python3 examples/discovery_firewall.py
python3 -m build
python3 scripts/check_dist.py dist
```

Generated `dist`, `build`, and egg-info directories must not be committed.
