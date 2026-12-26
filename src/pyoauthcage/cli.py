"""Command line interface for pyoauthcage."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Optional

from . import __version__
from .discovery import audit_discovery_metadata
from .errors import OAuthCageError, OAuthInputError, redact_sensitive_text
from .flows import audit_auth_request, audit_callback, audit_token_request
from .models import json_safe, neutralize_terminal_text
from .pkce import create_pkce_pair, verify_pkce
from .policy import get_policy
from .redirect import audit_redirect_uri


class _Once(argparse.Action):
    """Store one value and refuse a repeated option, whose first value would be lost."""

    def __call__(self, parser, namespace, values, option_string=None):  # type: ignore[no-untyped-def]
        seen = namespace.__dict__.setdefault("_seen", set())
        if self.dest in seen:
            parser.error("option may be given only once: " + str(option_string))
        seen.add(self.dest)
        setattr(namespace, self.dest, values)


class SafeArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.register("action", None, _Once)

    def error(self, message: str) -> None:
        safe = neutralize_terminal_text(redact_sensitive_text(str(message)))
        self.print_usage(sys.stderr)
        self.exit(2, neutralize_terminal_text(self.prog + ": error: " + safe) + "\n")


def _policies() -> tuple:
    return ("strict", "spa", "confidential", "native")


def _print_json(value: Any, *, stderr: bool = False) -> None:
    cleaned = json_safe(value)
    text = json.dumps(cleaned, sort_keys=True, separators=(",", ":"), allow_nan=False)
    print(neutralize_terminal_text(text), file=sys.stderr if stderr else sys.stdout)


def _print_error(exc: BaseException) -> None:
    if isinstance(exc, OAuthCageError):
        message = exc.code + ": " + exc.detail
        if exc.field is not None:
            message += " (field: " + exc.field + ")"
    else:
        message = type(exc).__name__ + ": operational failure"
    print(neutralize_terminal_text(redact_sensitive_text("pyoauthcage error: " + message)), file=sys.stderr)


def _print_audit(result: object, label: str, as_json: bool) -> None:
    if as_json:
        _print_json(result.to_dict())  # type: ignore[attr-defined]
        return
    state = "safe" if result.valid else "unsafe"  # type: ignore[attr-defined]
    print(neutralize_terminal_text("pyoauthcage " + label + ": " + state))
    print(neutralize_terminal_text("valid: " + str(result.valid).lower() + ", findings: " + str(result.total_findings)))  # type: ignore[attr-defined]
    for finding in result.findings:  # type: ignore[attr-defined]
        field = "" if finding.field is None else " field=" + finding.field
        print(neutralize_terminal_text("- " + finding.severity + " " + finding.code + field + " " + finding.message))


def _read_bounded_input(path: str, limit: int) -> bytes:
    try:
        if path == "-":
            data = sys.stdin.buffer.read(limit + 1)
        else:
            with Path(path).open("rb") as handle:
                data = handle.read(limit + 1)
    except OSError as exc:
        raise OAuthInputError("cannot read discovery input", code="PYOAUTHCAGE_INVALID_INPUT", field="discovery") from exc
    if len(data) > limit:
        raise OAuthInputError("discovery input exceeds the configured byte limit", code="PYOAUTHCAGE_INPUT_TOO_LONG", field="discovery")
    return data


def build_parser() -> argparse.ArgumentParser:
    parser = SafeArgumentParser(
        prog="pyoauthcage",
        description="Audit OAuth 2.0 and OpenID Connect security boundaries without external dependencies.",
    )
    parser.add_argument("--version", action="version", version="pyoauthcage " + __version__)
    subparsers = parser.add_subparsers(dest="command", required=True, parser_class=SafeArgumentParser)

    def add_policy_json(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--policy", choices=_policies(), default="strict", help="security policy preset")
        sub.add_argument("--json", action="store_true", help="emit machine readable JSON")

    redirect = subparsers.add_parser("audit-redirect", help="audit a redirect URI against an exact-match allowlist")
    redirect.add_argument("candidate", help="candidate redirect URI")
    redirect.add_argument("registered", nargs="*", help="registered redirect URI allowlist entries")
    redirect.add_argument("--registered", "--registered-uri", dest="registered_option", action="append", default=[], help="registered redirect URI")
    add_policy_json(redirect)

    auth = subparsers.add_parser("audit-auth-url", help="audit an authorization request URL or encoded parameter set")
    auth.add_argument("input", help="authorization URL, query string, or parameter set")
    auth.add_argument("--registered", "--registered-uri", dest="registered", action="append", default=[], help="registered redirect URI")
    auth.add_argument("--allowed-scope", dest="allowed_scopes", action="append", default=[], help="allowed scope token")
    auth.add_argument("--denied-scope", dest="denied_scopes", action="append", default=[], help="denied scope token")
    add_policy_json(auth)

    callback = subparsers.add_parser("audit-callback", help="audit an authorization callback")
    callback.add_argument("input", help="callback URL, query string, or parameter set")
    callback.add_argument("--expected-state", "--state", dest="expected_state", help="expected high entropy state value")
    callback.add_argument("--expected-issuer", "--issuer", dest="expected_issuer", help="expected RFC 9207 issuer")
    callback.add_argument("--referer", "--referrer", dest="referer", help="Referer header to inspect for leaked secrets")
    callback.add_argument("--requested-scope", help="originally requested scope for escalation detection")
    add_policy_json(callback)

    discovery = subparsers.add_parser("audit-discovery", help="audit an OIDC discovery JSON document")
    discovery.add_argument("input", help="discovery JSON path, or - for bounded stdin")
    discovery.add_argument("--expected-issuer", "--issuer", dest="expected_issuer", help="expected exact issuer URI")
    add_policy_json(discovery)

    verify = subparsers.add_parser("verify-pkce", help="verify a PKCE verifier against a challenge")
    verify.add_argument("verifier", nargs="?", help="PKCE code verifier")
    verify.add_argument("challenge", nargs="?", help="PKCE code challenge")
    verify.add_argument("--verifier", dest="verifier_option", help="PKCE code verifier")
    verify.add_argument("--challenge", "--code-challenge", dest="challenge_option", help="PKCE code challenge")
    verify.add_argument("--verifier-stdin", action="store_true", help="read the verifier from bounded stdin with at most one trailing newline removed")
    verify.add_argument("--challenge-stdin", action="store_true", help="read the challenge from bounded stdin with at most one trailing newline removed")
    verify.add_argument("--method", default="S256", help="PKCE method, normally S256")
    add_policy_json(verify)

    generate = subparsers.add_parser("gen-pkce", help="generate a high entropy S256 PKCE pair")
    generate.add_argument("--policy", choices=_policies(), default="strict", help="security policy preset used for CLI consistency")
    generate.add_argument("--json", action="store_true", help="emit machine readable JSON")
    return parser


def _audit_redirect_command(args: argparse.Namespace) -> int:
    registered = list(args.registered_option) + list(args.registered)
    result = audit_redirect_uri(args.candidate, registered, policy=args.policy)
    _print_audit(result, "audit-redirect", args.json)
    return 0 if result.valid else 1


def _audit_auth_command(args: argparse.Namespace) -> int:
    result = audit_auth_request(
        args.input,
        policy=args.policy,
        registered_redirect_uris=args.registered,
        allowed_scopes=args.allowed_scopes or None,
        denied_scopes=args.denied_scopes,
    )
    _print_audit(result, "audit-auth-url", args.json)
    return 0 if result.valid else 1


def _audit_callback_command(args: argparse.Namespace) -> int:
    result = audit_callback(
        args.input,
        policy=args.policy,
        expected_state=args.expected_state,
        expected_issuer=args.expected_issuer,
        referer=args.referer,
        requested_scope=args.requested_scope,
    )
    _print_audit(result, "audit-callback", args.json)
    return 0 if result.valid else 1


def _audit_discovery_command(args: argparse.Namespace) -> int:
    policy = get_policy(args.policy)
    data = _read_bounded_input(args.input, policy.max_discovery_bytes)
    result = audit_discovery_metadata(data, expected_issuer=args.expected_issuer, policy=policy)
    _print_audit(result, "audit-discovery", args.json)
    return 0 if result.valid else 1


def _read_secret_input(limit: int, field: str) -> str:
    data = sys.stdin.buffer.read(limit + 1)
    if len(data) > limit:
        raise OAuthInputError(field + " exceeds the configured byte limit", code="PYOAUTHCAGE_INPUT_TOO_LONG", field=field)
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise OAuthInputError(field + " is not valid UTF-8", code="PYOAUTHCAGE_INVALID_ENCODING", field=field) from exc
    if text.endswith("\r\n"):
        return text[:-2]
    if text.endswith("\n"):
        return text[:-1]
    return text


def _select_secret_value(positional: object, option: object, use_stdin: bool, limit: int, field: str) -> object:
    if use_stdin:
        if positional is not None or option is not None:
            raise OAuthInputError(field + " must be supplied only once", code="PYOAUTHCAGE_INVALID_INPUT", field=field)
        return _read_secret_input(limit, field)
    if positional is not None and option is not None and positional != option:
        raise OAuthInputError(field + " values conflict", code="PYOAUTHCAGE_INVALID_INPUT", field=field)
    value = option if option is not None else positional
    if value is None:
        raise OAuthInputError(field + " is required", code="PYOAUTHCAGE_INVALID_INPUT", field=field)
    return value


def _verify_pkce_command(args: argparse.Namespace) -> int:
    try:
        policy = get_policy(args.policy)
        if args.verifier_stdin and args.challenge_stdin:
            raise OAuthInputError("verifier and challenge cannot both use the same stdin stream", code="PYOAUTHCAGE_INVALID_INPUT", field="stdin")
        # argparse puts a lone positional in the first slot even when stdin supplies it.
        if args.verifier_stdin and args.challenge is None and args.challenge_option is None:
            args.challenge, args.verifier = args.verifier, None
        verifier = _select_secret_value(args.verifier, args.verifier_option, args.verifier_stdin, policy.max_parameter_length, "code_verifier")
        challenge = _select_secret_value(args.challenge, args.challenge_option, args.challenge_stdin, policy.max_parameter_length, "code_challenge")
        verify_pkce(verifier, challenge, args.method, policy)
    except OAuthCageError as exc:
        if args.json:
            _print_json({"valid": False, "error": exc.to_dict()})
        else:
            print(neutralize_terminal_text("pyoauthcage verify-pkce: invalid " + exc.code))
        return 1
    if args.json:
        _print_json({"valid": True, "method": args.method})
    else:
        print(neutralize_terminal_text("pyoauthcage verify-pkce: valid"))
    return 0


def _gen_pkce_command(args: argparse.Namespace) -> int:
    get_policy(args.policy)
    pair = create_pkce_pair()
    if args.json:
        output = pair.to_dict()
        output["code_verifier"] = pair.verifier
        output["code_challenge"] = pair.challenge
        _print_json(output)
    else:
        print(neutralize_terminal_text("code_verifier=" + pair.verifier))
        print(neutralize_terminal_text("code_challenge=" + pair.challenge))
        print(neutralize_terminal_text("code_challenge_method=" + pair.method))
    return 0


def main(argv: Optional[list] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "audit-redirect":
            return _audit_redirect_command(args)
        if args.command == "audit-auth-url":
            return _audit_auth_command(args)
        if args.command == "audit-callback":
            return _audit_callback_command(args)
        if args.command == "audit-discovery":
            return _audit_discovery_command(args)
        if args.command == "verify-pkce":
            return _verify_pkce_command(args)
        if args.command == "gen-pkce":
            return _gen_pkce_command(args)
    except (OAuthCageError, OSError) as exc:
        _print_error(exc)
        return 2
    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
