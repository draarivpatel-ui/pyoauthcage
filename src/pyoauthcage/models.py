"""Tuple backed immutable public models for pyoauthcage."""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Optional, Tuple

from .errors import redact_sensitive_text
from .util import freeze_deep, json_safe, neutralize_terminal_text

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
BLOCKING_SEVERITIES = {"high", "critical"}


class _FindingBase(NamedTuple):
    code: str
    severity: str
    message: str
    field: Optional[str]
    detail: Optional[object]


class OAuthFinding(_FindingBase):
    """Immutable machine readable security finding.

    The object is tuple backed and has no instance dictionary. Direct attribute
    assignment, including object.__setattr__, cannot replace a field. Messages
    are redacted and terminal neutralized before storage.
    """

    __slots__ = ()

    def __new__(
        cls,
        code: str,
        severity: str,
        message: object,
        field: Optional[str] = None,
        detail: Optional[object] = None,
    ) -> "OAuthFinding":
        clean_code = str(code) if str(code).startswith("PYOAUTHCAGE_") else "PYOAUTHCAGE_INVALID_INPUT"
        clean_severity = str(severity) if str(severity) in SEVERITY_ORDER else "info"
        clean_message = neutralize_terminal_text(redact_sensitive_text(message), max_length=600)
        clean_field = neutralize_terminal_text(str(field), max_length=160) if field is not None else None
        clean_detail = neutralize_terminal_text(redact_sensitive_text(detail), max_length=600) if detail is not None else None
        return _FindingBase.__new__(cls, clean_code, clean_severity, clean_message, clean_field, clean_detail)

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER[self.severity]

    @property
    def blocking(self) -> bool:
        return self.severity in BLOCKING_SEVERITIES

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {"code": self.code, "severity": self.severity, "message": self.message}
        if self.field is not None:
            result["field"] = self.field
        if self.detail is not None:
            result["detail"] = self.detail
        return result


class _ResultBase(NamedTuple):
    kind: str
    policy: str
    valid: bool
    findings: Tuple[OAuthFinding, ...]
    stats: Mapping[str, Any]
    truncated: bool
    total_findings: int


class OAuthAuditResult(_ResultBase):
    """Immutable audit result with a fail closed truncation state."""

    __slots__ = ()

    def __new__(
        cls,
        kind: str,
        policy: str,
        valid: bool,
        findings: Iterable[OAuthFinding],
        stats: Optional[Dict[str, Any]] = None,
        truncated: bool = False,
        total_findings: Optional[int] = None,
    ) -> "OAuthAuditResult":
        frozen_findings = tuple(findings)
        frozen_stats = freeze_deep(dict(stats or {}))
        count = len(frozen_findings) if total_findings is None else int(total_findings)
        return _ResultBase.__new__(
            cls,
            str(kind),
            str(policy),
            bool(valid) and not bool(truncated),
            frozen_findings,
            frozen_stats,
            bool(truncated),
            count,
        )

    def __getattr__(self, name: str) -> Any:
        stats = object.__getattribute__(self, "stats")
        if name in stats:
            return stats[name]
        raise AttributeError(name)

    @property
    def ok(self) -> bool:
        return self.valid

    @property
    def is_safe(self) -> bool:
        return self.valid

    @property
    def highest_severity(self) -> str:
        highest = "info"
        for finding in self.findings:
            if finding.rank > SEVERITY_ORDER[highest]:
                highest = finding.severity
        return highest

    @property
    def errors(self) -> Tuple[OAuthFinding, ...]:
        return tuple(finding for finding in self.findings if finding.blocking)

    def codes(self) -> Tuple[str, ...]:
        return tuple(finding.code for finding in self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "policy": self.policy,
            "valid": self.valid,
            "ok": self.ok,
            "truncated": self.truncated,
            "total_findings": self.total_findings,
            "highest_severity": self.highest_severity,
            "stats": json_safe(self.stats),
            "findings": [finding.to_dict() for finding in self.findings],
        }


class FindingCollector:
    """Bounded internal finding accumulator that fails closed on overflow."""

    __slots__ = ("items", "max_findings", "truncated", "total")

    def __init__(self, max_findings: int) -> None:
        self.items: List[OAuthFinding] = []
        self.max_findings = int(max_findings)
        self.truncated = False
        self.total = 0

    def add(
        self,
        code: str,
        message: object,
        field: Optional[str] = None,
        severity: str = "high",
        detail: Optional[object] = None,
    ) -> None:
        self.total += 1
        if len(self.items) < self.max_findings:
            self.items.append(OAuthFinding(code, severity, message, field, detail))
            return
        self.truncated = True
        if self.max_findings > 0 and self.items:
            self.items[-1] = OAuthFinding(
                "PYOAUTHCAGE_FINDINGS_TRUNCATED",
                "high",
                "finding output was capped and the audit is failed closed",
                None,
                None,
            )

    def extend(self, findings: Iterable[OAuthFinding]) -> None:
        for finding in findings:
            self.add(finding.code, finding.message, finding.field, finding.severity, finding.detail)


def has_blocking_findings(findings: Iterable[OAuthFinding]) -> bool:
    return any(finding.blocking for finding in findings)


def finish_audit(
    kind: str,
    policy_name: str,
    collector: FindingCollector,
    stats: Optional[Dict[str, Any]] = None,
) -> OAuthAuditResult:
    findings = tuple(collector.items)
    output_stats: Dict[str, Any] = dict(stats or {})
    output_stats.setdefault("finding_count", collector.total)
    output_stats.setdefault("findings_truncated", collector.truncated)
    valid = not has_blocking_findings(findings) and not collector.truncated
    return OAuthAuditResult(
        kind,
        policy_name,
        valid,
        findings,
        output_stats,
        truncated=collector.truncated,
        total_findings=collector.total,
    )
