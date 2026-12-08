from __future__ import annotations

from typing import Optional

from .. import rules
from ..models import Finding, Location, Severity


def make(rule_id: str, target: str, message: str, location: Optional[Location] = None,
         evidence: Optional[str] = None, severity: Optional[Severity] = None,
         fix: Optional[str] = None) -> Finding:
    from .secrets import redact  # every finding passes through here, so nothing can leak a token
    rule = rules.get(rule_id)
    return Finding(
        rule_id=rule_id,
        severity=severity if severity is not None else rule.severity,
        title=rule.title,
        target=redact(target),
        message=redact(message),
        location=location or Location(),
        evidence=redact(evidence),
        fix=fix or rule.fix,
    )


def mask(secret: str) -> str:
    secret = secret.strip()
    if len(secret) <= 8:
        return "*" * len(secret)
    return secret[:4] + "…" + "*" * 6 + f" ({len(secret)} chars)"
