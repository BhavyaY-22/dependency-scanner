#Turn typosquat candidates + registry metadata into explainable findings.

from __future__ import annotations

from datetime import datetime, timezone

from depsentry.checks.typosquat import SquatMatch
from depsentry.clients.registry import PackageMetadata
from depsentry.models import Component, Finding, FindingKind, Severity

NEW_PACKAGE_DAYS = 90
NEW_VERSION_DAYS = 7
FEW_RELEASES = 3


def _days_since(iso: str | None) -> int | None:
    if not iso:
        return None
    return (datetime.now(timezone.utc) - datetime.fromisoformat(iso)).days  # noqa: UP017


def metadata_signals(meta: PackageMetadata) -> list[str]:

    signals = []
    if (age := meta.age_days) is not None and age < NEW_PACKAGE_DAYS:
        signals.append(f"first published {age} days ago")
    if 0 < meta.release_count <= FEW_RELEASES:
        signals.append(f"only {meta.release_count} release{'s' * (meta.release_count > 1)}")
    if not meta.repository:
        signals.append("no source repository linked")
    if meta.previously_held:
        signals.append("name was seized by npm security in the past, then re-published")
    if meta.install_scripts:
        signals.append(f"runs install scripts ({', '.join(meta.install_scripts)})")
    if (days := _days_since(meta.version_published)) is not None and days < NEW_VERSION_DAYS:
        signals.append(f"pinned version published {days} days ago")
    return signals


def _escalate(base: Severity, steps: int) -> Severity:
    order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    return order[min(order.index(base) + steps, len(order) - 1)]


def assess(
    component: Component,
    matches: list[SquatMatch],
    meta: PackageMetadata | None,
) -> list[Finding]:
    """`meta` is None when registry checks are disabled or failed for this package."""
    findings: list[Finding] = []
    best = matches[0] if matches else None
    registry = component.ecosystem.value

    if meta is not None and not meta.exists:
        reasons = [
            "unregistered name: anyone can publish it",
            "AI-hallucinated (slopsquatting), internal name (dependency confusion), "
            "or removed",
        ]
        if best:
            reasons.insert(1, best.detail)
        findings.append(
            Finding(
                kind=FindingKind.NOT_FOUND,
                severity=Severity.CRITICAL if best else Severity.HIGH,
                message=f"Not found on {registry}"
                + (f" (looks like '{best.target}')" if best else ""),
                reasons=reasons,
                target=best.target if best else None,
            )
        )
        return findings

    if meta is not None and meta.security_holding:
        findings.append(
            Finding(
                kind=FindingKind.SECURITY_HOLDING,
                severity=Severity.CRITICAL,
                message="npm replaced this package with a security placeholder"
                + (f" (it imitated '{best.target}')" if best else ""),
                reasons=["npm does this after removing a package for malicious content",
                         *([best.detail] if best else [])],
                target=best.target if best else None,
            )
        )
        return findings

    signals = metadata_signals(meta) if meta else []

    if meta is not None and meta.version_exists is False:
        findings.append(
            Finding(
                kind=FindingKind.VERSION_NOT_FOUND,
                severity=Severity.MEDIUM,
                message=f"Version {component.version} is not published on {registry}",
                reasons=["the release may have been deleted (sometimes after a compromise), "
                         "or it comes from a private index"],
            )
        )

    if best and not best.is_combo:

        severity = Severity.MEDIUM if meta is None else _escalate(Severity.LOW, len(signals))
        findings.append(
            Finding(
                kind=FindingKind.TYPOSQUAT,
                severity=severity,
                message=f"Name resembles popular package '{best.target}' (#{best.target_rank})",
                reasons=[best.detail, *signals],
                target=best.target,
            )
        )
    elif best and best.is_combo and signals:

        findings.append(
            Finding(
                kind=FindingKind.TYPOSQUAT,
                severity=_escalate(Severity.LOW, len(signals)),
                message=f"Possible combosquat of '{best.target}' (#{best.target_rank})",
                reasons=[best.detail, *signals],
                target=best.target,
            )
        )
    elif not best and meta is not None:
        has_hooks = bool(meta.install_scripts)
        is_new = any(s.startswith("first published") for s in signals)
        if (has_hooks and is_new) or len(signals) >= 3:
            findings.append(
                Finding(
                    kind=FindingKind.SUSPICIOUS_METADATA,
                    severity=Severity.MEDIUM if has_hooks and is_new else Severity.LOW,
                    message="Package has several risk indicators",
                    reasons=signals,
                )
            )

    return findings
