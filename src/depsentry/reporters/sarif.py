"""SARIF 2.1.0 output for GitHub code scanning (Security tab + PR annotations).

GitHub-specific notes:
  * `security-severity` (a CVSS-like number as a string) on each *rule* drives the
    Critical/High/Medium/Low label in the UI, so severities live on rules.
  * `partialFingerprints` keep alerts stable across runs, so a finding that is
    still present isn't re-opened as new on every push.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
from pathlib import Path

from depsentry import HOMEPAGE, __version__
from depsentry.models import Component, Finding, ScanResult, Severity, Vulnerability

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "2.0",
    Severity.UNKNOWN: "7.0",  # unscored advisory: treat like high, matching --fail-on
}
_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.UNKNOWN: "warning",
}


def _relative_uri(path: str) -> str:
    """GitHub matches alerts to files by repo-relative path."""
    p = Path(path)
    if p.is_absolute():
        with contextlib.suppress(ValueError):  # outside cwd: keep as-is
            p = p.relative_to(Path.cwd())
    return p.as_posix().removeprefix("./")


class _LineFinder:
    """requirements.txt components carry line numbers; for JSON manifests we search."""

    def __init__(self, path: str) -> None:
        try:
            self.lines = Path(path).read_text(encoding="utf-8").splitlines()
        except OSError:
            self.lines = []

    def find(self, c: Component) -> int:
        if c.line:
            return c.line
        needles = (f'"node_modules/{c.name}"', f'"{c.name}":')
        for needle in needles:
            for i, line in enumerate(self.lines, start=1):
                if needle in line:
                    return i
        return 1


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:32]


def _vuln_rule(v: Vulnerability) -> dict:
    score = f"{v.cvss_score:.1f}" if v.cvss_score is not None else _SECURITY_SEVERITY[v.severity]
    aliases = ", ".join(v.aliases) or "none"
    help_md = (
        f"**{v.display_id}**: {v.summary or 'No summary.'}\n\n"
        f"Aliases: {aliases}\n\n"
        + (f"Fixed in: {', '.join(v.fixed_versions)}\n\n" if v.fixed_versions else "")
        + f"Details: https://osv.dev/vulnerability/{v.id}"
    )
    return {
        "id": v.id,
        "name": v.display_id,
        "shortDescription": {"text": f"{v.display_id}: {v.summary or v.id}"[:200]},
        "helpUri": f"https://osv.dev/vulnerability/{v.id}",
        "help": {"text": help_md, "markdown": help_md},
        "defaultConfiguration": {"level": _LEVEL[v.severity]},
        "properties": {
            "security-severity": score,
            "tags": ["security", "vulnerability", "dependency"],
        },
    }


def _finding_rule(f: Finding) -> dict:
    rule_id = f"{f.rule_id}/{f.severity.value}"
    return {
        "id": rule_id,
        "name": f.kind.title,
        "shortDescription": {"text": f.kind.title},
        "help": {
            "text": "Review the package name and registry metadata before installing.",
            "markdown": (
                f"**{f.kind.title}**\n\nThe dependency shows supply-chain risk indicators. "
                "Confirm the name is spelled correctly and the package is the one you intend "
                "to install before merging."
            ),
        },
        "defaultConfiguration": {"level": _LEVEL[f.severity]},
        "properties": {
            "security-severity": _SECURITY_SEVERITY[f.severity],
            "tags": ["security", "supply-chain", f.kind.value],
        },
    }


def build(result: ScanResult) -> dict:
    uri = _relative_uri(result.source_file)
    lines = _LineFinder(result.source_file)
    rules: dict[str, dict] = {}
    sarif_results: list[dict] = []

    def add(rule: dict, comp: Component, message: str, fingerprint: str, severity: Severity):
        rules.setdefault(rule["id"], rule)
        sarif_results.append({
            "ruleId": rule["id"],
            "level": _LEVEL[severity],
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": lines.find(comp)},
                }
            }],
            "partialFingerprints": {"depsentry/v1": fingerprint},
        })

    for r in result.results:
        c = r.component
        for v in r.vulnerabilities:
            fix = f" Upgrade to {' or '.join(v.fixed_versions)}." if v.fixed_versions else ""
            add(
                _vuln_rule(v), c,
                f"{c.name} {c.version} is affected by {v.display_id}: {v.summary}.{fix}",
                _fingerprint(v.id, c.ecosystem.value, c.name, c.version or ""),
                v.severity,
            )
        for f in r.findings:
            add(
                _finding_rule(f), c,
                f"{c.name}: {f.message}. " + "; ".join(f.reasons),
                _fingerprint(f.kind.value, c.ecosystem.value, c.name),
                f.severity,
            )

    rule_list = list(rules.values())
    index = {rule["id"]: i for i, rule in enumerate(rule_list)}
    for res in sarif_results:
        res["ruleIndex"] = index[res["ruleId"]]

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "depsentry",
                    "version": __version__,
                    "informationUri": HOMEPAGE,
                    "rules": rule_list,
                }
            },
            "results": sarif_results,
        }],
    }


def to_json(result: ScanResult) -> str:
    return json.dumps(build(result), indent=2)


def write(result: ScanResult, path: str | Path) -> None:
    Path(path).write_text(to_json(result), encoding="utf-8")
