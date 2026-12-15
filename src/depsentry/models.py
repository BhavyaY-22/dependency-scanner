#Core data models shared across parsers, clients, and reporters

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import quote


class Ecosystem(str, Enum):
    #Ecosystem names exactly as OSV expects them

    PYPI = "PyPI"
    NPM = "npm"

    @property
    def purl_type(self) -> str:
        return {"PyPI": "pypi", "npm": "npm"}[self.value]


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"

    @property
    def rank(self) -> int:

        return {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}[self.value]

    @classmethod
    def from_cvss_score(cls, score: float) -> Severity:
        # CVSS v3/v4 qualitative rating scale
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.UNKNOWN

    @classmethod
    def from_label(cls, label: str | None) -> Severity:

        if not label:
            return cls.UNKNOWN
        normalized = label.strip().lower()
        aliases = {"moderate": "medium", "important": "high"}
        normalized = aliases.get(normalized, normalized)
        try:
            return cls(normalized)
        except ValueError:
            return cls.UNKNOWN


@dataclass(frozen=True)
class Component:


    name: str
    ecosystem: Ecosystem
    version: str | None  # None when the spec isn't an exact pin
    spec: str = ""  # original specifier, e.g. ">=2.0,<3" or "^4.17.0"
    source_file: str = ""
    line: int | None = None
    scope: str = "required"  # required | dev | optional | peer
    note: str | None = None  # parser remarks (e.g. "git dependency, not scanned")
    registry: bool = True  # False for git/URL/file deps that never touch the public registry

    @property
    def pinned(self) -> bool:
        return self.version is not None

    @property
    def purl(self) -> str:
        """Package URL per https://github.com/package-url/purl-spec."""
        if self.ecosystem is Ecosystem.NPM and self.name.startswith("@"):
            namespace, _, pkg = self.name.partition("/")
            path = f"{quote(namespace)}/{quote(pkg)}"
        else:
            path = quote(self.name)
        base = f"pkg:{self.ecosystem.purl_type}/{path}"
        return f"{base}@{quote(self.version)}" if self.version else base

    @property
    def key(self) -> str:

        return self.purl


@dataclass
class Vulnerability:
    id: str  # OSV id, e.g. GHSA-xxxx or PYSEC-2023-xx
    summary: str = ""
    aliases: list[str] = field(default_factory=list)
    severity: Severity = Severity.UNKNOWN
    cvss_score: float | None = None
    cvss_vector: str | None = None
    fixed_versions: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    published: str | None = None

    @property
    def cve_ids(self) -> list[str]:
        ids = [a for a in self.aliases if a.startswith("CVE-")]
        if self.id.startswith("CVE-"):
            ids.insert(0, self.id)
        return ids

    @property
    def display_id(self) -> str:

        return self.cve_ids[0] if self.cve_ids else self.id


class FindingKind(str, Enum):
    """Supply-chain risks that aren't CVEs."""

    TYPOSQUAT = "typosquat"  # name is suspiciously close to a popular package
    NOT_FOUND = "not-found"  # doesn't exist on the public registry
    VERSION_NOT_FOUND = "version-not-found"  # package exists, pinned version doesn't
    SUSPICIOUS_METADATA = "suspicious-metadata"  # new / no repo / install scripts, no typo match
    SECURITY_HOLDING = "security-holding"  # npm took it down for malware

    @property
    def title(self) -> str:
        return {
            "security-holding": "Removed by npm security (malware)",
            "typosquat": "Possible typosquat",
            "not-found": "Package not found on registry",
            "version-not-found": "Pinned version not found on registry",
            "suspicious-metadata": "Suspicious package metadata",
        }[self.value]


@dataclass
class Finding:
    kind: FindingKind
    severity: Severity
    message: str
    reasons: list[str] = field(default_factory=list)
    target: str | None = None  # the popular package it may be impersonating

    @property
    def rule_id(self) -> str:
        return f"DEPSENTRY-{self.kind.value}"


@dataclass
class ComponentResult:
    component: Component
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def max_severity(self) -> Severity:
        severities = [v.severity for v in self.vulnerabilities] + [
            f.severity for f in self.findings
        ]
        if not severities:
            return Severity.UNKNOWN
        return max(severities, key=lambda s: s.rank)


@dataclass
class ScanResult:
    source_file: str
    ecosystem: Ecosystem
    results: list[ComponentResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def components(self) -> list[Component]:
        return [r.component for r in self.results]

    @property
    def vulnerable(self) -> list[ComponentResult]:
        return [r for r in self.results if r.vulnerabilities]

    @property
    def flagged(self) -> list[ComponentResult]:
        return [r for r in self.results if r.findings]

    @property
    def unpinned(self) -> list[Component]:
        return [c for c in self.components if not c.pinned]

    def severity_counts(self, *, include_findings: bool = False) -> dict[Severity, int]:
        counts = {s: 0 for s in Severity}
        for r in self.results:
            for v in r.vulnerabilities:
                counts[v.severity] += 1
            if include_findings:
                for f in r.findings:
                    counts[f.severity] += 1
        return counts

    def exceeds(self, threshold: Severity) -> bool:
        #True if any vulnerability or finding is at or above `threshold`

        for r in self.results:
            for v in r.vulnerabilities:
                rank = Severity.HIGH.rank if v.severity is Severity.UNKNOWN else v.severity.rank
                if rank >= threshold.rank:
                    return True
            if any(f.severity.rank >= threshold.rank for f in r.findings):
                return True
        return False
