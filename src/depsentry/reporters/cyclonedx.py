"""CycloneDX SBOM output (JSON, schema 1.6) with embedded vulnerabilities."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

from cyclonedx.model import ExternalReference, ExternalReferenceType, Property, XsUri
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component as CdxComponent
from cyclonedx.model.component import ComponentScope, ComponentType
from cyclonedx.model.vulnerability import (
    BomTarget,
    BomTargetVersionRange,
    VulnerabilityRating,
    VulnerabilityReference,
    VulnerabilityScoreSource,
    VulnerabilitySeverity,
    VulnerabilitySource,
)
from cyclonedx.model.vulnerability import (
    Vulnerability as CdxVulnerability,
)
from cyclonedx.output import make_outputter
from cyclonedx.schema import OutputFormat, SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from packageurl import PackageURL

from depsentry import HOMEPAGE, __version__
from depsentry.models import Component, Finding, ScanResult, Severity, Vulnerability

SCHEMA_VERSION = SchemaVersion.V1_6

_SCOPE = {
    "required": ComponentScope.REQUIRED,
    "optional": ComponentScope.OPTIONAL,
    "peer": ComponentScope.OPTIONAL,
    "dev": ComponentScope.EXCLUDED,  # CycloneDX: not part of the shipped runtime
}
_SEVERITY = {
    Severity.CRITICAL: VulnerabilitySeverity.CRITICAL,
    Severity.HIGH: VulnerabilitySeverity.HIGH,
    Severity.MEDIUM: VulnerabilitySeverity.MEDIUM,
    Severity.LOW: VulnerabilitySeverity.LOW,
    Severity.UNKNOWN: VulnerabilitySeverity.UNKNOWN,
}
_OSV_SOURCE = VulnerabilitySource(name="OSV", url=XsUri("https://osv.dev"))


class SBOMValidationError(ValueError):
    pass


def _cdx_component(c: Component, findings: list[Finding]) -> CdxComponent:
    props = []
    for f in findings:
        # CycloneDX allows repeated property names; one entry per finding.
        props.append(Property(name="depsentry:finding",
                              value=f"{f.kind.value}|{f.severity.value}|{f.message}"))
        if f.target:
            props.append(Property(name="depsentry:imitates", value=f.target))
    if not c.pinned:
        props.append(Property(name="depsentry:pinned", value="false"))
        props.append(Property(name="depsentry:specifier", value=c.spec or "*"))
    if c.note:
        props.append(Property(name="depsentry:note", value=c.note))
    return CdxComponent(
        type=ComponentType.LIBRARY,
        name=c.name,
        version=c.version,
        purl=PackageURL.from_string(c.purl),
        bom_ref=c.key,
        scope=_SCOPE.get(c.scope, ComponentScope.REQUIRED),
        properties=props,
    )


def _method_for(vector: str | None) -> VulnerabilityScoreSource:
    if vector and vector.startswith("CVSS:4.0"):
        return VulnerabilityScoreSource.CVSS_V4
    if vector and vector.startswith("CVSS:3.1"):
        return VulnerabilityScoreSource.CVSS_V3_1
    if vector and vector.startswith("CVSS:3"):
        return VulnerabilityScoreSource.CVSS_V3
    return VulnerabilityScoreSource.OTHER


def _cdx_vulnerability(v: Vulnerability, comp: Component) -> CdxVulnerability:
    rating = VulnerabilityRating(
        source=_OSV_SOURCE,
        severity=_SEVERITY[v.severity],
        score=Decimal(str(v.cvss_score)) if v.cvss_score is not None else None,
        method=_method_for(v.cvss_vector),
        vector=v.cvss_vector,
    )
    # Cross-reference aliases (CVE ids etc.) so consumers can join on either id.
    refs = [
        VulnerabilityReference(id=alias, source=VulnerabilitySource(name="alias"))
        for alias in v.aliases
    ]
    recommendation = (
        f"Upgrade {comp.name} to {' or '.join(v.fixed_versions)}" if v.fixed_versions else None
    )
    return CdxVulnerability(
        # bom-ref must be unique per BOM; one advisory can hit several components
        bom_ref=f"{v.id}@{comp.key}",
        id=v.id,
        source=VulnerabilitySource(name="OSV", url=XsUri(f"https://osv.dev/vulnerability/{v.id}")),
        references=refs,
        ratings=[rating],
        description=v.summary or None,
        recommendation=recommendation,
        affects=[
            BomTarget(
                ref=comp.key,
                versions=[BomTargetVersionRange(version=comp.version)] if comp.version else None,
            )
        ],
    )


def build_bom(result: ScanResult) -> Bom:
    bom = Bom()
    bom.metadata.tools.components.add(
        CdxComponent(
            type=ComponentType.APPLICATION,
            name="depsentry",
            version=__version__,
            external_references=[
                ExternalReference(
                    type=ExternalReferenceType.VCS,
                    url=XsUri(HOMEPAGE),
                )
            ],
        )
    )
    bom.metadata.properties.add(Property(name="depsentry:source_file", value=result.source_file))

    for r in result.results:
        bom.components.add(_cdx_component(r.component, r.findings))
        for v in r.vulnerabilities:
            bom.vulnerabilities.add(_cdx_vulnerability(v, r.component))
    return bom


def to_json(result: ScanResult, *, validate: bool = True) -> str:
    bom = build_bom(result)
    output = make_outputter(bom, OutputFormat.JSON, SCHEMA_VERSION).output_as_string(indent=2)
    if validate:
        error = JsonStrictValidator(SCHEMA_VERSION).validate_str(output)
        if error is not None:
            raise SBOMValidationError(f"Generated SBOM failed schema validation: {error}")
    return output


def write(result: ScanResult, path: str | Path) -> None:
    Path(path).write_text(to_json(result), encoding="utf-8")
