#Orchestrates parse.

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path

from depsentry.checks.supply_chain import assess
from depsentry.checks.typosquat import PopularIndex
from depsentry.clients.http import APIError
from depsentry.clients.osv import OSVClient
from depsentry.clients.registry import PackageMetadata, RegistryClient
from depsentry.models import ComponentResult, ScanResult, Vulnerability
from depsentry.parsers import parse_manifest


@dataclass
class ScanOptions:
    typosquat: bool = True  # name-similarity matching against popular packages
    registry: bool = True  # existence / metadata lookups on PyPI or npm


async def scan_manifest(
    path: str | Path,
    osv: OSVClient,
    registry: RegistryClient | None = None,
    options: ScanOptions | None = None,
) -> ScanResult:
    options = options or ScanOptions()
    ecosystem, components = parse_manifest(path)
    result = ScanResult(source_file=str(path), ecosystem=ecosystem)
    index = PopularIndex.load(ecosystem)

    to_check = [c for c in components if c.registry and c.name not in index]

    async def no_metadata() -> dict[str, PackageMetadata]:
        return {}

    meta_task = (
        registry.metadata_many(to_check)
        if registry is not None and options.registry and to_check
        else no_metadata()
    )
    vulns_or_exc, meta_or_exc = await asyncio.gather(
        osv.scan(components), meta_task, return_exceptions=True
    )

    vulns_by_key: dict[str, list[Vulnerability]] = {}
    if isinstance(vulns_or_exc, APIError):
        result.errors.append(f"Vulnerability lookup failed: {vulns_or_exc}")
    elif isinstance(vulns_or_exc, BaseException):
        raise vulns_or_exc
    else:
        vulns_by_key = vulns_or_exc

    metas: dict[str, PackageMetadata] = {}
    if isinstance(meta_or_exc, APIError):
        result.errors.append(f"Registry lookup failed: {meta_or_exc}")
    elif isinstance(meta_or_exc, BaseException):
        raise meta_or_exc
    else:
        metas = meta_or_exc

    for c in components:
        findings = []
        if c.registry:
            matches = index.match(c.name) if options.typosquat else []
            findings = assess(c, matches, metas.get(c.key))
        result.results.append(
            ComponentResult(component=c, vulnerabilities=vulns_by_key.get(c.key, []),
                            findings=findings)
        )
    return result
