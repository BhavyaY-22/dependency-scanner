"""Async client for the OSV.dev API (https://google.github.io/osv.dev/api/).

Flow:
  1. POST /v1/querybatch with every pinned component -> vuln IDs per component
  2. GET  /v1/vulns/{id} for each unique ID -> full advisory (cached on disk)
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from cvss import CVSS3, CVSS4
from packaging.utils import canonicalize_name

from depsentry.clients.cache import DiskCache
from depsentry.clients.http import APIError, NotFound, RetryingClient
from depsentry.models import Component, Ecosystem, Severity, Vulnerability

log = logging.getLogger(__name__)

OSV_API = "https://api.osv.dev"
BATCH_LIMIT = 1000  # OSV's documented max queries per batch
DEFAULT_CACHE_DIR = Path.home() / ".cache" / "depsentry"
DEFAULT_TTL_SECONDS = 24 * 3600


class OSVError(APIError):
    pass


class OSVClient(RetryingClient):
    error_class = OSVError

    def __init__(
        self,
        *,
        base_url: str = OSV_API,
        cache_dir: Path | None = DEFAULT_CACHE_DIR,
        cache_ttl: int = DEFAULT_TTL_SECONDS,
        concurrency: int = 10,
        timeout: float = 30.0,
        max_retries: int = 3,
    ) -> None:
        super().__init__(concurrency=concurrency, timeout=timeout, max_retries=max_retries)
        self.base_url = base_url.rstrip("/")
        self.cache = DiskCache(cache_dir, cache_ttl)

    async def _osv(self, method: str, path: str, **kwargs: Any) -> dict:
        try:
            return await self._request(method, f"{self.base_url}{path}", **kwargs)
        except NotFound as exc:
            raise OSVError(f"OSV returned HTTP 404 for {exc}") from exc

    # ---- Public API -----------------------------------------------------

    async def query_batch(self, components: list[Component]) -> dict[str, list[str]]:
        """Return {component.key: [vuln_id, ...]} for pinned components."""
        pinned = [c for c in components if c.pinned]
        out: dict[str, list[str]] = {c.key: [] for c in pinned}

        for start in range(0, len(pinned), BATCH_LIMIT):
            chunk = pinned[start : start + BATCH_LIMIT]
            queries = [_query_for(c) for c in chunk]
            pending = list(range(len(chunk)))

            # OSV paginates per-query; re-send only queries that returned a page token.
            while pending:
                body = {"queries": [queries[i] for i in pending]}
                data = await self._osv("POST", "/v1/querybatch", json=body)
                results = data.get("results", [])
                next_pending = []
                for idx, result in zip(pending, results, strict=False):
                    out[chunk[idx].key].extend(v["id"] for v in result.get("vulns") or [])
                    token = result.get("next_page_token")
                    if token:
                        queries[idx] = {**queries[idx], "page_token": token}
                        next_pending.append(idx)
                pending = next_pending

        return {k: sorted(set(v)) for k, v in out.items()}

    async def get_vuln(self, vuln_id: str) -> dict:
        cached = self.cache.get(vuln_id)
        if cached is not None:
            return cached
        async with self.semaphore:
            data = await self._osv("GET", f"/v1/vulns/{vuln_id}")
        self.cache.set(vuln_id, data)
        return data

    async def get_vulns(self, vuln_ids: Iterable[str]) -> dict[str, dict]:
        ids = sorted(set(vuln_ids))
        records = await asyncio.gather(*(self.get_vuln(i) for i in ids))
        return dict(zip(ids, records, strict=True))

    async def scan(self, components: list[Component]) -> dict[str, list[Vulnerability]]:
        """Full pipeline: returns {component.key: [Vulnerability, ...]}."""
        ids_by_component = await self.query_batch(components)
        all_ids = {i for ids in ids_by_component.values() for i in ids}
        records = await self.get_vulns(all_ids)
        by_key = {c.key: c for c in components}
        return {
            key: sorted(
                (parse_vulnerability(records[i], by_key[key]) for i in ids),
                key=lambda v: (-v.severity.rank, -(v.cvss_score or 0), v.id),
            )
            for key, ids in ids_by_component.items()
        }


def _query_for(c: Component) -> dict:
    return {"package": {"name": c.name, "ecosystem": c.ecosystem.value}, "version": c.version}


# ---- Advisory parsing ---------------------------------------------------


def _same_package(osv_name: str, component: Component) -> bool:
    if component.ecosystem is Ecosystem.PYPI:
        return canonicalize_name(osv_name) == component.name
    return osv_name == component.name


def _score_vector(vector: str) -> float | None:
    try:
        if vector.startswith("CVSS:4.0/"):
            return float(CVSS4(vector).base_score)
        if vector.startswith("CVSS:3."):
            return float(CVSS3(vector).base_score)
    except Exception:  # noqa: BLE001 - malformed vectors shouldn't kill a scan
        log.debug("Could not parse CVSS vector %r", vector)
    return None


def _resolve_severity(
    record: dict, component: Component
) -> tuple[Severity, float | None, str | None]:
    """Prefer a computed CVSS score; fall back to the advisory database's label."""
    best: tuple[float, str] | None = None
    for entry in record.get("severity") or []:
        if entry.get("type") in ("CVSS_V3", "CVSS_V4"):
            score = _score_vector(entry.get("score", ""))
            if score is not None and (best is None or score > best[0]):
                best = (score, entry["score"])
    if best:
        return Severity.from_cvss_score(best[0]), best[0], best[1]

    # GHSA puts a label in database_specific; some ecosystems put it per-affected.
    label = (record.get("database_specific") or {}).get("severity")
    if not label:
        for affected in record.get("affected") or []:
            if _same_package(affected.get("package", {}).get("name", ""), component):
                label = (affected.get("ecosystem_specific") or {}).get("severity") or (
                    affected.get("database_specific") or {}
                ).get("severity")
                if label:
                    break
    return Severity.from_label(label), None, None


def _fixed_versions(record: dict, component: Component) -> list[str]:
    fixed: list[str] = []
    for affected in record.get("affected") or []:
        pkg = affected.get("package", {})
        if pkg.get("ecosystem") != component.ecosystem.value:
            continue
        if not _same_package(pkg.get("name", ""), component):
            continue
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if "fixed" in event and event["fixed"] not in fixed:
                    fixed.append(event["fixed"])
    return fixed


def parse_vulnerability(record: dict, component: Component) -> Vulnerability:
    severity, score, vector = _resolve_severity(record, component)
    return Vulnerability(
        id=record["id"],
        summary=(record.get("summary") or record.get("details") or "").strip().split("\n")[0][:200],
        aliases=list(record.get("aliases") or []),
        severity=severity,
        cvss_score=score,
        cvss_vector=vector,
        fixed_versions=_fixed_versions(record, component),
        references=[r["url"] for r in record.get("references") or [] if "url" in r],
        published=record.get("published"),
    )
