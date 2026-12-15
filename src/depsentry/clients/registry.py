#Package metadata from the PyPI JSON API and the npm registry.

from __future__ import annotations

import asyncio
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from packaging.version import InvalidVersion, Version

from depsentry.clients.cache import DiskCache
from depsentry.clients.http import APIError, NotFound, RetryingClient
from depsentry.models import Component, Ecosystem

PYPI_API = "https://pypi.org/pypi"
NPM_REGISTRY = "https://registry.npmjs.org"
# npm security placeholders: 0.0.1-security, 0.0.2-security, ... (crossenv is on 0.0.2)
_NPM_PLACEHOLDER = re.compile(r"^0\.0\.\d+-security$")
NPM_SECURITY_HOLDER_REPO = "npm/security-holder"
INSTALL_HOOKS = ("preinstall", "install", "postinstall")
_REPO_HOSTS = re.compile(r"(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|sr\.ht)", re.I)


class RegistryError(APIError):
    pass


@dataclass
class PackageMetadata:
    exists: bool
    created: str | None = None  # ISO-8601, first release
    release_count: int = 0
    repository: str | None = None
    maintainer_count: int | None = None  # npm only; PyPI's JSON API doesn't expose it
    version_exists: bool | None = None  # None = no version to check
    version_published: str | None = None
    install_scripts: list[str] = field(default_factory=list)  # npm lifecycle hooks
    security_holding: bool = False  # npm's placeholder is the *current* latest (malware takedown)
    previously_held: bool = False  # taken down in the past, since re-published by someone

    @property
    def age_days(self) -> int | None:
        if not self.created:
            return None
        created = datetime.fromisoformat(self.created.replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - created).days  # noqa: UP017


def _iso(ts: str | None) -> str | None:
    return ts.replace("Z", "+00:00") if ts else None


def _repo_from_urls(urls: list[str | None]) -> str | None:
    return next((u for u in urls if u and _REPO_HOSTS.search(u)), None)


def _same_pypi_version(a: str, b: str) -> bool:
    try:
        return Version(a) == Version(b)  # "1.0" == "1.0.0"
    except InvalidVersion:
        return a == b


def parse_pypi(doc: dict, version: str | None) -> PackageMetadata:
    info = doc.get("info") or {}
    releases: dict[str, list[dict]] = doc.get("releases") or {}
    upload_times = [
        f["upload_time_iso_8601"]
        for files in releases.values()
        for f in files
        if f.get("upload_time_iso_8601")
    ]
    project_urls = list((info.get("project_urls") or {}).values())

    version_exists = version_published = None
    if version:
        match = next((v for v in releases if _same_pypi_version(v, version)), None)
        version_exists = match is not None
        if match and releases[match]:
            version_published = min(f["upload_time_iso_8601"] for f in releases[match])

    return PackageMetadata(
        exists=True,
        created=_iso(min(upload_times)) if upload_times else None,
        release_count=sum(1 for files in releases.values() if files),
        repository=_repo_from_urls([*project_urls, info.get("home_page")]),
        version_exists=version_exists,
        version_published=_iso(version_published),
    )


def parse_npm(doc: dict, version: str | None) -> PackageMetadata:
    versions: dict[str, dict] = doc.get("versions") or {}
    times: dict[str, str] = doc.get("time") or {}

    if not versions and "unpublished" in times:
        return PackageMetadata(exists=False)

    repo = doc.get("repository")
    repo_url = repo.get("url") if isinstance(repo, dict) else repo
    held = any(_NPM_PLACEHOLDER.match(v) for v in versions)
    latest = (doc.get("dist-tags") or {}).get("latest")
    currently_held = (
        bool(latest and _NPM_PLACEHOLDER.match(latest))
        or (latest is None and held)
        or NPM_SECURITY_HOLDER_REPO in (repo_url or "")
    )
    hooks: list[str] = []
    version_exists = None
    if version:
        version_exists = version in versions
        scripts = (versions.get(version) or {}).get("scripts") or {}
        hooks = [h for h in INSTALL_HOOKS if h in scripts]

    return PackageMetadata(
        exists=True,
        created=_iso(times.get("created")),
        release_count=len(versions),
        repository=_repo_from_urls([repo_url, doc.get("homepage")]),
        maintainer_count=len(doc.get("maintainers") or []),
        version_exists=version_exists,
        version_published=_iso(times.get(version)) if version else None,
        install_scripts=hooks,
        security_holding=currently_held,
        previously_held=held and not currently_held,
    )


class RegistryClient(RetryingClient):
    error_class = RegistryError

    def __init__(
        self,
        *,
        pypi_url: str = PYPI_API,
        npm_url: str = NPM_REGISTRY,
        cache_dir: Path | None = None,
        cache_ttl: int = 24 * 3600,
        **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self.pypi_url = pypi_url.rstrip("/")
        self.npm_url = npm_url.rstrip("/")
        self.cache = DiskCache(cache_dir, cache_ttl)

    def _url(self, c: Component) -> str:
        if c.ecosystem is Ecosystem.PYPI:
            return f"{self.pypi_url}/{quote(c.name)}/json"
        # scoped packages: "@scope/name" -> "@scope%2fname"
        return f"{self.npm_url}/{quote(c.name, safe='@')}"

    async def metadata(self, c: Component) -> PackageMetadata:
        cache_key = f"registry:{c.ecosystem.value}:{c.name}:{c.version or ''}"
        if (cached := self.cache.get(cache_key)) is not None:
            return PackageMetadata(**cached)

        async with self.semaphore:
            try:
                doc = await self._request("GET", self._url(c))
            except NotFound:
                # Not cached: an internal name might get published (by you, or an attacker).
                return PackageMetadata(exists=False)

        parse = parse_pypi if c.ecosystem is Ecosystem.PYPI else parse_npm
        meta = parse(doc, c.version)
        self.cache.set(cache_key, asdict(meta))
        return meta

    async def metadata_many(self, components: list[Component]) -> dict[str, PackageMetadata]:
        results = await asyncio.gather(*(self.metadata(c) for c in components))
        return {c.key: m for c, m in zip(components, results, strict=True)}
