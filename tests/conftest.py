"""Shared fixtures: a fake OSV API backed by tests/fixtures/osv/*.json."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
import respx

FIXTURES = Path(__file__).parent / "fixtures"
OSV_BASE = "https://api.osv.dev"

# (ecosystem, name, version) -> advisory IDs the fake OSV returns for it
KNOWN_VULNS: dict[tuple[str, str, str], list[str]] = {
    ("PyPI", "requests", "2.19.0"): ["GHSA-x84v-xcm2-53pg", "GHSA-j8r2-6x86-q33q"],
    ("PyPI", "pyyaml", "5.3"): ["GHSA-8q59-q68h-6hv4"],
    ("npm", "lodash", "4.17.15"): ["GHSA-p6mc-m468-83gw"],
    ("npm", "minimist", "1.2.0"): ["GHSA-vh95-rmgr-6w4m"],
    ("npm", "minimist", "0.0.8"): ["GHSA-vh95-rmgr-6w4m"],
}


def load_advisory(vuln_id: str) -> dict:
    return json.loads((FIXTURES / "osv" / f"{vuln_id}.json").read_text())


def _querybatch(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content)
    results = []
    for q in body["queries"]:
        pkg = q["package"]
        ids = KNOWN_VULNS.get((pkg["ecosystem"], pkg["name"], q.get("version")), [])
        results.append({"vulns": [{"id": i, "modified": "2024-01-01T00:00:00Z"} for i in ids]})
    return httpx.Response(200, json={"results": results})


def _vuln(request: httpx.Request, vuln_id: str) -> httpx.Response:
    path = FIXTURES / "osv" / f"{vuln_id}.json"
    if not path.exists():
        return httpx.Response(404, json={"code": 5, "message": "Bug not found."})
    return httpx.Response(200, json=json.loads(path.read_text()))


def _register_osv(router: respx.MockRouter) -> None:
    router.post(f"{OSV_BASE}/v1/querybatch", name="batch").mock(side_effect=_querybatch)
    router.get(url__regex=rf"{OSV_BASE}/v1/vulns/(?P<vuln_id>[^/]+)", name="vuln").mock(
        side_effect=_vuln
    )


@pytest.fixture
def fake_osv():
    """Patch httpx so OSV calls hit local fixtures. Yields the respx router.

    Any request to a host that isn't mocked fails, so tests can't hit the network.
    """
    with respx.mock(assert_all_called=False) as router:
        _register_osv(router)
        yield router


# ---- fake package registries --------------------------------------------------

PYPI_BASE = "https://pypi.org/pypi"
NPM_BASE = "https://registry.npmjs.org"


def _ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")


def pypi_doc(*, releases: dict[str, int], repo: str | None = None) -> dict:
    """releases: {version: days_ago}."""
    return {
        "info": {"project_urls": {"Source": repo} if repo else None, "home_page": None},
        "releases": {
            v: [{"upload_time_iso_8601": _ago(d)}] for v, d in releases.items()
        },
    }


def npm_doc(
    *, versions: dict[str, int], repo: str | None = None, scripts: dict | None = None,
    maintainers: int = 1,
) -> dict:
    created = max(versions.values())
    return {
        "time": {"created": _ago(created), **{v: _ago(d) for v, d in versions.items()}},
        "versions": {v: {"scripts": scripts or {}} for v in versions},
        "repository": {"type": "git", "url": repo} if repo else None,
        "maintainers": [{"name": f"m{i}"} for i in range(maintainers)],
    }


GH = "https://github.com/example/project"
FAKE_PYPI: dict[str, dict] = {
    "colourama": pypi_doc(releases={"0.1.0": 10}),
    "beautifulsoup": pypi_doc(releases={"3.0.0": 6000, "3.2.1": 5000, "3.2.2": 2000}),
    "typer-cli": pypi_doc(releases={f"0.0.{i}": 2500 - i * 10 for i in range(14)}, repo=GH),
    "obscure-new-thing": pypi_doc(releases={"0.0.1": 5}),
}
FAKE_NPM: dict[str, dict] = {
    "lodahs": npm_doc(versions={"0.0.1-security": 2500}, repo="npm/security-holder"),
    "expres": npm_doc(versions={"0.0.1": 20, "0.0.2": 3}, scripts={"postinstall": "node x.js"}),
    "tiny-new-pkg": npm_doc(versions={"1.0.0": 4}, repo=GH, scripts={"preinstall": "sh i.sh"}),
}


def _pypi(request: httpx.Request, name: str) -> httpx.Response:
    doc = FAKE_PYPI.get(name)
    if doc is None:
        return httpx.Response(404, json={"message": "Not Found"})
    return httpx.Response(200, json=doc)


def _npm(request: httpx.Request, name: str) -> httpx.Response:
    doc = FAKE_NPM.get(name.replace("%2f", "/").replace("%2F", "/"))
    if doc is None:
        return httpx.Response(404, json={"error": "Not found"})
    return httpx.Response(200, json=doc)


@pytest.fixture
def fake_registries():
    """OSV + PyPI + npm, all served locally."""
    with respx.mock(assert_all_called=False) as router:
        _register_osv(router)
        router.get(url__regex=rf"{PYPI_BASE}/(?P<name>[^/]+)/json", name="pypi").mock(
            side_effect=_pypi
        )
        router.get(url__regex=rf"{NPM_BASE}/(?P<name>.+)", name="npm").mock(side_effect=_npm)
        yield router


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES
