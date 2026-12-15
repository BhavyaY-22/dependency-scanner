import httpx
from conftest import FAKE_NPM, FAKE_PYPI, GH, NPM_BASE, PYPI_BASE, npm_doc, pypi_doc

from depsentry.clients.registry import RegistryClient, RegistryError, parse_npm, parse_pypi
from depsentry.models import Component, Ecosystem


def test_parse_pypi():
    doc = pypi_doc(releases={"1.0": 400, "1.1.0": 30, "2.0rc1": 0}, repo=GH)
    doc["releases"]["0.1"] = []  # registered but never uploaded: not a real release
    meta = parse_pypi(doc, "1.1")
    assert meta.exists and meta.release_count == 3
    assert meta.repository == GH
    assert meta.version_exists is True  # "1.1" == "1.1.0" under PEP 440
    assert 399 <= meta.age_days <= 400


def test_parse_pypi_missing_version_and_repo_from_homepage():
    doc = pypi_doc(releases={"1.0": 10})
    doc["info"]["home_page"] = "https://gitlab.com/x/y"
    meta = parse_pypi(doc, "9.9")
    assert meta.version_exists is False
    assert meta.repository == "https://gitlab.com/x/y"


def test_parse_pypi_ignores_non_repo_homepage():
    doc = pypi_doc(releases={"1.0": 10})
    doc["info"]["home_page"] = "https://example.com"
    assert parse_pypi(doc, None).repository is None


def test_parse_npm_install_scripts_and_holding():
    meta = parse_npm(FAKE_NPM["expres"], "0.0.2")
    assert meta.install_scripts == ["postinstall"]
    assert meta.version_exists and meta.release_count == 2
    assert parse_npm(FAKE_NPM["lodahs"], "1.0.0").security_holding


def test_parse_npm_repository_as_string():
    doc = npm_doc(versions={"1.0.0": 100})
    doc["repository"] = "github:foo/bar"
    assert parse_npm(doc, "1.0.0").repository is None  # shorthand isn't a URL...
    doc["repository"] = "https://github.com/foo/bar"
    assert parse_npm(doc, "1.0.0").repository


def test_parse_npm_unpublished():
    doc = {"time": {"created": "2020-01-01T00:00:00Z", "unpublished": {}}}
    assert parse_npm(doc, None).exists is False


async def test_client_404_means_not_found(fake_registries):
    async with RegistryClient() as rc:
        meta = await rc.metadata(Component(name="reqeusts", ecosystem=Ecosystem.PYPI, version=None))
    assert meta.exists is False


async def test_scoped_npm_url_is_encoded(respx_mock):
    route = respx_mock.get(f"{NPM_BASE}/@acme%2Fwidget").mock(
        return_value=httpx.Response(200, json=npm_doc(versions={"1.0.0": 100}, repo=GH))
    )
    async with RegistryClient() as rc:
        await rc.metadata(Component(name="@acme/widget", ecosystem=Ecosystem.NPM, version="1.0.0"))
    assert route.called


async def test_metadata_is_cached_but_404s_are_not(fake_registries, tmp_path):
    colourama = Component(name="colourama", ecosystem=Ecosystem.PYPI, version="0.1.0")
    missing = Component(name="reqeusts", ecosystem=Ecosystem.PYPI, version=None)
    async with RegistryClient(cache_dir=tmp_path) as rc:
        for _ in range(2):
            await rc.metadata(colourama)
            await rc.metadata(missing)
    assert fake_registries["pypi"].call_count == 3  # colourama once, reqeusts twice


async def test_registry_5xx_raises(respx_mock, monkeypatch):
    async def no_sleep(_):
        return None

    monkeypatch.setattr("depsentry.clients.http.asyncio.sleep", no_sleep)
    respx_mock.get(f"{PYPI_BASE}/foo/json").mock(return_value=httpx.Response(502))
    async with RegistryClient(max_retries=1) as rc:
        try:
            await rc.metadata(Component(name="foo", ecosystem=Ecosystem.PYPI, version=None))
        except RegistryError as exc:
            assert "502" in str(exc)
        else:
            raise AssertionError("expected RegistryError")


def test_fake_registry_fixture_is_consistent():
    # guard against fixture drift: the squat manifest relies on these existing
    assert {"colourama", "beautifulsoup", "typer-cli", "obscure-new-thing"} <= FAKE_PYPI.keys()


def test_security_holding_requires_placeholder_to_be_latest():
    # crossenv-style: the placeholder *is* the package
    seized = npm_doc(versions={"0.0.1-security": 2500})
    seized["dist-tags"] = {"latest": "0.0.1-security"}
    meta = parse_npm(seized, "6.1.1")
    assert meta.security_holding and not meta.previously_held

    # is-electron-style: seized in 2016, legitimately re-published since
    reclaimed = npm_doc(versions={"0.0.1-security": 3800, "2.2.2": 400}, repo=GH)
    reclaimed["dist-tags"] = {"latest": "2.2.2"}
    meta = parse_npm(reclaimed, "2.2.2")
    assert not meta.security_holding and meta.previously_held


def test_security_holding_placeholder_variants():
    # crossenv's real shape: latest is 0.0.2-security, repo is npm/security-holder
    doc = npm_doc(versions={"0.0.1-security": 3000, "1.0.0": 3000, "0.0.2-security": 2999},
                  repo="git+https://github.com/npm/security-holder.git")
    doc["dist-tags"] = {"latest": "0.0.2-security"}
    assert parse_npm(doc, "6.1.1").security_holding
