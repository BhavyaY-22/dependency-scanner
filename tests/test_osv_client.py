import json

import httpx
import pytest
from conftest import OSV_BASE, load_advisory

from depsentry.clients.osv import OSVClient, OSVError, parse_vulnerability
from depsentry.models import Component, Ecosystem, Severity

REQUESTS = Component(name="requests", ecosystem=Ecosystem.PYPI, version="2.19.0")
PYYAML = Component(name="pyyaml", ecosystem=Ecosystem.PYPI, version="5.3")
SAFE = Component(name="numpy", ecosystem=Ecosystem.PYPI, version="1.26.4")
UNPINNED = Component(name="flask", ecosystem=Ecosystem.PYPI, version=None, spec=">=2")


async def test_scan_end_to_end(fake_osv, tmp_path):
    async with OSVClient(cache_dir=tmp_path) as client:
        out = await client.scan([REQUESTS, PYYAML, SAFE, UNPINNED])

    assert UNPINNED.key not in out  # unpinned never sent to OSV
    assert out[SAFE.key] == []
    assert [v.id for v in out[REQUESTS.key]] == ["GHSA-x84v-xcm2-53pg", "GHSA-j8r2-6x86-q33q"]

    yaml_vuln = out[PYYAML.key][0]
    assert yaml_vuln.severity is Severity.CRITICAL
    assert yaml_vuln.cvss_score == 9.8
    assert yaml_vuln.fixed_versions == ["5.4"]
    assert yaml_vuln.display_id == "CVE-2020-14343"


async def test_batch_sends_only_pinned(fake_osv, tmp_path):
    async with OSVClient(cache_dir=tmp_path) as client:
        await client.query_batch([REQUESTS, UNPINNED])
    sent = json.loads(fake_osv["batch"].calls.last.request.content)
    assert sent == {
        "queries": [{"package": {"name": "requests", "ecosystem": "PyPI"}, "version": "2.19.0"}]
    }


async def test_cache_avoids_second_fetch(fake_osv, tmp_path):
    async with OSVClient(cache_dir=tmp_path) as client:
        await client.get_vuln("GHSA-x84v-xcm2-53pg")
        await client.get_vuln("GHSA-x84v-xcm2-53pg")
    assert fake_osv["vuln"].call_count == 1
    assert list(tmp_path.glob("GHSA-x84v-xcm2-53pg-*.json"))


async def test_no_cache_mode(fake_osv):
    async with OSVClient(cache_dir=None) as client:
        await client.get_vuln("GHSA-x84v-xcm2-53pg")
        await client.get_vuln("GHSA-x84v-xcm2-53pg")
    assert fake_osv["vuln"].call_count == 2


async def test_pagination(respx_mock, tmp_path):
    pages = iter([
        {"results": [{"vulns": [{"id": "A"}], "next_page_token": "tok"}]},
        {"results": [{"vulns": [{"id": "B"}]}]},
    ])
    route = respx_mock.post(f"{OSV_BASE}/v1/querybatch").mock(
        side_effect=lambda req: httpx.Response(200, json=next(pages))
    )
    async with OSVClient(cache_dir=tmp_path) as client:
        out = await client.query_batch([REQUESTS])
    assert out[REQUESTS.key] == ["A", "B"]
    second = json.loads(route.calls[1].request.content)
    assert second["queries"][0]["page_token"] == "tok"  # noqa: S105


async def test_retries_on_503(respx_mock, tmp_path, monkeypatch):
    monkeypatch.setattr("depsentry.clients.osv.asyncio.sleep", _no_sleep)
    route = respx_mock.post(f"{OSV_BASE}/v1/querybatch").mock(
        side_effect=[httpx.Response(503), httpx.Response(200, json={"results": [{}]})]
    )
    async with OSVClient(cache_dir=tmp_path) as client:
        out = await client.query_batch([REQUESTS])
    assert route.call_count == 2
    assert out[REQUESTS.key] == []


async def test_gives_up_after_retries(respx_mock, tmp_path, monkeypatch):
    monkeypatch.setattr("depsentry.clients.osv.asyncio.sleep", _no_sleep)
    respx_mock.post(f"{OSV_BASE}/v1/querybatch").mock(return_value=httpx.Response(503))
    async with OSVClient(cache_dir=tmp_path, max_retries=2) as client:
        with pytest.raises(OSVError, match="503"):
            await client.query_batch([REQUESTS])


async def test_4xx_not_retried(respx_mock, tmp_path):
    route = respx_mock.post(f"{OSV_BASE}/v1/querybatch").mock(return_value=httpx.Response(400))
    async with OSVClient(cache_dir=tmp_path) as client:
        with pytest.raises(OSVError):
            await client.query_batch([REQUESTS])
    assert route.call_count == 1


async def _no_sleep(_):
    return None


# ---- advisory parsing -------------------------------------------------------


def test_severity_from_label_when_no_cvss():
    minimist = Component(name="minimist", ecosystem=Ecosystem.NPM, version="1.2.0")
    v = parse_vulnerability(load_advisory("GHSA-vh95-rmgr-6w4m"), minimist)
    assert v.severity is Severity.MEDIUM
    assert v.cvss_score is None
    assert v.fixed_versions == ["0.2.1", "1.2.3"]


def test_fixed_versions_only_for_matching_package():
    lodash = Component(name="lodash", ecosystem=Ecosystem.NPM, version="4.17.15")
    v = parse_vulnerability(load_advisory("GHSA-p6mc-m468-83gw"), lodash)
    assert v.fixed_versions == ["4.17.19"]  # not lodash-es's 4.17.20
    assert v.severity is Severity.HIGH


def test_pypi_name_matching_is_normalized():
    # advisory says "PyYAML", component is canonical "pyyaml"
    v = parse_vulnerability(load_advisory("GHSA-8q59-q68h-6hv4"), PYYAML)
    assert v.fixed_versions == ["5.4"]


def test_malformed_vector_falls_back_to_label():
    record = {
        "id": "X",
        "severity": [{"type": "CVSS_V3", "score": "garbage"}],
        "database_specific": {"severity": "LOW"},
    }
    assert parse_vulnerability(record, REQUESTS).severity is Severity.LOW
