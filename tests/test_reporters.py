import json

from rich.console import Console

from depsentry.clients.osv import OSVClient
from depsentry.reporters import console, cyclonedx
from depsentry.scanner import scan_manifest


async def _scan(path, tmp_path):
    async with OSVClient(cache_dir=tmp_path / "cache") as client:
        return await scan_manifest(path, client)


async def test_sbom_is_schema_valid_and_complete(fake_osv, fixtures_dir, tmp_path):
    result = await _scan(fixtures_dir / "requirements.txt", tmp_path)
    doc = json.loads(cyclonedx.to_json(result))  # raises if schema-invalid

    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.6"
    purls = {c["purl"] for c in doc["components"]}
    assert "pkg:pypi/requests@2.19.0" in purls
    assert "pkg:pypi/flask" in purls  # unpinned still listed in inventory

    ids = {v["id"] for v in doc["vulnerabilities"]}
    assert ids == {"GHSA-x84v-xcm2-53pg", "GHSA-j8r2-6x86-q33q", "GHSA-8q59-q68h-6hv4"}

    yaml = next(v for v in doc["vulnerabilities"] if v["id"] == "GHSA-8q59-q68h-6hv4")
    assert yaml["affects"][0]["ref"] == "pkg:pypi/pyyaml@5.3"
    assert yaml["ratings"][0]["severity"] == "critical"
    assert yaml["ratings"][0]["method"] == "CVSSv31"
    assert yaml["recommendation"] == "Upgrade pyyaml to 5.4"
    assert {"id": "CVE-2020-14343", "source": {"name": "alias"}} in yaml["references"]


async def test_sbom_npm_lockfile(fake_osv, fixtures_dir, tmp_path):
    result = await _scan(fixtures_dir / "package-lock.json", tmp_path)
    doc = json.loads(cyclonedx.to_json(result))
    # the same advisory affects two minimist versions -> two distinct bom-refs
    minimist = [v for v in doc["vulnerabilities"] if v["id"] == "GHSA-vh95-rmgr-6w4m"]
    assert len(minimist) == 2
    assert len({v["bom-ref"] for v in minimist}) == 2
    scoped = next(c for c in doc["components"] if c["name"] == "@babel/core")
    assert scoped["purl"] == "pkg:npm/%40babel/core@7.23.0"


async def test_console_report(fake_osv, fixtures_dir, tmp_path):
    result = await _scan(fixtures_dir / "requirements.txt", tmp_path)
    con = Console(record=True, width=200)
    console.render(result, con)
    out = con.export_text()
    assert "CVE-2020-14343" in out
    assert "CRITICAL" in out
    assert "unpinned" in out
    # sorted worst-first
    assert out.index("CVE-2020-14343") < out.index("CVE-2023-32681")
