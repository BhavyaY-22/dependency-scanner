"""End-to-end: manifest -> scanner -> every reporter -> CLI exit codes."""

import json

import httpx
import jsonschema
import pytest
from conftest import FIXTURES
from rich.console import Console
from typer.testing import CliRunner

from depsentry.cli import app
from depsentry.clients.osv import OSVClient
from depsentry.clients.registry import RegistryClient
from depsentry.models import FindingKind, Severity
from depsentry.reporters import console, cyclonedx, markdown, sarif
from depsentry.scanner import ScanOptions, scan_manifest

SQUAT_PY = FIXTURES / "squat" / "requirements.txt"
SQUAT_NPM = FIXTURES / "squat" / "package.json"
runner = CliRunner()


async def _scan(path, options=None):
    async with OSVClient(cache_dir=None) as osv, RegistryClient() as reg:
        return await scan_manifest(path, osv, reg, options)


def _findings(result):
    return {r.component.name: r.findings for r in result.results if r.findings}


async def test_pypi_supply_chain_findings(fake_registries):
    result = await _scan(SQUAT_PY)
    f = _findings(result)

    assert "requests" not in f
    assert "typer-cli" not in f  # established combo: not flagged
    assert (f["colourama"][0].kind, f["colourama"][0].severity) == (
        FindingKind.TYPOSQUAT, Severity.CRITICAL)
    assert f["beautifulsoup"][0].severity is Severity.HIGH  # old, but 3 releases + no repo
    assert (f["reqeusts"][0].kind, f["reqeusts"][0].severity) == (
        FindingKind.NOT_FOUND, Severity.CRITICAL)
    assert (f["internal-billing-sdk"][0].kind, f["internal-billing-sdk"][0].severity) == (
        FindingKind.NOT_FOUND, Severity.HIGH)
    assert f["obscure-new-thing"][0].kind is FindingKind.SUSPICIOUS_METADATA


async def test_npm_supply_chain_findings(fake_registries):
    f = _findings(await _scan(SQUAT_NPM))
    assert f["lodahs"][0].kind is FindingKind.SECURITY_HOLDING
    assert f["expres"][0].target == "express"
    assert any("postinstall" in r for r in f["expres"][0].reasons)
    assert f["tiny-new-pkg"][0].severity is Severity.MEDIUM  # new + install hook
    assert "lodash" not in f


async def test_popular_packages_skip_registry_lookups(fake_registries):
    await _scan(FIXTURES / "requirements.txt")  # every package there is popular
    assert fake_registries["pypi"].call_count == 0


async def test_registry_flags(fake_registries):
    no_reg = _findings(await _scan(SQUAT_PY, ScanOptions(registry=False)))
    assert fake_registries["pypi"].call_count == 0
    assert no_reg["colourama"][0].severity is Severity.MEDIUM  # name-only verdict
    assert "reqeusts" in no_reg and no_reg["reqeusts"][0].kind is FindingKind.TYPOSQUAT

    no_typo = _findings(await _scan(SQUAT_PY, ScanOptions(typosquat=False)))
    assert "colourama" in no_typo  # still flagged by metadata alone
    assert no_typo["colourama"][0].kind is FindingKind.SUSPICIOUS_METADATA


async def test_registry_outage_keeps_vuln_results(fake_registries, monkeypatch):
    async def no_sleep(_):
        return None

    monkeypatch.setattr("depsentry.clients.http.asyncio.sleep", no_sleep)
    fake_registries.routes["pypi"].mock(return_value=httpx.Response(503))
    result = await _scan(SQUAT_PY)
    assert any("Registry lookup failed" in e for e in result.errors)
    # name-based findings still produced, at the no-metadata severity
    assert _findings(result)["colourama"][0].severity is Severity.MEDIUM


# ---- reporters -----------------------------------------------------------------


async def test_sarif_is_schema_valid(fake_registries):
    schema = json.loads((FIXTURES / "sarif-schema-2.1.0.json").read_text())
    for path in (SQUAT_PY, SQUAT_NPM, FIXTURES / "requirements.txt"):
        doc = sarif.build(await _scan(path))
        jsonschema.validate(doc, schema)


async def test_sarif_content(fake_registries):
    doc = sarif.build(await _scan(SQUAT_PY))
    run = doc["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    results = run["results"]

    colourama = next(r for r in results if "colourama" in r["message"]["text"])
    assert colourama["level"] == "error"
    assert colourama["locations"][0]["physicalLocation"]["region"]["startLine"] == 3
    assert rules[colourama["ruleId"]]["properties"]["security-severity"] == "9.5"
    for r in results:  # ruleIndex must point at the right rule
        assert run["tool"]["driver"]["rules"][r["ruleIndex"]]["id"] == r["ruleId"]
    assert len({r["partialFingerprints"]["depsentry/v1"] for r in results}) == len(results)


async def test_sarif_vuln_uses_cvss_score_and_json_line_lookup(fake_osv):
    async with OSVClient(cache_dir=None) as osv:
        result = await scan_manifest(FIXTURES / "package.json", osv, None)
    doc = sarif.build(result)
    rules = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}
    assert rules["GHSA-p6mc-m468-83gw"]["properties"]["security-severity"] == "7.4"
    lodash = next(r for r in doc["runs"][0]["results"] if r["ruleId"] == "GHSA-p6mc-m468-83gw")
    assert lodash["locations"][0]["physicalLocation"]["region"]["startLine"] == 5


async def test_markdown(fake_registries):
    md = markdown.render(await _scan(SQUAT_PY))
    assert "### Supply-chain findings" in md
    assert "🔴 Critical | `colourama`" in md
    assert "<details>" in md  # unpinned section collapsed
    md_vulns = markdown.render(await _scan(FIXTURES / "requirements.txt"))
    assert "[CVE-2020-14343](https://osv.dev/vulnerability/GHSA-8q59-q68h-6hv4)" in md_vulns


async def test_markdown_escapes_pipes():
    from depsentry.models import (
        Component,
        ComponentResult,
        Ecosystem,
        Finding,
        ScanResult,
    )

    c = Component(name="x", ecosystem=Ecosystem.PYPI, version="1")
    f = Finding(FindingKind.TYPOSQUAT, Severity.LOW, "a | b", reasons=["c|d"])
    res = ScanResult("r.txt", Ecosystem.PYPI, [ComponentResult(c, findings=[f])])
    assert "a \\| b" in markdown.render(res)


async def test_cyclonedx_includes_findings(fake_registries):
    doc = json.loads(cyclonedx.to_json(await _scan(SQUAT_PY)))
    comp = next(c for c in doc["components"] if c["name"] == "colourama")
    props = {p["name"]: p["value"] for p in comp["properties"]}
    assert props["depsentry:imitates"] == "colorama"
    assert props["depsentry:finding"].startswith("typosquat|critical|")


async def test_console_shows_findings(fake_registries):
    con = Console(record=True, width=160)
    console.render(await _scan(SQUAT_PY), con)
    out = con.export_text()
    assert "Supply-chain findings" in out and "colourama" in out and "slopsquatting" in out


# ---- CLI -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "fail_on,expected",
    [("none", 0), ("critical", 1), ("high", 1), ("CRITICAL", 1)],
)
def test_fail_on_exit_codes(fake_registries, tmp_path, fail_on, expected):
    res = runner.invoke(app, ["scan", str(SQUAT_PY), "--no-cache", "--fail-on", fail_on, "-q"])
    assert res.exit_code == expected, res.output


def test_fail_on_threshold_not_reached(fake_osv):
    # Day 1 fixture: highest vuln is critical, but package.json tops out at high (lodash)
    res = runner.invoke(
        app, ["scan", str(FIXTURES / "package.json"), "--no-cache", "--no-registry",
              "--fail-on", "critical", "-q"],
    )
    assert res.exit_code == 0, res.output


def test_all_outputs_written(fake_registries, tmp_path):
    out = {k: tmp_path / f"out.{k}" for k in ("sbom", "sarif", "markdown")}
    res = runner.invoke(
        app,
        ["scan", str(SQUAT_PY), "--no-cache", "-q",
         "--sbom", str(out["sbom"]), "--sarif", str(out["sarif"]),
         "--markdown", str(out["markdown"])],
    )
    assert res.exit_code == 0, res.output
    assert all(p.stat().st_size > 0 for p in out.values())


def test_policy_failure_beats_incomplete(fake_registries, monkeypatch):
    async def no_sleep(_):
        return None

    monkeypatch.setattr("depsentry.clients.http.asyncio.sleep", no_sleep)
    fake_registries.routes["pypi"].mock(return_value=httpx.Response(503))
    res = runner.invoke(app, ["scan", str(SQUAT_PY), "--no-cache", "-q", "--fail-on", "medium"])
    assert res.exit_code == 1  # name-based findings alone exceed 'medium'
    res = runner.invoke(app, ["scan", str(SQUAT_PY), "--no-cache", "-q"])
    assert res.exit_code == 3  # no policy, so the incomplete scan is what's reported
