import json

import httpx
import pytest
from conftest import OSV_BASE
from typer.testing import CliRunner

from depsentry.cli import app

runner = CliRunner()


def test_scan_writes_sbom(fake_osv, fixtures_dir, tmp_path):
    sbom = tmp_path / "sbom.json"
    res = runner.invoke(
        app,
        ["scan", str(fixtures_dir / "package.json"), "--sbom", str(sbom),
         "--cache-dir", str(tmp_path / "c")],
    )
    assert res.exit_code == 0, res.output
    assert "CVE-2020-8203" in res.output
    assert json.loads(sbom.read_text())["vulnerabilities"]


def test_unsupported_file(tmp_path):
    f = tmp_path / "Cargo.toml"
    f.write_text("")
    res = runner.invoke(app, ["scan", str(f)])
    assert res.exit_code == 2


def test_osv_outage_exits_3_but_still_reports(respx_mock, fixtures_dir, tmp_path, monkeypatch):
    async def no_sleep(_):
        return None

    monkeypatch.setattr("depsentry.clients.osv.asyncio.sleep", no_sleep)
    respx_mock.post(f"{OSV_BASE}/v1/querybatch").mock(return_value=httpx.Response(500))
    res = runner.invoke(app, ["scan", str(fixtures_dir / "requirements.txt"), "--no-cache"])
    assert res.exit_code == 3
    assert "lookup failed" in res.output


def test_version():
    res = runner.invoke(app, ["--version"])
    assert res.exit_code == 0 and "depsentry" in res.output


@pytest.mark.live
def test_live_osv(fixtures_dir, tmp_path):
    """Real network call. Run with: pytest -m live"""
    res = runner.invoke(
        app, ["scan", str(fixtures_dir / "requirements.txt"), "--cache-dir", str(tmp_path)]
    )
    assert res.exit_code == 0, res.output
    assert "CVE-2018-18074" in res.output
