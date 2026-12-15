import pytest

from depsentry.models import Component, Ecosystem, Severity, Vulnerability


@pytest.mark.parametrize(
    "name,eco,version,expected",
    [
        ("requests", Ecosystem.PYPI, "2.31.0", "pkg:pypi/requests@2.31.0"),
        ("lodash", Ecosystem.NPM, "4.17.21", "pkg:npm/lodash@4.17.21"),
        ("@babel/core", Ecosystem.NPM, "7.23.0", "pkg:npm/%40babel/core@7.23.0"),
        ("flask", Ecosystem.PYPI, None, "pkg:pypi/flask"),
    ],
)
def test_purl(name, eco, version, expected):
    assert Component(name=name, ecosystem=eco, version=version).purl == expected


@pytest.mark.parametrize(
    "score,sev",
    [(9.8, Severity.CRITICAL), (7.0, Severity.HIGH), (6.9, Severity.MEDIUM),
     (0.1, Severity.LOW), (0.0, Severity.UNKNOWN)],
)
def test_severity_from_score(score, sev):
    assert Severity.from_cvss_score(score) is sev


def test_severity_labels():
    assert Severity.from_label("MODERATE") is Severity.MEDIUM
    assert Severity.from_label("High") is Severity.HIGH
    assert Severity.from_label("weird") is Severity.UNKNOWN
    assert Severity.from_label(None) is Severity.UNKNOWN


def test_display_id_prefers_cve():
    v = Vulnerability(id="GHSA-xxxx", aliases=["PYSEC-1", "CVE-2020-1"])
    assert v.display_id == "CVE-2020-1"
    assert Vulnerability(id="GHSA-yyyy").display_id == "GHSA-yyyy"
