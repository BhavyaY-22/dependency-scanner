import pytest

from depsentry.checks.supply_chain import assess, metadata_signals
from depsentry.checks.typosquat import SquatMatch
from depsentry.clients.registry import PackageMetadata
from depsentry.models import Component, Ecosystem, FindingKind, Severity

COMP = Component(name="colourama", ecosystem=Ecosystem.PYPI, version="0.1.0")
TYPO = SquatMatch("colorama", 118, "typo", "1 edit from 'colorama'")
COMBO = SquatMatch("requests", 8, "combosquat", "'requests' with added 'secure'")

ESTABLISHED = PackageMetadata(
    exists=True, created="2015-01-01T00:00:00+00:00", release_count=40,
    repository="https://github.com/x/y", version_exists=True,
)


def fresh(**overrides) -> PackageMetadata:
    """New, single release, no repo: three red flags."""
    from datetime import datetime, timedelta, timezone

    created = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()  # noqa: UP017
    base = dict(exists=True, created=created, release_count=1, repository=None,
                version_exists=True)
    return PackageMetadata(**{**base, **overrides})


def test_signals():
    signals = metadata_signals(fresh(install_scripts=["postinstall"]))
    assert any("first published" in s for s in signals)
    assert "only 1 release" in signals
    assert "no source repository linked" in signals
    assert "runs install scripts (postinstall)" in signals
    assert metadata_signals(ESTABLISHED) == []


@pytest.mark.parametrize(
    "match,meta,expected",
    [
        (TYPO, None, Severity.MEDIUM),  # no metadata: review
        (TYPO, ESTABLISHED, Severity.LOW),  # established look-alike: probably legit
        (TYPO, fresh(), Severity.CRITICAL),  # 3 red flags
        (TYPO, fresh(repository="https://github.com/a/b"), Severity.HIGH),
    ],
)
def test_typo_severity_scales_with_signals(match, meta, expected):
    [finding] = assess(COMP, [match], meta)
    assert finding.kind is FindingKind.TYPOSQUAT
    assert finding.severity is expected
    assert finding.target == "colorama"


def test_combo_needs_corroboration():
    assert assess(COMP, [COMBO], ESTABLISHED) == []
    assert assess(COMP, [COMBO], None) == []
    [finding] = assess(COMP, [COMBO], fresh())
    assert finding.severity is Severity.CRITICAL  # LOW + 3 signals


def test_not_found_with_and_without_lookalike():
    gone = PackageMetadata(exists=False)
    [f] = assess(COMP, [TYPO], gone)
    assert (f.kind, f.severity) == (FindingKind.NOT_FOUND, Severity.CRITICAL)
    assert any("slopsquatting" in r for r in f.reasons)
    [f] = assess(COMP, [], gone)
    assert (f.kind, f.severity) == (FindingKind.NOT_FOUND, Severity.HIGH)


def test_security_holding_is_critical_and_names_target():
    [f] = assess(COMP, [TYPO], fresh(security_holding=True))
    assert (f.kind, f.severity, f.target) == (FindingKind.SECURITY_HOLDING, Severity.CRITICAL,
                                              "colorama")


def test_missing_version():
    findings = assess(COMP, [], PackageMetadata(**{**ESTABLISHED.__dict__,
                                                   "version_exists": False}))
    assert [f.kind for f in findings] == [FindingKind.VERSION_NOT_FOUND]


def test_suspicious_metadata_without_name_match():
    [f] = assess(COMP, [], fresh(install_scripts=["preinstall"]))
    assert (f.kind, f.severity) == (FindingKind.SUSPICIOUS_METADATA, Severity.MEDIUM)
    [f] = assess(COMP, [], fresh())  # 3 signals, no hooks
    assert f.severity is Severity.LOW
    assert assess(COMP, [], ESTABLISHED) == []
