import pytest

from depsentry.checks.typosquat import PopularIndex
from depsentry.models import Ecosystem


@pytest.fixture(scope="module")
def pypi():
    return PopularIndex.load(Ecosystem.PYPI)


@pytest.fixture(scope="module")
def npm():
    return PopularIndex.load(Ecosystem.NPM)


@pytest.mark.parametrize(
    "name,target,technique",
    [
        ("reqeusts", "requests", "typo"),  # transposition
        ("requestss", "requests", "typo"),  # insertion
        ("urlib3", "urllib3", "typo"),  # deletion
        ("pythondateutil", "python-dateutil", "separator"),
        ("rnatplotlib", "matplotlib", "homoglyph"),
        ("djang0", "django", "homoglyph"),
        ("requests-secure", "requests", "combosquat"),
        ("python-requests", "requests", "combosquat"),
    ],
)
def test_pypi_squats(pypi, name, target, technique):
    best = pypi.match(name)[0]
    assert (best.target, best.technique) == (target, technique)


@pytest.mark.parametrize(
    "name,target",
    [
        ("lodahs", "lodash"),
        ("crossenv", "cross-env"),  # real 2017 npm malware
        ("electorn", "electron"),  # popular by dependents, not downloads
        ("raect", "react"),
        ("@typescript_eslint/eslint-plugin", "@typescript-eslint/eslint-plugin"),
    ],
)
def test_npm_squats(npm, name, target):
    assert npm.match(name)[0].target == target


@pytest.mark.parametrize(
    "name",
    ["requests", "numpy", "depsentry", "fastapi-users", "pydantic-settings", "structlog",
     "polars", "pytest-xdist", "requests-toolbelt", "flask-login", "types-requests"],
)
def test_pypi_no_false_positive_on_legit(pypi, name):
    assert [m for m in pypi.match(name) if not m.is_combo] == []


@pytest.mark.parametrize("name", ["zod", "hono", "vitest", "ky", "tsx", "drizzle-orm", "lodash"])
def test_npm_no_false_positive_on_legit(npm, name):
    assert npm.match(name) == []


def test_short_names_skip_edit_distance(pypi):
    # 'sx' is 1 edit from 'six' but far too short to be meaningful
    assert all(m.technique != "typo" for m in pypi.match("sixx"))


def test_combos_only_for_suspicious_affixes(pypi):
    assert pypi.match("requests-toolbelt") == []
    assert pypi.match("requests-utils")[0].technique == "combosquat"


def test_ranks_prefer_more_popular_target():
    idx = PopularIndex(["colorama", "colorana"], Ecosystem.PYPI)
    # both 1 edit away from 'coloramq'; the higher-ranked target wins
    assert idx.match("coloramq")[0].target == "colorama"


def test_popular_package_never_matches_itself(pypi):
    assert pypi.match("boto3") == []


@pytest.mark.parametrize(
    "name,target,sibling",
    [
        ("@aws-sdk/client-sqs", "@aws-sdk/client-sso", True),  # same scope: owned
        ("@typescript_eslint/x", "@typescript-eslint/x", False),  # different scope
        ("nvidia-nvtx-cu11", "nvidia-nvtx-cu12", True),
        ("mypy-boto3-emr", "mypy-boto3-ec2", True),
        ("langchain-cohere", "langchain-core", True),
        ("python-dateutl", "python-dateutil", False),  # small slip in a long token
        ("pyhton-dateutil", "python-dateutil", False),  # differing *leading* token
        ("reqeusts", "requests", False),  # single token
    ],
)
def test_family_siblings(name, target, sibling):
    from depsentry.checks.typosquat import is_family_sibling

    assert is_family_sibling(name, target) is sibling


def test_siblings_not_flagged_but_squats_are(pypi, npm):
    assert pypi.match("nvidia-nvtx-cu11") == []
    assert npm.match("@aws-sdk/client-sqs") == []
    assert pypi.match("pyhton-dateutil")[0].target == "python-dateutil"
