import pytest

from depsentry.models import Ecosystem
from depsentry.parsers import UnsupportedManifestError, detect_ecosystem, parse_manifest
from depsentry.parsers.npm import parse_package_json, parse_package_lock
from depsentry.parsers.pypi import parse_requirements


class TestRequirements:
    @pytest.fixture
    def comps(self, fixtures_dir):
        return {c.name: c for c in parse_requirements(fixtures_dir / "requirements.txt")}

    def test_pinned_versions(self, comps):
        assert comps["requests"].version == "2.19.0"
        assert comps["pyyaml"].version == "5.3"  # name normalized per PEP 503

    def test_ranges_and_bare_names_are_unpinned(self, comps):
        assert comps["flask"].version is None
        assert comps["flask"].spec == "<3.0,>=2.0"
        assert comps["urllib3"].version is None

    def test_markers_preserved_as_note(self, comps):
        assert comps["numpy"].version == "1.26.4"
        assert "python_version" in comps["numpy"].note

    def test_line_continuation_and_hashes(self, comps):
        assert comps["django"].version == "4.2.11"

    def test_options_and_editables_skipped(self, comps):
        assert "local-package" not in comps
        assert not any(name.startswith("-") for name in comps)

    def test_direct_url_dependency_flagged(self, comps):
        assert comps["mypkg"].version is None
        assert "direct URL" in comps["mypkg"].note

    def test_duplicates_deduped(self, fixtures_dir):
        names = [c.name for c in parse_requirements(fixtures_dir / "requirements.txt")]
        assert names.count("requests") == 1

    def test_line_numbers(self, comps):
        assert comps["requests"].line == 2

    def test_wildcard_is_not_a_pin(self, tmp_path):
        f = tmp_path / "requirements.txt"
        f.write_text("requests==2.*\nfoo===1.0\n")
        comps = {c.name: c for c in parse_requirements(f)}
        assert comps["requests"].version is None
        assert comps["foo"].version == "1.0"


class TestPackageJson:
    @pytest.fixture
    def comps(self, fixtures_dir):
        return {c.name: c for c in parse_package_json(fixtures_dir / "package.json")}

    def test_exact_versions_pinned(self, comps):
        assert comps["lodash"].version == "4.17.15"
        assert comps["@babel/core"].version == "7.23.0"  # "=7.23.0"

    def test_ranges_unpinned(self, comps):
        assert comps["express"].version is None
        assert comps["jest"].version is None

    def test_scopes(self, comps):
        assert comps["lodash"].scope == "required"
        assert comps["minimist"].scope == "dev"

    def test_non_registry_flagged(self, comps):
        assert comps["my-fork"].version is None and comps["my-fork"].note
        assert comps["shorthand"].note


class TestPackageLock:
    @pytest.fixture
    def comps(self, fixtures_dir):
        return parse_package_lock(fixtures_dir / "package-lock.json")

    def test_includes_transitive_and_nested(self, comps):
        pairs = {(c.name, c.version) for c in comps}
        assert ("minimist", "0.0.8") in pairs  # nested under foo/
        assert ("@babel/core", "7.23.0") in pairs

    def test_dedupes_same_version_at_multiple_paths(self, comps):
        assert sum(1 for c in comps if (c.name, c.version) == ("minimist", "1.2.0")) == 1

    def test_skips_root_and_workspace_links(self, comps):
        names = {c.name for c in comps}
        assert "fixture-app" not in names
        assert "local-ws" not in names

    def test_dev_flag(self, comps):
        assert next(c for c in comps if c.name == "minimist").scope == "dev"

    def test_lockfile_v1(self, tmp_path):
        f = tmp_path / "package-lock.json"
        f.write_text(
            '{"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", '
            '"dependencies": {"b": {"version": "2.0.0", "dev": true}}}}}'
        )
        comps = {c.name: c for c in parse_package_lock(f)}
        assert comps["a"].version == "1.0.0"
        assert comps["b"].scope == "dev"


class TestDetection:
    @pytest.mark.parametrize(
        "name,eco",
        [
            ("requirements.txt", Ecosystem.PYPI),
            ("requirements-dev.txt", Ecosystem.PYPI),
            ("requirements.in", Ecosystem.PYPI),
            ("package.json", Ecosystem.NPM),
            ("package-lock.json", Ecosystem.NPM),
        ],
    )
    def test_detect(self, name, eco):
        assert detect_ecosystem(name) is eco

    def test_unsupported(self):
        with pytest.raises(UnsupportedManifestError):
            detect_ecosystem("Cargo.toml")

    def test_parse_manifest_dispatch(self, fixtures_dir):
        eco, comps = parse_manifest(fixtures_dir / "package-lock.json")
        assert eco is Ecosystem.NPM and len(comps) > 3
