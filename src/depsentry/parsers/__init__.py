"""Manifest parsers. `parse_manifest` picks the right one from the filename."""

from __future__ import annotations

from pathlib import Path

from depsentry.models import Component, Ecosystem
from depsentry.parsers.npm import parse_package_json, parse_package_lock
from depsentry.parsers.pypi import parse_requirements


class UnsupportedManifestError(ValueError):
    pass


def detect_ecosystem(path: str | Path) -> Ecosystem:
    name = Path(path).name.lower()
    if name in ("package.json", "package-lock.json", "npm-shrinkwrap.json"):
        return Ecosystem.NPM
    if name.endswith(".txt") or name.endswith(".in"):
        return Ecosystem.PYPI
    raise UnsupportedManifestError(
        f"Don't know how to parse '{Path(path).name}'. "
        "Supported: requirements*.txt, package.json, package-lock.json"
    )


def parse_manifest(path: str | Path) -> tuple[Ecosystem, list[Component]]:
    path = Path(path)
    ecosystem = detect_ecosystem(path)
    name = path.name.lower()
    if name == "package.json":
        return ecosystem, parse_package_json(path)
    if name in ("package-lock.json", "npm-shrinkwrap.json"):
        return ecosystem, parse_package_lock(path)
    return ecosystem, parse_requirements(path)


__all__ = ["UnsupportedManifestError", "detect_ecosystem", "parse_manifest"]
