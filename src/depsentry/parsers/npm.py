#Parsers for package.json and package-lock.json (lockfile v1, v2, v3)

from __future__ import annotations

import json
import re
from pathlib import Path

from depsentry.models import Component, Ecosystem


_EXACT_SEMVER = re.compile(
    r"^[=v]?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$"
)
_NON_REGISTRY_PREFIXES = (
    "git", "github:", "gitlab:", "bitbucket:", "http:", "https:",
    "file:", "link:", "workspace:", "portal:", "npm:",
)

_SECTIONS = {
    "dependencies": "required",
    "devDependencies": "dev",
    "optionalDependencies": "optional",
    "peerDependencies": "peer",
}


def parse_package_json(path: str | Path) -> list[Component]:
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    components: list[Component] = []
    for section, scope in _SECTIONS.items():
        for name, spec in (data.get(section) or {}).items():
            spec = str(spec).strip()
            note = None
            version = None
            # semver ranges never contain "/", so "user/repo" is GitHub shorthand
            if spec.startswith(_NON_REGISTRY_PREFIXES) or "/" in spec:
                note = "non-registry dependency (git/url/file/alias); not checked"
            else:
                match = _EXACT_SEMVER.match(spec)
                version = match.group(1) if match else None
            components.append(
                Component(
                    name=name, ecosystem=Ecosystem.NPM, version=version, spec=spec,
                    source_file=str(path), scope=scope, note=note, registry=note is None,
                )
            )
    return components


def _name_from_lock_path(key: str) -> str:

    return key.rsplit("node_modules/", 1)[-1]


def parse_package_lock(path: str | Path) -> list[Component]:

    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    components: list[Component] = []

    packages = data.get("packages")
    if packages:  # lockfileVersion 2 and 3
        for key, meta in packages.items():
            if not key:  # "" is the root project itself
                continue
            if meta.get("link"):  # workspace symlinks
                continue
            name = meta.get("name") or _name_from_lock_path(key)
            version = meta.get("version")
            if not version:
                continue
            scope = "dev" if meta.get("dev") else "optional" if meta.get("optional") else "required"
            components.append(
                Component(
                    name=name, ecosystem=Ecosystem.NPM, version=version, spec=version,
                    source_file=str(path), scope=scope,
                )
            )
    else:  # lockfileVersion 1: nested "dependencies" tree
        def walk(deps: dict) -> None:
            for name, meta in deps.items():
                version = meta.get("version", "")
                if version and _EXACT_SEMVER.match(version):
                    components.append(
                        Component(
                            name=name, ecosystem=Ecosystem.NPM, version=version, spec=version,
                            source_file=str(path), scope="dev" if meta.get("dev") else "required",
                        )
                    )
                walk(meta.get("dependencies") or {})

        walk(data.get("dependencies") or {})

    # The same package@version can appear at multiple tree paths.
    seen: set[tuple[str, str | None]] = set()
    unique = []
    for c in components:
        if (c.name, c.version) not in seen:
            seen.add((c.name, c.version))
            unique.append(c)
    return unique
