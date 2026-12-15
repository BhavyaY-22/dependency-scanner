#Parser for pip requirements files

from __future__ import annotations

import re
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from depsentry.models import Component, Ecosystem

# Lines starting with these are pip options, not requirements.
_OPTION_PREFIXES = (
    "-r", "--requirement", "-c", "--constraint",
    "-i", "--index-url", "--extra-index-url", "-f", "--find-links",
    "--no-binary", "--only-binary", "--prefer-binary", "--pre",
    "--trusted-host", "--use-feature", "--no-index",
)
_EDITABLE_PREFIXES = ("-e", "--editable")
# Per-requirement options pip accepts after the specifier (hashes, etc.)
_TRAILING_OPTION = re.compile(r"\s+--(hash|config-settings|global-option)[=\s]\S+")
_INLINE_COMMENT = re.compile(r"\s+#.*$")


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Join backslash continuations, returning (first_line_number, content)."""
    lines: list[tuple[int, str]] = []
    buffer, start = "", 0
    for lineno, raw in enumerate(text.splitlines(), start=1):
        if not buffer:
            start = lineno
        stripped = raw.rstrip()
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        buffer += stripped
        lines.append((start, buffer))
        buffer = ""
    if buffer:
        lines.append((start, buffer))
    return lines


def _exact_version(req: Requirement) -> str | None:
    """Return the pinned version if the specifier is a single exact pin."""
    specs = list(req.specifier)
    if len(specs) != 1:
        return None
    spec = specs[0]
    if spec.operator in ("==", "===") and "*" not in spec.version:
        return spec.version
    return None


def parse_requirements(path: str | Path) -> list[Component]:
    path = Path(path)
    components: list[Component] = []
    for lineno, line in _logical_lines(path.read_text(encoding="utf-8")):
        line = _INLINE_COMMENT.sub("", line).strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(_EDITABLE_PREFIXES):
            continue  # local/VCS editable installs: not resolvable against a registry
        if line.startswith(_OPTION_PREFIXES):
            continue
        line = _TRAILING_OPTION.sub("", line).strip()

        try:
            req = Requirement(line)
        except InvalidRequirement:

            continue

        name = canonicalize_name(req.name)
        if req.url:
            components.append(
                Component(
                    name=name, ecosystem=Ecosystem.PYPI, version=None, spec=req.url,
                    source_file=str(path), line=lineno,
                    note="direct URL dependency; not checked against the registry",
                    registry=False,
                )
            )
            continue

        components.append(
            Component(
                name=name,
                ecosystem=Ecosystem.PYPI,
                version=_exact_version(req),
                spec=str(req.specifier),
                source_file=str(path),
                line=lineno,
                note=f"marker: {req.marker}" if req.marker else None,
            )
        )
    return _dedupe(components)


def _dedupe(components: list[Component]) -> list[Component]:

    seen: set[tuple[str, str | None]] = set()
    out = []
    for c in components:
        if (c.name, c.version) in seen:
            continue
        seen.add((c.name, c.version))
        out.append(c)
    return out
