"""GitHub-flavoured Markdown report, sized for a PR comment or job summary."""

from __future__ import annotations

from depsentry.models import ScanResult, Severity

_BADGE = {
    Severity.CRITICAL: "🔴 Critical",
    Severity.HIGH: "🟠 High",
    Severity.MEDIUM: "🟡 Medium",
    Severity.LOW: "🔵 Low",
    Severity.UNKNOWN: "⚪ Unknown",
}


_ORDER = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.UNKNOWN)


def _esc(text: str) -> str:
    """Keep table cells intact: pipes and newlines would break the row."""
    return text.replace("|", "\\|").replace("\n", " ").strip()


def render(result: ScanResult, *, title: str = "depsentry scan") -> str:
    vuln_counts = result.severity_counts()
    n_findings = sum(len(r.findings) for r in result.results)
    lines = [
        f"## {title}",
        "",
        f"**`{result.source_file}`** ({result.ecosystem.value}): "
        f"{len(result.components)} dependencies, "
        f"{sum(vuln_counts.values())} known vulnerabilities, {n_findings} supply-chain findings",
        "",
    ]

    if result.errors:
        lines += [f"> [!WARNING]\n> {_esc(e)}" for e in result.errors] + [""]

    lines += [
        "| Critical | High | Medium | Low | Unknown |",
        "|:---:|:---:|:---:|:---:|:---:|",
        "| " + " | ".join(str(vuln_counts[s]) for s in _ORDER) + " |",
        "",
    ]

    flagged = [(r.component, f) for r in result.flagged for f in r.findings]
    if flagged:
        flagged.sort(key=lambda cf: (-cf[1].severity.rank, cf[0].name))
        lines += [
            "### Supply-chain findings",
            "",
            "| Severity | Package | Finding | Why |",
            "|---|---|---|---|",
        ]
        for comp, f in flagged:
            why = "<br>".join(_esc(r) for r in f.reasons)
            lines.append(
                f"| {_BADGE[f.severity]} | `{comp.name}` | {_esc(f.message)} | {why} |"
            )
        lines.append("")

    vulns = [(r.component, v) for r in result.vulnerable for v in r.vulnerabilities]
    if vulns:
        vulns.sort(key=lambda cv: (-cv[1].severity.rank, -(cv[1].cvss_score or 0), cv[0].name))
        lines += [
            "### Vulnerabilities",
            "",
            "| Severity | Package | Installed | Advisory | Fixed in | Summary |",
            "|---|---|---|---|---|---|",
        ]
        for comp, v in vulns:
            score = f" ({v.cvss_score:.1f})" if v.cvss_score is not None else ""
            link = f"[{v.display_id}](https://osv.dev/vulnerability/{v.id})"
            fixed = ", ".join(f"`{x}`" for x in v.fixed_versions) or "no fix yet"
            lines.append(
                f"| {_BADGE[v.severity]}{score} | `{comp.name}` | `{comp.version}` | {link} "
                f"| {fixed} | {_esc(v.summary)} |"
            )
        lines.append("")
    elif not result.errors:
        lines += ["✅ No known vulnerabilities in pinned dependencies.", ""]

    if result.unpinned:
        lines += [
            "<details>",
            f"<summary>⚠️ {len(result.unpinned)} unpinned or non-registry dependencies "
            "(not checked for vulnerabilities)</summary>",
            "",
        ]
        for c in result.unpinned:
            spec = c.spec or "any version"
            lines.append(f"- `{c.name}` {_esc(spec)}" + (f": {_esc(c.note)}" if c.note else ""))
        lines += ["", "</details>", ""]

    return "\n".join(lines)
