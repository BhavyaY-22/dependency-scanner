"""Human-readable terminal output using rich."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from depsentry.models import ScanResult, Severity

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.UNKNOWN: "dim",
}


def _severity_text(sev: Severity) -> Text:
    return Text(f" {sev.value.upper()} ", style=SEVERITY_STYLE[sev])


def render(result: ScanResult, console: Console | None = None, *, verbose: bool = False) -> None:
    console = console or Console()
    counts = result.severity_counts()
    total_vulns = sum(counts.values())
    total_findings = sum(len(r.findings) for r in result.results)
    pinned = sum(1 for c in result.components if c.pinned)

    summary = Text()
    summary.append(f"{result.source_file}", style="bold")
    summary.append(f"  ({result.ecosystem.value})\n")
    summary.append(f"{len(result.components)} dependencies, {pinned} pinned, ")
    summary.append(f"{len(result.vulnerable)} vulnerable, {total_vulns} advisories, ")
    summary.append(f"{total_findings} supply-chain findings\n")
    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.UNKNOWN):
        summary.append(f"{sev.value}: ", style="dim")
        summary.append(f"{counts[sev]}  ", style=SEVERITY_STYLE[sev] if counts[sev] else "dim")
    console.print(Panel(summary, title="depsentry", border_style="blue"))

    for err in result.errors:
        console.print(f"[bold red]error:[/] {err}")

    if result.vulnerable:
        table = Table(title="Vulnerabilities", show_lines=False, header_style="bold")
        # IDs, names and versions must stay copy-pasteable; only the summary may wrap.
        table.add_column("Severity", no_wrap=True)
        table.add_column("Package", no_wrap=True)
        table.add_column("Installed", no_wrap=True)
        table.add_column("ID", no_wrap=True, min_width=14)
        table.add_column("Fixed in", no_wrap=True)
        table.add_column("Summary", overflow="fold", ratio=1)

        rows = [
            (r.component, v) for r in result.vulnerable for v in r.vulnerabilities
        ]
        rows.sort(key=lambda cv: (-cv[1].severity.rank, -(cv[1].cvss_score or 0), cv[0].name))
        for comp, vuln in rows:
            score = f" {vuln.cvss_score:.1f}" if vuln.cvss_score is not None else ""
            sev = _severity_text(vuln.severity)
            sev.append(score)
            table.add_row(
                sev,
                comp.name,
                comp.version or "",
                vuln.display_id,
                ", ".join(vuln.fixed_versions) or "[dim]no fix[/]",
                vuln.summary,
            )
        console.print(table)
    elif not result.errors:
        console.print("[green]No known vulnerabilities in pinned dependencies.[/]")

    if result.flagged:
        findings = Table(title="Supply-chain findings", header_style="bold")
        findings.add_column("Severity", no_wrap=True)
        findings.add_column("Package", no_wrap=True)
        # Let both text columns share space; an unwrapped "Finding" starves "Why".
        findings.add_column("Finding", ratio=2, min_width=24)
        findings.add_column("Why", ratio=3, min_width=30)
        rows = [(r.component, f) for r in result.flagged for f in r.findings]
        rows.sort(key=lambda cf: (-cf[1].severity.rank, cf[0].name))
        for comp, f in rows:
            findings.add_row(
                _severity_text(f.severity), comp.name, f.message,
                "\n".join(f"• {reason}" for reason in f.reasons),
            )
        console.print(findings)

    unpinned = result.unpinned
    if unpinned:
        console.print(
            f"\n[yellow]⚠ {len(unpinned)} unpinned or non-registry dependencies "
            "(not checked for vulnerabilities):[/]"
        )
        shown = unpinned if verbose else unpinned[:10]
        for c in shown:
            spec = c.spec or "(any version)"
            note = f" [dim]- {c.note}[/]" if c.note else ""
            console.print(f"  • {c.name} [dim]{spec}[/]{note}")
        if len(unpinned) > len(shown):
            console.print(f"  [dim]... and {len(unpinned) - len(shown)} more (use --verbose)[/]")
