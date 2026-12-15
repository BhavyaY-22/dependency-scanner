#Command-line entrypoint

from __future__ import annotations

import asyncio
import logging
from enum import Enum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from depsentry import __version__
from depsentry.clients.osv import DEFAULT_CACHE_DIR, OSVClient
from depsentry.clients.registry import RegistryClient
from depsentry.models import ScanResult, Severity
from depsentry.parsers import UnsupportedManifestError
from depsentry.reporters import console as console_reporter
from depsentry.reporters import cyclonedx, markdown, sarif
from depsentry.scanner import ScanOptions, scan_manifest

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Scan dependency manifests for vulnerabilities and supply-chain risks; emit SBOM/SARIF.",
)
err_console = Console(stderr=True)

EXIT_OK, EXIT_POLICY, EXIT_USAGE, EXIT_INCOMPLETE = 0, 1, 2, 3


class FailOn(str, Enum):
    none = "none"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"depsentry {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool, typer.Option("--version", callback=_version_callback, is_eager=True)
    ] = False,
) -> None:
    pass


def exit_code(result: ScanResult, fail_on: FailOn) -> int:
    """Policy failures win over incomplete scans: if we already know it's bad, say so."""
    if fail_on is not FailOn.none and result.exceeds(Severity(fail_on.value)):
        return EXIT_POLICY
    if result.errors:
        return EXIT_INCOMPLETE
    return EXIT_OK


@app.command()
def scan(
    manifest: Annotated[
        Path,
        typer.Argument(
            exists=True, dir_okay=False, readable=True,
            help="requirements.txt, package.json or package-lock.json",
        ),
    ],
    sbom: Annotated[
        Path | None, typer.Option("--sbom", "-o", help="Write a CycloneDX 1.6 JSON SBOM.")
    ] = None,
    sarif_out: Annotated[
        Path | None, typer.Option("--sarif", help="Write SARIF 2.1.0 for GitHub code scanning.")
    ] = None,
    markdown_out: Annotated[
        Path | None, typer.Option("--markdown", help="Write a Markdown report (PR comments).")
    ] = None,
    fail_on: Annotated[
        FailOn,
        typer.Option(
            "--fail-on", case_sensitive=False,
            help="Exit 1 if any vulnerability or finding is at/above this severity.",
        ),
    ] = FailOn.none,
    no_typosquat: Annotated[
        bool, typer.Option("--no-typosquat", help="Skip name-similarity checks.")
    ] = False,
    no_registry: Annotated[
        bool, typer.Option("--no-registry", help="Skip PyPI/npm metadata lookups.")
    ] = False,
    no_cache: Annotated[
        bool, typer.Option("--no-cache", help="Bypass the on-disk cache.")
    ] = False,
    cache_dir: Annotated[Path, typer.Option(help="Cache directory.")] = DEFAULT_CACHE_DIR,
    osv_url: Annotated[str, typer.Option(hidden=True)] = "https://api.osv.dev",
    pypi_url: Annotated[str, typer.Option(hidden=True)] = "https://pypi.org/pypi",
    npm_url: Annotated[str, typer.Option(hidden=True)] = "https://registry.npmjs.org",
    quiet: Annotated[
        bool, typer.Option("--quiet", "-q", help="No terminal report (files only).")
    ] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v")] = False,
) -> None:
    """Scan a manifest for known vulnerabilities, typosquats and missing packages.

    \b
    Exit codes:
      0  scan completed, nothing at or above --fail-on
      1  policy failure (--fail-on threshold reached)
      2  usage error (e.g. unsupported manifest)
      3  scan incomplete (an API lookup failed)
    """
    logging.basicConfig(level=logging.DEBUG if verbose else logging.WARNING)
    cache = None if no_cache else cache_dir
    options = ScanOptions(typosquat=not no_typosquat, registry=not no_registry)

    async def run() -> ScanResult:
        async with (
            OSVClient(base_url=osv_url, cache_dir=cache) as osv,
            RegistryClient(
                pypi_url=pypi_url, npm_url=npm_url,
                cache_dir=cache / "registry" if cache else None,
            ) as registry,
        ):
            return await scan_manifest(manifest, osv, registry, options)

    try:
        result = asyncio.run(run())
    except UnsupportedManifestError as exc:
        err_console.print(f"[bold red]error:[/] {exc}")
        raise typer.Exit(code=EXIT_USAGE) from exc

    if not quiet:
        console_reporter.render(result, verbose=verbose)

    outputs = (
        (sbom, lambda p: cyclonedx.write(result, p), "CycloneDX SBOM"),
        (sarif_out, lambda p: sarif.write(result, p), "SARIF"),
        (markdown_out, lambda p: p.write_text(markdown.render(result), encoding="utf-8"),
         "Markdown report"),
    )
    for path, writer, label in outputs:
        if path:
            writer(path)
            err_console.print(f"[green]✓[/] {label} written to {path}")

    code = exit_code(result, fail_on)
    if code == EXIT_POLICY:
        err_console.print(f"[bold red]✗ Findings at or above '{fail_on.value}' severity.[/]")
    raise typer.Exit(code=code)


if __name__ == "__main__":
    app()
