# Software supply chain dependency scanner (Depsentry)

> Scan Python and npm dependency manifests for known vulnerabilities **and** supply-chain
> attacks (typosquats, malware takedowns, unregistered "slopsquat" names), then emit a
> CycloneDX SBOM and SARIF for GitHub code scanning.

## Why is this different?

Most dependency scanners answer one question: _does this version have a CVE?_ That misses
the attacks that never get a CVE:

- **Typosquatting:** in 2017, `crossenv` (not `cross-env`) sent developers' environment
  variables, npm credentials included, to an attacker.
- **Slopsquatting:** AI coding assistants sometimes suggest plausible packages that don't
  exist. If nobody has registered the name, an attacker can, then wait for someone to
  paste the suggestion.
- **Dependency confusion:** an internal package name that also resolves on the public index.

Developed because I care about the full attack surface of AI systems, from the
model layer down to the dependencies it runs on.

## Results

Measured against live PyPI and npm with [`scripts/evaluate.py`](scripts/evaluate.py):

|                                                                 | Result                                            |
| --------------------------------------------------------------- | ------------------------------------------------- |
| Known typosquats / malware takedowns / unregistered look-alikes | **7 / 7** flagged at high or above                |
| Legitimate packages ranked #5,001–5,300 (PyPI + npm, n=600)     | **0** flagged at high or above (3 medium, 16 low) |

The false-positive set is deliberately the hardest one available: real packages sitting
just outside the popular-package index, where name similarity is densest.

## Quickstart

```bash
pip install git+https://github.com/BhavyaY-22/dependency-scanner
depsentry scan requirements.txt
depsentry scan package-lock.json --fail-on high --sbom sbom.cdx.json --sarif results.sarif
```

```
                                         Supply-chain findings
┏━━━━━━━━━━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity   ┃ Package       ┃ Finding                            ┃ Why                                ┃
┡━━━━━━━━━━━━╇━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│  CRITICAL  │ reqeusts      │ Not found on PyPI (looks like      │ • unregistered name: anyone can    │
│            │               │ 'requests')                        │ publish it                         │
│            │               │                                    │ • 1 edit from 'requests'           │
│            │               │                                    │ • AI-hallucinated (slopsquatting), │
│            │               │                                    │ internal name (dependency          │
│            │               │                                    │ confusion), or removed             │
│  HIGH      │ beautifulsoup │ Name resembles popular package     │ • 1 edit from 'beautifulsoup4'     │
│            │               │ 'beautifulsoup4' (#110)            │ • only 3 releases                  │
│            │               │                                    │ • no source repository linked      │
└────────────┴───────────────┴────────────────────────────────────┴────────────────────────────────────┘
```

## What it checks

| Check                 | How                                                                       | Severity                                         |
| --------------------- | ------------------------------------------------------------------------- | ------------------------------------------------ |
| Known vulnerabilities | [OSV.dev](https://osv.dev) batch query; CVSS v3/v4 vectors scored locally | from CVSS                                        |
| Removed as malware    | npm's `0.0.x-security` placeholder is the current `latest`                | critical                                         |
| Unregistered name     | 404 from the registry                                                     | high, critical if it resembles a popular package |
| Typosquat             | similarity to the top 5,000 packages (see below) plus registry metadata   | low → critical                                   |
| Suspicious metadata   | brand-new + install scripts, or several red flags together                | low / medium                                     |
| Missing version       | pinned version isn't published (deleted, or from a private index)         | medium                                           |
| Unpinned deps         | ranges, bare names, git/URL deps: reported, never guessed                 | listed                                           |

**Typosquat detection** runs four techniques against a bundled index of popular names:
`separator` (`pythondateutil`), `homoglyph` (`rnatplotlib`), `typo` (Damerau-Levenshtein
distance 1–2, so `reqeusts`), and `combosquat` (`requests-secure`).

A name match only opens the question. **Registry metadata decides the severity:** an
established look-alike (years old, many releases, linked repo) is `low`. Each red flag
(new, ≤3 releases, no repo, install scripts, past takedown) raises it one level.

## GitHub Action

```yaml
permissions:
  contents: read
  security-events: write # for SARIF upload

steps:
  - uses: actions/checkout@<sha> # v7
  - uses: <you>/depsentry@v0.1.0
    with:
      manifest: package-lock.json
      fail-on: high
      sbom: sbom.cdx.json
```

Findings appear in the Security tab and as PR annotations on the exact manifest line,
and a Markdown report goes to the job summary. This repo runs the action on its own
resolved dependency tree in CI ([`ci.yml`](.github/workflows/ci.yml)).

## Outputs and exit codes

| Flag              | Output                                                                                              |
| ----------------- | --------------------------------------------------------------------------------------------------- |
| _(default)_       | Terminal report                                                                                     |
| `--sbom FILE`     | CycloneDX 1.6 JSON, schema-validated before writing. Findings are attached as component properties. |
| `--sarif FILE`    | SARIF 2.1.0 with `security-severity` and stable fingerprints, so alerts don't re-open on every push |
| `--markdown FILE` | GitHub-flavoured report for PR comments / job summaries                                             |

| Exit | Meaning                                                            |
| ---- | ------------------------------------------------------------------ |
| 0    | Nothing at or above `--fail-on` (default `none`: report only)      |
| 1    | Policy failure. This takes priority over 3.                        |
| 2    | Usage error                                                        |
| 3    | Scan incomplete (an API lookup failed). Results shown are partial. |

## Development

```bash
pip install -e ".[dev]"
pytest                          # offline: OSV, PyPI and npm are mocked
pytest -m live                  # real OSV call
python scripts/evaluate.py      # detection / false-positive numbers above (live)
ruff check .
```

## Data sources

- Vulnerabilities: [OSV.dev](https://osv.dev)
- PyPI popularity: [hugovk/top-pypi-packages](https://github.com/hugovk/top-pypi-packages)
- npm popularity: [wooorm/npm-high-impact](https://github.com/wooorm/npm-high-impact) (MIT)
