#!/usr/bin/env python3
#Measure detection quality against live registries

from __future__ import annotations

import argparse
import asyncio
import collections
import re
import sys

import httpx
from packaging.utils import canonicalize_name

from depsentry.checks.supply_chain import assess
from depsentry.checks.typosquat import PopularIndex
from depsentry.clients.registry import RegistryClient
from depsentry.models import Component, Ecosystem, Severity

PYPI_TOP = "https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/top-pypi-packages.min.json"
NPM_META = "https://registry.npmjs.org/npm-high-impact/latest"

# Known-bad: (ecosystem, name, why). Kept small and verifiable.
KNOWN_BAD = [
    (Ecosystem.NPM, "crossenv", "2017 credential-stealing typosquat of cross-env"),
    (Ecosystem.NPM, "electorn", "typosquat of electron, removed by npm"),
    (Ecosystem.NPM, "lodahs", "typosquat of lodash, removed by npm"),
    (Ecosystem.PYPI, "reqeusts", "unregistered look-alike of requests"),
    (Ecosystem.PYPI, "pythondateutil", "unregistered look-alike of python-dateutil"),
    (Ecosystem.PYPI, "colourama", "look-alike of colorama"),
    (Ecosystem.PYPI, "beautifulsoup", "old package confusable with beautifulsoup4"),
]
GATING = Severity.HIGH  # what a CI gate would typically block on


async def long_tail(client: httpx.AsyncClient, eco: Ecosystem, n: int) -> list[str]:
    index = PopularIndex.load(eco)
    if eco is Ecosystem.PYPI:
        rows = (await client.get(PYPI_TOP)).raise_for_status().json()["rows"]
        names = [canonicalize_name(r["project"]) for r in rows]
    else:
        import io
        import tarfile

        meta = (await client.get(NPM_META)).raise_for_status().json()
        blob = (await client.get(meta["dist"]["tarball"])).raise_for_status().content
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
            f = tar.extractfile("package/lib/top-download.js")
            assert f is not None
            names = re.findall(r"^\s*'([^']+)',?$", f.read().decode(), flags=re.MULTILINE)
    return [x for x in names if x not in index][:n]


async def evaluate(names: list[str], eco: Ecosystem, rc: RegistryClient):
    index = PopularIndex.load(eco)
    comps = [Component(name=x, ecosystem=eco, version=None) for x in names]
    metas = await rc.metadata_many(comps)
    return {c.name: assess(c, index.match(c.name), metas[c.key]) for c in comps}


def worst(findings) -> Severity | None:
    return max((f.severity for f in findings), key=lambda s: s.rank) if findings else None


async def main(sample: int) -> int:
    async with httpx.AsyncClient(timeout=60, follow_redirects=True) as http, RegistryClient() as rc:
        print("Detection (known-bad):")
        caught = 0
        for eco, name, why in KNOWN_BAD:
            sev = worst((await evaluate([name], eco, rc))[name])
            ok = sev is not None and sev.rank >= GATING.rank
            caught += ok
            label = sev.value if sev else "-"
            print(f"  {'✓' if ok else '✗'} {eco.value:4} {name:16} {label:9} {why}")
        print(f"  => {caught}/{len(KNOWN_BAD)} flagged at >= {GATING.value}\n")

        top_n = len(PopularIndex.load(Ecosystem.PYPI).names)
        print(f"False positives (legit packages ranked just outside the top {top_n}):")
        for eco in (Ecosystem.PYPI, Ecosystem.NPM):
            names = await long_tail(http, eco, sample)
            results = await evaluate(names, eco, rc)
            by_sev = collections.Counter(worst(f).value for f in results.values() if f)
            gated = [n for n, f in results.items() if f and worst(f).rank >= GATING.rank]
            print(f"  {eco.value:4} n={len(names)}  findings={dict(by_sev)}  "
                  f">= {GATING.value}: {len(gated)} ({len(gated) / len(names):.1%})"
                  + (f"  {gated}" if gated else ""))
    return 0 if caught == len(KNOWN_BAD) else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--sample", type=int, default=300)
    sys.exit(asyncio.run(main(parser.parse_args().sample)))
