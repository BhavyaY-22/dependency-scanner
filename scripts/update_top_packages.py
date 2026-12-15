#!/usr/bin/env python3
#Refresh the bundled popular-package lists used for typosquat detection

from __future__ import annotations

import argparse
import io
import json
import re
import tarfile
from datetime import datetime, timezone
from pathlib import Path

import httpx
from packaging.utils import canonicalize_name

DATA_DIR = Path(__file__).resolve().parents[1] / "src" / "depsentry" / "data"
PYPI_SOURCE = (
    "https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/top-pypi-packages.min.json"
)
NPM_META = "https://registry.npmjs.org/npm-high-impact/latest"


def fetch_pypi(client: httpx.Client, limit: int) -> dict:
    data = client.get(PYPI_SOURCE).raise_for_status().json()
    names: list[str] = []
    for row in data["rows"]:
        name = canonicalize_name(row["project"])
        if name not in names:
            names.append(name)
        if len(names) >= limit:
            break
    return {"source": PYPI_SOURCE, "source_updated": data.get("last_update"), "packages": names}


def fetch_npm(client: httpx.Client, limit: int) -> dict:

    meta = client.get(NPM_META).raise_for_status().json()
    tarball = client.get(meta["dist"]["tarball"]).raise_for_status().content
    lists = {}
    with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as tar:
        for key in ("top-download", "top-dependent"):
            member = tar.extractfile(f"package/lib/{key}.js")
            assert member is not None
            lists[key] = re.findall(r"^\s*'([^']+)',?$", member.read().decode(), flags=re.MULTILINE)

    best_rank: dict[str, int] = {}
    for names in lists.values():
        for rank, name in enumerate(names, start=1):
            best_rank[name] = min(best_rank.get(name, rank), rank)
    merged = sorted(best_rank, key=lambda n: (best_rank[n], n))[:limit]
    return {
        "source": f"npm-high-impact@{meta['version']} (top-download + top-dependent, best rank)",
        "source_updated": None,
        "packages": merged,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=5000)
    args = parser.parse_args()

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: UP017
    with httpx.Client(timeout=60, follow_redirects=True) as client:
        for eco, fetch in (("pypi", fetch_pypi), ("npm", fetch_npm)):
            payload = {"generated": generated, **fetch(client, args.limit)}
            out = DATA_DIR / f"top_{eco}.json"
            out.write_text(json.dumps(payload, indent=0) + "\n", encoding="utf-8")
            print(f"{out.name}: {len(payload['packages'])} packages from {payload['source']}")


if __name__ == "__main__":
    main()
