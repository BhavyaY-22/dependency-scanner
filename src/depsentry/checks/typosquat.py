#Typosquat candidate detection against a bundled index of popular packages

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import cache
from importlib.resources import files

from rapidfuzz import process
from rapidfuzz.distance import DamerauLevenshtein

from depsentry.models import Ecosystem

TARGET_TOP_N = 5000
COMBO_TARGET_TOP_N = 1000


SUSPICIOUS_AFFIXES = frozenset({
    "py", "python", "python3", "py3", "js", "node", "nodejs", "npm",
    "dev", "lib", "sdk", "api", "official", "secure", "security", "safe",
    "fix", "fixed", "patch", "update", "updated", "latest", "new", "pro", "plus",
    "util", "utils", "tool", "tools", "helper", "helpers", "core", "cli", "v2",
})

_SEPARATORS = re.compile(r"[-_.]")
_HOMOGLYPHS = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("i", "l"))


@dataclass(frozen=True)
class SquatMatch:
    target: str
    target_rank: int  # 1-based popularity rank of the impersonated package
    technique: str  # separator | homoglyph | typo | combosquat
    detail: str

    @property
    def is_combo(self) -> bool:
        return self.technique == "combosquat"


def _collapse(name: str) -> str:
    return _SEPARATORS.sub("", name.lower())


def _deglyph(name: str) -> str:
    out = _collapse(name)
    for src, dst in _HOMOGLYPHS:
        out = out.replace(src, dst)
    return out


def is_family_sibling(name: str, target: str) -> bool:

    if name.startswith("@") and target.startswith("@"):
        return name.split("/", 1)[0] == target.split("/", 1)[0]
    a, b = _SEPARATORS.split(name.lower()), _SEPARATORS.split(target.lower())
    if len(a) == len(b) >= 2 and a[:-1] == b[:-1]:
        dist = DamerauLevenshtein.distance(a[-1], b[-1])
        return dist / max(len(a[-1]), len(b[-1])) >= 0.25
    return False


def _max_distance(name: str) -> int:
    # Short names are too dense: 'six' is one edit from dozens of real packages.
    if len(name) < 5:
        return 0
    return 1 if len(name) < 10 else 2


class PopularIndex:
    def __init__(self, names: list[str], ecosystem: Ecosystem) -> None:
        self.ecosystem = ecosystem
        self.names = names[:TARGET_TOP_N]
        self.rank = {n: i + 1 for i, n in enumerate(self.names)}
        # normalized form -> highest-ranked popular name producing it
        self._collapsed: dict[str, str] = {}
        self._deglyphed: dict[str, str] = {}
        for n in self.names:
            self._collapsed.setdefault(_collapse(n), n)
            self._deglyphed.setdefault(_deglyph(n), n)

    @classmethod
    @cache
    def load(cls, ecosystem: Ecosystem) -> PopularIndex:
        resource = files("depsentry") / "data" / f"top_{ecosystem.purl_type}.json"
        data = json.loads(resource.read_text(encoding="utf-8"))
        return cls(data["packages"], ecosystem)

    def __contains__(self, name: str) -> bool:
        return name in self.rank

    def match(self, name: str) -> list[SquatMatch]:

        if name in self:
            return []

        matches: list[SquatMatch] = []
        seen: set[str] = set()

        def add(target: str, technique: str, detail: str) -> None:
            if target not in seen and target != name:
                seen.add(target)
                matches.append(SquatMatch(target, self.rank[target], technique, detail))

        if (t := self._collapsed.get(_collapse(name))) is not None:
            add(t, "separator", f"identical to '{t}' ignoring '-', '_' and '.'")

        if (t := self._deglyphed.get(_deglyph(name))) is not None:
            add(t, "homoglyph", f"visually confusable with '{t}'")

        bare = name.split("/", 1)[-1]  # compare npm scoped names by their package part too
        if (limit := _max_distance(bare)) > 0:
            hits = process.extract(
                name, self.names, scorer=DamerauLevenshtein.distance,
                score_cutoff=limit, limit=3,
            )
            for target, dist, _ in sorted(hits, key=lambda h: (h[1], self.rank[h[0]])):
                # avoid "boto3"-style version suffix noise against short targets
                if len(target) >= 4 and not is_family_sibling(name, target):
                    add(target, "typo", f"{int(dist)} edit{'s' * (dist > 1)} from '{target}'")

        for target, affix in self._combo_targets(name):
            add(target, "combosquat", f"'{target}' with added '{affix}'")

        return sorted(matches, key=lambda m: (m.is_combo, m.target_rank))

    def _combo_targets(self, name: str) -> list[tuple[str, str]]:
        tokens = [t for t in _SEPARATORS.split(name.lower().lstrip("@").replace("/", "-")) if t]
        if len(tokens) < 2:
            return []
        out = []
        # split points: everything before/after k tokens is "target", the rest the affix
        for k in range(1, len(tokens)):
            for target_tokens, affix_tokens in (
                (tokens[k:], tokens[:k]),  # python-requests
                (tokens[:k], tokens[k:]),  # requests-secure
            ):
                affix = "-".join(affix_tokens)
                if affix not in SUSPICIOUS_AFFIXES:
                    continue
                target = self._collapsed.get("".join(target_tokens))
                if target and self.rank[target] <= COMBO_TARGET_TOP_N and len(target) >= 4:
                    out.append((target, affix))
        return out
