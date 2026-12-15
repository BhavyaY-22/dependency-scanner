#Tiny on-disk JSON cache keyed by string

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path


class DiskCache:


    def __init__(self, directory: Path | None, ttl: int) -> None:
        self.dir = directory
        self.ttl = ttl
        if self.dir:
            self.dir.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        assert self.dir is not None
        # readable prefix + hash so "@a/b" and "_a_b" can't collide
        safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in key)[:80]
        digest = hashlib.sha256(key.encode()).hexdigest()[:10]
        return self.dir / f"{safe}-{digest}.json"

    def get(self, key: str) -> dict | None:
        if not self.dir:
            return None
        path = self._path(key)
        if not path.exists() or time.time() - path.stat().st_mtime > self.ttl:
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def set(self, key: str, data: dict) -> None:
        if self.dir:
            self._path(key).write_text(json.dumps(data), encoding="utf-8")
