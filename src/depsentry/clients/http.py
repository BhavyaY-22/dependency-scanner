#Shared async HTTP base with retry/backoff for transient failures

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from depsentry import __version__

RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})


class APIError(RuntimeError):
    pass


class NotFound(APIError):
    pass


class RetryingClient:
    error_class: type[APIError] = APIError

    def __init__(self, *, concurrency: int = 10, timeout: float = 30.0, max_retries: int = 3):
        self.semaphore = asyncio.Semaphore(concurrency)
        self.max_retries = max_retries
        self._client = httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=True,
            headers={"User-Agent": f"depsentry/{__version__} (+supply-chain scanner)"},
        )

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._client.aclose()

    async def _request(self, method: str, url: str, **kwargs: Any) -> Any:
        """Return parsed JSON. Raises NotFound on 404, `error_class` on other failures."""
        for attempt in range(self.max_retries + 1):
            try:
                resp = await self._client.request(method, url, **kwargs)
            except httpx.TransportError as exc:
                if attempt == self.max_retries:
                    raise self.error_class(f"Network error calling {url}: {exc}") from exc
            else:
                if resp.status_code == 200:
                    return resp.json()
                if resp.status_code == 404:
                    raise NotFound(url)
                if resp.status_code not in RETRYABLE_STATUS or attempt == self.max_retries:
                    raise self.error_class(f"HTTP {resp.status_code} from {url}")
                retry_after = resp.headers.get("Retry-After", "")
                if retry_after.isdigit():
                    await asyncio.sleep(min(int(retry_after), 30))
                    continue
            await asyncio.sleep(0.5 * 2**attempt)
        raise self.error_class(f"Exhausted retries for {url}")  # pragma: no cover
