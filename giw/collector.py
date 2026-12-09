"""giw/collector.py -- Public Incident Collector.

Two collector implementations:

  MockCollector / LocalFixtureCollector
      Read from an in-memory list or a local JSON fixture file. No network
      access at all. This is the default used by the CLI (cli.py) and by
      every automated test -- per the GIW working rules, tests run against
      mock/local data, not live sources.

  HttpCollector
      Real, read-only GET-only fetcher, gated by the Official Source
      Registry (registry.py): it refuses to request any host not present
      in the registry. No POST/PUT/DELETE. No credentials, cookies, or
      auth headers are ever sent. No automated retry storm: one request
      per source per call, a hard timeout, and a minimum interval enforced
      between calls to the same source. This class is opt-in -- nothing in
      this package instantiates it automatically.

Neither collector ever sends data anywhere; both only produce RawItem
objects for the Normalizer to consume. See giw/SECURITY.md.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from giw.models import RawItem
from giw.registry import SourceRegistry


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class CollectorError(RuntimeError):
    pass


class MockCollector:
    """In-memory collector: returns exactly the RawItems it was given."""

    def __init__(self, items: list[RawItem]):
        self._items = items

    def collect(self) -> list[RawItem]:
        return list(self._items)


class LocalFixtureCollector:
    """Loads RawItems from a local JSON fixture file (no network I/O).

    Fixture format: {"items": [{"source_id": ..., "fetched_at": ..., "url":
    ..., "title": ..., "raw_text": ..., "raw_payload": {...}}, ...]}
    """

    def __init__(self, fixture_path: Path):
        self._path = Path(fixture_path)

    def collect(self) -> list[RawItem]:
        data = json.loads(self._path.read_text(encoding="utf-8"))
        items = []
        for entry in data.get("items", []):
            items.append(
                RawItem(
                    source_id=entry["source_id"],
                    fetched_at=entry.get("fetched_at", _now_iso()),
                    url=entry.get("url", ""),
                    title=entry.get("title", ""),
                    raw_text=entry.get("raw_text", ""),
                    raw_payload=entry.get("raw_payload"),
                )
            )
        return items


@dataclass
class HttpCollectorConfig:
    timeout_seconds: float = 10.0
    min_interval_seconds: float = 5.0  # minimum time between two fetches of the same source
    user_agent: str = "WAIO-GIW/0.1 (+read-only incident watch; no automated action)"
    max_response_bytes: int = 2_000_000


class HttpCollector:
    """Real, read-only, registry-gated collector. Opt-in; not used by tests."""

    def __init__(self, registry: SourceRegistry, config: HttpCollectorConfig | None = None):
        self._registry = registry
        self._config = config or HttpCollectorConfig()
        self._last_fetch_at: dict[str, float] = {}

    def collect_one(self, source_id: str) -> RawItem:
        source = self._registry.get(source_id)
        if source is None:
            raise CollectorError(f"source_id '{source_id}' is not in the Official Source Registry")

        host = urlparse(source.url).hostname or ""
        if not self._registry.is_host_allowed(host):
            # Defensive double-check: even if `source` resolved above, the
            # registry's own host-allowlist is the thing collector.py's
            # contract promises callers it enforces.
            raise CollectorError(f"host '{host}' is not in the Official Source Registry allowlist")

        self._respect_rate_limit(source_id)

        request = urllib.request.Request(
            source.url,
            method="GET",
            headers={"User-Agent": self._config.user_agent},
        )
        try:
            with urllib.request.urlopen(request, timeout=self._config.timeout_seconds) as response:
                body = response.read(self._config.max_response_bytes + 1)
        except urllib.error.URLError as exc:
            raise CollectorError(f"fetch failed for '{source_id}': {exc}") from exc

        if len(body) > self._config.max_response_bytes:
            raise CollectorError(f"response for '{source_id}' exceeded max_response_bytes")

        text = body.decode("utf-8", errors="replace")
        self._last_fetch_at[source_id] = time.monotonic()

        return RawItem(
            source_id=source_id,
            fetched_at=_now_iso(),
            url=source.url,
            title=source.name,
            raw_text=text,
        )

    def collect(self, source_ids: list[str]) -> list[RawItem]:
        return [self.collect_one(sid) for sid in source_ids]

    def _respect_rate_limit(self, source_id: str) -> None:
        last = self._last_fetch_at.get(source_id)
        if last is None:
            return
        elapsed = time.monotonic() - last
        if elapsed < self._config.min_interval_seconds:
            time.sleep(self._config.min_interval_seconds - elapsed)
