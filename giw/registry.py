"""giw/registry.py -- Official Source Registry.

Loads and validates the list of public, official sources GIW is allowed to
read from (giw/config/sources_jp.json by default). This is the single
allowlist every Collector must consult before making a request -- see
collector.py's HttpCollector, which refuses to fetch any URL whose host is
not covered by a registry entry.

Design notes:
- The seed file (sources_jp.json) covers JPCERT/CC, IPA, and a handful of
  major JP cloud/telecom status pages -- these are stable, well-known
  URLs. The "municipal" entries are intentionally a small, clearly-marked
  STARTER set: individual municipality URLs change often enough that this
  module does not try to hard-code an exhaustive list. Operators are
  expected to extend sources_jp.json (or add a sources_overseas.json,
  loaded the same way) as real deployments require.
- Nothing in this file performs network I/O.
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlparse

from giw.models import SourceRecord

DEFAULT_REGISTRY_PATHS = (
    Path(__file__).resolve().parent / "config" / "sources_jp.json",
)

_VALID_KINDS = {"municipal", "national_gov", "jpcert", "ipa", "cloud_status", "telecom_status"}


class RegistryError(ValueError):
    pass


class SourceRegistry:
    """In-memory, validated view of one or more source registry files."""

    def __init__(self, sources: list[SourceRecord]):
        self._by_id: dict[str, SourceRecord] = {s.source_id: s for s in sources}
        self._by_host: dict[str, list[SourceRecord]] = {}
        for s in sources:
            host = urlparse(s.url).hostname or ""
            self._by_host.setdefault(host.lower(), []).append(s)

    @classmethod
    def load(cls, paths: tuple[Path, ...] = DEFAULT_REGISTRY_PATHS) -> "SourceRegistry":
        records: list[SourceRecord] = []
        seen_ids: set[str] = set()
        for path in paths:
            if not path.exists():
                continue
            raw = json.loads(path.read_text(encoding="utf-8"))
            for entry in raw.get("sources", []):
                record = _validate_entry(entry, path)
                if record.source_id in seen_ids:
                    raise RegistryError(
                        f"duplicate source_id '{record.source_id}' in {path}"
                    )
                seen_ids.add(record.source_id)
                records.append(record)
        return cls(records)

    def all(self) -> list[SourceRecord]:
        return list(self._by_id.values())

    def get(self, source_id: str) -> SourceRecord | None:
        return self._by_id.get(source_id)

    def is_host_allowed(self, host: str) -> bool:
        return host.lower() in self._by_host

    def by_kind(self, kind: str) -> list[SourceRecord]:
        return [s for s in self._by_id.values() if s.kind == kind]

    def by_region_prefix(self, prefix: str) -> list[SourceRecord]:
        return [s for s in self._by_id.values() if s.region.startswith(prefix)]


def _validate_entry(entry: dict, path: Path) -> SourceRecord:
    missing = [k for k in ("source_id", "name", "url", "kind", "region", "reliability") if k not in entry]
    if missing:
        raise RegistryError(f"{path}: source entry missing fields {missing}: {entry!r}")

    kind = entry["kind"]
    if kind not in _VALID_KINDS:
        raise RegistryError(f"{path}: unknown kind '{kind}' (must be one of {_VALID_KINDS})")

    url = entry["url"]
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise RegistryError(f"{path}: source '{entry['source_id']}' url must be https, got {url!r}")

    reliability = float(entry["reliability"])
    if not (0.0 <= reliability <= 1.0):
        raise RegistryError(
            f"{path}: source '{entry['source_id']}' reliability must be in [0,1], got {reliability}"
        )

    return SourceRecord(
        source_id=entry["source_id"],
        name=entry["name"],
        url=url,
        kind=kind,
        region=entry["region"],
        reliability=reliability,
        official=bool(entry.get("official", True)),
        notes=entry.get("notes", ""),
    )
