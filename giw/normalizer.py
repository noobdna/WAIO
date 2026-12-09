"""giw/normalizer.py -- Incident Normalizer.

Turns a Collector's RawItem (source-specific, free-text) into the common
IncidentRecord schema every later stage (classifier, correlation, ledger)
relies on. This is the ONLY place allowed to interpret raw_text/raw_payload
-- everything downstream trusts the IncidentRecord fields as already
cleaned up.

Deliberately conservative: when a timestamp or region cannot be confidently
extracted from the raw item, this module falls back to `collected_at` / the
source's registry region rather than guessing a more specific one, and
leaves `cause` at CAUSE_UNKNOWN. Guessing here would quietly contaminate
every downstream confidence score.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone

from giw.models import CAUSE_UNKNOWN, IncidentRecord, RawItem
from giw.registry import SourceRegistry

_TIMESTAMP_PATTERNS = (
    # ISO-8601-ish, e.g. 2026-11-03T10:00:00
    re.compile(r"\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?)\b"),
    # Japanese date form, e.g. 2026年11月3日 10時00分
    re.compile(r"(\d{4})年\s*(\d{1,2})月\s*(\d{1,2})日\s*(\d{1,2})時\s*(\d{1,2})分"),
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _extract_observed_at(raw_text: str, fallback: str) -> str:
    iso_match = _TIMESTAMP_PATTERNS[0].search(raw_text)
    if iso_match:
        return iso_match.group(1)

    jp_match = _TIMESTAMP_PATTERNS[1].search(raw_text)
    if jp_match:
        year, month, day, hour, minute = (int(g) for g in jp_match.groups())
        try:
            return datetime(year, month, day, hour, minute, tzinfo=timezone.utc).isoformat()
        except ValueError:
            pass  # fall through to fallback

    return fallback


class Normalizer:
    def __init__(self, registry: SourceRegistry):
        self._registry = registry

    def normalize(self, raw: RawItem) -> IncidentRecord:
        source = self._registry.get(raw.source_id)
        region = source.region if source else "unknown"

        observed_at = _extract_observed_at(raw.raw_text, fallback=raw.fetched_at)
        title = raw.title.strip() or "(untitled)"

        return IncidentRecord(
            incident_id=IncidentRecord.make_id(raw.source_id, observed_at, title),
            source_id=raw.source_id,
            region=region,
            observed_at=observed_at,
            collected_at=raw.fetched_at or _now_iso(),
            title=title,
            category="unclassified",
            cause=CAUSE_UNKNOWN,
            severity="unknown",
            url=raw.url,
            raw_item_hash=hashlib.sha256(raw.raw_text.encode("utf-8")).hexdigest()[:16],
        )

    def normalize_all(self, raw_items: list[RawItem]) -> list[IncidentRecord]:
        return [self.normalize(item) for item in raw_items]
