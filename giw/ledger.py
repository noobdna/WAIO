"""giw/ledger.py -- Evidence Ledger.

Append-only, local-disk JSON Lines store for IncidentRecords and
CorrelationResults. "Append-only" is enforced mechanically, not just by
convention: `record()` and `record_correlation()` only ever open the
ledger file in append mode and write one new line, never rewrite existing
lines. The only way an existing entry's interpretation changes is via
`annotate()`, which appends a NEW annotation record referencing the
original by id -- the original line is never touched, so the full history
of what GIW observed and when a human changed their assessment is always
reconstructable.

No network I/O of any kind happens in this module. That is a deliberate,
testable property -- see tests/giw/test_ledger.py -- not just a comment:
this module imports nothing from `urllib`, `socket`, `http`, or any
project networking helper, and SECURITY.md documents this as the module
responsible for guaranteeing "collected incident data never leaves this
machine automatically".
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from giw.correlation import FORBIDDEN_CAUSES
from giw.models import CorrelationResult, IncidentRecord

DEFAULT_LEDGER_PATH = Path(__file__).resolve().parent / "data" / "ledger.jsonl"


class LedgerPolicyError(RuntimeError):
    pass


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class EvidenceLedger:
    def __init__(self, path: Path = DEFAULT_LEDGER_PATH):
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        if not self._path.exists():
            self._path.touch()

    # -- writes -----------------------------------------------------------

    def record_incident(self, incident: IncidentRecord) -> None:
        self._append({"entry_type": "incident", "recorded_at": _now_iso(), **asdict(incident)})

    def record_correlation(self, correlation: CorrelationResult) -> None:
        self._append(
            {"entry_type": "correlation", "recorded_at": _now_iso(), **asdict(correlation)}
        )

    def annotate(
        self,
        target_id: str,
        reviewer: str,
        cause: str | None = None,
        note: str = "",
    ) -> None:
        """The ONLY path in this entire package through which a human may
        assign a cause including an attack-related one (e.g. 'cyberattack'
        after an out-of-band investigation confirms it). Requires a named
        reviewer and is recorded as its own append-only entry, never as a
        mutation of the original record."""
        if not reviewer:
            raise LedgerPolicyError("annotate() requires a non-empty reviewer identity")
        if cause:
            lowered = cause.lower()
            # Attack-related causes are allowed here -- this is the human
            # path -- but still must be explicit, not accidentally typo'd
            # from automation; log it loudly in the entry itself.
            is_attack_label = any(f in lowered for f in FORBIDDEN_CAUSES)
            self._append(
                {
                    "entry_type": "annotation",
                    "recorded_at": _now_iso(),
                    "target_id": target_id,
                    "reviewer": reviewer,
                    "cause": cause,
                    "is_attack_label": is_attack_label,
                    "note": note,
                    "human_reviewed": True,
                }
            )
        else:
            self._append(
                {
                    "entry_type": "annotation",
                    "recorded_at": _now_iso(),
                    "target_id": target_id,
                    "reviewer": reviewer,
                    "note": note,
                    "human_reviewed": True,
                }
            )

    def _append(self, entry: dict) -> None:
        line = json.dumps(entry, ensure_ascii=False, sort_keys=True)
        # Append-mode, flush+fsync so a crash right after this call cannot
        # silently lose an entry that record_*() callers believe is durable.
        with open(self._path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    # -- reads (read-only; never mutate the file) --------------------------

    def read_all(self) -> Iterator[dict]:
        if not self._path.exists():
            return
        with open(self._path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    yield json.loads(line)

    def read_incidents(self) -> list[dict]:
        return [e for e in self.read_all() if e.get("entry_type") == "incident"]

    def read_correlations(self) -> list[dict]:
        return [e for e in self.read_all() if e.get("entry_type") == "correlation"]

    def read_annotations(self, target_id: str | None = None) -> list[dict]:
        entries = [e for e in self.read_all() if e.get("entry_type") == "annotation"]
        if target_id is not None:
            entries = [e for e in entries if e.get("target_id") == target_id]
        return entries


def atomic_write_json(path: Path, data: dict) -> None:
    """Helper for any future snapshot-style writer in this package (e.g. a
    'last run' state file): same temp-file + os.replace discipline used
    elsewhere in WAIO (see security/incident_learning/global_patrol_report.py),
    so a crash mid-write never corrupts the previous good snapshot."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.remove(tmp_name)
        raise
