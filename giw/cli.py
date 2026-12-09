"""giw/cli.py -- MVP pipeline runner: collect -> normalize -> classify ->
correlate -> record to the Evidence Ledger.

Defaults to MockCollector / LocalFixtureCollector (no network access) --
real HTTP collection requires the explicit --live flag, which is not
wired to any scheduler/LaunchAgent by this MVP (that integration is
deliberately out of scope; see README.md "Not done yet").

Usage:
    python3 -m giw.cli --fixture tests/giw/fixtures/sample_items.json
    python3 -m giw.cli --live jp-jpcert jp-ipa   # opt-in real fetch
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from giw.classifier import Classifier
from giw.collector import HttpCollector, LocalFixtureCollector
from giw.correlation import CorrelationEngine
from giw.ledger import EvidenceLedger
from giw.normalizer import Normalizer
from giw.registry import SourceRegistry


def run_pipeline(raw_items, registry: SourceRegistry, ledger: EvidenceLedger) -> int:
    normalizer = Normalizer(registry)
    classifier = Classifier()
    engine = CorrelationEngine(registry)

    records = normalizer.normalize_all(raw_items)
    records = classifier.classify_all(records)

    for record in records:
        ledger.record_incident(record)

    correlations = engine.correlate(records)
    for correlation in correlations:
        ledger.record_correlation(correlation)

    print(f"Normalized {len(records)} incident(s); found {len(correlations)} cross-region correlation(s).")
    for c in correlations:
        conf = c.confidence.score if c.confidence else 0.0
        print(f"  {c.correlation_id}: cause={c.assessed_cause} confidence={conf:.2f} ({len(c.incident_ids)} incidents)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GIW MVP pipeline runner (read-only).")
    parser.add_argument("--fixture", type=Path, help="Local JSON fixture file to collect from (default mode).")
    parser.add_argument(
        "--live",
        nargs="+",
        metavar="SOURCE_ID",
        help="Opt-in: fetch these source_ids over real HTTP via the Official Source Registry.",
    )
    parser.add_argument("--ledger-path", type=Path, default=None, help="Override the Evidence Ledger file path.")
    args = parser.parse_args(argv)

    registry = SourceRegistry.load()
    ledger = EvidenceLedger(args.ledger_path) if args.ledger_path else EvidenceLedger()

    if args.live:
        collector = HttpCollector(registry)
        raw_items = collector.collect(args.live)
    elif args.fixture:
        raw_items = LocalFixtureCollector(args.fixture).collect()
    else:
        parser.error("one of --fixture or --live is required")
        return 2

    return run_pipeline(raw_items, registry, ledger)


if __name__ == "__main__":
    sys.exit(main())
