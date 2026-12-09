# GIW -- WAIO Global Incident Watch (MVP)

GIW watches **public, official** status/incident sources -- Japanese
municipal official sites, JPCERT/CC, IPA, and major cloud/telecom provider
status pages -- and looks for incidents that overlap in time and region.

**The one rule GIW exists to enforce:** a coincidence in timing across
regions is evidence worth recording, never a verdict. GIW never labels a
set of simultaneous outages as a cyberattack on its own. When the cause is
not explicitly stated by a source, it stays `unknown`. See
[SECURITY.md](./SECURITY.md) for how that rule is enforced in code, not
just policy, and [ARCHITECTURE.md](./ARCHITECTURE.md) for the pipeline.

## Status: MVP, not integrated

This is a standalone module. It is **not** wired into any LaunchAgent,
cron job, or the existing `security/incident_learning/` pipeline. Nothing
runs automatically. See "Not done yet" below.

## Quick start

No external dependencies -- pure Python 3 standard library, same
convention as the rest of this repo.

```bash
cd /path/to/WAIO   # your local clone of this repository

# Run the tests (stdlib unittest; no pip install required)
python3 -m unittest discover -s tests/giw -p "test_*.py" -t . -v

# Run the MVP pipeline against local fixture data (no network access)
python3 -m giw.cli --fixture tests/giw/fixtures/sample_items.json

# Serve the read-only dashboard + JSON API (binds 127.0.0.1:8765 by default)
python3 -m giw.api
# then open http://127.0.0.1:8765/ in a browser, or:
curl http://127.0.0.1:8765/api/sources
curl http://127.0.0.1:8765/api/incidents
curl http://127.0.0.1:8765/api/correlations
```

Real (opt-in) collection against a live, registered source:

```bash
python3 -m giw.cli --live jp-jpcert jp-ipa
```

This performs a read-only HTTPS GET to each source's registered URL
(see `giw/config/sources_jp.json`), nothing else. It is never invoked
automatically -- see SECURITY.md.

## Module layout

```
giw/
  models.py       -- shared dataclasses (IncidentRecord, EvidenceItem, CorrelationResult, ...)
  registry.py      -- Official Source Registry (loads + validates giw/config/sources_jp.json)
  collector.py     -- Public Incident Collector (MockCollector / LocalFixtureCollector / HttpCollector)
  normalizer.py    -- Incident Normalizer (raw text -> IncidentRecord)
  classifier.py    -- Incident Classifier (category/severity/cause; never auto-assigns "cyberattack")
  correlation.py   -- Cross-Region Correlation Engine (time+region clustering, evidence, confidence)
  confidence.py    -- Confidence Assessment (explainable weighted scoring)
  ledger.py        -- Evidence Ledger (append-only local JSONL store; no network I/O)
  api.py           -- read-only HTTP API + dashboard server (stdlib http.server)
  cli.py           -- pipeline runner (collect -> normalize -> classify -> correlate -> record)
  config/sources_jp.json -- seed Official Source Registry
  dashboard/index.html   -- static read-only dashboard page
tests/giw/         -- unittest suite + tests/giw/fixtures/*.json (mock/local data only)
```

## Extending the source registry

Add entries to `giw/config/sources_jp.json` (or create a second file, e.g.
`sources_overseas.json`, and pass it alongside the default to
`SourceRegistry.load((path_a, path_b))`). Every entry must have an
`https://` URL and a `reliability` in `[0.0, 1.0]` -- see `registry.py`'s
`_validate_entry()` for the full schema. The seed file deliberately does
**not** hard-code individual municipality URLs (~1,700 municipalities in
Japan, independently changing page structures); add them as a real
deployment requires, and verify each URL works before enabling collection
against it.

## Not done yet (explicitly out of scope for this MVP)

- No LaunchAgent / cron wiring -- nothing runs on a schedule.
- No production integration with `security/incident_learning/` or any
  other existing WAIO module.
- No per-municipality source entries beyond the national-level starter
  set (see `config/sources_jp.json`'s own comment).
- No automated attack determination, blocking, or external notification
  of any kind -- see SECURITY.md. This is a read-only, human-in-the-loop
  tool by design, not an autonomous responder.
- The timestamp extraction in `normalizer.py` handles two common formats
  (ISO-8601 and a Japanese `YYYY年M月D日 H時M分` form); a real deployment
  ingesting more source formats will need to extend
  `_TIMESTAMP_PATTERNS`.

## Known limitations

- `HttpCollector` fetches one page per source and treats the whole page
  body as `raw_text` for the Normalizer to regex-search; it does not
  parse HTML/RSS structure. A real deployment will likely want
  source-specific scrapers upstream of `RawItem` construction.
- The correlation window (`DEFAULT_WINDOW_MINUTES = 60`) and the
  confidence formula's constants (`confidence.py`) are reasonable MVP
  defaults, not tuned against real incident history.
