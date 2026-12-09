# GIW MVP -- Test Report

Run on: 750 (branch `feature/giw-mvp`)
Command: `python3 -m unittest discover -s tests/giw -p "test_*.py" -t . -v`
Python: 3.15.0
Network access during tests: **none** -- every test uses `MockCollector`/
`LocalFixtureCollector`/in-memory fixtures. No real HTTP request was made.

## Result

```
Ran 49 tests in 0.029s

OK
```

All 49 tests pass. Breakdown by module:

| Test file | Tests | Focus |
|---|---|---|
| `test_registry.py` | 7 | Registry loading/validation (https-only, reliability range, duplicate ids, host allowlist) |
| `test_normalizer.py` | 6 | Timestamp extraction (ISO + Japanese date form), region lookup, deterministic ids, `cause` defaults to `unknown` |
| `test_classifier.py` | 11 | Category/cause/severity rules; **explicit tests that attack-adjacent keywords never yield `CATEGORY_CYBERATTACK`** |
| `test_confidence.py` | 7 | Scoring formula: zero-evidence, pure support, counter-evidence reduction/zeroing, source-count bonus, score clamped to `[0,1]` |
| `test_correlation.py` | 10 | Clustering (time window + region-count rules), cause propagation vs. staying `unknown`, **`test_never_assigns_cyberattack`** |
| `test_ledger.py` | 7 | Append-only writes, `annotate()` reviewer requirement and attack-label flagging, **no networking imports in `ledger.py`** |
| `test_pipeline_integration.py` | 1 | Full collect→normalize→classify→correlate→record run against `tests/giw/fixtures/sample_items.json` |

## Integration run output (same fixture)

```
Normalized 5 incident(s); found 2 cross-region correlation(s).
  corr-869032eebd5bcbaf: cause=unknown confidence=0.54 (2 incidents)
  corr-3430b9bd79e39672: cause=scheduled maintenance (source-stated, 定期点検) confidence=0.00 (2 incidents)
```

Interpretation, confirming the intended behavior end-to-end:
- 5 raw fixture items -> 5 normalized incidents (none lost or merged).
- 2 correlation clusters found:
  - A 09:00 JST outage pair (JPCERT/CC + AWS Health, two distinct
    regions) with no stated cause on either side -> `assessed_cause`
    correctly stays `unknown`, confidence 0.54 (moderate: 2 sources,
    no counter-evidence, severity present on neither).
  - A 14:00 JST maintenance pair (NTT East + KDDI, two distinct regions)
    where both sources explicitly stated "定期点検" (scheduled
    maintenance) -> the shared benign cause correctly propagates into
    `assessed_cause`, and because it is also recorded as counter-evidence
    (a known benign shared cause argues against a novel/attack signal),
    confidence correctly drops to 0.00 -- the engine is not "confident
    this is a hidden attack", it is confident this is explained.
  - The 5th fixture item (a lone IPA advisory from a different day) was
    correctly excluded from both clusters (outside any 60-minute window
    and the only incident in its region).
- Neither correlation's `assessed_cause`, nor any incident's `category`,
  contains the word "attack" -- checked by the integration test itself
  (`test_pipeline_integration.py`'s closing assertions), not just by eye.

## Manual smoke tests (outside the automated suite)

- `python3 -m giw.cli --fixture tests/giw/fixtures/sample_items.json
  --ledger-path <tmp>`: ran successfully from the command line (not just
  via direct function call), same output as above.
- `python3 -m giw.api` (port overridden via `GIW_API_PORT` for the test):
  `GET /api/sources` returned all 12 seed registry entries; `GET /` served
  `dashboard/index.html` with HTTP 200; `GET /api/incidents` against a
  fresh, empty ledger correctly returned `[]`. Server was stopped
  afterward; nothing left running.

## Static checks

- `python3 -m py_compile` on every `giw/*.py` file: no errors.
- Self-audit grep for `subprocess`, `os.system`, `sudo`, `guardian`,
  `decision_engine` across `giw/`: zero matches.
