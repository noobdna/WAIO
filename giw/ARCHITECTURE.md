# GIW Architecture

## Pipeline

```
 Official Source     Public Incident      Incident           Incident
   Registry   ------>   Collector   ----> Normalizer  ----->  Classifier
(registry.py)         (collector.py)     (normalizer.py)     (classifier.py)
     |                                                              |
     | (host allowlist)                                             v
     |                                                   Cross-Region
     |                                                 Correlation Engine
     |                                                  (correlation.py)
     |                                                        |
     |                                                        v
     |                                              Confidence Assessment
     |                                                  (confidence.py)
     |                                                        |
     v                                                        v
   read-only                                          Evidence Ledger
   JSON API  <--------------------------------------   (ledger.py, append-only)
   (api.py)
     |
     v
  dashboard/index.html (static, fetches from api.py)
```

Each arrow is a plain Python function call within one process; there is
no message queue, no database server, and no background scheduler in
this MVP. `cli.py` runs the whole left-to-right path once per invocation.

## Data model (`models.py`)

- `SourceRecord` -- one Official Source Registry entry.
- `RawItem` -- exactly what a Collector returns: source id, URL, title,
  raw text/payload, fetch timestamp. No interpretation yet.
- `IncidentRecord` -- the normalized, classified record every later stage
  operates on. `cause` defaults to the module-wide `CAUSE_UNKNOWN`
  sentinel and stays there unless a source explicitly states one.
- `EvidenceItem` -- one fact `supports` or opposes a correlation
  hypothesis, carrying a `weight` confidence.py uses in its scoring.
- `ConfidenceAssessment` -- a `score` (0.0-1.0) plus `rationale` (why) and
  `caveats` (what to watch out for when reading the score).
- `CorrelationResult` -- a cluster of `IncidentRecord`s that overlap in
  time/region, with its evidence, confidence, `assessed_cause` (defaults
  `unknown`), and `human_reviewed` (defaults `False`).

## Why each stage is separate

- **Registry vs. Collector**: the registry is pure configuration + static
  validation (no I/O); the collector is the only place that touches the
  network. Splitting them means the host-allowlist check in
  `HttpCollector` can be unit-tested without ever making a real request,
  and a new source can be added by editing JSON, not code.

- **Normalizer vs. Classifier**: the normalizer's only job is "turn
  source-specific text into the common schema" (timestamp extraction,
  region lookup, id assignment). The classifier's only job is "assign
  category/severity/cause from already-normalized fields". Keeping them
  separate means the one function anyone needs to audit for "does this
  ever decide something is a cyberattack" is `classifier.py`, not a
  tangle of text-munging and policy in one place.

- **Correlation vs. Confidence**: correlation decides *which* incidents
  cluster together and builds the evidence list; confidence turns that
  evidence into a single explainable number. Splitting them means
  `confidence.py` has no idea what a "region" or "incident" even is --
  it only ever sees `EvidenceItem`s and `SourceRecord`s, which makes its
  scoring formula independently testable and reusable if a future
  correlation strategy (e.g. keyword-based rather than time/region) is
  added.

## Cross-Region Correlation Engine (`correlation.py`)

Algorithm, in full:

1. Sort incidents by `observed_at`.
2. Walk the sorted list; for each not-yet-used incident, gather every
   later incident within `window_minutes` (default 60) of it into a
   candidate cluster (rolling window from the earliest member).
3. A candidate cluster only becomes a `CorrelationResult` if it has 2+
   incidents **and** those incidents span 2+ distinct `region` values.
   Same-region clusters are not "cross-region" by this engine's own
   definition and are dropped -- they may still be interesting, but a
   different, not-yet-built module would be the right place for
   single-region pattern detection.
4. Evidence is built deterministically from the cluster's own facts: the
   timing/region overlap itself (supports), whether every member already
   shares one explicitly source-stated cause (counter-evidence -- a
   shared *known benign* cause argues against this being a novel
   signal), differing stated causes (weak counter-evidence), and whether
   any severity was ever assigned (absence is weak counter-evidence).
5. `assessed_cause` is computed by `_sanitize_cause()`, which can only
   ever (a) return `CAUSE_UNKNOWN`, or (b) propagate a cause that was
   *already* identically present on every incident in the cluster. It
   raises `CorrelationPolicyError` if asked to propagate anything
   matching `FORBIDDEN_CAUSES` (`cyberattack`, `cyber attack`, `attack`,
   `nation-state attack`) -- which can only happen if `classifier.py`
   ever starts emitting one of those as a `cause`, which it structurally
   cannot (see `classifier.py`'s own docstring). A module-import-time
   self-check (`_assert_no_forbidden_cause_reachable`) re-verifies this
   contract every time the module is imported, so a future edit to
   `classify_cause()` that reintroduces an attack label would fail
   immediately and loudly, not silently in production.
6. Confidence is delegated to `confidence.assess()`.

## Confidence Assessment (`confidence.py`)

A deliberately simple, explainable weighted sum, not a model:

```
support_weight  = sum(evidence.weight for supporting evidence)
counter_weight  = sum(evidence.weight for counter-evidence) * 1.5
net             = support_weight - counter_weight
if net <= 0: score = 0.0
else:
    base   = net / (net + 1)                       # saturates toward 1.0
    bonus  = min(0.3, 0.075 * (source_count - 1))   # independent-source corroboration
    score  = min(1.0, base * avg_source_reliability + bonus)
```

Counter-evidence is weighted 1.5x relative to supporting evidence by
design: one confirmed "this was scheduled maintenance" fact should
dominate several weak timing coincidences, not merely offset them
one-for-one.

## Evidence Ledger (`ledger.py`)

Append-only JSON Lines file (`giw/data/ledger.jsonl` by default, gitignored
runtime data). `record_incident()` / `record_correlation()` only ever open
the file in append mode -- there is no update/delete path for those entry
types. The only way an existing record's interpretation can change is
`annotate()`, which appends a brand-new `annotation` entry referencing the
original by id; it is also the **only** code path in this entire package
through which a human can assign an attack-related cause (it requires a
named `reviewer` and logs an explicit `is_attack_label` flag when one is
set). The full history -- what was observed, and when a human changed
their assessment -- is always reconstructable by reading the whole file
in order.

## API / Dashboard (`api.py`, `dashboard/index.html`)

A `ThreadingHTTPServer` with a hardcoded endpoint allowlist (`/`,
`/api/sources`, `/api/incidents`, `/api/correlations`) -- the same
discipline `dashboard/serve_dashboard.py` already uses elsewhere in this
repo: no path-derived filesystem access, no directory listing, GET-only,
nothing that can mutate the ledger. `dashboard/index.html` is a static
page that only ever calls these same three endpoints client-side.
