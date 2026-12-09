# GIW Security Notes

## Scope

GIW is a read-only intelligence-gathering module. It has no write access
to anything outside its own `giw/data/` directory, performs no automated
remediation, and sends no automated outbound notifications or third-party
transmissions. This document lists the specific mechanisms that keep that
true, so a reviewer can check the claim against the code rather than the
prose.

## 1. Never auto-labels a cyberattack

- `classifier.py`: `classify_category()` recognizes attack-adjacent
  keywords (`exploit`, `unauthorized access`, `不正アクセス`, `攻撃`, ...)
  but downgrades them to `CATEGORY_ADVISORY` ("worth a human look"), never
  `CATEGORY_CYBERATTACK`. `classify_cause()` only ever returns a specific
  cause string if it matches one of a small, explicit **benign**-cause
  keyword table (scheduled maintenance, fiber cut, power outage); every
  other input stays `CAUSE_UNKNOWN`.
- `correlation.py`: `FORBIDDEN_CAUSES = {"cyberattack", "cyber attack",
  "attack", "nation-state attack"}`. `_sanitize_cause()` raises
  `CorrelationPolicyError` if asked to write any of these into
  `assessed_cause`. A module-import-time self-check
  (`_assert_no_forbidden_cause_reachable`) independently verifies that
  `classifier.classify_cause()` cannot be made to return a forbidden
  cause, so this contract is checked every time the module loads, not
  only when a specific test happens to run.
- `ledger.py`: the **only** path through which a human can record an
  attack-related cause is `EvidenceLedger.annotate()`, which requires a
  non-empty `reviewer` identity and records `is_attack_label` explicitly
  in the entry. It is never called by the automated pipeline (`cli.py`);
  grep the repo for `.annotate(` to confirm its only callers are tests
  and, in a real deployment, a human-operated review tool not yet built.
- Tests: `tests/giw/test_correlation.py::test_never_assigns_cyberattack`
  and `tests/giw/test_classifier.py::test_category_cyberattack_constant_is_unreachable_via_classify_category`
  exist specifically to catch a future regression of this rule.

## 2. Unknown stays unknown

`CAUSE_UNKNOWN` (`models.py`) is the default for `IncidentRecord.cause`
and `CorrelationResult.assessed_cause`. Nothing in the automated pipeline
ever "fills in" a guessed cause from correlation alone --
`correlation.py`'s `_build()` only propagates a cause that every incident
in a cluster *already* carries identically from its own source text.

## 3. Read-only, allowlisted network access

- `collector.py`'s `HttpCollector` only issues `GET` requests (see its
  `urllib.request.Request(..., method="GET", ...)`), never `POST`/`PUT`/
  `DELETE`, and sends no credentials, cookies, or auth headers.
- Before any fetch, it checks `registry.is_host_allowed(host)` against
  the Official Source Registry; a host not present in
  `giw/config/sources_jp.json` (or another file explicitly loaded into
  the registry) cannot be fetched -- `CollectorError` is raised instead.
- `HttpCollector` is never instantiated automatically by this package.
  `cli.py` only uses it when the operator passes `--live SOURCE_ID...`
  explicitly; the default path is `LocalFixtureCollector` / mock data.
- A response size cap (`max_response_bytes`, default 2 MB) and a
  per-source minimum interval (`min_interval_seconds`, default 5s)
  bound both resource use and request rate against any one source.

## 4. No automated blocking, remediation, or external transmission

- No module in `giw/` imports or calls anything from `security/guardian*`,
  `security/decision_engine/`, or any other WAIO enforcement/response
  tool. GIW cannot trigger a block, quarantine, or shutdown even
  indirectly -- it has no code path that calls out to one.
- No module in `giw/` sends email, Slack, webhook, or any other outbound
  notification. The only "output" is (a) the local append-only ledger
  file and (b) the local read-only HTTP API/dashboard, both served from
  and readable only on `127.0.0.1` by default.
- `ledger.py` specifically documents and is tested
  (`tests/giw/test_ledger.py::test_no_networking_imports_in_ledger_module`)
  to contain no `urllib`/`socket`/`http`/`requests` import at all, so the
  module responsible for "what GIW believes happened" cannot itself be
  the thing that leaks that belief anywhere.

## 5. No sudo, no global install, no service registration

Every module here is pure Python 3 standard library -- no `pip install`
is required to run the tests or the pipeline, and nothing in this MVP
creates a LaunchAgent, writes to `/etc`, or otherwise requires elevated
privileges. `giw/api.py`'s server binds `127.0.0.1` by default (override
via `GIW_API_HOST`/`GIW_API_PORT` env vars) and must be started manually;
no LaunchAgent plist is shipped with this MVP (see README.md "Not done
yet").

## 6. Isolation from existing WAIO modules

No file under `giw/` imports from, writes to, or otherwise touches
`security/`, `Takomachi`, `DuCoPA`, `dashboard/` (the existing one), or
any LaunchAgent. `giw/dashboard/` and `giw/api.py` are this module's own,
separate from the repo's existing `dashboard/` directory and
`dashboard/serve_dashboard.py` process. The only repo-level file this
work touched outside `giw/` and `tests/giw/` is `.gitignore` (one new
line, `giw/data/`, matching the existing `security/state/` convention).

## Residual risk / what this MVP does not protect against

- The seed registry's telecom entries point at top-level domains with a
  documented caveat that their actual status sub-page path may have
  moved; an operator who enables `--live` against a stale path will get
  a generic page body, not an incident feed, until the registry entry is
  corrected. This is a data-quality risk, not a security one, but is
  worth listing here since it affects how much trust to place in any one
  source's `reliability` weight.
- `HttpCollector` does not validate TLS certificate pinning beyond
  Python's default `urllib`/`ssl` behavior (standard CA trust store).
  This matches the rest of this repo's HTTP client code and is not a
  new risk introduced by GIW, but is noted for completeness.
