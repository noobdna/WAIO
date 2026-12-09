# PQC readiness monitor (WAIO-MASTER-001)

Read-only cryptographic inventory and quantum-migration assessment for one host.

```
pqc.py inventory --out INV.json [--probe-pq-tls] [--cert PATH ...] [--dns-snapshot S --dkim-domain D --dkim-selectors a,b]
pqc.py assess  --inventory INV.json [--out A.json]   # exit 4 if weak algorithms are found
pqc.py roadmap --inventory INV.json [--out R.md]
pqc.py certs PATH ... [--warn-days 30]              # certificate expiration monitor
```

- Never changes configuration. Never opens private keys (only `*.pub`, `authorized_keys`,
  `known_hosts`). Key comments are not stored.
- `--probe-pq-tls` runs a loopback-only TLS 1.3 handshake. The server allows only X25519MLKEM768 and
  must accept a hybrid client and reject a classical one (negative control) to report VERIFIED.
- Score formula and classification: see `pqc_lib.score` / `classify`. The weights are a judgement, not a standard.
- Tests: `tests/pqc_readiness_test.sh` (temp keys and certs only).
