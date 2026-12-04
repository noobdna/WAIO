#!/bin/bash
set -uo pipefail

# tests/pqc_readiness_test.sh -- PQC readiness monitor (WAIO-MASTER-001):
# classification, collectors (temp keys/certs only), assessment, score,
# roadmap, CLI; optional loopback-only TLS ML-KEM hybrid probe.

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 -I -W error::ResourceWarning "$REPO_DIR/tests/pqc_readiness/test_pqc.py"
