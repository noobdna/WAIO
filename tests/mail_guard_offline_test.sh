#!/bin/bash
set -uo pipefail

# tests/mail_guard_offline_test.sh -- MAIL GUARD offline analyzer (WAIO-MG-001) and
# MAIL GUARD INTELLIGENCE (WAIO-MASTER-001): unit, CLI integration, fixture
# expectations, detection + held-out eval, local SPF/DKIM/DMARC with real
# crypto (RFC 8463 vector, openssl/node generated keys), S/MIME with a
# throwaway CA, OpenPGP structure, MTA-STS, DNS posture/diff.
# Synthetic data only; temp dirs; network sockets disabled inside the suites.

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
rc=0
for t in test_mgm.py test_intel.py test_auditstore.py; do
  echo "=== $t"
  python3 -I -W error::ResourceWarning "$REPO_DIR/tests/mail_guard_offline/$t" || rc=1
done
exit "$rc"
