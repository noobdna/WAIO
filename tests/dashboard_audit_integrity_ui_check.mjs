// tests/dashboard_audit_integrity_ui_check.mjs -- Node.js half of the
// dashboard visibility checks in tests/audit_log_prefix_binding_test.sh.
// Same technique as tests/dashboard_guardian_ui_check.mjs: extracts and
// EXECUTES dashboard/index.html's own inline <script> under a minimal DOM
// stub, calls the real renderStatus(), and asserts on the resulting
// element state. Reads only dashboard/index.html.
//
// The point being pinned: ok:prefix_unbound ("degraded") must stay
// visibly distinct from a fully verified "ok" on the dashboard, with the
// outstanding migration shown, for as long as it lasts.

import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import vm from "vm";

const REPO_ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const html = fs.readFileSync(path.join(REPO_ROOT, "dashboard", "index.html"), "utf8");
const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
if (!scriptMatch) {
  console.error("FAIL: no inline <script> block found in dashboard/index.html");
  process.exit(1);
}

class FakeEl {
  constructor() { this.textContent = ""; this.className = ""; this._innerHTML = ""; this.children = []; this.style = {}; }
  get innerHTML() { return this._innerHTML; }
  set innerHTML(v) { this._innerHTML = v; this.children = []; }
  appendChild(child) { this.children.push(child); }
  addEventListener() {}
  removeEventListener() {}
}
const elements = {};
const el = (id) => (elements[id] ||= new FakeEl());
const sandbox = {
  document: { getElementById: (id) => el(id), createElement: () => new FakeEl(), createTextNode: (t) => ({ text: t }) },
  window: {},
  localStorage: { getItem: () => null, setItem: () => {} },
  fetch: () => Promise.reject(new Error("stub: no live server in this check")),
  console,
};
vm.createContext(sandbox);
vm.runInContext(scriptMatch[1], sandbox);

let pass = 0, fail = 0;
const failures = [];
function check(label, actual, expected) {
  if (actual === expected) { pass++; console.log(`  PASS: ${label}`); }
  else {
    fail++;
    const msg = `${label} (expected=${JSON.stringify(expected)} actual=${JSON.stringify(actual)})`;
    failures.push(msg);
    console.log(`  FAIL: ${msg}`);
  }
}

const baseData = {
  generated_at: "2026-12-10T00:00:00Z",
  waio_status: "NORMAL",
  waio_status_note: "",
  shutdown: { active: false, reason: null, triggered_at: null, age_seconds: null },
  guardian: { authorized_keys_entry_present: true, last_guardian_recovery_at: null },
  notify: { auto_notify_enabled: false },
  recent_events: [],
  test_results: null,
};
const ai = (result, status, fmt) => ({
  result, status, checkpoint_format: fmt, prefix_bound: fmt === "v2", migration_pending: fmt === "v1", note: "",
});

console.log("[D1] verified (ok, v2) renders VERIFIED / green, prefix bound, no migration");
sandbox.renderStatus({ ...baseData, audit_log_integrity: ai("ok", "verified", "v2") }, "fixture");
check("D1 badge text", el("auditIntegrityBadge").textContent, "VERIFIED");
check("D1 badge class", el("auditIntegrityBadge").className, "badge normal");
check("D1 result", el("auditIntegrityResult").textContent, "ok");
check("D1 prefix bound", el("auditIntegrityPrefixBound").textContent, "yes (v2 checkpoint)");
check("D1 migration", el("auditIntegrityMigration").textContent, "not required");

console.log("[D2] degraded (ok:prefix_unbound, v1) renders DEGRADED / amber with migration PENDING -- never VERIFIED");
sandbox.renderStatus({ ...baseData, audit_log_integrity: ai("ok:prefix_unbound", "degraded", "v1") }, "fixture");
check("D2 badge text", el("auditIntegrityBadge").textContent, "DEGRADED");
check("D2 badge class", el("auditIntegrityBadge").className, "badge warning");
check("D2 result shows the exact token", el("auditIntegrityResult").textContent, "ok:prefix_unbound");
check("D2 prefix not bound", el("auditIntegrityPrefixBound").textContent, "no (v1 checkpoint)");
check("D2 migration pending", el("auditIntegrityMigration").textContent, "PENDING -- run audit_log_prefix_migrate.sh --check");

console.log("[D3] v1 with an empty prefix verifies as ok but still shows the migration as pending");
sandbox.renderStatus({ ...baseData, audit_log_integrity: ai("ok", "verified", "v1") }, "fixture");
check("D3 badge text", el("auditIntegrityBadge").textContent, "VERIFIED");
check("D3 migration pending", el("auditIntegrityMigration").textContent, "PENDING -- run audit_log_prefix_migrate.sh --check");

console.log("[D4] alert (prefix_mismatch) renders ALERT / red");
sandbox.renderStatus({ ...baseData, audit_log_integrity: ai("prefix_mismatch", "alert", "v2") }, "fixture");
check("D4 badge text", el("auditIntegrityBadge").textContent, "ALERT");
check("D4 badge class", el("auditIntegrityBadge").className, "badge fail");
check("D4 result", el("auditIntegrityResult").textContent, "prefix_mismatch");

console.log("[D5] an unknown status value fails closed to ALERT, never VERIFIED");
sandbox.renderStatus({ ...baseData, audit_log_integrity: ai("something_new", "surprise", "v2") }, "fixture");
check("D5 badge text", el("auditIntegrityBadge").textContent, "ALERT");

console.log("[D6] key absent (older cached snapshot) renders NOT MEASURED, never fabricated");
sandbox.renderStatus({ ...baseData }, "fixture");
check("D6 badge text", el("auditIntegrityBadge").textContent, "NOT MEASURED");
check("D6 badge class", el("auditIntegrityBadge").className, "badge unknown");
check("D6 result placeholder", el("auditIntegrityResult").textContent, "—");

console.log("[D7] status unavailable resets the panel to UNKNOWN");
sandbox.renderStatusUnavailable("stub: unavailable");
check("D7 badge text", el("auditIntegrityBadge").textContent, "UNKNOWN");
check("D7 migration placeholder", el("auditIntegrityMigration").textContent, "—");

console.log(`\n=== Results: ${pass} passed, ${fail} failed ===`);
if (fail > 0) {
  console.log("Failures:");
  failures.forEach((f) => console.log(`  - ${f}`));
  process.exit(1);
}
process.exit(0);
