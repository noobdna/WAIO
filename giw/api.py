"""giw/api.py -- GIW read-only HTTP API + static dashboard server.

Follows the same discipline as dashboard/serve_dashboard.py elsewhere in
this repo: an exact, hardcoded endpoint allowlist (no path-derived
filesystem access, no directory listing), GET-only, nothing that mutates
the Evidence Ledger. This process never makes an outbound network call.

Endpoints:
  GET /                -> giw/dashboard/index.html
  GET /api/sources     -> Official Source Registry entries (JSON)
  GET /api/incidents   -> recorded IncidentRecord entries (JSON)
  GET /api/correlations -> recorded CorrelationResult entries (JSON)

Bind host/port are overridable via GIW_API_HOST / GIW_API_PORT for test
isolation, the same convention other WAIO test-overridable scripts use.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from giw.ledger import DEFAULT_LEDGER_PATH, EvidenceLedger
from giw.registry import SourceRegistry

_DASHBOARD_DIR = Path(__file__).resolve().parent / "dashboard"
_INDEX_HTML = _DASHBOARD_DIR / "index.html"


def _json_bytes(payload) -> bytes:
    return json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")


class GiwRequestHandler(BaseHTTPRequestHandler):
    ledger_path: Path = DEFAULT_LEDGER_PATH

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        # Read-only JSON API with no cookies/auth of its own -- a
        # permissive CORS header here does not expose anything it
        # wouldn't already expose to a same-origin request.
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 (http.server's required method name)
        if self.path == "/" or self.path == "/index.html":
            if _INDEX_HTML.exists():
                self._send(200, _INDEX_HTML.read_bytes(), "text/html; charset=utf-8")
            else:
                self._send(404, b"dashboard not found", "text/plain; charset=utf-8")
            return

        if self.path == "/api/sources":
            registry = SourceRegistry.load()
            payload = [asdict(s) for s in registry.all()]
            self._send(200, _json_bytes(payload), "application/json; charset=utf-8")
            return

        if self.path == "/api/incidents":
            ledger = EvidenceLedger(self.ledger_path)
            self._send(200, _json_bytes(ledger.read_incidents()), "application/json; charset=utf-8")
            return

        if self.path == "/api/correlations":
            ledger = EvidenceLedger(self.ledger_path)
            self._send(200, _json_bytes(ledger.read_correlations()), "application/json; charset=utf-8")
            return

        self._send(404, b"not found", "text/plain; charset=utf-8")

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        pass  # keep test output quiet; operators can re-enable if needed


def serve(host: str | None = None, port: int | None = None) -> None:
    host = host or os.environ.get("GIW_API_HOST", "127.0.0.1")
    port = port or int(os.environ.get("GIW_API_PORT", "8765"))
    server = ThreadingHTTPServer((host, port), GiwRequestHandler)
    print(f"GIW API serving on http://{host}:{port} (read-only; Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    serve()
