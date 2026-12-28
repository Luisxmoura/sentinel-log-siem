"""HTTP API and SOC dashboard server for Sentinel Log SIEM."""

from __future__ import annotations

import csv
import io
import json
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .parsers import parse_logs
from .rules import DetectionEngine
from .storage import SIEMStorage

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_MAX_BODY_BYTES = 5 * 1024 * 1024  # 5 MiB
_ALERT_ID_RE = re.compile(r"^/api/alerts/(\d+)$")

_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "frame-ancestors 'none'; base-uri 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class SIEMServer(ThreadingHTTPServer):
    """ThreadingHTTPServer bound to a SIEMStorage and DetectionEngine."""

    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        storage: SIEMStorage,
        engine: DetectionEngine | None = None,
    ) -> None:
        self.storage = storage
        self.engine = engine or DetectionEngine()
        super().__init__(server_address, SIEMRequestHandler)


class SIEMRequestHandler(BaseHTTPRequestHandler):
    """REST API + static dashboard handler."""

    server: SIEMServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _add_security_headers(self) -> None:
        for k, v in _SECURITY_HEADERS.items():
            self.send_header(k, v)

    def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._add_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _send_text(
        self,
        content: str,
        content_type: str,
        status: int = HTTPStatus.OK,
        filename: str | None = None,
    ) -> None:
        body = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self._add_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> bytes | None:
        length_hdr = self.headers.get("Content-Length")
        if length_hdr is None:
            return b""
        try:
            length = int(length_hdr)
        except ValueError:
            self._send_json({"error": "Invalid Content-Length header"}, HTTPStatus.BAD_REQUEST)
            return None
        if length < 0 or length > _MAX_BODY_BYTES:
            self._send_json({"error": "Payload exceeds maximum size (5 MiB)"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return None
        return self.rfile.read(length)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            index_file = _STATIC_DIR / "index.html"
            if not index_file.is_file():
                self._send_json({"error": "Dashboard asset missing"}, HTTPStatus.INTERNAL_SERVER_ERROR)
                return
            self._send_text(index_file.read_text(encoding="utf-8"), "text/html; charset=utf-8")
            return

        if path == "/api/health":
            self._send_json({"status": "ok"})
            return

        if path == "/api/stats":
            self._send_json(self.server.storage.get_stats())
            return

        if path == "/api/alerts":
            alerts = self.server.storage.list_alerts(
                severity=qs.get("severity", [None])[0],
                status=qs.get("status", [None])[0],
                mitre_id=qs.get("mitre_id", [None])[0],
                query=qs.get("q", [None])[0],
            )
            self._send_json({"alerts": [a.to_dict() for a in alerts], "count": len(alerts)})
            return

        if path == "/api/export":
            fmt = (qs.get("format", ["json"])[0] or "json").lower()
            alerts = self.server.storage.list_alerts(
                severity=qs.get("severity", [None])[0],
                status=qs.get("status", [None])[0],
                mitre_id=qs.get("mitre_id", [None])[0],
                query=qs.get("q", [None])[0],
            )
            if fmt == "csv":
                buf = io.StringIO()
                writer = csv.writer(buf)
                writer.writerow([
                    "id", "rule_id", "severity", "mitre_id", "mitre_tactic",
                    "title", "source_ip", "event_count", "first_seen", "last_seen",
                    "status", "notes", "description",
                ])
                for a in alerts:
                    writer.writerow([
                        a.id, a.rule_id, a.severity, a.mitre_id, a.mitre_tactic,
                        a.title, a.source_ip, a.event_count, a.first_seen, a.last_seen,
                        a.status, a.notes, a.description,
                    ])
                self._send_text(
                    buf.getvalue(),
                    "text/csv; charset=utf-8",
                    filename="sentinel-alerts.csv",
                )
                return
            if fmt == "json":
                self._send_text(
                    json.dumps({"alerts": [a.to_dict() for a in alerts]}, indent=2),
                    "application/json; charset=utf-8",
                    filename="sentinel-alerts.json",
                )
                return
            self._send_json({"error": "Unsupported format. Use json or csv."}, HTTPStatus.BAD_REQUEST)
            return

        self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/api/ingest":
            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
            return

        raw_body = self._read_body()
        if raw_body is None:
            return

        content_type = (self.headers.get("Content-Type") or "").lower()
        log_text = ""
        if "application/json" in content_type:
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json({"error": "Invalid JSON payload"}, HTTPStatus.BAD_REQUEST)
                return
            if not isinstance(payload, dict) or not isinstance(payload.get("logs"), str):
                self._send_json({"error": "JSON body must contain string field 'logs'"}, HTTPStatus.BAD_REQUEST)
                return
            log_text = payload["logs"]
        else:
            try:
                log_text = raw_body.decode("utf-8")
            except UnicodeDecodeError:
                self._send_json({"error": "Request body must be UTF-8 text"}, HTTPStatus.BAD_REQUEST)
                return

        if not log_text.strip():
            self._send_json({"error": "Empty log payload"}, HTTPStatus.BAD_REQUEST)
            return

        events = parse_logs(log_text)
        alerts = self.server.engine.evaluate(events)
        ingested = self.server.storage.insert_events(events)
        alerts_created = self.server.storage.insert_alerts(alerts)

        self._send_json(
            {
                "ingested": ingested,
                "alerts_matched": len(alerts),
                "alerts_created": alerts_created,
            },
            HTTPStatus.CREATED,
        )

    def do_PATCH(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        m = _ALERT_ID_RE.match(parsed.path)
        if not m:
            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
            return

        alert_id = int(m.group(1))
        raw_body = self._read_body()
        if raw_body is None:
            return

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json({"error": "Invalid JSON payload"}, HTTPStatus.BAD_REQUEST)
            return
        if not isinstance(payload, dict):
            self._send_json({"error": "Expected JSON object"}, HTTPStatus.BAD_REQUEST)
            return

        status = payload.get("status")
        notes = payload.get("notes")
        if status is not None and not isinstance(status, str):
            self._send_json({"error": "status must be a string"}, HTTPStatus.BAD_REQUEST)
            return
        if notes is not None and not isinstance(notes, str):
            self._send_json({"error": "notes must be a string"}, HTTPStatus.BAD_REQUEST)
            return

        try:
            updated = self.server.storage.update_alert(alert_id, status=status, notes=notes)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            return

        if updated is None:
            self._send_json({"error": "Alert not found"}, HTTPStatus.NOT_FOUND)
            return

        self._send_json({"alert": updated.to_dict()})
