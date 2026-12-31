# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
The plant monitoring station's web server.

  GET  /              the station page (logged as hmi_view)
  GET  /static/...    the page's stylesheet and script
  GET  /api/state     the latest snapshot
  GET  /api/stream    the same snapshot as a server-sent event, once a second
  GET  /api/meta      the point list: tags, units, ranges, state names
  GET  /api/history   the trend history
  POST /api/command   write one point over Modbus (logged as hmi_command)
  POST /api/ack       acknowledge one alarm or all of them (logged as hmi_ack,
                      then an alarm event, operation acknowledged, for each)
  POST /api/sis/panel SIS-01's cabinet front: control=key&position=...,
                      control=cpu&position=RUN|STOP, control=reset&sif=...,
                      control=bypass&sif=...&on=1|0 (logged as hmi_panel); only
                      with a sis section
  GET  /healthz       liveness, for the container health check

There is no login and no CSRF protection, by design: anyone who can reach the
port can operate the plant, and a page on another site can make their browser
do it, SIS-01's key and CPU switch included. Both are recorded in the event
stream with the caller's address.
"""

import json
import logging
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from ..events import json_safe
from .collector import submitted_text

LOG = logging.getLogger("facility.hmi.http")

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
STATIC_FILES = {
    "index.html": "text/html; charset=utf-8",
    "hmi.css": "text/css; charset=utf-8",
    "hmi.js": "application/javascript; charset=utf-8",
    "favicon.svg": "image/svg+xml",
}
MAX_BODY = 4096
MAX_STREAMS = 32
STREAM_KEEPALIVE = 15.0


def to_json(data):
    """Strict JSON: a browser's JSON.parse rejects NaN, which would stop the
    page, so a non-finite number that slipped through is sent as a string."""
    try:
        return json.dumps(data, separators=(",", ":"), allow_nan=False)
    except ValueError:
        return json.dumps(json_safe(data), separators=(",", ":"))


class StationServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, collector, emitter=None, server_header="SiteView"):
        super().__init__(address, StationHandler)
        self.collector = collector
        self.emitter = emitter
        self.server_header = server_header
        self.streams = threading.BoundedSemaphore(MAX_STREAMS)
        self.closing = threading.Event()

    def static_file(self, name):
        """The bytes of a whitelisted static file. Only names in STATIC_FILES
        are served, so a path cannot leave the static directory."""
        if name not in STATIC_FILES:
            return None
        try:
            with open(os.path.join(STATIC_DIR, name), "rb") as handle:
                return handle.read()
        except OSError:
            return None

    def handle_error(self, request, client_address):
        """A client that resets or drops its connection before the reply (a
        TCP connect scan, a closed tab) is not a fault of the station: one
        DEBUG line, so a scan cannot fill the container's log with
        tracebacks. Any other error is reported in full, as socketserver
        does."""
        error = sys.exc_info()[1]
        if isinstance(error, (ConnectionResetError, BrokenPipeError, ConnectionAbortedError)):
            LOG.debug("%s:%s dropped the connection: %s", client_address[0], client_address[1], error)
            return
        super().handle_error(request, client_address)

    def emit(self, **fields):
        if self.emitter is None:
            return
        try:
            self.emitter.emit("protocol_request", protocol="http",
                              destination_port=self.server_address[1],
                              simulated=False, actor="external", **fields)
        except Exception:  # logging must never take the station down
            LOG.exception("could not emit %s", fields.get("operation"))

    def shutdown(self):
        self.closing.set()
        super().shutdown()


class StationHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    sys_version = ""

    def version_string(self):
        return self.server.server_header

    def log_message(self, fmt, *args):
        LOG.debug("%s %s", self.client_address[0], fmt % args)

    # -- responses ---------------------------------------------------------

    def _send(self, status, body, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status, data):
        self._send(status, to_json(data).encode("utf-8"),
                   "application/json")

    def _error(self, status, message):
        self._json(status, {"ok": False, "message": message})

    # -- routing -----------------------------------------------------------

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if self.headers.get("Transfer-Encoding") or self.headers.get("Content-Length", "0") not in ("", "0"):
            # A GET body is not read, so the connection cannot be reused safely.
            self.close_connection = True
        path = urlsplit(self.path).path
        collector = self.server.collector
        if path in ("/", "/index.html"):
            page = self.server.static_file("index.html")
            if page is None:
                return self._error(500, "station page missing")
            if self.command == "GET":
                self.server.emit(operation="hmi_view", source_ip=self.client_address[0],
                                 source_port=self.client_address[1], outcome="success")
            return self._send(200, page, "text/html; charset=utf-8")
        if path.startswith("/static/"):
            name = path[len("/static/"):]
            body = self.server.static_file(name)
            if body is None:
                return self._error(404, "not found")
            return self._send(200, body, STATIC_FILES[name])
        if path == "/favicon.ico":
            return self._send(200, self.server.static_file("favicon.svg") or b"", "image/svg+xml")
        if path == "/api/state":
            snapshot = collector.snapshot
            if snapshot is None:
                return self._error(503, "station starting")
            return self._json(200, snapshot)
        if path == "/api/meta":
            return self._json(200, collector.meta())
        if path == "/api/history":
            return self._json(200, collector.history_rows())
        if path == "/api/stream":
            return self._stream()
        if path == "/healthz":
            return self._json(200, {"status": "ok"})
        return self._error(404, "not found")

    def do_POST(self):
        path = urlsplit(self.path).path
        body = self._read_body()
        if body is None:
            return
        collector = self.server.collector
        sis = getattr(collector, "sis_on", False)
        if path not in ("/api/command", "/api/ack") and not (sis and path == "/api/sis/panel"):
            return self._error(404, "not found")
        source = (self.client_address[0], self.client_address[1])
        if path == "/api/command":
            status, result = collector.command(
                body.get("point"), body.get("value"), source[0], source[1])
            return self._json(status, result)
        if path == "/api/sis/panel":
            # the cabinet's own controls: a form from any page works too
            status, result = collector.panel_action(body, source[0], source[1])
            return self._json(status, result)
        key = body.get("id")
        if not isinstance(key, str) or not key:
            self.server.emit(operation="hmi_ack", value=submitted_text(key) if key is not None else None,
                             new_value=0, source_ip=source[0], source_port=source[1],
                             outcome="rejected")
            return self._error(400, "id must be an alarm id or all")
        key = None if key == "all" else key[:64]

        def logged(count):
            # the operator's request, before the alarm events it causes
            self.server.emit(operation="hmi_ack", value=key or "all", new_value=count,
                             source_ip=source[0], source_port=source[1],
                             outcome="success" if count else "rejected")

        count = self.server.collector.acknowledge(key, source_ip=source[0], request=logged)
        if count:
            self.server.collector.log("ack", "ACK %s (%d alarm%s, operator %s from %s)" % (
                key or "all", count, "" if count == 1 else "s",
                self.server.collector.hmi.get("operator", ""), source[0]))
        return self._json(200, {"ok": bool(count), "acknowledged": count})

    def _read_body(self):
        """The request body as a dict, from JSON or a form. Any content type is
        accepted, which is what leaves the station open to CSRF."""
        if self.headers.get("Transfer-Encoding"):
            # Not supported: without a length the body cannot be skipped, so
            # the connection is closed rather than parsing it as a request.
            self.close_connection = True
            self._error(411, "Content-Length required")
            return None
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            self.close_connection = True
            self._error(413 if length > MAX_BODY else 400, "bad request body")
            return None
        raw = self.rfile.read(length) if length else b""
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            self._error(400, "bad request body")
            return None
        text = text.strip()
        if text.startswith("{"):
            try:
                data = json.loads(text)
            except (ValueError, RecursionError):
                self._error(400, "bad JSON")
                return None
            if not isinstance(data, dict):
                self._error(400, "bad JSON")
                return None
            return data
        return {k: v[-1] for k, v in parse_qs(text, keep_blank_values=True).items()}

    # -- the live feed -------------------------------------------------------

    def _stream(self):
        if self.command == "HEAD":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if not self.server.streams.acquire(blocking=False):
            return self._error(503, "too many live views")
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            self.close_connection = True
            self.wfile.write(b"retry: 3000\n\n")
            self.wfile.flush()
            collector, seq = self.server.collector, 0
            while not self.server.closing.is_set():
                snapshot = collector.wait_snapshot(seq, STREAM_KEEPALIVE)
                if snapshot is not None and snapshot["seq"] > seq:
                    seq = snapshot["seq"]
                    data = to_json(snapshot)
                    self.wfile.write(("id: %d\nevent: snapshot\ndata: %s\n\n" % (seq, data)).encode("utf-8"))
                else:
                    self.wfile.write(b": keepalive\n\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.server.streams.release()


def make_server(host, port, collector, emitter=None, server_header="SiteView"):
    return StationServer((host, port), collector, emitter, server_header)
