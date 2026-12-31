# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
SIEM log shipper for the facility controller.

Reads the same config/logging.yaml as the main container (bind-mounted
read-only) and follows the same rules as log_shipping.py: ${ENV} placeholders
in the file, LOG_SHIPPING_ENABLED overriding the file's switch, the
defaults.base_url + defaults.path fallback when an endpoint has no URL, and
the "header" auth type that XSIAM expects (the key goes in Authorization with
no Bearer prefix). A stream with no URL and no usable fallback is not shipped,
and start() logs one warning saying which variable to set; a base_url still
carrying the MYTENANT placeholder counts as blank. It is a separate
implementation on purpose: log_shipping.py imports the OTel metrics and
auth_networks modules, which this container does not carry. Standard library
only.

Delivery: each Shipper (one per process) has its own bounded queue and a
small pool of WORKERS delivery workers, each with its own keep-alive HTTP/1.1
connection. Every POST still carries one event. The first worker takes every
event; the others join in only while more than BACKLOG events are waiting, so
ordinary traffic goes out in order over one connection, and a backlog drains
over up to WORKERS connections at once (in roughly the order it was queued).
One worker can deliver about one event per round trip to the collector, so
the pool raises the stream's ceiling about WORKERS times. Above the ceiling
the queue fills, and events that find it full are dropped, counted and
reported.

A POST that gets no answer, times out, or is answered with HTTP 408, 429 or
5xx is retried by its worker after log_shipping.retry.backoff_seconds,
doubling with each consecutive failure of that worker up to
max_backoff_seconds, and the event is dropped after max_attempts failed
attempts. An answer from the collector to any worker ends every worker's
wait. Any other HTTP 4xx is a rejection: the event is dropped at once. sent,
failed and dropped count the outcomes, and drops are reported in the log. The
collector's TLS certificate is verified unless LOG_SHIPPING_VERIFY_TLS=false
(or log_shipping.verify_tls: false).
"""

import base64
import http.client
import json
import logging
import os
import re
import select
import ssl
import threading
import time
import urllib.parse
from queue import Empty, Full, Queue

import yaml

LOG = logging.getLogger("facility.shipper")
_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
MAX_QUEUE = 1000
# Delivery workers per process, and the events waiting in the queue before
# the second and later workers join in. A helper that finds nothing to take
# for HELPER_IDLE_SECONDS stops until the next backlog.
WORKERS = 4
BACKLOG = 5
HELPER_IDLE_SECONDS = 0.5
TIMEOUT_SECONDS = 10
# Queue-full drops and rejections are summarised at most this often
DROP_REPORT_SECONDS = 60
TRUE_VALUES = ("1", "true", "yes", "on")
FALSE_VALUES = ("0", "false", "no", "off")

# Outcomes of one POST
DELIVERED = "delivered"
RETRY = "retry"
REJECTED = "rejected"

# What a keep-alive connection the server has already closed raises on reuse
_STALE = (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError)
# Queued by stop() to wake an idle worker at once
_WAKE = object()


def _resolve(obj):
    if isinstance(obj, str):
        return _ENV.sub(lambda m: os.environ.get(m.group(1), ""), obj)
    if isinstance(obj, dict):
        return {k: _resolve(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_resolve(v) for v in obj]
    return obj


def _setting(mapping, key, default, cast, minimum):
    try:
        value = cast(mapping.get(key, default))
    except (TypeError, ValueError):
        LOG.warning("log_shipping.retry.%s is not a number; using %s", key, default)
        value = default
    return max(minimum, value)


def is_placeholder_url(url):
    """True for a URL copied from documentation rather than set for a tenant."""
    return "MYTENANT" in url.upper() or "{" in url


def verify_tls(log_shipping):
    """LOG_SHIPPING_VERIFY_TLS when it is set, else log_shipping.verify_tls
    (default true). Only an explicit false, 0, no or off turns it off."""
    value = os.environ.get("LOG_SHIPPING_VERIFY_TLS", "").strip().lower()
    if not value:
        value = str(log_shipping.get("verify_tls", True)).strip().lower()
    return value not in FALSE_VALUES


def tls_context(verify):
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


class Connection:
    """One keep-alive HTTP/1.1 connection to a URL, reopened when it fails."""

    def __init__(self, url, context=None, timeout=TIMEOUT_SECONDS):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("not an http or https URL: %s" % url)
        self.https = parts.scheme == "https"
        self.host = parts.hostname
        self.port = parts.port
        self.target = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        self.context = context
        self.timeout = timeout
        self.opened = 0
        self._conn = None
        self._used = False

    def _open(self):
        if self.https:
            self._conn = http.client.HTTPSConnection(
                self.host, self.port, timeout=self.timeout, context=self.context)
        else:
            self._conn = http.client.HTTPConnection(self.host, self.port,
                                                    timeout=self.timeout)
        self._used = False
        self.opened += 1

    def _closed_by_server(self):
        """An idle keep-alive socket that has become readable was closed by
        the server (or is out of step), so it must not carry a request."""
        sock = self._conn.sock if self._conn is not None else None
        if sock is None:
            return False
        try:
            return bool(select.select([sock], [], [], 0)[0])
        except (OSError, ValueError):
            return True

    def post(self, body, headers):
        """POST body. Returns (status, response body); raises OSError or
        http.client.HTTPException when there is no answer."""
        if self._closed_by_server():
            self.close()
        for _ in range(2):
            if self._conn is None:
                self._open()
            reused = self._used
            try:
                self._conn.request("POST", self.target, body=body, headers=headers)
                response = self._conn.getresponse()
                data = response.read()
            except _STALE:
                self.close()
                if not reused:
                    raise
                continue  # the server dropped the idle connection: once more, afresh
            except BaseException:
                self.close()
                raise
            self._used = True
            if response.will_close:
                self.close()
            return response.status, data
        raise ConnectionError("no answer on a fresh connection")

    def close(self):
        if self._conn is not None:
            try:
                self._conn.close()
            except OSError:
                pass
        self._conn = None
        self._used = False


class _Lane:
    """One delivery worker: its keep-alive connection and its run of failed
    attempts. Lane 0 takes every event; the others help with a backlog."""

    def __init__(self, index, conn):
        self.index = index
        self.conn = conn
        self.failures = 0   # consecutive failed attempts; drives this lane's backoff
        self.thread = None


class Shipper:
    def __init__(self, config_path=None, stream="netbank_facility"):
        if config_path is None:
            config_path = os.path.join(
                os.environ.get("FACILITY_CONFIG_DIR", "/app/config"),
                "logging.yaml")
        self.stream = stream
        self.config = {}
        raw = {}
        try:
            with open(config_path, "r", encoding="utf-8") as handle:
                raw = yaml.safe_load(handle) or {}
            self.config = _resolve(raw)
        except (OSError, yaml.YAMLError) as exc:
            LOG.warning("log shipping config %s unreadable: %s", config_path, exc)
        log_shipping = self.config.get("log_shipping") or {}
        env_enabled = os.environ.get("LOG_SHIPPING_ENABLED")
        if env_enabled is not None:
            self.enabled = env_enabled.strip().lower() in TRUE_VALUES
        else:
            self.enabled = bool(log_shipping.get("enabled", False))
        self.endpoint = (self.config.get("endpoints") or {}).get(stream) or {}
        self._raw_endpoint = ((raw.get("endpoints") or {}).get(stream)
                              if isinstance(raw, dict) else None) or {}
        retry = log_shipping.get("retry") or {}
        self.max_attempts = _setting(retry, "max_attempts", 3, int, 1)
        self.backoff = _setting(retry, "backoff_seconds", 5.0, float, 0.0)
        self.max_backoff = max(self.backoff,
                               _setting(retry, "max_backoff_seconds", 300.0, float, 0.0))
        self.verify_tls = verify_tls(log_shipping)
        self.defaults = self.config.get("defaults") or {}
        self.url, self.problem = self._resolve_url()
        self.sent = 0
        self.failed = 0     # attempted, then given up or rejected
        self.dropped = 0    # never attempted: the queue was full
        self._queue = Queue(maxsize=MAX_QUEUE)
        self._running = False
        self._stop = threading.Event()
        self._backlog = threading.Event()       # set while the helpers are wanted
        self._answered = threading.Condition()  # a worker's backoff, cut short by an answer
        self._lanes = []
        self._announced = False
        self._lock = threading.Lock()
        self._seen = set()
        self._unreported = {}
        self._last_report = time.monotonic()

    @property
    def failures(self):
        """The longest run of failed attempts among the workers: 0 while the
        collector answers."""
        return max((lane.failures for lane in self._lanes), default=0)

    @property
    def vendor(self):
        return self.endpoint.get("vendor", "GoCortex")

    @property
    def product(self):
        return self.endpoint.get("product", "Facility")

    def _url(self):
        return self._resolve_url()[0]

    def _resolve_url(self):
        """(url, None), or ("", why the stream is not shipped)."""
        url = str(self.endpoint.get("url") or "").strip()
        if url:
            if is_placeholder_url(url):
                return "", "its URL %s is a placeholder" % url
            if not url.lower().startswith(("http://", "https://")):
                return "", "its URL %s is not an http or https URL" % url
            return url, None
        raw = self._raw_endpoint.get("url")
        match = _ENV.fullmatch(raw.strip()) if isinstance(raw, str) else None
        unset = ("%s is not set" % match.group(1) if match
                 else "endpoints.%s.url is blank" % self.stream)
        base = str(self.defaults.get("base_url") or "").strip()
        if not base:
            return "", unset
        if is_placeholder_url(base):
            return "", unset + " and defaults.base_url is still a placeholder"
        if not base.lower().startswith(("http://", "https://")):
            return "", "%s and defaults.base_url %s is not an http or https URL" % (unset, base)
        path = str(self.defaults.get("path") or "").strip()
        return (base.rstrip("/") + "/" + path.lstrip("/")) if path else base, None

    def active(self):
        return bool(self.enabled and self.endpoint.get("enabled", False) and self.url)

    def start(self):
        if self._running or not self.enabled:
            return
        if not self.endpoint.get("enabled", False) or not self.url:
            if not self._announced:
                self._announced = True
                if not self.url:
                    LOG.warning("%s is not shipped: %s", self.stream, self.problem)
                else:
                    LOG.info("%s is not shipped: endpoints.%s.enabled is false",
                             self.stream, self.stream)
            return
        if not self.verify_tls:
            LOG.warning("log shipping does not verify the collector's TLS certificate "
                        "(LOG_SHIPPING_VERIFY_TLS=false)")
        https = self.url.lower().startswith("https://")
        context = tls_context(self.verify_tls) if https else None
        self._stop.clear()
        self._backlog.clear()
        self._running = True
        # A connection is opened only when its worker first has an event
        self._lanes = [_Lane(index, Connection(self.url, context)) for index in range(WORKERS)]
        for lane in self._lanes:
            lane.thread = threading.Thread(target=self._worker, args=(lane,),
                                           name="shipper-%d" % lane.index, daemon=True)
            lane.thread.start()
        LOG.info("shipping %s to %s", self.stream, self.url)

    def stop(self, drain_seconds=2.0):
        """Give queued events up to drain_seconds, then stop the workers."""
        if not self._running:
            return
        deadline = time.monotonic() + drain_seconds
        while self._queue.unfinished_tasks and time.monotonic() < deadline:
            time.sleep(0.05)
        self._running = False
        self._stop.set()
        self._backlog.set()             # wakes the idle helpers
        with self._answered:
            self._answered.notify_all()  # and the workers waiting to retry
        for _ in self._lanes:
            try:
                self._queue.put_nowait(_WAKE)
            except Full:
                break
        deadline = time.monotonic() + 1.0
        for lane in self._lanes:
            lane.thread.join(timeout=max(0.0, deadline - time.monotonic()))
        # Events still queued are never sent: count them with the drops, so
        # the final report covers them
        left = 0
        while True:
            try:
                item = self._queue.get_nowait()
            except Empty:
                break
            self._queue.task_done()
            if item is not _WAKE:
                left += 1
        if left:
            with self._lock:
                self.dropped += left
                self._unreported["shutdown"] = self._unreported.get("shutdown", 0) + left
        self.report_drops(force=True)
        for lane in self._lanes:
            lane.conn.close()

    def ship(self, event):
        """Queue an event without blocking. Dropped if shipping is off or the
        queue is full; a full queue is counted and reported. A queue holding
        more than BACKLOG events calls the helpers in."""
        if not self._running:
            return False
        try:
            self._queue.put_nowait(event)
            if self._queue.qsize() > BACKLOG and not self._backlog.is_set():
                self._backlog.set()
            return True
        except Full:
            with self._lock:
                self.dropped += 1
            if self._first("queue full"):
                LOG.warning("%s: shipping queue full (%d events); new events are "
                            "dropped until it drains", self.stream, MAX_QUEUE)
            self.report_drops()
            return False

    def _headers(self):
        headers = {"Content-Type": "application/json"}
        auth = self.endpoint.get("auth", {}) or {}
        kind = auth.get("type", "none")
        if kind == "header":
            if auth.get("header_value"):
                headers[auth.get("header_name", "Authorization")] = auth["header_value"]
        elif kind == "bearer":
            if auth.get("token"):
                headers["Authorization"] = "Bearer " + auth["token"]
        elif kind == "basic":
            if auth.get("username") and auth.get("password"):
                raw = ("%s:%s" % (auth["username"], auth["password"])).encode()
                headers["Authorization"] = "Basic " + base64.b64encode(raw).decode()
        return headers

    def _worker(self, lane):
        while not self._stop.is_set():
            self.report_drops()
            timeout = 1.0
            if lane.index:
                # a helper: it works only while events are waiting
                if not self._backlog.wait(1.0):
                    continue
                timeout = HELPER_IDLE_SECONDS
            try:
                event = self._queue.get(timeout=timeout)
            except Empty:
                if lane.index:
                    self._backlog.clear()
                    if self._queue.qsize() > BACKLOG:   # filled again meanwhile
                        self._backlog.set()
                continue
            try:
                if event is not _WAKE:
                    self._deliver(lane, event)
            except Exception:
                LOG.exception("%s: unexpected error while shipping an event", self.stream)
            finally:
                self._queue.task_done()

    def delay(self, failures):
        """Seconds a worker waits before its next attempt after failures
        failed attempts in a row."""
        if not failures:
            return 0.0
        return min(self.max_backoff, self.backoff * 2 ** min(failures - 1, 30))

    def _wait_to_retry(self, lane):
        """Wait out lane's backoff, which ends early when the collector
        answers another worker. False if the shipper stopped meanwhile."""
        with self._answered:
            deadline = time.monotonic() + self.delay(lane.failures)
            while lane.failures and not self._stop.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._answered.wait(remaining)
        return not self._stop.is_set()

    def _collector_answered(self):
        """Reset every worker's backoff and wake the waiting ones. Returns
        the longest run of failures that this ends."""
        with self._answered:
            ended = max(lane.failures for lane in self._lanes)
            for lane in self._lanes:
                lane.failures = 0
            if ended:
                self._answered.notify_all()
        return ended

    def _deliver(self, lane, event):
        """POST one event on lane with the retry policy. True once it is
        delivered."""
        body = json.dumps(event).encode("utf-8")
        error = None
        for attempt in range(1, self.max_attempts + 1):
            if lane.failures and not self._wait_to_retry(lane):
                # Stopped while waiting to retry: the event is not sent
                with self._lock:
                    self.failed += 1
                    self._unreported["shutdown"] = self._unreported.get("shutdown", 0) + 1
                return False
            outcome, detail = self._post(lane, body)
            if outcome == DELIVERED:
                ended = self._collector_answered()
                if ended:
                    LOG.info("%s: delivering again after %d failed attempt(s)",
                             self.stream, ended)
                with self._lock:
                    self.sent += 1
                return True
            if outcome == REJECTED:
                # The collector answered, so this is not an outage to back off from
                self._collector_answered()
                with self._lock:
                    self.failed += 1
                if self._first(detail):
                    LOG.error("%s: the collector rejected an event with %s; rejected "
                              "events are dropped. Check the stream's URL and key",
                              self.stream, detail)
                self.report_drops()
                return False
            with self._answered:
                lane.failures += 1
                failures = lane.failures
            error = detail
            if attempt < self.max_attempts:
                LOG.warning("%s: delivery failed (attempt %d of %d): %s; retrying in %g s",
                            self.stream, attempt, self.max_attempts, detail, self.delay(failures))
        with self._lock:
            self.failed += 1
        LOG.warning("%s: event dropped after %d failed attempts (%s); next attempt in %g s",
                    self.stream, self.max_attempts, error, self.delay(lane.failures))
        return False

    def _post(self, lane, body):
        try:
            status, data = lane.conn.post(body, self._headers())
        except ssl.SSLCertVerificationError as exc:
            return RETRY, ("%s (LOG_SHIPPING_VERIFY_TLS=false accepts a test collector "
                           "with a self-signed certificate)" % exc)
        except (OSError, http.client.HTTPException) as exc:
            return RETRY, (str(exc) or exc.__class__.__name__)[:300]
        if 200 <= status < 300:
            return DELIVERED, None
        if status in (408, 429) or status >= 500:
            text = data[:200].decode("utf-8", "replace").strip()
            return RETRY, ("HTTP %d %s" % (status, text)) if text else "HTTP %d" % status
        return REJECTED, "HTTP %d" % status

    def _first(self, reason):
        """True the first time reason is seen; later ones wait for report_drops."""
        with self._lock:
            if reason not in self._seen:
                self._seen.add(reason)
                return True
            self._unreported[reason] = self._unreported.get(reason, 0) + 1
            return False

    def report_drops(self, force=False):
        """Log the drops not yet reported, at most once per DROP_REPORT_SECONDS."""
        with self._lock:
            now = time.monotonic()
            if not self._unreported or (
                    not force and now - self._last_report < DROP_REPORT_SECONDS):
                return
            unreported, self._unreported = self._unreported, {}
            self._last_report = now
        parts = ", ".join("%s: %d" % (reason, count)
                          for reason, count in sorted(unreported.items()))
        LOG.warning("%s: %d more event(s) dropped (%s); %d dropped in total",
                    self.stream, sum(unreported.values()), parts,
                    self.dropped + self.failed)
