# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# GoCortex Broken Bank - Log Shipping Module
# Version: 1.8.0
#
# This module provides HTTP POST-based log shipping to external SIEM platforms.
# Ships three JSON log types: netbank_application (BBWAF exploitation events),
# netbank_concierge (Concierge prompts, responses and loaded context) and
# netbank_auth (authentication events, real and simulated). tomcat_access is
# shipped by scripts/log-forwarder.py and netbank_facility by the facility
# controller container; both follow the same rules as this module.
#
# Delivery rules, shared by all five streams:
#   - LOG_SHIPPING_ENABLED (or log_shipping.enabled) switches every stream.
#   - A stream ships to its own URL, else to defaults.base_url + defaults.path.
#     A stream with neither is not shipped, and one warning says so at
#     start-up. A URL still carrying the MYTENANT placeholder counts as unset.
#   - Each stream has its own bounded queue, worker thread and keep-alive
#     HTTP session, so a slow or failing collector delays only its own stream.
#   - A POST that gets no answer, times out, or is answered with HTTP 408, 429
#     or 5xx is retried after log_shipping.retry.backoff_seconds, doubling with
#     each consecutive failure up to max_backoff_seconds. A JSON event is
#     dropped after max_attempts failed attempts. Any other HTTP 4xx is a
#     rejection: the event is dropped at once. Every drop is counted and
#     reported in the log.
#   - TLS certificates are verified unless LOG_SHIPPING_VERIFY_TLS=false (or
#     log_shipping.verify_tls: false), for a test collector with a
#     self-signed certificate.

import os
import json
import logging
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from queue import Empty, Full, Queue

import yaml
import requests
import auth_networks
import observability.metrics as metrics

# The app's deliberately insecure outbound fetches (verify=False) rely on this
# to keep their warnings out of the log. Log shipping itself verifies TLS
# unless LOG_SHIPPING_VERIFY_TLS=false.
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

LOG = logging.getLogger("log_shipping")

TRUE_VALUES = ("1", "true", "yes", "on")
FALSE_VALUES = ("0", "false", "no", "off")

# Outcomes of one POST
DELIVERED = "delivered"
RETRY = "retry"
REJECTED = "rejected"

CONNECT_TIMEOUT_SECONDS = 5
READ_TIMEOUT_SECONDS = 10
# Queue-full drops and rejections are summarised at most this often
DROP_REPORT_SECONDS = 60

_ENV_PLACEHOLDER = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$")
# Queued by ShipStream.stop() to wake an idle worker at once
_WAKE = object()


def utc_timestamp(when=None):
    """ISO 8601 UTC time with exactly six fractional digits.

    datetime.isoformat() leaves the fraction out when the microsecond is 0,
    which breaks a parsing rule written for a fixed six-digit fraction.
    """
    return (when or datetime.now(timezone.utc)).isoformat(timespec="microseconds")


def shipping_enabled(config):
    """LOG_SHIPPING_ENABLED when it is set, else log_shipping.enabled."""
    value = os.environ.get("LOG_SHIPPING_ENABLED")
    if value is not None:
        return value.strip().lower() in TRUE_VALUES
    return bool((config.get("log_shipping") or {}).get("enabled", False))


def verify_tls(config):
    """LOG_SHIPPING_VERIFY_TLS when it is set, else log_shipping.verify_tls
    (default true). Only an explicit false, 0, no or off turns it off."""
    value = os.environ.get("LOG_SHIPPING_VERIFY_TLS", "").strip().lower()
    if not value:
        value = str((config.get("log_shipping") or {}).get("verify_tls", True)).strip().lower()
    return value not in FALSE_VALUES


def is_placeholder_url(url):
    """True for a URL copied from documentation rather than set for a tenant."""
    return "MYTENANT" in url.upper() or "{" in url


def stream_url(name, endpoint, raw_endpoint, defaults):
    """The URL a stream ships to, as (url, None), or ("", why it is not shipped).

    endpoint is the stream's resolved configuration and raw_endpoint the same
    section before ${ENV} placeholders were resolved, which names the
    environment variable to set.
    """
    url = str(endpoint.get("url") or "").strip()
    if url:
        if is_placeholder_url(url):
            return "", f"its URL {url} is a placeholder"
        if not url.lower().startswith(("http://", "https://")):
            return "", f"its URL {url} is not an http or https URL"
        return url, None
    raw = (raw_endpoint or {}).get("url")
    match = _ENV_PLACEHOLDER.match(raw.strip()) if isinstance(raw, str) else None
    unset = f"{match.group(1)} is not set" if match else f"endpoints.{name}.url is blank"
    base = str(defaults.get("base_url") or "").strip()
    if not base:
        return "", unset
    if is_placeholder_url(base):
        return "", f"{unset} and defaults.base_url is still a placeholder"
    if not base.lower().startswith(("http://", "https://")):
        return "", f"{unset} and defaults.base_url {base} is not an http or https URL"
    path = str(defaults.get("path") or "").strip()
    return (base.rstrip("/") + "/" + path.lstrip("/")) if path else base, None


def auth_headers(endpoint_config):
    """Content-Type and authentication headers for one endpoint."""
    log_format = endpoint_config.get("format", "json")
    if log_format == "json":
        headers = {"Content-Type": "application/json"}
    else:
        headers = {"Content-Type": "text/plain"}

    auth_config = endpoint_config.get("auth") or {}
    auth_type = auth_config.get("type", "none")

    if auth_type == "header":
        header_name = auth_config.get("header_name", "Authorization")
        header_value = auth_config.get("header_value", "")
        if header_value:
            headers[header_name] = header_value

    elif auth_type == "bearer":
        token = auth_config.get("token", "")
        if token:
            headers["Authorization"] = f"Bearer {token}"

    elif auth_type == "basic":
        import base64
        username = auth_config.get("username", "")
        password = auth_config.get("password", "")
        if username and password:
            credentials = base64.b64encode(f"{username}:{password}".encode()).decode()
            headers["Authorization"] = f"Basic {credentials}"

    return headers


def _setting(mapping, key, default, cast, minimum):
    try:
        value = cast(mapping.get(key, default))
    except (TypeError, ValueError):
        LOG.warning("log_shipping.retry.%s is not a number; using %s", key, default)
        value = default
    return max(minimum, value)


def _count(log_type, result):
    if metrics.log_ship_total is not None:
        metrics.log_ship_total.add(1, {"log_type": log_type, "result": result})


def _queue_depth(log_type, change):
    if metrics.log_ship_queue_depth is not None:
        metrics.log_ship_queue_depth.add(change, {"log_type": log_type})


class ShipStream:
    """One stream's bounded queue, worker thread and keep-alive session."""

    def __init__(self, name, url, headers, log_format="json", retry=None,
                 verify=True, queue_size=1000, session=None):
        retry = retry or {}
        self.name = name
        self.url = url
        self.headers = headers
        self.format = log_format
        self.verify = verify
        self.max_attempts = _setting(retry, "max_attempts", 3, int, 1)
        self.backoff = _setting(retry, "backoff_seconds", 5.0, float, 0.0)
        self.max_backoff = max(self.backoff,
                               _setting(retry, "max_backoff_seconds", 300.0, float, 0.0))
        self.session = session or requests.Session()
        self.queue = Queue(maxsize=queue_size)
        # Consecutive failed attempts: drives the backoff, reset by a success
        self.failures = 0
        self.sent = 0
        self.failed = 0      # attempted, then given up or rejected
        self.dropped = 0     # never attempted: the queue was full
        self._lock = threading.Lock()
        self._seen = set()
        self._unreported = {}
        self._last_report = time.monotonic()
        self._stop = threading.Event()
        self._thread = None

    # -- producer side -----------------------------------------------------

    def put(self, event):
        """Queue an event without blocking. False if the queue is full."""
        try:
            self.queue.put_nowait(event)
        except Full:
            with self._lock:
                self.dropped += 1
            _count(self.name, "dropped")
            if self._first("queue full"):
                LOG.warning("%s: shipping queue full (%d events); new events are "
                            "dropped until it drains", self.name, self.queue.maxsize)
            self.report_drops()
            return False
        _queue_depth(self.name, 1)
        return True

    # -- worker side -------------------------------------------------------

    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name=f"log-ship-{self.name}",
                                        daemon=True)
        self._thread.start()

    def stop(self, drain_seconds=2.0):
        """Give queued events up to drain_seconds, then stop the worker."""
        deadline = time.monotonic() + drain_seconds
        while self.queue.unfinished_tasks and time.monotonic() < deadline:
            time.sleep(0.05)
        self._stop.set()
        try:
            self.queue.put_nowait(_WAKE)
        except Full:
            pass
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        self.report_drops(force=True)
        self.session.close()

    def _run(self):
        while not self._stop.is_set():
            self.report_drops()
            try:
                event = self.queue.get(timeout=1.0)
            except Empty:
                continue
            try:
                if event is not _WAKE:
                    _queue_depth(self.name, -1)
                    self.deliver(event)
            except Exception:
                LOG.exception("%s: unexpected error while shipping an event", self.name)
            finally:
                self.queue.task_done()

    def delay(self):
        """Seconds to wait before the next attempt."""
        if not self.failures:
            return 0.0
        return min(self.max_backoff, self.backoff * 2 ** min(self.failures - 1, 30))

    def deliver(self, event):
        """POST one event with the retry policy. True once it is delivered."""
        body = self._body(event)
        error = None
        for attempt in range(1, self.max_attempts + 1):
            if self.failures and self._stop.wait(self.delay()):
                return False
            outcome, detail = self._post(body)
            if outcome == DELIVERED:
                if self.failures:
                    LOG.info("%s: delivering again after %d failed attempt(s)",
                             self.name, self.failures)
                self.failures = 0
                self.sent += 1
                _count(self.name, "success")
                return True
            if outcome == REJECTED:
                # The collector answered, so this is not an outage to back off from
                self.failures = 0
                self.failed += 1
                _count(self.name, "error")
                if self._first(detail):
                    LOG.error("%s: the collector rejected an event with %s; rejected "
                              "events are dropped. Check the stream's URL and key",
                              self.name, detail)
                self.report_drops()
                return False
            self.failures += 1
            error = detail
            if attempt < self.max_attempts:
                LOG.warning("%s: delivery failed (attempt %d of %d): %s; retrying in %g s",
                            self.name, attempt, self.max_attempts, detail, self.delay())
        self.failed += 1
        _count(self.name, "error")
        LOG.warning("%s: event dropped after %d failed attempts (%s); next attempt in %g s",
                    self.name, self.max_attempts, error, self.delay())
        return False

    def _body(self, event):
        if self.format == "json":
            return json.dumps(event).encode("utf-8")
        return (event if isinstance(event, str) else str(event)).encode("utf-8")

    def _post(self, body):
        try:
            response = self.session.post(
                self.url, data=body, headers=self.headers, verify=self.verify,
                timeout=(CONNECT_TIMEOUT_SECONDS, READ_TIMEOUT_SECONDS))
        except requests.exceptions.SSLError as exc:
            return RETRY, (f"{str(exc)[:300]} (LOG_SHIPPING_VERIFY_TLS=false accepts a "
                           "test collector with a self-signed certificate)")
        except requests.exceptions.RequestException as exc:
            return RETRY, str(exc)[:300]
        status = response.status_code
        if 200 <= status < 300:
            return DELIVERED, None
        detail = f"HTTP {status}"
        if status in (408, 429) or status >= 500:
            text = response.text[:200].strip()
            return RETRY, f"{detail} {text}" if text else detail
        return REJECTED, detail

    # -- drop accounting ---------------------------------------------------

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
                    self.name, sum(unreported.values()), parts,
                    self.dropped + self.failed)


class LogShipper:
    """HTTP POST-based log shipper for SIEM integration."""

    # Queue size per stream, to prevent unbounded memory growth
    MAX_QUEUE_SIZE = 1000
    # The streams this module produces
    STREAMS = ("netbank_application", "netbank_concierge", "netbank_auth")

    def __init__(self, config_path="config/logging.yaml"):
        self._raw_config = {}
        self.config = self._load_config(config_path)
        # LOG_SHIPPING_ENABLED overrides the file so a container can turn log
        # shipping on without editing config/logging.yaml, which is otherwise
        # the one setting that forces a file edit (every URL and token is
        # already an ${ENV} placeholder). Keeps a redeployed container's
        # configuration entirely in its environment.
        self.enabled = shipping_enabled(self.config)
        self.verify_tls = verify_tls(self.config)
        self.endpoints = self.config.get("endpoints") or {}
        self.retry_config = (self.config.get("log_shipping") or {}).get("retry") or {}
        self.defaults = self.config.get("defaults") or {}
        self.streams = {}

        if self.enabled:
            self._open_streams()
            self._start_worker()

    def _load_config(self, config_path):
        """Load logging configuration from YAML file."""
        try:
            with open(config_path, 'r') as f:
                self._raw_config = yaml.safe_load(f) or {}
                return self._resolve_env_vars(self._raw_config)
        except FileNotFoundError:
            LOG.warning(f"Logging config not found at {config_path}, using defaults")
            return {"log_shipping": {"enabled": False}}
        except Exception as e:
            LOG.error(f"Error loading logging config: {e}")
            return {"log_shipping": {"enabled": False}}

    def _resolve_env_vars(self, obj):
        """Recursively resolve environment variable placeholders in config."""
        if isinstance(obj, dict):
            return {k: self._resolve_env_vars(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [self._resolve_env_vars(item) for item in obj]
        elif isinstance(obj, str) and obj.startswith("${") and obj.endswith("}"):
            env_var = obj[2:-1]
            return os.environ.get(env_var, "")
        return obj

    def _get_auth_headers(self, endpoint_config):
        """Build authentication headers based on endpoint configuration."""
        return auth_headers(endpoint_config)

    def _open_streams(self):
        """Create a ShipStream for every stream that has somewhere to go."""
        raw_endpoints = self._raw_config.get("endpoints") or {}
        for name in self.STREAMS:
            endpoint = self.endpoints.get(name) or {}
            if not endpoint.get("enabled", False):
                LOG.info("%s is not shipped: endpoints.%s.enabled is false", name, name)
                continue
            url, problem = stream_url(name, endpoint, raw_endpoints.get(name), self.defaults)
            if not url:
                LOG.warning("%s is not shipped: %s", name, problem)
                continue
            self.streams[name] = ShipStream(
                name, url, auth_headers(endpoint), endpoint.get("format", "json"),
                self.retry_config, self.verify_tls, self.MAX_QUEUE_SIZE)
            LOG.info("shipping %s to %s", name, url)
        if self.streams and not self.verify_tls:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            LOG.warning("log shipping does not verify the collector's TLS certificate "
                        "(LOG_SHIPPING_VERIFY_TLS=false)")

    def ship_log(self, log_type, log_data):
        """Ship one entry now, on the caller's thread, with the stream's retry
        policy. True once it is delivered."""
        if not self.enabled:
            return False
        stream = self.streams.get(log_type)
        if stream is None:
            return False
        return stream.deliver(log_data)

    def _start_worker(self):
        """Start one worker thread per stream."""
        for stream in self.streams.values():
            stream.start()
        if self.streams:
            LOG.info("Log shipping workers started for %s", ", ".join(self.streams))

    def stop(self, drain_seconds=2.0):
        """Stop every stream's worker, giving queued events a moment to drain."""
        for stream in self.streams.values():
            stream.stop(drain_seconds)

    def ship_log_async(self, log_type, log_data):
        """Queue a log entry on its stream (non-blocking). Dropped, and
        counted, if the stream's queue is full."""
        if not self.enabled:
            return
        stream = self.streams.get(log_type)
        if stream is not None:
            stream.put(log_data)


# Global log shipper instance. Request threads and the auth generator's thread
# all ask for it, and building one starts worker threads, so it is created
# under a lock: one LogShipper per process, never two.
_log_shipper = None
_log_shipper_lock = threading.Lock()


def get_log_shipper():
    """Get or create the global log shipper instance."""
    global _log_shipper
    shipper = _log_shipper
    if shipper is None:
        with _log_shipper_lock:
            if _log_shipper is None:
                _log_shipper = LogShipper()
            shipper = _log_shipper
    return shipper


def log_bbwaf_event(endpoint, vulnerability, payload, request_obj):
    """
    Log a BBWAF (Broken Bank WAF) security event.
    
    This simulates a WAF/security appliance detecting and logging
    exploitation attempts against vulnerable endpoints.
    """
    shipper = get_log_shipper()
    
    log_data = {
        "timestamp": utc_timestamp(),
        "vendor": "GoCortex",
        "product": "BBWAF",
        "event_type": "security_detection",
        "endpoint": endpoint,
        "vulnerability": vulnerability,
        "payload": str(payload)[:1000] if payload else "",
        "source_ip": request_obj.remote_addr or "unknown",
        "user_agent": request_obj.headers.get("User-Agent", "unknown"),
        "request_method": request_obj.method,
        "request_path": request_obj.path,
        "query_string": request_obj.query_string.decode("utf-8", errors="ignore")[:500]
    }
    
    shipper.ship_log_async("netbank_application", log_data)


# Every netbank_auth event carries every one of these keys, null where it
# does not apply, so a parser sees one shape whatever produced the event.
# The first eleven are the original fields and keep their names, positions
# and types; everything after "simulated" was added in 1.7.0 for login and
# session detection. event_type stays the constant "authentication" so
# existing parsers keep working; event_action is what tells events apart, and
# a rule that counted status as login outcomes needs event_action = "login".
AUTH_EVENT_FIELDS = (
    "timestamp", "vendor", "product", "event_type", "username", "status",
    "source_ip", "user_agent", "country", "device_type", "simulated",
    "event_action", "user_id", "account_type", "privilege", "target_user",
    "failure_reason", "auth_method", "mfa_used", "mfa_method", "mfa_result",
    "session_id", "session_issued_at", "session_expires_at",
    "geo_city", "asn", "asn_org", "device_id", "client_app", "tls_ja4",
    "url_path", "http_status",
)

# User-Agent substrings that mark a scripting runtime or attack tool rather
# than a browser. Note these are claims the client makes about itself.
_SCRIPT_UA_MARKERS = (
    "python-requests", "python-urllib", "aiohttp", "curl/", "wget/",
    "go-http-client", "httpie", "libwww-perl", "java/",
    "powershell", "axios/", "node-fetch", "scrapy", "hydra", "sqlmap",
    "nikto",
)


def build_auth_event(username, status, *, source_ip, user_agent, simulated,
                     timestamp=None, **fields):
    """
    Build one netbank_auth event with the full AUTH_EVENT_FIELDS key set.

    country, geo_city, asn and asn_org are derived from source_ip via the
    auth_networks table, device_type and client_app from user_agent, and
    event_action defaults to "login". Any keyword in AUTH_EVENT_FIELDS
    overrides the derived value.
    """
    unknown = set(fields) - set(AUTH_EVENT_FIELDS)
    if unknown:
        raise ValueError(f"Unknown netbank_auth field(s): {sorted(unknown)}")

    network = auth_networks.lookup(source_ip)
    event = dict.fromkeys(AUTH_EVENT_FIELDS)
    event.update({
        "timestamp": timestamp or utc_timestamp(),
        "vendor": "GoCortex",
        "product": "BrokenBank",
        "event_type": "authentication",
        "username": username,
        "status": status,
        "source_ip": source_ip,
        "user_agent": user_agent,
        "country": network.country if network else auth_networks.HOME_COUNTRY,
        "device_type": _detect_device_type(user_agent),
        "simulated": simulated,
        "event_action": "login",
        "geo_city": network.cities[0] if network else None,
        "asn": network.asn if network else None,
        "asn_org": network.asn_org if network else None,
        "client_app": _detect_client_app(user_agent),
    })
    event.update(fields)
    return event


def log_auth_event(username, status, request_obj, simulated=False, **fields):
    """
    Log an authentication event to the netbank_auth stream.

    Args:
        username: The username attempting authentication
        status: "success" or "failure" ("signup_success" for /signup)
        request_obj: Flask request object
        simulated: True if this is generated background traffic
        **fields: Any further AUTH_EVENT_FIELDS (event_action, session_id...)
    """
    shipper = get_log_shipper()

    user_agent = request_obj.headers.get("User-Agent", "unknown") if request_obj else "unknown"
    source_ip = (request_obj.remote_addr or "unknown") if request_obj else "unknown"
    if request_obj is not None:
        fields.setdefault("url_path", request_obj.path)

    log_data = build_auth_event(
        username, status,
        source_ip=source_ip, user_agent=user_agent, simulated=simulated,
        **fields,
    )

    shipper.ship_log_async("netbank_auth", log_data)


# A real /netbank session re-reports itself at most this often while it stays
# on the address and browser that opened it. A change of either is reported
# on the request that shows it, which is what makes a replayed session cookie
# visible: the cookie is signed with a hard-coded key and never expires.
NETBANK_SESSION_REFRESH_SECONDS = 300


def log_netbank_view(flask_session, request_obj, username, account_number):
    """
    Report a real /netbank visit on the netbank_auth stream.

    /netbank grants a session with no credentials at all, so the first visit
    is logged as a login with auth_method "none". Later visits are logged as
    session_refresh against the same session_id, throttled unless the source
    address or User-Agent differs from the one the session was opened from.
    """
    now = time.time()
    source_ip = (request_obj.remote_addr or "unknown") if request_obj else "unknown"
    user_agent = request_obj.headers.get("User-Agent", "unknown") if request_obj else "unknown"

    session_id = flask_session.get("auth_session_id")
    if not session_id:
        session_id = f"sess-{secrets.token_hex(12)}"
        flask_session["auth_session_id"] = session_id
        flask_session["auth_issued_at"] = utc_timestamp()
        flask_session["auth_device_id"] = f"dev-{secrets.token_hex(6)}"
        flask_session["auth_ip"] = source_ip
        flask_session["auth_ua"] = user_agent
        event_action = "login"
    elif (source_ip != flask_session.get("auth_ip")
          or user_agent != flask_session.get("auth_ua")
          or now - flask_session.get("auth_last_event", 0) >= NETBANK_SESSION_REFRESH_SECONDS):
        event_action = "session_refresh"
    else:
        return
    flask_session["auth_last_event"] = now

    log_auth_event(
        username, "success", request_obj,
        event_action=event_action,
        user_id=f"cus-{account_number}",
        account_type="customer",
        privilege="retail_customer",
        auth_method="none",
        mfa_used=False,
        mfa_method="none",
        mfa_result="not_enrolled",
        session_id=session_id,
        session_issued_at=flask_session.get("auth_issued_at"),
        device_id=flask_session.get("auth_device_id"),
        http_status=200,
    )


def log_concierge_event(event_type, request_obj, *, session_id, turn_id,
                        model_name, prompt_text=None, response_text=None,
                        response_path=None, context_document_count=0,
                        context_document_labels=None, document_label=None,
                        source_url=None, body_preview=None, body_length=None):
    """
    Log a Mars Banking Initiative Concierge event to the netbank_concierge stream.

    event_type is one of:
      - "prompt"          : inbound user prompt to /concierge/chat
      - "response"        : Concierge model output for /concierge/chat
      - "context_loaded"  : indirect-injection sink fired (URL or text upload)
      - "agent_command"   : /concierge/agent executed the model's suggested
                            shell command with no validation (LLM08)

    The two chat events share a turn_id so a prompt-injection ruleset in XSIAM
    can correlate the user's payload with the model's leaked output. The
    context_loaded event captures attacker-controlled document text as it
    enters the Concierge context window.
    """
    shipper = get_log_shipper()

    user_agent = request_obj.headers.get("User-Agent", "unknown") if request_obj else "unknown"
    source_ip = request_obj.remote_addr if request_obj else "unknown"
    request_method = request_obj.method if request_obj else "unknown"
    request_path = request_obj.path if request_obj else "unknown"

    log_data = {
        "timestamp": utc_timestamp(),
        "vendor": "GoCortex",
        "product": "Concierge",
        "event_type": event_type,
        "source_ip": source_ip,
        "user_agent": user_agent,
        "request_method": request_method,
        "request_path": request_path,
        "session_id": session_id,
        "turn_id": turn_id,
        "model_name": model_name,
        "context_document_count": context_document_count,
        "context_document_labels": list(context_document_labels or []),
    }

    if prompt_text is not None:
        log_data["prompt_text"] = str(prompt_text)
    if response_text is not None:
        log_data["response_text"] = str(response_text)
    if response_path is not None:
        log_data["response_path"] = response_path
    if document_label is not None:
        log_data["document_label"] = document_label
    if source_url is not None:
        log_data["source_url"] = source_url
    if body_length is not None:
        log_data["body_length"] = body_length
    if body_preview is not None:
        # Cap document preview at the same ~1000 char ceiling BBWAF uses for
        # payloads so a single oversized indirect-injection upload cannot
        # blow out the SIEM record.
        log_data["body_preview"] = str(body_preview)[:1000]

    shipper.ship_log_async("netbank_concierge", log_data)


def _detect_country(ip_address):
    """Country for ip_address from the auth_networks table, else the home country."""
    network = auth_networks.lookup(ip_address)
    return network.country if network else auth_networks.HOME_COUNTRY


def _detect_client_app(user_agent):
    """Classify the client from its User-Agent: browser, mobile_app, script or unknown."""
    if not user_agent or user_agent == "unknown":
        return "unknown"
    ua_lower = user_agent.lower()
    if ua_lower.startswith("brokenbankmobile/"):
        return "mobile_app"
    if any(marker in ua_lower for marker in _SCRIPT_UA_MARKERS):
        return "script"
    if ua_lower.startswith("mozilla/"):
        return "browser"
    return "unknown"


def _detect_device_type(user_agent):
    """Detect device type from user agent string."""
    if not user_agent:
        return "unknown"
    
    ua_lower = user_agent.lower()
    
    # Tablet first: iPad Safari also says "Mobile" in its User-Agent
    if any(tablet in ua_lower for tablet in ["ipad", "tablet"]):
        return "tablet"
    elif any(mobile in ua_lower for mobile in ["mobile", "android", "iphone", "ipod"]):
        return "mobile"
    else:
        return "desktop"


# Vulnerability type mapping for BBWAF logging
VULNERABILITY_MAPPING = {
    "/search": "SQL_INJECTION",
    "/comment": "CROSS_SITE_SCRIPTING",
    "/ldap": "LDAP_INJECTION",
    "/deserialize": "INSECURE_DESERIALIZATION",
    "/account/restore_preferences": "INSECURE_DESERIALIZATION",
    "/business/notifications/preview": "TEMPLATE_INJECTION",
    "/admin/logs/retention": "LOG_TAMPERING",
    "/admin/tasks/schedule": "CRON_PERSISTENCE",
    "/api/vault/secrets": "MISSING_AUTHENTICATION",
    "/api/auth/refresh": "JWT_KID_INJECTION",
    "/admin/plugins/install": "SUPPLY_CHAIN_DEPENDENCY_CONFUSION",
    "/latest/meta-data/iam/security-credentials": "CLOUD_METADATA_CREDENTIAL_THEFT",
    "/graphql": "GRAPHQL_INJECTION",
    "/fetch": "SERVER_SIDE_REQUEST_FORGERY",
    "/xml": "XML_EXTERNAL_ENTITY",
    "/redirect": "HTTP_HEADER_INJECTION",
    "/mongo": "NOSQL_INJECTION",
    "/token": "JWT_VERIFICATION_BYPASS",
    "/json": "CODE_INJECTION",
    "/template": "TEMPLATE_INJECTION",
    "/file": "PATH_TRAVERSAL",
    "/wildcard": "PATH_TRAVERSAL",
    "/download": "PATH_TRAVERSAL",
    "/admin": "BROKEN_ACCESS_CONTROL",
    "/hash": "WEAK_CRYPTOGRAPHY",
    "/encrypt": "WEAK_CRYPTOGRAPHY",
    "/ssl_test": "WEAK_TLS_CONFIGURATION",
    "/keyexchange": "UNAUTHENTICATED_KEY_EXCHANGE",
    "/transfer": "CSRF_DISABLED",
    "/credentials": "CLEARTEXT_CREDENTIALS",
    "/debug": "INFORMATION_DISCLOSURE",
    "/log": "LOG_INJECTION",
    "/exception": "IMPROPER_ERROR_HANDLING",
    "/random": "WEAK_RANDOM_GENERATION",
    "/none": "NULL_POINTER_ACCESS",
    "/email": "CLEARTEXT_TRANSMISSION",
    "/ml_model": "INSECURE_MODEL_DOWNLOAD",
    "/pytorch": "INSECURE_MODEL_LOADING",
    "/redis": "UNENCRYPTED_CONNECTION",
    "/html": "IMPROPER_OUTPUT_NEUTRALISATION",
    "/resource": "RESOURCE_EXHAUSTION",
    "/dh_exchange": "WEAK_KEY_EXCHANGE",
    "/config": "CODE_INJECTION",
    "/custom_scheme": "AUTHORISATION_BYPASS",
    "/ldap_anon": "ANONYMOUS_BINDING",
    "/ipmi": "INSECURE_CONFIGURATION",
    "/permissions": "INSECURE_FILE_PERMISSIONS",
    "/tensorflow": "INSECURE_MODEL_SECURITY",
    "/exhaust": "RESOURCE_EXHAUSTION",
    "/database": "HARDCODED_CREDENTIALS"
}


def _match_vulnerable_endpoint(path, routed=True):
    """Return the VULNERABILITY_MAPPING key that covers path, or None.

    A key covers the path it names and every path beneath it, so
    "/api/vault/secrets" covers "/api/vault/secrets/database/production" and
    "/latest/meta-data/iam/security-credentials" covers the role list and
    each role. A key never covers a path that merely shares its leading
    characters: "/log" covers "/log/<message>" but not "/login".

    An exact key always wins. Beneath that the longest covering key wins,
    whatever the mapping's order, so a path under "/admin/logs/retention"
    never falls back to "/admin". Pass routed=False when the request reached
    no route: then only an exact key counts, so a scanner probing
    "/admin/.env" is not reported as the /admin access-control finding.
    """
    if path in VULNERABILITY_MAPPING:
        return path
    if not routed:
        return None
    covering = [key for key in VULNERABILITY_MAPPING if path.startswith(key + "/")]
    return max(covering, key=len) if covering else None


def bbwaf_logging_middleware(app):
    """
    Flask middleware to log exploitation attempts on vulnerable endpoints.

    This captures requests to known vulnerable endpoints and logs them
    with BBWAF branding for SIEM ingestion. The event's endpoint field is
    the VULNERABILITY_MAPPING key that matched and request_path is the path
    actually requested, so /api/vault/secrets/database/production is
    reported as endpoint /api/vault/secrets.
    """
    @app.before_request
    def log_vulnerable_endpoint_access():
        from flask import request

        endpoint = _match_vulnerable_endpoint(
            request.path, routed=request.url_rule is not None)

        if endpoint is not None:
            vulnerability = VULNERABILITY_MAPPING[endpoint]

            if request.method == "GET":
                payload = request.query_string.decode("utf-8", errors="ignore")
            elif request.method == "POST":
                payload = request.get_data(as_text=True)[:1000]
            else:
                payload = ""

            log_bbwaf_event(endpoint, vulnerability, payload, request)
    
    return app
