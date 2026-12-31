#!/usr/bin/env python3
# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# GoCortex Broken Bank - Tomcat Log Forwarder
# Version: 1.8.0
#
# This script tails Tomcat access logs and forwards each line to a configured
# HTTP endpoint for SIEM ingestion (the tomcat_access stream). Lines are
# shipped verbatim as text/plain in the format Tomcat writes them: the stock
# Tomcat 8.5 AccessLogValve "common" pattern (%h %l %u %t "%r" %s %b),
# which carries no Referer or User-Agent. One line per POST, with no trailing
# newline.
#
# Usage:
#   python scripts/log-forwarder.py [--log-path /path/to/tomcat/logs] [--config config/logging.yaml]
#
# Environment variables:
#   LOG_SHIPPING_ENABLED - master switch for every stream, this one included
#                          (overrides log_shipping.enabled in logging.yaml)
#   LOG_ENDPOINT_TOMCAT_ACCESS - HTTP endpoint URL for log shipping
#   LOG_AUTH_TOMCAT_ACCESS - Authentication token for the endpoint
#   LOG_SHIPPING_VERIFY_TLS - false to accept a collector with a self-signed
#                             certificate (verified by default)
#
# It follows the same rules as log_shipping.py. With shipping off, or with no
# URL for tomcat_access (its own, or defaults.base_url + defaults.path), it
# ships nothing and idles; a base_url still carrying the MYTENANT placeholder
# counts as blank. Lines go out in order over one keep-alive session. The
# access log on disk is the queue: a line is passed only once the collector
# has accepted it, so a collector that does not answer, times out or answers
# HTTP 408, 429 or 5xx holds the line, which is retried after
# log_shipping.retry.backoff_seconds, doubling with each consecutive failure
# up to max_backoff_seconds. Nothing is lost while it is down. A line the
# collector rejects (any other HTTP 4xx) is skipped.
#
# Every localhost_access_log.*.txt in the log directory is followed. A file
# that exists at start-up is followed from its end, so a restart does not
# ship old lines again; one created later (the next day's file) is followed
# from its start. A file that is truncated or replaced is read again from its
# start. A line Tomcat has not finished writing waits for the next pass.

import argparse
import glob
import logging
import os
import re
import signal
import threading
import time

import requests
import urllib3
import yaml

LOG = logging.getLogger("log-forwarder")

TRUE_VALUES = ("1", "true", "yes", "on")
FALSE_VALUES = ("0", "false", "no", "off")

# Outcomes of one POST
DELIVERED = "delivered"
RETRY = "retry"
REJECTED = "rejected"

_ENV_PLACEHOLDER = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$")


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
    """The URL a stream ships to, as (url, None), or ("", why it is not shipped)."""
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
    """Content-Type and authentication headers for the endpoint."""
    headers = {"Content-Type": "text/plain"}
    auth_config = endpoint_config.get("auth") or {}
    auth_type = auth_config.get("type", "none")
    if auth_type == "header":
        if auth_config.get("header_value"):
            headers[auth_config.get("header_name", "Authorization")] = auth_config["header_value"]
    elif auth_type == "bearer":
        if auth_config.get("token"):
            headers["Authorization"] = "Bearer " + auth_config["token"]
    elif auth_type == "basic":
        import base64
        if auth_config.get("username") and auth_config.get("password"):
            raw = f"{auth_config['username']}:{auth_config['password']}".encode()
            headers["Authorization"] = "Basic " + base64.b64encode(raw).decode()
    return headers


def _setting(mapping, key, default, cast, minimum):
    try:
        value = cast(mapping.get(key, default))
    except (TypeError, ValueError):
        LOG.warning("log_shipping.retry.%s is not a number; using %s", key, default)
        value = default
    return max(minimum, value)


class FilePosition:
    """How far one access log has been shipped, and which file that was."""

    __slots__ = ("identity", "offset")

    def __init__(self, identity, offset):
        self.identity = identity
        self.offset = offset


class TomcatLogForwarder:
    """Forwards Tomcat access logs to HTTP endpoint."""

    STREAM = "tomcat_access"
    PATTERN = "localhost_access_log.*.txt"
    POLL_SECONDS = 1.0
    CONNECT_TIMEOUT_SECONDS = 5
    READ_TIMEOUT_SECONDS = 10
    # Skipped (rejected) lines are summarised at most this often
    REPORT_SECONDS = 60

    def __init__(self, log_path=None, config_path="config/logging.yaml", session=None):
        self.raw_config = {}
        self.config = self._load_config(config_path)
        self.log_path = log_path or self._detect_log_path()
        self.enabled = shipping_enabled(self.config)
        self.verify_tls = verify_tls(self.config)
        retry = (self.config.get("log_shipping") or {}).get("retry") or {}
        self.backoff = _setting(retry, "backoff_seconds", 5.0, float, 0.0)
        self.max_backoff = max(self.backoff,
                               _setting(retry, "max_backoff_seconds", 300.0, float, 0.0))
        self.endpoint_config = self._get_endpoint_config()
        self.session = session or requests.Session()
        self.positions = {}
        self.scanned = False
        self.failures = 0
        self.sent = 0
        self.skipped = 0
        self._rejected = set()
        self._unreported_skips = 0
        self._last_report = time.monotonic()
        self._stop = threading.Event()
        self.running = False

    # -- configuration -----------------------------------------------------

    def _load_config(self, config_path):
        """Load logging configuration from YAML."""
        try:
            with open(config_path, 'r') as f:
                self.raw_config = yaml.safe_load(f) or {}
                return self._resolve_env_vars(self.raw_config)
        except FileNotFoundError:
            LOG.warning(f"Config not found at {config_path}, using environment variables")
            return {}
        except Exception as e:
            LOG.error(f"Error loading config: {e}")
            return {}

    def _resolve_env_vars(self, obj):
        """Recursively resolve environment variable placeholders."""
        if isinstance(obj, dict):
            return {k: self._resolve_env_vars(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [self._resolve_env_vars(item) for item in obj]
        elif isinstance(obj, str) and obj.startswith("${") and obj.endswith("}"):
            env_var = obj[2:-1]
            return os.environ.get(env_var, "")
        return obj

    def _detect_log_path(self):
        """Detect Tomcat log directory."""
        common_paths = [
            "/opt/tomcat/logs",
            "/var/log/tomcat",
            "/usr/share/tomcat/logs",
            "./logs",
            "../exploit-app/logs"
        ]

        for path in common_paths:
            if os.path.isdir(path):
                return path

        return "/opt/tomcat/logs"

    def _get_endpoint_config(self):
        """The tomcat_access endpoint: url ("" when it is not shipped), the
        reason when it is not, its own switch and its request headers."""
        endpoint = (self.config.get("endpoints") or {}).get(self.STREAM)
        raw_endpoint = (self.raw_config.get("endpoints") or {}).get(self.STREAM)
        if endpoint is None:
            # No config file: the environment alone
            endpoint = {
                "url": os.environ.get("LOG_ENDPOINT_TOMCAT_ACCESS", ""),
                "enabled": True,
                "auth": {"type": "header", "header_name": "Authorization",
                         "header_value": os.environ.get("LOG_AUTH_TOMCAT_ACCESS", "")},
            }
            raw_endpoint = {"url": "${LOG_ENDPOINT_TOMCAT_ACCESS}"}
        url, problem = stream_url(self.STREAM, endpoint, raw_endpoint,
                                  self.config.get("defaults") or {})
        return {
            "url": url,
            "problem": problem,
            "enabled": bool(endpoint.get("enabled", True)),
            "headers": auth_headers(endpoint),
        }

    def idle_reason(self):
        """Why nothing will be shipped, as (log level, message), or None."""
        if not self.enabled:
            return logging.INFO, ("log shipping is off (LOG_SHIPPING_ENABLED or "
                                  "log_shipping.enabled); tomcat_access is not shipped")
        if not self.endpoint_config["enabled"]:
            return logging.INFO, ("tomcat_access is not shipped: "
                                  "endpoints.tomcat_access.enabled is false")
        if not self.endpoint_config["url"]:
            return logging.WARNING, ("tomcat_access is not shipped: "
                                     + self.endpoint_config["problem"])
        return None

    # -- following the access logs ----------------------------------------

    def _list_files(self):
        """Every access log as (path, stat), oldest first."""
        found = []
        for path in glob.glob(os.path.join(self.log_path, self.PATTERN)):
            try:
                found.append((path, os.stat(path)))
            except OSError:
                continue
        found.sort(key=lambda item: (item[1].st_mtime, item[0]))
        return found

    def _follow(self, path, st, at_start_up):
        """The position for path, noticing a new, replaced or truncated file."""
        identity = (st.st_dev, st.st_ino)
        position = self.positions.get(path)
        if position is None:
            position = FilePosition(identity, st.st_size if at_start_up else 0)
            self.positions[path] = position
            if not at_start_up:
                LOG.info("following new access log %s from its start", path)
        elif position.identity != identity:
            LOG.info("%s was replaced; reading it from its start", path)
            position.identity, position.offset = identity, 0
        elif st.st_size < position.offset:
            LOG.info("%s was truncated; reading it again from its start", path)
            position.offset = 0
        return position

    def poll(self):
        """One pass over the access logs: ship every complete new line, oldest
        file first. Returns the seconds to wait before the next pass."""
        at_start_up = not self.scanned
        files = self._list_files()
        # Any file not in this first listing was created after start-up
        self.scanned = True
        present = {path for path, _ in files}
        for path in [p for p in self.positions if p not in present]:
            del self.positions[path]
        for path, st in files:
            position = self._follow(path, st, at_start_up)
            if st.st_size > position.offset and not self._ship_new_lines(path, position):
                return self.delay()
        if at_start_up and files:
            LOG.info("%d existing access log(s) in %s followed from their end",
                     len(files), self.log_path)
        self._report_skips()
        return self.POLL_SECONDS

    def _ship_new_lines(self, path, position):
        """Ship the complete lines after position. False if the collector
        failed, leaving the line it failed on to be retried."""
        try:
            handle = open(path, "rb")
        except OSError:
            return True
        with handle:
            st = os.fstat(handle.fileno())
            if (st.st_dev, st.st_ino) != position.identity:
                return True  # replaced since the last stat; the next pass sees it
            handle.seek(position.offset)
            while not self._stop.is_set():
                raw = handle.readline()
                if not raw.endswith(b"\n"):
                    break  # end of file, or a line Tomcat is still writing
                line = raw.decode("utf-8", "replace").strip()
                if line and self._deliver(line) == RETRY:
                    return False
                position.offset = handle.tell()
        return True

    # -- delivery ----------------------------------------------------------

    def delay(self):
        """Seconds to wait before retrying after self.failures failures."""
        if not self.failures:
            return self.POLL_SECONDS
        return min(self.max_backoff, self.backoff * 2 ** min(self.failures - 1, 30))

    def _deliver(self, line):
        outcome, detail = self._post(line)
        if outcome == DELIVERED:
            if self.failures:
                LOG.info("tomcat_access: delivering again after %d failed attempt(s)",
                         self.failures)
            self.failures = 0
            self.sent += 1
        elif outcome == REJECTED:
            self.failures = 0
            self.skipped += 1
            if detail in self._rejected:
                self._unreported_skips += 1
            else:
                self._rejected.add(detail)
                LOG.error("tomcat_access: the collector rejected a line with %s; rejected "
                          "lines are skipped. Check LOG_ENDPOINT_TOMCAT_ACCESS and "
                          "LOG_AUTH_TOMCAT_ACCESS", detail)
        else:
            self.failures += 1
            LOG.warning("tomcat_access: delivery failed (%d in a row): %s; holding the "
                        "line and retrying in %g s", self.failures, detail, self.delay())
        return outcome

    def _post(self, line):
        try:
            response = self.session.post(
                self.endpoint_config["url"], data=line.encode("utf-8"),
                headers=self.endpoint_config["headers"], verify=self.verify_tls,
                timeout=(self.CONNECT_TIMEOUT_SECONDS, self.READ_TIMEOUT_SECONDS))
        except requests.exceptions.SSLError as exc:
            return RETRY, (f"{str(exc)[:300]} (LOG_SHIPPING_VERIFY_TLS=false accepts a "
                           "test collector with a self-signed certificate)")
        except requests.exceptions.RequestException as exc:
            return RETRY, str(exc)[:300]
        status = response.status_code
        if 200 <= status < 300:
            return DELIVERED, None
        if status in (408, 429) or status >= 500:
            return RETRY, f"HTTP {status}"
        return REJECTED, f"HTTP {status}"

    def _report_skips(self):
        now = time.monotonic()
        if self._unreported_skips and now - self._last_report >= self.REPORT_SECONDS:
            LOG.warning("tomcat_access: %d more rejected line(s) skipped; %d in total",
                        self._unreported_skips, self.skipped)
            self._unreported_skips = 0
            self._last_report = now

    # -- main loop ---------------------------------------------------------

    def run(self):
        """Main forwarder loop."""
        self.running = True
        idle = self.idle_reason()
        if idle is not None:
            # Stay up, idle, so supervisord does not restart the forwarder in
            # a loop when shipping is simply switched off
            LOG.log(*idle)
            while not self._stop.wait(3600):
                pass
            self.running = False
            return

        if not self.verify_tls:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            LOG.warning("the collector's TLS certificate is not verified "
                        "(LOG_SHIPPING_VERIFY_TLS=false)")
        LOG.info("shipping tomcat_access to %s (from %s)",
                 self.endpoint_config["url"], os.path.join(self.log_path, self.PATTERN))

        while not self._stop.is_set():
            try:
                wait = self.poll()
            except Exception as e:
                LOG.error(f"Error in forwarder loop: {e}")
                wait = 5.0
            self._stop.wait(wait)

        self.session.close()
        self.running = False
        LOG.info("Tomcat log forwarder stopped")

    def stop(self):
        """Stop the forwarder."""
        self._stop.set()


def main():
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s'
    )
    parser = argparse.ArgumentParser(description="Tomcat Log Forwarder for SIEM")
    parser.add_argument(
        "--log-path",
        help="Path to Tomcat logs directory",
        default=None
    )
    parser.add_argument(
        "--config",
        help="Path to logging.yaml config file",
        default="config/logging.yaml"
    )

    args = parser.parse_args()

    forwarder = TomcatLogForwarder(
        log_path=args.log_path,
        config_path=args.config
    )
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: forwarder.stop())

    forwarder.run()


if __name__ == "__main__":
    main()
