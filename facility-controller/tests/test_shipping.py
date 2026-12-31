# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
import json
import logging
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from queue import Queue

from facility import shipper as shipping
from facility.events import FIELDS, Emitter
from facility.shipper import Shipper

REPO_LOGGING = os.path.join(os.path.dirname(__file__), "..", "..", "config",
                            "logging.yaml")


class Collector:
    """A mock XSIAM HTTP collector. It speaks HTTP/1.1 with keep-alive and
    answers each POST with the next status in statuses (the last one
    repeats), after delay seconds. idle_timeout closes a connection left idle
    that long. in_flight and most_in_flight count the POSTs being answered
    at once."""

    def __init__(self, statuses=(200,), tls=None, idle_timeout=None, delay=0.0):
        self.requests = []
        self.statuses = list(statuses)
        self.lock = threading.Lock()
        self.in_flight = 0
        self.most_in_flight = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = idle_timeout

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                with outer.lock:
                    outer.in_flight += 1
                    outer.most_in_flight = max(outer.most_in_flight, outer.in_flight)
                if delay:
                    time.sleep(delay)
                with outer.lock:
                    outer.in_flight -= 1
                    outer.requests.append((self.path, dict(self.headers), body,
                                           self.client_address[1]))
                    status = (outer.statuses.pop(0) if len(outer.statuses) > 1
                              else outer.statuses[0])
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.block_on_close = False
        if tls is not None:
            self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
        self.url = "%s://127.0.0.1:%d" % ("https" if tls else "http",
                                          self.server.server_port)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def ports(self):
        with self.lock:
            return {r[3] for r in self.requests}

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def dead_url():
    """An http URL on a local port nothing listens on."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    return "http://127.0.0.1:%d/logs/v1/event" % port


def self_signed_tls(directory):
    """A server TLS context with a throwaway self-signed certificate."""
    openssl = shutil.which("openssl")
    if openssl is None:
        raise unittest.SkipTest("openssl is not installed")
    key, cert = os.path.join(directory, "key.pem"), os.path.join(directory, "cert.pem")
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", key, "-out", cert, "-days", "1",
                    "-subj", "/CN=collector.example"],
                   check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context


def wait_for(predicate, seconds=5):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


class EnvGuard(unittest.TestCase):
    KEYS = ("LOG_SHIPPING_ENABLED", "LOG_SHIPPING_VERIFY_TLS",
            "LOG_ENDPOINT_NETBANK_FACILITY", "LOG_AUTH_NETBANK_FACILITY")

    def setUp(self):
        self._saved = {k: os.environ.pop(k, None) for k in self.KEYS}

    def tearDown(self):
        for k, v in self._saved.items():
            os.environ.pop(k, None)
            if v is not None:
                os.environ[k] = v

    def collector(self, statuses=(200,), **kwargs):
        collector = Collector(statuses, **kwargs)
        self.addCleanup(collector.close)
        return collector

    def started(self, url, **settings):
        """A started Shipper for url, with quick retries unless overridden."""
        os.environ.update(LOG_SHIPPING_ENABLED="true", LOG_ENDPOINT_NETBANK_FACILITY=url)
        shipper = Shipper(REPO_LOGGING)
        shipper.backoff = settings.get("backoff", 0.01)
        shipper.max_backoff = settings.get("max_backoff", 1.0)
        shipper.max_attempts = settings.get("max_attempts", 3)
        shipper.start()
        self.addCleanup(shipper.stop, 0)
        return shipper

    def config_with(self, old, new):
        """A copy of the shipped logging.yaml with old replaced by new."""
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        with open(REPO_LOGGING) as handle:
            text = handle.read()
        self.assertIn(old, text)
        path = os.path.join(directory, "logging.yaml")
        with open(path, "w") as handle:
            handle.write(text.replace(old, new))
        return path


class ShipperTests(EnvGuard):
    def test_stream_exists_in_shipped_logging_yaml(self):
        shipper = Shipper(REPO_LOGGING)
        self.assertEqual((shipper.vendor, shipper.product), ("GoCortex", "Facility"))
        self.assertFalse(shipper.enabled)  # off by default, like the app
        self.assertTrue(shipper.verify_tls)
        self.assertEqual((shipper.max_attempts, shipper.backoff, shipper.max_backoff),
                         (6, 5.0, 300.0))

    def test_ships_json_with_raw_authorization_header(self):
        collector = self.collector()
        os.environ.update(LOG_SHIPPING_ENABLED="true",
                          LOG_ENDPOINT_NETBANK_FACILITY=collector.url + "/logs/v1/event",
                          LOG_AUTH_NETBANK_FACILITY="secret-key")
        shipper = Shipper(REPO_LOGGING)
        shipper.start()
        self.addCleanup(shipper.stop, 0)
        emitter = Emitter(shipper, site_id="S1", asset="A1", stdout=False)
        emitter.emit("telemetry", value=1.5)
        self.assertTrue(wait_for(lambda: collector.requests))
        path, headers, body, _ = collector.requests[0]
        self.assertEqual(path, "/logs/v1/event")
        self.assertEqual(headers["Authorization"], "secret-key")  # no Bearer
        self.assertEqual(headers["Content-Type"], "application/json")
        event = json.loads(body)
        self.assertEqual(list(event), list(FIELDS))
        self.assertEqual(event["site_id"], "S1")

    def test_events_share_one_keep_alive_connection(self):
        collector = self.collector()
        shipper = self.started(collector.url)
        for n in range(shipping.BACKLOG):         # no backlog: the first worker alone
            self.assertTrue(shipper.ship({"n": n}))
        self.assertTrue(wait_for(lambda: shipper.sent == shipping.BACKLOG))
        self.assertEqual([json.loads(r[2])["n"] for r in collector.requests],
                         list(range(shipping.BACKLOG)))
        self.assertEqual(len(collector.ports()), 1)
        self.assertEqual([lane.conn.opened for lane in shipper._lanes], [1] + [0] * (shipping.WORKERS - 1))

    def test_a_backlog_drains_over_several_connections_one_event_per_post(self):
        collector = self.collector(delay=0.05)    # a collector about 50 ms away
        shipper = self.started(collector.url)
        count = 60
        for n in range(count):
            self.assertTrue(shipper.ship({"n": n}))
        self.assertTrue(wait_for(lambda: shipper.sent == count, 10))
        bodies = [json.loads(r[2]) for r in collector.requests]
        self.assertEqual(sorted(body["n"] for body in bodies), list(range(count)))  # each once
        self.assertTrue(all(set(body) == {"n"} for body in bodies))              # one event per POST
        self.assertGreater(collector.most_in_flight, 1)
        self.assertLessEqual(collector.most_in_flight, shipping.WORKERS)
        self.assertLessEqual(len(collector.ports()), shipping.WORKERS)
        self.assertEqual((shipper.failed, shipper.dropped), (0, 0))
        # drained: the helpers stand down, and the next event goes out on the
        # first worker's connection
        self.assertTrue(wait_for(lambda: not shipper._backlog.is_set(), 3))
        time.sleep(shipping.HELPER_IDLE_SECONDS + 0.2)
        shipper.ship({"n": count})
        self.assertTrue(wait_for(lambda: shipper.sent == count + 1))
        first = shipper._lanes[0].conn._conn.sock.getsockname()[1]
        self.assertEqual(collector.requests[-1][3], first)

    def test_an_answer_to_one_worker_ends_the_others_backoff(self):
        collector = self.collector([503, 200])
        shipper = self.started(collector.url, backoff=30, max_backoff=30)
        with self.assertLogs("facility.shipper", level="INFO") as logs:
            shipper.ship({"n": 0})                  # 503: the first worker waits 30 s to retry
            self.assertTrue(wait_for(lambda: shipper.failures == 1))
            for n in range(1, shipping.BACKLOG + 2):
                shipper.ship({"n": n})              # a backlog: a helper delivers at once
            self.assertTrue(wait_for(lambda: shipper.sent == shipping.BACKLOG + 2, 5))
        self.assertEqual(shipper.failures, 0)
        self.assertEqual(sorted(json.loads(r[2])["n"] for r in collector.requests),
                         [0] + list(range(shipping.BACKLOG + 2)))   # event 0 twice: the 503, then the retry
        self.assertIn("delivering again after 1 failed attempt(s)", "\n".join(logs.output))

    def test_reopens_a_connection_the_collector_closed(self):
        collector = self.collector(idle_timeout=0.2)
        shipper = self.started(collector.url)
        shipper.ship({"n": 1})
        self.assertTrue(wait_for(lambda: shipper.sent == 1))
        time.sleep(0.6)  # the collector drops the idle connection
        shipper.ship({"n": 2})
        self.assertTrue(wait_for(lambda: shipper.sent == 2))
        self.assertEqual((shipper.failed, shipper.failures), (0, 0))
        self.assertEqual(shipper._lanes[0].conn.opened, 2)

    def test_disabled_by_default_ships_nothing(self):
        shipper = Shipper(REPO_LOGGING)
        shipper.start()
        self.assertFalse(shipper.ship({"x": 1}))

    def test_env_switch_overrides_file(self):
        os.environ["LOG_SHIPPING_ENABLED"] = "false"
        self.assertFalse(Shipper(REPO_LOGGING).enabled)

    def test_blank_endpoint_is_not_shipped_and_warns_once(self):
        os.environ["LOG_SHIPPING_ENABLED"] = "true"
        shipper = Shipper(REPO_LOGGING)
        self.assertEqual(shipper.url, "")
        self.assertFalse(shipper.active())
        with self.assertLogs("facility.shipper", level="WARNING") as logs:
            shipper.start()
            shipper.start()
        self.assertEqual(logs.output, [
            "WARNING:facility.shipper:netbank_facility is not shipped: "
            "LOG_ENDPOINT_NETBANK_FACILITY is not set"])
        self.assertFalse(shipper.ship({"x": 1}))

    def test_placeholder_base_url_is_never_used(self):
        config = self.config_with(
            'base_url: ""', 'base_url: "https://api-MYTENANT.xdr.au.paloaltonetworks.com"')
        os.environ["LOG_SHIPPING_ENABLED"] = "true"
        shipper = Shipper(config)
        self.assertEqual(shipper.url, "")
        self.assertEqual(shipper.problem, "LOG_ENDPOINT_NETBANK_FACILITY is not set and "
                                          "defaults.base_url is still a placeholder")

    def test_a_real_base_url_is_the_fallback(self):
        config = self.config_with('base_url: ""', 'base_url: "https://collector.example"')
        os.environ["LOG_SHIPPING_ENABLED"] = "true"
        self.assertEqual(Shipper(config).url, "https://collector.example/logs/v1/event")

    def test_retries_then_gives_up_on_server_error(self):
        collector = self.collector([500])
        shipper = self.started(collector.url, max_attempts=2)
        with self.assertLogs("facility.shipper", level="WARNING") as logs:
            shipper.ship({"a": 1})
            self.assertTrue(wait_for(lambda: shipper.failed == 1))
        self.assertEqual(len(collector.requests), 2)
        self.assertIn("event dropped after 2 failed attempts", logs.output[-1])

    def test_shipped_retry_window_outlasts_a_short_outage(self):
        collector = self.collector([503, 503, 503, 503, 503, 200])
        os.environ.update(LOG_SHIPPING_ENABLED="true", LOG_ENDPOINT_NETBANK_FACILITY=collector.url)
        shipper = Shipper(REPO_LOGGING)
        shipper.backoff = 0.01  # max_attempts stays as shipped
        shipper.start()
        self.addCleanup(shipper.stop, 0)
        with self.assertLogs("facility.shipper", level="WARNING"):
            shipper.ship({"a": 1})
            self.assertTrue(wait_for(lambda: shipper.sent == 1))
        self.assertEqual(len(collector.requests), 6)
        self.assertEqual(shipper.failed, 0)

    def test_retries_with_backoff_then_delivers(self):
        collector = self.collector([503, 503, 200])
        shipper = self.started(collector.url, backoff=0.1)
        started = time.monotonic()
        shipper.ship({"a": 1})
        self.assertTrue(wait_for(lambda: shipper.sent == 1))
        self.assertGreaterEqual(time.monotonic() - started, 0.29)  # 0.1 s, then 0.2 s
        self.assertEqual(len(collector.requests), 3)
        self.assertEqual((shipper.failed, shipper.failures), (0, 0))

    def test_backoff_doubles_up_to_the_cap(self):
        shipper = Shipper(REPO_LOGGING)
        delays = [shipper.delay(failures) for failures in range(0, 10)]
        self.assertEqual(delays, [0, 5, 10, 20, 40, 80, 160, 300, 300, 300])

    def test_rejection_is_dropped_at_once_and_logged_once(self):
        collector = self.collector([401])
        shipper = self.started(collector.url)
        with self.assertLogs("facility.shipper", level="ERROR") as logs:
            shipper.ship({"a": 1})
            shipper.ship({"a": 2})
            self.assertTrue(wait_for(lambda: shipper.failed == 2))
        self.assertEqual(len(collector.requests), 2)
        self.assertEqual(len(logs.records), 1)
        self.assertIn("rejected an event with HTTP 401", logs.output[0])
        self.assertEqual(shipper.failures, 0)

    def test_full_queue_drops_and_reports(self):
        shipper = Shipper(REPO_LOGGING)
        shipper._queue = Queue(maxsize=2)
        shipper._running = True  # accepting events, with no worker draining them
        with self.assertLogs("facility.shipper", level="WARNING") as logs:
            results = [shipper.ship({"n": n}) for n in range(5)]
            shipper.report_drops(force=True)
        self.assertEqual(results, [True, True, False, False, False])
        self.assertEqual(shipper.dropped, 3)
        self.assertIn("shipping queue full (1000 events)", logs.output[0])
        self.assertIn("2 more event(s) dropped (queue full: 2); 3 dropped in total",
                      logs.output[-1])

    def test_stop_interrupts_a_backoff(self):
        shipper = self.started(dead_url(), backoff=30, max_backoff=30)
        with self.assertLogs("facility.shipper", level="WARNING") as logs:
            shipper.ship({"a": 1})
            self.assertTrue(wait_for(lambda: shipper.failures == 1))
            started = time.monotonic()
            shipper.stop(0)
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(shipper.sent, 0)
        # The event given up at shutdown is counted and reported
        self.assertEqual(shipper.failed, 1)
        self.assertIn("(shutdown: 1); 1 dropped in total", logs.output[-1])

    def test_events_still_queued_at_stop_are_counted(self):
        shipper = Shipper(REPO_LOGGING)
        shipper._queue = Queue()
        shipper._running = True  # accepting events, with no worker draining them
        for n in range(3):
            self.assertTrue(shipper.ship({"n": n}))
        with self.assertLogs("facility.shipper", level="WARNING") as logs:
            shipper.stop(0)
        self.assertEqual(shipper.dropped, 3)
        self.assertEqual(shipper._queue.unfinished_tasks, 0)
        self.assertIn("3 more event(s) dropped (shutdown: 3); 3 dropped in total",
                      logs.output[-1])


class TlsTests(EnvGuard):
    def setUp(self):
        super().setUp()
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        self.https = self.collector(tls=self_signed_tls(directory))

    def test_certificate_verified_by_default(self):
        shipper = self.started(self.https.url, max_attempts=1)
        self.assertTrue(shipper.verify_tls)
        with self.assertLogs("facility.shipper", level="WARNING") as logs:
            shipper.ship({"a": 1})
            self.assertTrue(wait_for(lambda: shipper.failed == 1))
        self.assertIn("LOG_SHIPPING_VERIFY_TLS=false", logs.output[-1])
        self.assertEqual(self.https.requests, [])

    def test_switch_accepts_a_self_signed_collector(self):
        os.environ["LOG_SHIPPING_VERIFY_TLS"] = "false"
        with self.assertLogs("facility.shipper", level="WARNING") as logs:
            shipper = self.started(self.https.url)
        self.assertFalse(shipper.verify_tls)
        self.assertIn("does not verify the collector's TLS certificate", logs.output[0])
        shipper.ship({"a": 1})
        self.assertTrue(wait_for(lambda: shipper.sent == 1))
        self.assertEqual(len(self.https.requests), 1)

    def test_file_switch_and_env_override(self):
        config = self.config_with("verify_tls: true", "verify_tls: false")
        self.assertFalse(Shipper(config).verify_tls)
        os.environ["LOG_SHIPPING_VERIFY_TLS"] = "true"
        self.assertTrue(Shipper(config).verify_tls)


class EmitterTests(unittest.TestCase):
    def test_every_event_has_every_key(self):
        event = Emitter(site_id="S", asset="A", stdout=False).emit("alarm", point="alarm_state")
        self.assertEqual(list(event), list(FIELDS))
        self.assertIs(event["simulated"], False)
        self.assertIsNone(event["mqtt_topic"])

    def test_typo_in_field_name_is_rejected(self):
        emitter = Emitter(stdout=False)
        with self.assertRaises(ValueError):
            emitter.emit("alarm", pont="x")
        with self.assertRaises(ValueError):
            emitter.emit("not_a_type")

    def test_jsonl_file_written_and_rotated(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "events.jsonl")
            emitter = Emitter(jsonl_path=path, stdout=False)
            emitter.emit("telemetry")
            emitter.emit("telemetry")
            with open(path) as handle:
                self.assertEqual(len(handle.readlines()), 2)
            with open(path, "a") as handle:
                handle.write("x" * (5 * 1024 * 1024 + 10))
            emitter.emit("telemetry")
            self.assertTrue(os.path.exists(path + ".1"))


if __name__ == "__main__":
    unittest.main()
