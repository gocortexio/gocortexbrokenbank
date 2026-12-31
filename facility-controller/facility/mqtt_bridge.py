# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Connects the plant to the Mosquitto broker.

State: every point is published, retained, to <root>/<topic>, once at start,
again every few seconds and straight away when a command, setpoint or status
point changes (so a change made over Modbus or BACnet shows up here). A
sensor also goes out straight away when it moves by more than its deadband
since it was last published (report by exception): sensor_deadband_percent of
its display range, from protocols.mqtt in config/facility.yaml, or the
deadband its own mqtt section sets. So when the mains fails,
power/mains_voltage reads 0 within a second of power/mains_ok reading OFF,
rather than at the next periodic pass. AS-100.XT (security/exit_time_left),
the alarm panel's delay timer, has a deadband of 0: it goes out on every
whole second it counts, and reads 0 as the delay ends, with AL-100's change.
The plant updates it silently (a reading, not an event), so it still makes
no change event for the observer.

Commands: every writable point listens on <root>/<topic>/set. Anyone who can
reach the broker can publish there, because the broker allows anonymous
clients and has no ACLs; the sniffer records who published, and this bridge
attributes the resulting plant change to that address.

A retained message on the BMS config topic carries the BMS service account.
Secrets left on a shared bus are a realistic finding, and a fictional one here.

ATM-001's PC (the SpaceATM terminal) is on the same bus. It reports its mode on
<root>/atm/status and drives the cash dispenser with commands on
<root>/cdm/cmd; the dispenser's status goes out, retained, on <root>/cdm/status.
Neither topic is protected, so anyone on the bus can do the same. The PC's
power state is <root>/atm/pc_state (ATM-001.PC, OFF, BOOTING or UP, published
by the plant like any point): while the PC is not UP a report on atm/status is
neither believed nor kept, and once it is UP ATM-001.MODE stays NOT REPORTING
until the PC reports again.

The bridge sends from a fixed source port so the sniffer can ignore it.
"""

import collections
import json
import logging
import math
import queue
import threading
import time

from . import mqtt
from .plant import PlantError

LOG = logging.getLogger("facility.mqtt")
ATM_MODES = {"in_service": 0, "session": 1, "supervisor": 2}
# protocols.mqtt.sensor_deadband_percent when the config leaves it out.
DEFAULT_DEADBAND_PERCENT = 1.0
# How often the run loop looks for a change to publish (seconds).
LOOP_SECONDS = 0.25
TRUE_WORDS = {"on", "true", "1", "yes", "open", "armed"}
FALSE_WORDS = {"off", "false", "0", "no", "closed", "disarmed"}


class PublishLog:
    """Who published to each command topic, oldest first.

    The sniffer sees a client's PUBLISH on the wire a few microseconds before
    the broker delivers it to this bridge, so the two race. A per-topic queue
    keeps them paired: the bridge takes the oldest publisher that has not been
    matched yet, and waits briefly if the sniffer is a little behind. Two
    clients publishing to one topic at once are matched in arrival order."""

    def __init__(self, max_age=30.0):
        self.max_age = max_age
        self._cond = threading.Condition()
        self._topics = collections.defaultdict(collections.deque)
        # The topics the bridge takes publishers for (set by MqttBridge).
        # A publish to any other topic is never taken, so it is not kept:
        # state topics, made-up topics or a fuzzer would otherwise grow
        # this log for the life of the process. None keeps every topic.
        self.consumed = None

    def record(self, topic, source_ip, client_id):
        if self.consumed is not None and topic not in self.consumed:
            return
        with self._cond:
            now = time.monotonic()
            queue_ = self._topics[topic]
            while queue_ and now - queue_[0][2] > self.max_age:
                queue_.popleft()  # never matched: stale
            queue_.append((source_ip, client_id, now))
            self._cond.notify_all()

    def take(self, topic, wait=0.5):
        """The (source_ip, client_id) of the oldest unmatched publish to
        topic, or (None, None) if none shows up within wait seconds."""
        deadline = time.monotonic() + wait
        with self._cond:
            while True:
                queue_ = self._topics[topic]
                while queue_ and time.monotonic() - queue_[0][2] > self.max_age:
                    queue_.popleft()  # never matched: stale
                if queue_:
                    source_ip, client_id, _ = queue_.popleft()
                    return source_ip, client_id
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None, None
                self._cond.wait(remaining)


def sensor_deadbands(points, percent):
    """{sensor name: deadband} for the sensors published on MQTT. A sensor
    whose mqtt section sets a deadband of its own (in its unit, 0 or more)
    has that one, whatever percent says: 0 publishes it on every change, as
    for AS-100.XT, the panel's delay timer, which counts whole seconds.
    Any other has percent of its display range (at least 1 for a
    whole-number point). A percent of 0, or one that is not a number, turns
    that off, and so does a sensor with no display range: it is then
    published on the periodic pass only."""
    try:
        percent = float(percent)
    except (TypeError, ValueError):
        percent = 0.0
    if not math.isfinite(percent):
        percent = 0.0
    bands = {}
    for point in points:
        spec = point.get("mqtt")
        if point.get("kind") != "sensor" or not spec:
            continue
        own = spec.get("deadband")
        if own is not None:
            if (isinstance(own, (int, float)) and not isinstance(own, bool)
                    and math.isfinite(own) and own >= 0):
                bands[point["name"]] = float(own)
                continue
            LOG.warning("%s: mqtt.deadband must be a number of 0 or more, got %r;"
                        " using sensor_deadband_percent", point["name"], own)
        display = point.get("display")
        if percent <= 0 or not display:
            continue
        band = (display[1] - display[0]) * percent / 100.0
        if point.get("type") == "int":
            band = max(band, 1.0)
        if band > 0:
            bands[point["name"]] = band
    return bands


def format_value(point, value):
    if point["type"] == "bool":
        return "ON" if value else "OFF"
    if point["type"] == "int":
        return "%d" % value
    return "%.2f" % value


def parse_value(point, payload):
    """A /set payload as the point's value. A boolean takes the point's own
    state names first (OPEN or CLOSED for CB-101, where OPEN is 0), then the
    usual words."""
    text = payload.decode("utf-8", "replace").strip()
    if point["type"] == "bool":
        word = text.lower()
        states = [str(state).lower() for state in point.get("states") or []]
        if word in states:
            return states.index(word)
        if word in TRUE_WORDS:
            return 1
        if word in FALSE_WORDS:
            return 0
        raise ValueError("not a boolean: %r" % text)
    return float(text)


class MqttBridge:
    def __init__(self, plant, points, mqtt_cfg, timing, write_log=None,
                 host="127.0.0.1", port=None, source_port=47904,
                 client_id="facility-plant", dispenser=None):
        self.plant = plant
        self.dispenser = dispenser
        self.cfg = mqtt_cfg
        self.write_log = write_log
        self.host = host
        self.port = port if port is not None else mqtt_cfg.get("port", 1883)
        self.source_port = source_port
        self.client_id = client_id
        self.publish_seconds = float(timing.get("mqtt_publish_seconds", 10))
        root = mqtt_cfg["root"].rstrip("/")
        self.state_topic = {}
        self.set_topic = {}
        self.point_by_set = {}
        for point in points:
            spec = point.get("mqtt")
            if not spec:
                continue
            topic = root + "/" + spec["topic"]
            self.state_topic[point["name"]] = topic
            if point["kind"] in ("command", "setpoint"):
                self.set_topic[point["name"]] = topic + "/set"
                self.point_by_set[topic + "/set"] = point
        self.points = {p["name"]: p for p in points}
        self.deadband = sensor_deadbands(points, mqtt_cfg.get(
            "sensor_deadband_percent", DEFAULT_DEADBAND_PERCENT))
        self._published = {}           # point -> the value last published
        self.atm_status_topic = root + "/atm/status"
        self.cdm_cmd_topic = root + "/cdm/cmd"
        self.cdm_status_topic = root + "/cdm/status"
        if dispenser is not None:
            dispenser.publish = self.publish_cdm_status
        self._changes = queue.Queue()
        plant.add_listener(self._on_change)
        self.client = None
        if self.write_log is not None:
            consumed = set(self.point_by_set) | {self.atm_status_topic}
            if dispenser is not None:
                consumed.add(self.cdm_cmd_topic)
            self.write_log.consumed = consumed

    def _on_change(self, change):
        if change.point in self.state_topic and self.points[change.point]["kind"] != "sensor":
            self._changes.put(change.point)

    def _publish_point(self, name):
        value = self.plant.get(name)
        self.client.publish(self.state_topic[name], format_value(self.points[name], value),
                            retain=True)
        self._published[name] = value

    def publish_all(self):
        for name in self.state_topic:
            self._publish_point(name)

    def publish_moved(self):
        """Publish each sensor that has moved by more than its deadband since
        it was last published (by anything, with a deadband of 0). Returns
        the names published."""
        moved = []
        for name, band in self.deadband.items():
            last = self._published.get(name)
            if last is None or abs(self.plant.get(name) - last) > band:
                self._publish_point(name)
                moved.append(name)
        return moved

    def publish_config(self):
        topic = self.cfg.get("config_topic")
        if topic and self.cfg.get("config_payload"):
            self.client.publish(topic, json.dumps(self.cfg["config_payload"]),
                                retain=True)

    def publish_cdm_status(self, text):
        client = self.client
        if client is not None and client.connected.is_set():
            client.publish(self.cdm_status_topic, text, retain=True)

    def _sender(self, topic):
        if self.write_log is None:
            return None, None
        return self.write_log.take(topic)

    def _on_atm_status(self, payload):
        source_ip, _ = self._sender(self.atm_status_topic)
        try:
            data = json.loads(payload.decode("utf-8"))
            mode = ATM_MODES[data["mode"]]
        except (UnicodeDecodeError, ValueError, TypeError, KeyError, RecursionError) as exc:
            LOG.info("ignored ATM status: %s", exc)
            return
        self.plant.set_internal("atm_mode", mode, actor="external", protocol="mqtt",
                                simulated=False, source_ip=source_ip)

    def _on_message(self, topic, payload):
        if topic == self.atm_status_topic:
            return self._on_atm_status(payload)
        if topic == self.cdm_cmd_topic:
            if self.dispenser is not None:
                source_ip, client = self._sender(topic)
                self.dispenser.command(payload, source_ip, client)
            return
        point = self.point_by_set.get(topic)
        if point is None:
            return
        source_ip, client = (None, None)
        if self.write_log is not None:
            source_ip, client = self.write_log.take(topic)
        try:
            value = parse_value(point, payload)
            self.plant.write(point["name"], value, actor="external",
                             protocol="mqtt", source_ip=source_ip,
                             simulated=False)
        except (ValueError, PlantError) as exc:
            LOG.info("ignored MQTT command on %s: %s", topic, exc)

    def connect(self):
        """Connect, subscribe and publish the first pass. If the broker drops
        the connection after its CONNACK, the subscribe or a publish fails:
        the connection is then reset at once, which frees the fixed source
        port, and the error goes to the caller."""
        self.client = client = mqtt.MqttClient(self.host, self.port, self.client_id,
                                               source_port=self.source_port,
                                               on_message=self._on_message)
        client.connect()
        try:
            client.subscribe(sorted(self.set_topic.values())
                             + [self.atm_status_topic, self.cdm_cmd_topic])
            self.publish_config()
            self.publish_all()
            if self.dispenser is not None:
                self.publish_cdm_status(json.dumps(self.dispenser.status()))
        except BaseException:
            client.close(abort=True)
            raise
        LOG.info("mqtt bridge connected to %s:%s", self.host, self.port)

    def run(self, stop):
        """Loop until stop is set, reconnecting if the broker goes away."""
        while not stop.is_set():
            try:
                self.connect()
            except (OSError, mqtt.MqttError) as exc:
                LOG.debug("mqtt bridge could not connect: %s", exc)
                stop.wait(2.0)
                continue
            elapsed = 0.0
            try:
                while not stop.is_set() and self.client.connected.is_set():
                    try:
                        name = self._changes.get(timeout=LOOP_SECONDS)
                        self._publish_point(name)
                    except queue.Empty:
                        pass
                    elapsed += LOOP_SECONDS
                    if elapsed >= self.publish_seconds:
                        elapsed = 0.0
                        self.publish_all()
                    else:
                        self.publish_moved()
            except (OSError, mqtt.MqttError):
                pass
            except Exception:
                # Reconnect rather than let the bridge's thread end for good
                LOG.exception("mqtt bridge loop failed")
                stop.wait(1.0)
            finally:
                self.client.close()
        LOG.info("mqtt bridge stopped")
