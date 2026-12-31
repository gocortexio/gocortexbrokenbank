# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Keeps bacserv's objects in step with the plant.

bacserv (bacnet-stack 0.8.5, the vulnerable component) serves a fixed set of
objects whose values nothing feeds. This bridge is a BACnet client on loopback
that, every few seconds:

  1. reads each mapped object. If the value is not the one the bridge last
     put there, another host wrote it: a command or setpoint is applied to the
     plant (so a BACnet write really changes the plant, visible over Modbus
     and MQTT), and a write to a sensor or status object is simply undone.
  2. pushes the plant's current value into any object that differs.

It sends from a fixed UDP source port, so the sniffer can tell this
housekeeping from real requests and not log it.
"""

import logging
import math
import socket
import threading
import time

from . import bacnet
from .plant import PlantError

LOG = logging.getLogger("facility.bacnet")
PRESENT_VALUE = bacnet.PROPERTIES["present-value"]
DEFAULT_PRIORITY = 16
FLOAT_TOLERANCE = 0.01
PUSH_TOLERANCE = 0.05
# An analog-output nothing else uses. The bridge writes a sentinel here; if
# it is ever missing, bacserv restarted (it is the vulnerable component, so
# it can crash) and its zeroed objects must not be mistaken for writes. The
# value has to be inside 0 to 100: bacserv's demo analog outputs reject
# anything else with an error.
CANARY_TYPE, CANARY_INSTANCE, CANARY_VALUE = bacnet.OBJECT_TYPES["analog-output"], 0, 77.0


class BacnetRequestError(Exception):
    pass


class BacnetClient:
    """A minimal synchronous BACnet/IP client on a fixed source port."""

    def __init__(self, source_port=0, timeout=2.0, bind="0.0.0.0"):
        self.timeout = timeout
        self._invoke = 0
        self._lock = threading.Lock()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((bind, source_port))
        self.source_port = self.sock.getsockname()[1]

    def close(self):
        self.sock.close()

    def _exchange(self, target, build):
        with self._lock:
            self._invoke = (self._invoke + 1) & 0xFF
            invoke = self._invoke
            self.sock.sendto(build(invoke), target)
            deadline = time.monotonic() + self.timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise BacnetRequestError("timeout")
                self.sock.settimeout(remaining)
                try:
                    data, addr = self.sock.recvfrom(2048)
                except socket.timeout:
                    raise BacnetRequestError("timeout")
                if addr[:2] != tuple(target[:2]):
                    continue  # not from the server asked: never trust it
                ack = bacnet.parse_ack(data)
                if ack is None or ack[1] != invoke:
                    continue  # not our reply (a stray I-Am, an old reply)
                kind, _, value = ack
                if kind in ("error", "reject", "abort"):
                    raise BacnetRequestError("%s %r" % (kind, value))
                return kind, value

    def read_property(self, target, object_type, instance, property_id=PRESENT_VALUE):
        return self._exchange(target, lambda i: bacnet.read_property_request(
            i, object_type, instance, property_id))[1]

    def write_property(self, target, object_type, instance, value_bytes,
                       priority=DEFAULT_PRIORITY, property_id=PRESENT_VALUE):
        self._exchange(target, lambda i: bacnet.write_property_request(
            i, object_type, instance, property_id, value_bytes, priority))
        return True


class WriteLog:
    """Who last wrote each object, at what priority and when, as seen by the
    sniffer. Lets the bridge attribute a change to a source address, find
    the priority slot an outside writer holds so it can release it, and
    notice a write that left the value as it was."""

    def __init__(self, max_age=15.0):
        self._lock = threading.Lock()
        self._entries = {}
        self.max_age = max_age

    def record(self, label, source_ip, priority, value=None):
        """value is the present-value written, or None if the write was to
        another property, or of a value that is not a number."""
        with self._lock:
            self._entries[label] = (source_ip, priority, time.monotonic(), value)

    def recent(self, label):
        with self._lock:
            entry = self._entries.get(label)
        if entry and time.monotonic() - entry[2] <= self.max_age:
            return entry[0], entry[1]
        return None, None

    def last_write(self, label):
        """(when, value) of the last outside write to label, or (None, None)."""
        with self._lock:
            entry = self._entries.get(label)
        return (entry[2], entry[3]) if entry else (None, None)

    def priority(self, label):
        with self._lock:
            entry = self._entries.get(label)
        return entry[1] if entry and entry[1] else DEFAULT_PRIORITY

    def release(self, label):
        """The bridge has relinquished the writer's slot: forget its priority."""
        with self._lock:
            entry = self._entries.get(label)
            if entry:
                self._entries[label] = (entry[0], None, entry[2], entry[3])


class BacnetBridge:
    def __init__(self, plant, points, client, target, write_log=None,
                 interval=5.0):
        self.plant = plant
        self.client = client
        self.target = target
        self.write_log = write_log or WriteLog()
        self.interval = interval
        self.objects = []
        for point in points:
            spec = point.get("bacnet")
            if spec:
                object_type = bacnet.OBJECT_TYPES[spec["type"]]
                self.objects.append({
                    "point": point["name"], "type": object_type,
                    "instance": spec["instance"], "binary": spec["type"] == "binary-value",
                    "writable": point["kind"] in ("command", "setpoint"),
                    "label": bacnet.object_label(object_type, spec["instance"]),
                })
        self._last = {}
        # label -> when the last outside write the bridge has dealt with was
        # seen, so a write is acted on once
        self._acted = {}
        self.synced = False

    def _repeated_write(self, obj, actual, read_at):
        """Whether an outside client wrote obj's present-value, since the
        bridge last dealt with a write to it and before it read it now, with
        the value it holds. On Modbus and MQTT such a write still reaches
        the plant as a command (a repeat disarm clears a latched alarm, as on
        a keypad), although the object's value shows no change; this lets a
        BACnet write do the same. A write seen after the read began is left
        for the next pass, when the value read is sure to include it."""
        if not obj["writable"]:
            return False
        stamp, value = self.write_log.last_write(obj["label"])
        if stamp is None or stamp >= read_at or stamp == self._acted.get(obj["label"]):
            return False
        self._acted[obj["label"]] = stamp
        return value is not None and actual is not None \
            and not self._differs(obj, actual, value)

    @staticmethod
    def _as_written(obj, actual):
        """A REAL arrives as the nearest float32, so 23.55 reads 23.5499992;
        rounded to float32's 7 significant digits it is 23.55 again, and the
        plant rounds it half up like the same write over MQTT or Modbus."""
        if obj["binary"] or isinstance(actual, bool) \
                or not isinstance(actual, (int, float)) or not math.isfinite(actual):
            return actual
        return float("%.7g" % actual)

    def _encode(self, obj, value):
        if obj["binary"]:
            return bacnet.app_enumerated(1 if value else 0)
        return bacnet.app_real(float(value))

    def _differs(self, obj, a, b):
        if a is None or b is None:
            return True
        if obj["binary"]:
            return int(a) != int(b)
        a, b = float(a), float(b)
        if not (math.isfinite(a) and math.isfinite(b)):
            return True  # NaN compares unequal to nothing, so test it first
        return abs(a - b) > (FLOAT_TOLERANCE if obj["writable"]
                                           else PUSH_TOLERANCE)

    def sync_once(self):
        """One pass. Returns the number of objects written. Raises
        BacnetRequestError if bacserv is not answering."""
        written = 0
        if self._last:
            canary = self.client.read_property(self.target, CANARY_TYPE, CANARY_INSTANCE)
            if canary is None or abs(float(canary) - CANARY_VALUE) > 0.5:
                LOG.warning("bacserv state lost (restart?); re-pushing the plant")
                self._last.clear()
        if not self._last:
            self.client.write_property(self.target, CANARY_TYPE, CANARY_INSTANCE,
                                       bacnet.app_real(CANARY_VALUE))
            # This pass overwrites every object with the plant's value, so
            # the outside writes seen so far are dealt with
            self._acted = {obj["label"]: self.write_log.last_write(obj["label"])[0]
                           for obj in self.objects if obj["writable"]}
        for obj in self.objects:
            name = obj["point"]
            desired = self.plant.get(name)
            if name in self._last:
                read_at = time.monotonic()
                actual = self.client.read_property(self.target, obj["type"], obj["instance"])
                repeated = self._repeated_write(obj, actual, read_at)
                if self._differs(obj, actual, self._last[name]) or repeated:
                    # someone else wrote this object
                    if obj["writable"]:
                        source_ip, _ = self.write_log.recent(obj["label"])
                        try:
                            self.plant.write(name, self._as_written(obj, actual),
                                             actor="external",
                                             protocol="bacnet", source_ip=source_ip,
                                             simulated=False)
                        except PlantError:
                            pass
                        desired = self.plant.get(name)
                    self._last[name] = actual
                    if not self._differs(obj, actual, desired):
                        continue
                elif not self._differs(obj, actual, desired):
                    continue
            held = self.write_log.priority(obj["label"])
            if obj["binary"] and held < DEFAULT_PRIORITY:
                # An outside writer commanded this binary value at a higher
                # priority. The plant has since changed it, so release that
                # slot (write NULL at it) and write the plant's value at 16;
                # otherwise the old command would shadow the plant, and every
                # later write at a lower priority, for good. (bacserv 0.8.5's
                # analog values have no priority array, so this is binary only.)
                self.client.write_property(self.target, obj["type"], obj["instance"],
                                           bacnet.app_null(), held)
                self.write_log.release(obj["label"])
            self.client.write_property(
                self.target, obj["type"], obj["instance"],
                self._encode(obj, desired), DEFAULT_PRIORITY)
            self._last[name] = (1 if desired else 0) if obj["binary"] else float(desired)
            written += 1
        self.synced = True
        return written

    def run(self, stop):
        """Loop until stop (a threading.Event) is set, waiting for bacserv to
        come up and riding out its restarts."""
        while not stop.is_set():
            try:
                self.sync_once()
                delay = self.interval
            except BacnetRequestError as exc:
                if self.synced:
                    LOG.warning("bacserv not answering: %s", exc)
                self.synced = False
                self._last.clear()  # it may have restarted with zeroed values
                delay = 2.0
            except Exception:
                LOG.exception("bacnet bridge pass failed")
                delay = self.interval
            stop.wait(delay)
