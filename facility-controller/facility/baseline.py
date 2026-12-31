# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Baseline traffic, flagged simulated.

A detection that only ever sees attacks is easy. Real plant rooms have a
building management system polling every few seconds, a technician who visits
now and then, and a camera reporting in. This module generates those, over the
real protocols, so the facility stream carries realistic normal activity for
rules to be tuned against:

  ModbusPoller / BacnetPoller  a BMS reading the plant on a schedule, from fixed
                               loopback source ports so they are recognisable
  ServiceVisit                 maintenance mode on, the enclosure door opens,
                               a dispense test into the reject bin and a
                               cassette refill, the repairs SIS-01 needs and
                               its proof test, the door closes, maintenance
                               mode off, every so often
  MainsOutage                  the Mars grid failing now and then, so the UPS
                               carries the load on battery until it returns
  Camera                       CAM-01, above ATM-001's fascia, publishing its
                               status and its motion events over MQTT, and
                               going dark when the UPS output is off

Every event these produce has simulated = true.
"""

import json
import logging
import socket
import struct
import threading
import time

from . import bacnet, mqtt
from .bacnet_bridge import BacnetClient, BacnetRequestError

LOG = logging.getLogger("facility.baseline")


class ModbusPoller:
    """A BMS polling the plant over Modbus/TCP on one persistent connection.
    Each poll reads every table of the point map in this order, one read for
    each run of consecutive addresses, as a BMS configured from the
    controller's point list does: an address the map leaves free between two
    runs is never asked for, so PLC-01 never answers it with an exception."""

    TABLE_FUNCTIONS = (("input_register", 0x04), ("discrete_input", 0x02),
                       ("coil", 0x01), ("holding_register", 0x03))

    def __init__(self, port, source_port, points, unit_id=1, interval=30.0, host="127.0.0.1"):
        self.host, self.port, self.source_port = host, port, source_port
        self.unit_id = unit_id
        self.interval = interval
        self.reads = self.reads_for(points)
        self.sock = None
        self._tid = 0

    @classmethod
    def reads_for(cls, points):
        """(function code, first address, quantity) for each run of
        consecutive addresses in each table the point map uses, so the BMS
        covers the whole map as config/facility.yaml defines it."""
        addresses = {}
        for point in points:
            modbus = point.get("modbus")
            if modbus:
                addresses.setdefault(modbus["table"], set()).add(modbus["address"])
        reads = []
        for table, function in cls.TABLE_FUNCTIONS:
            start = previous = None
            for address in sorted(addresses.get(table, ())):
                if start is not None and address != previous + 1:
                    reads.append((function, start, previous - start + 1))
                    start = None
                if start is None:
                    start = address
                previous = address
            if start is not None:
                reads.append((function, start, previous - start + 1))
        return tuple(reads)

    def _connect(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(3.0)
        try:
            if self.source_port:
                sock.bind(("127.0.0.1", self.source_port))
            sock.connect((self.host, self.port))
        except OSError:
            sock.close()
            raise
        self.sock = sock

    def _read_exact(self, count):
        data = b""
        while len(data) < count:
            chunk = self.sock.recv(count - len(data))
            if not chunk:
                raise OSError("connection closed")
            data += chunk
        return data

    def transact(self, function, address, quantity):
        self._tid = (self._tid + 1) & 0xFFFF
        pdu = bytes([function]) + struct.pack(">HH", address, quantity)
        self.sock.sendall(struct.pack(">HHHB", self._tid, 0, len(pdu) + 1, self.unit_id) + pdu)
        _, _, length, _ = struct.unpack(">HHHB", self._read_exact(7))
        return self._read_exact(length - 1)

    def poll_once(self):
        if self.sock is None:
            self._connect()
        try:
            for function, address, quantity in self.reads:
                self.transact(function, address, quantity)
        except OSError:
            self.sock.close()
            self.sock = None
            raise

    def run(self, stop):
        stop.wait(min(self.interval, 5.0))
        while not stop.is_set():
            try:
                self.poll_once()
            except OSError as exc:
                LOG.debug("modbus poll failed: %s", exc)
            except Exception:
                LOG.exception("modbus poll failed")
                if self.sock is not None:
                    self.sock.close()
                    self.sock = None
            stop.wait(self.interval)


class BacnetPoller:
    """A BMS reading a few objects over BACnet/IP."""

    OBJECTS = (("analog-value", 0), ("binary-value", 0), ("binary-value", 3))

    def __init__(self, source_port, interval=30.0, target=("127.0.0.1", 47808)):
        self.client = BacnetClient(source_port, timeout=2.0, bind="127.0.0.1")
        self.target = target
        self.interval = interval

    def poll_once(self):
        for kind, instance in self.OBJECTS:
            self.client.read_property(self.target, bacnet.OBJECT_TYPES[kind], instance)

    def run(self, stop):
        stop.wait(self.interval / 2.0)
        while not stop.is_set():
            try:
                self.poll_once()
            except BacnetRequestError as exc:
                LOG.debug("bacnet poll failed: %s", exc)
            stop.wait(self.interval)


class ServiceVisit:
    """A technician visit to the back of ATM-001: maintenance mode on, in
    through the service door (the strike is released and the door opens), the
    enclosure door opens and lifts its tamper switch, a dispense test into the
    reject bin, the cassettes are refilled, the enclosure and the service door
    close, maintenance mode off. Because maintenance mode is entered first, the
    alarm stays quiet: the benign look-alike of doors opening and a tamper
    with the alarm armed, and the dispense test is the benign look-alike of the
    dispenser running with no customer at the fascia.

    The visit lasts service_visit_duration_minutes: the pauses between its
    steps (WAITS) are fixed, and the work at the open safe takes the rest. A
    visit shorter than the fixed pauses shortens them in proportion.

    With SIS-01, the work at the open safe gains two parts after the refill,
    step_seconds (sis.proof_test) apart, within the same time:

      repairs     each only if needed: SIS-01 in STOP restarted with its CPU
                  switch (to STOP, then RUN: a warm restart) whatever the key,
                  a failed battery replaced, an empty SUP-401 recharged, each
                  tripped function reset at the cabinet (left tripped while
                  its cause remains), CB-101 closed by hand if SIF-2 opened
                  it. Settings, forces, bypasses and the key are left as
                  found: a tampered SIS-01 stays tampered.
      proof test  every sis.proof_test.every_visits visits: the key to
                  PROGRAM; for each function not tripped or in demand (one
                  that is is recorded not tested, 0xA254, and left alone: a
                  fire is not a test) its BYPASS pushbutton (unless found
                  bypassed), its proof signals injected at the approved trip
                  point plus the margin for hold_seconds (only if the bypass
                  has at least hold_seconds plus step_seconds left, or no
                  limit), the injections off and the result recorded, its
                  NORMAL pushbutton (unless found bypassed); the key back as
                  found. It cannot trip a function: the injection comes off
                  the moment the bypass ends.

    The repairs are actor service-visit, the proof test's steps proof-test,
    all simulated."""

    # Pauses after each step (seconds): maintenance on; strike, service door
    # and motion; enclosure door and tamper; purge test; refill (the work: the
    # rest of the visit); tamper and enclosure door; service door; motion.
    WAITS = (10.0, 10.0, 15.0, 15.0, None, 5.0, 5.0, 10.0, 0.0)
    # The proof test injects these transmitters (TT-301A and B for SIF-1's
    # 2oo3, the test smoke at AT-401 for SIF-2's 1oo2).
    PROOF_SENSORS = ("sis_tt301a", "sis_tt301b", "sis_at401")

    def __init__(self, plant, timing, dispenser=None):
        self.plant = plant
        self.dispenser = dispenser
        self.first = float(timing.get("service_visit_first_minutes", 120)) * 60
        self.every = float(timing.get("service_visit_minutes", 240)) * 60
        self.duration = float(timing.get("service_visit_duration_minutes", 4)) * 60
        self.sis = getattr(plant, "sis_config", None)
        self.visits = 0

    def visit(self, stop, pause=None):
        """Run one visit. pause(seconds) is the wait function, so tests can
        run it instantly; it returns True if asked to stop."""
        pause = pause or stop.wait
        plant = self.plant
        self.visits += 1
        steps = (
            lambda: plant.write("maintenance_mode", 1, actor="service-visit",
                                protocol="local", simulated=True),
            # in through the service door: the strike is released, the door opens
            lambda: (plant.write("strike_release", 1, actor="service-visit",
                                 protocol="local", simulated=True),
                     plant.set_internal("service_door_closed", 0, actor="service-visit"),
                     plant.set_internal("motion", 1, actor="service-visit")),
            # the enclosure door opens, lifting the enclosure's tamper switch
            lambda: (plant.set_internal("door_closed", 0, actor="service-visit"),
                     plant.set_internal("tamper", 1, actor="service-visit")),
            lambda: self.dispenser and self.dispenser.wait_idle(pause=pause) and self.dispenser.purge_test(),
            lambda: self.dispenser and self.dispenser.wait_idle(pause=pause) and self.dispenser.replenish(),
            lambda: (plant.set_internal("tamper", 0, actor="service-visit"),
                     plant.set_internal("door_closed", 1, actor="service-visit")),
            lambda: plant.set_internal("service_door_closed", 1, actor="service-visit"),
            lambda: plant.set_internal("motion", 0, actor="service-visit"),
            lambda: plant.write("maintenance_mode", 0, actor="service-visit",
                                protocol="local", simulated=True),
        )
        work = self.WAITS.index(None)
        for index, (step, wait) in enumerate(zip(steps, self.waits())):
            step()
            stopped = False
            if index == work and self.sis is not None and getattr(plant, "sis", None) is not None:
                # SIS-01's part of the work at the open safe, in its time
                used = [0.0]

                def timed(seconds):
                    used[0] += seconds
                    return pause(seconds)

                stopped = self.repairs(timed) or (self.proof_due() and self.proof_test(timed))
                wait = max(0.0, wait - used[0])
            if stopped or (wait and pause(wait)):
                # asked to stop mid-visit: leave the plant as it should be
                for point, value in (("tamper", 0), ("door_closed", 1), ("service_door_closed", 1), ("motion", 0)):
                    plant.set_internal(point, value, actor="service-visit")
                plant.write("maintenance_mode", 0, actor="service-visit",
                            protocol="local", simulated=True)
                return False
        return True

    # -- SIS-01 ----------------------------------------------------------------

    def _step(self):
        return float((self.sis.get("proof_test") or {}).get("step_seconds", 3))

    def proof_due(self):
        every = int((self.sis.get("proof_test") or {}).get("every_visits", 0))
        return every > 0 and self.visits % every == 0

    def repairs(self, pause):
        """Repair what an exercise broke, each only if needed. Returns True if
        asked to stop."""
        plant, step = self.plant, self._step()
        who = dict(actor="service-visit", simulated=True)
        state = plant.sis_state()
        if state["mode"] == "STOP":
            # the CPU switch works in any key position; never a restart over S7
            if state["cpu_switch"] != "STOP":
                plant.sis_panel("cpu", value="STOP", **who)
                if pause(step):
                    return True
            plant.sis_panel("cpu", value="RUN", **who)
            startup = float((self.sis.get("logic") or {}).get("startup_seconds", 0))
            if pause(max(step, startup)):
                return True
            for _ in range(int(startup) + 3):
                if plant.sis_state()["mode"] == "RUN":
                    break
                if pause(1.0):
                    return True
        if plant.replace_battery(**who) and pause(step):
            return True
        if plant.recharge_suppression(**who) and pause(step):
            return True
        for fn in self.sis["functions"]:
            if plant.sis_state()["values"].get(fn["tripped"]):
                # refused, and left so, while its cause remains
                plant.sis_panel("reset", sif=fn["id"], **who)
                if pause(step):
                    return True
        if plant.reclose_breaker(**who) and pause(step):
            return True
        return False

    def proof_signals(self, fn):
        """A function's proof-test signals: its approved trip point (in
        sis.defaults, as the safety requirements give it) plus the margin, at
        the transmitters the test injects."""
        margin = float(self.sis["proof_test"]["margin"])
        points = {p: self.plant.point(p) for p in fn["trip_points"]}
        return {sensor: float(points[trip].get("default", 0)) + margin
                for sensor, trip in zip(fn["sensors"], fn["trip_points"]) if sensor in self.PROOF_SENSORS}

    def proof_test(self, pause):
        """The proof test (44 s with the shipped settings). Returns True if
        asked to stop, with everything put back as it was found."""
        plant, step = self.plant, self._step()
        proof = self.sis["proof_test"]
        hold = float(proof["hold_seconds"])
        who = dict(actor="proof-test", simulated=True)
        found_key = plant.sis_state()["key"]
        bypassed_by_us = []
        injected = []

        def put_back():
            for sif in injected:
                plant.sis_proof_end(sif, **who)
            for sif in bypassed_by_us:
                plant.sis_panel("bypass", sif=sif, value=False, **who)
            if plant.sis_state()["key"] != found_key:
                plant.sis_panel("key", value=found_key, **who)
            return True

        if found_key != "PROGRAM":
            plant.sis_panel("key", value="PROGRAM", **who)
        for fn in self.sis["functions"]:
            sif = fn["id"]
            if pause(step):
                return put_back()
            # never on a function tripped or in demand: it is recorded not
            # tested and its pushbuttons are left alone, in the same time
            testable = plant.sis_proof_check(sif, **who)
            found_bypassed = bool(plant.sis_state()["values"].get(fn["bypass"]))
            pressed = testable and not found_bypassed
            if pressed:
                plant.sis_panel("bypass", sif=sif, value=True, **who)
                bypassed_by_us.append(sif)
            if pause(step):
                return put_back()
            if testable and plant.sis_proof_begin(sif, self.proof_signals(fn), hold + step, **who):
                injected.append(sif)
                if pause(hold):
                    return put_back()
                plant.sis_proof_end(sif, **who)
                injected.remove(sif)
            elif pause(hold):
                return put_back()
            if pause(step):
                return put_back()
            if pressed:
                plant.sis_panel("bypass", sif=sif, value=False, **who)
                bypassed_by_us.remove(sif)
        if pause(step):
            return put_back()
        if found_key != "PROGRAM":
            plant.sis_panel("key", value=found_key, **who)
        return bool(pause(step)) and put_back()

    def waits(self):
        """The pause after each step, adding up to the visit's duration."""
        fixed = sum(w for w in self.WAITS if w is not None)
        scale = min(1.0, self.duration / fixed) if fixed else 1.0
        work = max(0.0, self.duration - fixed * scale)
        return tuple(work if w is None else w * scale for w in self.WAITS)

    def run(self, stop):
        if stop.wait(self.first):
            return
        while not stop.is_set():
            self.visit(stop)
            if stop.wait(self.every):
                return


class MainsOutage:
    """The Mars grid fails now and then, as a utility supply does at a real
    branch: the grid behind CB-101 drops, so EA-101 reads FAIL, ET-101 drops
    to 0 V, UPS-101 carries ATM-001 on battery and its charge falls, then the
    grid returns, the UPS fails back to the mains and recharges. The outage
    moves the grid, not EA-101, so it is independent of the breaker: with
    CB-101 open the mains stays out when the grid returns. Timed by
    timing.mains_outage_minutes (0 turns it off), mains_outage_first_minutes
    and mains_outage_seconds; flagged simulated, actor "utility"."""

    def __init__(self, plant, timing):
        self.plant = plant
        self.first = float(timing.get("mains_outage_first_minutes", 45)) * 60
        self.every = float(timing.get("mains_outage_minutes", 0)) * 60
        self.duration = float(timing.get("mains_outage_seconds", 120))

    def outage(self, stop, pause=None):
        pause = pause or stop.wait
        self.plant.set_grid(0, actor="utility", simulated=True)
        stopped = pause(self.duration)
        self.plant.set_grid(1, actor="utility", simulated=True)
        return not stopped

    def run(self, stop):
        if self.every <= 0 or stop.wait(self.first):
            return
        while not stop.is_set():
            if not self.outage(stop) or stop.wait(self.every):
                return


class Camera:
    """CAM-01: the CCTV camera on the canopy above ATM-001, looking down at the
    fascia. It publishes its status on the bus, at once when recording or
    presence changes and every timing.camera_status_seconds otherwise, and a
    motion event when its analytics see someone arrive at the fascia or
    movement in the cash slot.

    It is powered from the UPS output with the rest of ATM-001. When that goes
    off the camera drops off the bus without a DISCONNECT, so the broker
    publishes its will (online false); when the power returns it boots for
    timing.camera_boot_seconds and reconnects."""

    def __init__(self, plant, mqtt_cfg, source_port, host="127.0.0.1",
                 port=None, status_seconds=None, client_id="cam-oly01-01"):
        self.plant = plant
        self.host = host
        self.port = port if port is not None else mqtt_cfg.get("port", 1883)
        self.root = mqtt_cfg["root"].rstrip("/")
        self.source_port = source_port
        timing = plant.timing
        self.status_seconds = float(status_seconds if status_seconds is not None
                                    else timing.get("camera_status_seconds", 30))
        # a person who has left is still tracked this long (see seen())
        self.linger = float(timing.get("camera_linger_seconds", 10))
        self.boot_seconds = float(timing.get("camera_boot_seconds", 20))
        self.client_id = client_id
        self.client = None
        self._events = []
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._present = False       # someone at the fascia, as the camera sees it
        self._left_at = None        # when the last person left
        self._status_due = False    # a change the status must report now
        self._booted_at = None      # when the camera has booted after a power cut
        self._event_id = 0
        # the ATM modes in which someone is at the fascia, by name from config
        self._attended = {plant.state_value("atm_mode", name)
                          for name in ("CUSTOMER SESSION", "SUPERVISOR")} - {None}
        plant.add_listener(self._on_change)

    def _on_change(self, change):
        if change.point == "load_powered":
            if change.new:
                self._booted_at = time.monotonic() + self.boot_seconds
            else:
                # no power, no analytics: whoever was there is forgotten
                self._present, self._left_at = False, None
            self._event.set()
            return
        if change.point == "camera_record":
            # the camera says so in its next status, which goes out now
            self._status_due = True
            self._event.set()
            return
        # What the camera can see: a person at the fascia (a session or the
        # supervisor menu starts, or the dispenser starts with nobody logged
        # in), and the bundle appearing at the cash slot.
        # Someone is at the fascia while a session or the supervisor menu is
        # open or the dispenser is working. A collector waiting a moment for the
        # next bundle has not left, so an arrival counts only if nobody has
        # been there for the linger time.
        if change.point not in ("atm_mode", "cdm_state") or not self.plant.powered():
            return
        now = time.monotonic()
        mode = change.new if change.point == "atm_mode" else self.plant.get("atm_mode")
        cdm = change.new if change.point == "cdm_state" else self.plant.get("cdm_state")
        present = mode in self._attended or cdm in (1, 2)
        zones = []
        if present and not self._present:
            if self._left_at is None or now - self._left_at > self.linger:
                zones.append("fascia")
        elif self._present and not present:
            self._left_at = now
        self._present = present
        if change.point == "cdm_state" and change.new == 2:
            zones.append("cash slot")
        if zones:
            with self._lock:
                self._events.extend(zones)
            self._event.set()

    def seen(self, now=None):
        """Someone at the fascia as the camera's analytics track them: from
        their arrival until the linger time after they leave."""
        now = time.monotonic() if now is None else now
        return self._present or (self._left_at is not None and now - self._left_at < self.linger)

    def awake(self, now=None):
        """True while the camera has power and has finished booting."""
        now = time.monotonic() if now is None else now
        return self.plant.powered() and (self._booted_at is None or now >= self._booted_at)

    def event_payload(self, zone):
        """A motion event, numbered by the camera. Its clips stay on the
        camera; the event carries no link to them."""
        self._event_id += 1
        return {"event": "motion", "zone": zone, "ts": time.time(),
                "event_id": self._event_id}

    def status_payload(self, online=True, stamp=True):
        # ts lets a subscriber tell a live camera from the last retained status
        # of one that has gone quiet. The will is written at connect time and
        # published later, so it carries no ts.
        status = {"online": online,
                  "recording": bool(self.plant.get("camera_record")) if online else False,
                  "present": self.seen() if online else False,
                  "fw": "CAM-2.4.1", "site": self.root.split("/")[-2]}
        if stamp:
            status["ts"] = round(time.time(), 1)
        return json.dumps(status)

    def run(self, stop):
        while not stop.is_set():
            if not self.awake():
                # no power, or still booting: nothing on the bus, and nothing
                # seen while it was dark is reported
                with self._lock:
                    self._events = []
                self._event.clear()
                stop.wait(0.5)
                continue
            try:
                # The broker publishes the will, retained, the moment the
                # camera's connection drops, as a real IP camera's would.
                self.client = mqtt.MqttClient(
                    self.host, self.port, self.client_id, source_port=self.source_port,
                    will=(self.root + "/camera/status", self.status_payload(online=False, stamp=False), True))
                self.client.connect()
            except (OSError, mqtt.MqttError):
                stop.wait(3.0)
                continue
            if self._serve(stop):
                # the power is cut: the connection drops with no DISCONNECT,
                # so the broker publishes the will (online false)
                self.client.close(abort=True)
                continue
            if stop.is_set():
                # A clean stop sends DISCONNECT, which cancels the will, so
                # say offline explicitly.
                try:
                    self.client.publish(self.root + "/camera/status",
                                        self.status_payload(online=False), retain=True)
                except OSError:
                    pass
            self.client.close()

    def _serve(self, stop):
        """Publish status and events while connected. Returns True if the
        camera lost its power."""
        due = 0.0                       # the next status: straight away
        shown = None                    # presence as last published
        self._status_due = False
        try:
            while not stop.is_set() and self.client.connected.is_set():
                if not self.plant.powered():
                    return True
                seen = self.seen()
                if seen != shown or self._status_due:
                    # someone arrived or left, or recording was switched: say
                    # so now, not at the next status
                    shown, self._status_due, due = seen, False, 0.0
                if time.monotonic() >= due:
                    due = time.monotonic() + self.status_seconds
                    self.client.publish(self.root + "/camera/status", self.status_payload(), retain=True)
                if self._event.wait(0.5):
                    self._event.clear()
                    with self._lock:
                        zones, self._events = self._events, []
                    for zone in zones:
                        self.client.publish(self.root + "/camera/event", json.dumps(self.event_payload(zone)))
        except OSError:
            pass
        except Exception:
            # Reconnect rather than let the camera's thread end for good
            LOG.exception("camera loop failed")
            stop.wait(1.0)
        return False
