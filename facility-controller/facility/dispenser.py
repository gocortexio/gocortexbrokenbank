# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
CDM-101: the cash dispenser in ATM-001's safe.

ATM-001 is installed through the branch wall. Customers use the fascia at the
front; the safe, with this dispenser, opens into the plant room at the back.
The ATM's own PC (the SpaceATM terminal) drives it over the site bus, the way
an ATM PC drives its dispenser over its device link:

  <root>/cdm/cmd     {"cmd": "dispense", "amount": 200, "ref": "TXN-1"}
                     {"cmd": "dispense", "notes": 40}       (highest notes first)
  <root>/cdm/status  retained: state ("offline" with no power), inhibit, safe
                     interlock, counts, cassettes and the last result

A dispense picks the notes (about ten a second), presents the bundle at the
shutter in the fascia, and returns to idle once it has been taken. At most 40
notes go in one bundle, so a jackpot is a loop of dispense commands, one bundle
at a time, until the cassettes are empty or someone stops it.

The dispenser does not check who sent a command. Anything that can publish on
the bus can empty the safe: that is the black-box attack, and the reason the
commands are logged with the sender's address. It refuses a command only when
it has no power (the UPS output is off), ATM-001's PC has shut down for heat
(ATM-001.TSD, until it has booted again), it is inhibited (from the
monitoring station), its safe is open (the enclosure door, ZS-101: its
interlock), it is busy or empty, or it cannot make up the amount. While it has
no power it stands still (PLC-01 reads CDM-101 NO POWER, and its status says
offline), and carries on where it stopped when the power returns; a bundle
already picking when the PC shuts down is finished.

The technician's work needs maintenance mode: the purge test runs only in
maintenance mode with power, and the cassettes are refilled only in
maintenance mode with the safe open.

The cassettes, the bundle size and the pick, take and purge times are
physics.cdm_* in config/facility.yaml. Timing is simulated in steps of a
quarter of a second by run(); every change goes into the plant as a point, so
Modbus, MQTT and the station all see it.
"""

import json
import logging
import math
import threading
import time

LOG = logging.getLogger("facility.cdm")

IDLE, DISPENSING, PRESENTED, PURGING, EMPTY = 0, 1, 2, 3, 4
STATE_NAMES = {IDLE: "idle", DISPENSING: "dispensing", PRESENTED: "presented",
               PURGING: "purging", EMPTY: "empty"}
# What PLC-01 reports for CDM-101 while it has no power (cdm_state NO POWER),
# and what its status on the bus says then: offline, from ATM-001's site
# interface, which knows the dispenser has no power.
NO_POWER = 5
OFFLINE = "offline"
# The plant changes that change what the status says: the site's inhibit,
# the dispenser's power (UPS-101.OUT) and its safe interlock.
ANNOUNCED = ("dispenser_inhibit", "load_powered", "door_closed")
# What config/facility.yaml's physics.cdm_* set; here so that a trimmed config
# still loads. Cassettes as loaded on each refill: [denomination, notes].
DEFAULT_CDM = {
    "cdm_cassettes": [[20, 2000], [50, 2000], [50, 2000], [100, 2000]],
    "cdm_max_notes": 40,                # what the presenter can hold
    "cdm_pick_notes_per_second": 10.0,
    "cdm_min_pick_seconds": 1.5,
    "cdm_take_seconds": 3.0,            # the person at the fascia takes the bundle
    "cdm_purge_notes": 4,               # the technician's dispense test
    "cdm_purge_seconds": 2.0,
}
STEP = 0.25                             # the simulation's step, not the machine's


def _whole(value):
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def check_cdm(cfg):
    """Raise ValueError for a physics.cdm_* value the dispenser cannot use."""
    cassettes = cfg["cdm_cassettes"]
    if (not isinstance(cassettes, (list, tuple)) or not cassettes or not all(
            isinstance(c, (list, tuple)) and len(c) == 2 and all(_whole(x) for x in c)
            for c in cassettes)):
        raise ValueError("physics.cdm_cassettes must be a list of [denomination, notes], "
                         "both whole numbers greater than 0")
    for key in ("cdm_max_notes", "cdm_purge_notes"):
        if not _whole(cfg[key]):
            raise ValueError("physics.%s must be a whole number greater than 0" % key)
    for key in ("cdm_pick_notes_per_second", "cdm_min_pick_seconds", "cdm_take_seconds",
                "cdm_purge_seconds"):
        value = cfg[key]
        if (isinstance(value, bool) or not isinstance(value, (int, float))
                or not math.isfinite(value) or value <= 0):
            raise ValueError("physics.%s must be a number greater than 0" % key)
    return cfg


def make_up(amount, cassettes, max_notes=DEFAULT_CDM["cdm_max_notes"]):
    """Notes per cassette for amount in at most max_notes notes, highest
    denominations first, or None. cassettes is a list of [denomination, count].
    The search is bounded by the note budget, so an amount that cannot be made
    up is refused quickly whatever its size."""
    if not isinstance(amount, int) or isinstance(amount, bool) or amount <= 0:
        return None
    if not cassettes or amount > max_notes * max(d for d, _ in cassettes):
        return None
    order = sorted(range(len(cassettes)), key=lambda i: -cassettes[i][0])
    take = [0] * len(cassettes)

    def fill(k, remaining, budget):
        if remaining == 0:
            return True
        if k == len(order) or budget == 0:
            return False
        i = order[k]
        denomination, count = cassettes[i]
        for n in range(min(count, remaining // denomination, budget), -1, -1):
            take[i] = n
            if fill(k + 1, remaining - n * denomination, budget - n):
                return True
        take[i] = 0
        return False

    return list(take) if fill(0, amount, max_notes) else None


class Dispenser:
    def __init__(self, plant, clock=time.monotonic, publish=None):
        self.plant = plant
        cfg = check_cdm({key: plant.physics.get(key, value) for key, value in DEFAULT_CDM.items()})
        self.loadout = [tuple(c) for c in cfg["cdm_cassettes"]]
        self.max_notes = cfg["cdm_max_notes"]
        self.pick_rate = float(cfg["cdm_pick_notes_per_second"])
        self.min_pick_seconds = float(cfg["cdm_min_pick_seconds"])
        self.take_seconds = float(cfg["cdm_take_seconds"])
        self.purge_notes = cfg["cdm_purge_notes"]
        self.purge_seconds = float(cfg["cdm_purge_seconds"])
        # The inhibit is a PLC coil: anyone can change it over Modbus or MQTT,
        # so republish the status when it does, not only on dispenser events;
        # and when the dispenser loses or regains its power or its safe
        # interlock changes, which the status reports too.
        plant.add_listener(lambda change: change.point in ANNOUNCED and self._announce())
        self.clock = clock
        self.publish = publish          # publish(payload_text), set by the MQTT bridge
        self._lock = threading.RLock()
        self.cassettes = [[d, n] for d, n in self.loadout]
        self.cash_presented = 0
        self.state = IDLE
        self._until = None
        self._stepped = None            # the clock at the last step()
        self._bundle = None             # (notes per cassette, amount, ref, source)
        self.last = None
        self.bundles = 0

    # -- helpers -----------------------------------------------------------

    def _total(self):
        return sum(n for _, n in self.cassettes)

    def _level(self):
        capacity = sum(n for _, n in self.loadout)
        return round(100.0 * self._total() / capacity, 1)

    def _set(self, name, value, source=None, simulated=False, actor="cdm", protocol="internal"):
        self.plant.set_internal(name, value, actor=actor, protocol=protocol,
                                simulated=simulated, source_ip=source)

    def _set_state(self, state, source=None, simulated=False, actor="cdm", protocol="internal"):
        self.state = state
        self._set("cdm_state", state, source, simulated, actor, protocol)

    def status(self):
        """The retained status on the bus: the dispenser's state ("offline"
        while it has no power, where PLC-01 reads NO POWER), the site's
        inhibit, its safe interlock (safe_closed: the enclosure door, ZS-101,
        which it will not dispense without), the counts, the cassettes and
        the last result."""
        with self._lock:
            return {"state": STATE_NAMES[self.state] if self.plant.powered() else OFFLINE,
                    "inhibited": bool(self.plant.get("dispenser_inhibit")),
                    "safe_closed": bool(self.plant.get("door_closed")),
                    "notes_presented": self.plant.get("notes_presented"),
                    "cash_presented": self.cash_presented,
                    "level": self._level(),
                    "cassettes": [{"denomination": d, "count": n, "capacity": cap}
                                  for (d, n), (_, cap) in zip(self.cassettes, self.loadout)],
                    "bundles": self.bundles,
                    "last": self.last,
                    "ts": round(time.time(), 1)}

    def _announce(self):
        if self.publish is not None:
            try:
                self.publish(json.dumps(self.status()))
            except OSError:
                pass

    # -- commands from the bus ---------------------------------------------

    def command(self, payload, source_ip=None, client_id=None):
        """Handle one message from <root>/cdm/cmd. Returns the result dict."""
        try:
            data = json.loads(payload.decode("utf-8") if isinstance(payload, bytes) else payload)
        except (UnicodeDecodeError, ValueError, RecursionError):
            data = None
        with self._lock:
            result = self._command(data if isinstance(data, dict) else {}, source_ip)
            result.update(ref=str((data or {}).get("ref", ""))[:32] if isinstance(data, dict) else "",
                          client_id=client_id, source_ip=source_ip)
            self.last = result
        LOG.info("cdm command from %s (%s): %s", source_ip, client_id, result["result"])
        self._announce()
        return result

    def _command(self, data, source_ip):
        if data.get("cmd") != "dispense":
            return {"result": "refused", "reason": "unknown command"}
        if not self.plant.powered():
            return {"result": "refused", "reason": "no power"}
        if self.plant.get("atm_thermal_shutdown"):
            # ATM-001's PC has shut itself down for heat (ATM-001.TSD): the
            # ATM is out of service and its dispenser takes no new bundle
            return {"result": "refused", "reason": "thermal shutdown"}
        if self.plant.get("dispenser_inhibit"):
            return {"result": "refused", "reason": "inhibited"}
        if not self.plant.get("door_closed"):
            # the safe door's interlock: the dispenser is not ready while the
            # safe is open, as during a technician's visit
            return {"result": "refused", "reason": "safe open"}
        if self.state == EMPTY:
            return {"result": "refused", "reason": "cassettes empty"}
        if self.state != IDLE:
            return {"result": "refused", "reason": "busy"}
        notes, amount = None, data.get("amount")
        if "notes" in data and amount is None:
            want = data.get("notes")
            if not isinstance(want, int) or isinstance(want, bool) or not 0 < want <= self.max_notes:
                return {"result": "refused", "reason": "notes must be 1 to %d" % self.max_notes}
            notes = [0] * len(self.cassettes)
            for i in sorted(range(len(self.cassettes)), key=lambda k: -self.cassettes[k][0]):
                n = min(want, self.cassettes[i][1])
                notes[i], want = n, want - n
            if sum(notes) == 0:
                return {"result": "refused", "reason": "cassettes empty"}
            amount = sum(n * self.cassettes[i][0] for i, n in enumerate(notes))
        else:
            notes = make_up(amount, self.cassettes, self.max_notes)
            if notes is None:
                return {"result": "refused",
                        "reason": "cannot make up the amount in %d notes or fewer" % self.max_notes}
        for i, n in enumerate(notes):
            self.cassettes[i][1] -= n
        count = sum(notes)
        self._bundle = (count, amount, source_ip)
        self._until = self.clock() + max(self.min_pick_seconds, count / self.pick_rate)
        # the command, which came over the bus, caused this change; the
        # dispenser makes the ones that follow
        self._set_state(DISPENSING, source_ip, actor="external", protocol="mqtt")
        self._set("cassette_level", self._level(), source_ip)
        return {"result": "accepted", "notes": count, "amount": amount}

    # -- technician visit ------------------------------------------------------

    def wait_idle(self, timeout=30.0, pause=time.sleep):
        """Wait for the dispenser to finish a bundle in progress. The
        technician does not open the cassettes mid-dispense."""
        for _ in range(int(timeout / STEP)):
            if self.state in (IDLE, EMPTY):
                return True
            if pause(STEP):
                return False          # asked to stop
        return self.state in (IDLE, EMPTY)

    def purge_test(self):
        """A dispense test into the reject bin: nothing reaches the fascia.
        The technician runs it in maintenance mode, and it needs power."""
        with self._lock:
            if (self.state != IDLE or self._total() < self.purge_notes
                    or not self.plant.get("maintenance_mode") or not self.plant.powered()):
                return False
            for cassette in self.cassettes:
                if cassette[1] >= self.purge_notes:
                    cassette[1] -= self.purge_notes
                    break
            self._bundle = None
            self._until = self.clock() + self.purge_seconds
            self._set_state(PURGING, simulated=True, actor="service-visit")
        self._announce()
        return True

    def replenish(self):
        """Full cassettes, and the presented counters back to zero. The
        technician does it in maintenance mode with the safe open; refused
        while a bundle is being dispensed or presented."""
        with self._lock:
            if (self.state not in (IDLE, EMPTY) or not self.plant.get("maintenance_mode")
                    or self.plant.get("door_closed")):
                return False
            self.cassettes = [[d, n] for d, n in self.loadout]
            self.cash_presented = 0
            self.bundles = 0
            self._bundle, self._until = None, None
            self._set_state(IDLE, simulated=True, actor="service-visit")
            self._set("notes_presented", 0, simulated=True, actor="service-visit")
            self._set("cassette_level", self._level(), simulated=True, actor="service-visit")
        self._announce()
        return True

    # -- time ------------------------------------------------------------------

    def step(self):
        """Advance the dispenser. Returns True if its state changed. With no
        power it stands still: the time without power is added to whatever
        it was timing, so a pick or a purge resumes where it stopped."""
        with self._lock:
            now = self.clock()
            last, self._stepped = self._stepped, now
            if not self.plant.powered():
                if self._until is not None and last is not None:
                    self._until += max(0.0, now - last)
                return False
            if self._until is None or now < self._until:
                return False
            if self.state == DISPENSING:
                self._until = now + self.take_seconds
                self._set_state(PRESENTED, self._bundle[2])
            elif self.state == PRESENTED:
                count, amount, source = self._bundle
                self.cash_presented += amount
                self.bundles += 1
                self._set("notes_presented", self.plant.get("notes_presented") + count, source)
                self._bundle, self._until = None, None
                self._set_state(EMPTY if self._total() == 0 else IDLE, source)
            elif self.state == PURGING:
                self._until = None
                self._set_state(EMPTY if self._total() == 0 else IDLE, simulated=True,
                                actor="service-visit")
                self._set("cassette_level", self._level(), simulated=True, actor="service-visit")
        self._announce()
        return True

    def run(self, stop):
        self._set("cassette_level", self._level(), simulated=True, actor="plant")
        self._announce()
        while not stop.wait(STEP):
            self.step()
