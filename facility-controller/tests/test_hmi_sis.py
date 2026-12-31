# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The plant monitoring station's view of SIS-01, the safety controller: the
collector with a fake S7 client and a fake cabinet panel, every SIS alarm,
the cabinet front's endpoint, and the page's guards.

The fake S7 client answers from a plain picture of SIS-01 (point values, the
field signals, the mode, the LEDs, the protection level, the diagnostic
buffer), encoded here from config/facility.yaml's s7 blocks with struct, not
with facility/s7.py, so the station's decoding is checked against an encoding
of its own."""
import copy
import http.client
import json
import math
import re
import struct
import threading
import time
import unittest
import zlib

from facility import config as fconfig
from facility import events
from facility.hmi import collector as hcollector
from facility.hmi.collector import Collector
from facility.hmi.server import make_server, to_json
from tests.test_hmi import CFG, SERVICES, Capture, Clock, FakeBacnet, FakeModbus, alarm_ids, read_static

POINTS = {p["name"]: p for p in CFG["points"]}
SIS = CFG["sis"]
DB_LENGTHS = {b["number"]: b["length"] for b in SIS["blocks"] if b["type"] == "DB"}
LED_IDS = {led["name"]: led["id"] for led in SIS["leds"]}
# DB100 bytes 0 to 27 with the shipped settings, and their CRC-32, as the
# design contract gives them
SHIPPED_SETTINGS = bytes.fromhex("423400000002000540400000426400004100000000010003001e0708")
APPROVED = 0x0952ADB6
WALL = 1798200000.0          # a time in December 2026, for diagnostic entries
FORMATS = {"BYTE": ">B", "INT": ">h", "WORD": ">H", "DINT": ">i", "DWORD": ">I", "REAL": ">f"}


def put(buf, spec, value):
    """A point's value into an area or block image, as SIS-01 holds it."""
    offset, kind = spec["offset"], spec["type"]
    if kind == "BOOL":
        mask = 1 << spec.get("bit", 0)
        buf[offset] = (buf[offset] | mask) if value else (buf[offset] & ~mask & 0xFF)
    else:
        struct.pack_into(FORMATS[kind], buf, offset, value)


def counts(value, low, high):
    """A field signal as an S7 analog input word reports it."""
    if value != value:
        return 32767
    raw = math.floor((value - low) / (high - low) * 27648 + 0.5)
    return 32767 if raw > 32511 else -32768 if raw < -4864 else raw


def bcd(value):
    return ((value // 10) << 4) | (value % 10)


def date_and_time(when):
    t = time.gmtime(when)
    millis = int(round((when - int(when)) * 1000)) % 1000
    return bytes([bcd(t.tm_year % 100), bcd(t.tm_mon), bcd(t.tm_mday), bcd(t.tm_hour), bcd(t.tm_min),
                  bcd(t.tm_sec), bcd(millis // 10), ((millis % 10) << 4) | ((t.tm_wday + 1) % 7 + 1)])


class FakeS7:
    """An S7Client stand-in answering from a picture of SIS-01. The heartbeat
    counts one a read while the CPU is in RUN, unless beating is False."""

    def __init__(self, cfg=None):
        cfg = cfg or CFG
        self.points = {p["name"]: p for p in cfg["points"] if p.get("s7")}
        self.values = {name: p["default"] for name, p in self.points.items()}
        self.values["sis_signature"] = APPROVED
        self.field = {}
        self.inputs = {}
        self.mode = "RUN"
        self.led_state = {LED_IDS["SF"]: (0, 0), LED_IDS["BF1"]: (0, 0), LED_IDS["FRCE"]: (0, 0),
                          LED_IDS["RUN"]: (1, 0), LED_IDS["STOP"]: (0, 0)}
        self.protection = (2, 0, 2, 0, 0)
        self.diagnostic = []          # newest first: (id, info1, info2, time)
        self.beating = True
        self.connected = False
        self.connects = 0
        self.fail = None
        self.writes = []
        self.szl = []

    def _check(self):
        if self.fail is not None:
            self.connected = False
            raise self.fail

    def connect(self):
        self._check()
        self.connected = True
        self.connects += 1

    def close(self):
        self.connected = False

    def image(self, area, db):
        size = DB_LENGTHS.get(db, 0) if area == "DB" else 128
        buf = bytearray(size)
        for name, p in self.points.items():
            spec = p["s7"]
            if spec["area"] == area and (area != "DB" or spec.get("db") == db):
                value = self.inputs.get(name, self.values[name]) if area == "I" else self.values[name]
                put(buf, spec, value)
            raw = spec.get("raw")
            if raw and area == "I":
                low, high = p.get("display", [0, 100])
                signal = self.field.get(name, self.values[name])
                put(buf, raw, counts(signal, low, high))
        return buf

    def read(self, items):
        self._check()
        if self.mode == "RUN" and self.beating:
            self.values["sis_heartbeat"] = (self.values["sis_heartbeat"] + 1) & 0xFFFF
        return [bytes(self.image(area, db)[start:start + length]) for area, db, start, length in items]

    def write(self, *args):
        self.writes.append(args)
        return 0xFF

    def cpu_mode(self):
        self._check()
        return self.mode

    def leds(self):
        self._check()
        return dict(self.led_state)

    def read_szl(self, szl_id, index=0):
        self._check()
        self.szl.append((szl_id, index))
        if szl_id == 0x0232:
            return 40, [struct.pack(">6H", 4, *self.protection) + bytes(28)]
        if szl_id in (0x00A0, 0x01A0):
            entries = self.diagnostic if szl_id == 0x00A0 else self.diagnostic[:index]
            return 20, [struct.pack(">HBBHHI", e[0], 1, 1, 0, e[1], e[2]) + date_and_time(e[3]) for e in entries]
        if szl_id == 0x0011:
            order = SIS["order_number"].ljust(20).encode()
            fw = SIS["firmware"]
            return 28, [struct.pack(">H", 1) + order + struct.pack(">HHH", 0x00C0, 0, SIS["hardware_version"]),
                        struct.pack(">H", 6) + order + struct.pack(">HHH", 0x00C0, 0, SIS["hardware_version"]),
                        struct.pack(">H", 7) + b" " * 20 + struct.pack(">H", 0x00C0) + bytes([ord("V")] + fw)]
        if szl_id == 0x001C:
            texts = {1: "system_name", 2: "module_name", 3: "plant_id", 4: "copyright", 5: "serial_number",
                     7: "module_type", 8: "memory_card_serial", 11: "location"}
            records = [struct.pack(">H", i) + SIS[key].encode().ljust(32, b"\0") for i, key in texts.items()]
            records.insert(7, struct.pack(">HH", 9, SIS["manufacturer_id"]) + bytes(30))
            return 34, records
        raise OSError("SZL 0x%04X not answered" % szl_id)


class FakePanel:
    """The cabinet's panel socket: the key and the CPU switch, and an answer
    for each pushbutton (done unless told otherwise)."""

    def __init__(self):
        self.key, self.switch = "REMOTE", "RUN"
        self.requests = []
        self.stamps = []
        self.fail = None
        self.answer = None

    def __call__(self, request):
        self.requests.append(dict(request))
        self.stamps.append(events.timestamp())
        if self.fail is not None:
            raise self.fail
        if request["control"] == "status":
            return {"ok": True, "result": "done", "reason": None, "key": self.key, "cpu_switch": self.switch}
        if self.answer is not None:
            return dict(self.answer)
        if request["control"] == "key":
            self.key = request["position"]
        elif request["control"] == "cpu":
            self.switch = request["position"]
        return {"ok": True, "result": "done", "reason": None}

    def actions(self):
        return [r for r in self.requests if r["control"] != "status"]


def camera_up(col, clock):
    col.links["bus"].ok(clock())
    col.on_mqtt_message(col.cfg["protocols"]["mqtt"]["root"] + "/camera/status", json.dumps(
        {"online": True, "recording": True, "fw": "CAM-2.4.1", "ts": clock()}).encode())


def make_station(cfg=None):
    cfg = cfg or CFG
    clock = Clock(WALL)
    cap = Capture()
    modbus = FakeModbus(cfg)
    s7, panel = FakeS7(cfg), FakePanel()
    col = Collector(cfg, cap, modbus=modbus, bacnet_client=FakeBacnet(modbus), mqtt_factory=lambda cb: None,
                    services=lambda: copy.deepcopy(SERVICES), clock=clock, s7=s7, panel=panel)
    camera_up(col, clock)
    return col, clock, cap, modbus, s7, panel


def trimmed_config():
    """The shipped config without SIS-01: no sis section, no protocols.s7, no
    point with an s7 block (as the existing tests' trimmed configs have)."""
    cfg = copy.deepcopy(CFG)
    del cfg["sis"]
    cfg["protocols"].pop("s7", None)
    cfg["points"] = [p for p in cfg["points"] if not p.get("s7")]
    cfg["hmi"].pop("sis_trend", None)
    cfg["hmi"]["devices"].pop("sis", None)
    return cfg


class SisCase(unittest.TestCase):
    """A settled station that has read SIS-01 once, stepped a second at a time."""

    def setUp(self):
        self.col, self.clock, self.cap, self.modbus, self.s7, self.panel = make_station()
        self.clock.now += hcollector.STARTUP_GRACE + 1
        camera_up(self.col, self.clock)
        self.col.poll_modbus()
        self.col.poll_sis()
        self.snap = self.col.evaluate()

    def step(self, seconds=1, plc=None, inputs=None, **values):
        self.s7.values.update(values)
        self.s7.inputs.update(inputs or {})
        self.modbus.values.update(plc or {})
        snap = None
        for _ in range(seconds):
            self.clock.now += 1
            camera_up(self.col, self.clock)
            self.col.poll_modbus()
            self.col.poll_sis()
            snap = self.col.evaluate()
        return snap

    def listed(self, snap=None):
        return {a["id"]: a for a in (snap or self.col.evaluate())["alarms"]}

    def raised(self, key=None):
        return [e for e in self.cap.events if e["event_type"] == "alarm" and e["operation"] == "raised"
                and (key is None or e["point"] == key)]

    def cleared(self, key=None):
        return [e for e in self.cap.events if e["event_type"] == "alarm" and e["operation"] == "cleared"
                and (key is None or e["point"] == key)]


class ReadingTests(SisCase):
    def test_a_quiet_start_raises_nothing(self):
        self.assertEqual(self.snap["alarms"], [])
        self.assertEqual(self.raised(), [])
        self.assertTrue(self.snap["sis"]["fresh"])
        self.assertEqual(self.s7.writes, [])

    def test_values_are_decoded_as_an_s7_client_reads_them(self):
        snap = self.step(sis_tt301a=23.5, sis_tahh301b=1, sif1_votes=3, sif1_bypass_left=-1, sis_key=1,
                         sif1_charger_relay=0, sif2_cb_trip=1, sis_command_result=2)
        values = snap["sis"]["values"]
        self.assertEqual(values["sis_tt301a"], 23.5)
        self.assertEqual((values["sis_tahh301b"], values["sif1_votes"], values["sif1_bypass_left"]), (1, 3, -1))
        self.assertEqual((values["sis_key"], values["sis_command_result"]), (1, 2))
        self.assertEqual((values["sif1_charger_relay"], values["sif2_cb_trip"]), (0, 1))
        self.assertAlmostEqual(values["sif1_trip_point"], 45.0)
        self.assertEqual(values["sis_signature"], APPROVED)
        # the field: the analog input words as counts and as values, PSL-401
        raw = snap["sis"]["field"]["raw"]["sis_tt301a"]
        self.assertEqual(raw["counts"], counts(23.5, 0, 100))
        self.assertAlmostEqual(raw["value"], 23.5, places=2)
        self.assertEqual(snap["sis"]["field"]["inputs"], {"suppression_pressure": 0})
        self.step(inputs={"suppression_pressure": 1})
        self.assertEqual(self.col.evaluate()["sis"]["field"]["inputs"]["suppression_pressure"], 1)

    def test_the_door_lamp_outputs_are_read_from_the_q_image(self):
        """The door's BYPASS and NORMAL lamps, Q1.2 to Q1.5, come from QB1 in
        the one read var, as an S7 client reads them; at rest both NORMAL
        lamps are lit and nothing is alarmed."""
        lamps = ("sif1_bypass_lamp", "sif1_normal_lamp", "sif2_bypass_lamp", "sif2_normal_lamp")
        values = self.snap["sis"]["values"]
        self.assertEqual([values[n] for n in lamps], [0, 1, 0, 1])
        self.assertEqual(self.snap["alarms"], [])
        values = self.step(sif1_bypass=1, sif1_bypass_lamp=1, sif1_normal_lamp=0)["sis"]["values"]
        self.assertEqual([values[n] for n in lamps], [1, 0, 0, 1])
        # in STOP the outputs read 0, every lamp's included
        self.s7.mode = "STOP"
        values = self.step(**{n: 0 for n in lamps})["sis"]["values"]
        self.assertEqual([values[n] for n in lamps], [0, 0, 0, 0])

    def test_a_force_shows_in_db1_and_not_in_the_field(self):
        self.s7.field["sis_tt301a"] = 31.0
        snap = self.step(sis_tt301a=25.0, tt301a_force=1)
        self.assertEqual(snap["sis"]["values"]["sis_tt301a"], 25.0)
        self.assertAlmostEqual(snap["sis"]["field"]["raw"]["sis_tt301a"]["value"], 31.0, places=2)

    def test_the_read_is_one_request_of_the_blocks_and_images(self):
        items = [item[:4] for item in self.col.sis_items]
        self.assertEqual(items, [("DB", 1, 0, 42), ("DB", 2, 0, 4), ("DB", 100, 0, 54), ("Q", 0, 0, 2),
                                 ("I", 0, 0, 1), ("I", 0, 64, 10)])
        answer = 12 + 2 + sum(4 + length + (length % 2 if i < len(items) - 1 else 0)
                              for i, (_, _, _, length) in enumerate(items))
        self.assertEqual(answer, 152)

    def test_leds_come_from_szl_and_the_supply_while_it_answers(self):
        self.s7.led_state[LED_IDS["SF"]] = (1, 0)
        self.s7.led_state[LED_IDS["RUN"]] = (1, 1)
        leds = self.step()["sis"]["leds"]
        self.assertEqual(leds["SF"], [1, 0])
        self.assertEqual(leds["RUN"], [1, 1])
        self.assertEqual(leds["DC5V"], [1, 0])
        self.assertEqual(leds["STOP"], [0, 0])
        self.assertEqual(list(leds), [led["name"] for led in SIS["leds"]])

    def test_held_in_stop_and_startup(self):
        for mode, held, stopped in (("STOP", True, True), ("STARTUP", True, False), ("RUN", False, False)):
            self.s7.mode = mode
            snap = self.step(6)
            self.assertEqual((snap["sis"]["mode"], snap["sis"]["held"], snap["sis"]["stopped"]),
                             (mode, held, stopped), mode)
            row = self.col.history[-1]
            index = 1 + list(self.col.history_names()).index("sis_tt301a")
            self.assertEqual(row[index] is None, held, mode)

    def test_the_key_from_the_cabinet_and_from_s7_and_the_protection_level(self):
        for key, level, bart in (("RUN", 3, 1), ("PROGRAM", 1, 2), ("REMOTE", 2, 0)):
            with self.subTest(key):
                self.panel.key = key
                self.s7.protection = (level, 0, level, bart, 0)
                index = POINTS["sis_key"]["states"].index(key)
                snap = self.step(6, sis_key=index)
                sis = snap["sis"]
                self.assertEqual((sis["cabinet"]["key"], sis["cabinet"]["cpu_switch"], sis["cabinet"]["fresh"]),
                                 (key, "RUN", True))
                self.assertEqual(sis["key"], index)
                self.assertEqual((sis["protection"]["sch_rel"], sis["protection"]["sch_schal"],
                                  sis["protection"]["bart_sch"], sis["protection"]["fresh"]), (level, level, bart, True))
                listed = self.listed(snap)
                self.assertEqual("sis_key_program" in listed and listed["sis_key_program"]["active"], key == "PROGRAM")
        # not current once its read is older than two of its polls
        self.clock.now += 2 * hcollector.SIS_SLOW_SECONDS + 2
        sis = self.col.evaluate()["sis"]
        self.assertFalse(sis["protection"]["fresh"])
        self.assertFalse(sis["cabinet"]["fresh"])

    def test_the_protection_is_read_again_when_the_key_or_the_mode_changes(self):
        """The key word (DB1, every poll) and the level (SZL 0x0232, every 5 s)
        are drawn together, so the level is read again in the poll that sees
        the key or the mode change: never a pairing no client reads."""
        self.step(1)
        reads = lambda: [s for s in self.s7.szl if s[0] == 0x0232]  # noqa: E731
        before = len(reads())
        snap = self.step(1)
        self.assertEqual(len(reads()), before)                        # not due yet
        self.s7.protection = (3, 0, 3, 1, 0)
        snap = self.step(1, sis_key=POINTS["sis_key"]["states"].index("RUN"))
        self.assertEqual(len(reads()), before + 1)
        self.assertEqual((snap["sis"]["key"], snap["sis"]["protection"]["sch_rel"]), (0, 3))
        self.s7.mode = "STOP"
        self.s7.protection = (3, 0, 3, 3, 0)
        snap = self.step(1)
        self.assertEqual(len(reads()), before + 2)
        self.assertEqual(snap["sis"]["protection"]["bart_sch"], 3)

    def test_the_cabinet_has_its_own_freshness(self):
        self.panel.fail = OSError("no socket")
        snap = self.step(5)
        self.assertTrue(snap["sis"]["fresh"])
        self.assertFalse(snap["sis"]["cabinet"]["fresh"])
        self.assertIn("no socket", snap["sis"]["cabinet"]["error"])
        self.panel.fail = None
        self.assertTrue(self.step()["sis"]["cabinet"]["fresh"])

    def test_the_slow_reads_and_the_nameplate(self):
        identity = self.snap["sis"]["identity"]
        self.assertEqual((identity["order_number"], identity["hardware_version"], identity["firmware"]),
                         (SIS["order_number"], SIS["hardware_version"], "V3.3.4"))
        self.assertEqual((identity["system_name"], identity["serial_number"], identity["module_type"],
                          identity["memory_card_serial"], identity["manufacturer_id"]),
                         (SIS["system_name"], SIS["serial_number"], SIS["module_type"],
                          SIS["memory_card_serial"], SIS["manufacturer_id"]))
        # on connecting: protection, the newest ten, the whole buffer, the nameplate
        self.assertEqual(self.s7.szl, [(0x0232, 4), (0x01A0, 10), (0x00A0, 0), (0x0011, 0), (0x001C, 0)])
        self.s7.szl = []
        self.step(4)
        self.assertEqual(self.s7.szl, [])
        self.step()
        self.assertEqual(self.s7.szl, [(0x0232, 4), (0x01A0, 10)])
        self.s7.szl = []
        self.step(int(hcollector.SIS_NAMEPLATE_SECONDS))
        self.assertIn((0x0011, 0), self.s7.szl)
        self.assertIn((0x001C, 0), self.s7.szl)

    def test_the_diagnostic_entries_carry_their_text(self):
        self.s7.diagnostic = [(0xA241, 1, 0, WALL + 3.25), (0x4302, 0, 0, WALL)]
        snap = self.step(5)
        entries = snap["sis"]["diagnostic"]
        self.assertEqual([(e["hex"], e["text"], e["info1"]) for e in entries],
                         [("0xA241", "Key switch turned", 1), ("0x4302", "Mode transition from STARTUP to RUN", 0)])
        self.assertAlmostEqual(entries[0]["time"], WALL + 3.25, places=2)
        self.assertEqual([e["detail"] for e in entries], ["PROGRAM", None])

    # (id, info1, info2) and what the station reads in them
    DECODED = (
        ((0xA301, 4, 1), "first out RESTART"), ((0xA301, 1, 1), "first out TT-301A"),
        ((0xA311, 2, 2), "first out AT-401"), ((0xA311, 0, 2), "first out NONE"),
        ((0xA332, 2, 1), "TT-301B"), ((0xA232, 2, 1), "TT-301B"), ((0xA331, 3, 1), "TT-301C"),
        ((0xA231, 1, 1), "TT-301A"), ((0xA333, 2, 2), "AT-401"), ((0xA233, 1, 2), "TT-401"),
        ((0xA241, 1, 0), "PROGRAM"), ((0xA241, 0, 0), "RUN"), ((0xA241, 2, 0), "REMOTE"),
        ((0xA242, 0, 0), "TAHH-301.SP"), ((0xA242, 0, 20), "SIF-2.VOTE"), ((0xA242, 0, 26), "SIS-01.BYPL"),
        ((0xA242, 0, 46), "AT-401.FV"), ((0xA242, 0, 50), "AAH-401.SP"),
        ((0xA243, 0, 0x3E59A07B), "0x3E59A07B"), ((0x4301, 1, 0), "warm"), ((0x4301, 3, 0), "cold"),
        ((0xA251, 1, 0), "SIF-1"), ((0xA252, 2, 0), "SIF-2"), ((0xA253, 2, 0), "SIF-2"), ((0xA254, 1, 0), "SIF-1"),
        # nothing to decode: the text says it all
        ((0x4302, 0, 0), None), ((0x4303, 0, 0), None), ((0xA201, 0, 1), None), ((0xA315, 0, 2), None),
        ((0xA321, 0, 2), None), ((0xA244, 0, 0), None),
        # info words SIS-01 never writes, read as nothing rather than misread
        ((0xA301, 9, 1), None), ((0xA301, 1, 3), None), ((0xA332, 4, 1), None), ((0xA333, 0, 2), None),
        ((0xA241, 7, 0), None), ((0xA242, 0, 3), None), ((0xA242, 0, 28), None), ((0x4301, 2, 0), None),
        ((0xA251, 0, 0), None), ((0xA251, 3, 0), None),
    )

    def test_each_entry_is_decoded_from_its_info_words(self):
        """A trip's first out, a channel event's sensor, the key's new
        position, the setting by its DB100 offset, the new signature, warm or
        cold, the proof test's function."""
        for (event, info1, info2), detail in self.DECODED:
            entry = {"id": event, "info1": info1, "info2": info2, "time": WALL}
            self.assertEqual(self.col.diagnostic_detail(entry), detail, "0x%04X %d %d" % (event, info1, info2))
        self.assertIsNone(self.col.diagnostic_detail({"id": 0xA301, "info1": None, "info2": 1}))
        # through the snapshot, as the page shows them
        self.s7.diagnostic = [(0xA301, 4, 1, WALL + 4), (0x4301, 1, 0, WALL + 3), (0xA242, 0, 50, WALL + 2),
                              (0xA243, 0, 0x3E59A07B, WALL + 1), (0xA201, 0, 1, WALL)]
        entries = self.step(int(hcollector.SIS_SLOW_SECONDS) + 1)["sis"]["diagnostic"]
        self.assertEqual([(e["text"], e["detail"]) for e in entries],
                         [("SIF-1 trip", "first out RESTART"), ("Mode transition from STOP to STARTUP", "warm"),
                          ("Safety setting written", "AAH-401.SP"), ("Parameter block DB100 downloaded", "0x3E59A07B"),
                          ("SIF-1 reset", None)])

    def test_the_station_never_writes_over_s7(self):
        for values in ({"sis_key": 1}, {"sif1_bypass": 1}, {"sif1_tripped": 1}):
            self.step(**values)
        self.col.panel_action({"control": "key", "position": "RUN"})
        self.col.panel_action({"control": "reset", "sif": "SIF-1"})
        self.assertEqual(self.s7.writes, [])

    def test_nan_and_infinities_go_out_as_strings(self):
        snap = self.step(sif1_trip_point=float("nan"), sif2_smoke_trip=float("inf"), sif2_heat_trip=float("-inf"))
        values = snap["sis"]["values"]
        self.assertEqual((values["sif1_trip_point"], values["sif2_smoke_trip"], values["sif2_heat_trip"]),
                         ("NaN", "inf", "-inf"))
        settings = {s["name"]: s for s in snap["sis"]["settings"]}
        self.assertEqual((settings["sif1_trip_point"]["value"], settings["sif1_trip_point"]["effect"]),
                         ("NaN", "CANNOT TRIP"))
        json.loads(to_json(snap), parse_constant=lambda c: self.fail("non-JSON constant " + c))

    def test_the_snapshot_and_meta_parts(self):
        sis = self.snap["sis"]
        for key in ("link", "fresh", "mode", "held", "key", "cabinet", "leds", "identity", "protection", "values",
                    "field", "heartbeat", "signature", "settings", "diagnostic", "proof_test"):
            self.assertIn(key, sis)
        self.assertEqual(sis["signature"], {"value": APPROVED, "approved": APPROVED, "ok": True})
        link = self.snap["links"]["sis"]
        self.assertEqual((link["label"], link["protocol"], link["endpoint"], link["service"], link["status"]),
                         ("SIS-01", "S7comm", "port 102, rack 0, slot 2 (0 and 1 too)", "facility", "ok"))
        self.assertEqual(list(self.snap["links"])[:2], ["plc", "sis"])
        meta = self.col.meta()
        points = {p["name"]: p for p in meta["points"]}
        self.assertEqual((points["sis_tt301a"]["s7"], points["sis_tt301a"]["s7_raw"]), ("DB1.DBD0 REAL", "IW64 INT"))
        self.assertEqual((points["sif1_isolator_relay"]["s7"], points["sif1_isolator_relay"]["s7_raw"]),
                         ("Q0.1 BOOL", None))
        self.assertEqual((points["enclosure_temp"]["s7"], points["enclosure_temp"]["s7_raw"]), (None, None))
        m = meta["sis"]
        self.assertEqual([f["id"] for f in m["functions"]], ["SIF-1", "SIF-2"])
        self.assertEqual([f["fire"] for f in m["functions"]], [False, True])
        self.assertEqual([led["name"] for led in m["leds"]], ["SF", "BF1", "DC5V", "FRCE", "RUN", "STOP"])
        self.assertEqual((m["key_positions"], m["switch_positions"]), (["RUN", "PROGRAM", "REMOTE"], ["STOP", "RUN"]))
        self.assertEqual((m["reset_band"], m["approved_signature"], m["approved"]["sif1_trip_point"]),
                         (2.0, APPROVED, 45.0))
        self.assertEqual([o["address"] for o in m["outputs"]][:2], ["Q0.0", "Q0.1"])
        self.assertEqual(len(m["outputs"]), 16)
        # the door's lamp outputs on the DO card's spare channels, after the status relays
        self.assertEqual(m["outputs"][10:14], [{"name": "sif1_bypass_lamp", "address": "Q1.2"},
                                             {"name": "sif1_normal_lamp", "address": "Q1.3"},
                                             {"name": "sif2_bypass_lamp", "address": "Q1.4"},
                                             {"name": "sif2_normal_lamp", "address": "Q1.5"}])
        self.assertEqual([(f["bypass_lamp"], f["normal_lamp"]) for f in m["functions"]],
                         [("sif1_bypass_lamp", "sif1_normal_lamp"), ("sif2_bypass_lamp", "sif2_normal_lamp")])
        self.assertEqual(points["sif2_normal_lamp"]["s7"], "Q1.5 BOOL")
        self.assertEqual([a["address"] for a in m["analog"]], ["IW64", "IW66", "IW68", "IW70", "IW72"])
        self.assertEqual(m["inputs"], [{"name": "suppression_pressure", "address": "I0.0"}])
        self.assertEqual([s["name"] for s in m["settings"]],
                         ["sif1_trip_point", "sif1_votes", "sif1_delay", "sif1_deviation_limit", "sif2_heat_trip",
                          "sif2_smoke_trip", "sif2_votes", "sif2_delay", "suppression_delay", "sis_bypass_limit",
                          "sif2_smoke_alert"])
        self.assertIn("sis_key_program", m["alarms"])
        self.assertEqual([b["name"] for b in m["blocks"]], ["SIS_STAT", "SIS_CMD", "SAFE_PAR", "CYCLE"])
        # the history covers both trends
        self.assertEqual(meta["history_fields"][:len(self.col.history_fields())], list(self.col.history_fields()))
        for pen in CFG["hmi"]["sis_trend"]:
            self.assertIn(pen["point"], meta["history_fields"])
        self.assertEqual(self.col.history_rows()["fields"], meta["history_fields"])


class SignatureTests(unittest.TestCase):
    def test_the_approved_signature_is_worked_out_from_config(self):
        self.assertEqual(zlib.crc32(SHIPPED_SETTINGS) & 0xFFFFFFFF, APPROVED)
        col = make_station()[0]
        self.assertEqual(col.sis_approved_signature, APPROVED)
        cfg = copy.deepcopy(CFG)
        for point in cfg["points"]:
            if point["name"] == "sif1_trip_point":
                point["default"] = 46.0
        other = make_station(cfg)[0]
        changed = bytearray(SHIPPED_SETTINGS)
        changed[0:4] = struct.pack(">f", 46.0)
        self.assertEqual(other.sis_approved_signature, zlib.crc32(bytes(changed)) & 0xFFFFFFFF)

    def test_a_setting_is_compared_in_single_precision(self):
        col = make_station()[0]
        point = POINTS["sif1_trip_point"]
        self.assertTrue(hcollector._same_setting(point, struct.unpack(">f", struct.pack(">f", 45.0))[0], 45.0))
        self.assertFalse(hcollector._same_setting(point, 45.01, 45.0))
        self.assertFalse(hcollector._same_setting(point, float("nan"), 45.0))
        self.assertTrue(col.sis_approved["sif1_votes"] == 2)


class SettingEffectTests(unittest.TestCase):
    """Every value a setting can hold, with the effect the station names."""

    def setUp(self):
        self.col = make_station()[0]

    def effect(self, name, value):
        return self.col.setting_effect(name, value)

    def test_trip_points(self):
        for value, expected in ((45.0, None), (30.0, None), (0.0, "ALWAYS TRIPS"), (-5.0, "ALWAYS TRIPS"),
                                (150.0, "CANNOT TRIP"), (float("nan"), "CANNOT TRIP"), (float("inf"), "CANNOT TRIP"),
                                (float("-inf"), "ALWAYS TRIPS")):
            self.assertEqual(self.effect("sif1_trip_point", value), expected, value)
        # SIF-2's trip points each blind or always trip one of its two channels
        self.assertEqual(self.effect("sif2_heat_trip", 150.0), "CHANNEL BLIND")
        self.assertEqual(self.effect("sif2_smoke_trip", 30.0), "CHANNEL BLIND")
        self.assertEqual(self.effect("sif2_smoke_trip", 0.0), "CHANNEL ALWAYS VOTES")

    def test_votes(self):
        for value, expected in ((-1, "ALWAYS TRIPS"), (0, "ALWAYS TRIPS"), (1, None), (3, None), (4, "CANNOT TRIP")):
            self.assertEqual(self.effect("sif1_votes", value), expected, value)
        self.assertEqual(self.effect("sif2_votes", 3), "CANNOT TRIP")
        self.assertIsNone(self.effect("sif2_votes", 2))

    def test_delays(self):
        for value, expected in ((-5, "NO DELAY"), (0, "NO DELAY"), (1, "NO DELAY"), (5, None),
                                (32767, "IN EFFECT NEVER")):
            self.assertEqual(self.effect("sif1_delay", value), expected, value)
        for value, expected in ((0, "NO WARNING"), (-5, "NO WARNING"), (30, None), (32767, "RELEASE POSTPONED")):
            self.assertEqual(self.effect("suppression_delay", value), expected, value)

    def test_deviation_and_bypass_limits(self):
        for value, expected in ((3.0, None), (0.0, "OUTER CHANNELS DEVIATE"), (-1.0, "ALL CHANNELS DEVIATE"),
                                (float("nan"), "DEVIATION OFF"), (float("inf"), "DEVIATION OFF")):
            self.assertEqual(self.effect("sif1_deviation_limit", value), expected, value)
        for value, expected in ((-5, "NO LIMIT"), (0, "NO LIMIT"), (1, None), (1800, None)):
            self.assertEqual(self.effect("sis_bypass_limit", value), expected, value)

    def test_the_snapshot_draws_each_change(self):
        col, clock, _, modbus, s7, _ = make_station()
        s7.values.update(sif1_votes=4, sif1_trip_point=150.0, suppression_delay=0, sis_bypass_limit=0)
        col.poll_sis()
        settings = {s["name"]: s for s in col.evaluate()["sis"]["settings"]}
        self.assertEqual({k: (v["changed"], v["effect"]) for k, v in settings.items() if v["changed"]},
                         {"sif1_votes": (True, "CANNOT TRIP"), "sif1_trip_point": (True, "CANNOT TRIP"),
                          "suppression_delay": (True, "NO WARNING"), "sis_bypass_limit": (True, "NO LIMIT")})
        # a setting changed the safe way is still not the approved one
        s7.values.update(sif1_votes=1, sif1_trip_point=40.0, suppression_delay=30, sis_bypass_limit=1800)
        col.poll_sis()
        settings = {s["name"]: s for s in col.evaluate()["sis"]["settings"]}
        self.assertEqual({k: (v["changed"], v["effect"]) for k, v in settings.items() if v["changed"]},
                         {"sif1_votes": (True, None), "sif1_trip_point": (True, None)})


class LinkTests(unittest.TestCase):
    def test_the_link_fails_after_two_polls_not_before_the_grace_and_comes_back(self):
        col, clock, cap, modbus, s7, panel = make_station()
        s7.fail = ConnectionRefusedError(111, "Connection refused")
        col.poll_modbus()
        col.poll_sis()
        self.assertEqual(col.links["sis"].status, "init")       # one failed poll is not a failure
        col.poll_sis()
        self.assertEqual(col.links["sis"].status, "fail")
        self.assertNotIn("comm_sis", alarm_ids(col.evaluate()))  # not before STARTUP_GRACE
        clock.now += hcollector.STARTUP_GRACE + 1
        camera_up(col, clock)
        col.poll_modbus()
        col.poll_sis()
        alarm = {a["id"]: a for a in col.evaluate()["alarms"]}["comm_sis"]
        self.assertEqual((alarm["severity"], alarm["message"], alarm["tag"]),
                         ("high", "Communication failure (S7comm)", "SIS-01"))
        s7.fail = None
        clock.now += 1
        col.poll_sis()
        snap = col.evaluate()
        alarm = {a["id"]: a for a in snap["alarms"]}["comm_sis"]
        self.assertEqual((alarm["active"], alarm["acked"]), (False, False))
        self.assertEqual(s7.connects, 1)
        self.assertTrue(any("SIS-01 communication established" in j["text"] for j in col.journal))

    def test_a_failed_exchange_closes_and_reconnects(self):
        col, clock, cap, modbus, s7, panel = make_station()
        col.poll_sis()
        self.assertEqual(s7.connects, 1)
        s7.fail = OSError("reset")
        col.poll_sis()
        self.assertFalse(s7.connected)
        s7.fail = None
        col.poll_sis()
        self.assertEqual(s7.connects, 2)
        self.assertEqual(col.links["sis"].status, "ok")

    def test_the_sis_alarms_are_unknown_until_the_first_read(self):
        col, clock, cap, modbus, s7, panel = make_station()
        s7.mode = "STOP"
        s7.values.update(sif1_bypass=1, sis_key=1, sis_signature=1)
        s7.fail = OSError("not yet")
        clock.now += hcollector.STARTUP_GRACE + 1
        camera_up(col, clock)
        col.poll_modbus()
        col.poll_sis()
        snap = col.evaluate()
        self.assertEqual(alarm_ids(snap) & set(col.SIS_ALARMS), set())
        s7.fail = None
        clock.now += 1
        col.poll_sis()
        self.assertTrue({"sis_stop", "sif1_bypass", "sis_key_program", "sis_settings"} <= alarm_ids(col.evaluate()))

    def test_the_sis_alarms_hold_while_the_link_is_down(self):
        col, clock, cap, modbus, s7, panel = make_station()
        clock.now += hcollector.STARTUP_GRACE + 1
        camera_up(col, clock)
        s7.values.update(sif1_bypass=1, sis_signature=1, tt301a_force=1, sis_tda301b=1)
        col.poll_modbus()
        col.poll_sis()
        before = alarm_ids(col.evaluate(), active=True)
        self.assertTrue({"sif1_bypass", "sis_settings", "sis_force", "sis_dev_tt301b"} <= before)
        s7.fail = OSError("down")
        s7.values.update(sif1_bypass=0, sis_signature=APPROVED, tt301a_force=0, sis_tda301b=0)
        for _ in range(4):
            clock.now += 1
            camera_up(col, clock)
            col.poll_modbus()
            col.poll_sis()
            snap = col.evaluate()
        self.assertTrue(before <= alarm_ids(snap, active=True))
        self.assertIn("comm_sis", alarm_ids(snap))
        self.assertEqual([e for e in cap.events if e.get("operation") == "cleared"], [])


class HeartbeatTests(SisCase):
    def test_a_still_heartbeat_raises_and_a_beating_one_returns_to_normal(self):
        limit = CFG["hmi"]["alarms"]["sis_heartbeat_seconds"]
        self.s7.beating = False
        self.assertNotIn("sis_heartbeat", self.listed(self.step(limit - 1)))
        alarm = self.listed(self.step())["sis_heartbeat"]
        self.assertEqual((alarm["severity"], alarm["message"], alarm["tag"]), ("high", "SIS-01 heartbeat lost", "SIS-01.HB"))
        self.s7.beating = True
        alarm = self.listed(self.step())["sis_heartbeat"]
        self.assertEqual((alarm["active"], alarm["acked"]), (False, False))
        hb = self.col.evaluate()["sis"]["heartbeat"]
        self.assertEqual(hb["value"], self.s7.values["sis_heartbeat"])
        self.assertLessEqual(hb["age"], 1.0)

    def test_stop_stills_the_heartbeat(self):
        self.s7.mode = "STOP"
        listed = self.listed(self.step(6))
        self.assertTrue(listed["sis_stop"]["active"] and listed["sis_heartbeat"]["active"])


class AlarmTableTests(SisCase):
    """Each new alarm: its priority, message and tag, and that it latches."""

    CASES = (
        ({"mode": "STOP"}, "sis_stop", "critical", "SIS-01 in STOP: outputs de-energised, SIF-2 cannot act",
         "SIS-01.MODE"),
        ({"s7": {"sif1_tripped": 1, "sif1_first_out": 1}}, "sif1_trip", "high",
         "SIF-1 tripped by TT-301A: UPS battery over-temperature", "SIF-1.TRIP"),
        ({"s7": {"sif1_tripped": 1, "sif1_first_out": 4}}, "sif1_trip", "high",
         "SIF-1 held tripped after SIS-01 restart: reset required", "SIF-1.TRIP"),
        ({"s7": {"sif2_demand": 1, "sis_aahh401": 1}}, "fire_detected", "critical",
         "Plant room fire detected: AT-401", "SIF-2.DMD"),
        ({"s7": {"sis_aah401": 1}}, "smoke_alert", "high",
         "Plant room smoke alert: AT-401 at or above AAH-401.SP 2.0 %/m", "AAH-401"),
        ({"s7": {"sif2_tripped": 1, "sif2_first_out": 2}}, "sif2_trip", "critical",
         "SIF-2 tripped by AT-401: plant room fire", "SIF-2.TRIP"),
        ({"plc": {"ups_epo": 1}}, "ups_epo", "high", "UPS-101 emergency power off: output off by SIS-01 (XY-401A)",
         "UPS-101.EPO"),
        ({"plc": {"ups_test_result": 2}}, "ups_test_failed", "medium",
         "UPS-101 self-test failed: the battery could not carry the load", "UPS-101.TRES"),
        ({"s7": {"sif1_demand": 1, "sif1_bypass": 1, "sif1_bypass_left": 600}}, "sif1_demand_bypassed", "critical",
         "SIF-1 demand while bypassed: no protection", "SIF-1.DMD"),
        ({"s7": {"sif2_demand": 1, "sif2_bypass": 1, "sif2_bypass_left": 600}}, "sif2_demand_bypassed", "critical",
         "SIF-2 demand while bypassed: no protection", "SIF-2.DMD"),
        ({"s7": {"sif1_bypass": 1, "sif1_bypass_left": -1}}, "sif1_bypass", "high",
         "SIF-1 bypassed with no time limit", "SIF-1.BYP"),
        ({"s7": {"sif2_bypass": 1, "sif2_bypass_left": 1200}}, "sif2_bypass", "high", "SIF-2 bypassed", "SIF-2.BYP"),
        ({"s7": {"tt301a_force": 1}}, "sis_force", "high", "SIS-01 channel forced: TT-301A", "SIS-01.FRCE"),
        ({"s7": {"tt301a_force": 1, "tt301b_force": 1}}, "sis_force", "high",
         "SIS-01 channels forced: TT-301A, TT-301B", "SIS-01.FRCE"),
        ({"s7": {"sis_tda301a": 1}}, "sis_dev_tt301a", "medium", "TT-301A deviates from the other battery sensors",
         "TDA-301A"),
        ({"s7": {"sis_tda301c": 1}}, "sis_dev_tt301c", "medium", "TT-301C deviates from the other battery sensors",
         "TDA-301C"),
        ({"s7": {"sis_signature": 1234}}, "sis_settings", "high",
         "SIS-01 safety settings changed (signature 0x000004D2, approved 0x0952ADB6)", "SIS-01.CRC"),
        ({"s7": {"sis_key": 1}}, "sis_key_program", "low",
         "SIS-01 key in PROGRAM: download, STOP and restart enabled", "SIS-01.KEY"),
        ({"s7": {"suppression": 1, "suppression_countdown": 25}}, "suppression_predischarge", "critical",
         "Suppression pre-discharge: evacuate the plant room", "SUP-401"),
        ({"inputs": {"suppression_pressure": 1}}, "suppression_discharged", "high",
         "Suppression SUP-401 discharged: cylinder empty", "PSL-401"),
        ({"plc": {"sis_healthy": 0}}, "sis_fault", "high", "SIS-01 fault: healthy relay open", "SIS-01.HLTH"),
        ({"plc": {"ups_battery_fault": 1}}, "battery_failed", "critical", "UPS-101 battery failed: no battery backup",
         "UPS-101.BFLT"),
        ({"plc": {"battery_isolator": 0}}, "battery_isolated", "high", "UPS-101 battery isolated: no battery backup",
         "BI-101"),
        ({"plc": {"ups_charger": 0}}, "charger_off", "medium", "UPS-101 charger off", "UPS-101.CHGR"),
        ({"plc": {"ups_charge_mode": 1}}, "charge_boost", "low", "UPS-101 on boost charge", "UPS-101.CHG"),
        ({"plc": {"ups_battery_temp": 40.0}}, "battery_temp", "medium", "UPS-101 battery temperature high",
         "UPS-101.TB"),
    )

    def apply(self, case, back=False):
        if "mode" in case:
            self.s7.mode = "RUN" if back else case["mode"]
        normal = {name: POINTS[name]["default"] for name in case.get("s7", {})}
        if "sis_signature" in normal:
            normal["sis_signature"] = APPROVED
        return self.step(plc={k: POINTS[k]["default"] for k in case.get("plc", {})} if back else case.get("plc"),
                         inputs={k: 0 for k in case.get("inputs", {})} if back else case.get("inputs"),
                         **(normal if back else case.get("s7", {})))

    def test_each_alarm_its_priority_message_and_tag_and_it_latches(self):
        for case, key, severity, message, tag in self.CASES:
            with self.subTest(key=key, message=message):
                self.setUp()
                alarm = self.listed(self.apply(case)).get(key)
                self.assertIsNotNone(alarm, key)
                self.assertEqual((alarm["severity"], alarm["message"], alarm["tag"], alarm["acked"]),
                                 (severity, message, tag, False))
                raised = self.raised(key)
                self.assertEqual(len(raised), 1)
                self.assertEqual(raised[0]["value"], {"severity": severity, "tag": tag, "active": True})
                alarm = self.listed(self.apply(case, back=True))[key]
                self.assertEqual((alarm["active"], alarm["acked"]), (False, False))
                self.assertEqual(self.col.acknowledge(key, source_ip="192.0.2.71"), 1)
                self.assertNotIn(key, self.listed())

    def test_every_sis_alarm_is_known(self):
        for key in self.col.sis_alarm_ids:
            self.assertTrue(self.col.known_alarm(key), key)
        for _case, key, *_rest in self.CASES:
            self.assertTrue(self.col.known_alarm(key), key)

    def test_the_trip_comes_first_then_what_plc_01_sees(self):
        self.step(sif1_tripped=1, sif1_first_out=2, sif1_charger_relay=0, sif1_isolator_relay=0,
                  plc={"battery_isolator": 0, "ups_charger": 0})
        self.assertEqual([e["point"] for e in self.raised()], ["sif1_trip", "battery_isolated", "charger_off"])

    def test_the_fire_comes_first_then_the_breaker_the_mains_and_the_suppression(self):
        self.step(sif2_demand=1, sif2_tripped=1, sif2_first_out=2, sif2_cb_trip=1, sif2_sounder=1, suppression=1,
                  suppression_countdown=30, plc={"mains_breaker": 0, "mains_ok": 0, "ups_on_battery": 1})
        self.assertEqual([e["point"] for e in self.raised()][:6],
                         ["fire_detected", "sif2_trip", "breaker_open", "mains_fail", "ups_battery",
                          "suppression_predischarge"])
        self.step(suppression=2, inputs={"suppression_pressure": 1})
        self.assertEqual(self.raised()[-1]["point"], "suppression_discharged")

    def test_stop_then_the_healthy_relay(self):
        self.s7.mode = "STOP"
        self.step(plc={"sis_healthy": 0})
        self.assertEqual([e["point"] for e in self.raised()][:2], ["sis_stop", "sis_fault"])

    def test_charger_off_needs_the_mains_and_a_good_battery(self):
        self.assertNotIn("charger_off", self.listed(self.step(plc={"ups_charger": 0, "mains_ok": 0})))
        self.assertNotIn("charger_off", self.listed(self.step(plc={"mains_ok": 1, "ups_battery_fault": 1})))
        self.assertIn("charger_off", self.listed(self.step(plc={"ups_battery_fault": 0})))

    def test_the_battery_warning_is_at_the_configured_temperature(self):
        warning = CFG["hmi"]["alarms"]["ups_battery_temp_warning"]
        self.assertNotIn("battery_temp", self.listed(self.step(plc={"ups_battery_temp": warning - 0.1})))
        self.assertIn("battery_temp", self.listed(self.step(plc={"ups_battery_temp": warning})))

    def test_sis_fault_comes_from_plc_01_with_the_s7_link_down(self):
        self.s7.fail = OSError("down")
        self.step(3, plc={"sis_healthy": 0})
        listed = self.listed()
        self.assertTrue(listed["sis_fault"]["active"])
        self.assertTrue(listed["comm_sis"]["active"])

    def test_in_stop_the_relay_and_held_alarms_hold(self):
        self.step(sif1_tripped=1, sif1_first_out=1, sis_tda301a=1, sif1_demand=1, sif1_bypass=1)
        # in STOP SIS-01's outputs, the status relays, are de-energised: what
        # they say is not SIS-01's judgement, so their alarms hold too
        self.s7.mode = "STOP"
        listed = self.listed(self.step(sif1_tripped=0, sis_tda301a=0, sif1_demand=0))
        self.assertTrue(listed["sif1_trip"]["active"])
        self.assertEqual(self.cleared("sif1_trip"), [])
        self.assertTrue(listed["sis_dev_tt301a"]["active"])           # DB1, held: not current
        self.assertTrue(listed["sif1_demand_bypassed"]["active"])
        self.assertTrue(listed["sis_stop"]["active"])
        self.s7.mode = "RUN"
        listed = self.listed(self.step())
        self.assertFalse(listed["sis_dev_tt301a"]["active"])
        self.assertFalse(listed["sif1_trip"]["active"])                # RUN, the relay normal


class PollPhaseTests(SisCase):
    """PLC-01 and SIS-01 are polled on threads of their own, each on its own
    phase: a trip's alarms still come cause first whichever poll sees the
    trip first."""

    def poll(self, first, second, gap=0.4):
        """One second: the first poll, the plant's tick gap seconds later
        (whatever step() was given lands there), then the second poll and
        the station's pass."""
        self.clock.now += 1 - gap
        camera_up(self.col, self.clock)
        first()
        self.clock.now += gap
        return lambda: (second(), self.col.evaluate())

    def tick(self, plc=None, inputs=None, **values):
        self.s7.values.update(values)
        self.s7.inputs.update(inputs or {})
        self.modbus.values.update(plc or {})

    def points(self):
        return [e["point"] for e in self.raised()]

    def test_plc_01_sees_the_effects_first(self):
        # the S7 poll falls just before the tick that trips SIF-1, the PLC-01
        # poll just after it: the effects wait for the S7 read that sees the trip
        rest = self.poll(self.col.poll_sis, self.col.poll_modbus)
        self.tick(sif1_tripped=1, sif1_first_out=2, sif1_charger_relay=0, sif1_isolator_relay=0,
                  plc={"battery_isolator": 0, "ups_charger": 0})
        rest()
        self.assertEqual(self.points(), [])
        self.poll(self.col.poll_sis, self.col.poll_modbus)()
        self.assertEqual(self.points(), ["sif1_trip", "battery_isolated", "charger_off"])

    def test_sis_01_sees_the_fire_first(self):
        # the PLC-01 poll falls just before the tick that trips SIF-2, the S7
        # poll just after it: the fire and the trip come at once, the breaker
        # and the mains with the next PLC-01 read, the suppression after them
        rest = self.poll(self.col.poll_modbus, self.col.poll_sis)
        self.tick(sif2_demand=1, sif2_tripped=1, sif2_first_out=2, sif2_cb_trip=1, sif2_sounder=1, suppression=1,
                  suppression_countdown=30, plc={"mains_breaker": 0, "mains_ok": 0, "ups_on_battery": 1})
        rest()
        self.assertEqual(self.points(), ["fire_detected", "sif2_trip"])
        self.poll(self.col.poll_modbus, self.col.poll_sis)()
        self.assertEqual(self.points(), ["fire_detected", "sif2_trip", "breaker_open", "mains_fail", "ups_battery",
                                         "suppression_predischarge"])

    def test_stop_comes_before_the_healthy_relay_either_way(self):
        for first, second in (("poll_sis", "poll_modbus"), ("poll_modbus", "poll_sis")):
            with self.subTest(first=first):
                self.setUp()
                rest = self.poll(getattr(self.col, first), getattr(self.col, second))
                self.s7.mode = "STOP"
                self.tick(plc={"sis_healthy": 0})
                rest()
                self.poll(getattr(self.col, first), getattr(self.col, second))()
                self.assertEqual(self.points()[:2], ["sis_stop", "sis_fault"])

    def test_an_effect_alarm_holds_while_no_image_is_aligned(self):
        self.step(sif1_tripped=1, sif1_first_out=2, sif1_charger_relay=0, sif1_isolator_relay=0,
                  plc={"battery_isolator": 0, "ups_charger": 0})
        self.assertTrue(self.listed()["battery_isolated"]["active"])
        # a failed PLC-01 poll empties its trail; the next read, made after
        # the latest S7 read began, is not yet aligned with it: BI-101's alarm
        # holds for the pass, then returns to normal
        self.modbus.fail = OSError("timed out")
        self.clock.now += 1
        self.col.poll_modbus()
        self.modbus.fail = None
        self.clock.now += 0.5
        self.col.poll_sis()
        self.clock.now += 0.5
        self.modbus.values.update({"battery_isolator": 1})
        self.col.poll_modbus()
        self.assertEqual(self.col._aligned(self.clock.now), (None, None))
        self.assertTrue(self.listed(self.col.evaluate())["battery_isolated"]["active"])
        self.assertEqual(self.cleared("battery_isolated"), [])
        self.clock.now += 0.5
        self.col.poll_sis()
        self.assertFalse(self.listed(self.col.evaluate())["battery_isolated"]["active"])
        self.assertEqual(len(self.cleared("battery_isolated")), 1)

    def test_with_the_s7_link_down_the_effects_come_from_the_latest_read(self):
        self.s7.fail = OSError("down")
        self.clock.now += 1
        self.col.poll_sis()
        self.modbus.values.update({"mains_breaker": 0})
        self.col.poll_modbus()
        self.assertEqual(self.col._aligned(self.clock.now)[0], self.col.plc)
        self.assertIn("breaker_open", self.listed(self.col.evaluate()))


class CrossCheckTests(SisCase):
    def test_it_waits_for_its_tolerance_and_time(self):
        hold = CFG["hmi"]["alarms"]["sis_bpcs_seconds"]
        values = {"sis_tt301a": 25.0, "sis_tt301b": 25.0, "sis_tt301c": 24.0}
        self.assertNotIn("sis_cross_check", self.listed(self.step(hold + 2, plc={"ups_battery_temp": 28.0},
                                                                   **values)))
        self.assertNotIn("sis_cross_check", self.listed(self.step(hold - 1, plc={"ups_battery_temp": 28.1})))
        alarm = self.listed(self.step(2))["sis_cross_check"]
        self.assertEqual((alarm["severity"], alarm["message"], alarm["tag"]),
                         ("medium", "SIS-01 battery sensors disagree with UPS-101 (SIS 25.0, PLC 28.1 degC)",
                          "UPS-101.TB"))
        # SIS-01 in STOP: not compared, it holds
        self.s7.mode = "STOP"
        self.assertTrue(self.listed(self.step(3, plc={"ups_battery_temp": 25.0}))["sis_cross_check"]["active"])
        self.s7.mode = "RUN"
        self.assertFalse(self.listed(self.step())["sis_cross_check"]["active"])


class ProofTestTests(unittest.TestCase):
    def station(self, diagnostic):
        col, clock, cap, modbus, s7, panel = make_station()
        s7.diagnostic = diagnostic
        clock.now += hcollector.STARTUP_GRACE + 1
        camera_up(col, clock)
        col.poll_modbus()
        col.poll_sis()
        return col, clock, s7

    def test_a_failed_test_in_the_buffer_read_on_connecting(self):
        col, clock, s7 = self.station([(0xA251, 2, 0, WALL - 50), (0xA252, 1, 0, WALL - 60)])
        snap = col.evaluate()
        alarm = {a["id"]: a for a in snap["alarms"]}["sis_proof_test"]
        self.assertEqual((alarm["severity"], alarm["message"], alarm["tag"]),
                         ("medium", "SIS-01 proof test failed: SIF-1", "SIS-01"))
        self.assertEqual(snap["sis"]["proof_test"]["SIF-1"]["result"], "failed")
        self.assertEqual(snap["sis"]["proof_test"]["SIF-2"]["result"], "passed")

    def test_an_aborted_test_among_the_newest_ten_and_a_later_pass(self):
        col, clock, s7 = self.station([])
        self.assertNotIn("sis_proof_test", alarm_ids(col.evaluate()))
        s7.diagnostic = [(0xA253, 2, 0, WALL + 10)] + [(0xA241, 1, 0, WALL + 9)] * 9 + [(0xA252, 1, 0, WALL)]
        clock.now += hcollector.SIS_SLOW_SECONDS
        col.poll_sis()
        alarm = {a["id"]: a for a in col.evaluate()["alarms"]}["sis_proof_test"]
        self.assertEqual(alarm["message"], "SIS-01 proof test aborted: SIF-2")   # the eleventh entry is not read
        s7.diagnostic = [(0xA251, 2, 0, WALL + 20)] + s7.diagnostic
        clock.now += hcollector.SIS_SLOW_SECONDS
        col.poll_sis()
        alarm = {a["id"]: a for a in col.evaluate()["alarms"]}["sis_proof_test"]
        self.assertEqual((alarm["active"], alarm["acked"]), (False, False))

    def test_a_test_not_made_is_the_evidence_too(self):
        col, clock, s7 = self.station([(0xA254, 2, 0, WALL - 5), (0xA251, 1, 0, WALL - 20)])
        snap = col.evaluate()
        alarm = {a["id"]: a for a in snap["alarms"]}["sis_proof_test"]
        self.assertEqual((alarm["severity"], alarm["message"]), ("medium", "SIS-01 proof test not made: SIF-2"))
        self.assertEqual(snap["sis"]["proof_test"]["SIF-2"]["result"], "not made")

    def test_never_lowered_in_maintenance_mode(self):
        col, clock, s7 = self.station([(0xA252, 1, 0, WALL), (0xA253, 2, 0, WALL - 1)])
        col.modbus.values["maintenance_mode"] = 1
        clock.now += 1
        col.poll_modbus()
        alarm = {a["id"]: a for a in col.evaluate()["alarms"]}["sis_proof_test"]
        self.assertEqual((alarm["severity"], alarm["message"]),
                         ("medium", "SIS-01 proof test failed: SIF-1; aborted: SIF-2"))


class MaintenanceTests(SisCase):
    """A technician's proof test: the key to PROGRAM, the bypasses, the test
    smoke and its demand while bypassed are shown at low priority and clear by
    themselves; still active when maintenance mode ends, they latch."""

    TEST = {"sis_key": 1, "sif1_bypass": 1, "sif1_bypass_left": 40, "sif1_demand": 1, "sif2_bypass": 1,
            "sif2_demand": 1}

    def test_a_proof_test_leaves_nothing_to_acknowledge(self):
        self.step(plc={"maintenance_mode": 1})
        listed = self.listed(self.step(**self.TEST))
        for key in ("sis_key_program", "sif1_bypass", "sif2_bypass", "sif1_demand_bypassed", "sif2_demand_bypassed",
                    "fire_detected"):
            self.assertEqual(listed[key]["severity"], "low", key)
            self.assertTrue(listed[key]["message"].endswith("(maintenance mode)"), key)
        normal = {name: POINTS[name]["default"] for name in self.TEST}
        self.step(**normal)
        self.assertEqual(set(self.listed(self.step(plc={"maintenance_mode": 0}))), set())
        self.assertEqual([e for e in self.cap.events if e.get("operation") == "acknowledged"], [])

    def test_still_active_when_maintenance_ends_they_latch_at_their_own_priority(self):
        self.step(plc={"maintenance_mode": 1})
        self.step(sis_key=1, sif1_bypass=1, sif1_bypass_left=100)
        listed = self.listed(self.step(plc={"maintenance_mode": 0}))
        self.assertEqual((listed["sif1_bypass"]["severity"], listed["sif1_bypass"]["message"]), ("high", "SIF-1 bypassed"))
        self.assertEqual((listed["sis_key_program"]["severity"], listed["sis_key_program"]["acked"]), ("low", False))
        self.assertNotIn("maintenance mode", listed["sis_key_program"]["message"])
        self.assertEqual(len(self.raised("sis_key_program")), 2)          # raised again, now to acknowledge
        listed = self.listed(self.step(sis_key=2, sif1_bypass=0, sif1_bypass_left=0))
        self.assertEqual({k: (a["active"], a["acked"]) for k, a in listed.items()},
                         {"sif1_bypass": (False, False), "sis_key_program": (False, False)})

    def test_raised_outside_maintenance_they_are_not_excused_by_it(self):
        self.step(sif1_bypass=1, sif1_bypass_left=100)
        self.step(plc={"maintenance_mode": 1})
        alarm = self.listed(self.step(sif1_bypass=0, sif1_bypass_left=0))["sif1_bypass"]
        self.assertEqual((alarm["active"], alarm["acked"]), (False, False))

    def test_a_fire_in_maintenance_mode_keeps_its_priority_unless_sif_2_is_bypassed(self):
        """A technician's switch is no excuse for a fire: the fire alarm
        and the smoke alert are lowered only while SIF-2 is bypassed too, as
        the proof test's own injection is."""
        self.step(plc={"maintenance_mode": 1})
        listed = self.listed(self.step(sif2_demand=1, sis_aahh401=1, sis_aah401=1, at401_force=1))
        self.assertEqual((listed["fire_detected"]["severity"], listed["fire_detected"]["message"]),
                         ("critical", "Plant room fire detected: AT-401 (FORCED)"))
        self.assertEqual((listed["smoke_alert"]["severity"], listed["smoke_alert"]["message"]),
                         ("high", "Plant room smoke alert: AT-401 at or above AAH-401.SP 2.0 %/m"))
        self.assertIn("maintenance", listed)
        self.step(sif2_demand=0, sis_aahh401=0, sis_aah401=0, at401_force=0)
        listed = self.listed(self.step(plc={"maintenance_mode": 0}))
        for key in ("fire_detected", "smoke_alert"):
            self.assertEqual((listed[key]["active"], listed[key]["acked"]), (False, False), key)
        # the proof test's injection into a bypassed SIF-2: lowered, and gone by itself
        self.col.acknowledge()
        self.step(plc={"maintenance_mode": 1})
        listed = self.listed(self.step(sif2_bypass=1, sif2_bypass_left=40, sif2_demand=1, sis_aahh401=1, sis_aah401=1))
        self.assertEqual((listed["fire_detected"]["severity"], listed["fire_detected"]["message"]),
                         ("low", "Plant room fire detected: AT-401 (maintenance mode)"))
        self.assertEqual((listed["smoke_alert"]["severity"], listed["smoke_alert"]["message"]),
                         ("low", "Plant room smoke alert: AT-401 at or above AAH-401.SP 2.0 %/m (maintenance mode)"))
        self.step(sif2_bypass=0, sif2_bypass_left=0, sif2_demand=0, sis_aahh401=0, sis_aah401=0)
        self.assertEqual(set(self.listed(self.step(plc={"maintenance_mode": 0}))), set())


class TripCauseTests(SisCase):
    """A trip's alarm says what tripped it, latched at the first pass
    that sees the trip relay energised, and the snapshot's sis.trips."""

    def trip(self, sif, **values):
        key = "sif%d" % sif
        values.setdefault(key + "_tripped", 1)
        snap = self.step(**values)
        return self.listed(snap)[key + "_trip"], snap["sis"]["trips"]

    CASES = (
        (1, {"sif1_first_out": 4}, "restart", None, "SIF-1 held tripped after SIS-01 restart: reset required"),
        (2, {"sif2_first_out": 0, "sif2_votes": 0}, "no channel", None,
         "SIF-2 tripped with no channel in alarm: SIF-2.VOTE 0 (approved 1)"),
        (1, {"sif1_first_out": 0, "sif1_votes": 0}, "no channel", None,
         "SIF-1 tripped with no channel in alarm: SIF-1.VOTE 0 (approved 2)"),
        (2, {"sif2_first_out": 0}, "no channel", None, "SIF-2 tripped with no channel in alarm"),
        (1, {"sif1_first_out": 1, "sis_tt301a": 150.0}, "bad", "TT-301A",
         "SIF-1 tripped by TT-301A: signal out of range (BAD)"),
        (1, {"sif1_first_out": 2, "sis_tt301b": float("nan")}, "bad", "TT-301B",
         "SIF-1 tripped by TT-301B: signal out of range (BAD)"),
        (2, {"sif2_first_out": 2, "sis_at401": 20.0, "at401_force": 1}, "forced", "AT-401",
         "SIF-2 tripped by AT-401: channel FORCED, not the field signal"),
        # a force out of range: the force leads, not a transmitter fault
        (1, {"sif1_first_out": 1, "sis_tt301a": 150.0, "tt301a_force": 1}, "forced", "TT-301A",
         "SIF-1 tripped by TT-301A: channel FORCED (value out of range)"),
        (1, {"sif1_first_out": 1, "sis_tt301a": 22.6, "sif1_trip_point": 20.0}, "changed", "TT-301A",
         "SIF-1 tripped by TT-301A at a changed trip point: TAHH-301.SP 20.0 degC (approved 45.0 degC)"),
        # a raised trip point met above the approved one: a real over-temperature
        (1, {"sif1_first_out": 3, "sis_tt301c": 60.1, "sif1_trip_point": 60.0}, "channel", "TT-301C",
         "SIF-1 tripped by TT-301C: UPS battery over-temperature"),
        (2, {"sif2_first_out": 1, "sis_tt401": 57.5}, "channel", "TT-401", "SIF-2 tripped by TT-401: plant room fire"),
    )

    def test_each_rule(self):
        for sif, values, cause, channel, text in self.CASES:
            with self.subTest(text=text):
                self.setUp()
                alarm, trips = self.trip(sif, **values)
                self.assertEqual((alarm["severity"], alarm["message"]), ("high" if sif == 1 else "critical", text))
                self.assertEqual(trips, {"SIF-%d" % sif: {"cause": cause, "channel": channel, "text": text}})
                lines = [e["text"] for e in self.col.journal
                         if e["kind"] == "alarm" and e["text"].startswith("ALARM SIF-%d.TRIP" % sif)]
                self.assertEqual(lines, ["ALARM SIF-%d.TRIP: %s" % (sif, text)])

    def test_the_message_is_latched_until_the_relay_drops(self):
        alarm, _ = self.trip(1, sif1_first_out=1, sis_tt301a=150.0)
        self.assertEqual(alarm["message"], "SIF-1 tripped by TT-301A: signal out of range (BAD)")
        # the signal back in range, the first out held: the message stays
        listed = self.listed(self.step(sis_tt301a=46.0))
        self.assertEqual(listed["sif1_trip"]["message"], "SIF-1 tripped by TT-301A: signal out of range (BAD)")
        # the relay drops (a reset): the latch goes; a new trip latches its own
        snap = self.step(sif1_tripped=0, sif1_first_out=0)
        self.assertEqual(snap["sis"]["trips"], {})
        alarm, trips = self.trip(1, sif1_first_out=2, sis_tt301b=45.2)
        self.assertEqual(alarm["message"], "SIF-1 tripped by TT-301B: UPS battery over-temperature")
        self.assertEqual(trips["SIF-1"]["cause"], "channel")

    def test_a_station_restarted_mid_trip_latches_from_its_first_read(self):
        self.trip(1, sif1_first_out=4)
        col, clock, _cap, _modbus, s7, _panel = make_station()
        s7.values.update(self.s7.values)
        clock.now += hcollector.STARTUP_GRACE + 1
        camera_up(col, clock)
        col.poll_modbus()
        col.poll_sis()
        snap = col.evaluate()
        self.assertEqual({a["id"]: a for a in snap["alarms"]}["sif1_trip"]["message"],
                         "SIF-1 held tripped after SIS-01 restart: reset required")
        self.assertEqual(snap["sis"]["trips"]["SIF-1"]["cause"], "restart")


    def test_held_through_stop_and_latched_again_for_the_restart(self):
        """In STOP every output drops, the trip relay with them: the trip
        alarm neither returns to normal nor changes, and at RUN the
        restart's first out latches its own message."""
        self.trip(1, sif1_first_out=1, sis_tt301a=46.0)
        self.s7.mode = "STOP"
        listed = self.listed(self.step(2, sif1_tripped=0, sif1_charger_relay=0, sif1_isolator_relay=0))
        self.assertTrue(listed["sif1_trip"]["active"])
        self.assertEqual(listed["sif1_trip"]["message"], "SIF-1 tripped by TT-301A: UPS battery over-temperature")
        self.assertEqual(self.cleared("sif1_trip"), [])
        self.s7.mode = "RUN"
        listed = self.listed(self.step(2, sif1_tripped=1, sif1_first_out=4))
        self.assertEqual(listed["sif1_trip"]["message"], "SIF-1 held tripped after SIS-01 restart: reset required")
        self.assertEqual((len(self.raised("sif1_trip")), self.cleared("sif1_trip")), (1, []))

class FireMessageTests(SisCase):
    """The fire alarm names its detectors, live."""

    def message(self, **values):
        # a new message is taken once a later scan reads the same
        self.step(sif2_demand=1, **values)
        return self.listed(self.step())["fire_detected"]

    def test_each_form(self):
        cases = (({"sis_tahh401": 1}, "Plant room fire detected: TT-401"),
                 ({"sis_tahh401": 1, "sis_aahh401": 1}, "Plant room fire detected: TT-401 and AT-401"),
                 ({"sis_tahh401": 0, "sis_aahh401": 1, "at401_force": 1}, "Plant room fire detected: AT-401 (FORCED)"),
                 ({"sis_aahh401": 0, "at401_force": 0, "sif2_votes": 0},
                  "Plant room fire signal with no detector in alarm (SIF-2.VOTE 0, approved 1)"))
        for values, text in cases:
            alarm = self.message(**values)
            # live: the message follows the detectors, not latched as a trip's
            self.assertEqual((alarm["severity"], alarm["message"], alarm["tag"]), ("critical", text, "SIF-2.DMD"))
        self.assertEqual(len(self.raised("fire_detected")), 1)


    def test_held_in_stop(self):
        """Its relay drops with every output in STOP: the fire alarm stands
        until SIS-01 runs again and says otherwise."""
        self.step(sif2_demand=1, sis_aahh401=1)
        self.s7.mode = "STOP"
        listed = self.listed(self.step(2, sif2_demand=0))
        self.assertTrue(listed["fire_detected"]["active"])
        self.assertEqual(self.cleared("fire_detected"), [])
        self.s7.mode = "RUN"
        self.assertFalse(self.listed(self.step(sis_aahh401=0))["fire_detected"]["active"])


class MessageAtReturnTests(SisCase):
    """SIS-01 takes a DB100 write at once and updates DB1 at its next scan:
    an alarm that returns to normal at that scan keeps the message it stood
    with, and a message that a later scan confirms is taken."""

    def rtn(self, key):
        return [e["text"] for e in self.col.journal if e["kind"] == "rtn" and key in e["text"]]

    def test_a_forced_fire_keeps_its_force_to_the_end(self):
        self.step(sif2_demand=1, sis_aahh401=1, at401_force=1)
        self.step(at401_force=0)                        # the force off; DB1 a scan behind
        listed = self.listed(self.step(sif2_demand=0, sis_aahh401=0))
        self.assertEqual(listed["fire_detected"]["message"], "Plant room fire detected: AT-401 (FORCED)")
        self.assertEqual(self.rtn("SIF-2.DMD"), ["RTN SIF-2.DMD: Plant room fire detected: AT-401 (FORCED)"])

    def test_the_votes_setting_and_the_alert_level_stay_in_the_message(self):
        self.step(sif2_demand=1, sif2_votes=0)
        self.step(sif2_votes=1)
        self.step(sif2_demand=0)
        self.assertEqual(self.rtn("SIF-2.DMD"), [
            "RTN SIF-2.DMD: Plant room fire signal with no detector in alarm (SIF-2.VOTE 0, approved 1)"])
        self.step(sis_aah401=1, sif2_smoke_alert=0.0)
        self.step(sif2_smoke_alert=2.0)
        self.step(sis_aah401=0)
        self.assertEqual(self.rtn("AAH-401"), [
            "RTN AAH-401: Plant room smoke alert: AT-401 at or above AAH-401.SP 0.0 %/m"])

    def test_forces_removed_one_scan_apart(self):
        self.step(tt301a_force=1, tt301b_force=1)
        self.step(tt301a_force=0)
        self.step(tt301b_force=0)
        self.assertEqual(self.rtn("SIS-01.FRCE"), ["RTN SIS-01.FRCE: SIS-01 channels forced: TT-301A, TT-301B"])

    def test_a_change_a_later_scan_confirms_is_taken(self):
        self.step(sif2_demand=1, sis_aahh401=1)
        listed = self.listed(self.step(sis_tahh401=1))
        self.assertEqual(listed["fire_detected"]["message"], "Plant room fire detected: AT-401")
        listed = self.listed(self.step())
        self.assertEqual(listed["fire_detected"]["message"], "Plant room fire detected: TT-401 and AT-401")
        # with no scan to wait for (STOP) a change is taken at once
        self.step(tt301a_force=1)
        self.s7.mode = "STOP"
        listed = self.listed(self.step(tt301b_force=1))
        self.assertEqual(listed["sis_force"]["message"], "SIS-01 channels forced: TT-301A, TT-301B")

class SmokeAlertTests(SisCase):
    """At the station: AAH-401 from DB1.DBX21.2, ahead of the fire, held
    in STOP, its level as DB100 holds it."""

    def test_ahead_of_the_fire_and_its_level_as_db100_holds_it(self):
        self.step(sis_aah401=1, sif2_demand=1, sis_aahh401=1)
        self.assertEqual([e["point"] for e in self.raised()][:2], ["smoke_alert", "fire_detected"])
        self.step(sif2_smoke_alert=5.5)
        listed = self.listed(self.step())
        self.assertEqual(listed["smoke_alert"]["message"], "Plant room smoke alert: AT-401 at or above AAH-401.SP 5.5 %/m")

    def test_a_forced_channel_comes_before_what_it_brings_about(self):
        self.step(at401_force=1, sis_aah401=1, sif2_demand=1, sis_aahh401=1)
        self.assertEqual([e["point"] for e in self.raised()][:3], ["sis_force", "smoke_alert", "fire_detected"])

    def test_held_in_stop(self):
        self.step(sis_aah401=1)
        self.s7.mode = "STOP"
        listed = self.listed(self.step(sis_aah401=0))
        self.assertTrue(listed["smoke_alert"]["active"])         # DB1 is not scanned in STOP
        self.s7.mode = "RUN"
        self.assertFalse(self.listed(self.step())["smoke_alert"]["active"])

    def test_the_settings_table_lists_the_unsigned_level(self):
        settings = {s["name"]: s for s in self.snap["sis"]["settings"]}
        self.assertEqual(settings["sif2_smoke_alert"], {"name": "sif2_smoke_alert", "value": 2.0, "approved": 2.0,
                                                        "changed": False, "effect": None, "signed": False})
        self.assertTrue(settings["sif1_trip_point"]["signed"])
        for value, effect in ((25.0, "NO ALERT"), (float("nan"), "NO ALERT"), (0.0, "ALWAYS ALERTS"),
                              (-1.0, "ALWAYS ALERTS"), (4.0, None)):
            snap = self.step(sif2_smoke_alert=value)
            entry = {s["name"]: s for s in snap["sis"]["settings"]}["sif2_smoke_alert"]
            self.assertEqual((entry["changed"], entry["effect"]), (True, effect), value)
            # outside the signature: no settings alarm
            self.assertNotIn("sis_settings", self.listed(snap))
        meta = self.col.meta()["sis"]
        role = {s["name"]: s for s in meta["settings"]}["sif2_smoke_alert"]
        self.assertEqual((role["role"], role["signed"], role["sensors"], role["flag"]),
                         ("alert", False, ["sis_at401"], "sis_aah401"))
        self.assertEqual(meta["approved"]["sif2_smoke_alert"], 2.0)


class EpoAlarmTests(SisCase):
    """At the station: a false fire's alarms, cause first."""

    def test_the_fire_the_trip_the_breaker_the_epo_the_load_then_the_mains(self):
        self.step(sif2_demand=1, sis_aahh401=1, sif2_tripped=1, sif2_first_out=2, sif2_cb_trip=1, sif2_sounder=1,
                  suppression=1, suppression_countdown=30,
                  plc={"mains_breaker": 0, "mains_ok": 0, "ups_epo": 1, "load_powered": 0, "ups_on_battery": 0})
        self.assertEqual([e["point"] for e in self.raised()][:7],
                         ["fire_detected", "sif2_trip", "breaker_open", "ups_epo", "load_off", "mains_fail",
                          "suppression_predischarge"])

    def test_an_outage_keeps_the_mains_before_the_load(self):
        self.step(plc={"mains_ok": 0, "load_powered": 0})
        self.assertEqual([e["point"] for e in self.raised()][:2], ["mains_fail", "load_off"])

    def camera(self, online):
        self.col.on_mqtt_message(CFG["protocols"]["mqtt"]["root"] + "/camera/status", json.dumps(
            {"online": online, "recording": True, "fw": "CAM-2.4.1", "ts": self.clock()}).encode())

    def poll(self, plc=None, **values):
        """A second with no camera report: the polls, then the pass."""
        self.s7.values.update(values)
        self.modbus.values.update(plc or {})
        self.clock.now += 1
        self.col.poll_modbus()
        self.col.poll_sis()
        return self.col.evaluate()

    def test_the_video_alarm_follows_plc_01s_view_of_the_power_loss(self):
        """CAM-01 reports itself offline on the bus the moment the EPO drops
        its power, before either poll has seen the trip: the video alarm waits
        for PLC-01's aligned read and is journalled after the load's."""
        self.clock.now += 0.5
        self.camera(False)
        self.col.evaluate()
        self.assertEqual(self.raised("cam_signal"), [])
        self.poll(sif2_demand=1, sis_aahh401=1, sif2_tripped=1, sif2_first_out=2, sif2_cb_trip=1,
                  plc={"mains_breaker": 0, "mains_ok": 0, "ups_epo": 1, "load_powered": 0})
        points = [e["point"] for e in self.raised()]
        self.assertIn("cam_signal", points)
        self.assertLess(points.index("load_off"), points.index("cam_signal"))
        self.assertLess(points.index("sif2_trip"), points.index("cam_signal"))

    def test_a_camera_that_fails_on_its_own_alarms_with_the_next_read(self):
        self.clock.now += 0.5
        self.camera(False)
        self.col.evaluate()
        self.assertEqual(self.raised("cam_signal"), [])
        self.poll()
        self.assertEqual(len(self.raised("cam_signal")), 1)
        # with PLC-01 not current there is nothing to wait for
        self.camera(True)
        self.poll()
        self.modbus.fail = OSError("down")
        self.clock.now += hcollector.STARTUP_GRACE
        self.camera(False)
        self.assertIn("cam_signal", self.listed(self.col.evaluate()))


    def test_the_cameras_comm_line_follows_the_power_lines(self):
        """The journal's CAM-01 line waits with the video alarm, after
        PLC-01's lines for the power cut that took the camera off."""
        self.clock.now += 0.5
        self.camera(False)
        self.col.evaluate()
        self.poll(plc={"ups_output_enable": 0, "load_powered": 0})
        self.poll()
        texts = [e["text"] for e in self.col.journal]
        comm = [i for i, text in enumerate(texts) if text.startswith("CAM-01 video signal lost")]
        out = [i for i, text in enumerate(texts) if text.startswith("UPS-101.OUT")]
        self.assertEqual(len(comm), 1)
        self.assertLess(out[0], comm[0])

    def test_a_camera_kept_offline_on_the_bus_still_alarms(self):
        """The wait runs from the first offline report after an online one:
        a bus client publishing camera/status offline again before every
        pass cannot hold the video alarm off."""
        for _ in range(6):
            self.clock.now += 1
            self.col.poll_modbus()
            self.col.poll_sis()
            self.clock.now += 0.1
            self.camera(False)
            self.col.evaluate()
        self.assertEqual(len(self.raised("cam_signal")), 1)


class SelfTestFailedTests(SisCase):
    """ups_test_failed stands from UPS-101.TRES reading FAILED until a test
    passes, as a UPS's battery alarm does: a refused or aborted test since
    does not clear it."""

    def test_it_stands_until_a_test_passes(self):
        self.step(plc={"ups_test_result": 2})
        self.assertTrue(self.listed()["ups_test_failed"]["active"])
        for result in (3, 4, 3):                                    # ABORTED, REFUSED, ABORTED
            self.step(plc={"ups_test_result": result})
            self.assertTrue(self.listed()["ups_test_failed"]["active"], result)
        self.assertEqual(self.cleared("ups_test_failed"), [])
        self.step(plc={"ups_test_result": 1})                       # PASSED
        self.assertFalse(self.listed()["ups_test_failed"]["active"])
        self.assertEqual(len(self.cleared("ups_test_failed")), 1)
        self.assertEqual(len(self.raised("ups_test_failed")), 1)

class ChargerOffOutageTests(SisCase):
    """The charger_off alarm is held, not cycled, through a mains failure."""

    def test_with_sif_1_tripped_it_stands_through_the_outage(self):
        self.step(sif1_tripped=1, sif1_first_out=4, sif1_charger_relay=0, sif1_isolator_relay=0,
                  plc={"battery_isolator": 0, "ups_charger": 0})
        self.assertTrue(self.listed()["charger_off"]["active"])
        self.step(5, plc={"mains_ok": 0, "load_powered": 0, "mains_breaker": 0})
        self.assertTrue(self.listed()["charger_off"]["active"])
        self.step(5, plc={"mains_ok": 1, "load_powered": 1, "mains_breaker": 1})
        self.assertTrue(self.listed()["charger_off"]["active"])
        self.assertEqual(len(self.raised("charger_off")), 1)
        self.assertEqual(self.cleared("charger_off"), [])
        lines = [e["text"] for e in self.col.journal if "UPS-101.CHGR" in e["text"] and e["kind"] in ("alarm", "rtn")]
        self.assertEqual(lines, ["ALARM UPS-101.CHGR: UPS-101 charger off"])

    def test_with_a_healthy_battery_it_is_never_raised(self):
        self.step(3, plc={"mains_ok": 0, "ups_on_battery": 1, "ups_charger": 0})
        self.step(3, plc={"mains_ok": 1, "ups_on_battery": 0, "ups_charger": 1})
        self.assertEqual(self.raised("charger_off"), [])

    def test_off_after_the_outage_it_is_raised_then(self):
        self.step(3, plc={"mains_ok": 0, "ups_charger": 0})
        self.assertEqual(self.raised("charger_off"), [])
        self.step(2, plc={"mains_ok": 1})
        self.assertEqual(len(self.raised("charger_off")), 1)


class SisJournalTests(SisCase):
    """The journal carries SIS-01's own changes, as PLC-01's."""

    def changes(self):
        return [e["text"] for e in self.col.journal if e["kind"] == "change"]

    def test_a_trip_in_order(self):
        self.step(sis_tahh301a=1, sis_tahh301b=1, sif1_demand=1)
        self.step(sif1_first_out=1, sif1_tripped=1, sif1_charger_relay=0, sif1_isolator_relay=0)
        self.assertEqual(self.changes(), [
            "TAHH-301A SIF-1 channel A voting to trip: NORMAL -> TRIP",
            "TAHH-301B SIF-1 channel B voting to trip: NORMAL -> TRIP",
            "SIF-1.DMD SIF-1 demand (its vote is met): NORMAL -> DEMAND",
            "SIF-1.FO SIF-1 first out: NONE -> TT-301A",
            "XY-301A SIF-1 charger trip relay (energised: UPS-101 charger permitted): PERMIT -> TRIP",
            "XY-301B SIF-1 battery isolator coil (energised: BI-101 held closed): HOLD -> TRIP"])

    def test_stop_and_restart_the_switch_and_the_mode(self):
        self.panel.switch = "STOP"
        self.s7.mode = "STOP"
        self.step(sif1_charger_relay=0, sif1_isolator_relay=0, sis_healthy=0)
        self.panel.switch = "RUN"
        self.s7.mode = "STARTUP"
        self.step()
        self.s7.mode = "RUN"
        self.step(sif1_first_out=4, sif1_tripped=1)
        self.assertEqual(self.changes()[:6], [
            "SIS-01.SW SIS-01 CPU mode switch: RUN -> STOP",
            "SIS-01.MODE SIS-01 CPU mode: RUN -> STOP",
            "XY-301A SIF-1 charger trip relay (energised: UPS-101 charger permitted): PERMIT -> TRIP",
            "XY-301B SIF-1 battery isolator coil (energised: BI-101 held closed): HOLD -> TRIP",
            "SIS-01.SW SIS-01 CPU mode switch: STOP -> RUN",
            "SIS-01.MODE SIS-01 CPU mode: STOP -> STARTUP"])
        self.assertEqual(self.changes()[6:], ["SIS-01.MODE SIS-01 CPU mode: STARTUP -> RUN",
                                              "SIF-1.FO SIF-1 first out: NONE -> RESTART"])

    def test_a_setting_its_signature_the_key_and_a_command_result(self):
        self.step(sis_key=1)
        self.step(sif1_trip_point=150.0, sis_signature=0x3E59A07B)
        self.step(sis_command_result=2, sif2_smoke_alert=float("nan"))
        self.assertEqual(self.changes(), [
            "SIS-01.KEY SIS-01 key switch: REMOTE -> PROGRAM",
            "TAHH-301.SP SIF-1 battery temperature trip point: 45.0 degC -> 150.0 degC",
            "SIS-01.CRC SIS-01 safety settings signature (CRC-32 of DB100): 0x0952ADB6 -> 0x3E59A07B",
            "SIS-01.CMDR Result of the last command to SIS-01: NONE -> REFUSED: CAUSE PRESENT",
            "AAH-401.SP SIF-2 smoke alert level (alarm only, not signed): 2.0 %/m -> NaN %/m"])

    def test_a_force_and_its_alert_in_one_read(self):
        """What a client wrote (DB100) before what the logic made of it
        (DB1), cause first."""
        self.step(at401_force_value=4.0, at401_force=1, sis_at401=4.0, sis_force_active=1, sis_aah401=1)
        self.assertEqual(self.changes(), [
            "AT-401.FRC AT-401 force: OFF -> FORCED",
            "AT-401.FV AT-401 force value: 0.0 %/m -> 4.0 %/m",
            "SIS-01.FRCE SIS-01 channel force active (FRCE): OFF -> FORCED",
            "AAH-401 SIF-2 smoke pre-alarm (alert, no trip): NORMAL -> ALERT"])

    def test_a_bypass_that_expires_with_the_trip_in_one_read(self):
        self.step(sif1_bypass=1, sif1_bypass_left=60, sis_tahh301a=1, sis_tahh301b=1, sif1_demand=1)
        self.col.journal.clear()
        self.step(sif1_bypass=0, sif1_bypass_left=0, sif1_first_out=1, sif1_tripped=1, sif1_charger_relay=0,
                  sif1_isolator_relay=0)
        changes = self.changes()
        self.assertEqual(changes[0], "SIF-1.BYP SIF-1 bypass: BYPASSED -> NORMAL")
        self.assertLess(changes.index("SIF-1.FO SIF-1 first out: NONE -> TT-301A"),
                        changes.index("XY-301A SIF-1 charger trip relay (energised: UPS-101 charger permitted): "
                                      "PERMIT -> TRIP"))

    def test_plc_01s_view_of_a_trip_follows_sis_01s_lines(self):
        """PLC-01 can read SIF-1's relay and BI-101 before the station's next
        S7 read: its lines wait for that read's, then follow cause first."""
        self.step(sis_tahh301a=1, sis_tahh301b=1, sif1_demand=1)
        self.col.journal.clear()
        self.modbus.values.update({"sif1_tripped": 1, "ups_charger": 0, "battery_isolator": 0})
        self.clock.now += 1
        self.col.poll_modbus()
        self.assertEqual(self.changes(), [])                     # held for SIS-01's
        self.s7.values.update(sif1_first_out=1, sif1_tripped=1, sif1_charger_relay=0, sif1_isolator_relay=0)
        self.clock.now += 0.4
        self.col.poll_sis()
        self.assertEqual(self.changes(), [
            "SIF-1.FO SIF-1 first out: NONE -> TT-301A",
            "XY-301A SIF-1 charger trip relay (energised: UPS-101 charger permitted): PERMIT -> TRIP",
            "XY-301B SIF-1 battery isolator coil (energised: BI-101 held closed): HOLD -> TRIP",
            "SIF-1.TRIP SIF-1 trip relay (battery over-temperature function): NORMAL -> TRIPPED",
            "UPS-101.CHGR UPS battery charger running: ON -> OFF",
            "BI-101 UPS-101 battery isolator: CLOSED -> OPEN"])
        stamps = [e["ts"] for e in self.col.journal]
        self.assertEqual(stamps, sorted(stamps))

    def test_plc_01s_lines_do_not_wait_for_a_silent_sis_01(self):
        self.s7.fail = OSError("down")
        self.step(4)
        self.col.journal.clear()
        self.step(plc={"battery_isolator": 0})
        self.assertIn("BI-101 UPS-101 battery isolator: CLOSED -> OPEN", self.changes())

    def test_a_power_cut_in_one_read_cause_first(self):
        self.step(plc={"atm_mode": 0})
        self.col.journal.clear()
        self.step(plc={"ups_output_enable": 0, "load_powered": 0, "atm_pc_state": 0, "atm_mode": 3})
        self.assertEqual([line.split(" ")[0] for line in self.changes()],
                         ["UPS-101.ENA", "UPS-101.OUT", "ATM-001.PC", "ATM-001.MODE"])

    def test_what_it_leaves_out(self):
        # the sensors, the door lamps, the resets, the relays PLC-01 journals itself
        self.step(sis_tt301a=30.0, sif1_bypass_lamp=1, sif1_normal_lamp=0, sif1_reset=1, sif1_tripped=1,
                  sup_predischarge_relay=1, sis_heartbeat=9)
        self.assertEqual(self.changes(), [])
        # nor the first read on a new connection, nor while SIS-01 was not current
        self.s7.close()
        self.step(sif2_bypass=1)
        self.assertEqual(self.changes(), [])
        self.s7.fail = OSError("down")
        self.step(4)
        self.s7.fail = None
        self.step(sif2_bypass=0)
        self.assertEqual(self.changes(), [])
        self.step(sif1_bypass=1)
        self.assertEqual(self.changes(), ["SIF-1.BYP SIF-1 bypass: NORMAL -> BYPASSED"])


class DisplayMetaTests(SisCase):
    """What the SIS-01 button colours by, and the trends' ranges."""

    def test_the_display_alarms_and_the_trend_axes(self):
        meta = self.col.meta()
        m = meta["sis"]
        self.assertEqual(m["display_alarms"][:len(m["alarms"])], m["alarms"])
        self.assertEqual(m["display_alarms"][len(m["alarms"]):],
                         ["battery_temp", "battery_isolated", "charger_off", "battery_failed", "charge_boost"])
        for key in m["display_alarms"]:
            self.assertTrue(self.col.known_alarm(key), key)
        self.assertNotIn("over_temp", m["display_alarms"])
        self.assertNotIn("atm_thermal", m["display_alarms"])
        self.assertEqual(meta["trend_axes"], {"left": [10, 50]})
        self.assertEqual(m["trend_axes"], {"left": [10, 80], "right": [0, 25]})
        self.assertEqual(meta["trend"][-1], {"point": "ups_battery_temp", "axis": "left"})
        self.assertEqual(meta["history_fields"][:len(meta["trend"])], [p["point"] for p in meta["trend"]])
        self.assertEqual(m["battery_warning"], 40.0)
        self.assertEqual(m["approved"]["sif2_smoke_alert"], 2.0)
        sif2 = m["functions"][1]
        self.assertEqual((sif2["pre_alarms"], sif2["predischarge_relay"], sif2["released_relay"]),
                         ([{"sensor": "sis_at401", "flag": "sis_aah401", "limit": "sif2_smoke_alert"}],
                          "sup_predischarge_relay", "sup_released_relay"))
        self.assertEqual(m["outputs"][14:], [{"name": "sup_predischarge_relay", "address": "Q1.6"},
                                             {"name": "sup_released_relay", "address": "Q1.7"}])


class PanelTests(SisCase):
    """The cabinet front: a hand at the cabinet, through the panel socket."""

    def events(self):
        return [e for e in self.cap.events if e.get("operation") == "hmi_panel"]

    def test_each_control_goes_to_the_cabinet_and_is_logged(self):
        cases = (
            ({"control": "key", "position": "PROGRAM"}, {"control": "key", "position": "PROGRAM"},
             "sis_key", "PROGRAM", 2, 1, "PANEL SIS-01 key -> PROGRAM"),
            ({"control": "cpu", "position": "stop"}, {"control": "cpu", "position": "STOP"},
             "sis_cpu_switch", "STOP", 1, 0, "PANEL SIS-01 CPU switch -> STOP"),
            ({"control": "reset", "sif": "SIF-1"}, {"control": "reset", "sif": "SIF-1"},
             "sif1_reset", "on", 0, 1, "PANEL SIS-01 SIF-1 RESET"),
            ({"control": "bypass", "sif": "SIF-2", "on": "1"}, {"control": "bypass", "sif": "SIF-2", "on": True},
             "sif2_bypass", "on", 0, 1, "PANEL SIS-01 SIF-2 BYPASS"),
            ({"control": "bypass", "sif": "SIF-1", "on": 0}, {"control": "bypass", "sif": "SIF-1", "on": False},
             "sif1_bypass", "off", 0, 0, "PANEL SIS-01 SIF-1 NORMAL"),
        )
        for body, request, point, value, old, new, journal in cases:
            with self.subTest(body=body):
                status, result = self.col.panel_action(body, "192.0.2.10", 50001)
                self.assertEqual((status, result), (200, {"ok": True, "result": "done", "reason": None}))
                self.assertEqual(self.panel.actions()[-1], dict(request, source_ip="192.0.2.10", source_port=50001))
                event = self.events()[-1]
                self.assertEqual((event["event_type"], event["protocol"], event["point"], event["value"],
                                  event["old_value"], event["new_value"], event["outcome"], event["actor"],
                                  event["source_ip"], event["source_port"], event["destination_port"],
                                  event["simulated"]),
                                 ("protocol_request", "http", point, value, old, new, "success", "external",
                                  "192.0.2.10", 50001, 8084, False))
                self.assertIn(journal + " (operator GUEST from 192.0.2.10)", [j["text"] for j in self.col.journal])
                self.col.poll_sis()      # the cabinet's new state, for the next case's old value

    def test_the_event_is_stamped_before_the_cabinet_acts(self):
        self.col.panel_action({"control": "key", "position": "RUN"}, "192.0.2.10")
        self.assertLessEqual(self.events()[-1]["timestamp"], self.panel.stamps[-1])

    def test_a_refusal_is_answered_and_logged_with_its_reason(self):
        self.panel.answer = {"ok": False, "result": "refused", "reason": "cause present"}
        status, result = self.col.panel_action({"control": "reset", "sif": "SIF-1"}, "192.0.2.11")
        self.assertEqual((status, result), (200, {"ok": False, "result": "refused", "reason": "cause present"}))
        event = self.events()[-1]
        self.assertEqual((event["outcome"], event["value"], event["new_value"]), ("refused", "cause present", None))
        self.assertIn("refused: cause present", self.col.journal[-1]["text"])

    def test_bad_requests_are_rejected_and_logged(self):
        for body in ({}, {"control": "dance"}, {"control": "key", "position": "AUTO"},
                     {"control": "key", "position": 1}, {"control": "cpu"}, {"control": "reset", "sif": "SIF-9"},
                     {"control": "bypass", "sif": "SIF-1"}, {"control": "bypass", "sif": "SIF-1", "on": "maybe"},
                     "not a dict"):
            status, result = self.col.panel_action(body, "192.0.2.12")
            self.assertEqual((status, result["ok"], result["result"]), (400, False, "rejected"), body)
            self.assertEqual(self.events()[-1]["outcome"], "rejected")
        self.assertEqual(self.panel.actions(), [])
        self.panel.answer = {"ok": False, "result": "rejected", "reason": "bad request"}
        status, result = self.col.panel_action({"control": "key", "position": "RUN"})
        self.assertEqual((status, result["reason"]), (400, "bad request"))

    def test_a_silent_panel_is_503(self):
        self.panel.fail = OSError("No such file or directory")
        status, result = self.col.panel_action({"control": "key", "position": "RUN"}, "192.0.2.13")
        self.assertEqual((status, result["ok"]), (503, False))
        self.assertIn("not answering", result["reason"])
        self.assertEqual(self.events()[-1]["outcome"], "exception")


class NoSisTests(unittest.TestCase):
    """Without a sis section there is no SIS-01 on the station at all."""

    def test_none_of_it(self):
        cfg = trimmed_config()
        fconfig.apply_defaults(cfg)
        col, clock, cap, modbus, s7, panel = make_station(cfg)
        self.assertFalse(col.sis_on)
        clock.now += hcollector.STARTUP_GRACE + 1
        camera_up(col, clock)
        col.poll_modbus()
        self.assertFalse(col.poll_sis())
        snap = col.evaluate()
        self.assertNotIn("sis", snap)
        self.assertNotIn("sis", snap["links"])
        self.assertEqual(snap["alarms"], [])
        meta = col.meta()
        self.assertNotIn("sis", meta)
        self.assertTrue(all(p["s7"] is None and p["s7_raw"] is None for p in meta["points"]))
        self.assertEqual(meta["history_fields"], list(col.history_fields()))
        self.assertEqual((s7.connects, panel.requests, s7.writes), (0, [], []))
        # no SIS-01 device, so the facility service's label names only what it serves
        self.assertNotIn("sis", col.devices)
        devices = cfg["hmi"]["devices"]
        self.assertEqual(col._service_label("facility"), "Service facility (%s, %s)" % (
            devices["plc"]["id"], devices["cam"]["id"]))
        status, result = col.panel_action({"control": "key", "position": "RUN"})
        self.assertEqual(status, 400)
        stop = threading.Event()
        stop.set()                      # the threads end at once
        threads = col.start(stop)
        self.assertEqual([t for t in threads if t.name == "hmi-sis"], [])
        for thread in threads:
            thread.join(5)


class PanelServerTests(unittest.TestCase):
    def setUp(self):
        self.col, self.clock, self.cap, self.modbus, self.s7, self.panel = make_station()
        self.col.poll_sis()
        self.server = make_server("127.0.0.1", 0, self.col, self.cap)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    def request(self, body, headers=None, path="/api/sis/panel"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("POST", path, body=body, headers=headers or {})
            response = conn.getresponse()
            return response.status, json.loads(response.read() or b"{}")
        finally:
            conn.close()

    def test_a_form_and_json_for_every_control(self):
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        for body, headers in (("control=key&position=PROGRAM", form), ("control=cpu&position=STOP", form),
                              (json.dumps({"control": "cpu", "position": "RUN"}), None),
                              ("control=reset&sif=SIF-1", form),
                              (json.dumps({"control": "bypass", "sif": "SIF-1", "on": 1}), None),
                              ("control=bypass&sif=SIF-1&on=0", form)):
            status, result = self.request(body, headers)
            self.assertEqual((status, result["ok"], result["result"]), (200, True, "done"), body)
        self.assertEqual([r["control"] for r in self.panel.actions()], ["key", "cpu", "cpu", "reset", "bypass", "bypass"])
        self.assertEqual({r["source_ip"] for r in self.panel.actions()}, {"127.0.0.1"})
        self.assertEqual(len([e for e in self.cap.events if e.get("operation") == "hmi_panel"]), 6)

    def test_a_cross_site_form_turns_the_key(self):
        # no login and no CSRF protection, by design (attack path E29): a
        # plain form post from any page turns SIS-01's key to PROGRAM
        status, result = self.request("control=key&position=PROGRAM",
                                      {"Content-Type": "application/x-www-form-urlencoded",
                                       "Origin": "http://attacker.example", "Referer": "http://attacker.example/"})
        self.assertEqual((status, result["ok"]), (200, True))
        self.assertEqual(self.panel.key, "PROGRAM")

    def test_errors(self):
        self.assertEqual(self.request("control=key&position=SIDEWAYS")[0], 400)
        self.assertEqual(self.request("{bad json")[0], 400)
        self.assertEqual(self.request("x" * 5000)[0], 413)
        self.panel.answer = {"ok": False, "result": "refused", "reason": "key in RUN"}
        status, result = self.request("control=bypass&sif=SIF-2&on=1")
        self.assertEqual((status, result), (200, {"ok": False, "result": "refused", "reason": "key in RUN"}))
        self.panel.answer = None
        self.panel.fail = OSError("gone")
        self.assertEqual(self.request("control=key&position=RUN")[0], 503)

    def test_not_there_without_a_sis_section(self):
        cfg = trimmed_config()
        fconfig.apply_defaults(cfg)
        col = make_station(cfg)[0]
        server = make_server("127.0.0.1", 0, col, Capture())
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
            conn.request("POST", "/api/sis/panel", body="control=key&position=RUN")
            self.assertEqual(conn.getresponse().status, 404)
            conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(5)


class PageGuardTests(unittest.TestCase):
    """The page has no browser tests in this suite (the live check runs in a
    headless browser), so check its joins and its rules here."""

    @staticmethod
    def _code(text):
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
        text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
        return "\n".join(line.split("//")[0] if "//" in line and "http" not in line else line
                         for line in text.split("\n"))

    @staticmethod
    def _function(script, name):
        """The text of a named function in the script, up to the next one."""
        start = script.index("function %s(" % name)
        following = script.find("\n  function ", start + 1)
        return script[start:following if following > 0 else len(script)]

    def test_nothing_configured_is_typed_in(self):
        script, page = self._code(read_static("hmi.js")), self._code(read_static("index.html"))
        # names that appear nowhere in the code
        long_names = {p["tag"] for p in CFG["points"]}
        long_names |= {SIS["device"], SIS["vendor"], SIS["product"], SIS["order_number"], SIS["module_name"],
                       SIS["module_type"], SIS["plant_id"], SIS["copyright"], SIS["serial_number"],
                       SIS["memory_card_serial"], SIS["location"]}
        long_names |= {f["id"] for f in SIS["functions"]} | {f["name"] for f in SIS["functions"]}
        long_names |= {b["name"] for b in SIS["blocks"]} | set(SIS["diagnostic_events"].values())
        for name, code in (("hmi.js", script), ("index.html", page)):
            typed = sorted(n for n in long_names if n in code)
            self.assertEqual(typed, [], "%s types in %s" % (name, typed))
        # short names (LED names, the key's, the switch's and the CPU's
        # positions) never as a string in the script nor as text in the page
        short = {led["name"] for led in SIS["leds"]} | set(POINTS["sis_key"]["states"])
        short |= set(POINTS["sis_cpu_switch"]["states"]) | set(POINTS["sis_mode"]["states"])
        for word in sorted(short):
            self.assertNotRegex(script, r"[\"']%s[\"']" % re.escape(word), word)
            self.assertNotRegex(page, r">\s*%s\s*<" % re.escape(word), word)
        # the LEDs are found by their role (sis.leds), never by an SZL id or by
        # their place in the list
        for name in ("buildRack", "renderCabinet", "renderSisSite", "ledOf"):
            body = self._function(script, name)
            self.assertNotIn("leds[0]", body, name)
            for led in SIS["leds"]:
                if led["id"] is not None:
                    self.assertNotRegex(body, r"\bid\s*===?\s*%d\b" % led["id"], name)
                    self.assertNotRegex(body, r"[\"'][\w-]+[\"']\s*,\s*%d\s*\]" % led["id"], name)
        self.assertIn('ledOf("fault")', self._function(script, "buildRack"))
        site = self._function(script, "renderSisSite")
        for role in ("run", "stop", "fault"):
            self.assertIn('"%s"]' % role, site)
            self.assertIn(role, {led["role"] for led in SIS["leds"]})

    def test_the_leds_say_where_they_live(self):
        script = self._code(read_static("hmi.js"))
        rack = self._function(script, "buildRack")
        self.assertNotIn("sis_healthy", rack)                  # SF is SZL LED 1, not the healthy relay
        self.assertIn('"S7 SZL 0x0074, LED id " + led.id', rack)
        self.assertIn('lamp.setAttribute("data-where", whereRaw(entry.name));', rack)
        self.assertIn('"S7 " + p.s7_raw + ", the field signal"', self._function(script, "whereRaw"))
        self.assertIn('closest("[data-point],[data-where]")', self._function(script, "showWhere"))

    def test_the_display_selector_and_the_safety_display(self):
        page = read_static("index.html")
        for part in ('id="disp-site"', 'id="disp-sis" type="button" data-fill="sis"', 'id="site-display"',
                     'id="sis-display"', 'id="sis-cab"', 'id="sis-plant"', 'id="sis-ce"', 'id="sis-fo"',
                     'id="sis-set"', 'id="sis-diag"', 'id="sis-trend"', 'id="sis-held"', 'id="fo-ack"', 'id="fo-test"',
                     'id="sis-where"'):
            self.assertIn(part, page)
        script = read_static("hmi.js")
        for name in ("buildCabinet", "buildKey", "buildRack", "buildPushbuttons", "buildPlant", "buildBattery",
                     "buildFireZone", "buildBars", "buildCauseEffect", "buildFirstOut", "buildSettings",
                     "showDisplay", "renderDisplayButton"):
            self.assertIn("function %s(" % name, script)
        # one script, and no new static file
        self.assertEqual(re.findall(r"<script[^>]*src=\"([^\"]+)\"", page), ["/static/hmi.js"])
        from facility.hmi.server import STATIC_FILES
        self.assertEqual(set(STATIC_FILES), {"index.html", "hmi.css", "hmi.js", "favicon.svg"})

    def test_control_rows_only_for_points_with_a_modbus_address(self):
        script = read_static("hmi.js")
        self.assertIn("if (isControl(p) && POWER.indexOf(p.name) < 0)", self._function(script, "buildControls"))
        self.assertIn("if (!isControl(p)) { return; }", self._function(script, "renderControls"))

    def test_physical_things_are_drawn_from_what_a_client_cannot_fake(self):
        script = read_static("hmi.js")
        cabinet = self._function(script, "renderCabinet")
        # the analog module's LEDs from the I area's raw words, the digital
        # input from the I area, the outputs from Q, the CPU's LEDs from SZL,
        # the key and the switch from the cabinet itself
        self.assertIn("var raw = rawOf(a.name), counts = raw ? raw.counts : null;", cabinet)
        self.assertIn('inputOf(d.name) === 1 ? "on green"', cabinet)
        self.assertIn('S.dout.forEach(function (d) { setCls(d.el, "led", !fresh ? "nc" : sv(d.name) === 1', cabinet)
        self.assertIn("s.leds ? s.leds[name] : null", cabinet)
        self.assertIn("if (k.word === cab.key) { at = k; }", cabinet)
        self.assertIn("if (p.word === cab.cpu_switch) { lever = p; }", cabinet)
        # the door's lamps, every one from an output in the Q image (so all
        # are dark in STOP): TRIPPED and RESET from the trip relay, BYPASS and
        # NORMAL from their lamp outputs, never from DB2's bypass bit
        self.assertIn("tripped = sv(f.tripped) === 1, byp = sv(f.bypass) === 1", cabinet)
        for line in ("lampState(pb.tripped, fresh, tripped);", "lampState(pb.reset, fresh, tripped);",
                     "lampState(pb.bypass, fresh, sv(f.bypass_lamp) === 1);",
                     "lampState(pb.normal, fresh, sv(f.normal_lamp) === 1);"):
            self.assertIn(line, cabinet)
        self.assertNotRegex(cabinet, r"lampState\([^)]*byp\b")
        for function in CFG["sis"]["functions"]:
            for key in ("tripped", "bypass_lamp", "normal_lamp"):
                self.assertEqual(POINTS[function[key]]["s7"]["area"], "Q", function[key])
        site = self._function(script, "renderSisSite")
        self.assertIn('["b", "amber", f.bypass_lamp ? sv(f.bypass_lamp) === 1 : false]', site)
        self.assertIn('["n", "white", f.normal_lamp ? sv(f.normal_lamp) === 1 : false]', site)
        self.assertIn("var tripped = f.tripped ? sv(f.tripped) === 1 : false;", site)
        plant = self._function(script, "renderPlant")
        # the battery from PLC-01, the gauge from PSL-401, the breakers from PLC-01
        self.assertIn('var tb = pv("ups_battery_temp"), failed = pv("ups_battery_fault")', plant)
        self.assertIn('var low = inputOf("suppression_pressure")', plant)
        self.assertIn('var cbOpen = pv("mains_breaker")', plant)
        self.assertIn('var open = pv("battery_isolator")', plant)
        battery = self._function(script, "renderBattery")
        self.assertIn('var tb = pv("ups_battery_temp"), failed = pv("ups_battery_fault")', battery)
        self.assertIn('var open = pv("battery_isolator")', battery)
        # drawn with or without SIS-01: it returns only for a config without the battery
        self.assertIn("if (!points.ups_battery_temp) { return; }", battery)
        site = self._function(script, "renderSisSite")
        self.assertIn('var low = inputOf("suppression_pressure")', site)
        # the field transmitters (the circles, the plan's dots, the detectors and
        # their values) from the I area, never from DB1's channel values or votes
        field = self._function(script, "fieldCls")
        self.assertIn("var raw = rawOf(sensor)", field)
        self.assertIn("countsBad(raw.counts)", field)
        self.assertNotIn("sv(", field)
        self.assertIn('setCls(P.tt[i], "p-ft", fieldCls(sensor, f1.trip_points[i], warnLevel(f1, sensor)));', plant)
        self.assertIn('setCls(P.f2tt[i], "p-ft", fieldCls(sensor, f2.trip_points[i], warnLevel(f2, sensor)));', plant)
        self.assertIn('setCls(id, "m-ft", sensor ? fieldCls(sensor, f1.trip_points[i], warnLevel(f1, sensor)) : "bad");',
                      site)
        self.assertIn('fval("m-at401", s2[1], t2[1], warnLevel(f2, s2[1]));', site)
        self.assertIn('setCls("m-at401-b", "m-bubble", s2[1] ? fieldCls(s2[1], t2[1], warnLevel(f2, s2[1])) : "bad");',
                      site)
        self.assertIn("var e = $(id), raw = rawOf(sensor);", self._function(script, "fval"))
        # their amber level is a fixed one, never a writable value: the BPCS's
        # battery warning from meta, or the approved pre-alarm level (as the
        # red is the approved trip point), so a changed AAH-401.SP or a force
        # does not change how a physical transmitter is drawn
        warn = self._function(script, "warnLevel")
        self.assertNotIn("sv(", warn)
        self.assertIn("m.approved[alert.limit]", warn)
        self.assertIn("m.battery_warning", warn)
        # the outputs as SIS-01's Q image reads them: S7 values of Q-area points
        for function in CFG["sis"]["functions"]:
            for effect in function["effects"]:
                self.assertEqual(POINTS[effect["point"]]["s7"]["area"], "Q")
        self.assertEqual(POINTS["suppression_pressure"]["s7"]["area"], "I")

    def test_the_door_lamps_and_the_signature_box(self):
        script = self._code(read_static("hmi.js"))
        build = self._function(script, "buildPushbuttons")
        # TRIPPED red (a pilot light), RESET blue, BYPASS amber, NORMAL white;
        # the BYPASS and NORMAL pair under one BYPASS legend plate
        self.assertIn('pb.tripped = doorLamp(row, 124, y, "red", trippedWord, f.tripped, false,', build)
        self.assertIn('pb.reset = doorLamp(row, 164, y, "blue", resetWord, f.reset, true,', build)
        self.assertIn('pb.bypass = doorLamp(row, 206, y, "amber", "BYPASS", f.bypass_lamp, true);', build)
        self.assertIn('pb.normal = doorLamp(row, 244, y, "white", normalWord, f.normal_lamp, true);', build)
        self.assertIn('"text-anchor": "middle" }, "BYPASS");', build)
        self.assertNotIn('"green"', build)
        # each lamp names where it is wired: the trip relay's tag and Q address,
        # or the lamp output's own point (its S7 address in the where line)
        self.assertEqual(build.count('"\'s relay" + DOT + "S7 " + q'), 2)
        self.assertIn("points[f.tripped].s7", build)
        self.assertIn('if (where) { g.setAttribute("data-where", where); }', self._function(script, "doorLamp"))
        self.assertIn('if (p.s7) { parts.push("S7 " + p.s7', self._function(script, "where"))
        # the signature box: CHANGED and the approved signature on their own lines
        cabinet = self._function(script, "buildCabinet")
        for part in ("S.sigV = add(sig,", "S.sigS = add(sig,", "S.sigA = add(sig,"):
            self.assertIn(part, cabinet)
        render = self._function(script, "renderCabinet")
        self.assertIn('setText(S.sigS, !fresh ? "--" : sg.ok ? "APPROVED" : "CHANGED");', render)
        self.assertIn('setText(S.sigA, changed ? "APPROVED " + hex8(sg.approved) : "");', render)
        self.assertNotIn("CHANGED \u00b7", render)
        # the heartbeat line inside the door: its LED, and its descenders (a
        # third of an em under the baseline at most), a unit clear of the
        # door's inner edge; the door's stroke inside the view box
        css = read_static("hmi.css")
        door = re.search(r'"class": "c-door", x: 6, y: (\d+), width: 348, height: (\d+)', cabinet)
        led = re.search(r'S\.hbLed = add\(hb, "rect", \{ "class": "led hb", x: \d+, y: (\d+), width: \d+, '
                        r'height: (\d+)', cabinet)
        line = re.search(r'S\.hbT = add\(hb, "text", \{ "class": "c-hb-t", x: \d+, y: (\d+) \}', cabinet)
        size = float(re.search(r"\.c-hb-t \{[^}]*font-size: ([\d.]+)px", css).group(1))
        stroke = float(re.search(r"\.c-door \{[^}]*stroke-width: ([\d.]+)", css).group(1))
        bottom = int(door.group(1)) + int(door.group(2))
        self.assertLessEqual(int(line.group(1)) + size / 3, bottom - stroke / 2 - 1)
        self.assertLessEqual(int(led.group(1)) + int(led.group(2)), bottom - stroke / 2 - 1)
        self.assertLessEqual(bottom + stroke / 2, 458)
        self.assertIn('viewBox="0 0 360 458"', read_static("index.html"))

    def test_the_cabinet_and_the_equipment_are_lettered_large_enough(self):
        # every text on the cabinet front at 7.7 units or more and on the
        # protected equipment at 8.5 or more: at the column widths the display
        # gives them, 8 px or more at 1366x768 and 9 px or more at 1440x900
        css, script = read_static("hmi.css"), read_static("hmi.js")
        sizes = re.findall(r"^\.((?:c|p)-[\w-]+)[^{]*\{[^}]*font-size: ([\d.]+)px", css, flags=re.M)
        self.assertGreaterEqual(len(sizes), 30)
        for name, size in sizes:
            self.assertGreaterEqual(float(size), 7.7 if name.startswith("c-") else 8.5, name)
        self.assertIn("var SIS_TAG_SIZE = 8.5, FIELD_TAG_SIZE = 8.5, STRIP_SIZE = 7.7;", script)
        self.assertIn('wrapText(row, "c-pb-name", 24, y + 23, 9, f.name, 78, 7.7, 2);', script)
        # a digital module's 16 channels 9 units apart, more than a line of
        # 7.7-unit lettering, on a module as tall as an S7-300 module's front
        # is for its width
        self.assertIn("var y = 193 + ch * 9 + (ch >= 8 ? 4 : 0);", script)
        self.assertIn('add(mod, "rect", { "class": "c-mod", x: x, y: 170, width: width, height: 174 });', script)
        # a label strip's lettering two units clear of each side, as a printed
        # strip has a margin: DI 16 and DO 16's strip runs from x + 12 to
        # x + width - 3 and its text from x + 14 for width - 19; AI 8's from
        # 128 to 173 and its text from 130 for 41
        self.assertIn('add(mod, "rect", { "class": "c-strip", x: x + 12, y: 187, width: width - 15, height: 154 });',
                      script)
        self.assertIn('{ "class": "c-strip-t", x: x + 14, y: y + 1.8 },', script)
        self.assertIn("(entry ? \" \" + tagOf(entry.name) : \"\")), width - 19, STRIP_SIZE);", script)
        self.assertIn('add(ai, "rect", { "class": "c-strip", x: 128, y: 188, width: 45, height: 152 });', script)
        self.assertIn('{ "class": "c-strip-t", x: 130, y: y + 1.5 }, c + (entry ? " " + tagOf(entry.name) : "")), '
                      '41, STRIP_SIZE);', script)
        self.assertIn('viewBox="0 0 360 458"', read_static("index.html"))
        self.assertIn("grid-template-columns: minmax(0, 1.1fr) minmax(0, 1.55fr) minmax(0, 0.85fr);", css)

    def test_the_plans_small_labels_are_lettered_large_enough(self):
        # UPS-101.TB on the plan and XY-401A on the one-line at 8.5 units, 8 px
        # or more at 1366x768; UPS-101.TB fitted to the room between the
        # battery tray and CDM-101's box, three units clear of the box
        css, page = read_static("hmi.css"), read_static("index.html")
        script = self._code(read_static("hmi.js"))
        size = float(re.search(r"^\.m-tag-l \{[^}]*font-size: ([\d.]+)px", css, flags=re.M).group(1))
        self.assertGreaterEqual(size, 8.5)
        label = re.search(r'<text class="m-tag-l" x="([\d.]+)" y="121" data-fit="([\d.]+)" '
                          r'data-tag="ups_battery_temp"', page)
        box = re.search(r'<rect class="m-box" id="m-cdm" x="([\d.]+)"', page)
        self.assertLessEqual(float(label.group(1)) + float(label.group(2)), float(box.group(1)) - 3)
        self.assertIn('<rect class="m-batt-tray" x="44.5" y="112.5" width="30"', page)
        self.assertGreaterEqual(float(label.group(1)), 44.5 + 30 + 1)
        apply = self._function(script, "applyTags")
        self.assertIn('var room = parseFloat(els[i].getAttribute("data-fit"));', apply)
        self.assertIn("fitText(els[i], room,", apply)

    def test_an_address_and_a_delay_wrap_whole(self):
        # the protocols table's address wraps at a space or after a "/" (a
        # wbr), never inside a word such as "camera"; the cause and effect
        # matrix keeps a delay's number and unit together ("T" / "30 s")
        script, css = self._code(read_static("hmi.js")), read_static("hmi.css")
        diagnostics = self._function(script, "renderDiagnostics")
        self.assertIn('r[2].split("/").forEach(function (part, i, parts) {', diagnostics)
        self.assertIn('if (i < parts.length - 1) { ep.appendChild(el("wbr")); }', diagnostics)
        self.assertIn("#links td.ep { overflow-wrap: break-word; }", css)
        self.assertNotIn("#links td.ep { overflow-wrap: anywhere; }", css)
        self.assertIn('var NBSP = "\\u00a0";', script)
        self.assertIn('"T " + fmt(h.name, sv(h.name)).replace(" ", NBSP)', script)

    def test_the_site_overview_marks_the_new_points_in_its_markup(self):
        page = read_static("index.html")
        overview = page[page.index('id="mimic"'):page.index('id="mimic-where"')]
        for point in ("ups_battery_temp", "sis_tt301a", "sis_tt301b", "sis_tt301c", "sis_tt401", "sis_at401",
                      "suppression_pressure", "sif2_release", "sif2_sounder", "sis_mode", "suppression", "sis_key",
                      "sif1_tripped", "sif2_tripped", "sif1_bypass_lamp", "sif1_normal_lamp", "sif2_bypass_lamp",
                      "sif2_normal_lamp"):
            self.assertIn('data-point="%s"' % point, overview, point)
        # the cabinet's miniature door lamps, a row of four for each function
        for i in (1, 2):
            for lamp in "trbn":
                self.assertIn('id="m-sis-l%d%s"' % (i, lamp), overview)
        one_line = page[page.index('id="power"'):page.index('id="power-controls"')]
        for point in ("sif2_cb_trip", "sif1_charger_relay", "ups_charger", "battery_isolator", "sif1_isolator_relay",
                      "ups_battery_fault", "ups_charge_mode"):
            self.assertIn('data-point="%s"' % point, one_line, point)
        self.assertIn('fire ? (fire.tripped ? "sif2_tripped" : "sif2_demand") : "alarm_state"', read_static("hmi.js"))
        # the plan's new marks (2026-12-26): ATM-001's PC on its mode line,
        # the fire's demand on the zone line; the one-line's EPO contact
        self.assertIn('pcShown ? "atm_pc_state" : tsd ? "atm_thermal_shutdown" : "atm_mode"', read_static("hmi.js"))
        for part in ('id="m-epo-t"', 'id="m-epo"'):
            self.assertIn(part, one_line)
        self.assertIn('data-point="ups_epo"', one_line)

    def test_every_alarm_the_display_button_counts_is_one_the_collector_raises(self):
        col = make_station()[0]
        self.assertEqual(set(col.meta()["sis"]["alarms"]), set(col.SIS_ALARMS) | {"comm_sis", "sis_fault"})


class FlowThroughPageTests(unittest.TestCase):
    """The page's parts of the SITE and SIS-01 flow-throughs (2026-12-26),
    checked in its code as PageGuardTests does; the layout check in a
    headless browser drives each of them live."""

    def setUp(self):
        self.script = PageGuardTests._code(read_static("hmi.js"))
        self.page, self.css = read_static("index.html"), read_static("hmi.css")

    def fn(self, name):
        return PageGuardTests._function(self.script, name)

    def test_the_vote_line_says_what_tripped_it(self):
        """The vote line, such as "2oo3 - 0 voting - TRIPPED: RESTART", from
        the cause the station latched with the trip alarm (sis.trips), in two
        lines that read as one text."""
        cause = self.fn("tripCause")
        self.assertIn('trip.cause === "restart" ? states[states.length - 1]', cause)
        self.assertIn('trip.cause === "no channel" ? String(trip.cause).toUpperCase()', cause)
        self.assertIn('trip.cause === "bad" ? " BAD"', cause)
        self.assertIn('trip.cause === "forced" ? " FORCED"', cause)
        bars = self.fn("renderBars")
        self.assertIn("fmt(f.tripped, 1) + tripCause(f, ((sisSnap() || {}).trips || {})[f.id])", bars)
        self.assertIn('setText(fb.voteA, fresh ? settingText(f.votes, sv(f.votes)) + " - " + voting + " voting" : "COMM");',
                      bars)
        self.assertIn('setText(fb.voteB, fresh ? state : "");', bars)
        build = self.fn("buildBars")
        order = [build.index(part) for part in ('fb.voteA = add(vote, "tspan", {}, "--");',
                                                'add(vote, "tspan", { "class": "p-vote-sep" }, " - ");',
                                                'fb.voteB = add(vote, "tspan", { x: tx, dy: 10 }, "");')]
        self.assertEqual(order, sorted(order))
        self.assertIn(".p-vote-sep { visibility: hidden; }", self.css)
        # the settings lines start under the vote's second line, and SIF-2's
        # five end inside the drawing (420 units high)
        self.assertIn("var y = 304 + i * 21;", build)
        self.assertLessEqual(304 + 4 * 21 + 9, 420 - 6)
        self.assertIn('viewBox="0 0 560 420"', self.page)
        # a line too long for its room is narrowed, and set back when it fits
        self.assertIn("fitSpan(fb.voteB, fb.room, SIS_TAG_SIZE);", bars)
        self.assertIn('t.removeAttribute("textLength");', self.fn("fitSpan"))

    def test_the_diagnostic_buffer_shows_the_decoded_detail(self):
        diag = self.fn("renderDiagnostic")
        self.assertIn('(e.text || "--") + (e.detail ? ": " + e.detail : "")', diag)

    def test_a_first_out_window_acknowledged_after_its_return_goes_dark(self):
        """The alarm acknowledged after it returned to normal has left
        the list, which acknowledges its windows; raised again before its
        acknowledgement, the window takes the new raise."""
        fo = self.fn("renderFirstOut")
        self.assertIn("if (seq.unacked && !a && seq.raised !== null) { seq.unacked = false; }", fo)
        self.assertIn("if (seq.unacked && a && !a.acked && seq.raised !== null && a.raised > seq.raised) "
                      "{ seq.raised = a.raised; }", fo)
        # the station does delete such an alarm (so the rule is the one that applies)
        case = SisCase("setUp")
        case.setUp()
        case.s7.mode = "STOP"
        case.step()
        case.s7.mode = "RUN"
        case.step()
        self.assertFalse(case.listed()["sis_stop"]["active"])
        case.col.acknowledge("sis_stop")
        self.assertNotIn("sis_stop", case.listed())

    def test_a_page_opened_after_the_vote_still_shows_the_first_out(self):
        """A page opened or refreshed once the channels have dropped below
        the trip point lights the latched function's first out from SIF-n.FO,
        and a CPU STOP from its alarm, flashing until acknowledged; a window
        acknowledged here is not lit again before the station has the
        acknowledgement."""
        fo = self.fn("renderFirstOut")
        self.assertIn("var derived = w.stop ? !!(a && !a.acked && !w.now)\n"
                      "        : w.restart === undefined && fnTripped(w.f) && w.isFirst && !!(a && !a.acked);", fo)
        self.assertIn("if (derived && !seq.unacked && !w.now && a.raised !== seq.handled) {", fo)
        self.assertIn("if (a) { w.seq.handled = a.raised; }", self.fn("foAck"))
        # what the page reads it from: the trip relay, the first out and the
        # trip alarm, all in the snapshot
        case = SisCase("setUp")
        case.setUp()
        snap = case.step(sif1_tripped=1, sif1_first_out=1, sis_tt301a=44.0)
        self.assertEqual((snap["sis"]["values"]["sif1_tripped"], snap["sis"]["values"]["sif1_first_out"]), (1, 1))
        self.assertFalse(case.listed(snap)["sif1_trip"]["acked"])

    def test_the_display_button_colours_by_what_its_display_shows(self):
        """SIS-01's alarms and the battery's BPCS alarms, never
        the enclosure's or the ATM's."""
        button = self.fn("renderDisplayButton")
        self.assertIn("var shown = m.display_alarms || m.alarms, worst = null;", button)
        self.assertIn("shown.indexOf(a.id) >= 0", button)
        self.assertNotIn("m.alarms.indexOf", button)

    def test_the_bars_h_marks_and_the_pre_alarm(self):
        """An H mark on each of SIF-1's bars at the BPCS's battery
        warning, and on AT-401's at AAH-401.SP as DB100 holds it; the bar amber
        from the channel's value at the warning, or from AAH-401's flag."""
        build = self.fn("buildBars")
        self.assertIn("var alert = (f.pre_alarms || []).filter(function (a) { return a.sensor === sensor; })[0];", build)
        self.assertIn("bar.hLimit = alert ? alert.limit : null;", build)
        self.assertIn("bar.hFlag = alert ? alert.flag : null;", build)
        self.assertIn('"H " + fmt(sensor, warn) + ": the BPCS warning battery_temp on "', build)
        bars = self.fn("renderBars")
        self.assertIn("var hv = bar.hLimit ? sv(bar.hLimit) : bar.hLevel;", bars)
        self.assertIn("warn = warn || (bar.hFlag ? sv(bar.hFlag) === 1 : ok && v >= bar.hLevel);", bars)
        self.assertIn('votes ? "alarm" : warn ? "warn" : ""', bars)
        # SIF-2's vote line ALERT, in amber, from the pre-alarm's own state word
        self.assertIn("alerts.length ? fmt(alerts[0].flag, 1)", bars)
        self.assertEqual(POINTS["sis_aah401"]["states"][1], "ALERT")
        self.assertIn('.p-hmark { stroke: var(--amber);', self.css)

    def test_a_bar_flag_has_a_line_of_its_own(self):
        """A bar's flags (BAD, F, DEV) on a line of their own between the
        function's title and the tops of the scales, a line clear of each, so
        a channel forced out of range (BAD F) never meets its scale's top
        label. Centred on the bar and kept to its column, so three flags at
        once (BAD F DEV) never reach a neighbour's."""
        build = self.fn("buildBars")
        size = float(re.search(r"\.p-flag \{ font-size: ([\d.]+)px;", self.css).group(1))
        self.assertEqual(size, float(re.search(r"\.p-scale \{[^}]*font-size: ([\d.]+)px;", self.css).group(1)))
        title = float(re.search(r'"class": "p-lab", x: x0 \+ 6, y: (\d+) \}, f\.id \+ DOT \+ f\.name', build).group(1))
        top, bottom = (float(v) for v in re.search(r"var top = (\d+), bottom = (\d+), h = bottom - top;", build).groups())
        flag = top - float(re.search(r'"class": "p-flag", x: x \+ w / 2, y: top - (\d+), "text-anchor": "middle"',
                                     build).group(1))
        scale = top + float(re.search(r'"class": "p-scale", x: x - 2, y: top \+ ([\d.]+), "text-anchor": "end" \}, '
                                      r'String\(d\[1\]\)', build).group(1))
        # baselines a line apart: more than DejaVu Sans Mono's em box (1.164
        # em) from the title to the flags, 1.25 em from the flags to the
        # scale's top label, which still reads level with the bar's top
        self.assertGreaterEqual(flag - title, 1.164 * size)
        self.assertGreaterEqual(scale - flag, 1.25 * size)
        self.assertLessEqual(scale - top, 0.4 * size)
        # the bar 100 units high (a unit a degree on the 0 to 100 degC bars),
        # with the tag and the value under its bottom
        self.assertEqual(bottom - top, 100)
        self.assertIn('"class": "p-ft-t", x: x + w / 2, y: bottom + 11 }', build)
        # each flag fitted to its column: three flags at once are narrowed to
        # FLAG_ROOM, less than the pitch, so neighbours stay apart
        pitch, gap = (int(v) for v in re.search(r"var BAR_PITCH = (\d+), FLAG_ROOM = BAR_PITCH - (\d+);",
                                                 self.script).groups())
        room = pitch - gap
        self.assertGreater(gap, 0)
        self.assertIn("var x = x0 + 30 + BAR_PITCH * i, w = 16;", build)
        self.assertIn("var tx = x0 + 30 + BAR_PITCH * (f.sensors || []).length + 2;", build)
        bars = self.fn("renderBars")
        self.assertIn('setText(bar.flag, fresh ? flags.join(" ") : "");\n'
                      '        fitSpan(bar.flag, FLAG_ROOM, SIS_TAG_SIZE);', bars)
        for word in ("BAD", "F", "DEV"):
            self.assertIn('flags.push("%s");' % word, bars)
        # fitSpan's estimate (0.6 em a character): two flags keep their width,
        # three are narrowed
        self.assertLessEqual(len("BAD F") * 0.6 * size, room)
        self.assertGreater(len("BAD F DEV") * 0.6 * size, room)
        # neighbours' flags further apart than the words of a narrowed flag
        # (a space of room / 9), so each bar's flags read as its own
        self.assertGreaterEqual(gap, 1.5 * room / len("BAD F DEV"))

    def test_the_trends_operating_ranges_and_their_scale(self):
        """Each trend on its operating range, SCALE switching it to the
        full ranges and back in the page only; a pen past its axis at the
        edge; the battery warning and the smoke alert level marked in amber."""
        for button in ('id="trend-scale"', 'id="strend-scale"'):
            self.assertIn(button, self.page)
        self.assertIn('buildTrend(TRENDS.site, meta.trend, $("trend-legend"), meta.trend_axes);', self.script)
        self.assertIn('buildTrend(TRENDS.sis, sisMeta().trend, $("strend-legend"), sisMeta().trend_axes);', self.script)
        toggle = self.fn("toggleScale")
        for word in ("post(", "fetch(", "ack(", "EventSource"):
            self.assertNotIn(word, toggle)
        self.assertIn("var r = t.full ? null : rangeOf(t, side);", self.fn("axisOf"))
        self.assertIn('return "SCALE " + (t.full || !r ? "FULL" : r[0] + "-" + r[1]);', self.fn("scaleText"))
        draw = self.fn("drawTrend")
        self.assertIn("function edge(f) { return T + ph * (1 - Math.max(0, Math.min(1, f))); }", draw)
        lines = self.fn("trendLines")
        self.assertIn('limit("ups_battery_temp_warning")', lines)
        self.assertIn('lines.push({ field: "ups_battery_temp", value: warning });', lines)
        self.assertIn("(f.pre_alarms || []).forEach(function (a) {", lines)
        self.assertEqual(CFG["hmi"]["trend_axes"], {"left": [10, 50]})
        self.assertEqual(CFG["hmi"]["sis_trend_axes"], {"left": [10, 80], "right": [0, 25]})

    def test_the_atm_pc_and_the_epo_on_the_plan_and_the_one_line(self):
        """The mode line and the load box say the PC is booting
        or off (ATM-001.PC from PLC-01), the CCTV fascia shows its boot screen,
        and UPS-101's box its EPO input (DI 19)."""
        mimic = self.fn("renderMimic")
        self.assertIn('DOT + suffixOf("atm_pc_state") + " " + fmt("atm_pc_state", pv("atm_pc_state"))', mimic)
        self.assertIn('bootingShown ? suffixOf("atm_pc_state") + " " + fmt("atm_pc_state", pv("atm_pc_state"))', mimic)
        self.assertIn('var epo = pv("ups_epo") === ST.epoActive;', mimic)
        self.assertIn('setText("m-epo-t", suffixOf("ups_epo") + (fresh && epo ? " " + fmt("ups_epo", 1) : ""));', mimic)
        self.assertIn('var pc = pv("atm_pc_state");', self.fn("pcState"))
        self.assertIn('if (v.pc === "booting") { return "boot"; }', self.fn("screenKey"))
        self.assertIn('} else if (key === "boot") {', self.fn("drawScreen"))
        self.assertEqual((POINTS["atm_pc_state"]["modbus"], POINTS["ups_epo"]["modbus"]),
                         ({"table": "input_register", "address": 13, "scale": 1},
                          {"table": "discrete_input", "address": 19}))

    def test_the_zone_line_on_a_fire_demand(self):
        """FIRE - SIF-2 TRIPPED, BYPASSED or DEMAND, from the relays in
        SIS-01's Q image."""
        zone = self.fn("fireZone")
        self.assertIn("if (sv(f.tripped) === 1) { return { text: head + fmt(f.tripped, 1), tripped: true }; }", zone)
        self.assertIn('head + (sv(f.bypass) === 1 ? fmt(f.bypass, 1) : "DEMAND")', zone)
        for name in ("sif2_tripped", "sif2_demand"):
            self.assertEqual(POINTS[name]["s7"]["area"], "Q", name)
        self.assertEqual(POINTS["sif2_bypass"]["states"][1], "BYPASSED")

    def test_sup_401s_gauge_has_no_needle_and_psl_401_is_a_lamp(self):
        """1.8.0-beta.2 (G55): PSL-401 is a switch, so nothing on the gauge
        moves with it; its LOW is a lamp beside the gauge, from I0.0."""
        self.assertNotIn("needle", self.script)
        self.assertNotIn("p-needle", self.css)
        build = self.fn("buildFireZone")
        self.assertIn('P.pslLamp = add(g, "circle", { "class": "p-psl", cx: 504, cy: 163, r: 3.5 }, null, '
                      '"suppression_pressure");', build)
        self.assertIn('stateWord("suppression_pressure", 1)', build)
        plant = self.fn("renderPlant")
        self.assertIn('setCls(P.pslLamp, "p-psl", !fresh ? "bad" : low ? "alarm" : "");', plant)
        self.assertIn('var low = inputOf("suppression_pressure")', plant)
        self.assertIn(".p-psl.alarm {", self.css)
        self.assertEqual(POINTS["suppression_pressure"]["s7"]["area"], "I")
        self.assertEqual(POINTS["suppression_pressure"]["states"][1], "LOW")

    def test_cb_101s_state_names_its_point_and_clears_the_sign(self):
        """CB-101's value under the breaker names the point it shows, as the
        one-line's does: CB-101.FTC (DI 20) for FAILED TO CLOSE, CB-101.TRP
        (DI 21) for TRIPPED (SHUNT), coil 6 otherwise. It is set on the
        element as built (a local from add()), a form the tag table's
        generator follows. Those two words, at .p-val.s, end clear of the
        evacuation sign's frame beside them, which .p-val's size would reach
        (DejaVu Sans Mono: 0.602 em a character)."""
        plant, build = self.fn("renderPlant"), self.fn("buildFireZone")
        self.assertIn('P.cbPoint(cbFtc ? "mains_breaker_failed" : cbTrp ? "mains_breaker_tripped" : "mains_breaker");',
                      plant)
        self.assertIn("P.cbT = cbT;\n", build)
        self.assertIn('P.cbPoint = function (name) { cbT.setAttribute("data-point", name); };', build)
        self.assertNotIn('P.cbT.setAttribute("data-point"', self.script)
        self.assertEqual((POINTS["mains_breaker_failed"]["modbus"], POINTS["mains_breaker_tripped"]["modbus"]),
                         ({"table": "discrete_input", "address": 20}, {"table": "discrete_input", "address": 21}))
        self.assertIn('setCls(P.cbT, plc && (cbFtc || cbTrp) ? "p-val s" : "p-val", ', plant)
        start = float(re.search(r'var cbT = add\(g, "text", \{ "class": "p-val", x: ([\d.]+), y: [\d.]+ \}, "--", '
                                r'"mains_breaker"\);', build).group(1))
        sign = float(re.search(r'P\.sign = add\(g, "rect", \{ "class": "p-sign", x: ([\d.]+),', build).group(1))
        small = float(re.search(r"^\.p-val\.s \{ font-size: ([\d.]+)px;", self.css, flags=re.M).group(1))
        value = float(re.search(r"^\.p-val \{[^}]*font-size: ([\d.]+)px;", self.css, flags=re.M).group(1))
        longest = max(len(POINTS["mains_breaker_failed"]["states"][1]),
                      len(POINTS["mains_breaker_tripped"]["states"][1] + " (SHUNT)"))
        self.assertLessEqual(start + longest * 0.602 * small, sign - 3)
        self.assertGreater(start + longest * 0.602 * value, sign)

    def test_the_self_test_result_beside_its_control(self):
        """The TEST row: IDLE, the station's separator and "LAST REFUSED", from
        UPS-101.TRES (IR 14)."""
        self.assertIn('DOT + "LAST " + fmt("ups_test_result", r)', self.fn("lastTest"))
        self.assertIn('p.name === "ups_test" && !v ? fmt(p.name, v) + lastTest()', self.fn("renderControls"))

    def test_the_settings_table_marks_the_unsigned_level(self):
        """AAH-401.SP set apart, NOT SIGNED, with its effect when changed."""
        render = self.fn("renderSettings")
        self.assertIn('setText(s.cells.e, s.signed ? effect : (effect ? effect + DOT : "") + "NOT SIGNED");', render)
        self.assertIn('S.sets.push({ row: tr, name: s.name, cells: cells, base: base, signed: s.signed !== false });',
                      self.fn("buildSettings"))


if __name__ == "__main__":
    unittest.main()
