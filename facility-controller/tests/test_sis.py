# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SIS-01: the config's s7 blocks and sis section, the battery and smoke
physics, the safety logic, the key, the cabinet, restarts, attribution, the
observer's operations, and the technician's repairs and proof test."""

import copy
import math
import os
import random
import struct
import threading
import unittest
import zlib

from facility import config as fconfig
from facility import sis as sismod
from facility.baseline import ServiceVisit
from facility.s7 import S7Map
from facility.observer import PlantObserver
from facility.plant import Plant, PlantError

REPO_CONFIG = os.path.join(os.path.dirname(__file__), "..", "..", "config", "facility.yaml")
CFG = fconfig.load(REPO_CONFIG)
POINTS = {p["name"]: p for p in CFG["points"]}
ATTACKER = "192.0.2.66"
BROWSER = "198.51.100.20"
WALL = 1.8e9
NAN, INF = float("nan"), float("inf")


class Zero(random.Random):
    """The noise off: every gauss is its mean."""

    def gauss(self, mu=0.0, sigma=1.0):
        return mu


class Cap:
    def __init__(self):
        self.events = []

    def emit(self, event_type, **fields):
        event = dict(fields, event_type=event_type)
        self.events.append(event)
        return event


def load_without_sis():
    """The shipped config with SIS-01 taken out: no sis section and no s7
    blocks (the points stay, as a trimmed config may keep them)."""
    cfg = copy.deepcopy(CFG)
    del cfg["sis"]
    for p in cfg["points"]:
        p.pop("s7", None)
    return cfg


class Rig:
    """A plant on the shipped config with SIS-01, its clock in our hands."""

    def __init__(self, physics=None, sis=True, cfg=None, noise=False, timing=None, points=None):
        cfg = cfg or CFG
        self.cfg = cfg
        self.t = 0
        self.now = 1000.0
        self.plant = Plant(points or cfg["points"], dict(cfg["timing"], **(timing or {})),
                           dict(cfg["physics"], **(physics or {})),
                           rng=random.Random(7) if noise else Zero(), clock=lambda: self.now,
                           sis=cfg.get("sis") if sis else None, wall=lambda: WALL + self.now)
        self.changes = []
        self.plant.add_listener(self.changes.append)
        self.cap = Cap()
        self.plant.add_listener(PlantObserver(self.plant, self.cap, points or cfg["points"]).on_change)

    def step(self):
        self.t += 1
        self.now += 1.0
        self.plant.tick(1.0, self.now)

    def run(self, seconds, until=None):
        """Tick up to seconds; with until, stop at the first tick it holds and
        return the time since the rig started."""
        for _ in range(int(seconds)):
            self.step()
            if until is not None and until():
                return self.t
        return None

    def v(self, name):
        return self.plant.get(name)

    def state(self):
        return self.plant.sis_state()

    def s7(self, ip=ATTACKER, **values):
        return self.plant.sis_write(values, source_ip=ip)

    def panel(self, control, ip=BROWSER, **kw):
        return self.plant.sis_panel(control, source_ip=ip, **kw)

    def key(self, position):
        return self.panel("key", value=position)

    def ids(self):
        return [e["id"] for e in self.state()["diagnostic"]]

    def of(self, name):
        return [c for c in self.changes if c.point == name]

    def events(self, point=None, operation=None):
        return [e for e in self.cap.events if e["event_type"] == "state_change"
                and (point is None or e["point"] == point) and (operation is None or e["operation"] == operation)]

    def heat(self, ip=ATTACKER):
        """E26's two writes over Modbus: BOOST and the fan forced to 1%."""
        self.plant.write("ups_charge_mode", 1, protocol="modbus", source_ip=ip)
        self.plant.write("fan_override", 1, protocol="modbus", source_ip=ip)

    def channels(self):
        return [self.v(n) for n in ("sis_tt301a", "sis_tt301b", "sis_tt301c")]

    def median(self):
        return sorted(self.channels())[1]


def p6_config():
    os.environ["FACILITY_BATTERY_HEAT_CAPACITY"] = "150"
    try:
        return fconfig.load(REPO_CONFIG)
    finally:
        del os.environ["FACILITY_BATTERY_HEAT_CAPACITY"]


# -- config ------------------------------------------------------------------

class ConfigTests(unittest.TestCase):
    def bad(self, edit, msg=None):
        cfg = copy.deepcopy(CFG)
        edit(cfg)
        with self.assertRaises(fconfig.ConfigError, msg=msg):
            fconfig.validate(cfg)

    def test_the_shipped_file_loads_with_sis_01(self):
        # 115, UPS-101.IB, .CHST and .SOH (beta.2), and AS-100.XT, UPS-101.TRSN,
        # CB-101.FTC and CB-101.TRP (beta.2's honest station)
        self.assertEqual(len(CFG["points"]), 122)
        self.assertEqual(len([p for p in CFG["points"] if p.get("mqtt")]), 66)
        self.assertEqual(fconfig.BACNET_TYPES, {"analog-value": (2, 5), "binary-value": (5, 18)})
        self.assertEqual(CFG["hmi"]["devices"]["sis"], {"id": "SIS-01", "service": "facility"})
        self.assertEqual(fconfig.HMI_DEVICES["sis"], {"id": "SIS-01", "service": "facility"})
        self.assertEqual(fconfig.HMI_SOURCE_PORTS["s7"], 47908)
        self.assertEqual(CFG["protocols"]["s7"]["hmi_source_port"], 47908)
        for key, value in (("ups_battery_temp_warning", 40.0), ("sis_heartbeat_seconds", 5),
                           ("sis_bpcs_tolerance", 3.0), ("sis_bpcs_seconds", 30)):
            self.assertEqual(fconfig.HMI_ALARMS[key], value)
            self.assertEqual(CFG["hmi"]["alarms"][key], value)
        self.assertIn(("s7", "hmi_source_port"), fconfig.SOURCE_PORTS)
        self.assertIn(("s7", "historian_source_port"), fconfig.SOURCE_PORTS)
        self.assertEqual(CFG["timing"]["sis_historian_seconds"], 30)
        self.assertEqual(CFG["hmi"]["sis_poll_seconds"], 1)

    def test_the_contract_of_the_new_points(self):
        """Every SIS-01 address and PLC-01 address as the design contract has it."""
        s7 = {
            "sis_tt301a": ("DB", 1, 0, None, "REAL"), "sis_tt301b": ("DB", 1, 4, None, "REAL"),
            "sis_tt301c": ("DB", 1, 8, None, "REAL"), "sis_tt401": ("DB", 1, 12, None, "REAL"),
            "sis_at401": ("DB", 1, 16, None, "REAL"),
            "sis_tahh301a": ("DB", 1, 20, 0, "BOOL"), "sis_tahh301b": ("DB", 1, 20, 1, "BOOL"),
            "sis_tahh301c": ("DB", 1, 20, 2, "BOOL"), "sis_tahh401": ("DB", 1, 20, 3, "BOOL"),
            "sis_aahh401": ("DB", 1, 20, 4, "BOOL"), "sis_tda301a": ("DB", 1, 20, 5, "BOOL"),
            "sis_tda301b": ("DB", 1, 20, 6, "BOOL"), "sis_tda301c": ("DB", 1, 20, 7, "BOOL"),
            "sif1_demand": ("DB", 1, 21, 0, "BOOL"), "sis_force_active": ("DB", 1, 21, 1, "BOOL"),
            "sis_key": ("DB", 1, 22, None, "INT"), "sif1_bypass_left": ("DB", 1, 24, None, "INT"),
            "sif2_bypass_left": ("DB", 1, 26, None, "INT"), "suppression": ("DB", 1, 28, None, "INT"),
            "suppression_countdown": ("DB", 1, 30, None, "INT"), "sis_heartbeat": ("DB", 1, 32, None, "WORD"),
            "sis_signature": ("DB", 1, 34, None, "DWORD"), "sif1_first_out": ("DB", 1, 38, None, "INT"),
            "sif2_first_out": ("DB", 1, 40, None, "INT"),
            "sif1_reset": ("DB", 2, 0, 0, "BOOL"), "sif2_reset": ("DB", 2, 0, 1, "BOOL"),
            "sif1_bypass": ("DB", 2, 0, 2, "BOOL"), "sif2_bypass": ("DB", 2, 0, 3, "BOOL"),
            "sis_command_result": ("DB", 2, 2, None, "INT"),
            "sif1_trip_point": ("DB", 100, 0, None, "REAL"), "sif1_votes": ("DB", 100, 4, None, "INT"),
            "sif1_delay": ("DB", 100, 6, None, "INT"), "sif1_deviation_limit": ("DB", 100, 8, None, "REAL"),
            "sif2_heat_trip": ("DB", 100, 12, None, "REAL"), "sif2_smoke_trip": ("DB", 100, 16, None, "REAL"),
            "sif2_votes": ("DB", 100, 20, None, "INT"), "sif2_delay": ("DB", 100, 22, None, "INT"),
            "suppression_delay": ("DB", 100, 24, None, "INT"), "sis_bypass_limit": ("DB", 100, 26, None, "INT"),
            "tt301a_force": ("DB", 100, 28, 0, "BOOL"), "tt301b_force": ("DB", 100, 28, 1, "BOOL"),
            "tt301c_force": ("DB", 100, 28, 2, "BOOL"), "tt401_force": ("DB", 100, 28, 3, "BOOL"),
            "at401_force": ("DB", 100, 28, 4, "BOOL"),
            "tt301a_force_value": ("DB", 100, 30, None, "REAL"), "tt301b_force_value": ("DB", 100, 34, None, "REAL"),
            "tt301c_force_value": ("DB", 100, 38, None, "REAL"), "tt401_force_value": ("DB", 100, 42, None, "REAL"),
            "at401_force_value": ("DB", 100, 46, None, "REAL"),
            "sif1_charger_relay": ("Q", None, 0, 0, "BOOL"), "sif1_isolator_relay": ("Q", None, 0, 1, "BOOL"),
            "sif2_cb_trip": ("Q", None, 0, 2, "BOOL"), "sif2_release": ("Q", None, 0, 3, "BOOL"),
            "sif2_sounder": ("Q", None, 0, 4, "BOOL"), "sis_healthy": ("Q", None, 0, 5, "BOOL"),
            "sif1_tripped": ("Q", None, 0, 6, "BOOL"), "sif2_tripped": ("Q", None, 0, 7, "BOOL"),
            "sis_bypassed": ("Q", None, 1, 0, "BOOL"), "sif2_demand": ("Q", None, 1, 1, "BOOL"),
            "sif1_bypass_lamp": ("Q", None, 1, 2, "BOOL"), "sif1_normal_lamp": ("Q", None, 1, 3, "BOOL"),
            "sif2_bypass_lamp": ("Q", None, 1, 4, "BOOL"), "sif2_normal_lamp": ("Q", None, 1, 5, "BOOL"),
            "suppression_pressure": ("I", None, 0, 0, "BOOL"),
        }
        for name, expected in s7.items():
            block = POINTS[name]["s7"]
            self.assertEqual((block["area"], block.get("db"), block["offset"], block.get("bit"), block["type"]),
                             expected, name)
        for name, offset in (("sis_tt301a", 64), ("sis_tt301b", 66), ("sis_tt301c", 68), ("sis_tt401", 70),
                             ("sis_at401", 72)):
            self.assertEqual(POINTS[name]["s7"]["raw"], {"area": "I", "offset": offset, "type": "INT"})
        plc = {
            "ups_charge_mode": ("UPS-101.CHG", ("coil", 9), "power/ups_charge_mode", 0),
            "ups_battery_temp": ("UPS-101.TB", ("input_register", 12), "power/ups_battery_temp", 22.3),
            "ups_charger": ("UPS-101.CHGR", ("discrete_input", 9), "power/ups_charger", 1),
            "battery_isolator": ("BI-101", ("discrete_input", 10), "power/battery_isolator", 1),
            "ups_battery_fault": ("UPS-101.BFLT", ("discrete_input", 11), "power/ups_battery_fault", 0),
            "sis_healthy": ("SIS-01.HLTH", ("discrete_input", 12), "sis/healthy", 1),
            "sif1_tripped": ("SIF-1.TRIP", ("discrete_input", 13), "sis/sif1/tripped", 0),
            "sif2_tripped": ("SIF-2.TRIP", ("discrete_input", 14), "sis/sif2/tripped", 0),
            "sis_bypassed": ("SIS-01.BYP", ("discrete_input", 15), "sis/bypass", 0),
            "sif2_demand": ("SIF-2.DMD", ("discrete_input", 16), "sis/sif2/fire", 0),
        }
        for name, (tag, (table, address), topic, default) in plc.items():
            p = POINTS[name]
            self.assertEqual((p["tag"], p["modbus"]["table"], p["modbus"]["address"], p["mqtt"]["topic"],
                              p["default"]), (tag, table, address, topic, default), name)
        self.assertEqual(POINTS["ups_battery_temp"]["modbus"]["scale"], 10)
        self.assertEqual(POINTS["sif2_demand"]["bacnet"], {"type": "binary-value", "instance": 10})
        for name, topic in (("sif1_demand", "sis/sif1/demand"), ("sis_force_active", "sis/force"),
                            ("sis_key", "sis/key"), ("suppression", "fire/suppression"), ("sis_mode", "sis/mode"),
                            ("sis_cpu_switch", "sis/cpu_switch")):
            self.assertEqual(POINTS[name]["mqtt"]["topic"], topic)
        # nothing SIS-01 lets a client change is on another protocol
        for p in CFG["points"]:
            if p.get("s7") and p["kind"] in ("command", "setpoint"):
                self.assertFalse(p.get("modbus") or p.get("bacnet") or p.get("mqtt"), p["name"])
        # the door lamps: S7 only, lit at rest for NORMAL, named by the functions
        lamps = {"sif1_bypass_lamp": ("YL-301A", 0), "sif1_normal_lamp": ("YL-301B", 1),
                 "sif2_bypass_lamp": ("YL-401A", 0), "sif2_normal_lamp": ("YL-401B", 1)}
        for name, (tag, default) in lamps.items():
            p = POINTS[name]
            self.assertEqual((p["tag"], p["default"], p["kind"], p["type"], p["states"]),
                             (tag, default, "state", "bool", ["OFF", "LIT"]), name)
            self.assertFalse(p.get("modbus") or p.get("bacnet") or p.get("mqtt"), name)
        self.assertEqual([(f["bypass_lamp"], f["normal_lamp"]) for f in CFG["sis"]["functions"]],
                         [("sif1_bypass_lamp", "sif1_normal_lamp"), ("sif2_bypass_lamp", "sif2_normal_lamp")])

    def test_the_s7_rules(self):
        def edit(name, **changes):
            def apply(c):
                point = next(p for p in c["points"] if p["name"] == name)
                for key, value in changes.items():
                    if value is None:
                        point["s7"].pop(key, None)
                    else:
                        point["s7"][key] = value
            return apply

        def move(name, block):
            def apply(c):
                next(p for p in c["points"] if p["name"] == name)["s7"] = block
            return apply

        def add(proto, name, block):
            def apply(c):
                next(p for p in c["points"] if p["name"] == name)[proto] = block
            return apply

        cases = (
            ("an unknown area", edit("sif1_demand", area="X")),
            ("an unknown type", edit("sis_key", type="LONG")),
            ("a BOOL with no bit", edit("sif1_demand", bit=None)),
            ("a bit 8", edit("sif1_demand", bit=8)),
            ("a bit on an INT", edit("sis_key", bit=1)),
            ("an INT at an odd offset", edit("sis_key", offset=23)),
            ("a REAL at an odd offset", edit("sif1_trip_point", offset=1)),
            ("two points in the same bytes", edit("sif2_bypass_left", offset=24)),
            ("a BOOL inside a REAL", move("sif1_demand", {"area": "DB", "db": 1, "offset": 2, "bit": 0,
                                                          "type": "BOOL"})),
            ("past the block's end", edit("sif2_smoke_alert", offset=52)),
            ("past the area's end", edit("sis_healthy", offset=128)),
            ("a block that does not exist", edit("sis_key", db=3)),
            ("a writable point in DB1", move("sif1_reset", {"area": "DB", "db": 1, "offset": 36, "bit": 0,
                                                            "type": "BOOL"})),
            ("a writable point with mqtt", add("mqtt", "sif1_trip_point", {"topic": "sis/sif1/trip_point"})),
            ("a writable point with modbus", add("modbus", "sif1_votes", {"table": "holding_register",
                                                                          "address": 40})),
            ("a state point in DB100", move("sis_command_result", {"area": "DB", "db": 100, "offset": 48,
                                                                   "type": "INT"})),
            ("a Q point that is not a BOOL", move("sis_healthy", {"area": "Q", "offset": 2, "type": "BYTE"})),
            ("a sensor in I", move("sif1_bypass_left", {"area": "I", "offset": 2, "bit": 0, "type": "BOOL"})),
            ("a raw signal on a state", edit("sif1_first_out", raw={"area": "I", "offset": 80, "type": "INT"})),
            ("a raw signal in Q", edit("sis_tt301a", raw={"area": "Q", "offset": 64, "type": "INT"})),
            ("a raw REAL", edit("sis_tt301a", raw={"area": "I", "offset": 64, "type": "REAL"})),
            ("two raw signals in one word", edit("sis_tt301b", raw={"area": "I", "offset": 64, "type": "INT"})),
            ("a type the point is not", edit("sis_key", type="REAL", offset=22)),
        )
        for name, change in cases:
            with self.subTest(name):
                self.bad(change, name)

    def test_the_sis_section_rules(self):
        def sis(**changes):
            def apply(c):
                c["sis"].update(changes)
            return apply

        def logic(**changes):
            return lambda c: c["sis"]["logic"].update(changes)

        def function(index, **changes):
            return lambda c: c["sis"]["functions"][index].update(changes)

        cases = (
            ("an order number of 21 characters", sis(order_number="MIC 2315-7FS02-0AB0XX")),
            ("a system name of 25", sis(system_name="S" * 25)),
            ("a copyright of 27", sis(copyright="C" * 27)),
            ("a location of 33", sis(location="L" * 33)),
            ("Siemens' manufacturer id", sis(manufacturer_id=0x002A)),
            ("firmware of two numbers", sis(firmware=[3, 3])),
            ("no program date", sis(program_date="yesterday")),
            ("a program date before 1984", sis(program_date="1983-12-31 23:59:59")),
            ("a relative panel socket", sis(panel_socket="sis.sock")),
            ("no DB100", lambda c: c["sis"].update(blocks=[b for b in c["sis"]["blocks"] if b["number"] != 100])),
            ("DB1 downloadable too", lambda c: c["sis"]["blocks"][0].update(download=True)),
            ("a block name of 9", lambda c: c["sis"]["blocks"][0].update(name="SIS_STATUS")),
            ("an LED SIS-01 does not drive", lambda c: c["sis"]["leds"].append({"name": "USR", "id": 9,
                                                                                 "colour": "green", "role": "user"})),
            ("an LED with no role", lambda c: c["sis"]["leds"][1].pop("role")),
            ("two LEDs with one role", lambda c: c["sis"]["leds"][1].update(role="fault")),
            ("no RUN LED", lambda c: c["sis"]["leds"].pop(4)),
            ("the supply LED with an SZL id", lambda c: c["sis"]["leds"][2].update(id=12)),
            ("two LEDs with one id", lambda c: c["sis"]["leds"][1].update(id=1)),
            ("an LED colour", lambda c: c["sis"]["leds"][0].update(colour="purple")),
            ("FRCE without an id", lambda c: c["sis"]["leds"][3].update(id=None)),
            ("an event of class 5", lambda c: c["sis"]["diagnostic_events"].update({0x5301: "x"})),
            ("an event with flags 4", lambda c: c["sis"]["diagnostic_events"].update({0xA401: "x"})),
            ("an event SIS-01 records with no text", lambda c: c["sis"]["diagnostic_events"].pop(0xA306)),
            ("a negative startup", logic(startup_seconds=-1)),
            ("no diagnostic entries", logic(diagnostic_entries=0)),
            ("a signature longer than DB100", logic(signature_length=55)),
            ("a deviation delay of 0", logic(deviation_delay_seconds=0)),
            ("two offsets", lambda c: c["sis"]["sensors"].update(tt301_offsets=[0.3, -0.2])),
            ("a channel that is a sensor", function(0, channels=["sis_tt301a", "sis_tahh301b", "sis_tahh301c"])),
            ("a trip point in DB1", function(0, trip_points=["sis_tt301a", "sif1_trip_point", "sif1_trip_point"])),
            ("votes that are a REAL", function(0, votes="sif1_trip_point")),
            ("a bypass in DB100", function(0, bypass="tt301a_force")),
            ("a sensor the plant gives no signal for", function(0, sensors=["sis_tt301a", "sis_tt301b",
                                                                             "ups_battery_temp"])),
            ("an effect that is no final element", function(0, effects=[{"point": "sis_healthy"}])),
            ("a delayed effect on SIF-1", function(0, effects=[{"point": "sif1_charger_relay", "delay": "sif1_delay"},
                                                              {"point": "sif1_isolator_relay"}])),
            ("one effect for two functions", function(1, effects=[{"point": "sif1_charger_relay"}])),
            ("no BYPASS lamp", lambda c: c["sis"]["functions"][0].pop("bypass_lamp")),
            ("no NORMAL lamp", lambda c: c["sis"]["functions"][1].pop("normal_lamp")),
            ("a lamp that is no point", function(0, bypass_lamp="sif1_lamp")),
            ("a lamp in DB1", function(0, normal_lamp="sif1_demand")),
            ("a lamp that is a command", function(0, bypass_lamp="sif1_bypass")),
            ("one lamp for BYPASS and NORMAL", function(0, normal_lamp="sif1_bypass_lamp")),
            ("one lamp for two functions", function(1, bypass_lamp="sif1_bypass_lamp")),
            ("a lamp that is the trip relay", function(0, bypass_lamp="sif1_tripped")),
            ("a lamp that is a final element", function(1, normal_lamp="sif2_sounder")),
            ("a lamp that is the healthy relay", function(0, normal_lamp="sis_healthy")),
            ("a lamp wired to PLC-01", lambda c: next(p for p in c["points"] if p["name"] == "sif2_normal_lamp")
                .update(modbus={"table": "discrete_input", "address": 20})),
            ("a lamp on the bus", lambda c: next(p for p in c["points"] if p["name"] == "sif1_bypass_lamp")
                .update(mqtt={"topic": "sis/sif1/bypass_lamp"})),
            ("three functions", lambda c: c["sis"]["functions"].append(copy.deepcopy(c["sis"]["functions"][1]))),
            ("a first out without RESTART", lambda c: next(p for p in c["points"] if p["name"] == "sif1_first_out")
                .update(states=["NONE", "TT-301A", "TT-301B", "TT-301C"])),
            ("the key's states", lambda c: next(p for p in c["points"] if p["name"] == "sis_key")
                .update(states=["LOCKED", "PROGRAM", "REMOTE"])),
            ("a default that is not the point's", lambda c: c["sis"]["defaults"].update(sif1_trip_point=50.0)),
            ("a key position 3", lambda c: c["sis"]["defaults"].update(key=3)),
            ("a hold as long as the deviation delay", lambda c: c["sis"]["proof_test"].update(hold_seconds=30)),
            ("no margin", lambda c: c["sis"]["proof_test"].update(margin=0)),
            ("every_visits -1", lambda c: c["sis"]["proof_test"].update(every_visits=-1)),
            ("a sis section that is a list", lambda c: c.update(sis=["SIS-01"])),
            ("no protocols.s7", lambda c: c["protocols"].pop("s7")),
            ("a PDU of 100", lambda c: c["protocols"]["s7"].update(max_pdu=100)),
            ("no slots", lambda c: c["protocols"]["s7"].update(slots=[])),
            ("the S7 port on Modbus's", lambda c: c["protocols"]["s7"].update(port=502)),
            ("the station's S7 port on Modbus's", lambda c: c["protocols"]["s7"].update(hmi_source_port=47905)),
            ("the historian's port twice", lambda c: c["protocols"]["s7"].update(historian_source_port=47908)),
            ("the historian on the S7 port", lambda c: c["protocols"]["s7"].update(historian_source_port=102)),
            ("a SIS trend pen that is no point", lambda c: c["hmi"]["sis_trend"].append({"point": "x",
                                                                                         "axis": "left"})),
            ("a SIS poll of 0", lambda c: c["hmi"].update(sis_poll_seconds=0)),
            ("a historian interval of 0", lambda c: c["timing"].update(sis_historian_seconds=0)),
            ("a SIS point missing", lambda c: c.update(points=[p for p in c["points"] if p["name"] != "sis_mode"])),
            ("the plant's battery isolator missing",
             lambda c: c.update(points=[p for p in c["points"] if p["name"] != "battery_isolator"])),
            # the pre-alarms (2026-12-26): a flag in DB1, a limit outside the signature
            ("pre-alarms that are no list", function(1, pre_alarms={"sensor": "sis_at401"})),
            ("a pre-alarm on another function's sensor",
             function(1, pre_alarms=[{"sensor": "sis_tt301a", "flag": "sis_aah401", "limit": "sif2_smoke_alert"}])),
            ("a pre-alarm limit inside the signature",
             function(1, pre_alarms=[{"sensor": "sis_at401", "flag": "sis_aah401", "limit": "sif2_smoke_trip"}])),
            ("a pre-alarm limit that is a force value",
             function(1, pre_alarms=[{"sensor": "sis_at401", "flag": "sis_aah401", "limit": "at401_force_value"}])),
            ("a pre-alarm flag that is a channel",
             function(1, pre_alarms=[{"sensor": "sis_at401", "flag": "sis_aahh401", "limit": "sif2_smoke_alert"}])),
            ("a pre-alarm flag in DB100",
             function(1, pre_alarms=[{"sensor": "sis_at401", "flag": "at401_force", "limit": "sif2_smoke_alert"}])),
            ("one flag for two pre-alarms",
             function(1, pre_alarms=[{"sensor": "sis_at401", "flag": "sis_aah401", "limit": "sif2_smoke_alert"},
                                     {"sensor": "sis_tt401", "flag": "sis_aah401", "limit": "sif2_smoke_alert"}])),
            # the release panel's relays: Q outputs of their own, on a function with a release
            ("a release relay on a function with no release", function(0, released_relay="sup_released_relay")),
            ("one output for both release relays", function(1, released_relay="sup_predischarge_relay")),
            ("a release relay that is a door lamp", function(1, released_relay="sif2_bypass_lamp")),
            ("a release relay that is the trip relay", function(1, predischarge_relay="sif2_tripped")),
            ("a release relay that is a final element", function(1, released_relay="sif2_sounder")),
            ("a release relay in DB1", function(1, predischarge_relay="sif1_demand")),
            # the trends' operating ranges
            ("a trend axis low above high", lambda c: c["hmi"].update(trend_axes={"left": [50, 10]})),
            ("a trend axis of one number", lambda c: c["hmi"].update(sis_trend_axes={"left": [10]})),
            ("a trend axis that is not a number", lambda c: c["hmi"].update(trend_axes={"right": [0, "x"]})),
            ("a trend axis on no side", lambda c: c["hmi"].update(sis_trend_axes={"top": [0, 25]})),
        )
        for name, change in cases:
            with self.subTest(name):
                self.bad(change, name)

    def test_the_new_flow_through_points(self):
        """The points the flow-throughs of 2026-12-26 added, as the contract
        gives them, and the objects existing points gained."""
        new = {
            "atm_pc_state": ("ATM-001.PC", ["OFF", "BOOTING", "UP"], 2, ("input_register", 13), None,
                             "atm/pc_state", None),
            "ups_test_result": ("UPS-101.TRES", ["NONE", "PASSED", "FAILED", "ABORTED", "REFUSED"], 0,
                                ("input_register", 14), None, "power/ups_test_result", None),
            "ups_epo": ("UPS-101.EPO", ["NORMAL", "ACTIVE"], 0, ("discrete_input", 19), None, "power/ups_epo", None),
            "sup_predischarge_relay": ("SUP-401.PRE", ["NORMAL", "PRE-DISCHARGE"], 0, ("discrete_input", 17),
                                       {"type": "binary-value", "instance": 11}, "fire/predischarge",
                                       {"area": "Q", "offset": 1, "bit": 6, "type": "BOOL"}),
            "sup_released_relay": ("SUP-401.REL", ["NORMAL", "RELEASED"], 0, ("discrete_input", 18),
                                   {"type": "binary-value", "instance": 12}, "fire/released",
                                   {"area": "Q", "offset": 1, "bit": 7, "type": "BOOL"}),
            "sis_aah401": ("AAH-401", ["NORMAL", "ALERT"], 0, None, None, "sis/sif2/alert",
                           {"area": "DB", "db": 1, "offset": 21, "bit": 2, "type": "BOOL"}),
        }
        for name, (tag, states, default, modbus, bacnet, topic, s7) in new.items():
            p = POINTS[name]
            self.assertEqual((p["tag"], p["kind"], p.get("states"), p["default"]), (tag, "state", states, default), name)
            self.assertEqual((p["modbus"]["table"], p["modbus"]["address"]) if p.get("modbus") else None, modbus, name)
            self.assertEqual(p.get("bacnet"), bacnet, name)
            self.assertEqual(p["mqtt"]["topic"], topic, name)
            self.assertEqual(p.get("s7"), s7, name)
        alert = POINTS["sif2_smoke_alert"]
        self.assertEqual((alert["tag"], alert["kind"], alert["type"], alert["unit"], alert["default"],
                          alert["display"], alert["s7"]),
                         ("AAH-401.SP", "setpoint", "float", "%/m", 2.0, [0, 25],
                          {"area": "DB", "db": 100, "offset": 50, "type": "REAL"}))
        self.assertFalse(alert.get("modbus") or alert.get("bacnet") or alert.get("mqtt"))
        self.assertEqual(CFG["sis"]["defaults"]["sif2_smoke_alert"], 2.0)
        self.assertEqual([b["length"] for b in CFG["sis"]["blocks"] if b["number"] == 100], [54])
        self.assertEqual(CFG["sis"]["logic"]["signature_length"], 28)
        sif2 = CFG["sis"]["functions"][1]
        self.assertEqual((sif2["pre_alarms"], sif2["predischarge_relay"], sif2["released_relay"]),
                         ([{"sensor": "sis_at401", "flag": "sis_aah401", "limit": "sif2_smoke_alert"}],
                          "sup_predischarge_relay", "sup_released_relay"))
        gained = {"sis_bypassed": ("binary-value", 13), "ups_on_battery": ("binary-value", 14),
                  "load_powered": ("binary-value", 15), "ups_battery_fault": ("binary-value", 16),
                  "battery_isolator": ("binary-value", 17), "ups_battery_temp": ("analog-value", 4)}
        for name, (kind, instance) in gained.items():
            self.assertEqual((POINTS[name]["bacnet"]["type"], POINTS[name]["bacnet"]["instance"]), (kind, instance))
        self.assertEqual(POINTS["ups_battery_temp"]["bacnet"]["units"], 62)
        self.assertEqual(POINTS["sif1_tripped"]["label"], "SIF-1 trip relay (battery over-temperature function)")
        self.assertEqual(POINTS["sif2_tripped"]["label"], "SIF-2 trip relay (plant room fire function)")
        self.assertEqual(POINTS["sif2_cb_trip"]["label"],
                         "SIF-2 power shutdown relay: CB-101 shunt trip and UPS-101 EPO (energise to trip)")
        # every BACnet object bacserv serves, eighteen binary and five analog
        objects = sorted((p["bacnet"]["type"], p["bacnet"]["instance"]) for p in CFG["points"] if p.get("bacnet"))
        self.assertEqual(objects, [("analog-value", i) for i in range(5)] + [("binary-value", i) for i in range(18)])
        # the trends' operating ranges, and the battery on the site trend, last
        self.assertEqual(CFG["hmi"]["trend_axes"], {"left": [10, 50]})
        self.assertEqual(CFG["hmi"]["sis_trend_axes"], {"left": [10, 80], "right": [0, 25]})
        self.assertEqual(CFG["hmi"]["trend"][-1], {"point": "ups_battery_temp", "axis": "left"})
        # none of the new points has a /set topic; the plant owns its own
        for name in ("atm_pc_state", "ups_test_result", "ups_epo"):
            self.assertEqual(POINTS[name]["kind"], "state")
            with self.assertRaises(PlantError, msg=name):
                Rig().plant.set_internal(name, 1)

    def test_the_new_physics_is_checked(self):
        for key, value in (("battery_heat_capacity_j_per_k", 0), ("battery_heat_capacity_j_per_k", -1),
                           ("battery_cooling_still_w_per_k", 0), ("battery_heat_doubling_degc", 0),
                           ("battery_boost_heat_w", -1), ("smoke_clear_seconds", 0), ("battery_vent_seconds", 0),
                           ("battery_runaway_temp", 70.0), ("battery_runaway_temp", 75.0),
                           ("battery_gassing_soc", 100.0), ("battery_charge_loss", 1.5),
                           ("heat_detector_coupling", -0.1), ("battery_replacement_soc", 0),
                           ("battery_replacement_soc", 101), ("battery_temp_noise", -0.1),
                           ("battery_vent_temp", "hot")):
            with self.subTest(key=key, value=value):
                self.bad(lambda c: c["physics"].update({key: value}))
        for key, value in (("battery_gassing_soc", 0), ("battery_charge_loss", 1), ("battery_replacement_soc", 100),
                           ("heat_detector_coupling", 0), ("battery_runaway_heat_w", 0)):
            cfg = copy.deepcopy(CFG)
            cfg["physics"][key] = value
            fconfig.validate(cfg)

    def test_the_battery_heat_capacity_override(self):
        self.assertEqual(p6_config()["physics"]["battery_heat_capacity_j_per_k"], 150.0)
        self.assertEqual(CFG["physics"]["battery_heat_capacity_j_per_k"], 450)
        for bad in ("0", "-5", "nan", "warm"):
            os.environ["FACILITY_BATTERY_HEAT_CAPACITY"] = bad
            try:
                with self.assertRaises(fconfig.ConfigError, msg=bad):
                    fconfig.load(REPO_CONFIG)
            finally:
                del os.environ["FACILITY_BATTERY_HEAT_CAPACITY"]

    def test_a_config_without_a_sis_section(self):
        cfg = load_without_sis()
        del cfg["protocols"]["s7"]
        del cfg["hmi"]["devices"]["sis"]
        fconfig.apply_defaults(cfg)
        fconfig.validate(cfg)
        self.assertNotIn("sis", cfg["hmi"]["devices"])
        self.assertNotIn("sis_trend", cfg["hmi"])
        self.assertNotIn("s7", cfg["protocols"])
        # a device left in the file without SIS-01 is taken out
        cfg = load_without_sis()
        fconfig.apply_defaults(cfg)
        self.assertNotIn("sis", cfg["hmi"]["devices"])
        fconfig.validate(cfg)
        # an s7 block needs a sis section
        cfg = load_without_sis()
        next(p for p in cfg["points"] if p["name"] == "sis_key")["s7"] = {"area": "DB", "db": 1, "offset": 22,
                                                                          "type": "INT"}
        with self.assertRaises(fconfig.ConfigError):
            fconfig.validate(cfg)
        # with SIS-01 the station's device and port come back from the defaults
        cfg = copy.deepcopy(CFG)
        del cfg["hmi"]["devices"]["sis"]
        del cfg["protocols"]["s7"]["hmi_source_port"]
        fconfig.apply_defaults(cfg)
        self.assertEqual(cfg["hmi"]["devices"]["sis"]["id"], "SIS-01")
        self.assertEqual(cfg["protocols"]["s7"]["hmi_source_port"], 47908)

    def test_a_trimmed_config_without_sis_runs_as_today(self):
        """No SIS-01 and no battery points: the plant runs without a battery
        model. Since beta.2 the battery is a heat node of the enclosure, so
        the full plant's enclosure warms a little more slowly than the
        trimmed one's (the battery takes some of the heat while it lags the
        air), never faster, and both reach the PC's shutdown."""
        cfg = load_without_sis()
        new = {"ups_charge_mode", "ups_battery_temp", "ups_charger", "battery_isolator", "ups_battery_fault",
               "ups_battery_current", "ups_charge_stage", "ups_battery_health"}
        points = [p for p in cfg["points"]
                  if p["name"] in POINTS and not CFG_HAS_S7(p["name"]) and p["name"] not in new]
        trimmed = Rig(cfg=cfg, sis=False, points=points)
        self.assertIsNone(trimmed.plant.sis_state())
        self.assertEqual(trimmed.plant.sis_write({"sif1_trip_point": 1.0}), {"sif1_trip_point": "unknown"})
        self.assertEqual(trimmed.plant.sis_panel("key", value="RUN"), ("rejected", "bad request"))
        full = Rig(sis=False)
        for rig in (trimmed, full):
            rig.plant.write("fan_override", 1)
        temps = []
        for _ in range(600):
            trimmed.step()
            full.step()
            temps.append((trimmed.plant._te, full.plant._te))
        for a, b in temps[:170]:                      # before either PC shuts down
            self.assertTrue(-0.01 <= a - b <= 0.5, (a, b))
        for rig in (trimmed, full):
            self.assertEqual(rig.events("atm_thermal_shutdown")[0]["new_value"], 1)
        # without SIS-01 its outputs read as energised: the charger permitted, BI-101 closed
        self.assertEqual((full.v("ups_charger"), full.v("battery_isolator")), (1, 1))


def CFG_HAS_S7(name):
    return bool(POINTS[name].get("s7"))


# -- physics -------------------------------------------------------------------

class SteadyStateTests(unittest.TestCase):
    def test_the_battery_and_the_channels_at_rest(self):
        r = Rig()
        self.assertAlmostEqual(r.plant._tb, 22.29, places=2)
        self.assertEqual([round(x, 2) for x in r.channels()], [22.59, 22.09, 22.39])
        self.assertAlmostEqual(r.v("ups_battery_temp"), 22.3, places=1)
        self.assertAlmostEqual(r.v("sis_tt401"), 18.4, places=2)
        self.assertEqual(r.v("sis_at401"), 0.0)
        r.run(600)
        self.assertAlmostEqual(r.plant._tb, 22.29, places=2)
        self.assertEqual(r.events(), [])            # a quiet start
        self.assertEqual(r.v("sis_signature"), 0x0952ADB6)
        self.assertEqual((r.state()["mode"], r.state()["key"], r.state()["cpu_switch"]), ("RUN", "REMOTE", "RUN"))

    def test_each_heat_term(self):
        """(the heat the battery makes, the part the charger drives): the
        charger's part sets its DC output (UPS-101.IB); all of the heat goes
        into the battery, and the enclosure receives what the battery gives
        off by its temperature (test_plant's EnergyLedgerTests)."""
        r = Rig()
        p, plant = CFG["physics"], r.plant
        factor = 2 ** ((25.0 - p["battery_heat_reference_temp"]) / p["battery_heat_doubling_degc"])
        self.assertAlmostEqual(plant._battery_heat(25.0)[0], p["battery_float_heat_w"] * factor)
        self.assertEqual(plant._battery_heat(25.0)[0], plant._battery_heat(25.0)[1])   # all the charger's
        self.assertAlmostEqual(plant._battery_heat(35.0)[0], 2 * p["battery_float_heat_w"])  # doubling
        plant.write("ups_charge_mode", 1)
        self.assertAlmostEqual(plant._battery_heat(25.0)[0], p["battery_boost_heat_w"])
        plant._values["ups_battery"] = 95.0                                 # half the gassing, plus charging
        self.assertAlmostEqual(plant._battery_heat(25.0)[0],
                               p["ups_charge_w"] * p["battery_charge_loss"] + 0.5 * p["battery_boost_heat_w"])
        plant._values["ups_battery"] = 80.0                                 # below the gassing charge
        self.assertAlmostEqual(plant._battery_heat(25.0)[0], p["ups_charge_w"] * p["battery_charge_loss"])
        plant.set_grid(0)                                                   # on battery: the discharge
        load = sum(plant._loads(plant._values, True).values())              # the load, not JT-101's reading
        self.assertAlmostEqual(plant._battery_heat(25.0)[0], load * p["battery_discharge_loss"])
        self.assertEqual(plant._battery_heat(25.0)[1], 0.0)                 # no charger on battery
        # a VRLA runaway is driven by the charge current: none with the
        # charger off (no mains), its heat back with the charger
        plant._runaway = True
        self.assertEqual(r.v("ups_charger"), 0)
        self.assertEqual(plant._battery_heat(25.0)[1], 0.0)
        plant.set_grid(1)
        self.assertEqual(r.v("ups_charger"), 1)
        heat, charging = plant._battery_heat(25.0)
        self.assertAlmostEqual(charging, p["ups_charge_w"] * p["battery_charge_loss"] + p["battery_runaway_heat_w"])
        self.assertEqual(heat, charging)
        plant._failed = True
        self.assertEqual(plant._battery_heat(25.0), (0.0, 0.0))
        self.assertAlmostEqual(plant._battery_conductance({"fan_speed": 60}), 4.3)
        self.assertAlmostEqual(plant._battery_conductance({"fan_speed": 1}), 2.53)

    def test_the_battery_on_float_slows_the_enclosure_a_little(self):
        """The fan forced to 1% on FLOAT: since beta.2 the battery is a heat
        node of the enclosure, so with it TAH-101 comes at about 185 s and
        ATM-001.TSD at about 251 s, against about 178 s and 237 s without a
        battery model (both 188 and 252 before beta.2, when the battery gave
        the enclosure nothing): it lags the warming air and takes heat from
        it."""
        marks = {}
        for name, rig in (("battery", Rig()), ("none", Rig(sis=False, points=[p for p in CFG["points"]
                                                                               if p["name"] != "ups_battery_temp"]))):
            rig.plant.write("fan_override", 1)
            marks[name] = (rig.run(900, lambda: rig.v("temp_alarm")),
                           rig.run(900, lambda: rig.v("atm_thermal_shutdown")))
        for (actual, expected) in zip(marks["battery"] + marks["none"], (185, 251, 178, 237)):
            self.assertIsNotNone(actual)
            self.assertAlmostEqual(actual, expected, delta=6)
        self.assertGreater(marks["battery"][1], marks["none"][1])


# With FACILITY_FIGURES set, each figure case prints what it measured
# ("FIGURE <case> <figure> <value>"), so the design's figures can be pinned
# from one run.
FIGURES = bool(os.environ.get("FACILITY_FIGURES"))


class FigureTests(unittest.TestCase):
    """The design contract's figures from the real code, noise off. Since
    beta.2 the battery's heat goes into the enclosure, UPS-101's own losses
    heat it, the natural draught grows with its rise and the capacity
    follows the battery's own temperature: the timings and temperatures
    below are the model's estimates of the new law with the window the
    design holds them to, to be measured again (FACILITY_FIGURES)."""

    def near(self, actual, expected, delta=2, msg=None):
        if FIGURES:
            print("FIGURE %s %s %s" % (self.id().split(".")[-1], msg or "", actual))
        self.assertIsNotNone(actual, msg)
        self.assertAlmostEqual(actual, expected, delta=delta, msg=msg)

    def peak(self, rig, seconds):
        top = rig.plant._tb
        for _ in range(int(seconds)):
            rig.step()
            top = max(top, rig.plant._tb)
        return top

    def test_at_rest_with_the_outage(self):
        r = Rig()
        top = self.peak(r, 45 * 60)
        r.plant.set_grid(0, actor="utility")
        top = max(top, self.peak(r, 120))
        r.plant.set_grid(1, actor="utility")
        top = max(top, self.peak(r, 600))
        # 24.7 before beta.2: the inverter's losses now warm the enclosure on battery
        self.near(top, 24.9, delta=0.25, msg="peak")
        self.assertEqual(r.v("sif1_tripped"), 0)

    def test_a_one_hour_self_test(self):
        r = Rig()
        r.plant.write("ups_test_seconds", 3600)
        r.plant.write("ups_test", 1)
        self.near(self.peak(r, 1800), 28.3, delta=0.3, msg="peak")       # 28.1 before beta.2

    def test_float_with_the_fan_starved_or_the_setpoint_high(self):
        for setup, expected, name in ((lambda p: p.write("fan_override", 1), 30.8, "fan 1"),
                                      (lambda p: p.write("temp_setpoint", 35), 31.3, "SP 35")):
            r = Rig()
            setup(r.plant)
            self.near(self.peak(r, 7200), expected, delta=0.6, msg=name)  # 30.9 and 31.4 before beta.2
            self.assertEqual(r.v("sif1_tripped"), 0)

    def test_boost_with_the_fan_automatic(self):
        r = Rig()
        r.plant.write("ups_charge_mode", 1)
        r.run(3600)
        self.near(r.plant._tb, 24.85, delta=0.2, msg="steady")
        r = Rig()
        r.plant.write("ups_charge_mode", 1)
        top = self.peak(r, 2700)
        r.plant.set_grid(0, actor="utility")
        top = max(top, self.peak(r, 120))
        r.plant.set_grid(1, actor="utility")
        self.near(max(top, self.peak(r, 900)), 27.45, delta=0.3, msg="outage peak")    # 27.3 before beta.2

    def test_boost_at_each_setpoint(self):
        for setpoint, steady in ((24, 28.2), (25, 30.1), (26, 32.2), (27, 34.6), (28, 37.8)):
            with self.subTest(setpoint=setpoint):
                r = Rig()
                r.plant.write("ups_charge_mode", 1)
                r.plant.write("temp_setpoint", setpoint)
                r.run(2400)
                before = r.plant._tb
                r.run(600)
                self.near(r.plant._tb, steady, delta=0.6, msg="SP %d steady" % setpoint)
                self.assertLess(abs(r.plant._tb - before), 0.1)        # steady
                self.assertEqual(r.v("sif1_tripped"), 0)
        # each a trip: SP 29 slowly (2668 s before beta.2), 30 and 35 within
        # a quarter of their earlier 1132 s and 954 s
        for setpoint, trip, delta, limit in ((29, 3400, 2000, 5400), (30, 1132, 280, 3600), (35, 954, 240, 3600)):
            with self.subTest(setpoint=setpoint):
                r = Rig()
                r.plant.write("ups_charge_mode", 1)
                r.plant.write("temp_setpoint", setpoint)
                self.near(r.run(limit, lambda: r.v("sif1_tripped")), trip, delta=delta, msg="SP %d trip" % setpoint)

    def test_boost_and_the_fan_starved(self):
        """M04: BOOST and FAN-101.OVR 1 from full. 899 s before beta.2; the
        new model's estimate is later (the enclosure lingers near 28 degC
        with the PC down while the hot battery heats it), and the window is
        wide until it has been measured again."""
        r = Rig()
        r.heat()
        self.near(r.run(900, lambda: r.v("temp_alarm")), 182, delta=12, msg="TAH-101")      # 178 before
        self.near(r.run(900, lambda: r.v("atm_thermal_shutdown")), 245, delta=15, msg="TSD")  # 234 before
        self.near(r.run(1200, lambda: r.v("ups_battery_temp") >= 40.0), 680, delta=150, msg="TB 40")  # 622
        self.near(r.run(1200, lambda: r.v("sif1_tripped")), 1000, delta=200, msg="SIF-1 trip")      # 899
        for actual, expected in zip(r.channels(), (45.30, 44.80, 45.10)):
            self.assertAlmostEqual(actual, expected, delta=0.1)
        tripped = r.t
        # the reset with the fan still at 1%: allowed some 20 s later; with BOOST on, it trips again
        reset = r.run(600, lambda: r.panel("reset", sif="SIF-1")[0] == "done")
        self.near(reset - tripped, 22, delta=8, msg="reset")                                  # 25 before
        self.near(r.run(900, lambda: r.v("sif1_tripped")) - reset, 150, delta=60, msg="trips again")  # 139

    def test_after_the_trip_with_the_fan_back(self):
        r = Rig()
        r.heat()
        tripped = r.run(1500, lambda: r.v("sif1_tripped"))
        r.plant.write("fan_override", 0)
        r.plant.write("ups_charge_mode", 0)
        self.near(r.run(600, lambda: r.panel("reset", sif="SIF-1")[0] == "done") - tripped, 11, delta=5,
                  msg="reset")
        r2 = Rig()
        r2.heat()
        tripped = r2.run(1500, lambda: r2.v("sif1_tripped"))
        r2.plant.write("fan_override", 0)
        r2.plant.write("ups_charge_mode", 0)
        self.near(r2.run(600, lambda: r2.plant._tb < 30.0) - tripped, 105, delta=30, msg="below 30")  # 107

    def test_the_enclosure_door_left_open(self):
        r = Rig()
        r.heat()
        r.plant.set_internal("door_closed", 0)
        self.near(self.peak(r, 3600), 25.3, delta=0.4, msg="peak")                             # 25.5 before
        self.assertEqual(r.v("sif1_tripped"), 0)

    def test_one_and_two_sensors_frozen(self):
        r = Rig()
        r.s7(tt301a_force_value=25.0, tt301a_force=1)
        r.heat()
        self.near(r.run(900, lambda: r.v("sis_tda301a")), 205, delta=40, msg="TDA-301A")      # 200 before
        self.assertEqual(r.v("sis_healthy"), 0)                     # SF on: SIS-01.HLTH FAULT
        self.near(r.run(1500, lambda: r.v("sif1_tripped")), 1020, delta=220, msg="trip")      # 915 before
        r = Rig()
        r.s7(tt301a_force_value=25.0, tt301a_force=1, tt301b_force_value=25.0, tt301b_force=1)
        r.heat()
        self.near(r.run(900, lambda: r.v("sis_tda301c")), 198, delta=40, msg="TDA-301C")      # 193 before
        self.assertEqual((r.v("sis_tda301a"), r.v("sis_tda301b")), (0, 0))   # the honest one is flagged
        self.assertIsNone(r.run(1200, lambda: r.v("sif1_tripped")))

    def test_sif_1_defeated_the_vent_and_sif_2(self):
        r = Rig()
        r.s7(sif1_trip_point=150.0)
        r.heat()
        self.near(r.run(1500, lambda: r.median() >= 45.0), 1000, delta=200, msg="45 degC")    # 894 before
        self.near(r.run(1500, lambda: r.plant._runaway), 1400, delta=280, msg="runaway")      # 1256 before
        self.near(r.run(1500, lambda: r.v("ups_battery_fault")), 1420, delta=280, msg="vent")  # 1274 before
        vent = r.t
        # from the vent on the smoke's law is unchanged
        self.near(r.run(120, lambda: r.v("sis_at401") >= 8.0) - vent, 42, msg="smoke 8")
        self.near(r.run(120, lambda: r.v("sif2_tripped")) - vent, 45, msg="SIF-2")
        self.assertEqual((r.v("mains_breaker"), r.v("load_powered"), r.v("ups_on_battery")), (0, 0, 0))
        self.near(r.run(120, lambda: r.v("sif2_release")) - vent, 75, msg="release")
        top = 0.0
        for _ in range(300):
            r.step()
            top = max(top, r.v("sis_at401"))
        self.assertAlmostEqual(top, 19.8, delta=0.1)
        self.near(r.run(600, lambda: r.v("sis_at401") < 8.0) - vent, 391, msg="smoke below 8")

    def test_sif_2_defeated_too(self):
        r = Rig()
        r.s7(sif1_trip_point=150.0, sif2_votes=3)
        r.heat()
        self.assertIsNotNone(r.run(2000, lambda: r.v("ups_battery_fault")))
        r.run(600)
        self.near(r.plant._tb, 30.0, delta=2.5, msg="10 min after the vent")                  # 31.2 before
        self.assertEqual((r.v("load_powered"), r.v("mains_breaker"), r.v("sif2_tripped")), (1, 1, 0))
        r.plant.set_grid(0, actor="utility")
        self.assertEqual(r.v("load_powered"), 0)                    # the next outage drops it at once

    def test_the_charger_cut_at_the_runaway(self):
        """A VRLA runaway is driven by the charge current: the charger cut at
        60 degC (a STOP: XY-301A off, BI-101 open) stops it, and the battery
        cools without venting."""
        r = Rig()
        r.s7(sif1_trip_point=150.0)
        r.heat()
        self.assertIsNotNone(r.run(2000, lambda: r.plant._runaway))
        r.key("PROGRAM")
        r.plant.sis_control("stop", source_ip=ATTACKER)             # charger off, BI-101 open
        self.assertEqual((r.v("ups_charger"), r.v("battery_isolator")), (0, 0))
        top = self.peak(r, 600)
        self.assertLess(top, CFG["physics"]["battery_vent_temp"])
        self.assertEqual((r.v("ups_battery_fault"), r.plant._failed), (0, False))
        self.assertLess(r.plant._tb, 45.0)

    # (trip point, the trip's time, T_b's peak) for a late SIF-1, BOOST and
    # the fan at 1%; a peak of None: the vent (at vent) comes first. The
    # times are the model's estimates (1261, 1273 and 1274 s before beta.2),
    # with a window of a fifth; the peaks the runaway's own
    LATE = ((60, 1400, 62.43, None), (66, 1415, 69.37, None), (68, None, None, 1420))

    def test_a_late_sif_1_saves_a_lead_acid_battery(self):
        """A SIF-1 trip point raised above the approved 45 degC: cutting the
        charger stops the runaway, so the battery is saved up to the point
        where the vent outruns the 5 s delay."""
        for setpoint, trip, top, vent in self.LATE:
            with self.subTest(setpoint=setpoint):
                r = self.rig()
                r.s7(sif1_trip_point=float(setpoint))
                r.heat()
                peak, vented, tripped = r.plant._tb, None, None
                for _ in range(2400):
                    r.step()
                    peak = max(peak, r.plant._tb)
                    if tripped is None and r.v("sif1_tripped"):
                        tripped = r.t
                    if vented is None and r.v("ups_battery_fault"):
                        vented = r.t
                if vent is None:
                    self.near(tripped, trip, delta=trip * 0.2, msg="SP %d trip" % setpoint)
                    self.assertAlmostEqual(peak, top, delta=0.5)
                    self.assertIsNone(vented)
                    self.assertEqual((r.v("ups_battery_fault"), r.v("sis_aah401"), r.v("sis_at401")), (0, 0, 0.0))
                else:
                    self.near(vented, vent, delta=vent * 0.2, msg="SP %d vent" % setpoint)
                    self.assertTrue(tripped is None or tripped > vented)

    def rig(self):
        return Rig()


class P6FigureTests(FigureTests):
    """FACILITY_BATTERY_HEAT_CAPACITY=150, through the environment override."""

    cfg = None

    def rig(self):
        if P6FigureTests.cfg is None:
            P6FigureTests.cfg = p6_config()           # loaded once: the YAML is large
        return Rig(cfg=P6FigureTests.cfg)

    def test_boost_and_the_fan_starved(self):
        r = self.rig()
        r.heat()
        self.near(r.run(900, lambda: r.v("temp_alarm")), 178, delta=12, msg="TAH-101")       # 175 before
        self.near(r.run(900, lambda: r.v("atm_thermal_shutdown")), 238, delta=15, msg="TSD")  # 226 before
        self.near(r.run(900, lambda: r.v("ups_battery_temp") >= 40.0), 240, delta=30, msg="TB 40")   # 238
        self.near(r.run(900, lambda: r.v("sif1_tripped")), 325, delta=50, msg="SIF-1 trip")         # 319
        for actual, expected in zip(r.channels(), (45.52, 45.02, 45.32)):
            self.assertAlmostEqual(actual, expected, delta=0.15)
        tripped = r.t
        reset = r.run(600, lambda: r.panel("reset", sif="SIF-1")[0] == "done")
        self.near(reset - tripped, 10, delta=5, msg="reset")
        self.near(r.run(900, lambda: r.v("sif1_tripped")) - reset, 60, delta=25, msg="trips again")   # 56

    def test_one_and_two_sensors_frozen(self):
        r = self.rig()
        r.s7(tt301a_force_value=25.0, tt301a_force=1)
        r.heat()
        self.near(r.run(900, lambda: r.v("sif1_tripped")), 332, delta=50, msg="trip")         # 324 before
        r = self.rig()
        r.s7(tt301a_force_value=25.0, tt301a_force=1, tt301b_force_value=25.0, tt301b_force=1)
        r.heat()
        self.near(r.run(900, lambda: r.v("sis_tda301c")), 113, delta=20, msg="TDA-301C")      # 111 before
        self.assertIsNone(r.run(400, lambda: r.v("sif1_tripped")))

    def test_sif_1_defeated_the_vent_and_sif_2(self):
        r = self.rig()
        r.s7(sif1_trip_point=150.0)
        r.heat()
        self.near(r.run(900, lambda: r.median() >= 45.0), 322, delta=50, msg="45 degC")        # 314 before
        self.near(r.run(900, lambda: r.plant._runaway), 460, delta=70, msg="runaway")          # 447 before
        vent = r.run(900, lambda: r.v("ups_battery_fault"))
        self.near(vent, 466, delta=70, msg="vent")                                             # 453 before
        self.near(r.run(900, lambda: r.v("sif2_tripped")) - vent, 45, msg="SIF-2")
        self.near(r.run(900, lambda: r.v("sif2_release")) - vent, 75, msg="release")

    def test_float_with_the_fan_starved_or_the_setpoint_high(self):
        r = self.rig()
        r.plant.write("fan_override", 1)
        self.near(self.peak(r, 3000), 31.4, delta=0.6, msg="peak")                             # 31.5 before
        self.assertEqual(r.v("sif1_tripped"), 0)

    def test_boost_with_the_fan_automatic(self):
        r = self.rig()
        r.plant.write("ups_charge_mode", 1)
        top = self.peak(r, 2700)
        r.plant.set_grid(0, actor="utility")
        top = max(top, self.peak(r, 120))
        r.plant.set_grid(1, actor="utility")
        self.near(max(top, self.peak(r, 900)), 27.75, delta=0.35, msg="outage peak")          # 27.6 before
        # on FLOAT at 150 J/K the battery takes a third of the 450 J/K's heat
        # from the warming enclosure: about 180 s and 242 s
        r = self.rig()
        r.plant.write("fan_override", 1)
        self.near(r.run(900, lambda: r.v("temp_alarm")), 180, delta=8, msg="FLOAT TAH-101")
        self.near(r.run(900, lambda: r.v("atm_thermal_shutdown")), 242, delta=8, msg="FLOAT TSD")

    # a late SIF-1 at 150 J/K: saved at 60 degC, not at 62 (the vent comes
    # before the trip); times the model's estimates (451 and 453 s before)
    LATE = ((60, 465, 66.33, None), (62, None, None, 467))

    # the 450 J/K cases with no P6 figure are not repeated
    test_at_rest_with_the_outage = test_a_one_hour_self_test = test_boost_at_each_setpoint = None
    test_after_the_trip_with_the_fan_back = test_the_enclosure_door_left_open = None
    test_sif_2_defeated_too = test_the_charger_cut_at_the_runaway = None


class BatteryTests(unittest.TestCase):
    def vent(self):
        r = Rig()
        r.s7(sif1_trip_point=150.0, sif2_votes=3)
        r.heat()
        r.run(2400, lambda: r.v("ups_battery_fault"))       # about 1400 s since beta.2 (1274 before)
        return r

    def test_the_vent(self):
        r = self.vent()
        self.assertEqual((r.v("ups_battery_fault"), r.v("ups_battery"), r.v("ups_charger")), (1, 0.0, 0))
        self.assertFalse(r.plant._runaway)
        smoke = r.plant._smoke
        r.run(60)
        self.assertGreater(r.plant._smoke, smoke)
        self.assertEqual((r.v("ups_battery"), r.v("ups_charger")), (0.0, 0))   # no more charging
        fault = r.events("ups_battery_fault")
        self.assertEqual([(e["actor"], e["source_ip"], e["simulated"]) for e in fault], [("plant", ATTACKER, False)])
        # it cools to the enclosure: with no heat of its own it follows the air, which ATM-001's
        # PC moves between about 28 and 31.5 degC as it cycles for heat, a few minutes behind it
        r.run(1200)
        air = []
        for _ in range(600):
            r.run(1)
            air.append(r.plant._te)
        self.assertEqual(r.plant.ledger["battery"]["heat"], 0.0)
        self.assertGreater(max(air) - min(air), 2.0)                     # the PC's thermal cycling
        self.assertGreater(r.plant._tb, min(air))
        self.assertLess(r.plant._tb, max(air))
        self.assertAlmostEqual(r.plant._tb, sum(air) / len(air), delta=0.8)

    def test_the_unavailable_battery(self):
        r = Rig()
        r.key("PROGRAM")
        r.plant.write("ups_test_seconds", 600)
        r.plant.write("ups_test", 1)
        self.assertEqual(r.v("ups_on_battery"), 1)
        r.plant.sis_control("stop", source_ip=ATTACKER)                 # BI-101 opens
        self.assertEqual((r.v("battery_isolator"), r.v("ups_test"), r.v("ups_on_battery"), r.v("load_powered"),
                          r.v("ups_charger")), (0, 0, 0, 1, 0))          # the test ended, back on the mains
        self.assertIsNone(r.plant.write("ups_test", 1))                 # refused: reads back IDLE
        self.assertEqual(r.v("ups_test"), 0)
        self.assertEqual(r.v("ups_runtime"), 0)
        soc = r.v("ups_battery")
        r.run(30)
        self.assertEqual(r.v("ups_battery"), soc)                       # neither charges nor discharges
        r.plant.set_grid(0, actor="utility")                            # the outage drops the load at once
        self.assertEqual((r.v("load_powered"), r.v("ups_on_battery")), (0, 0))
        drop = r.events("load_powered")[-1]
        self.assertEqual((drop["source_ip"], drop["simulated"]), (ATTACKER, False))   # the STOP, not the grid
        r.plant.set_grid(1, actor="utility")
        self.assertEqual(r.v("load_powered"), 1)

    def test_bi_101_follows_xy_301b(self):
        r = Rig()
        r.key("PROGRAM")
        r.plant.sis_control("stop", source_ip=ATTACKER)
        self.assertEqual((r.v("sif1_isolator_relay"), r.v("battery_isolator")), (0, 0))
        bi = r.events("battery_isolator")[-1]
        self.assertEqual((bi["actor"], bi["source_ip"], bi["operation"]), ("sis", ATTACKER, "set"))
        r.plant.sis_control("warm", source_ip=ATTACKER)
        r.run(4)
        self.assertEqual(r.v("battery_isolator"), 0)                    # SIF-1 comes up tripped
        r.panel("reset", sif="SIF-1")
        self.assertEqual((r.v("sif1_isolator_relay"), r.v("battery_isolator"), r.v("ups_charger")), (1, 1, 1))

    def test_the_battery_replaced(self):
        r = self.vent()
        self.assertFalse(r.plant.replace_battery() is False)
        self.assertEqual((r.v("ups_battery_fault"), r.v("ups_battery"), r.v("ups_charger")), (0, 100.0, 1))
        self.assertEqual(r.plant._tb, r.plant._te)                        # at the enclosure's air
        self.assertEqual(r.v("ups_battery_health"), 100.0)                # a new string
        self.assertFalse(r.plant.replace_battery())                     # nothing to replace
        replaced = r.events("ups_battery_fault")[-1]
        self.assertEqual((replaced["actor"], replaced["simulated"]), ("service-visit", True))

    def test_the_heat_detector(self):
        r = Rig()
        self.assertAlmostEqual(r.v("sis_tt401"), 18.4, delta=0.01)
        r.plant.write("fan_override", 1)
        top = 0.0
        for _ in range(1200):
            r.step()
            top = max(top, r.v("sis_tt401"))
            room = CFG["physics"]["plant_room_temp"]
            self.assertAlmostEqual(r.v("sis_tt401"), room + CFG["physics"]["heat_detector_coupling"]
                                   * (r.v("enclosure_temp") - room), delta=0.01)
        self.assertAlmostEqual(top, 19.35, delta=0.05)
        self.assertEqual(r.v("sis_tahh401"), 0)

    def test_the_points_only_the_plant_changes(self):
        r = Rig()
        for name in ("battery_isolator", "ups_charger", "ups_battery_fault", "sis_mode", "sis_cpu_switch",
                     "sif1_tripped", "sis_key", "suppression_pressure"):
            with self.assertRaises(PlantError, msg=name):
                r.plant.set_internal(name, 0)
        for name in ("sif1_trip_point", "sif1_bypass", "sif1_reset", "tt301a_force"):
            with self.assertRaises(PlantError, msg=name):
                r.plant.write(name, 1)


# -- the logic -------------------------------------------------------------

class LogicTests(unittest.TestCase):
    def test_a_channel_clears_only_below_its_hysteresis(self):
        """Noise at the trip point gives one rising edge per channel: a
        channel that votes clears only 0.5 degC (AAHH-401: 0.2 %/m) below its
        trip point (sis.logic, outside DB100), and still votes the moment its
        value reaches the trip point."""
        r = Rig()
        self.assertEqual([f.hysteresis for f in r.plant.sis.functions], [[0.5, 0.5, 0.5], [0.5, 0.2]])
        for value in (44.99, 45.0, 44.9, 45.05, 44.6, 44.95, 44.51, 45.02):
            r.plant.sis_inject("sis_tt301a", value)
            r.run(1)
        self.assertEqual([e["new_value"] for e in r.events("sis_tahh301a")], [1])     # one rising edge
        self.assertEqual(r.v("sis_tahh301a"), 1)
        r.plant.sis_inject("sis_tt301a", 44.5)                         # the band's edge: clears
        r.run(1)
        self.assertEqual([e["new_value"] for e in r.events("sis_tahh301a")], [1, 0])
        r.plant.sis_inject("sis_tt301a", 45.0)                         # at the trip point again: at once
        r.run(1)
        self.assertEqual(r.v("sis_tahh301a"), 1)
        r.plant.sis_inject("sis_tt301a", None)
        r.run(1)
        self.assertEqual(r.v("sis_tahh301a"), 0)
        # the smoke channel: held at 7.85, cleared at 7.79, before SIF-2's delay
        for value in (8.0, 7.85, 7.79):
            r.plant.sis_inject("sis_at401", value)
            r.run(1)
        self.assertEqual([e["new_value"] for e in r.events("sis_aahh401")], [1, 0])
        self.assertEqual(r.v("sif2_tripped"), 0)
        r.plant.sis_inject("sis_at401", None)
        self.assertEqual(r.v("sis_signature"), 0x0952ADB6)             # DB100 and its signature untouched

    def test_the_hysteresis_is_checked(self):
        for bad in ({"sis_tt301a": 0.5}, {"sis_tahh301a": -0.1}, {"sis_tahh301a": "wide"}, ["sis_tahh301a"]):
            cfg = copy.deepcopy(CFG)
            cfg["sis"]["logic"]["channel_hysteresis"] = bad
            with self.assertRaises(fconfig.ConfigError, msg=bad):
                fconfig.validate(cfg)
        cfg = copy.deepcopy(CFG)
        del cfg["sis"]["logic"]["channel_hysteresis"]                  # none: the channels clear at the trip point
        fconfig.validate(cfg)

    def test_2oo3(self):
        r = Rig()
        r.plant.sis_inject("sis_tt301a", 50.0)
        r.run(10)
        self.assertEqual((r.v("sis_tahh301a"), r.v("sif1_demand"), r.v("sif1_tripped")), (1, 0, 0))
        r.plant.sis_inject("sis_tt301b", 50.0)
        r.run(5)
        self.assertEqual((r.v("sif1_demand"), r.v("sif1_tripped")), (1, 0))
        r.run(1)
        self.assertEqual(r.v("sif1_tripped"), 1)                        # 5 s after the demand: the sixth scan
        self.assertEqual((r.v("sif1_charger_relay"), r.v("sif1_isolator_relay"), r.v("ups_charger"),
                          r.v("battery_isolator")), (0, 0, 0, 0))
        self.assertEqual(r.v("sif1_first_out"), 1)                      # TT-301A voted first

    def test_the_first_out_is_the_first_channel_to_vote(self):
        r = Rig()
        r.plant.sis_inject("sis_tt301c", 50.0)
        r.run(2)
        r.plant.sis_inject("sis_tt301a", 50.0)
        r.run(6)
        self.assertEqual(r.v("sif1_first_out"), 3)                      # TT-301C
        trip = r.events("sif1_tripped", "sis_trip")[0]
        self.assertEqual((trip["value"]["first_out"], trip["value"]["votes"], trip["value"]["sif"]),
                         ("TT-301C", "2oo3", "SIF-1"))
        self.assertEqual(sorted(trip["value"]["channels"]), ["TT-301A", "TT-301B", "TT-301C"])

    def test_the_delay_is_an_on_delay(self):
        # the demand must have stood SIF-1.DLY (5) seconds: a break starts it again
        r = Rig()
        for name in ("sis_tt301a", "sis_tt301b"):
            r.plant.sis_inject(name, 50.0)
        r.run(5)
        r.plant.sis_inject("sis_tt301b", None)
        r.run(1)
        r.plant.sis_inject("sis_tt301b", 50.0)
        demand = r.run(5, lambda: r.v("sif1_demand"))
        r.run(4)
        self.assertEqual(r.v("sif1_tripped"), 0)
        self.assertEqual(r.run(5, lambda: r.v("sif1_tripped")) - demand, 5)   # 5 s after the demand
        # SIF-2 likewise, 3 s
        r = Rig()
        r.plant.sis_inject("sis_at401", 13.0)
        demand = r.run(5, lambda: r.v("sif2_demand"))
        self.assertEqual(r.run(10, lambda: r.v("sif2_tripped")) - demand, 3)
        trip, demanded = r.events("sif2_tripped", "sis_trip")[0], r.events("sif2_demand", "sis_demand")[0]
        self.assertEqual((trip["new_value"], demanded["new_value"]), (1, 1))

    def test_the_trip_latches(self):
        r = Rig()
        for name in ("sis_tt301a", "sis_tt301b"):
            r.plant.sis_inject(name, 50.0)
        r.run(6)
        for name in ("sis_tt301a", "sis_tt301b"):
            r.plant.sis_inject(name, None)
        r.run(30)
        self.assertEqual((r.v("sif1_tripped"), r.v("sif1_demand")), (1, 0))

    def test_every_setting_has_its_effect(self):
        def trips(seconds=10, **settings):
            r = Rig()
            r.s7(**settings)
            return r.run(seconds, lambda: r.v("sif1_tripped")), r

        # trip points: at or below the range's bottom every channel votes; above it, NaN, +inf blind
        self.assertEqual(trips(sif1_trip_point=0.0)[0], 6)              # a false trip after the delay
        self.assertEqual(trips(sif1_trip_point=-INF)[0], 6)
        for blind in (150.0, NAN, INF):
            t, r = trips(30, sif1_trip_point=blind)
            self.assertIsNone(t, blind)
            r.plant.sis_inject("sis_tt301a", 99.0)
            r.plant.sis_inject("sis_tt301b", 99.0)
            self.assertIsNone(r.run(10, lambda: r.v("sif1_tripped")), blind)
            r.s7(tt301a_force_value=200.0, tt301a_force=1, tt301b_force_value=200.0, tt301b_force=1)
            self.assertIsNotNone(r.run(10, lambda: r.v("sif1_tripped")), blind)   # only a BAD channel votes
        # votes: 0 or less always met, 1 1oo3, 3 3oo3, 4 never
        for votes in (-1, 0):
            self.assertEqual(trips(sif1_votes=votes)[0], 6, votes)
        for votes, injected, expected in ((1, 1, True), (3, 2, False), (3, 3, True), (4, 3, False)):
            r = Rig()
            r.s7(sif1_votes=votes)
            for name in ("sis_tt301a", "sis_tt301b", "sis_tt301c")[:injected]:
                r.plant.sis_inject(name, 50.0)
            self.assertEqual(r.run(10, lambda: r.v("sif1_tripped")) is not None, expected, (votes, injected))
        # delays: an on-delay; 0 or less trips on the first scan with demand, 1 a
        # second later; 32767 in effect never
        for delay, tripped in ((-5, 1), (0, 1), (1, 2), (2, 3)):
            r = Rig()
            r.s7(sif1_delay=delay)
            r.plant.sis_inject("sis_tt301a", 50.0)
            r.plant.sis_inject("sis_tt301b", 50.0)
            self.assertEqual(r.run(10, lambda: r.v("sif1_tripped")), tripped, delay)
        r = Rig()
        r.s7(sif1_delay=32767)
        r.plant.sis_inject("sis_tt301a", 50.0)
        r.plant.sis_inject("sis_tt301b", 50.0)
        self.assertIsNone(r.run(120, lambda: r.v("sif1_tripped")))
        # TDA-301.SP: below 0 all three deviate; 0 the outer two; NaN never
        for limit, flags in ((-1.0, (1, 1, 1)), (0.0, (1, 1, 0)), (NAN, (0, 0, 0)), (INF, (0, 0, 0))):
            r = Rig()
            r.s7(sif1_deviation_limit=limit)
            r.run(31)
            self.assertEqual((r.v("sis_tda301a"), r.v("sis_tda301b"), r.v("sis_tda301c")), flags, limit)
            self.assertEqual(r.v("sis_healthy"), 0 if any(flags) else 1, limit)
            self.assertEqual(r.v("sif1_tripped"), 0, limit)               # the vote is unchanged
        # a force value that is not a number: BAD, it votes and lights SF
        r = Rig()
        r.s7(tt301c_force_value=NAN, tt301c_force=1)
        r.run(2)
        self.assertEqual((r.v("sis_tahh301c"), r.v("sis_healthy"), r.state()["leds"]["SF"]), (1, 0, (1, 0)))
        self.assertIn(0xA332, r.ids())

    def test_the_suppression_delay_and_the_bypass_limit(self):
        for delay in (0, -5):
            r = Rig()
            r.s7(suppression_delay=delay)
            r.plant.sis_inject("sis_at401", 13.0)
            tripped = r.run(10, lambda: r.v("sif2_tripped"))
            self.assertEqual((r.v("sif2_release"), r.v("suppression_countdown")), (1, 0), delay)
            self.assertEqual(r.events("sif2_tripped")[0]["new_value"], 1)
            self.assertEqual(tripped, 4)                                  # XY-401B in the trip's own scan
            self.assertNotIn(0xA321, r.ids())                            # no pre-discharge: no warning
        for limit, left in ((-5, -1), (0, -1), (1, 1)):
            r = Rig()
            r.s7(sis_bypass_limit=limit)
            r.s7(sif1_bypass=1)
            self.assertEqual(r.v("sif1_bypass_left"), left, limit)
            bypass = r.events("sif1_bypass", "sis_bypass")[0]
            self.assertEqual(bypass["value"]["limit_seconds"], max(0, limit))
            r.run(1)
            self.assertEqual(r.v("sif1_bypass"), 0 if limit == 1 else 1, limit)

    def test_every_reset_result(self):
        r = Rig()
        self.assertEqual(r.panel("reset", sif="SIF-1"), ("refused", "not tripped"))
        self.assertEqual(r.v("sis_command_result"), 3)
        for name in ("sis_tt301a", "sis_tt301b"):
            r.plant.sis_inject(name, 50.0)
        r.run(6)
        self.assertEqual(r.panel("reset", sif="SIF-1"), ("refused", "cause present"))
        self.assertEqual(r.v("sis_command_result"), 2)
        self.assertIn(0xA202, r.ids())
        r.plant.sis_inject("sis_tt301b", 43.5)                          # within the reset band: still present
        self.assertEqual(r.panel("reset", sif="SIF-1"), ("refused", "cause present"))
        r.plant.sis_inject("sis_tt301b", 42.5)
        self.assertEqual(r.panel("reset", sif="SIF-1"), ("done", None))
        self.assertEqual((r.v("sif1_tripped"), r.v("sif1_first_out"), r.v("sis_command_result")), (0, 0, 1))
        self.assertIn(0xA201, r.ids())
        # bypassed, a reset is allowed with the cause present
        r.plant.sis_inject("sis_tt301b", 50.0)
        r.run(5)
        r.panel("bypass", sif="SIF-1", value=True)
        self.assertEqual(r.panel("reset", sif="SIF-1"), ("done", None))
        # not in RUN
        r.key("PROGRAM")
        r.plant.sis_control("stop")
        self.assertEqual(r.panel("reset", sif="SIF-1"), ("refused", "cpu not in RUN"))
        self.assertEqual(r.v("sis_command_result"), 5)

    def test_db2_commands_are_changes_of_a_bit(self):
        r = Rig()
        r.run(2)
        ids, cmdr = r.ids(), r.v("sis_command_result")
        before = len(r.changes)
        self.assertEqual(r.s7(sif1_reset=0, sif2_reset=0, sif1_bypass=0, sif2_bypass=0),
                         {"sif1_reset": "same", "sif2_reset": "same", "sif1_bypass": "same", "sif2_bypass": "same"})
        self.assertEqual((len(r.changes), r.ids(), r.v("sis_command_result")), (before, ids, cmdr))
        # db_write_bool(2, 0, 2, True): the byte read and written back with bit 2 set
        self.assertEqual(r.s7(sif1_reset=0, sif2_reset=0, sif1_bypass=1, sif2_bypass=0),
                         {"sif1_reset": "same", "sif2_reset": "same", "sif1_bypass": "ok", "sif2_bypass": "same"})
        self.assertEqual((r.v("sif1_bypass"), r.v("sif2_bypass"), r.v("sis_bypassed")), (1, 0, 1))
        self.assertEqual(r.s7(sif1_bypass=1), {"sif1_bypass": "same"})
        # in STOP: refused (CPU NOT IN RUN), but a bypass's removal is accepted
        r.key("PROGRAM")
        r.plant.sis_control("stop")
        self.assertEqual(r.s7(sif2_bypass=1), {"sif2_bypass": "refused"})
        self.assertEqual((r.v("sif2_bypass"), r.v("sis_command_result")), (0, 5))
        self.assertEqual(r.s7(sif1_reset=1), {"sif1_reset": "refused"})
        self.assertEqual(r.s7(sif1_bypass=0), {"sif1_bypass": "ok"})
        self.assertEqual(r.v("sif1_bypass"), 0)

    def test_bypass_set_removal_expiry_and_no_limit(self):
        r = Rig()
        r.s7(sis_bypass_limit=20)
        self.assertEqual(r.s7(sif1_bypass=1), {"sif1_bypass": "ok"})
        self.assertIn(0xA303, r.ids())
        r.run(5)
        self.assertEqual(r.v("sif1_bypass_left"), 15)
        r.run(15)
        self.assertEqual((r.v("sif1_bypass"), r.v("sif1_bypass_left"), r.v("sis_bypassed")), (0, 0, 0))
        self.assertIn(0xA204, r.ids())
        expired = r.events("sif1_bypass")[-1]
        self.assertEqual((expired["actor"], expired["value"]["action"]), ("sis", "expired"))
        r.s7(sis_bypass_limit=0)
        r.panel("bypass", sif="SIF-2", value=True)
        self.assertEqual(r.v("sif2_bypass_left"), -1)
        r.run(2000)
        self.assertEqual(r.v("sif2_bypass"), 1)                       # no limit
        r.panel("bypass", sif="SIF-2", value=False)
        self.assertEqual(r.v("sif2_bypass"), 0)
        self.assertIn(0xA213, r.ids())
        removed = r.events("sif2_bypass")[-1]
        self.assertEqual((removed["actor"], removed["protocol"], removed["source_ip"], removed["value"]["action"]),
                         ("hmi", "local", BROWSER, "off"))

    def test_a_demand_while_bypassed_and_the_trip_held_back(self):
        r = Rig()
        r.s7(sif1_bypass=1)
        r.s7(tt301a_force_value=50.0, tt301a_force=1, tt301b_force_value=50.0, tt301b_force=1)
        r.run(30)
        self.assertEqual((r.v("sif1_demand"), r.v("sif1_tripped")), (1, 0))
        self.assertEqual(r.ids().count(0xA305), 1)
        self.assertEqual(r.ids().count(0xA306), 1)                    # once per demand
        demand = r.events("sif1_demand", "sis_demand")[0]
        self.assertEqual(demand["value"], {"sif": "SIF-1", "bypassed": True})
        r.s7(tt301b_force=0)
        r.run(2)
        r.s7(tt301b_force=1)
        r.run(10)
        self.assertEqual(r.ids().count(0xA306), 2)                    # a new demand
        # the bypass removed with the demand standing: it trips at the next scan
        r.s7(sif1_bypass=0)
        r.run(1)
        self.assertEqual(r.v("sif1_tripped"), 1)
        # an injection comes off the moment its function's bypass ends
        r2 = Rig()
        r2.s7(sif1_bypass=1)
        r2.plant.sis_inject("sis_tt301a", 50.0)
        r2.plant.sis_inject("sis_tt301b", 50.0)
        r2.run(10)
        r2.s7(sif1_bypass=0)
        self.assertEqual(r2.plant.sis.injections, {})
        r2.run(10)
        self.assertEqual(r2.v("sif1_tripped"), 0)

    def test_forces_and_injections(self):
        r = Rig()
        r.s7(tt301a_force_value=25.0, tt301a_force=1)
        self.assertEqual((r.v("sis_force_active"), r.state()["leds"]["FRCE"]), (1, (1, 0)))   # at once
        self.assertIn(0xA333, r.ids())
        r.run(1)
        self.assertEqual(r.v("sis_tt301a"), 25.0)                     # DB1: the force
        self.assertAlmostEqual(r.state()["field"]["sis_tt301a"], 22.59, places=2)   # the I area: the field
        r.s7(tt301a_force=0)
        self.assertEqual(r.v("sis_force_active"), 0)
        self.assertIn(0xA233, r.ids())
        # an injection shows in DB1 and the I area alike, with no FRCE
        r.plant.sis_inject("sis_tt301b", 30.0)
        r.run(1)
        self.assertEqual((r.v("sis_tt301b"), r.state()["field"]["sis_tt301b"], r.v("sis_force_active")),
                         (30.0, 30.0, 0))
        # a force outranks an injection
        r.s7(tt301b_force=1)
        r.run(1)
        self.assertEqual(r.v("sis_tt301b"), 25.0)
        force = r.events("tt301b_force")[0]
        self.assertEqual((force["operation"], force["value"], force["actor"], force["protocol"]),
                         ("sis_force", {"channel": "TT-301B"}, "external", "s7"))

    def test_sif_2s_sequence(self):
        r = Rig()
        r.plant.sis_inject("sis_at401", 13.0)
        self.assertEqual(r.run(5, lambda: r.v("sif2_tripped")), 4)    # 3 s after the demand
        self.assertEqual((r.v("sif2_cb_trip"), r.v("sif2_sounder"), r.v("mains_breaker"), r.v("suppression"),
                          r.v("suppression_countdown")), (1, 1, 0, 1, 30))
        self.assertEqual(r.v("sif2_first_out"), 2)                    # AT-401
        self.assertIsNone(r.plant.write("mains_breaker", 1, protocol="modbus", source_ip=ATTACKER))
        self.assertEqual(r.v("mains_breaker"), 0)                    # trip-free
        r.run(10)
        self.assertEqual(r.v("suppression_countdown"), 20)
        # a bypass during the pre-discharge stops it; the trip stays latched
        r.panel("bypass", sif="SIF-2", value=True)
        self.assertEqual((r.v("suppression"), r.v("suppression_countdown"), r.v("sif2_tripped"),
                          r.v("mains_breaker")), (0, 0, 1, 0))
        self.assertIn(0xA221, r.ids())
        r.run(40)
        self.assertEqual(r.v("sif2_release"), 0)
        # the bypass ends with the trip latched: the pre-discharge starts again from the full delay
        r.panel("bypass", sif="SIF-2", value=False)
        r.run(1)
        self.assertEqual((r.v("suppression"), r.v("suppression_countdown")), (1, 30))
        released = r.run(40, lambda: r.v("sif2_release"))
        self.assertIsNotNone(released)
        self.assertEqual((r.v("suppression_pressure"), r.v("suppression")), (0, 1))   # during the pulse
        r.run(2)
        self.assertEqual((r.v("sif2_release"), r.v("suppression_pressure"), r.v("suppression")), (0, 1, 2))
        self.assertEqual(r.v("sif2_sounder"), 1)                      # still sounding: GAS DISCHARGED
        # released once: reset, a later trip opens CB-101 and sounds only
        r.plant.sis_inject("sis_at401", None)
        r.run(1)
        self.assertEqual(r.panel("reset", sif="SIF-2"), ("done", None))
        self.assertEqual((r.v("sif2_cb_trip"), r.v("sif2_sounder"), r.v("mains_breaker"), r.v("suppression")),
                         (0, 0, 0, 2))                               # CB-101 stays open until closed
        self.assertIsNotNone(r.plant.write("mains_breaker", 1, protocol="modbus"))
        r.plant.sis_inject("sis_at401", 13.0)
        r.run(40)
        self.assertEqual((r.v("sif2_tripped"), r.v("mains_breaker"), r.v("suppression")), (1, 0, 2))
        self.assertEqual([c.new for c in r.of("sif2_release")], [1, 0])
        # the technician recharges the cylinder
        self.assertTrue(r.plant.recharge_suppression())
        self.assertEqual((r.v("suppression_pressure"), r.v("suppression")), (0, 0))

    def test_a_reset_during_the_pre_discharge(self):
        r = Rig()
        r.plant.sis_inject("sis_at401", 13.0)
        r.run(10)
        r.plant.sis_inject("sis_at401", None)
        r.run(1)
        self.assertEqual(r.panel("reset", sif="SIF-2"), ("done", None))
        self.assertEqual((r.v("suppression"), r.v("suppression_countdown"), r.v("mains_breaker"),
                          r.v("suppression_pressure")), (0, 0, 0, 0))
        r.run(40)
        self.assertEqual(r.v("sif2_release"), 0)

    def test_stop_and_what_plc_01_reads(self):
        r = Rig()
        r.s7(sif1_bypass=1)
        r.plant.sis_inject("sis_at401", 13.0)
        r.run(4)
        self.assertEqual([r.v(n) for n in ("sis_healthy", "sif1_tripped", "sif2_tripped", "sis_bypassed",
                                           "sif2_demand")], [1, 0, 1, 1, 1])
        r.key("PROGRAM")
        self.assertEqual(r.plant.sis_control("stop", source_ip=ATTACKER), "ok")
        self.assertEqual(r.state()["mode"], "STOP")
        q = {n: r.v(n) for n in r.plant.sis.q_points}
        self.assertEqual(set(q.values()), {0})                        # every output de-energised
        self.assertEqual([r.v(n) for n in ("sis_healthy", "sif1_tripped", "sif2_tripped", "sis_bypassed",
                                           "sif2_demand")], [0, 0, 0, 0, 0])
        self.assertEqual((r.v("suppression"), r.v("ups_charger"), r.v("battery_isolator")), (0, 0, 0))
        self.assertIn(0x4304, r.ids())
        mode = r.events("sis_mode")[-1]
        self.assertEqual((mode["actor"], mode["protocol"], mode["source_ip"], mode["new_value"]),
                         ("external", "s7", ATTACKER, 0))
        relay = r.events("sif2_tripped")[-1]
        self.assertEqual((relay["operation"], relay["actor"], relay["source_ip"]), ("set", "sis", ATTACKER))
        # SIF-2 cannot act; CB-101 can now be closed
        self.assertIsNotNone(r.plant.write("mains_breaker", 1, protocol="modbus"))
        r.run(60)
        self.assertEqual((r.v("mains_breaker"), r.v("sif2_release"), r.v("sif2_sounder")), (1, 0, 0))
        # DB1 is held: the heartbeat does not move; the key and the signature stay live
        hb, scan = r.v("sis_heartbeat"), r.state()["scan"]
        r.s7(sif1_trip_point=46.0)
        r.run(5)
        self.assertEqual((r.v("sis_heartbeat"), r.state()["scan"]), (hb, scan))
        self.assertNotEqual(r.v("sis_signature"), 0x0952ADB6)
        self.assertEqual(r.plant.sis_control("stop"), "already")

    def test_startup_and_the_restarts(self):
        r = Rig()
        r.key("PROGRAM")
        r.s7(sif2_bypass=1, sif1_trip_point=47.0)
        r.plant.sis_control("stop")
        self.assertEqual(r.plant.sis_control("warm", source_ip=ATTACKER), "ok")
        state = r.state()
        self.assertEqual((state["mode"], state["leds"]["RUN"], state["leds"]["STOP"]), ("STARTUP", (1, 1), (1, 0)))
        self.assertEqual(r.v("sif2_bypass"), 0)                       # every bypass removed
        self.assertEqual(r.plant.sis_control("warm"), "already")
        r.run(2)
        self.assertEqual(set(r.v(n) for n in r.plant.sis.q_points), {0})
        r.run(1)
        self.assertEqual(r.state()["mode"], "RUN")
        self.assertEqual((r.v("sif1_tripped"), r.v("sif1_first_out"), r.v("sif2_tripped")), (1, 4, 0))
        trip = r.events("sif1_tripped", "sis_trip")[-1]
        self.assertEqual((trip["value"]["first_out"], trip["source_ip"]), ("RESTART", ATTACKER))
        self.assertEqual(r.v("sif1_trip_point"), 47.0)                # a warm restart keeps DB100
        # a cold restart: DB100 from load memory (a write lost), the heartbeat from 0
        r.panel("reset", sif="SIF-1")
        r.s7(tt301a_force=1)
        r.plant.sis_control("stop")
        self.assertEqual(r.plant.sis_control("cold"), "ok")
        self.assertEqual(r.v("sif1_trip_point"), 45.0)
        self.assertEqual((r.v("tt301a_force"), r.v("sis_force_active")), (0, 0))   # a force goes with a cold one
        self.assertIn(0xA233, r.ids())
        self.assertEqual(r.v("sis_heartbeat"), 0)
        restart = next(e for e in r.state()["diagnostic"] if e["id"] == 0x4301)
        self.assertEqual(restart["info1"], 3)                         # cold
        r.run(4)
        # a download is kept by a cold restart
        values = dict(r.state()["load_memory"], sif1_trip_point=52.0)
        self.assertEqual(r.plant.sis_download(values), "ok")
        r.plant.sis_control("stop")
        r.plant.sis_control("cold")
        r.run(4)
        self.assertEqual(r.v("sif1_trip_point"), 52.0)

    def test_the_cpu_switch(self):
        for key in ("RUN", "PROGRAM", "REMOTE"):
            with self.subTest(key=key):
                r = Rig()
                r.key(key)
                self.assertEqual(r.panel("cpu", value="STOP"), ("done", None))
                self.assertEqual((r.state()["mode"], r.state()["cpu_switch"]), ("STOP", "STOP"))
                self.assertIn(0x4303, r.ids())
                r.key("PROGRAM")
                self.assertEqual(r.plant.sis_control("warm"), "switch")   # held against S7
                self.assertEqual(r.state()["mode"], "STOP")
                r.key(key)
                self.assertEqual(r.panel("cpu", value="RUN"), ("done", None))
                self.assertEqual(r.state()["mode"], "STARTUP")
                restart = next(e for e in r.state()["diagnostic"] if e["id"] == 0x4301)
                self.assertEqual(restart["info1"], 1)                 # warm
                r.run(3)
                self.assertEqual(r.state()["mode"], "RUN")
                switch = r.events("sis_cpu_switch", "sis_switch")
                self.assertEqual([(e["actor"], e["source_ip"]) for e in switch], [("hmi", BROWSER)] * 2)
                self.assertEqual(r.panel("cpu", value="SIDEWAYS"), ("rejected", "bad request"))

    def test_the_leds(self):
        r = Rig()
        self.assertEqual(r.state()["leds"], {"SF": (0, 0), "BF1": (0, 0), "FRCE": (0, 0), "RUN": (1, 0),
                                             "STOP": (0, 0)})
        r.s7(tt301a_force_value=200.0, tt301a_force=1)
        r.run(1)
        self.assertEqual(r.state()["leds"]["SF"], (1, 0))
        r.panel("cpu", value="STOP")
        leds = r.state()["leds"]
        self.assertEqual((leds["RUN"], leds["STOP"], leds["SF"], leds["FRCE"]), ((0, 0), (1, 0), (1, 0), (1, 0)))
        r.s7(tt301a_force=0)
        self.assertEqual(r.state()["leds"]["FRCE"], (0, 0))           # FRCE in any mode; SF held

    def test_the_heartbeat_and_the_scan_count(self):
        r = Rig()
        r.run(10)
        self.assertEqual((r.v("sis_heartbeat"), r.state()["scan"]), (10, 10))
        r.plant._values["sis_heartbeat"] = 65535
        r.run(1)
        self.assertEqual(r.v("sis_heartbeat"), 0)                     # it wraps
        r.panel("cpu", value="STOP")
        r.run(5)
        self.assertEqual((r.v("sis_heartbeat"), r.state()["scan"]), (0, 11))
        r.panel("cpu", value="RUN")
        r.run(5)
        self.assertEqual(r.state()["scan"], 14)                      # STARTUP does not scan; never reset

    def test_the_signature(self):
        self.assertEqual(sismod.parameter_signature({}, CFG["points"], 28), 0x0952ADB6)
        body = sismod.encode(CFG["points"], {}, 100, 28)
        self.assertEqual(body.hex(), "423400000002000540400000426400004100000000010003001e0708")
        self.assertEqual(zlib.crc32(body), 156413366)
        r = Rig()
        self.assertEqual((r.v("sis_signature"), r.state()["approved_signature"]), (0x0952ADB6, 0x0952ADB6))
        r.s7(tt301a_force=1, at401_force_value=3.0)
        self.assertEqual(r.v("sis_signature"), 0x0952ADB6)            # forces are not in it
        r.s7(sif2_delay=2)
        changed = r.v("sis_signature")
        self.assertNotEqual(changed, 0x0952ADB6)
        sig = r.events("sis_signature")[-1]
        self.assertEqual((sig["operation"], sig["value"], sig["actor"], sig["source_ip"]),
                         ("sis_signature", {"approved": 0x0952ADB6}, "sis", ATTACKER))
        self.assertEqual(r.v("sis_signature"), sismod.parameter_signature(
            {n: r.v(n) for n in r.plant.sis.db100_points}, CFG["points"], 28))

    def test_one_request_one_lock_hold_one_signature_change(self):
        r = Rig()
        before = len(r.of("sis_signature"))
        results = r.s7(sif1_trip_point=60.0, sif1_votes=3, sif1_delay=9, sif1_bypass=1, sif1_reset=0,
                       sis_command_result=4, sis_key=1, sif1_tripped=1, nonsense=1)
        self.assertEqual(results, {"sif1_trip_point": "ok", "sif1_votes": "ok", "sif1_delay": "ok",
                                   "sif1_bypass": "ok", "sif1_reset": "same", "sis_command_result": "readonly",
                                   "sis_key": "readonly", "sif1_tripped": "readonly", "nonsense": "unknown"})
        self.assertEqual(len(r.of("sis_signature")) - before, 1)
        self.assertEqual((r.v("sis_key"), r.v("sif1_tripped")), (2, 0))
        # the plant's lock is held for the whole request: a scan cannot run in the middle
        seen = []
        r.plant.add_listener(lambda c: seen.append(r.plant._lock._is_owned()))
        r.s7(sif2_heat_trip=58.0, sif2_votes=2)
        self.assertTrue(seen and not any(seen))                       # listeners after the lock is released

    def test_the_diagnostic_buffer(self):
        r = Rig()
        first = r.state()["diagnostic"]
        self.assertEqual([e["id"] for e in first], [0x4302, 0x4301])  # the cold start at power-up
        self.assertEqual(first[1]["info1"], 3)
        r.key("PROGRAM")
        entry = r.state()["diagnostic"][0]
        self.assertEqual((entry["id"], entry["info1"], entry["info2"]), (0xA241, 1, 0))
        self.assertEqual(entry["time"], WALL + r.now)
        r.s7(sif1_delay=6)
        entry = r.state()["diagnostic"][0]
        self.assertEqual((entry["id"], entry["info2"]), (0xA242, 6))
        for _ in range(100):
            r.key("RUN")
            r.key("REMOTE")
        self.assertEqual(len(r.state()["diagnostic"]), CFG["sis"]["logic"]["diagnostic_entries"])
        self.assertEqual(set(e["id"] for e in r.state()["diagnostic"]), {0xA241})
        self.assertTrue(set(sismod.DIAG.values()) <= set(CFG["sis"]["diagnostic_events"]))

    def test_the_final_elements_win(self):
        r = Rig()
        r.plant.sis_inject("sis_at401", 13.0)
        r.run(4)
        for protocol in ("modbus", "bacnet", "mqtt", "local"):
            self.assertIsNone(r.plant.write("mains_breaker", 1, protocol=protocol))
        self.assertEqual(r.v("mains_breaker"), 0)
        self.assertFalse(r.events("mains_breaker", "set") and [e for e in r.events("mains_breaker")
                                                             if e["new_value"] == 1])
        for name in ("sif1_charger_relay", "sif1_isolator_relay", "battery_isolator", "sif2_release", "ups_charger"):
            with self.assertRaises(PlantError, msg=name):
                r.plant.write(name, 1)
            with self.assertRaises(PlantError, msg=name):
                r.plant.set_internal(name, 1)
        opened = r.events("mains_breaker")[0]
        self.assertEqual((opened["actor"], opened["protocol"], opened["new_value"]), ("sis", "internal", 0))

    def test_the_door_lamp_outputs(self):
        """Q1.2 to Q1.5 light the door's BYPASS and NORMAL lamps: BYPASS while
        the function is bypassed, NORMAL while it is not, whatever has
        tripped; like every output they are off in STOP and STARTUP. QB0 and
        QB1 as an S7 client reads them, in each state."""
        r = Rig()
        lamps = ("sif1_bypass_lamp", "sif1_normal_lamp", "sif2_bypass_lamp", "sif2_normal_lamp")
        smap = S7Map(CFG["points"], CFG["sis"])

        def seen():
            state = r.state()
            q = smap.images(state["values"], state["field"])[("Q", None)]
            return tuple(r.v(n) for n in lamps), bytes(q[:2]).hex()

        # at rest: NORMAL lit for both, and nothing logged for them (the quiet start)
        self.assertEqual(seen(), ((0, 1, 0, 1), "2328"))
        self.assertEqual([e for e in r.cap.events if e.get("point") in lamps], [])
        for name in lamps:
            with self.assertRaises(PlantError, msg=name):
                r.plant.write(name, 1)
        # a bypass at the cabinet: SIF-1's BYPASS lit, its NORMAL dark, at once
        self.assertEqual(r.panel("bypass", sif="SIF-1", value=1), ("done", None))
        self.assertEqual(seen(), ((1, 0, 0, 1), "2325"))
        lit = r.events("sif1_bypass_lamp")[-1]
        self.assertEqual((lit["operation"], lit["actor"], lit["protocol"], lit["source_ip"], lit["simulated"],
                          lit["new_value"]), ("set", "sis", "internal", BROWSER, False, 1))
        self.assertEqual(r.events("sif1_normal_lamp")[-1]["new_value"], 0)
        self.assertEqual(r.panel("bypass", sif="SIF-1", value=0), ("done", None))
        self.assertEqual(seen(), ((0, 1, 0, 1), "2328"))
        # a bypass over S7 on SIF-2, then its expiry: SIS-01 removes it
        r.s7(sis_bypass_limit=2)
        r.run(1)
        self.assertEqual(r.s7(sif2_bypass=1), {"sif2_bypass": "ok"})
        self.assertEqual(seen(), ((0, 1, 1, 0), "2319"))
        self.assertEqual(r.events("sif2_bypass_lamp")[-1]["source_ip"], ATTACKER)
        r.run(3)
        self.assertEqual(seen(), ((0, 1, 0, 1), "2328"))
        self.assertEqual(r.events("sif2_normal_lamp")[-1]["actor"], "sis")
        r.s7(sis_bypass_limit=1800)
        # SIF-1 tripped: the trip relay (TRIPPED and RESET) and the outputs, the lamps unchanged
        r.plant.sis_inject("sis_tt301a", 50.0)
        r.plant.sis_inject("sis_tt301b", 50.0)
        r.run(6)
        self.assertEqual(r.v("sif1_tripped"), 1)
        self.assertEqual(seen(), ((0, 1, 0, 1), "6028"))
        # bypassed while tripped: the lamp's change is the bypass's, not the trip's
        r.panel("bypass", sif="SIF-1", value=1)
        self.assertEqual(seen(), ((1, 0, 0, 1), "6025"))
        self.assertEqual(r.events("sif1_bypass_lamp")[-1]["source_ip"], BROWSER)
        r.panel("bypass", sif="SIF-1", value=0)
        r.plant.sis_inject("sis_tt301a", None)
        r.plant.sis_inject("sis_tt301b", None)
        r.run(1)
        self.assertEqual(r.panel("reset", sif="SIF-1"), ("done", None))
        self.assertEqual(seen(), ((0, 1, 0, 1), "2328"))
        # SIF-2 tripped and discharged: CB-101's coil, the sounder, the relays,
        # the fire alarm and the release panel's released contact (Q1.7)
        r.plant.sis_inject("sis_at401", 13.0)
        self.assertIsNotNone(r.run(60, lambda: r.v("suppression") == 2))
        self.assertEqual(seen(), ((0, 1, 0, 1), "b7aa"))
        r.plant.sis_inject("sis_at401", None)
        r.run(1)
        self.assertEqual(seen(), ((0, 1, 0, 1), "b7a8"))
        self.assertEqual(r.panel("reset", sif="SIF-2"), ("done", None))
        # a bypass, then STOP: every output off, every door lamp dark, by the STOP
        r.panel("bypass", sif="SIF-2", value=1)
        r.key("PROGRAM")
        self.assertEqual(r.plant.sis_control("stop", source_ip=ATTACKER), "ok")
        self.assertEqual(seen(), ((0, 0, 0, 0), "0000"))
        dark = r.events("sif2_bypass_lamp")[-1]
        self.assertEqual((dark["new_value"], dark["actor"], dark["source_ip"]), (0, "sis", ATTACKER))
        self.assertEqual(r.v("sif2_bypass"), 1)                       # the bit stays; its lamp is dark
        r.run(5)
        self.assertEqual(seen(), ((0, 0, 0, 0), "0000"))
        # a warm restart: dark through STARTUP, then SIF-1 tripped (RESTART),
        # NORMAL lit, and SUP-401.REL again: the cylinder is still empty
        self.assertEqual(r.plant.sis_control("warm", source_ip=BROWSER), "ok")
        self.assertEqual(seen(), ((0, 0, 0, 0), "0000"))
        r.run(2)
        self.assertEqual((r.state()["mode"], seen()), ("STARTUP", ((0, 0, 0, 0), "0000")))
        r.run(1)
        self.assertEqual((r.state()["mode"], seen()), ("RUN", ((0, 1, 0, 1), "60a8")))
        relit = r.events("sif1_normal_lamp")[-1]
        self.assertEqual((relit["new_value"], relit["actor"], relit["source_ip"]), (1, "sis", BROWSER))
        # a cold restart the same way
        r.panel("reset", sif="SIF-1")
        r.plant.sis_control("stop")
        self.assertEqual(seen(), ((0, 0, 0, 0), "0000"))
        self.assertEqual(r.plant.sis_control("cold"), "ok")
        r.run(3)
        self.assertEqual((r.state()["mode"], seen()), ("RUN", ((0, 1, 0, 1), "60a8")))
        # the CPU switch: STOP dark, back to RUN lit again
        r.panel("cpu", value="STOP")
        self.assertEqual(seen(), ((0, 0, 0, 0), "0000"))
        r.panel("cpu", value="RUN")
        r.run(3)
        self.assertEqual(seen(), ((0, 1, 0, 1), "60a8"))
        # recharged by a technician: the released contact opens, by the technician
        r.panel("reset", sif="SIF-1")
        self.assertTrue(r.plant.recharge_suppression())
        self.assertEqual(seen(), ((0, 1, 0, 1), "2328"))
        opened = r.events("sup_released_relay")[-1]
        self.assertEqual((opened["new_value"], opened["actor"], opened["simulated"]), (0, "sis", True))


class KeyTests(unittest.TestCase):
    def test_the_key_matrix_at_the_plant(self):
        for key in ("RUN", "PROGRAM", "REMOTE"):
            for switch in ("RUN", "STOP"):
                with self.subTest(key=key, switch=switch):
                    r = Rig()
                    if switch == "STOP":
                        r.panel("cpu", value="STOP")
                    r.key(key)
                    before = r.state()
                    allowed = key != "RUN"
                    # a DB100 setting and a DB2 command
                    self.assertEqual(r.s7(sif1_trip_point=50.0), {"sif1_trip_point": "ok" if allowed else "key"})
                    self.assertEqual(r.v("sif1_trip_point"), 50.0 if allowed else 45.0)
                    expected = "key" if not allowed else ("ok" if switch == "RUN" else "refused")
                    self.assertEqual(r.s7(sif1_bypass=1), {"sif1_bypass": expected})
                    # the download: PROGRAM only
                    state = r.state()
                    values = dict(state["load_memory"], sif2_delay=7)
                    result = r.plant.sis_download(values)
                    if key == "PROGRAM":
                        self.assertEqual(result, "ok")
                        self.assertEqual((r.v("sif2_delay"), r.state()["load_memory"]["sif2_delay"]), (7, 7))
                        self.assertNotEqual(r.state()["db100_time"], before["db100_time"])
                    else:
                        self.assertEqual(result, "key")
                        after = r.state()
                        self.assertEqual((r.v("sif2_delay"), after["load_memory"], after["db100_time"],
                                          after["signature"]),
                                         (3, before["load_memory"], before["db100_time"], state["signature"]))
                        self.assertEqual(after["diagnostic"][0]["id"], 0xA244)
                    # STOP and the restarts
                    mode = r.state()["mode"]
                    for request in ("stop", "warm", "cold"):
                        result = r.plant.sis_control(request)
                        if key != "PROGRAM":
                            self.assertEqual(result, "key", request)
                            self.assertEqual(r.state()["mode"], mode)
                    if key == "PROGRAM":
                        if switch == "RUN":
                            r2 = Rig()
                            r2.key("PROGRAM")
                            self.assertEqual([r2.plant.sis_control(x) for x in ("warm", "stop", "stop", "warm",
                                                                                 "cold")],
                                             ["already", "ok", "already", "ok", "already"])
                        else:
                            self.assertEqual([r.plant.sis_control(x) for x in ("stop", "warm", "cold")],
                                             ["already", "switch", "switch"])
                    # the cabinet: BYPASS refused only in RUN; NORMAL, the key and the CPU switch in every position
                    r3 = Rig()
                    if switch == "STOP":
                        r3.panel("cpu", value="STOP")
                    r3.key(key)
                    bypass = r3.panel("bypass", sif="SIF-2", value=True)
                    if key == "RUN":
                        self.assertEqual(bypass, ("refused", "key in RUN"))
                        self.assertEqual(r3.v("sis_command_result"), 4)
                    elif switch == "RUN":
                        self.assertEqual(bypass, ("done", None))
                    else:
                        self.assertEqual(bypass, ("refused", "cpu not in RUN"))
                    self.assertEqual(r3.panel("bypass", sif="SIF-2", value=False), ("done", None))
                    self.assertEqual(r3.v("sif2_bypass"), 0)
                    self.assertEqual(r3.panel("cpu", value=switch), ("done", None))
                    self.assertEqual(r3.panel("status"), ("done", {"key": key, "cpu_switch": switch}))

    def test_a_reset_at_the_cabinet_in_every_key_position(self):
        for key in ("RUN", "PROGRAM", "REMOTE"):
            r = Rig()
            r.plant.sis_inject("sis_at401", 13.0)
            r.run(4)
            r.plant.sis_inject("sis_at401", None)
            r.run(1)
            r.key(key)
            self.assertEqual(r.panel("reset", sif="SIF-2"), ("done", None), key)

    def test_a_key_turn_changes_no_mode(self):
        r = Rig()
        r.run(3)
        before = r.state()
        outputs = {n: r.v(n) for n in r.plant.sis.q_points}
        for key in ("PROGRAM", "RUN", "REMOTE"):
            self.assertEqual(r.key(key), ("done", None))
            after = r.state()
            self.assertEqual((after["mode"], after["leds"], after["mode_event"], after["mode_time"]),
                             (before["mode"], before["leds"], before["mode_event"], before["mode_time"]))
            self.assertEqual({n: r.v(n) for n in r.plant.sis.q_points}, outputs)
            self.assertEqual((after["diagnostic"][0]["id"], after["key"], r.v("sis_key")),
                             (0xA241, key, ("RUN", "PROGRAM", "REMOTE").index(key)))
        turned = r.events("sis_key", "sis_key")
        self.assertEqual([(e["actor"], e["protocol"], e["source_ip"]) for e in turned], [("hmi", "local", BROWSER)] * 3)
        self.assertEqual(r.key("SIDEWAYS"), ("rejected", "bad request"))
        self.assertEqual(r.panel("reset", sif="SIF-9"), ("rejected", "bad request"))
        self.assertEqual(r.panel("nonsense"), ("rejected", "bad request"))

    def test_the_key_turned_away_before_a_download_is_activated(self):
        r = Rig()
        r.key("PROGRAM")
        values = dict(r.state()["load_memory"], sif1_trip_point=150.0)
        r.key("REMOTE")                                               # between the request and the activation
        self.assertEqual(r.plant.sis_download(values), "key")
        self.assertEqual(r.state()["diagnostic"][0]["id"], 0xA244)
        self.assertEqual((r.v("sif1_trip_point"), r.state()["load_memory"]["sif1_trip_point"]), (45.0, 45.0))
        self.assertEqual(r.plant.sis_download(None), "bad")           # a block that failed its checks


class AttributionTests(unittest.TestCase):
    def test_a_trip_follows_the_writes_that_caused_it(self):
        r = Rig()
        r.heat()
        r.run(1600, lambda: r.v("sif1_tripped"))
        for name in ("sif1_demand", "sif1_tripped", "sif1_charger_relay", "sif1_isolator_relay", "battery_isolator",
                     "sis_tahh301a"):
            event = r.events(name)[0]
            self.assertEqual((event["actor"], event["source_ip"], event["simulated"]), ("sis", ATTACKER, False), name)
        charger = r.events("ups_charger")[0]
        self.assertEqual((charger["actor"], charger["source_ip"]), ("plant", ATTACKER))

    def test_an_old_write_held_away_is_still_the_cause_and_bypl_counts(self):
        r = Rig()
        r.s7(ip="203.0.113.7", sis_bypass_limit=0)
        r.run(700)                                                     # beyond the window, but held
        r.plant.sis_inject("sis_tt301a", 50.0, actor="proof-test")
        r.plant.sis_inject("sis_tt301b", 50.0, actor="proof-test")
        r.run(6)
        trip = r.events("sif1_tripped", "sis_trip")[0]
        self.assertEqual((trip["source_ip"], trip["simulated"]), ("203.0.113.7", False))

    def test_a_proof_test_after_an_outside_write_is_the_tests_own(self):
        # an exercise's writes a few minutes before a visit (well within
        # thermal_cause_seconds) do not make the proof test's demands outside ones
        r = Rig()
        r.heat(ip=ATTACKER)
        r.plant.write("ups_charge_mode", 0, protocol="modbus", source_ip=ATTACKER)
        r.plant.write("fan_override", 0, protocol="modbus", source_ip=ATTACKER)
        r.run(120)
        r.panel("bypass", sif="SIF-1", value=True, actor="proof-test", simulated=True, ip=None)
        self.assertTrue(r.plant.sis_proof_begin("SIF-1", {"sis_tt301a": 50.0, "sis_tt301b": 50.0}, 13))
        r.run(10)
        self.assertEqual(r.plant.sis_proof_end("SIF-1"), "passed")
        r.run(2)
        events = [e for name in ("sis_tahh301a", "sis_tahh301b", "sif1_demand") for e in r.events(name)]
        self.assertEqual(len(events), 6)            # each on, then off at the scan after the injection
        self.assertTrue(all((e["actor"], e["source_ip"], e["simulated"]) == ("sis", None, True) for e in events),
                        [(e["point"], e["source_ip"], e["simulated"]) for e in events])
        # with the bypass gone, a demand is attributed as before: the outside write first
        r.panel("bypass", sif="SIF-1", value=False, actor="proof-test", simulated=True, ip=None)
        r.plant.sis_inject("sis_tt301a", 50.0)
        r.plant.sis_inject("sis_tt301b", 50.0)
        r.run(6)
        trip = r.events("sif1_tripped", "sis_trip")[0]
        self.assertEqual((trip["source_ip"], trip["simulated"]), (ATTACKER, False))

    def test_with_no_outside_cause_it_is_the_plants_own(self):
        r = Rig()
        r.plant.sis_inject("sis_tt301a", 50.0)
        r.plant.sis_inject("sis_tt301b", 50.0)
        r.run(6)
        trip = r.events("sif1_tripped", "sis_trip")[0]
        self.assertEqual((trip["actor"], trip["source_ip"], trip["simulated"]), ("sis", None, True))

    def test_sif_2_follows_the_vent_and_the_outage_follows_the_trip(self):
        r = Rig()
        r.s7(ip="203.0.113.8", sif1_trip_point=150.0)
        r.heat(ip=ATTACKER)
        r.run(2400, lambda: r.v("sif2_tripped"))
        trip = r.events("sif2_tripped", "sis_trip")[0]
        self.assertEqual((trip["actor"], trip["simulated"], trip["value"]["first_out"]), ("sis", False, "AT-401"))
        self.assertIn(trip["source_ip"], (ATTACKER, "203.0.113.8"))
        breaker = r.events("mains_breaker")[0]
        self.assertEqual((breaker["actor"], breaker["new_value"], breaker["source_ip"]),
                         ("sis", 0, trip["source_ip"]))
        load = r.events("load_powered")[0]
        self.assertEqual((load["new_value"], load["simulated"]), (0, False))
        sup = r.events("suppression", "sis_suppression")[0]
        self.assertEqual((sup["actor"], sup["simulated"]), ("sis", False))

    def test_the_restart_and_the_stop_are_their_own_cause(self):
        r = Rig()
        r.key("PROGRAM")
        r.plant.sis_control("stop", source_ip="203.0.113.9")
        healthy = r.events("sis_healthy")[-1]
        self.assertEqual((healthy["actor"], healthy["source_ip"], healthy["new_value"]), ("sis", "203.0.113.9", 0))
        r.panel("cpu", value="STOP", ip="198.51.100.77")
        r.panel("cpu", value="RUN", ip="198.51.100.77")
        r.run(4)
        trip = r.events("sif1_tripped", "sis_trip")[-1]
        self.assertEqual((trip["source_ip"], trip["value"]["first_out"]), ("198.51.100.77", "RESTART"))
        mode = r.events("sis_mode")
        self.assertEqual([(e["actor"], e["new_value"]) for e in mode][-2:], [("hmi", 1), ("sis", 2)])


class ObserverTests(unittest.TestCase):
    def test_the_operation_and_value_of_every_sis_point(self):
        r = Rig()
        r.key("PROGRAM")
        r.s7(sif1_trip_point=44.0, tt301a_force_value=60.0, tt301a_force=1, sif2_bypass=1)
        r.plant.sis_inject("sis_tt301b", 60.0)
        r.run(6)
        r.plant.sis_inject("sis_tt301b", None)
        r.s7(tt301a_force=0)
        r.run(2)
        r.panel("reset", sif="SIF-1")
        r.s7(sif1_deviation_limit=-1.0)
        r.run(32)
        r.plant.sis_control("stop")
        r.panel("cpu", value="STOP")
        ops = {}
        for e in r.events():
            ops.setdefault(e["point"], set()).add(e["operation"])
        expected = {
            "sis_key": {"sis_key"}, "sif1_trip_point": {"sis_parameter"}, "tt301a_force_value": {"sis_force"},
            "tt301a_force": {"sis_force"}, "sif2_bypass": {"sis_bypass"}, "sis_tahh301a": {"sis_channel"},
            "sif1_demand": {"sis_demand"}, "sif1_tripped": {"sis_trip", "sis_reset"},
            "sif1_charger_relay": {"set"}, "sif1_isolator_relay": {"set"}, "battery_isolator": {"set"},
            "sis_signature": {"sis_signature"}, "sis_command_result": {"sis_command"},
            "sis_tda301a": {"sis_vote_deviation"}, "sis_mode": {"sis_mode"}, "sis_cpu_switch": {"sis_switch"},
            "sis_force_active": {"set"}, "sif1_first_out": {"set"}, "sis_healthy": {"set"},
            "sis_bypassed": {"set"}, "ups_charger": {"set"},
            "sif2_bypass_lamp": {"set"}, "sif2_normal_lamp": {"set"}, "sif1_normal_lamp": {"set"},
        }
        for point, operations in expected.items():
            self.assertEqual(ops.get(point), operations, point)
        param = r.events("sif1_trip_point")[0]
        self.assertEqual(param["value"], {"block": "DB100", "offset": 0})
        dev = r.events("sis_tda301a")[0]
        self.assertEqual(dev["value"]["channel"], "TT-301A")
        self.assertIn("median", dev["value"])
        cmd = r.events("sis_command_result")[0]
        self.assertEqual(cmd["value"], {"command": "bypass", "sif": "SIF-2"})
        # sif1_tripped's third case: 1 -> 0 as a STOP de-energises the relay
        r2 = Rig()
        r2.plant.sis_inject("sis_tt301a", 50.0)
        r2.plant.sis_inject("sis_tt301b", 50.0)
        r2.run(6)
        r2.panel("cpu", value="STOP")
        self.assertEqual([(e["operation"], e["new_value"]) for e in r2.events("sif1_tripped")],
                         [("sis_trip", 1), ("set", 0)])
        # sensors are telemetry only
        self.assertFalse([e for e in r.events() if POINTS[e["point"]]["kind"] == "sensor"])
        sup = Rig()
        sup.plant.sis_inject("sis_at401", 13.0)
        sup.run(40)
        self.assertEqual([e["operation"] for e in sup.events("suppression")], ["sis_suppression"] * 2)
        self.assertEqual([e["operation"] for e in sup.events("suppression_pressure")], ["set"])
        # a cold restart puts SIS-01.CMDR back to NONE: a plain set, not a
        # command nobody gave
        cold = Rig()
        cold.key("PROGRAM")
        cold.s7(sif1_bypass=1)
        cold.s7(sif1_bypass=0)
        cold.plant.sis_control("stop")
        before = len(cold.events("sis_command_result"))
        cold.plant.sis_control("cold")
        after = cold.events("sis_command_result")[before:]
        self.assertEqual([(e["operation"], e["new_value"], e.get("value")) for e in after], [("set", 0, None)])


# -- the flow-throughs (2026-12-26) ---------------------------------------------

class FlowThroughTests(unittest.TestCase):
    """What a trip says, the smoke alert, SIF-2's power shutdown through
    UPS-101's emergency power off, the release panel's relays, a runtime with
    no battery, and SIS-01's independence from the SITE."""

    SMAP = S7Map(CFG["points"], CFG["sis"])

    def q(self, r):
        state = r.state()
        image = self.SMAP.images(state["values"], state["field"])[("Q", None)]
        return image[0], image[1]

    def false_fire(self, r, ip=ATTACKER):
        r.s7(ip=ip, at401_force_value=20.0, at401_force=1)

    def trip_value(self, r, point):
        return r.events(point, "sis_trip")[-1]["value"]

    # A trip's cause -------------------------------------------------------------
    def test_a_trips_event_says_what_tripped_it(self):
        r = Rig()
        r.plant.sis_inject("sis_tt301a", 50.0)
        r.plant.sis_inject("sis_tt301b", 50.0)
        r.run(6)
        value = self.trip_value(r, "sif1_tripped")
        self.assertEqual((value["first_out"], value["votes"], value["cause"], value["forced"], value["bad"],
                          value["changed"]), ("TT-301A", "2oo3", "channel", [], [], []))
        # a forced channel, by the attacker who forced it
        r = Rig()
        self.false_fire(r)
        r.run(4)
        event = r.events("sif2_tripped", "sis_trip")[-1]
        self.assertEqual((event["value"]["cause"], event["value"]["first_out"], event["value"]["forced"],
                          event["value"]["changed"], event["source_ip"]), ("channel", "AT-401", ["AT-401"], [], ATTACKER))
        # the votes setting at 0: no channel at all; SIF-1's own changed setting is not SIF-2's
        r = Rig()
        r.s7(sif1_trip_point=150.0, sif2_votes=0)
        r.run(4)
        value = self.trip_value(r, "sif2_tripped")
        self.assertEqual((value["cause"], value["first_out"], value["votes"], value["changed"]),
                         ("no channel", "NONE", "0oo2", ["SIF-2.VOTE"]))
        # a BAD channel (forced out of range) and a changed trip point
        r = Rig()
        r.s7(tt301a_force_value=150.0, tt301a_force=1, sif1_trip_point=20.0)
        r.run(6)
        value = self.trip_value(r, "sif1_tripped")
        self.assertEqual((value["cause"], value["forced"], value["bad"], value["changed"]),
                         ("channel", ["TT-301A"], ["TT-301A"], ["TAHH-301.SP"]))
        # a restart: the first out RESTART
        r = Rig()
        r.key("PROGRAM")
        r.plant.sis_control("stop", source_ip=BROWSER)
        r.plant.sis_control("warm", source_ip=BROWSER)
        r.run(3)
        event = r.events("sif1_tripped", "sis_trip")[-1]
        self.assertEqual((event["value"]["cause"], event["value"]["first_out"], event["source_ip"]),
                         ("restart", "RESTART", BROWSER))

    # The smoke alert ------------------------------------------------------------
    def test_the_smoke_alert_is_alarm_only(self):
        r = Rig()
        self.assertEqual((r.v("sis_aah401"), r.v("sif2_smoke_alert")), (0, 2.0))
        before = len(r.state()["diagnostic"])
        r.s7(at401_force_value=2.0, at401_force=1)
        r.run(1)
        self.assertEqual(r.v("sis_aah401"), 1)                                  # at the level: alerts
        alert = r.events("sis_aah401")[0]
        self.assertEqual((alert["operation"], alert["value"], alert["actor"], alert["source_ip"], alert["simulated"]),
                         ("sis_alert", {"channel": "AT-401", "limit": 2.0}, "sis", ATTACKER, False))
        self.assertEqual((r.v("sif2_demand"), r.v("sif2_tripped"), r.v("sis_aahh401")), (0, 0, 0))
        r.run(10)
        self.assertEqual(r.v("sif2_tripped"), 0)                                # no vote, no delay, no trip
        r.s7(at401_force_value=1.99)
        r.run(1)
        self.assertEqual(r.v("sis_aah401"), 0)                                  # no latch
        # a level of NaN never alerts, 0 always does; IEEE 754 compares
        r.s7(at401_force_value=20.0, sif2_smoke_alert=NAN)
        r.run(1)
        self.assertEqual((r.v("sis_aah401"), r.v("sif2_demand")), (0, 1))
        r.s7(at401_force=0, sif2_smoke_alert=0.0)
        r.run(1)
        self.assertEqual(r.v("sis_aah401"), 1)
        # the flag has no diagnostic entry of its own: only the writes and forces do
        ids = [e["id"] for e in r.state()["diagnostic"][:len(r.state()["diagnostic"]) - before]]
        self.assertTrue(set(ids) <= {0xA242, 0xA333, 0xA233, 0xA311, 0xA321, 0xA211, 0xA221}, ids)

    def test_a_level_written_over_s7_is_the_alerts_cause_both_ways(self):
        """A level written to make AT-401 alert, and one written to end the
        alert, are the writers' doing, not the plant's."""
        r = Rig()
        r.s7(sif2_smoke_alert=-5.0)
        r.run(1)
        alert = r.events("sis_aah401")[-1]
        self.assertEqual((r.v("sis_aah401"), alert["operation"], alert["value"]["limit"], alert["source_ip"]),
                         (1, "sis_alert", -5.0, ATTACKER))
        r.s7(ip=BROWSER, sif2_smoke_alert=25.0)
        r.run(1)
        alert = r.events("sis_aah401")[-1]
        self.assertEqual((r.v("sis_aah401"), alert["source_ip"]), (0, BROWSER))

    def test_a_cold_restarts_trip_reports_what_the_restart_left(self):
        """The cold restart reloads DB100 before SIF-1 comes up tripped: the
        trip's event names no force and no changed setting, and channels as
        DB1 holds them, not the force value."""
        r = Rig()
        r.s7(sif1_trip_point=150.0, tt301a_force_value=30.0, tt301a_force=1)
        r.run(2)
        r.key("PROGRAM")
        r.plant.sis_control("stop", source_ip=BROWSER)
        r.plant.sis_control("cold", source_ip=BROWSER)
        r.run(4)
        self.assertEqual((r.v("sif1_trip_point"), r.v("tt301a_force"), r.v("sif1_tripped")), (45.0, 0, 1))
        value = self.trip_value(r, "sif1_tripped")
        self.assertEqual((value["cause"], value["first_out"], value["forced"], value["bad"], value["changed"]),
                         ("restart", "RESTART", [], [], []))
        self.assertNotEqual(value["channels"]["TT-301A"], 30.0)

    def test_the_level_is_written_downloaded_unsigned_and_reloaded(self):
        r = Rig()
        self.assertEqual(r.s7(sif2_smoke_alert=25.0), {"sif2_smoke_alert": "ok"})
        self.assertEqual((r.v("sif2_smoke_alert"), r.v("sis_signature")), (25.0, 0x0952ADB6))   # not signed
        self.assertEqual(r.events("sis_signature"), [])
        event = r.events("sif2_smoke_alert")[0]
        self.assertEqual((event["operation"], event["value"], event["source_ip"]),
                         ("sis_parameter", {"block": "DB100", "offset": 50}, ATTACKER))
        entry = r.state()["diagnostic"][0]
        self.assertEqual((entry["id"], entry["info2"]), (0xA242, 50))
        r.key("RUN")
        self.assertEqual(r.s7(sif2_smoke_alert=3.0), {"sif2_smoke_alert": "key"})
        r.key("PROGRAM")
        values = {n: r.v(n) for n in r.plant.sis.db100_points}
        self.assertEqual(r.plant.sis_download(dict(values, sif2_smoke_alert=6.0)), "ok")
        self.assertEqual((r.v("sif2_smoke_alert"), r.v("sis_signature")), (6.0, 0x0952ADB6))
        # a cold restart reloads the load memory (the download's), a warm one keeps it
        r.s7(sif2_smoke_alert=9.0)
        r.plant.sis_control("stop")
        r.plant.sis_control("cold")
        self.assertEqual(r.v("sif2_smoke_alert"), 6.0)
        r = Rig()
        r.key("PROGRAM")
        r.s7(sif2_smoke_alert=9.0)
        r.plant.sis_control("stop")
        r.plant.sis_control("cold")
        self.assertEqual(r.v("sif2_smoke_alert"), 2.0)

    def test_the_alert_is_held_in_stop_and_cleared_by_a_cold_restart(self):
        r = Rig()
        r.s7(at401_force_value=4.0, at401_force=1)
        r.run(1)
        self.assertEqual(r.v("sis_aah401"), 1)
        r.key("PROGRAM")
        r.plant.sis_control("stop")
        r.s7(at401_force=0)
        r.run(3)
        self.assertEqual(r.v("sis_aah401"), 1)                     # DB1 held: no scan in STOP
        r.plant.sis_control("warm")
        r.run(3)
        self.assertEqual(r.v("sis_aah401"), 0)
        r.s7(at401_force=1)
        r.run(1)
        r.plant.sis_control("stop")
        r.plant.sis_control("cold")
        self.assertEqual(r.v("sis_aah401"), 0)                     # DB1 back to its initial values

    # The power shutdown and the release panel's relays --------------------------
    def test_a_false_fire_shuts_the_power_off_through_the_epo(self):
        r = Rig()
        self.false_fire(r)
        self.assertEqual(r.run(10, lambda: r.v("sif2_tripped")), 4)
        self.assertEqual((r.v("sif2_cb_trip"), r.v("ups_epo"), r.v("mains_breaker"), r.v("load_powered"),
                          r.v("ups_on_battery")), (1, 1, 0, 0, 0))
        # a healthy battery, kept: no load, so the full runtime and no discharge
        self.assertEqual((r.v("atm_pc_state"), r.v("ups_runtime"), r.v("ups_battery")), (0, 120, 100.0))
        for name in ("ups_epo", "load_powered", "atm_pc_state"):
            event = r.events(name)[-1]
            self.assertEqual((event["operation"], event["actor"], event["protocol"], event["source_ip"],
                              event["simulated"]), ("set", "plant", "internal", ATTACKER, False), name)
        order = [e["point"] for e in r.events()]
        for first, then in (("sif2_cb_trip", "mains_breaker"), ("mains_breaker", "ups_epo"),
                            ("ups_epo", "load_powered"), ("sif2_tripped", "sup_predischarge_relay")):
            self.assertLess(order.index(first), order.index(then), (first, then))
        # the release panel: pre-discharge, QB1 6A (Q1.1, Q1.3, Q1.5, Q1.6)
        self.assertEqual((r.v("sup_predischarge_relay"), r.v("sup_released_relay"), self.q(r)[1]), (1, 0, 0x6A))
        pre = r.events("sup_predischarge_relay")[0]
        self.assertEqual((pre["actor"], pre["source_ip"]), ("sis", ATTACKER))
        top = r.plant._tb
        self.assertEqual(r.run(60, lambda: r.v("sif2_release")), 34)
        self.assertEqual((r.v("sup_predischarge_relay"), self.q(r)[0] & 0x08), (1, 0x08))   # through the pulse
        self.assertEqual(r.run(10, lambda: r.v("suppression_pressure")), 36)
        self.assertEqual((r.v("sup_predischarge_relay"), r.v("sup_released_relay"), self.q(r)[1]), (0, 1, 0xAA))
        self.assertLess(max(top, r.plant._tb), 22.4)                 # the battery never discharged
        r.s7(at401_force=0)
        r.run(1)
        self.assertEqual(self.q(r)[1], 0xA8)                         # the demand gone, the cylinder still empty
        # the reset: XY-401A drops, the EPO with it; the load back on battery, CB-101 still open
        self.assertEqual(r.panel("reset", sif="SIF-2"), ("done", None))
        self.assertEqual((r.v("ups_epo"), r.v("load_powered"), r.v("ups_on_battery"), r.v("mains_breaker"),
                          r.v("atm_pc_state")), (0, 1, 1, 0, 1))
        self.assertEqual(r.events("ups_epo")[-1]["source_ip"], BROWSER)
        r.run(45)
        self.assertEqual(r.v("atm_pc_state"), 2)
        r.plant.write("mains_breaker", 1, protocol="modbus", source_ip=BROWSER)
        self.assertEqual((r.v("mains_ok"), r.v("ups_on_battery")), (1, 0))

    def test_the_epo_with_no_battery_behind_the_ups(self):
        r = Rig()
        r.key("PROGRAM")
        r.plant.sis_control("stop")
        r.plant.sis_control("warm")
        r.run(3)
        self.assertEqual((r.v("sif1_tripped"), r.v("battery_isolator"), r.v("ups_runtime")), (1, 0, 0))
        self.false_fire(r)
        r.run(4)
        self.assertEqual((r.v("ups_epo"), r.v("load_powered"), r.v("ups_runtime")), (1, 0, 0))
        r.s7(at401_force=0)
        r.run(1)
        r.panel("reset", sif="SIF-2")
        # the EPO gone, but no mains (CB-101 open) and no battery: the load stays off
        self.assertEqual((r.v("ups_epo"), r.v("load_powered"), r.v("mains_breaker")), (0, 0, 0))
        r.plant.write("mains_breaker", 1)
        self.assertEqual((r.v("load_powered"), r.v("atm_pc_state")), (1, 1))

    def test_a_stop_during_the_pre_discharge_gives_the_power_back(self):
        r = Rig()
        self.false_fire(r)
        r.run(10)
        self.assertEqual((r.v("suppression"), r.v("ups_epo")), (1, 1))
        r.panel("cpu", value="STOP")
        self.assertEqual(self.q(r), (0, 0))
        # an energise-to-trip function is lost with its controller: the EPO
        # input opens and there is no release. The STOP also de-energises
        # SIF-1's XY-301B, so BI-101 opens: with CB-101 still open there is
        # neither mains nor battery, and the load stays off
        self.assertEqual((r.v("sif2_cb_trip"), r.v("ups_epo"), r.v("mains_breaker"), r.v("battery_isolator"),
                          r.v("load_powered"), r.v("sup_predischarge_relay")), (0, 0, 0, 0, 0, 0))
        self.assertEqual(r.events("ups_epo")[-1]["source_ip"], BROWSER)
        self.assertIn(0xA221, r.ids())
        r.run(20)
        self.assertEqual(r.v("suppression_pressure"), 0)
        r.panel("cpu", value="RUN")
        tripped = r.run(15, lambda: r.v("sif2_tripped"))
        self.assertIsNotNone(tripped)
        self.assertEqual((r.v("ups_epo"), r.v("load_powered"), r.v("sup_predischarge_relay")), (1, 0, 1))

    def test_a_self_test_is_aborted_by_the_epo(self):
        r = Rig()
        r.plant.write("ups_test_seconds", 600)
        r.plant.write("ups_test", 1)
        r.run(2)
        self.false_fire(r)
        r.run(4)
        self.assertEqual((r.v("ups_test"), r.v("ups_test_result")), (0, 3))    # ABORTED
        self.assertEqual(r.events("ups_test_result")[-1]["source_ip"], ATTACKER)
        # and refused while the EPO holds the output off
        self.assertIsNone(r.plant.write("ups_test", 1, source_ip=BROWSER))
        self.assertEqual((r.v("ups_test"), r.v("ups_test_result")), (0, 4))    # REFUSED

    # The release panel's relays in STOP: driven in RUN only --------------------
    def test_the_release_panels_relays_follow_sup_401_in_run_only(self):
        r = Rig()
        self.false_fire(r)
        r.run(40)
        self.assertEqual((r.v("sup_predischarge_relay"), r.v("sup_released_relay")), (0, 1))
        r.key("PROGRAM")
        r.plant.sis_control("stop")
        self.assertEqual((r.v("sup_predischarge_relay"), r.v("sup_released_relay")), (0, 0))
        r.plant.sis_control("warm")
        r.run(3)
        self.assertEqual(r.v("sup_released_relay"), 1)              # still empty

    # UPS-101.RT and ATM-001.PC with SIS-01: the owner's sequence ------------------
    def test_the_owners_sequence_stop_run_and_the_outage(self):
        r = Rig()
        r.panel("cpu", value="STOP")
        r.run(11)
        r.panel("cpu", value="RUN")
        r.run(3)
        self.assertEqual((r.v("sif1_tripped"), r.v("battery_isolator"), r.v("ups_charger")), (1, 0, 0))
        self.assertEqual(self.trip_value(r, "sif1_tripped")["cause"], "restart")
        self.assertEqual(r.v("ups_runtime"), 0)                      # no battery behind the UPS
        r.plant.set_grid(0, actor="utility")
        self.assertEqual((r.v("load_powered"), r.v("atm_pc_state"), r.v("ups_runtime")), (0, 0, 0))   # was 120
        r.run(120)
        r.plant.set_grid(1, actor="utility")
        self.assertEqual((r.v("load_powered"), r.v("atm_pc_state"), r.v("ups_charger")), (1, 1, 0))
        r.run(45)
        self.assertEqual(r.v("atm_pc_state"), 2)
        self.assertEqual(r.v("atm_mode"), POINTS["atm_mode"]["states"].index("NOT REPORTING"))

    # SIS-01 deaf to the SITE ----------------------------------------------------
    def test_sis_01_does_not_hear_the_site(self):
        """An hour of a 35 degC setpoint and an hour of the fan forced to 1%:
        the ATM cycles through its thermal shutdowns, and SIS-01 changes no
        flag, channel, demand, trip, alert, output or diagnostic entry."""
        quiet = [n for n in r_points() if POINTS[n]["kind"] == "state" and n not in
                 ("sis_key", "sis_mode", "sis_cpu_switch", "sis_signature", "sis_command_result")]
        for name, setup in (("setpoint", lambda p: p.write("temp_setpoint", 35, protocol="modbus", source_ip=ATTACKER)),
                            ("fan", lambda p: p.write("fan_override", 1, protocol="modbus", source_ip=ATTACKER))):
            with self.subTest(name):
                r = Rig()
                setup(r.plant)
                diagnostic = len(r.state()["diagnostic"])
                rest = {n: r.v(n) for n in quiet}
                for second in range(3600):
                    r.step()
                    if second % 10 == 0:
                        self.assertEqual({n: r.v(n) for n in quiet}, rest)
                        self.assertEqual(self.q(r), (0x23, 0x28))
                self.assertEqual(len(r.state()["diagnostic"]), diagnostic)
                self.assertTrue(r.of("atm_thermal_shutdown"))         # the SITE did trip
                self.assertTrue(r.of("atm_pc_state"))
                self.assertLess(r.plant._tb, 40.0)                   # nor did the battery alarm


def r_points():
    """SIS-01's points (those with an s7 block)."""
    return [p["name"] for p in CFG["points"] if p.get("s7")]


class SmokeFigureTests(unittest.TestCase):
    """The smoke alert's figures with SIF-1 defeated, noise off: the alert 32 s before the fire."""

    def test_the_vent_alerts_before_the_fire(self):
        # the vent's time moves with the battery's heating since beta.2
        # (1274 s and 453 s before; about 1420 and 466 by the new model);
        # from the vent on the smoke's law is unchanged: the alert 10 s
        # after it, the fire 42 s after it
        for cfg, vent in ((CFG, 1420), (p6_config(), 466)):
            r = Rig(cfg=cfg)
            r.s7(sif1_trip_point=150.0)
            r.heat()
            vented = r.run(2400, lambda: r.v("ups_battery_fault"))
            self.assertIsNotNone(vented)
            self.assertAlmostEqual(vented, vent, delta=vent * 0.2)
            self.assertAlmostEqual(r.run(200, lambda: r.v("sis_aah401")) - vented, 10, delta=2)
            self.assertEqual(r.v("sif2_demand"), 0)
            self.assertAlmostEqual(r.run(200, lambda: r.v("sif2_demand")) - vented, 42, delta=2)
            self.assertAlmostEqual(r.events("sis_aah401")[0]["value"]["limit"], 2.0)


# -- the technician --------------------------------------------------------------

class VisitTests(unittest.TestCase):
    def visit(self, rig, before=None, during=None):
        """One service visit with time passing: the plant ticks through every
        pause. during(t) runs at each second of the work, t from its start."""
        visit = ServiceVisit(rig.plant, rig.cfg["timing"])
        pauses = []
        work_start = [None]

        def pause(seconds):
            pauses.append(seconds)
            for _ in range(int(round(seconds))):
                rig.step()
                if during is not None and work_start[0] is not None:
                    during(rig.t - work_start[0])
            return False

        original = rig.plant.replace_battery

        def mark(*a, **k):
            if work_start[0] is None:
                work_start[0] = rig.t
            return original(*a, **k)

        rig.plant.replace_battery = mark
        if before:
            before()
        self.assertTrue(visit.visit(threading.Event(), pause=pause))
        rig.plant.replace_battery = original
        return pauses

    def test_a_visit_on_a_healthy_sis_proof_tests_it_and_leaves_it_as_found(self):
        r = Rig()
        r.run(10)
        start = len(r.state()["diagnostic"])
        pauses = self.visit(r)
        self.assertAlmostEqual(sum(pauses), CFG["timing"]["service_visit_duration_minutes"] * 60)
        state = r.state()
        new = [e["id"] for e in state["diagnostic"][:len(state["diagnostic"]) - start]]
        self.assertEqual(new.count(0xA251), 2)                       # both functions passed
        self.assertEqual([i for i in new if i in (0xA252, 0xA253)], [])
        self.assertEqual((state["key"], r.v("sif1_bypass"), r.v("sif2_bypass"), r.v("sif1_tripped"),
                          r.v("sif2_tripped"), r.v("mains_breaker")), ("REMOTE", 0, 0, 0, 0, 1))
        self.assertTrue(all(e["simulated"] for e in r.events()))
        actors = {e["actor"] for e in r.events() if e["point"] in ("sis_key", "sif1_bypass", "sif2_bypass")}
        self.assertEqual(actors, {"proof-test"})
        fire = [e["new_value"] for e in r.events("sif2_demand")]
        self.assertEqual(fire, [1, 0])                              # the test smoke at PLC-01's DI 16
        self.assertEqual(new.count(0xA306), 1)
        self.assertEqual(new.count(0xA316), 1)

    def test_the_proof_tests_timings(self):
        r = Rig()
        marks = {}

        def during(t):
            v = r.plant._values
            for name, cond in (("key", r.state()["key"] == "PROGRAM"), ("byp1", v["sif1_bypass"]),
                               ("inj1", "sis_tt301a" in r.plant.sis.injections), ("byp2", v["sif2_bypass"]),
                               ("inj2", "sis_at401" in r.plant.sis.injections)):
                if cond:
                    marks.setdefault(name, [t, t])[1] = t
        self.visit(r, during=during)
        self.assertEqual(marks["byp1"][0] - marks["key"][0], 3)
        self.assertEqual(marks["inj1"][0] - marks["key"][0], 6)
        self.assertEqual(marks["inj1"][1] - marks["inj1"][0], 9)      # 10 s: 6 to 16
        self.assertEqual(marks["byp2"][0] - marks["key"][0], 22)
        self.assertEqual(marks["inj2"][0] - marks["key"][0], 25)
        self.assertEqual(marks["key"][1] - marks["key"][0], 40)        # back at 41

    def test_the_key_found_in_each_position_is_put_back(self):
        for key in ("RUN", "PROGRAM", "REMOTE"):
            r = Rig()
            r.key(key)
            self.visit(r)
            self.assertEqual(r.state()["key"], key)
            turns = [e["new_value"] for e in r.events("sis_key") if e["actor"] == "proof-test"]
            self.assertEqual(turns, [] if key == "PROGRAM" else [1, ("RUN", "PROGRAM", "REMOTE").index(key)], key)

    def test_the_repairs(self):
        for key in ("RUN", "PROGRAM", "REMOTE"):
            with self.subTest(key=key):
                r = Rig()
                r.key("PROGRAM")
                r.s7(sif1_trip_point=150.0)
                r.heat()
                r.run(2400, lambda: r.v("sif2_release"))
                r.run(5)
                r.plant.sis_control("stop")
                r.key(key)
                r.s7(sif1_trip_point=45.0) if key != "RUN" else None
                r.plant.write("ups_charge_mode", 0)
                r.plant.write("fan_override", 0)
                r.run(900)
                self.visit(r)
                state = r.state()
                self.assertEqual((state["mode"], state["cpu_switch"], state["key"]), ("RUN", "RUN", key))
                self.assertEqual((r.v("ups_battery_fault"), r.v("suppression"), r.v("suppression_pressure"),
                                  r.v("sif1_tripped"), r.v("sif2_tripped"), r.v("mains_breaker"),
                                  r.v("battery_isolator")), (0, 0, 0, 0, 0, 1, 1))
                repairs = [e for e in r.events() if e["actor"] == "service-visit"
                           and e["point"] in ("sis_cpu_switch", "ups_battery_fault", "suppression_pressure",
                                              "mains_breaker")]
                self.assertTrue(all(e["simulated"] and e["protocol"] == "local" for e in repairs))
                self.assertEqual({e["point"] for e in repairs},
                                 {"sis_cpu_switch", "ups_battery_fault", "suppression_pressure", "mains_breaker"})

    def test_a_tampered_sis_fails_its_proof_test_and_stays_tampered(self):
        for name, settings in (("raised trip point", {"sif1_trip_point": 55.0}), ("votes 3", {"sif1_votes": 3}),
                               ("delay 6", {"sif1_delay": 6}),
                               ("forced channel", {"tt301a_force_value": 25.0, "tt301a_force": 1})):
            with self.subTest(name):
                r = Rig()
                r.s7(**settings)
                start = len(r.state()["diagnostic"])
                self.visit(r)
                d = r.state()["diagnostic"]
                new = [e for e in d[:len(d) - start]]
                results = [(e["id"], e["info1"]) for e in new if e["id"] in (0xA251, 0xA252, 0xA253)]
                self.assertEqual(sorted(results), [(0xA251, 2), (0xA252, 1)])
                for point, value in settings.items():
                    self.assertEqual(r.v(point), value)              # not repaired
                self.assertEqual(r.v("sif1_tripped"), 0)

    def test_a_lowered_setting_passes(self):
        r = Rig()
        r.s7(sif1_trip_point=40.0, sif1_delay=2)
        start = len(r.state()["diagnostic"])
        self.visit(r)
        d = r.state()["diagnostic"]
        self.assertEqual(sorted(e["id"] for e in d[:len(d) - start] if e["id"] >> 4 == 0xA25), [0xA251, 0xA251])

    def test_an_aborted_proof_test_never_trips(self):
        """SIS-01.BYPL 5; a learner's own bypass with 8 s left when the test
        looks (set 1 s into the test, with a limit of 13); a bypass removed
        over S7 during the hold."""
        for name in ("SIS-01.BYPL 5", "a learner's own bypass", "removed over S7 during the hold"):
            with self.subTest(name):
                r = Rig()
                if name == "SIS-01.BYPL 5":
                    r.s7(sis_bypass_limit=5)
                acted = []

                def during(t, r=r, name=name, acted=acted):
                    if acted:
                        return
                    if name == "a learner's own bypass" and t == 1:
                        r.s7(sis_bypass_limit=13)
                        acted.append(r.s7(sif1_bypass=1))
                    elif name == "removed over S7 during the hold" and t == 10:
                        acted.append(r.s7(sif1_bypass=0))

                start = len(r.state()["diagnostic"])
                self.visit(r, during=during)
                d = r.state()["diagnostic"]
                new = [(e["id"], e["info1"]) for e in d[:len(d) - start]]
                self.assertIn((0xA253, 1), new, name)
                self.assertNotIn((0xA251, 1), new, name)
                self.assertNotIn((0xA252, 1), new, name)
                self.assertEqual((r.v("sif1_tripped"), r.v("sif2_tripped")), (0, 0), name)
                self.assertFalse(r.events("sif1_tripped"), name)
                self.assertEqual(r.plant.sis.injections, {}, name)
                if name != "SIS-01.BYPL 5":
                    self.assertEqual(acted, [{"sif1_bypass": "ok"}], name)

    def test_a_function_tripped_or_in_demand_is_not_tested(self):
        """AT-401 forced 1 s into the work: SIF-2 trips and counts down its
        pre-discharge when the test reaches it. The test is not made on it
        (0xA254), its pushbuttons are left alone and the gas goes on time: a
        real proof test is never made on a function in demand. SIF-1 is
        still tested."""
        r = Rig()
        times = []
        r.plant.add_listener(lambda change: times.append((r.t, change)))
        forced = []

        def during(t):
            if t == 1 and not forced:
                forced.append(r.s7(at401_force_value=20.0, at401_force=1))
        start = len(r.state()["diagnostic"])
        self.visit(r, during=during)
        d = r.state()["diagnostic"]
        new = [(e["id"], e["info1"]) for e in d[:len(d) - start]]
        self.assertIn((0xA254, 2), new)
        self.assertIn((0xA251, 1), new)
        self.assertFalse([x for x in new if x[0] in (0xA251, 0xA252, 0xA253) and x[1] == 2])
        self.assertNotIn((0xA221, 0), new)                             # the countdown never stopped
        self.assertFalse(r.events("sif2_bypass"))                     # BYPASS never pressed
        trip = [t for t, c in times if c.point == "sif2_tripped" and c.new]
        release = [t for t, c in times if c.point == "sif2_release" and c.new]
        self.assertEqual(len(trip), 1)
        self.assertEqual(release[0] - trip[0], CFG["sis"]["defaults"]["suppression_delay"])
        self.assertEqual(r.plant.sis.injections, {})
        # tripped when the test looks: not tested either, and not bypassed
        r = Rig()
        r.s7(at401_force_value=20.0, at401_force=1)
        r.run(10)
        self.assertEqual(r.plant.sis_proof_check("SIF-2"), False)
        self.assertEqual(r.plant.sis_proof_begin("SIF-2", {"sis_at401": 13.0}, 13), False)
        self.assertEqual([e["id"] for e in r.state()["diagnostic"][:2]], [0xA254, 0xA254])
        self.assertTrue(r.plant.sis_proof_check("SIF-1"))

    def test_a_stop_during_the_hold_aborts_the_test(self):
        """The CPU switch to STOP during SIF-2's hold: the function was never
        exercised, so the test is aborted (0xA253), not failed."""
        r = Rig()

        def during(t):
            if t == 27 and r.state()["cpu_switch"] == "RUN":
                r.panel("cpu", value="STOP")
        start = len(r.state()["diagnostic"])
        self.visit(r, during=during)
        d = r.state()["diagnostic"]
        new = [(e["id"], e["info1"]) for e in d[:len(d) - start]]
        self.assertIn((0xA253, 2), new)
        self.assertNotIn((0xA252, 2), new)
        self.assertIn((0xA251, 1), new)
        self.assertEqual(r.plant.sis.injections, {})
        # the reasons the text gives cover every case that records it
        text = CFG["sis"]["diagnostic_events"][0xA253]
        for word in ("too short", "ended", "stopped"):
            self.assertIn(word, text)

    def test_the_proof_test_runs_every_n_visits(self):
        cfg = copy.deepcopy(CFG)
        cfg["sis"]["proof_test"]["every_visits"] = 2
        r = Rig(cfg=cfg)
        visit = ServiceVisit(r.plant, cfg["timing"])
        counts = []
        for _ in range(3):
            before = len([e for e in r.state()["diagnostic"] if e["id"] == 0xA251])
            visit.visit(threading.Event(), pause=lambda s: [r.step() for _ in range(int(s))] and False)
            counts.append(len([e for e in r.state()["diagnostic"] if e["id"] == 0xA251]) - before)
        self.assertEqual(counts, [0, 2, 0])
        cfg["sis"]["proof_test"]["every_visits"] = 0
        r = Rig(cfg=cfg)
        ServiceVisit(r.plant, cfg["timing"]).visit(threading.Event(), pause=lambda s: False)
        self.assertNotIn(0xA251, r.ids())

class HonestStationPlantTests(unittest.TestCase):
    """1.8.0-beta.2's honest station, the plant's side with SIS-01 (G06,
    G38): CB-101's failed-to-close (DI 20) and bell alarm (DI 21) when
    SIF-2's shunt trip holds it open, UPS-101's refusal reason (IR 21) and
    CDM-101's NO POWER (IR 7) under the emergency power off."""

    def false_fire(self, r, ip=ATTACKER):
        r.s7(ip=ip, at401_force_value=20.0, at401_force=1)

    def test_a_close_cb_101_does_not_obey_is_failed_to_close(self):
        r = Rig()
        self.false_fire(r)
        self.assertEqual(r.run(10, lambda: r.v("sif2_tripped")), 4)
        # the shunt coil opened it: its bell alarm says tripped, not opened
        self.assertEqual((r.v("mains_breaker"), r.v("mains_breaker_tripped"), r.v("mains_breaker_failed")),
                         (0, 1, 0))
        bell = r.events("mains_breaker_tripped")[-1]
        self.assertEqual((bell["new_value"], bell["actor"], bell["source_ip"], bell["simulated"]),
                         (1, "plant", ATTACKER, False))
        order = [e["point"] for e in r.events()]
        self.assertLess(order.index("mains_breaker"), order.index("mains_breaker_tripped"))
        # a close command while XY-401A is energised: accepted over Modbus,
        # not obeyed; PLC-01 waits for the auxiliary contact, then raises it
        self.assertIsNone(r.plant.write("mains_breaker", 1, protocol="modbus", source_ip=BROWSER))
        self.assertEqual((r.v("mains_breaker"), r.v("mains_breaker_failed")), (0, 0))
        feedback = CFG["timing"]["breaker_close_feedback_seconds"]
        r.run(feedback - 1)
        self.assertEqual(r.v("mains_breaker_failed"), 0)
        r.run(1)
        self.assertEqual(r.v("mains_breaker_failed"), 1)
        failed = r.events("mains_breaker_failed")[-1]
        self.assertEqual((failed["new_value"], failed["actor"], failed["source_ip"], failed["simulated"]),
                         (1, "plant", BROWSER, False))
        # an open command clears it; the bell alarm stands until the next close
        r.plant.write("mains_breaker", 0, protocol="modbus", source_ip=BROWSER)
        self.assertEqual((r.v("mains_breaker_failed"), r.v("mains_breaker_tripped")), (0, 1))
        # SIF-2 reset, XY-401A off: a close is obeyed and clears the bell alarm
        r.s7(at401_force=0)
        r.run(1)
        self.assertEqual(r.panel("reset", sif="SIF-2"), ("done", None))
        r.plant.write("mains_breaker", 1, protocol="modbus", source_ip=BROWSER)
        self.assertEqual((r.v("mains_breaker"), r.v("mains_breaker_tripped"), r.v("mains_breaker_failed")),
                         (1, 0, 0))
        r.run(feedback + 1)
        self.assertEqual(r.v("mains_breaker_failed"), 0)                # nothing left waiting

    def test_an_open_breaker_tripped_after_by_hand_has_no_bell_alarm(self):
        r = Rig()
        r.plant.write("mains_breaker", 0, protocol="modbus", source_ip=BROWSER)   # opened by hand first
        self.false_fire(r)
        r.run(6)
        self.assertEqual((r.v("sif2_tripped"), r.v("mains_breaker"), r.v("mains_breaker_tripped")), (1, 0, 0))

    def test_under_the_epo_the_test_is_refused_output_off_and_the_dispenser_reads_no_power(self):
        r = Rig()
        r.plant.set_internal("cdm_state", 0, actor="cdm")
        self.false_fire(r)
        r.run(6)
        self.assertEqual((r.v("ups_epo"), r.v("load_powered")), (1, 0))
        no_power = POINTS["cdm_state"]["states"].index("NO POWER")
        self.assertEqual(r.v("cdm_state"), no_power)
        self.assertEqual(r.events("cdm_state")[-1]["source_ip"], ATTACKER)
        self.assertIsNone(r.plant.write("ups_test", 1, protocol="modbus", source_ip=BROWSER))
        refusal = POINTS["ups_test_refusal"]["states"]
        self.assertEqual((r.v("ups_test_result"), refusal[r.v("ups_test_refusal")]), (4, "OUTPUT OFF"))
        # the reset brings the load back on battery, the dispenser with it
        r.s7(at401_force=0)
        r.run(1)
        self.assertEqual(r.panel("reset", sif="SIF-2"), ("done", None))
        self.assertEqual((r.v("load_powered"), r.v("cdm_state")), (1, 0))


if __name__ == "__main__":
    unittest.main()
