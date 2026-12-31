# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
import asyncio
import copy
import json
import os
import random
import struct
import unittest
from datetime import datetime, timezone

from facility import config as fconfig
from facility.events import Emitter, timestamp
from facility.modbus_server import ModbusServer
from facility.observer import PlantObserver
from facility.plant import Plant

REPO_CONFIG = os.path.join(os.path.dirname(__file__), "..", "..", "config", "facility.yaml")


class Capture:
    def __init__(self):
        self.events = []

    def build(self, *a, **k):
        raise NotImplementedError

    def emit(self, event_type, **fields):
        self.events.append(dict(fields, event_type=event_type))


def make():
    cfg = fconfig.load(REPO_CONFIG)
    plant = Plant(cfg["points"], cfg["timing"], cfg["physics"], rng=random.Random(1))
    cap = Capture()
    server = ModbusServer(plant, cfg["protocols"]["modbus"], cfg["points"], cap, port=0)
    return plant, server, cap


def req(server, fc, body=b"", unit=1, ip="10.1.2.3", port=40000):
    return server.process(unit, bytes([fc]) + body, ip, port)


class ReadTests(unittest.TestCase):
    def test_read_coils_packs_bits_lsb_first(self):
        plant, server, _ = make()
        # coils: armed=1, maintenance=0, strike=0, siren=0, camera=1
        resp = req(server, 0x01, struct.pack(">HH", 0, 5))
        self.assertEqual(resp, bytes([0x01, 0x01, 0b10001]))

    def test_read_discrete_inputs(self):
        _, server, _ = make()
        resp = req(server, 0x02, struct.pack(">HH", 0, 7))
        # door=1 service=1 tamper=0 motion=0 mains=1 ups=0 temp_alarm=0 -> 0b0010011
        self.assertEqual(resp, bytes([0x02, 0x01, 0b00010011]))

    def test_read_input_registers_scaled(self):
        plant, server, _ = make()
        plant.set_internal("enclosure_temp", 23.4)
        resp = req(server, 0x04, struct.pack(">HH", 0, 2))
        self.assertEqual(struct.unpack(">BB2H", resp), (0x04, 4, 234, 45))

    def test_read_holding_registers(self):
        _, server, _ = make()
        resp = req(server, 0x03, struct.pack(">HH", 0, 4))
        self.assertEqual(struct.unpack(">BB4H", resp), (0x03, 8, 220, 0, 30, 120))

    def test_unmapped_address_is_illegal_address(self):
        _, server, cap = make()
        self.assertEqual(req(server, 0x03, struct.pack(">HH", 3, 5)), bytes([0x83, 0x02]))
        self.assertEqual(cap.events[-1]["outcome"], "exception")
        self.assertEqual(cap.events[-1]["exception"], 2)

    def test_quantity_limits(self):
        _, server, _ = make()
        self.assertEqual(req(server, 0x03, struct.pack(">HH", 0, 0)), bytes([0x83, 0x03]))
        self.assertEqual(req(server, 0x03, struct.pack(">HH", 0, 126)), bytes([0x83, 0x03]))
        self.assertEqual(req(server, 0x01, struct.pack(">HH", 0, 2001)), bytes([0x81, 0x03]))

    def test_short_request_is_illegal_value(self):
        _, server, _ = make()
        self.assertEqual(req(server, 0x03, b"\x00"), bytes([0x83, 0x03]))


class WriteTests(unittest.TestCase):
    def test_write_single_coil_changes_plant_and_echoes(self):
        plant, server, cap = make()
        body = struct.pack(">HH", 1, 0xFF00)  # maintenance_mode on
        self.assertEqual(req(server, 0x05, body), bytes([0x05]) + body)
        self.assertEqual(plant.get("maintenance_mode"), 1)
        ev = cap.events[-1]
        self.assertEqual((ev["operation"], ev["point"], ev["value"]), ("write_single_coil", "maintenance_mode", 1))
        self.assertEqual((ev["source_ip"], ev["simulated"], ev["actor"]), ("10.1.2.3", False, "external"))

    def test_bad_coil_value_rejected(self):
        plant, server, _ = make()
        self.assertEqual(req(server, 0x05, struct.pack(">HH", 1, 0x1234)), bytes([0x85, 0x03]))
        self.assertEqual(plant.get("maintenance_mode"), 0)

    def test_write_single_register_scaled_and_clamped(self):
        plant, server, _ = make()
        req(server, 0x06, struct.pack(">HH", 0, 300))  # 30.0 degC
        self.assertEqual(plant.get("temp_setpoint"), 30.0)
        # 90.0 degC is out of range: the request is well formed, so it is
        # answered normally and the plant clamps the value to its maximum
        self.assertEqual(req(server, 0x06, struct.pack(">HH", 0, 900)), bytes([0x06]) + struct.pack(">HH", 0, 900))
        self.assertEqual(plant.get("temp_setpoint"), 35.0)

    def test_report_server_id(self):
        _, server, _ = make()
        resp = req(server, 0x11, b"")
        self.assertEqual(resp[0], 0x11)
        self.assertEqual(resp[1], len(resp) - 2)
        self.assertTrue(resp[2:].startswith(b"MIC-PLC-2000\xff"))
        self.assertIn(b"Mars Industrial Controls", resp)

    def test_write_to_read_only_table_is_illegal_address(self):
        plant, server, _ = make()
        # discrete inputs / input registers have no write function; coil
        # address 10 is unmapped (the map ends at coil 9, UPS-101.CHG)
        self.assertEqual(req(server, 0x05, struct.pack(">HH", 10, 0xFF00)), bytes([0x85, 0x02]))
        self.assertEqual(req(server, 0x06, struct.pack(">HH", 9, 1)), bytes([0x86, 0x02]))

    def test_write_multiple_coils(self):
        plant, server, _ = make()
        body = struct.pack(">HHB", 0, 5, 1) + bytes([0b00100])  # armed=0, strike=1
        self.assertEqual(req(server, 0x0F, body), bytes([0x0F]) + struct.pack(">HH", 0, 5))
        self.assertEqual([plant.get(n) for n in ("alarm_armed", "maintenance_mode", "strike_release", "siren", "camera_record")], [0, 0, 1, 0, 0])

    def test_write_multiple_registers(self):
        plant, server, _ = make()
        body = struct.pack(">HHB3H", 1, 3, 6, 50, 5, 200)
        req(server, 0x10, body)
        self.assertEqual((plant.get("fan_override"), plant.get("alarm_entry_delay"), plant.get("siren_duration")), (50, 5, 200))

    def test_multi_write_validates_before_applying(self):
        plant, server, _ = make()
        body = struct.pack(">HHB", 7, 4, 1) + bytes([0b1111])  # test, output, charge mode, unmapped
        self.assertEqual(req(server, 0x0F, body), bytes([0x8F, 0x02]))
        self.assertEqual((plant.get("ups_test"), plant.get("ups_on_battery"), plant.get("ups_charge_mode")),
                         (0, 0, 0))

    def test_inconsistent_byte_count_rejected(self):
        _, server, _ = make()
        self.assertEqual(req(server, 0x10, struct.pack(">HHB2H", 0, 2, 3, 1, 2)), bytes([0x90, 0x03]))


class OtherTests(unittest.TestCase):
    def test_unsupported_function(self):
        _, server, cap = make()
        self.assertEqual(req(server, 0x07), bytes([0x87, 0x01]))
        self.assertEqual(cap.events[-1]["operation"], "unsupported_function")

    def test_wrong_unit_gets_gateway_exception_and_ff_is_accepted(self):
        _, server, _ = make()
        self.assertEqual(req(server, 0x03, struct.pack(">HH", 0, 1), unit=9), bytes([0x83, 0x0B]))
        self.assertEqual(req(server, 0x03, struct.pack(">HH", 0, 1), unit=0xFF)[0], 0x03)
        self.assertEqual(req(server, 0x03, struct.pack(">HH", 0, 1), unit=0)[0], 0x03)

    def test_device_identification_basic_and_individual(self):
        _, server, _ = make()
        resp = req(server, 0x2B, bytes([0x0E, 0x01, 0x00]))
        self.assertEqual(resp[:7], bytes([0x2B, 0x0E, 0x01, 0x82, 0x00, 0x00, 3]))
        self.assertIn(b"Mars Industrial Controls", resp)
        one = req(server, 0x2B, bytes([0x0E, 0x04, 0x01]))
        self.assertEqual(one[6], 1)
        self.assertIn(b"MIC-PLC-2000", one)
        self.assertEqual(req(server, 0x2B, bytes([0x0E, 0x04, 0x55])), bytes([0xAB, 0x02]))
        # each category includes the one below, and a stream starts where asked
        self.assertEqual(req(server, 0x2B, bytes([0x0E, 0x02, 0x00]))[6], 7)
        self.assertEqual(req(server, 0x2B, bytes([0x0E, 0x03, 0x00]))[6], 7)
        self.assertEqual(req(server, 0x2B, bytes([0x0E, 0x01, 0x01]))[6], 2)

    def test_baseline_is_the_fixed_loopback_port_only(self):
        plant, server, cap = make()
        req(server, 0x04, struct.pack(">HH", 0, 1), ip="127.0.0.1", port=47902)
        self.assertEqual((cap.events[-1]["simulated"], cap.events[-1]["actor"]), (True, "bms-poller"))
        # another local client is external, and so is the poller's port from elsewhere
        req(server, 0x04, struct.pack(">HH", 0, 1), ip="127.0.0.1", port=40000)
        self.assertEqual((cap.events[-1]["simulated"], cap.events[-1]["actor"]), (False, "external"))
        req(server, 0x04, struct.pack(">HH", 0, 1), ip="10.1.2.3", port=47902)
        self.assertEqual(cap.events[-1]["simulated"], False)
        # a write from the poller changes the plant and is attributed to it
        changes = []
        plant.add_listener(changes.append)
        req(server, 0x05, struct.pack(">HH", 1, 0xFF00), ip="127.0.0.1", port=47902)
        self.assertEqual((changes[0].actor, changes[0].simulated), ("bms-poller", True))


class OrderTests(unittest.TestCase):
    """A write is logged before the change it makes, as BACnet and MQTT are."""

    def setUp(self):
        cfg = fconfig.load(REPO_CONFIG)
        self.plant = Plant(cfg["points"], cfg["timing"], cfg["physics"], rng=random.Random(1))
        self.cap = Capture()
        self.plant.add_listener(PlantObserver(self.plant, self.cap, cfg["points"]).on_change)
        self.server = ModbusServer(self.plant, cfg["protocols"]["modbus"], cfg["points"], self.cap, port=0)

    def kinds(self):
        return [(e["event_type"], e.get("operation"), e.get("point")) for e in self.cap.events]

    def test_request_comes_before_the_state_change(self):
        req(self.server, 0x05, struct.pack(">HH", 1, 0xFF00), ip="192.0.2.10")
        self.assertEqual(self.kinds(), [("protocol_request", "write_single_coil", "maintenance_mode"),
                                        ("state_change", "set", "maintenance_mode")])
        self.assertEqual(self.cap.events[1]["source_ip"], "192.0.2.10")

    def test_a_multiple_write_is_logged_before_all_its_changes(self):
        body = struct.pack(">HHB", 3, 3, 1) + bytes([0b101])   # siren on, camera off, inhibit on
        req(self.server, 0x0F, body)
        self.assertEqual(self.kinds(), [("protocol_request", "write_multiple_coils", "siren,camera_record,dispenser_inhibit"),
                                        ("state_change", "set", "siren"),
                                        ("state_change", "set", "camera_record"),
                                        ("state_change", "set", "dispenser_inhibit")])
        body = struct.pack(">HHB2H", 2, 2, 4, 45, 300)
        req(self.server, 0x10, body)
        self.assertEqual(self.kinds()[4:], [("protocol_request", "write_multiple_registers", "alarm_entry_delay,siren_duration"),
                                            ("state_change", "set", "alarm_entry_delay"),
                                            ("state_change", "set", "siren_duration")])

    def test_a_refused_write_changes_nothing(self):
        # breaker, test, output, charge mode, then an unmapped coil
        body = struct.pack(">HHB", 6, 5, 1) + bytes([0b01000])
        self.assertEqual(req(self.server, 0x0F, body), bytes([0x8F, 0x02]))
        self.assertEqual(self.kinds(), [("protocol_request", "write_multiple_coils", None)])
        self.assertEqual((self.plant.get("mains_breaker"), self.plant.get("ups_output_enable"),
                          self.plant.get("ups_charge_mode")), (1, 1, 0))


class PowerControlTests(unittest.TestCase):
    """CB-101, UPS-101.TEST, UPS-101.ENA, UPS-101.TDUR and UPS-101.LBCO: any
    client, no authentication."""

    def setUp(self):
        cfg = fconfig.load(REPO_CONFIG)
        self.plant = Plant(cfg["points"], cfg["timing"], cfg["physics"], rng=random.Random(1))
        self.cap = Capture()
        self.plant.add_listener(PlantObserver(self.plant, self.cap, cfg["points"]).on_change)
        self.server = ModbusServer(self.plant, cfg["protocols"]["modbus"], cfg["points"], self.cap, port=0)

    def bits(self, fc, address, count):
        resp = req(self.server, fc, struct.pack(">HH", address, count))
        raw = int.from_bytes(resp[2:], "little")
        return [(raw >> i) & 1 for i in range(count)]

    def regs(self, fc, address, count):
        resp = req(self.server, fc, struct.pack(">HH", address, count))
        return list(struct.unpack(">%dH" % count, resp[2:]))

    def test_the_new_points_read_at_their_defaults(self):
        self.assertEqual(self.bits(0x01, 6, 3), [1, 0, 1])           # CB-101 closed, no test, ENA on
        self.assertEqual(self.bits(0x02, 8, 1), [0])                 # ATM-001.TSD
        self.assertEqual(self.regs(0x03, 5, 2), [10, 10])            # TDUR 10 s, LBCO 10%
        self.assertEqual(self.regs(0x04, 11, 1), [50])               # UPS-101.RT 50 min

    def test_opening_the_breaker_is_a_mains_failure(self):
        req(self.server, 0x05, struct.pack(">HH", 6, 0x0000), ip="203.0.113.5")
        self.assertEqual(self.bits(0x02, 4, 4), [0, 1, 0, 1])        # EA-101 FAIL, on battery, TAH, OUT on
        changes = [(e["point"], e["new_value"], e["actor"], e["source_ip"], e["simulated"])
                   for e in self.cap.events if e["event_type"] == "state_change"]
        # UPS-101.CHGR stops with the mains, and UPS-101.CHST reads
        # DISCHARGING (5), the writer's doing too
        self.assertEqual(changes, [("mains_breaker", 0, "external", "203.0.113.5", False),
                                   ("mains_ok", 0, "external", "203.0.113.5", False),
                                   ("ups_on_battery", 1, "plant", "203.0.113.5", False),
                                   ("ups_charger", 0, "plant", "203.0.113.5", False),
                                   ("ups_charge_stage", 5, "plant", "203.0.113.5", False)])
        # UPS-101.IB on battery: negative, at 0.01 A, as INT16 two's complement
        raw = struct.unpack(">H", req(self.server, 0x04, struct.pack(">HH", 18, 1))[2:])[0]
        self.assertGreaterEqual(raw, 0x8000)
        self.assertAlmostEqual((raw - 0x10000) / 100.0, self.plant.get("ups_battery_current"), places=2)
        self.assertLess(self.plant.get("ups_battery_current"), -7.5)
        self.assertEqual(self.regs(0x04, 19, 1), [5])                # UPS-101.CHST DISCHARGING
        req(self.server, 0x05, struct.pack(">HH", 6, 0xFF00), ip="203.0.113.5")
        self.assertEqual(self.bits(0x02, 4, 2), [1, 0])

    def test_switching_the_ups_output_off_drops_the_load(self):
        req(self.server, 0x05, struct.pack(">HH", 8, 0x0000), ip="198.51.100.7")
        self.assertEqual(self.bits(0x02, 5, 3), [0, 0, 0])           # not on battery, TAH, OUT off
        self.assertEqual(self.regs(0x04, 10, 2), [0, 120])           # the fan stopped, RT at its high end
        req(self.server, 0x05, struct.pack(">HH", 8, 0xFF00), ip="198.51.100.7")
        self.assertEqual(self.bits(0x02, 7, 1), [1])

    def test_a_self_test_and_its_refusal(self):
        self.assertEqual(req(self.server, 0x06, struct.pack(">HH", 5, 60)), bytes([0x06]) + struct.pack(">HH", 5, 60))
        req(self.server, 0x05, struct.pack(">HH", 7, 0xFF00), ip="203.0.113.40")
        self.assertEqual((self.bits(0x01, 7, 1), self.bits(0x02, 5, 1)), ([1], [1]))
        req(self.server, 0x05, struct.pack(">HH", 7, 0x0000))        # an abort
        self.assertEqual(self.bits(0x01, 7, 1), [0])
        # refused while on battery: the write is answered normally, the coil stays 0
        req(self.server, 0x05, struct.pack(">HH", 6, 0x0000))
        resp = req(self.server, 0x05, struct.pack(">HH", 7, 0xFF00), ip="203.0.113.41")
        self.assertEqual(resp, bytes([0x05]) + struct.pack(">HH", 7, 0xFF00))
        self.assertEqual(self.bits(0x01, 7, 1), [0])
        logged = [e for e in self.cap.events if e["event_type"] == "protocol_request" and e["source_ip"] == "203.0.113.41"]
        self.assertEqual([(e["point"], e["value"], e["outcome"]) for e in logged], [("ups_test", 1, "success")])
        # the coil never moved; UPS-101's own report of the refusal, its reason
        # (UPS-101.TRSN ON BATTERY) and then its result, are the only changes,
        # the plant's, with the writer's address
        changes = [e for e in self.cap.events if e["event_type"] == "state_change" and e["source_ip"] == "203.0.113.41"]
        self.assertEqual([(e["point"], e["old_value"], e["new_value"], e["actor"]) for e in changes],
                         [("ups_test_refusal", 0, 1, "plant"), ("ups_test_result", 3, 4, "plant")])
        self.assertEqual(self.regs(0x04, 14, 1), [4])                # UPS-101.TRES REFUSED
        self.assertEqual(self.regs(0x04, 21, 1), [1])                # UPS-101.TRSN ON BATTERY

    def test_a_raised_cut_off_shows_in_the_runtime_at_once(self):
        # the write and the read back to back, with no physics tick between
        req(self.server, 0x06, struct.pack(">HH", 6, 99), ip="203.0.113.42")
        self.assertEqual(self.regs(0x04, 11, 1), [1])                # UPS-101.RT: 1 minute left
        req(self.server, 0x06, struct.pack(">HH", 6, 10))
        self.assertEqual(self.regs(0x04, 11, 1), [50])

    def test_the_setpoints_are_clamped_not_refused(self):
        for raw, stored in ((99, 99), (150, 99), (0, 0), (0xFFFF, 0)):
            req(self.server, 0x06, struct.pack(">HH", 6, raw))
            self.assertEqual(self.regs(0x03, 6, 1), [stored], raw)
        for raw, stored in ((1, 5), (3600, 3600), (5000, 3600), (0xFFFF, 5)):    # 0xFFFF is -1
            req(self.server, 0x06, struct.pack(">HH", 5, raw))
            self.assertEqual(self.regs(0x03, 5, 1), [stored], raw)


class SisPointTests(unittest.TestCase):
    """PLC-01's new points: UPS-101's charge mode and battery state, and
    SIS-01's five status relays wired to its inputs."""

    def setUp(self):
        cfg = fconfig.load(REPO_CONFIG)
        self.now = [1000.0]
        self.plant = Plant(cfg["points"], cfg["timing"], cfg["physics"], rng=random.Random(1),
                           clock=lambda: self.now[0], sis=cfg["sis"])
        self.cap = Capture()
        self.plant.add_listener(PlantObserver(self.plant, self.cap, cfg["points"]).on_change)
        self.server = ModbusServer(self.plant, cfg["protocols"]["modbus"], cfg["points"], self.cap, port=0)

    def tick(self, seconds=1):
        for _ in range(seconds):
            self.now[0] += 1
            self.plant.tick(1.0, self.now[0])

    def bits(self, fc, address, count):
        resp = req(self.server, fc, struct.pack(">HH", address, count))
        raw = int.from_bytes(resp[2:], "little")
        return [(raw >> i) & 1 for i in range(count)]

    def relays(self):
        return self.bits(0x02, 12, 5)        # HLTH, SIF-1.TRIP, SIF-2.TRIP, BYP, SIF-2.DMD

    def test_the_new_points_read_at_their_defaults(self):
        self.assertEqual(self.bits(0x01, 9, 1), [0])                 # UPS-101.CHG FLOAT
        self.assertEqual(self.bits(0x02, 9, 8), [1, 1, 0, 1, 0, 0, 0, 0])   # CHGR, BI-101, BFLT, the relays
        resp = req(self.server, 0x04, struct.pack(">HH", 12, 1))
        self.assertEqual(struct.unpack(">H", resp[2:]), (223,))        # UPS-101.TB 22.3 degC (x10)
        # the flow-throughs' points: SUP-401.PRE, SUP-401.REL, UPS-101.EPO at
        # rest, ATM-001.PC UP, UPS-101.TRES NONE; the map ends there
        self.assertEqual(self.bits(0x02, 17, 3), [0, 0, 0])
        self.assertEqual(struct.unpack(">HH", req(self.server, 0x04, struct.pack(">HH", 13, 2))[2:]), (2, 0))
        self.assertEqual(self.bits(0x02, 0, 20), [1, 1, 0, 0, 1, 0, 0, 1, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0])
        # beta.2's honest station: DI 20 CB-101.FTC and DI 21 CB-101.TRP at
        # rest; the discrete inputs end there
        self.assertEqual(self.bits(0x02, 20, 2), [0, 0])
        self.assertEqual(req(self.server, 0x02, struct.pack(">HH", 22, 1)), bytes([0x82, 0x02]))
        self.assertEqual(req(self.server, 0x04, struct.pack(">HH", 15, 1)), bytes([0x84, 0x02]))
        # and IR 21 UPS-101.TRSN (0 NONE), IR 22 AS-100.XT (0 s)
        self.assertEqual(struct.unpack(">HH", req(self.server, 0x04, struct.pack(">HH", 21, 2))[2:]), (0, 0))
        # UPS-101's card since beta.2, where the design allocates
        # them: IR 18 UPS-101.IB (0.02 A, x100), IR 19 UPS-101.CHST (3
        # FLOAT), IR 24 UPS-101.SOH (100 %); the addresses between are free
        # and answer illegal address
        self.assertEqual(struct.unpack(">HH", req(self.server, 0x04, struct.pack(">HH", 18, 2))[2:]), (2, 3))
        self.assertEqual(struct.unpack(">H", req(self.server, 0x04, struct.pack(">HH", 24, 1))[2:]), (100,))
        for address in (16, 17, 20, 23, 25):
            self.assertEqual(req(self.server, 0x04, struct.pack(">HH", address, 1)), bytes([0x84, 0x02]), address)

    def test_a_false_fire_drops_the_load_through_the_epo_and_the_release_relays(self):
        """Over Modbus: AT-401 forced over S7, SIF-2 trips, its
        power shutdown relay opens CB-101 and closes UPS-101's emergency
        power off (DI 19), the load drops (DI 7) though the battery is
        healthy; SUP-401's relays reach DI 17 and DI 18; the reset brings
        the load back on battery with CB-101 still open."""
        self.plant.sis_write({"at401_force_value": 20.0, "at401_force": 1}, source_ip="192.0.2.66")
        self.tick(4)
        self.assertEqual(self.bits(0x02, 14, 1), [1])                 # SIF-2.TRIP
        self.assertEqual(self.bits(0x01, 6, 1), [0])                  # CB-101 open
        self.assertEqual(self.bits(0x02, 4, 4), [0, 0, 0, 0])         # EA-101 FAIL, not on battery, OUT off
        self.assertEqual(self.bits(0x02, 17, 3), [1, 0, 1])           # PRE-DISCHARGE, EPO ACTIVE
        resp = req(self.server, 0x04, struct.pack(">HH", 11, 4))
        rt, _tb, pc, tres = struct.unpack(">HHHH", resp[2:])
        self.assertEqual((rt, pc), (120, 0))                          # no load, a battery: RT high; the PC off
        self.assertEqual(struct.unpack(">H", req(self.server, 0x04, struct.pack(">HH", 2, 1))[2:]), (100,))
        epo = [e for e in self.cap.events if e.get("point") == "ups_epo"][-1]
        self.assertEqual((epo["new_value"], epo["actor"], epo["source_ip"], epo["simulated"]),
                         (1, "plant", "192.0.2.66", False))
        load = [e for e in self.cap.events if e.get("point") == "load_powered"][-1]
        self.assertEqual((load["new_value"], load["actor"], load["source_ip"]), (0, "plant", "192.0.2.66"))
        self.tick(32)
        self.assertEqual(self.bits(0x02, 17, 2), [0, 1])               # RELEASED
        # the force off and the reset: XY-401A drops, the EPO with it, the load back on battery
        self.plant.sis_write({"at401_force": 0}, source_ip="192.0.2.66")
        self.tick(1)
        self.assertEqual(self.plant.sis_panel("reset", sif="SIF-2")[0], "done")
        self.assertEqual(self.bits(0x02, 4, 4), [0, 1, 0, 1])          # on battery, OUT on, CB-101 still open
        self.assertEqual(self.bits(0x02, 19, 1), [0])
        self.assertEqual(struct.unpack(">H", req(self.server, 0x04, struct.pack(">HH", 13, 1))[2:]), (1,))  # booting
        self.tick(45)
        self.assertEqual(struct.unpack(">H", req(self.server, 0x04, struct.pack(">HH", 13, 1))[2:]), (2,))
        req(self.server, 0x05, struct.pack(">HH", 6, 0xFF00), ip="198.51.100.20")
        self.assertEqual(self.bits(0x02, 4, 2), [1, 0])                # the mains back

    def test_the_charge_mode_over_modbus(self):
        resp = req(self.server, 0x05, struct.pack(">HH", 9, 0xFF00), ip="203.0.113.12")
        self.assertEqual(resp, bytes([0x05]) + struct.pack(">HH", 9, 0xFF00))
        self.assertEqual(self.plant.get("ups_charge_mode"), 1)
        changes = [e for e in self.cap.events if e["event_type"] == "state_change"]
        change = [e for e in changes if e["point"] == "ups_charge_mode"][-1]
        self.assertEqual((change["point"], change["operation"], change["actor"], change["source_ip"]),
                         ("ups_charge_mode", "set", "external", "203.0.113.12"))
        # on a full battery the charger goes from FLOAT to BOOST at once: UPS-101.CHST
        # follows the write, the plant's change with the writer's address
        stage = changes[-1]
        self.assertEqual((stage["point"], stage["actor"], stage["source_ip"]),
                         ("ups_charge_stage", "plant", "203.0.113.12"))

    def test_the_status_relays_in_run_and_in_stop(self):
        self.assertEqual(self.relays(), [1, 0, 0, 0, 0])
        self.plant.sis_write({"sif1_bypass": 1}, source_ip="203.0.113.12")
        self.plant.sis_inject("sis_at401", 13.0)
        self.tick(4)                                # SIF-2.DLY 3, an on-delay: the fourth scan
        self.assertEqual(self.relays(), [1, 0, 1, 1, 1])
        # CB-101 cannot be closed over Modbus while SIF-2 holds its shunt trip coil
        self.assertEqual(self.bits(0x01, 6, 1), [0])
        resp = req(self.server, 0x05, struct.pack(">HH", 6, 0xFF00), ip="203.0.113.12")
        self.assertEqual(resp, bytes([0x05]) + struct.pack(">HH", 6, 0xFF00))   # answered, not kept
        self.assertEqual(self.bits(0x01, 6, 1), [0])
        # in STOP every relay drops: PLC-01 reads FAULT and the other four NORMAL
        self.plant.sis_panel("cpu", value="STOP", source_ip="198.51.100.4")
        self.assertEqual(self.relays(), [0, 0, 0, 0, 0])
        self.assertEqual(self.bits(0x02, 9, 2), [0, 0])               # the charger off, BI-101 open
        req(self.server, 0x05, struct.pack(">HH", 6, 0xFF00))
        self.assertEqual(self.bits(0x01, 6, 1), [1])                 # now it closes


class RegisterValueTests(unittest.TestCase):
    def test_registers_round_half_up(self):
        plant, server, _ = make()
        for value, raw in ((22.25, 223), (22.35, 224), (22.24, 222), (22.0, 220)):
            plant.set_internal("enclosure_temp", value)
            self.assertEqual(struct.unpack(">BBH", req(server, 0x04, struct.pack(">HH", 0, 1)))[2], raw, value)

    def test_a_setpoint_written_with_two_decimals_reads_back_the_same_everywhere(self):
        plant, server, _ = make()
        plant.write("temp_setpoint", 22.25, protocol="bacnet")
        self.assertEqual(plant.get("temp_setpoint"), 22.3)
        self.assertEqual(struct.unpack(">BBH", req(server, 0x03, struct.pack(">HH", 0, 1)))[2], 223)

    def test_negative_int16_values_clamp_to_the_nearest_limit(self):
        plant, server, cap = make()
        req(server, 0x06, struct.pack(">HH", 0, 0xFFCE))             # -50 degC
        self.assertEqual(plant.get("temp_setpoint"), 10.0)
        self.assertEqual(cap.events[-1]["value"], 0xFFCE)            # the request logs the raw register
        plant.write("fan_override", 40)
        req(server, 0x06, struct.pack(">HH", 1, 0xFFFB))             # -5 %: automatic, not full speed
        self.assertEqual(plant.get("fan_override"), 0)
        req(server, 0x10, struct.pack(">HHB2H", 2, 2, 4, 0xFFFF, 0xFFFF))
        self.assertEqual((plant.get("alarm_entry_delay"), plant.get("siren_duration")), (0, 1))
        self.assertEqual(struct.unpack(">BBH", req(server, 0x03, struct.pack(">HH", 0, 1)))[2], 100)

    def test_a_range_that_needs_the_top_bit_is_read_unsigned(self):
        cfg = fconfig.load(REPO_CONFIG)
        points = copy.deepcopy(cfg["points"])
        for p in points:
            if p["name"] == "siren_duration":
                p["maximum"] = 40000
        server = ModbusServer(Plant(points, cfg["timing"], cfg["physics"]), cfg["protocols"]["modbus"],
                              points, None, port=0)
        self.assertEqual(server.register_value("siren_duration", 1, 0x9C40), 40000.0)
        self.assertAlmostEqual(server.register_value("temp_setpoint", 10, 0x9C40), -2553.6)


class IdentityTests(unittest.TestCase):
    def test_device_identification_comes_from_config_and_the_site(self):
        cfg = fconfig.load(REPO_CONFIG)
        plant = Plant(cfg["points"], cfg["timing"], cfg["physics"])
        modbus = cfg["protocols"]["modbus"]
        server = ModbusServer(plant, modbus, cfg["points"], None, port=0, site_name="Example Branch")
        self.assertTrue(req(server, 0x2B, bytes([0x0E, 0x04, 0x03])).endswith(modbus["vendor_url"].encode()))
        self.assertTrue(req(server, 0x2B, bytes([0x0E, 0x04, 0x06])).endswith(b"Example Branch"))
        named = ModbusServer(plant, dict(modbus, user_application_name="Plant Room 2"), cfg["points"], None,
                             port=0, site_name="Example Branch")
        self.assertTrue(req(named, 0x2B, bytes([0x0E, 0x04, 0x06])).endswith(b"Plant Room 2"))
        bare = ModbusServer(plant, {"port": 502}, cfg["points"], None, port=0)
        self.assertIn(b"MIC-PLC-2000\xff", req(bare, 0x11))


class EventTests(unittest.TestCase):
    def test_timestamps_always_carry_six_fractional_digits(self):
        on_the_second = datetime(2026, 12, 6, 1, 23, 7, 0, tzinfo=timezone.utc)
        self.assertEqual(timestamp(on_the_second), "2026-12-06T01:23:07.000000+00:00")
        event = Emitter(stdout=False).emit("telemetry")
        self.assertRegex(event["timestamp"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}\+00:00$")

    def test_the_first_snapshot_after_a_start_is_marked(self):
        cfg = fconfig.load(REPO_CONFIG)
        plant = Plant(cfg["points"], cfg["timing"], cfg["physics"], rng=random.Random(1))
        cap = Capture()
        observer = PlantObserver(plant, cap, cfg["points"])
        observer.telemetry(startup=True)
        observer.telemetry()
        self.assertEqual([e["operation"] for e in cap.events], ["startup", "snapshot"])
        self.assertEqual(cap.events[0]["value"]["temp_setpoint"], 22.0)
        json.dumps(cap.events[0])


class SocketTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_tcp_round_trip_and_multiple_requests(self):
        plant, server, cap = make()
        await server.start("127.0.0.1")
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            for tid, (fc, body) in enumerate([(0x04, struct.pack(">HH", 0, 1)), (0x05, struct.pack(">HH", 1, 0xFF00))], 1):
                pdu = bytes([fc]) + body
                writer.write(struct.pack(">HHHB", tid, 0, len(pdu) + 1, 1) + pdu)
                head = await reader.readexactly(7)
                got_tid, proto, length, unit = struct.unpack(">HHHB", head)
                payload = await reader.readexactly(length - 1)
                self.assertEqual((got_tid, proto, unit, payload[0]), (tid, 0, 1, fc))
            self.assertEqual(plant.get("maintenance_mode"), 1)
            writer.close()
            # a non-Modbus protocol id closes the connection
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            writer.write(struct.pack(">HHHB", 1, 7, 2, 1) + b"\x03")
            self.assertEqual(await reader.read(10), b"")
            writer.close()
        finally:
            await server.stop()


if __name__ == "__main__":
    unittest.main()
