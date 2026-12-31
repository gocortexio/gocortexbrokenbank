# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
import os
import random
import socket
import struct
import threading
import unittest

from facility import bacnet, config as fconfig
from facility.bacnet_bridge import (CANARY_INSTANCE, CANARY_TYPE, CANARY_VALUE, BacnetBridge,
                                    BacnetClient, BacnetRequestError, WriteLog)
from facility.bacnet_sniffer import BacnetSniffer, parse_packet
from facility.plant import ALARM_INTRUSION, ALARM_NORMAL, Plant

REPO_CONFIG = os.path.join(os.path.dirname(__file__), "..", "..", "config", "facility.yaml")


class FakeBacserv:
    """Answers ReadProperty, WriteProperty and WritePropertyMultiple for
    present-value, like bacserv: every object starts at zero."""

    def __init__(self):
        self.values = {}
        self.priorities = {}
        self.slots = {}   # label -> {priority: value}: a commandable object's priority array
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.2)
        self.running = True
        self.reads = 0
        self.writes = 0
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self):
        self.running = False
        self.sock.close()

    def _loop(self):
        while self.running:
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                return
            info = bacnet.parse_frame(data)
            if not info or info.get("service") not in ("read-property", "write-property",
                                                       "write-property-multiple"):
                continue
            label = info["object"]
            invoke = info["invoke_id"]
            if info["service"] == "write-property-multiple":
                for write in info["writes"]:
                    self._write(write["object"], write["value"], write["priority"])
                reply = struct.pack(">BBH", 0x81, 0x0A, 9) + b"\x01\x00" + bytes([0x20, invoke, 0x10])
                self.sock.sendto(reply, addr)
                continue
            if info["service"] == "read-property":
                self.reads += 1
                value = self.values.get(label, 0.0)
                otype = label.split(",")[0]
                encoded = (bacnet.app_enumerated(int(value)) if otype.startswith("binary")
                           else bacnet.app_real(value))
                otype_n, inst = bacnet.OBJECT_TYPES[otype], int(label.split(",")[1])
                apdu = (bytes([0x30, invoke, 0x0C]) + bacnet.context_object_id(0, otype_n, inst)
                        + bacnet.context_unsigned(1, 85) + b"\x3E" + encoded + b"\x3F")
                reply = struct.pack(">BBH", 0x81, 0x0A, 6 + len(apdu)) + b"\x01\x00" + apdu
            else:
                self._write(label, info["value"], info.get("priority"))
                reply = struct.pack(">BBH", 0x81, 0x0A, 9) + b"\x01\x00" + bytes([0x20, invoke, 0x0F])
            self.sock.sendto(reply, addr)

    def _write(self, label, value, priority):
        self.writes += 1
        priority = priority or 16
        slots = self.slots.setdefault(label, {})
        if value is None:
            slots.pop(priority, None)        # NULL relinquishes the slot
        else:
            slots[priority] = float(value)
            self.priorities[label] = priority
        # present-value is the highest-priority (lowest number) slot in use
        self.values[label] = slots[min(slots)] if slots else 0.0


def build():
    cfg = fconfig.load(REPO_CONFIG)
    plant = Plant(cfg["points"], cfg["timing"], cfg["physics"], rng=random.Random(2))
    fake = FakeBacserv()
    client = BacnetClient(0, timeout=1.0, bind="127.0.0.1")
    log = WriteLog()
    bridge = BacnetBridge(plant, cfg["points"], client, ("127.0.0.1", fake.port), log, interval=0.1)
    return plant, fake, bridge, log, client


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.plant, self.fake, self.bridge, self.log, self.client = build()

    def tearDown(self):
        self.fake.stop()
        self.client.close()

    def test_first_sync_pushes_everything_and_canary(self):
        written = self.bridge.sync_once()
        self.assertEqual(written, len(self.bridge.objects))
        self.assertEqual(self.fake.values["binary-value,0"], 1.0)      # alarm_armed
        self.assertEqual(self.fake.values["analog-value,1"], 22.0)     # setpoint
        self.assertEqual(self.fake.values["analog-value,0"], 22.0)     # temp sensor
        label = bacnet.object_label(CANARY_TYPE, CANARY_INSTANCE)
        self.assertEqual(self.fake.values[label], CANARY_VALUE)
        self.assertEqual(self.fake.priorities["binary-value,0"], 16)

    def test_steady_state_writes_nothing(self):
        self.bridge.sync_once()
        before = self.fake.writes
        self.assertEqual(self.bridge.sync_once(), 0)
        self.assertEqual(self.fake.writes, before)

    def test_external_write_to_setpoint_changes_the_plant(self):
        self.bridge.sync_once()
        changes = []
        self.plant.add_listener(changes.append)
        self.log.record("analog-value,1", "10.9.9.9", 8)
        self.fake.values["analog-value,1"] = 31.0
        self.bridge.sync_once()
        self.assertEqual(self.plant.get("temp_setpoint"), 31.0)
        self.assertEqual((changes[0].protocol, changes[0].source_ip, changes[0].simulated),
                         ("bacnet", "10.9.9.9", False))

    def test_external_write_is_clamped_and_corrected(self):
        self.bridge.sync_once()
        self.fake.values["analog-value,1"] = 90.0
        self.bridge.sync_once()
        self.assertEqual(self.plant.get("temp_setpoint"), 35.0)
        self.assertEqual(self.fake.values["analog-value,1"], 35.0)  # pushed back

    def test_external_write_to_a_command_object(self):
        self.bridge.sync_once()
        self.fake.values["binary-value,0"] = 0.0  # disarm over BACnet
        self.bridge.sync_once()
        self.assertEqual(self.plant.get("alarm_armed"), 0)

    def test_write_to_a_sensor_is_undone_and_plant_unchanged(self):
        self.bridge.sync_once()
        self.fake.values["analog-value,0"] = 99.0  # spoof the temperature
        self.bridge.sync_once()
        self.assertAlmostEqual(self.plant.get("enclosure_temp"), 22.0, delta=0.2)
        self.assertAlmostEqual(self.fake.values["analog-value,0"], 22.0, delta=0.2)

    def test_write_to_a_status_object_is_undone(self):
        self.bridge.sync_once()
        self.fake.values["binary-value,3"] = 0.0  # claim the door is open
        self.bridge.sync_once()
        self.assertEqual(self.plant.get("door_closed"), 1)
        self.assertEqual(self.fake.values["binary-value,3"], 1.0)
        self.assertEqual(self.plant.get("alarm_state"), 0)

    def test_plant_change_over_another_protocol_reaches_bacnet(self):
        self.bridge.sync_once()
        self.plant.write("maintenance_mode", 1, protocol="modbus")
        self.bridge.sync_once()
        self.assertEqual(self.fake.values["binary-value,1"], 1.0)

    def test_plant_change_releases_an_outside_writers_slot(self):
        label = "binary-value,1"   # maintenance mode
        self.bridge.sync_once()
        # a client commands maintenance on at priority 8
        self.fake.slots[label][8] = 1.0
        self.fake.values[label] = 1.0
        self.log.record(label, "10.9.9.9", 8)
        self.bridge.sync_once()
        self.assertEqual(self.plant.get("maintenance_mode"), 1)
        # the plant turns it off over Modbus: slot 8 is released, 0 written at 16
        self.plant.write("maintenance_mode", 0, protocol="modbus")
        self.bridge.sync_once()
        self.assertNotIn(8, self.fake.slots[label])
        self.assertEqual(self.fake.values[label], 0.0)
        self.assertEqual(self.fake.priorities[label], 16)
        # so a later write at the default priority 16 still reaches the plant
        self.fake.slots[label][16] = 1.0
        self.fake.values[label] = 1.0
        self.bridge.sync_once()
        self.assertEqual(self.plant.get("maintenance_mode"), 1)

    def test_bacserv_restart_is_not_mistaken_for_writes(self):
        self.bridge.sync_once()
        self.fake.values.clear()  # restarted: everything back to zero, canary gone
        self.bridge.sync_once()
        self.assertEqual(self.plant.get("alarm_armed"), 1)       # not disarmed
        self.assertEqual(self.plant.get("temp_setpoint"), 22.0)  # not reset
        self.assertEqual(self.fake.values["binary-value,0"], 1.0)  # re-pushed

    def test_write_property_multiple_is_applied_and_attributed(self):
        # The sniffer sees the request first and records who sent it; the
        # bridge then finds the change and attributes it.
        self.bridge.sync_once()
        changes = []
        self.plant.add_listener(changes.append)
        specs = [(5, 0, [(85, bacnet.app_enumerated(0), 8)])]
        sniffer = BacnetSniffer(SnifferTests.Cap(), {"port": 47808}, self.log)
        sniffer.handle("192.0.2.40", 47808, 47808, bacnet.write_property_multiple_request(7, specs))
        writer = BacnetClient(0, timeout=1.0, bind="127.0.0.1")
        try:
            writer._exchange(("127.0.0.1", self.fake.port),
                             lambda i: bacnet.write_property_multiple_request(i, specs))
        finally:
            writer.close()
        self.bridge.sync_once()
        self.assertEqual(self.plant.get("alarm_armed"), 0)
        armed = [c for c in changes if c.point == "alarm_armed"][0]
        self.assertEqual((armed.protocol, armed.source_ip, armed.actor, armed.simulated),
                         ("bacnet", "192.0.2.40", "external", False))
        # the writer's slot 8 is released when the plant changes the object again
        self.plant.write("alarm_armed", 1, protocol="modbus")
        self.bridge.sync_once()
        self.assertEqual(self.fake.values["binary-value,0"], 1.0)
        self.assertNotIn(8, self.fake.slots["binary-value,0"])

    def test_unreachable_bacserv_raises_and_run_recovers(self):
        self.fake.stop()
        with self.assertRaises(BacnetRequestError):
            self.bridge.sync_once()

    def test_repeat_disarm_over_bacnet_clears_a_latched_alarm(self):
        label = "binary-value,0"   # alarm_armed
        self.plant.write("alarm_armed", 0, protocol="modbus")
        self.bridge.sync_once()
        self.plant.set_internal("tamper", 1)      # a 24-hour zone: alarm while disarmed
        self.assertEqual(self.plant.get("alarm_state"), ALARM_INTRUSION)
        self.bridge.sync_once()
        # A client writes BV0 = 0, the value it already holds
        self.log.record(label, "198.51.100.20", 16, value=0)
        self.bridge.sync_once()
        self.assertEqual(self.plant.get("alarm_state"), ALARM_NORMAL)
        # The write is acted on once: a later alarm is not cleared by it
        self.plant.set_internal("tamper", 0)
        self.plant.set_internal("tamper", 1)
        self.bridge.sync_once()
        self.bridge.sync_once()
        self.assertEqual(self.plant.get("alarm_state"), ALARM_INTRUSION)

    def test_a_write_to_another_property_is_not_a_repeat_command(self):
        self.plant.write("alarm_armed", 0, protocol="modbus")
        self.bridge.sync_once()
        self.plant.set_internal("tamper", 1)
        self.bridge.sync_once()
        self.log.record("binary-value,0", "198.51.100.20", 16, value=None)
        self.bridge.sync_once()
        self.assertEqual(self.plant.get("alarm_state"), ALARM_INTRUSION)

    def test_writes_before_a_full_push_are_not_replayed(self):
        self.plant.write("alarm_armed", 0, protocol="modbus")
        self.log.record("binary-value,0", "198.51.100.20", 16, value=0)
        self.bridge.sync_once()                   # the first pass pushes the plant
        self.plant.set_internal("tamper", 1)
        self.bridge.sync_once()
        self.assertEqual(self.plant.get("alarm_state"), ALARM_INTRUSION)

    def test_a_real_is_rounded_like_the_same_write_over_mqtt(self):
        self.bridge.sync_once()
        # 23.55 travels as the float32 23.5499992
        self.fake.values["analog-value,1"] = 23.55
        self.bridge.sync_once()
        self.assertEqual(self.plant.get("temp_setpoint"), 23.6)
        self.plant.write("temp_setpoint", 23.55, protocol="mqtt")
        self.assertEqual(self.plant.get("temp_setpoint"), 23.6)

    def test_client_ignores_replies_from_anyone_but_the_server(self):
        self.bridge.sync_once()
        forger = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        forger.bind(("127.0.0.1", 0))
        self.addCleanup(forger.close)
        # A forged ack for the next invoke id, queued before the real one
        invoke = (self.client._invoke + 1) & 0xFF
        apdu = (bytes([0x30, invoke, 0x0C])
                + bacnet.context_object_id(0, bacnet.OBJECT_TYPES["analog-value"], 1)
                + bacnet.context_unsigned(1, 85) + b"\x3E" + bacnet.app_real(35.0) + b"\x3F")
        forged = struct.pack(">BBH", 0x81, 0x0A, 6 + len(apdu)) + b"\x01\x00" + apdu
        forger.sendto(forged, ("127.0.0.1", self.client.source_port))
        value = self.client.read_property(("127.0.0.1", self.fake.port),
                                          bacnet.OBJECT_TYPES["analog-value"], 1)
        self.assertEqual(value, 22.0)


class PowerAndFireChainTests(unittest.TestCase):
    """BMS-01 sees the power and fire chain, binary-value 11 to 17 and
    analog-value 4, kept in step with the real plant and SIS-01."""

    CHAIN = ("binary-value,11", "binary-value,12", "binary-value,13", "binary-value,14", "binary-value,15",
             "binary-value,16", "binary-value,17")

    def setUp(self):
        cfg = fconfig.load(REPO_CONFIG)
        self.now = [1000.0]
        self.plant = Plant(cfg["points"], cfg["timing"], cfg["physics"], rng=random.Random(2),
                           clock=lambda: self.now[0], sis=cfg["sis"])
        self.fake = FakeBacserv()
        self.client = BacnetClient(0, timeout=1.0, bind="127.0.0.1")
        self.log = WriteLog()
        self.bridge = BacnetBridge(self.plant, cfg["points"], self.client, ("127.0.0.1", self.fake.port),
                                   self.log, interval=0.1)
        self.addCleanup(self.fake.stop)
        self.addCleanup(self.client.close)
        self.bridge.sync_once()

    def tick(self, seconds=1):
        for _ in range(seconds):
            self.now[0] += 1
            self.plant.tick(1.0, self.now[0])

    def chain(self):
        return [int(self.fake.values.get(label, -1)) for label in self.CHAIN]

    def test_the_objects_at_rest(self):
        self.assertEqual(self.chain(), [0, 0, 0, 0, 1, 0, 1])
        self.assertAlmostEqual(self.fake.values["analog-value,4"], self.plant.get("ups_battery_temp"), delta=0.05)
        self.assertEqual([o for o in self.bridge.objects if o.get("instance", 0) >= 18], [])

    def test_a_false_fire_reaches_the_bms(self):
        self.plant.sis_write({"at401_force_value": 20.0, "at401_force": 1}, source_ip="192.0.2.66")
        self.tick(1)
        self.bridge.sync_once()
        self.assertEqual(self.fake.values["binary-value,10"], 1.0)              # SIF-2.DMD
        self.tick(3)
        self.bridge.sync_once()
        # pre-discharge, the UPS output off (the EPO), the battery still there
        self.assertEqual(self.chain(), [1, 0, 0, 0, 0, 0, 1])
        self.tick(32)
        self.bridge.sync_once()
        self.assertEqual(self.chain(), [0, 1, 0, 0, 0, 0, 1])                  # released

    def test_the_proof_tests_smoke_comes_with_the_bypass_status(self):
        self.plant.sis_write({"sif2_bypass": 1}, source_ip="192.0.2.66")
        self.plant.sis_inject("sis_at401", 13.0)
        self.tick(1)
        self.bridge.sync_once()
        self.assertEqual((self.fake.values["binary-value,10"], self.fake.values["binary-value,13"]), (1.0, 1.0))

    def test_the_bypass_status_is_either_functions(self):
        """binary-value 13 is SIS-01's bypass status relay, set for either
        function: with only SIF-1 bypassed a fire still trips SIF-2, and
        BMS-01 sees the fire with the bypass status set."""
        self.plant.sis_write({"sif1_bypass": 1}, source_ip="192.0.2.66")
        self.tick(1)
        self.bridge.sync_once()
        self.assertEqual(self.fake.values["binary-value,13"], 1.0)
        self.plant.sis_write({"at401_force_value": 20.0, "at401_force": 1}, source_ip="192.0.2.66")
        self.tick(4)
        self.bridge.sync_once()
        self.assertEqual(self.plant.get("sif2_tripped"), 1)
        self.assertEqual((self.fake.values["binary-value,10"], self.fake.values["binary-value,11"],
                          self.fake.values["binary-value,13"]), (1.0, 1.0, 1.0))

    def test_on_battery_and_the_isolator(self):
        self.plant.set_grid(0)
        self.bridge.sync_once()
        self.assertEqual(self.chain()[3:5], [1, 1])                              # on battery, output on
        self.plant.set_grid(1)
        self.plant.sis_inject("sis_tt301a", 50.0)
        self.plant.sis_inject("sis_tt301b", 50.0)
        self.tick(6)
        self.bridge.sync_once()
        self.assertEqual(self.chain()[6], 0)                                     # BI-101 open by SIF-1

    def test_a_write_to_the_ups_output_is_undone(self):
        label = "binary-value,15"
        self.fake.slots[label][8] = 0.0
        self.fake.values[label] = 0.0
        self.log.record(label, "192.0.2.66", 8)
        changes = []
        self.plant.add_listener(changes.append)
        self.bridge.sync_once()
        self.assertEqual(self.plant.get("load_powered"), 1)
        self.assertEqual(changes, [])
        self.assertEqual(self.fake.values[label], 1.0)
        self.assertNotIn(8, self.fake.slots[label])


class SnifferTests(unittest.TestCase):
    @staticmethod
    def packet(src_ip, src_port, dst_port, payload, dst_ip="172.20.0.2"):
        udp = struct.pack(">HHHH", src_port, dst_port, 8 + len(payload), 0) + payload
        ip = (struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0)
              + socket.inet_aton(src_ip) + socket.inet_aton(dst_ip))
        return bytes(6) + bytes(6) + b"\x08\x00" + ip + udp

    class Cap:
        def __init__(self):
            self.events = []

        def emit(self, event_type, **fields):
            event = dict(fields, event_type=event_type)
            self.events.append(event)
            return event

    def setUp(self):
        self.cap = self.Cap()
        self.log = WriteLog()
        self.sniffer = BacnetSniffer(self.cap, {"port": 47808, "bridge_source_port": 47900,
                                                "bms_source_port": 47901},
                                     self.log, local_ips={"172.20.0.2"})

    def feed(self, src_ip, src_port, payload, dst_port=47808):
        raw = self.packet(src_ip, src_port, dst_port, payload)
        decoded = parse_packet(raw)
        self.assertIsNotNone(decoded)
        return self.sniffer.handle(decoded[0], decoded[1], decoded[3], decoded[4])

    def test_write_is_logged_before_the_bridge_can_attribute_it(self):
        order = []

        class Log:
            def record(self, label, source_ip, priority, value=None):
                order.append(("record", label))

        class Emitter:
            def emit(self, event_type, **fields):
                order.append(("emit", fields["operation"]))
                return fields

        sniffer = BacnetSniffer(Emitter(), {"port": 47808, "bridge_source_port": 47900,
                                            "bms_source_port": 47901}, Log())
        frame = bacnet.write_property_request(3, 2, 1, 85, bacnet.app_real(35.0), 8)
        sniffer.handle("10.9.9.9", 51000, 47808, frame)
        self.assertEqual(order, [("emit", "write-property"), ("record", "analog-value,1")])

    def test_parse_packet(self):
        raw = self.packet("10.1.1.1", 5000, 47808, b"abc")
        self.assertEqual(parse_packet(raw), ("10.1.1.1", 5000, "172.20.0.2", 47808, b"abc"))
        self.assertIsNone(parse_packet(raw[:20]))
        self.assertIsNone(parse_packet(raw[:12] + b"\x86\xdd" + raw[14:]))  # IPv6 ethertype
        tcp = bytearray(raw)
        tcp[14 + 9] = 6
        self.assertIsNone(parse_packet(bytes(tcp)))

    def test_external_write_is_logged_and_recorded(self):
        frame = bacnet.write_property_request(3, 2, 1, 85, bacnet.app_real(35.0), 8)
        event = self.feed("10.9.9.9", 51000, frame)
        self.assertEqual((event["operation"], event["bacnet_object"], event["bacnet_property"],
                          event["value"], event["bacnet_priority"]),
                         ("write-property", "analog-value,1", "present-value", 35.0, 8))
        self.assertEqual((event["source_ip"], event["simulated"], event["actor"]),
                         ("10.9.9.9", False, "external"))
        self.assertEqual(self.log.recent("analog-value,1"), ("10.9.9.9", 8))
        # The value written is kept, so a write of the value already there
        # can be told from no write at all
        self.assertAlmostEqual(self.log.last_write("analog-value,1")[1], 35.0)

    def test_write_property_multiple_is_logged_once_per_write_and_recorded(self):
        frame = bacnet.write_property_multiple_request(5, [
            (5, 0, [(85, bacnet.app_enumerated(0), 8)]),
            (5, 1, [(85, bacnet.app_enumerated(1), None)]),
        ])
        first = self.feed("192.0.2.41", 51001, frame)
        self.assertEqual((first["operation"], first["bacnet_service"], first["bacnet_object"],
                          first["bacnet_property"], first["value"], first["bacnet_priority"]),
                         ("write-property-multiple", "write-property-multiple", "binary-value,0",
                          "present-value", 0, 8))
        self.assertEqual([(e["bacnet_object"], e["value"], e["bacnet_priority"]) for e in self.cap.events],
                         [("binary-value,0", 0, 8), ("binary-value,1", 1, None)])
        self.assertTrue(all(e["source_ip"] == "192.0.2.41" and e["outcome"] == "request"
                            for e in self.cap.events))
        self.assertEqual(self.log.recent("binary-value,0"), ("192.0.2.41", 8))
        self.assertEqual(self.log.recent("binary-value,1"), ("192.0.2.41", 16))

    def test_a_broken_write_property_multiple_is_still_logged(self):
        frame = bacnet.write_property_multiple_request(5, [(5, 0, [(85, bacnet.app_enumerated(0), 8)])])
        event = self.feed("192.0.2.42", 51002, frame[:-1])      # the closing tag of the list is missing
        self.assertEqual((event["outcome"], event["bacnet_object"]), ("malformed", "binary-value,0"))
        self.assertEqual(self.log.recent("binary-value,0"), ("192.0.2.42", 8))
        event = self.feed("192.0.2.42", 51002, frame[:12])
        self.assertEqual((event["outcome"], event["bacnet_object"], len(self.cap.events)), ("malformed", None, 2))

    def test_bms_poller_write_property_multiple_is_not_recorded(self):
        frame = bacnet.write_property_multiple_request(5, [(5, 0, [(85, bacnet.app_enumerated(1), None)])])
        event = self.feed("127.0.0.1", 47901, frame)
        self.assertEqual((event["simulated"], event["actor"]), (True, "bms-poller"))
        self.assertEqual(self.log.recent("binary-value,0"), (None, None))

    def test_who_is_broadcast_and_range(self):
        event = self.feed("10.9.9.9", 47808, bacnet.who_is_request(1, 500, broadcast=True))
        self.assertEqual((event["operation"], event["bvlc_function"], event["value"]),
                         ("who-is", "original-broadcast-npdu", "1-500"))

    def test_bvlc_management_is_logged_by_function_name(self):
        event = self.feed("10.9.9.9", 47808, bytes.fromhex("8105 0006 003c"))
        self.assertEqual((event["operation"], event["value"]), ("register-foreign-device", 60))

    def test_bridge_housekeeping_is_suppressed(self):
        self.assertIsNone(self.feed("127.0.0.1", 47900, bacnet.read_property_request(1, 2, 0, 85)))

    def test_bms_poller_is_simulated_and_does_not_record_writes(self):
        frame = bacnet.write_property_request(1, 2, 1, 85, bacnet.app_real(22.0), 16)
        event = self.feed("127.0.0.1", 47901, frame)
        self.assertEqual((event["simulated"], event["actor"]), (True, "bms-poller"))
        self.assertEqual(self.log.recent("analog-value,1"), (None, None))

    def test_other_loopback_traffic_is_external(self):
        event = self.feed("127.0.0.1", 40000, bacnet.read_property_request(1, 2, 0, 85))
        self.assertEqual((event["simulated"], event["actor"]), (False, "external"))

    def test_replies_and_own_i_am_are_ignored(self):
        i_am = bytes.fromhex("810b000c01001000c4020003e8")
        self.assertIsNone(self.feed("172.20.0.2", 47808, i_am))
        self.assertIsNone(self.feed("10.1.1.1", 47808, bacnet.read_property_request(1, 2, 0, 85), dst_port=5000))
        self.assertIsNone(self.feed("10.1.1.1", 47808, b"not bacnet"))

    def test_a_remote_i_am_is_logged(self):
        i_am = bytes.fromhex("810b000c01001000c4020003e8")
        self.assertEqual(self.feed("10.5.5.5", 47808, i_am)["operation"], "i-am")


if __name__ == "__main__":
    unittest.main()
