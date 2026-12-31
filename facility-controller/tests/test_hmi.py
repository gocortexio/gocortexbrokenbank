# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The plant monitoring station: its Modbus client, the collector's alarm and
command logic, and the web server."""
import asyncio
import copy
import http.client
import json
import os
import random
import socket
import threading
import unittest

from facility import config as fconfig
from facility.bacnet_bridge import BacnetRequestError
from facility.hmi import collector as hcollector
from facility.hmi.collector import Collector
from facility.hmi.server import make_server
from facility.modbus_client import ModbusClient, ModbusError
from facility.modbus_server import ModbusServer
from facility.plant import Plant

REPO_CONFIG = os.path.join(os.path.dirname(__file__), "..", "..", "config", "facility.yaml")
CFG = fconfig.load(REPO_CONFIG)


class Capture:
    def __init__(self):
        self.events = []

    def emit(self, event_type, **fields):
        self.events.append(dict(fields, event_type=event_type))

    def ops(self, operation):
        return [e for e in self.events if e.get("operation") == operation]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Clock:
    def __init__(self, now=1000000.0):
        self.now = now

    def __call__(self):
        return self.now


class FakeModbus:
    """Answers reads from a values dict the way PLC-01 lays them out."""

    def __init__(self, cfg):
        self.points = cfg["points"]
        self.values = {p["name"]: p["default"] for p in self.points}
        self.fail = None
        self.writes = []

    def read_table(self, table, address, count):
        if self.fail:
            raise self.fail
        out = []
        for addr in range(address, address + count):
            for p in self.points:
                spec = p.get("modbus")
                if spec and spec["table"] == table and spec["address"] == addr:
                    out.append(int(round(self.values[p["name"]] * spec.get("scale", 1))))
        return out

    def write_coil(self, address, on):
        if self.fail:
            raise self.fail
        self.writes.append(("coil", address, on))

    def write_register(self, address, value):
        if self.fail:
            raise self.fail
        self.writes.append(("register", address, value))


class FakeBacnet:
    def __init__(self, modbus):
        self.modbus = modbus
        self.override = {}
        self.fail = False

    def read_property(self, target, object_type, instance):
        if self.fail:
            raise BacnetRequestError("timeout")
        for p in CFG["points"]:
            spec = p.get("bacnet")
            if spec and spec["instance"] == instance and (
                    (spec["type"] == "binary-value") == (object_type == 5)):
                return self.override.get(p["name"], self.modbus.values[p["name"]])
        raise BacnetRequestError("unknown object")


SERVICES = [{"name": n, "state": "RUNNING", "pid": i + 10, "description": "", "uptime": 60}
            for i, n in enumerate(("bacserv", "facility", "hmi", "mosquitto"))]


def make_collector(cfg=None):
    cfg = cfg or CFG
    clock = Clock()
    cap = Capture()
    modbus = FakeModbus(cfg)
    bac = FakeBacnet(modbus)
    services = {"list": copy.deepcopy(SERVICES), "error": None}

    def service_fn():
        if services["error"]:
            raise OSError(services["error"])
        return copy.deepcopy(services["list"])

    col = Collector(cfg, cap, modbus=modbus, bacnet_client=bac,
                    mqtt_factory=lambda cb: None, services=service_fn, clock=clock)
    col.links["bus"].ok(clock())
    # a live camera, so only the condition under test raises an alarm
    col.on_mqtt_message(cfg["protocols"]["mqtt"]["root"] + "/camera/status", json.dumps(
        {"online": True, "recording": True, "fw": "CAM-2.4.1", "ts": clock()}).encode())
    return col, clock, cap, modbus, bac, services


def settle(col, clock, seconds=hcollector.STARTUP_GRACE + 1):
    clock.now += seconds


def read_static(name):
    with open(os.path.join(os.path.dirname(__file__), "..", "facility", "hmi", "static", name),
              encoding="utf-8") as handle:
        return handle.read()


def alarm_ids(snapshot, active=None):
    return {a["id"] for a in snapshot["alarms"] if active is None or a["active"] == active}


class ModbusClientTests(unittest.TestCase):
    """The station's Modbus client against the real Modbus server."""

    def setUp(self):
        self.hmi_port = free_port()
        cfg = copy.deepcopy(CFG)
        cfg["protocols"]["modbus"]["hmi_source_port"] = self.hmi_port
        self.plant = Plant(cfg["points"], cfg["timing"], cfg["physics"], rng=random.Random(1))
        self.cap = Capture()
        self.server = ModbusServer(self.plant, cfg["protocols"]["modbus"], cfg["points"], self.cap, port=0)
        self.loop = asyncio.new_event_loop()
        ready = threading.Event()

        def run():
            asyncio.set_event_loop(self.loop)
            self.loop.run_until_complete(self.server.start(host="127.0.0.1"))
            ready.set()
            self.loop.run_forever()

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        ready.wait(5)

    def tearDown(self):
        asyncio.run_coroutine_threadsafe(self.server.stop(), self.loop).result(5)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)
        self.loop.close()

    def client(self, source_port=0):
        return ModbusClient("127.0.0.1", self.server.port, source_port=source_port, timeout=2.0)

    def test_reads_scaled_registers_and_bits(self):
        self.plant.set_internal("enclosure_temp", 23.4)
        client = self.client()
        try:
            self.assertEqual(client.read_table("input_register", 0, 2), [234, 45])
            self.assertEqual(client.read_table("coil", 0, 5), [1, 0, 0, 0, 1])
            self.assertEqual(client.read_table("discrete_input", 0, 7), [1, 1, 0, 0, 1, 0, 0])
        finally:
            client.close()

    def test_exception_response_is_a_modbus_error_and_the_link_stays_up(self):
        client = self.client()
        try:
            with self.assertRaises(ModbusError) as ctx:
                client.read_table("input_register", 90, 1)
            self.assertEqual(ctx.exception.code, 2)
            self.assertTrue(client.connected)
            self.assertEqual(client.read_table("holding_register", 0, 1), [220])
        finally:
            client.close()

    def test_station_reads_are_not_logged_and_its_writes_are(self):
        client = self.client(source_port=self.hmi_port)
        try:
            client.read_table("coil", 0, 5)
            client.read_table("input_register", 0, 5)
            self.assertEqual(self.cap.events, [])
            client.write_coil(0, False)
            client.write_register(0, 255)
        finally:
            client.close()
        self.assertEqual(self.plant.get("alarm_armed"), 0)
        self.assertEqual(self.plant.get("temp_setpoint"), 25.5)
        requests = [e for e in self.cap.events if e["event_type"] == "protocol_request"]
        self.assertEqual([e["operation"] for e in requests], ["write_single_coil", "write_single_register"])
        for event in requests:
            self.assertEqual((event["actor"], event["simulated"], event["source_port"]),
                             ("hmi", False, self.hmi_port))

    def test_other_clients_reads_are_logged_as_external(self):
        client = self.client()
        try:
            client.read_table("coil", 0, 1)
        finally:
            client.close()
        self.assertEqual(len(self.cap.events), 1)
        self.assertEqual(self.cap.events[0]["actor"], "external")

    def test_refused_connection_is_an_oserror(self):
        client = ModbusClient("127.0.0.1", free_port(), timeout=1.0)
        with self.assertRaises(OSError):
            client.read_table("coil", 0, 1)
        self.assertFalse(client.connected)


class CollectorTests(unittest.TestCase):
    def test_poll_decodes_scaled_values(self):
        col, clock, _, modbus, _, _ = make_collector()
        modbus.values["enclosure_temp"] = 23.4
        self.assertTrue(col.poll_modbus())
        self.assertEqual(col.plc["enclosure_temp"], 23.4)
        self.assertEqual(col.plc["alarm_armed"], 1)
        self.assertEqual(col.links["plc"].status, "ok")

    def test_comm_failure_raises_then_returns_to_normal_until_acknowledged(self):
        col, clock, _, modbus, _, _ = make_collector()
        col.poll_modbus()
        settle(col, clock)
        modbus.fail = ConnectionRefusedError(111, "Connection refused")
        col.poll_modbus()
        self.assertEqual(col.links["plc"].status, "ok")  # one lost reply is not a failure
        col.poll_modbus()
        snap = col.evaluate()
        self.assertIn("comm_plc", alarm_ids(snap, active=True))
        self.assertFalse(snap["plc"]["fresh"])
        modbus.fail = None
        clock.now += 1
        col.poll_modbus()
        snap = col.evaluate()
        alarm = [a for a in snap["alarms"] if a["id"] == "comm_plc"][0]
        self.assertEqual((alarm["active"], alarm["acked"]), (False, False))
        self.assertEqual(col.acknowledge("comm_plc"), 1)
        self.assertNotIn("comm_plc", alarm_ids(col.evaluate()))

    def test_acknowledged_alarm_clears_when_it_returns_to_normal(self):
        col, clock, _, modbus, _, _ = make_collector()
        settle(col, clock)
        modbus.values["alarm_state"] = 2
        col.poll_modbus()
        self.assertIn("intrusion", alarm_ids(col.evaluate(), active=True))
        self.assertEqual(col.acknowledge(), 1)
        snap = col.evaluate()
        self.assertTrue([a for a in snap["alarms"] if a["id"] == "intrusion"][0]["acked"])
        modbus.values["alarm_state"] = 0
        clock.now += 1
        col.poll_modbus()
        self.assertNotIn("intrusion", alarm_ids(col.evaluate()))

    def test_no_comm_or_service_alarms_while_starting(self):
        col, clock, _, modbus, bac, services = make_collector()
        modbus.fail = OSError("down")
        bac.fail = True
        services["list"][0]["state"] = "STARTING"
        for _ in range(2):
            col.poll_modbus()
            col.poll_bacnet()
        col.poll_services()
        self.assertEqual(alarm_ids(col.evaluate()), set())
        settle(col, clock)
        self.assertTrue({"comm_plc", "comm_bms", "svc_bacserv"} <= alarm_ids(col.evaluate()))

    def test_bms_mismatch_waits_for_a_steady_plc_value(self):
        col, clock, _, modbus, bac, _ = make_collector()
        settle(col, clock)
        col.poll_modbus()
        modbus.values["door_closed"] = 0
        bac.override["door_closed"] = 1
        clock.now += 1
        col.poll_modbus()
        col.poll_bacnet()
        self.assertNotIn("mismatch_door_closed", alarm_ids(col.evaluate()))
        clock.now += col.steady_seconds + 1
        col.poll_modbus()
        col.poll_bacnet()
        snap = col.evaluate()
        self.assertIn("mismatch_door_closed", alarm_ids(snap, active=True))
        self.assertEqual(snap["mismatch"]["door_closed"], {"plc": 0, "bms": 1})

    def test_stopped_service_and_restarted_service(self):
        col, clock, _, _, _, services = make_collector()
        settle(col, clock)
        col.poll_services()
        services["list"][0]["state"] = "STOPPED"
        services["list"][0]["pid"] = 0
        col.poll_services()
        self.assertIn("svc_bacserv", alarm_ids(col.evaluate(), active=True))
        services["list"][0]["state"] = "RUNNING"
        services["list"][0]["pid"] = 99
        services["list"][3]["pid"] = 77
        clock.now += 1
        col.poll_services()
        snap = col.evaluate()
        self.assertIn("svc_restart_mosquitto", alarm_ids(snap, active=True))
        self.assertNotIn("svc_bacserv", alarm_ids(snap, active=True))
        clock.now += hcollector.RESTART_ALARM_SECONDS + 1
        self.assertNotIn("svc_restart_mosquitto", alarm_ids(col.evaluate(), active=True))
        self.assertTrue(any("restarted: pid 13 -> 77" in j["text"] for j in col.journal))

    def test_supervisord_unreachable(self):
        col, clock, _, _, _, services = make_collector()
        settle(col, clock)
        services["error"] = "no such file"
        col.poll_services()
        snap = col.evaluate()
        self.assertIn("svc_rpc", alarm_ids(snap, active=True))
        self.assertEqual(snap["services"], None)

    def test_camera_status_freshness_and_last_will(self):
        col, clock, _, _, _, _ = make_collector()
        settle(col, clock)
        root = CFG["protocols"]["mqtt"]["root"]
        status = {"online": True, "recording": True, "fw": "CAM-2.4.1", "ts": clock.now}
        col.on_mqtt_message(root + "/camera/status", json.dumps(status).encode())
        self.assertTrue(col.evaluate()["camera"]["online"])
        clock.now += col.camera_stale + 1
        self.assertFalse(col.evaluate()["camera"]["online"])
        status.update(ts=clock.now)
        col.on_mqtt_message(root + "/camera/status", json.dumps(status).encode())
        self.assertTrue(col.evaluate()["camera"]["online"])
        status.update(online=False)
        col.on_mqtt_message(root + "/camera/status", json.dumps(status).encode())
        snap = col.evaluate()
        self.assertFalse(snap["camera"]["online"])
        self.assertIn("cam_signal", alarm_ids(snap, active=True))
        self.assertEqual(snap["links"]["cam"]["error"], "camera reports offline")

    def test_camera_ignores_oversized_and_malformed_payloads(self):
        col, clock, _, _, _, _ = make_collector()
        root = CFG["protocols"]["mqtt"]["root"]
        col.on_mqtt_message(root + "/camera/event", b"{" + b" " * hcollector.MAX_PAYLOAD + b"}")
        col.on_mqtt_message(root + "/camera/event", b"\xff\xfe")
        col.on_mqtt_message(root + "/camera/status", b"[1, 2]")
        self.assertEqual(list(col.camera["events"]), [])
        self.assertTrue(col.camera["status"]["online"])
        self.assertEqual(col.bus["messages"], 4)

    def test_command_writes_the_point_and_logs_the_browser(self):
        col, clock, cap, modbus, _, _ = make_collector()
        col.poll_modbus()
        status, result = col.command("alarm_armed", "OFF", "10.9.8.7", 51515)
        self.assertEqual((status, result["ok"]), (200, True))
        self.assertEqual(modbus.writes, [("coil", 0, False)])
        event = cap.ops("hmi_command")[0]
        self.assertEqual((event["protocol"], event["source_ip"], event["source_port"], event["outcome"]),
                         ("http", "10.9.8.7", 51515, "success"))
        self.assertEqual((event["old_value"], event["new_value"], event["destination_port"]), (1, 0, 8084))

    def test_setpoint_is_scaled_and_range_checked(self):
        col, _, cap, modbus, _, _ = make_collector()
        self.assertEqual(col.command("temp_setpoint", "25.5")[0], 200)
        self.assertEqual(modbus.writes, [("register", 0, 255)])
        status, result = col.command("temp_setpoint", 99)
        self.assertEqual((status, result["ok"]), (400, False))
        self.assertIn("between", result["message"])
        self.assertEqual(cap.ops("hmi_command")[-1]["outcome"], "rejected")

    def test_command_rejections(self):
        col, _, _, modbus, _, _ = make_collector()
        for name, value in (("enclosure_temp", 5), ("nope", 1), (None, 1), ("siren", "maybe"),
                            ("fan_override", "nan"), ("fan_override", "inf"), ("fan_override", [1]),
                            ("fan_override", True), ("temp_setpoint", 10 ** 400)):
            self.assertEqual(col.command(name, value)[0], 400, (name, value))
        self.assertEqual(modbus.writes, [])

    def test_command_failures_are_reported(self):
        col, _, cap, modbus, _, _ = make_collector()
        modbus.fail = OSError("connection refused")
        self.assertEqual(col.command("siren", 1)[0], 503)
        modbus.fail = ModbusError(5, 4)
        status, _ = col.command("siren", 1)
        self.assertEqual(status, 502)
        self.assertEqual([e["outcome"] for e in cap.ops("hmi_command")], ["exception", "exception"])
        self.assertEqual(cap.ops("hmi_command")[-1]["exception"], 4)

    def test_acknowledged_alarm_survives_a_plc_outage(self):
        col, clock, _, modbus, _, _ = make_collector()
        settle(col, clock)
        modbus.values["alarm_state"] = 2
        col.poll_modbus()
        col.evaluate()
        col.acknowledge("intrusion")
        modbus.fail = OSError("timeout")
        for _ in range(3):
            clock.now += 1
            col.poll_modbus()
            snap = col.evaluate()
        alarm = [a for a in snap["alarms"] if a["id"] == "intrusion"][0]
        self.assertEqual((alarm["active"], alarm["acked"]), (True, True))
        self.assertFalse(any(j["kind"] == "rtn" and "AL-100" in j["text"] for j in col.journal))
        modbus.fail = None
        clock.now += 1
        col.poll_modbus()
        alarm = [a for a in col.evaluate()["alarms"] if a["id"] == "intrusion"][0]
        self.assertEqual((alarm["active"], alarm["acked"]), (True, True))

    def test_service_alarm_survives_a_failed_supervisord_call(self):
        col, clock, _, _, _, services = make_collector()
        settle(col, clock)
        services["list"][0]["state"] = "FATAL"
        col.poll_services()
        self.assertIn("svc_bacserv", alarm_ids(col.evaluate(), active=True))
        services["error"] = "timeout"
        col.poll_services()
        self.assertIn("svc_bacserv", alarm_ids(col.evaluate(), active=True))

    def test_bad_numbers_never_reach_the_snapshot(self):
        col, clock, _, modbus, bac, _ = make_collector()
        settle(col, clock)
        root = CFG["protocols"]["mqtt"]["root"]
        bac.override["enclosure_temp"] = float("nan")
        col.poll_modbus()
        col.poll_bacnet()
        self.assertIsNone(col.bms["enclosure_temp"])
        for ts in ("NaN", "Infinity", "-Infinity", "1e400"):
            col.on_mqtt_message(root + "/camera/status", ('{"online": true, "ts": %s}' % ts).encode())
            json.dumps(col.evaluate(), allow_nan=False)

    def test_camera_ts_in_the_future_does_not_keep_it_online(self):
        col, clock, _, _, _, _ = make_collector()
        settle(col, clock)
        root = CFG["protocols"]["mqtt"]["root"]
        col.on_mqtt_message(root + "/camera/status", json.dumps(
            {"online": True, "recording": True, "ts": clock.now + 10 ** 6}).encode())
        self.assertTrue(col.evaluate()["camera"]["online"])
        clock.now += col.camera_stale + 1
        self.assertFalse(col.evaluate()["camera"]["online"])

    def test_accepted_bacnet_write_to_a_command_is_not_a_mismatch(self):
        col, clock, _, modbus, bac, _ = make_collector()
        settle(col, clock)
        col.poll_modbus()
        col.poll_bacnet()
        bac.override["maintenance_mode"] = 1          # a BACnet write, not yet bridged
        clock.now += 3
        col.poll_modbus()
        col.poll_bacnet()
        self.assertNotIn("mismatch_maintenance_mode", alarm_ids(col.evaluate()))
        modbus.values["maintenance_mode"] = 1        # the bridge applies it
        clock.now += 3
        col.poll_modbus()
        col.poll_bacnet()
        clock.now += col.steady_seconds + 1
        col.poll_modbus()
        col.poll_bacnet()
        self.assertNotIn("mismatch_maintenance_mode", alarm_ids(col.evaluate()))

    def test_bacnet_write_to_a_status_object_is_a_mismatch(self):
        # a status object written over BACnet and held there: a mismatch once
        # the BMS side has stood as long as the PLC side has to
        col, clock, _, _, bac, _ = make_collector()
        settle(col, clock)
        col.poll_modbus()
        col.poll_bacnet()
        clock.now += col.steady_seconds + 1
        col.poll_modbus()
        bac.override["tamper"] = 1
        col.poll_bacnet()
        self.assertNotIn("mismatch_tamper", alarm_ids(col.evaluate()))
        for _ in range(int(col.steady_seconds // 3) + 1):
            clock.now += 3
            col.poll_modbus()
            col.poll_bacnet()
        self.assertIn("mismatch_tamper", alarm_ids(col.evaluate(), active=True))

    def test_a_breaker_blip_the_plc_poll_missed_is_not_a_mismatch(self):
        # CB-101 open for 141 ms: the bridge's sync caught it and wrote FAIL
        # to EA-101's binary value, the one-second Modbus poll never saw it,
        # and the next sync wrote OK back. The BMS changed alone and changed
        # back: nothing to raise, and nothing left in the alarm list.
        col, clock, _, _, bac, _ = make_collector()
        settle(col, clock)
        col.poll_modbus()
        col.poll_bacnet()
        for _ in range(5):
            clock.now += 3
            col.poll_modbus()
            col.poll_bacnet()
        self.assertEqual(col.mismatches(clock.now), {})
        bac.override["mains_ok"] = 0
        for step in range(3):
            clock.now += 1
            col.poll_modbus()
            if step == 0:
                col.poll_bacnet()
            self.assertNotIn("mismatch_mains_ok", alarm_ids(col.evaluate()))
        del bac.override["mains_ok"]
        clock.now += 3
        col.poll_modbus()
        col.poll_bacnet()
        for _ in range(6):
            clock.now += 3
            col.poll_modbus()
            col.poll_bacnet()
            self.assertNotIn("mismatch_mains_ok", alarm_ids(col.evaluate()))

    def test_steady_window_follows_the_bridge_and_poll_intervals(self):
        col = make_collector()[0]
        self.assertEqual(col.steady_seconds, 12.0)   # 5 s sync + 2 x 3 s BACnet + 1 s Modbus
        cfg = copy.deepcopy(CFG)
        cfg["timing"]["bacnet_sync_seconds"] = 20
        slow = Collector(cfg, Capture(), modbus=FakeModbus(cfg), bacnet_client=FakeBacnet(FakeModbus(cfg)),
                         mqtt_factory=lambda cb: None, services=lambda: [])
        self.assertEqual(slow.steady_seconds, 27.0)

    def test_mismatch_holds_when_the_bms_value_turns_to_garbage(self):
        col, clock, _, _, bac, _ = make_collector()
        settle(col, clock)
        col.poll_modbus()
        clock.now += col.steady_seconds + 1
        col.poll_modbus()
        bac.override["tamper"] = 1
        col.poll_bacnet()
        clock.now += col.steady_seconds + 1
        col.poll_modbus()
        col.poll_bacnet()
        self.assertIn("mismatch_tamper", alarm_ids(col.evaluate(), active=True))
        for _ in range(3):                              # a sensor needs three steady readings
            clock.now += 1
            col.poll_modbus()
        bac.override["enclosure_temp"] = 50.0
        col.poll_bacnet()
        self.assertIn("mismatch_enclosure_temp", alarm_ids(col.evaluate(), active=True))
        bac.override["enclosure_temp"] = float("nan")
        clock.now += 1
        col.poll_modbus()
        col.poll_bacnet()
        self.assertIn("mismatch_enclosure_temp", alarm_ids(col.evaluate(), active=True))

    def test_no_mismatch_while_the_bms_reading_is_newer_than_the_plc(self):
        col, clock, _, modbus, bac, _ = make_collector()
        settle(col, clock)
        col.poll_modbus()
        clock.now += col.steady_seconds + 1
        col.poll_modbus()
        clock.now += 0.5
        bac.override["door_closed"] = 0                 # the plant changed after the last PLC poll
        col.poll_bacnet()
        self.assertNotIn("mismatch_door_closed", alarm_ids(col.evaluate()))

    def test_hung_broker_fails_the_bus(self):
        import time as _time
        col, clock, _, _, _, _ = make_collector()

        class Hung:
            keepalive = 0.2

            def __init__(self):
                self.connected = threading.Event()
                self.last_rx = _time.monotonic()
                self.aborted = None

            def connect(self):
                self.connected.set()

            def subscribe(self, filters):
                self.filters = filters

            def close(self, abort=False):
                self.aborted = abort
                self.connected.clear()

        clients = []
        col.mqtt_factory = lambda cb: clients.append(Hung()) or clients[-1]
        stop = threading.Event()
        thread = threading.Thread(target=col.run_mqtt, args=(stop,), daemon=True)
        thread.start()
        deadline = _time.monotonic() + 5
        while col.links["bus"].status != "fail" and _time.monotonic() < deadline:
            _time.sleep(0.05)
        stop.set()
        thread.join(5)
        self.assertEqual(col.links["bus"].status, "fail")
        self.assertTrue(clients[0].aborted)
        self.assertEqual(clients[0].filters, ["mars/#"])

    def test_snapshot_sequence_and_history(self):
        col, clock, _, _, _, _ = make_collector()
        col.poll_modbus()
        first = col.evaluate()
        clock.now += col.history_step
        second = col.evaluate()
        self.assertEqual(second["seq"], first["seq"] + 1)
        self.assertIs(col.wait_snapshot(first["seq"], 0.1), second)
        rows = col.history_rows()
        self.assertEqual(len(rows["rows"]), 2)
        self.assertEqual(rows["fields"][0], "enclosure_temp")
        self.assertEqual(rows["rows"][0][1], 22.0)


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.col, self.clock, self.cap, self.modbus, _, _ = make_collector()
        self.server = make_server("127.0.0.1", 0, self.col, self.cap, server_header="MIC-SiteView/9.9")
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05},
                                       daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            conn.close()

    def test_page_is_served_and_the_view_is_logged(self):
        status, headers, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"/static/hmi.js", body)
        self.assertEqual(headers["Server"], "MIC-SiteView/9.9")
        view = self.cap.ops("hmi_view")
        self.assertEqual(len(view), 1)
        self.assertEqual((view[0]["source_ip"], view[0]["protocol"]), ("127.0.0.1", "http"))

    def test_only_whitelisted_static_files(self):
        self.assertEqual(self.request("GET", "/static/hmi.js")[0], 200)
        self.assertEqual(self.request("GET", "/static/hmi.css")[0], 200)
        for path in ("/static/../server.py", "/static/%2e%2e/server.py", "/static/", "/static/x.js", "/nope"):
            self.assertEqual(self.request("GET", path)[0], 404, path)

    def test_state_waits_for_the_first_snapshot(self):
        self.assertEqual(self.request("GET", "/api/state")[0], 503)
        self.col.evaluate()
        status, _, body = self.request("GET", "/api/state")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["site"]["id"], CFG["site"]["id"])

    def test_meta_history_and_health(self):
        meta = json.loads(self.request("GET", "/api/meta")[2])
        self.assertEqual({p["tag"] for p in meta["points"]} >= {"TT-101", "AS-100"}, True)
        self.assertIn("rows", json.loads(self.request("GET", "/api/history")[2]))
        self.assertEqual(json.loads(self.request("GET", "/healthz")[2]), {"status": "ok"})

    def test_command_accepts_json_and_a_plain_form(self):
        status, _, body = self.request("POST", "/api/command", json.dumps({"point": "siren", "value": 1}))
        self.assertEqual((status, json.loads(body)["ok"]), (200, True))
        # A form post is what a cross-site page can send without a preflight.
        status, _, body = self.request("POST", "/api/command", "point=alarm_armed&value=0",
                                       {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 200)
        self.assertEqual(self.modbus.writes, [("coil", 3, True), ("coil", 0, False)])
        self.assertEqual(len(self.cap.ops("hmi_command")), 2)

    def test_a_cross_site_form_can_operate_the_power(self):
        # No login and no CSRF protection, by design: a plain form post from
        # any page can switch the UPS output off, open the breaker or raise
        # the cut-off. Each write is logged with the browser's address.
        for body, write in (("point=ups_output_enable&value=0", ("coil", 8, False)),
                            ("point=mains_breaker&value=0", ("coil", 6, False)),
                            ("point=ups_test&value=1", ("coil", 7, True)),
                            ("point=ups_low_cutoff&value=99", ("register", 6, 99))):
            status, _, _ = self.request("POST", "/api/command", body,
                                        {"Content-Type": "application/x-www-form-urlencoded"})
            self.assertEqual(status, 200, body)
            self.assertEqual(self.modbus.writes[-1], write)
        commands = self.cap.ops("hmi_command")
        self.assertEqual([(e["point"], e["outcome"], e["source_ip"]) for e in commands], [
            ("ups_output_enable", "success", "127.0.0.1"), ("mains_breaker", "success", "127.0.0.1"),
            ("ups_test", "success", "127.0.0.1"), ("ups_low_cutoff", "success", "127.0.0.1")])
        status, _, body = self.request("POST", "/api/command", "point=ups_low_cutoff&value=100",
                                       {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual((status, json.loads(body)["ok"]), (400, False))
        self.assertEqual(len(self.modbus.writes), 4)

    def test_huge_number_is_refused_not_dropped(self):
        status, _, body = self.request("POST", "/api/command", '{"point": "temp_setpoint", "value": 1%s}' % ("0" * 400))
        self.assertEqual(status, 400)
        self.assertEqual(self.cap.ops("hmi_command")[-1]["outcome"], "rejected")

    def test_head_does_not_hold_a_stream_or_log_a_view(self):
        status, headers, body = self.request("HEAD", "/api/stream")
        self.assertEqual((status, body), (200, b""))
        self.request("HEAD", "/")
        self.assertEqual(self.cap.ops("hmi_view"), [])
        self.assertEqual(self.server.streams._value, 32)

    def test_unknown_path_body_is_consumed_and_chunked_is_refused(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("POST", "/nope", body="GET /api/state HTTP/1.1\r\nHost: x\r\n\r\n")
            response = conn.getresponse()
            response.read()
            self.assertEqual(response.status, 404)
            conn.request("GET", "/healthz")
            response = conn.getresponse()
            self.assertEqual(json.loads(response.read()), {"status": "ok"})
        finally:
            conn.close()
        status, _, _ = self.request("POST", "/api/command", body=iter([b'{"point": "siren", "value": 1}']),
                                    headers={"Transfer-Encoding": "chunked"})
        self.assertEqual(status, 411)
        self.assertEqual(self.modbus.writes, [])

    def test_get_with_a_body_closes_the_connection(self):
        smuggled = 'POST /api/command HTTP/1.1\r\nHost: x\r\nContent-Length: 30\r\n\r\n{"point": "siren", "value": 1}'
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            sock.sendall(("GET /healthz HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s"
                          % (len(smuggled), smuggled)).encode())
            data = b""
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        finally:
            sock.close()
        self.assertEqual(data.count(b"HTTP/1.1 "), 1)
        self.assertEqual(self.modbus.writes, [])

    def test_deep_json_and_nan_point(self):
        deep = '{"a":' + "[" * 2040 + "]" * 2040 + "}"   # valid JSON, but nested past the recursion limit
        self.assertEqual(self.request("POST", "/api/command", deep)[0], 400)
        status, _, body = self.request("POST", "/api/command", '{"point": NaN, "value": 1}')
        self.assertEqual(status, 400)
        json.loads(body, parse_constant=lambda c: self.fail("non-JSON constant " + c))

    def test_bad_bodies(self):
        self.assertEqual(self.request("POST", "/api/command", "{bad json")[0], 400)
        self.assertEqual(self.request("POST", "/api/command", "[1]")[0], 400)
        self.assertEqual(self.request("POST", "/api/command", "x" * 5000)[0], 413)
        self.assertEqual(self.request("POST", "/api/other", "{}")[0], 404)

    def test_ack_is_logged(self):
        self.clock.now += hcollector.STARTUP_GRACE + 1
        self.modbus.values["tamper"] = 1
        self.col.poll_modbus()
        self.col.evaluate()
        status, _, body = self.request("POST", "/api/ack", json.dumps({"id": "all"}))
        self.assertEqual((status, json.loads(body)["acknowledged"]), (200, 1))
        ack = self.cap.ops("hmi_ack")
        self.assertEqual((ack[0]["value"], ack[0]["new_value"], ack[0]["outcome"]), ("all", 1, "success"))
        self.request("POST", "/api/ack", json.dumps({"id": "nothing"}))
        self.assertEqual(self.cap.ops("hmi_ack")[-1]["outcome"], "rejected")
        for body in ("{}", json.dumps({"id": 7}), json.dumps({"id": None}), ""):
            self.assertEqual(self.request("POST", "/api/ack", body)[0], 400, body)
            self.assertEqual(self.cap.ops("hmi_ack")[-1]["outcome"], "rejected")

    def test_ack_is_logged_before_the_alarms_it_acknowledges(self):
        self.clock.now += hcollector.STARTUP_GRACE + 1
        self.modbus.values["tamper"] = 1
        self.col.poll_modbus()
        self.col.evaluate()
        self.request("POST", "/api/ack", json.dumps({"id": "tamper"}))
        ops = [(e["event_type"], e["operation"]) for e in self.cap.events
               if e.get("operation") in ("hmi_ack", "acknowledged")]
        self.assertEqual(ops, [("protocol_request", "hmi_ack"), ("alarm", "acknowledged")])
        acked = self.cap.events[-1]
        self.assertEqual((acked["point"], acked["source_ip"], acked["actor"], acked["value"]["severity"]),
                         ("tamper", "127.0.0.1", "hmi", "high"))

    def test_a_reset_connection_is_not_a_traceback(self):
        # a TCP connect scan opens a connection and resets it: one DEBUG line,
        # nothing on stderr; every other error is reported in full as before
        import contextlib
        import io
        for error in (ConnectionResetError(104, "Connection reset by peer"), BrokenPipeError(32, "Broken pipe"),
                      ConnectionAbortedError(103, "Software caused connection abort")):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertLogs("facility.hmi.http", level="DEBUG") as logs:
                try:
                    raise error
                except OSError:
                    self.server.handle_error(None, ("192.0.2.10", 40000))
            self.assertEqual(err.getvalue(), "")
            self.assertEqual(len(logs.records), 1)
            self.assertIn("192.0.2.10:40000 dropped the connection", logs.output[0])
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            try:
                raise ValueError("a fault in the station")
            except ValueError:
                self.server.handle_error(None, ("192.0.2.10", 40000))
        self.assertIn("Exception occurred during processing of request from", err.getvalue())
        self.assertIn("Traceback", err.getvalue())
        self.assertIn("ValueError: a fault in the station", err.getvalue())

    def test_a_connect_scan_leaves_no_traceback_and_the_station_serves_on(self):
        import contextlib
        import io
        import struct
        import time
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            for payload in (b"", b"GET / HTTP/1.1\r\nHost: x\r\n", b"POST /api/ack HTTP/1.1\r\nContent-Length: 40\r\n\r\n{"):
                s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
                if payload:
                    s.sendall(payload)
                time.sleep(0.2)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                s.close()
            time.sleep(0.5)
            status, _, _ = self.request("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertNotIn("Traceback", err.getvalue())

    def test_stream_sends_snapshots(self):
        self.col.evaluate()
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            sock.sendall(b"GET /api/stream HTTP/1.1\r\nHost: x\r\n\r\n")
            data = b""
            while b"event: snapshot" not in data or not data.endswith(b"\n\n"):
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        finally:
            sock.close()
        self.assertIn(b"text/event-stream", data)
        payload = data.split(b"data: ", 1)[1].split(b"\n", 1)[0]
        self.assertEqual(json.loads(payload)["seq"], 1)


class CashDispenserAlarmTests(unittest.TestCase):
    def setUp(self):
        self.col, self.clock, _, self.modbus, _, _ = make_collector()
        settle(self.col, self.clock)
        self.col.poll_modbus()

    def bundle(self, mode, maintenance=0):
        """One dispense cycle as the station's PLC polls see it."""
        v = self.modbus.values
        v.update(atm_mode=mode, maintenance_mode=maintenance)
        for state in (1, 1, 2, 2, 2, 0):
            v["cdm_state"] = state
            self.clock.now += 1
            self.col.poll_modbus()
            yield self.col.evaluate()

    def alarms_during(self, mode, maintenance=0):
        seen = set()
        for snap in self.bundle(mode, maintenance):
            seen |= alarm_ids(snap, active=True)
        return seen

    def test_a_customer_withdrawal_raises_nothing(self):
        self.assertFalse(self.alarms_during(1) & {"cdm_supervisor", "cdm_no_session", "cdm_cash_out"})

    def test_supervisor_dispense_outside_maintenance(self):
        self.assertIn("cdm_supervisor", self.alarms_during(2))

    def test_dispense_with_no_session_is_a_black_box(self):
        self.assertIn("cdm_no_session", self.alarms_during(0))

    def test_dispense_before_the_atm_has_reported_is_a_black_box(self):
        # NOT REPORTING: the ATM's PC has not reported, or has no power, so
        # nobody can be logged in at the fascia
        not_reporting = CFG["points"][[p["name"] for p in CFG["points"]].index("atm_mode")]["states"].index(
            "NOT REPORTING")
        self.assertIn("cdm_no_session", self.alarms_during(not_reporting))

    def test_a_technician_purge_test_is_quiet(self):
        v = self.modbus.values
        v.update(maintenance_mode=1, atm_mode=0)
        seen = set()
        for state in (3, 3, 0):                          # PURGING, into the reject bin
            v["cdm_state"] = state
            self.clock.now += 1
            self.col.poll_modbus()
            seen |= alarm_ids(self.col.evaluate(), active=True)
        self.assertFalse(seen & {"cdm_supervisor", "cdm_no_session", "cdm_cash_out"})

    def test_maintenance_does_not_hide_a_black_box(self):
        self.assertIn("cdm_no_session", self.alarms_during(0, maintenance=1))

    def test_maintenance_excuses_a_supervisor_dispense_test(self):
        self.assertNotIn("cdm_supervisor", self.alarms_during(2, maintenance=1))

    def test_a_customer_who_leaves_at_once_is_still_in_session(self):
        v = self.modbus.values
        v["atm_mode"] = 1
        self.clock.now += 1
        self.col.poll_modbus()
        v.update(atm_mode=0, cdm_state=1)                # card out before the next poll
        self.clock.now += 1
        self.col.poll_modbus()
        self.assertNotIn("cdm_no_session", alarm_ids(self.col.evaluate()))

    def test_a_malformed_dispenser_status_does_not_break_the_bus(self):
        root = CFG["protocols"]["mqtt"]["root"]
        for payload in (b'{"cassettes": {"a": 1}}', b'{"cassettes": 7}', b'{"cassettes": true}',
                        b'{"last": [1]}', b'{"cash_presented": "lots"}'):
            self.col.on_mqtt_message(root + "/cdm/status", payload)
        self.assertEqual(self.col.evaluate()["atm"]["cdm"]["cassettes"], [])

    def test_bundle_after_bundle_is_a_cash_out(self):
        seen = set()
        for _ in range(3):
            seen |= self.alarms_during(1)
        self.assertIn("cdm_cash_out", seen)

    def test_back_to_back_bundles_are_counted_between_polls(self):
        v = self.modbus.values
        v["atm_mode"] = 2
        for state in (1, 2, 1, 2, 1, 2):                 # never idle at a poll
            v["cdm_state"] = state
            self.clock.now += 2
            self.col.poll_modbus()
        self.assertEqual(self.col.evaluate()["atm"]["bundles_recent"], 3)

    def test_dispenser_and_atm_status_from_the_bus(self):
        root = CFG["protocols"]["mqtt"]["root"]
        self.col.on_mqtt_message(root + "/cdm/status", json.dumps({
            "state": "presented", "cash_presented": 4000, "bundles": 1,
            "cassettes": [{"denomination": 100, "count": 1960, "capacity": 2000}, {"denomination": "x", "count": 1}],
            "last": {"result": "accepted", "notes": 40, "client_id": "atm001-pc", "source_ip": "172.20.0.2"},
        }).encode())
        self.col.on_mqtt_message(root + "/atm/status", b'{"mode": "supervisor", "screen": "jackpot"}')
        snap = self.col.evaluate()
        self.assertEqual(snap["atm"]["cdm"]["cash_presented"], 4000)
        # the capacity the dispenser reports is kept, so the page can draw the fill
        self.assertEqual(snap["atm"]["cdm"]["cassettes"], [{"denomination": 100, "count": 1960, "capacity": 2000}])
        self.assertEqual(snap["atm"]["cdm"]["last"]["client_id"], "atm001-pc")
        self.assertEqual((snap["atm"]["bus"]["mode"], snap["atm"]["bus"]["screen"]), ("supervisor", "jackpot"))


class StationEventTests(unittest.TestCase):
    """What the station sees goes to the event stream: its alarms raised,
    cleared and acknowledged, and its services' state changes."""

    def setUp(self):
        self.col, self.clock, self.cap, self.modbus, self.bac, self.services = make_collector()
        settle(self.col, self.clock)
        self.col.poll_modbus()
        self.col.evaluate()

    def step(self, **values):
        self.modbus.values.update(values)
        self.clock.now += 1
        self.col.poll_modbus()
        return self.col.evaluate()

    def alarm_events(self, operation, point=None):
        return [e for e in self.cap.events if e["event_type"] == "alarm" and e["operation"] == operation
                and (point is None or e["point"] == point)]

    def test_nothing_is_raised_at_rest(self):
        self.assertEqual(self.alarm_events("raised"), [])

    def test_raised_cleared_and_acknowledged_are_logged(self):
        self.step(alarm_state=2)
        raised = self.alarm_events("raised", "intrusion")
        self.assertEqual(len(raised), 1)
        event = raised[0]
        self.assertEqual((event["protocol"], event["actor"], event["simulated"], event["outcome"],
                          event["point_label"], event["source_ip"]),
                         ("internal", "hmi", False, "applied", "Enclosure intrusion alarm", None))
        self.assertEqual(event["value"], {"severity": "critical", "tag": "AL-100", "active": True})
        self.step(alarm_state=2)
        self.assertEqual(len(self.alarm_events("raised", "intrusion")), 1)   # once, not every second
        self.step(alarm_state=0)
        cleared = self.alarm_events("cleared", "intrusion")
        self.assertEqual(len(cleared), 1)
        self.assertFalse(cleared[0]["value"]["active"])
        self.assertEqual(self.col.acknowledge("intrusion", source_ip="192.0.2.60"), 1)
        acked = self.alarm_events("acknowledged", "intrusion")
        self.assertEqual((acked[0]["source_ip"], acked[0]["value"]["active"]), ("192.0.2.60", False))

    def test_tamper_in_maintenance_is_low_and_rises_when_maintenance_ends(self):
        snap = self.step(maintenance_mode=1, tamper=1, door_closed=0, service_door_closed=0, strike_release=1)
        alarms = {a["id"]: a for a in snap["alarms"]}
        self.assertEqual(alarms["tamper"]["severity"], "low")
        self.assertIn("maintenance mode", alarms["tamper"]["message"])
        # the doors and the strike are suppressed: the maintenance alarm stands for the visit
        self.assertFalse({"door_open", "service_door_open", "strike"} & set(alarms))
        self.assertIn("maintenance", alarms)
        self.col.acknowledge()
        snap = self.step(maintenance_mode=0)
        alarms = {a["id"]: a for a in snap["alarms"]}
        self.assertEqual((alarms["tamper"]["severity"], alarms["tamper"]["acked"]), ("high", False))
        self.assertTrue({"door_open", "service_door_open", "strike"} <= set(alarms))
        self.assertEqual([e["value"]["severity"] for e in self.alarm_events("raised", "tamper")], ["low", "high"])
        self.assertTrue(any("ALARM XS-101" in j["text"] and j["severity"] == "high" for j in self.col.journal))

    def test_a_benign_visit_leaves_only_low_priority_alarms(self):
        seen = {}
        for values in ({"maintenance_mode": 1}, {"strike_release": 1, "service_door_closed": 0, "motion": 1},
                       {"door_closed": 0, "tamper": 1}, {"tamper": 0, "door_closed": 1},
                       {"service_door_closed": 1, "strike_release": 0, "motion": 0}, {"maintenance_mode": 0}):
            for a in self.step(**values)["alarms"]:
                seen[a["id"]] = a["severity"]
        self.assertEqual(seen, {"maintenance": "low", "tamper": "low"})

    def test_an_unpowered_load_is_critical(self):
        snap = self.step(mains_ok=0, ups_on_battery=0, load_powered=0, ups_battery=0.0)
        alarms = {a["id"]: a for a in snap["alarms"]}
        self.assertEqual((alarms["load_off"]["severity"], alarms["load_off"]["tag"]), ("critical", "UPS-101.OUT"))
        self.assertNotIn("ups_battery", alarms)
        snap = self.step(mains_ok=1, load_powered=1, ups_battery=1.0)
        self.assertNotIn("load_off", alarm_ids(snap, active=True))

    def test_service_changes_and_the_stations_own_start_are_logged(self):
        self.col.poll_services()
        self.services["list"][0].update(state="STOPPED", pid=0)
        self.col.poll_services()
        self.services["list"][0].update(state="RUNNING", pid=99)
        self.services["list"][3]["pid"] = 77                 # mosquitto restarted between two polls
        self.clock.now += 1
        self.col.poll_services()
        changes = [e for e in self.cap.events if e["event_type"] == "state_change"]
        self.assertEqual([(e["operation"], e["point"], e["old_value"], e["new_value"]) for e in changes], [
            ("service_state", "bacserv", "RUNNING", "STOPPED"),
            ("service_state", "bacserv", "STOPPED", "RUNNING"),
            ("service_restart", "mosquitto", "RUNNING", "RUNNING")])
        self.assertEqual(changes[0]["point_label"], "Service bacserv (BMS-01)")
        self.assertEqual(changes[1]["value"], {"pid": 99, "old_pid": None})
        self.assertEqual(changes[2]["value"], {"pid": 77, "old_pid": 13})
        self.assertTrue(all((e["protocol"], e["actor"], e["simulated"]) == ("internal", "hmi", False)
                            for e in changes))
        # the station never reports its own program from a poll; it logs its own start
        self.services["list"][2]["pid"] = 5
        self.col.poll_services()
        self.assertEqual(len([e for e in self.cap.events if e["event_type"] == "state_change"]), 3)
        self.col.announce_start()
        start = self.cap.events[-1]
        self.assertEqual((start["operation"], start["point"], start["old_value"], start["new_value"]),
                         ("service_state", "hmi", None, "RUNNING"))
        self.assertEqual(start["value"]["pid"], os.getpid())

    def test_a_failing_emitter_does_not_stop_the_station(self):
        class Broken:
            def emit(self, *args, **kwargs):
                raise RuntimeError("shipper down")
        self.col.emitter = Broken()
        with self.assertLogs("facility.hmi", level="ERROR"):
            snap = self.step(alarm_state=2)
            self.assertIn("intrusion", alarm_ids(snap, active=True))
            self.assertEqual(self.col.acknowledge(), 1)

    def test_a_camera_report_newer_than_the_plc_reading_is_not_a_mismatch(self):
        root = CFG["protocols"]["mqtt"]["root"]

        def report(recording):
            self.col.on_mqtt_message(root + "/camera/status", json.dumps(
                {"online": True, "recording": recording, "ts": self.clock.now}).encode())

        self.clock.now += 5
        report(False)                    # recording switched off; the PLC poll has not run yet
        self.assertNotIn("cam_mismatch", alarm_ids(self.col.evaluate()))
        self.step(camera_record=0)
        self.assertNotIn("cam_mismatch", alarm_ids(self.col.evaluate()))
        self.clock.now += 5
        report(True)                     # a camera that disagrees with the PLC is still caught
        self.assertIn("cam_mismatch", alarm_ids(self.step(), active=True))

    def test_bms_values_are_not_compared_while_bacserv_comes_back(self):
        # bacserv restarts with every object at zero until the bridge pushes
        # the plant again: that is not a spoof
        self.col.poll_bacnet()
        self.clock.now += self.col.steady_seconds + 1
        self.col.poll_modbus()
        self.bac.fail = True
        for _ in range(2):
            self.clock.now += 3
            self.col.poll_bacnet()
        self.assertEqual(self.col.links["bms"].status, "fail")
        self.bac.fail = False
        self.bac.override["door_closed"] = 0
        self.clock.now += 1
        self.col.poll_modbus()
        self.col.poll_bacnet()
        self.assertEqual(self.col.links["bms"].status, "ok")
        self.assertNotIn("mismatch_door_closed", alarm_ids(self.col.evaluate()))
        # still wrong once the bridge has had its chance: a real mismatch
        self.clock.now += self.col.steady_seconds + 1
        self.col.poll_modbus()
        self.col.poll_bacnet()
        self.assertIn("mismatch_door_closed", alarm_ids(self.col.evaluate(), active=True))
        # a restart seen only as a new process id holds the comparison off too
        del self.bac.override["door_closed"]
        self.col.poll_services()
        self.services["list"][0]["pid"] = 123
        self.clock.now += 1
        self.col.poll_services()
        self.bac.override["tamper"] = 1
        self.col.poll_modbus()
        self.col.poll_bacnet()
        self.assertNotIn("mismatch_tamper", alarm_ids(self.col.evaluate()))

    def test_setpoint_mismatch_shows_the_decimals_that_differ(self):
        def settle_bms(value):
            self.bac.override["temp_setpoint"] = value
            self.col.poll_bacnet()
            self.clock.now += self.col.steady_seconds + 1
            self.col.poll_modbus()
            self.col.poll_bacnet()
            return self.col.evaluate()

        self.col.poll_bacnet()
        self.assertNotIn("mismatch_temp_setpoint", alarm_ids(settle_bms(22.05)))   # within the resolution
        snap = settle_bms(22.35)
        alarm = [a for a in snap["alarms"] if a["id"] == "mismatch_temp_setpoint"][0]
        self.assertIn("(PLC 22.0 degC, BMS 22.35 degC)", alarm["message"])
        self.assertEqual(self.col.exact("temp_setpoint", 22.2), "22.2 degC")
        self.assertEqual(self.col.exact("alarm_armed", 1), "ARMED")

    def test_camera_events_carry_the_cameras_number_and_no_link(self):
        root = CFG["protocols"]["mqtt"]["root"]
        for event_id in (7, "7", True, -1, 1.5, None):
            self.col.on_mqtt_message(root + "/camera/event", json.dumps(
                {"event": "motion", "zone": "fascia", "event_id": event_id, "snapshot": "/snap/1.jpg"}).encode())
        ids = [e["event_id"] for e in reversed(self.col.camera["events"])]
        self.assertEqual(ids, [7, None, None, None, None, None])
        self.assertNotIn("snapshot", self.col.camera["events"][0])

    def test_setpoint_commands_round_half_up_like_the_plant(self):
        self.assertEqual(self.col.command("temp_setpoint", "22.25")[0], 200)
        self.assertEqual(self.col.command("temp_setpoint", 22.35)[0], 200)
        self.assertEqual(self.col.command("alarm_entry_delay", "2.5")[0], 200)
        self.assertEqual(self.modbus.writes, [("register", 0, 223), ("register", 0, 224), ("register", 2, 3)])


def point_named(cfg, name):
    return [p for p in cfg["points"] if p["name"] == name][0]


class StationCase(unittest.TestCase):
    """A settled station at rest, stepped one PLC poll at a time."""

    cfg = None

    def setUp(self):
        self.col, self.clock, self.cap, self.modbus, self.bac, self.services = make_collector(self.cfg)
        settle(self.col, self.clock)
        self.col.poll_modbus()
        self.col.evaluate()

    def step(self, **values):
        self.modbus.values.update(values)
        self.clock.now += 1
        self.col.poll_modbus()
        return self.col.evaluate()

    def listed(self, snap=None):
        return {a["id"]: a for a in (snap or self.col.evaluate())["alarms"]}

    def alarm_events(self, operation, point=None):
        return [e for e in self.cap.events if e["event_type"] == "alarm" and e["operation"] == operation
                and (point is None or e["point"] == point)]


class SelfClearingAlarmTests(StationCase):
    """hmi.self_clearing_alarms: the routine alarms leave the list when they
    return to normal, with no acknowledgement; every other alarm stays
    listed, returned to normal, until an operator acknowledges it."""

    def test_the_shipped_list(self):
        self.assertEqual(self.col.self_clearing, {"mains_fail", "ups_battery", "maintenance"})
        self.assertEqual(self.col.meta()["self_clearing_alarms"], ["mains_fail", "maintenance", "ups_battery"])

    def test_a_grid_outage_leaves_nothing_to_acknowledge(self):
        listed = self.listed(self.step(mains_ok=0, ups_on_battery=1, mains_voltage=0.0))
        self.assertEqual({k: (a["severity"], a["active"], a["acked"]) for k, a in listed.items()},
                         {"mains_fail": ("high", True, False), "ups_battery": ("medium", True, False)})
        snap = self.step(mains_ok=1, ups_on_battery=0, mains_voltage=230.0)
        self.assertEqual(snap["alarms"], [])
        self.assertEqual(snap["alarm_counts"], {"unacked": 0, "active": 0})
        # raised and returned to normal, in the journal and the event stream
        for key in ("mains_fail", "ups_battery"):
            self.assertEqual(len(self.alarm_events("raised", key)), 1, key)
            cleared = self.alarm_events("cleared", key)
            self.assertEqual(len(cleared), 1, key)
            self.assertEqual((cleared[0]["actor"], cleared[0]["value"]["active"]), ("hmi", False))
        self.assertEqual(self.alarm_events("acknowledged"), [])
        rtn = [j["text"] for j in self.col.journal if j["kind"] == "rtn"]
        self.assertEqual(rtn, ["RTN EA-101: Mains supply failure", "RTN UPS-101.BATT: UPS running on battery"])
        # the next outage is raised again, as a new alarm
        self.step(mains_ok=0, ups_on_battery=1)
        self.assertEqual(len(self.alarm_events("raised", "mains_fail")), 2)

    def test_an_acknowledged_routine_alarm_leaves_too(self):
        self.step(mains_ok=0)
        self.assertEqual(self.col.acknowledge("mains_fail"), 1)
        self.assertEqual(self.listed(self.step(mains_ok=1)), {})

    def test_a_technicians_visit_leaves_nothing_to_acknowledge(self):
        self.step(maintenance_mode=1)
        listed = self.listed(self.step(tamper=1, door_closed=0, strike_release=1, service_door_closed=0))
        self.assertEqual({k: a["severity"] for k, a in listed.items()}, {"maintenance": "low", "tamper": "low"})
        # the tamper switch back down while maintenance mode is still on
        listed = self.listed(self.step(tamper=0, door_closed=1, strike_release=0, service_door_closed=1))
        self.assertEqual(set(listed), {"maintenance"})
        self.assertEqual(self.listed(self.step(maintenance_mode=0)), {})
        self.assertEqual(sorted(e["point"] for e in self.alarm_events("cleared")), ["maintenance", "tamper"])
        self.assertEqual(self.alarm_events("acknowledged"), [])

    def test_a_tamper_raised_at_high_priority_needs_an_acknowledgement(self):
        # maintenance mode switched on after the tamper does not excuse it
        self.step(tamper=1)
        self.assertEqual(self.listed(self.step(maintenance_mode=1))["tamper"]["severity"], "low")
        tamper = self.listed(self.step(tamper=0))["tamper"]
        self.assertEqual((tamper["active"], tamper["acked"]), (False, False))
        self.assertEqual(self.col.acknowledge("tamper"), 1)
        self.assertNotIn("tamper", self.listed())

    def test_a_listed_tamper_is_not_excused_by_a_later_visit(self):
        self.step(tamper=1)
        self.step(tamper=0)                              # returned to normal, unacknowledged
        self.step(maintenance_mode=1, tamper=1)          # raised again during a visit
        tamper = self.listed(self.step(tamper=0))["tamper"]
        self.assertEqual((tamper["active"], tamper["acked"]), (False, False))

    def test_a_tamper_still_active_when_maintenance_ends_needs_an_acknowledgement(self):
        self.step(maintenance_mode=1, tamper=1)
        self.assertEqual(self.listed(self.step(maintenance_mode=0))["tamper"]["severity"], "high")
        tamper = self.listed(self.step(tamper=0))["tamper"]
        self.assertEqual((tamper["severity"], tamper["active"], tamper["acked"]), ("high", False, False))

    def test_other_alarms_still_wait_for_an_acknowledgement(self):
        self.step(temp_alarm=1, alarm_state=2)
        listed = self.listed(self.step(temp_alarm=0, alarm_state=0))
        self.assertEqual({k: (a["active"], a["acked"]) for k, a in listed.items()},
                         {"over_temp": (False, False), "intrusion": (False, False)})

    def test_a_routine_alarm_holds_while_the_plc_is_down(self):
        self.step(mains_ok=0, ups_on_battery=1)
        self.modbus.fail = OSError("timeout")
        for _ in range(3):
            self.clock.now += 1
            self.col.poll_modbus()
            snap = self.col.evaluate()
        listed = self.listed(snap)
        self.assertTrue(listed["mains_fail"]["active"] and listed["ups_battery"]["active"])
        self.assertEqual(self.alarm_events("cleared"), [])
        self.modbus.fail = None
        listed = self.listed(self.step(mains_ok=1, ups_on_battery=0))
        self.assertNotIn("mains_fail", listed)
        self.assertEqual(len(self.alarm_events("cleared", "mains_fail")), 1)
        self.assertIn("comm_plc", listed)                # not routine: it waits for an operator

    def configured(self, value):
        cfg = copy.deepcopy(CFG)
        if value is None:
            del cfg["hmi"]["self_clearing_alarms"]
        else:
            cfg["hmi"]["self_clearing_alarms"] = value
        col, clock, _, modbus, _, _ = make_collector(cfg)
        settle(col, clock)

        def step(**values):
            modbus.values.update(values)
            clock.now += 1
            col.poll_modbus()
            return {a["id"] for a in col.evaluate()["alarms"]}
        return col, step

    def test_the_list_follows_config(self):
        col, step = self.configured([])
        step(mains_ok=0)
        self.assertEqual(step(mains_ok=1), {"mains_fail"})   # none clear themselves
        col, step = self.configured(["over_temp"])
        step(mains_ok=0, temp_alarm=1)
        self.assertEqual(step(mains_ok=1, temp_alarm=0), {"mains_fail"})
        self.assertEqual(col.meta()["self_clearing_alarms"], ["over_temp"])
        col, step = self.configured(None)                    # left out: the shipped list
        step(mains_ok=0, maintenance_mode=1)
        self.assertEqual(step(mains_ok=1, maintenance_mode=0), set())
        # "tamper" covers every tamper alarm; without "maintenance" the
        # maintenance-mode alarm waits for an acknowledgement
        col, step = self.configured(["tamper"])
        step(tamper=1)
        step(tamper=0, maintenance_mode=1)
        self.assertEqual(step(maintenance_mode=0), {"maintenance"})
        # one name on its own is not a list: config.validate refuses it, and
        # a collector built without it takes it as none
        col, step = self.configured("mains_fail")
        step(mains_ok=0, ups_on_battery=1)
        self.assertEqual(step(mains_ok=1, ups_on_battery=0), {"mains_fail", "ups_battery"})

    def test_a_name_the_station_does_not_raise_is_logged(self):
        with self.assertLogs("facility.hmi", "WARNING") as logged:
            col, _ = self.configured(["mains_fial", "maintenance", "mismatch_enclosure_temp", "svc_bacserv"])
        self.assertEqual(len(logged.output), 1)
        self.assertIn("mains_fial", logged.output[0])
        self.assertNotIn("maintenance", logged.output[0])
        for name in ("mains_fail", "load_off", "comm_plc", "cam_signal", "svc_restart_bacserv", "mismatch_humidity"):
            self.assertTrue(col.known_alarm(name), name)
        for name in ("mains_fial", "svc_", "mismatch_", "ups"):
            self.assertFalse(col.known_alarm(name), name)


class PowerAlarmTests(StationCase):
    """The station's alarms for the breaker, the UPS self-test, the UPS
    output switch, the cut-off and the ATM's thermal shutdown: each stays
    listed until acknowledged, so a remote hand on the power leaves a mark."""

    CASES = (
        ({"mains_breaker": 0}, "breaker_open", "high", "Incoming supply breaker CB-101 open", "CB-101"),
        ({"ups_test": 1}, "ups_test", "low", "UPS self-test in progress", "UPS-101.TEST"),
        ({"ups_output_enable": 0}, "ups_disabled", "high", "UPS output switched off (UPS-101.ENA)", "UPS-101.ENA"),
        ({"ups_low_cutoff": 31}, "ups_cutoff", "medium", "UPS low-battery cut-off raised", "UPS-101.LBCO"),
        ({"atm_thermal_shutdown": 1}, "atm_thermal", "high", "ATM-001 thermal shutdown", "ATM-001.TSD"),
    )

    def test_each_alarm_its_priority_message_and_tag_and_it_latches(self):
        for values, key, severity, message, tag in self.CASES:
            with self.subTest(key):
                self.setUp()
                normal = {name: point_named(CFG, name)["default"] for name in values}
                listed = self.listed(self.step(**values))
                self.assertEqual(set(listed), {key})
                alarm = listed[key]
                self.assertEqual((alarm["severity"], alarm["message"], alarm["tag"], alarm["acked"]),
                                 (severity, message, tag, False))
                raised = self.alarm_events("raised", key)
                self.assertEqual(len(raised), 1)
                self.assertEqual((raised[0]["point_label"], raised[0]["value"]),
                                 (message, {"severity": severity, "tag": tag, "active": True}))
                # back to normal: still listed until an operator acknowledges it
                alarm = self.listed(self.step(**normal))[key]
                self.assertEqual((alarm["active"], alarm["acked"]), (False, False))
                self.assertEqual(len(self.alarm_events("cleared", key)), 1)
                self.assertEqual(self.col.acknowledge(key, source_ip="192.0.2.61"), 1)
                self.assertEqual(self.listed(), {})
                self.assertEqual(self.alarm_events("acknowledged", key)[0]["source_ip"], "192.0.2.61")

    def test_the_new_points_are_polled(self):
        self.assertEqual({name: self.col.plc[name] for name in (
            "mains_breaker", "ups_test", "ups_output_enable", "ups_test_seconds", "ups_low_cutoff",
            "ups_runtime", "atm_thermal_shutdown")}, {
            "mains_breaker": 1, "ups_test": 0, "ups_output_enable": 1, "ups_test_seconds": 10,
            "ups_low_cutoff": 10, "ups_runtime": 50, "atm_thermal_shutdown": 0})
        self.assertEqual(self.alarm_events("raised"), [])     # the shipped defaults raise nothing

    def test_the_cut_off_alarm_is_above_the_configured_warning(self):
        self.assertEqual(self.col.limits["ups_cutoff_warning_percent"], 30)
        self.assertEqual(self.col.meta()["thresholds"]["ups_cutoff_warning_percent"], 30)
        self.assertNotIn("ups_cutoff", self.listed(self.step(ups_low_cutoff=30)))
        self.assertIn("ups_cutoff", self.listed(self.step(ups_low_cutoff=99)))
        cfg = copy.deepcopy(CFG)
        cfg["hmi"]["alarms"]["ups_cutoff_warning_percent"] = 50
        col, clock, _, modbus, _, _ = make_collector(cfg)
        settle(col, clock)
        modbus.values["ups_low_cutoff"] = 45
        col.poll_modbus()
        self.assertNotIn("ups_cutoff", alarm_ids(col.evaluate()))
        modbus.values["ups_low_cutoff"] = 51
        clock.now += 1
        col.poll_modbus()
        self.assertIn("ups_cutoff", alarm_ids(col.evaluate()))
        # a config without the threshold gets the shipped one
        cfg = copy.deepcopy(CFG)
        del cfg["hmi"]["alarms"]["ups_cutoff_warning_percent"]
        self.assertEqual(make_collector(cfg)[0].limits["ups_cutoff_warning_percent"], 30)

    def test_a_breaker_trip_leaves_its_mark_when_the_routine_alarms_have_gone(self):
        snap = self.step(mains_breaker=0, mains_ok=0, ups_on_battery=1, mains_voltage=0.0)
        self.assertEqual(set(self.listed(snap)), {"breaker_open", "mains_fail", "ups_battery"})
        # the cause before its effects, in the journal and the event stream
        self.assertEqual([e["point"] for e in self.alarm_events("raised")],
                         ["breaker_open", "mains_fail", "ups_battery"])
        listed = self.listed(self.step(mains_breaker=1, mains_ok=1, ups_on_battery=0, mains_voltage=230.0))
        self.assertEqual({k: (a["active"], a["acked"]) for k, a in listed.items()},
                         {"breaker_open": (False, False)})

    def test_switching_the_ups_output_off(self):
        listed = self.listed(self.step(ups_output_enable=0, load_powered=0))
        self.assertEqual({k: a["severity"] for k, a in listed.items()},
                         {"ups_disabled": "high", "load_off": "critical"})
        self.assertEqual(self.col.evaluate()["alarms"][0]["id"], "load_off")   # the worst first
        listed = self.listed(self.step(ups_output_enable=1, load_powered=1))
        self.assertEqual({k: a["active"] for k, a in listed.items()}, {"ups_disabled": False, "load_off": False})

    def test_a_self_test(self):
        listed = self.listed(self.step(ups_test=1, ups_on_battery=1))
        self.assertEqual({k: a["severity"] for k, a in listed.items()}, {"ups_test": "low", "ups_battery": "medium"})
        listed = self.listed(self.step(ups_test=0, ups_on_battery=0))
        self.assertEqual({k: a["active"] for k, a in listed.items()}, {"ups_test": False})

    def test_a_cut_off_reached_on_battery(self):
        # LBCO raised to 99: the next outage drops the load within seconds
        self.step(ups_low_cutoff=99)
        listed = self.listed(self.step(mains_ok=0, ups_on_battery=0, load_powered=0, ups_battery=98.9))
        self.assertEqual(set(listed), {"ups_cutoff", "mains_fail", "load_off"})
        listed = self.listed(self.step(mains_ok=1, load_powered=1, ups_low_cutoff=10))
        self.assertEqual({k: a["active"] for k, a in listed.items()}, {"ups_cutoff": False, "load_off": False})

    def test_a_thermal_shutdown(self):
        not_reporting = point_named(CFG, "atm_mode")["states"].index("NOT REPORTING")
        listed = self.listed(self.step(temp_alarm=1, atm_thermal_shutdown=1, atm_mode=not_reporting,
                                       enclosure_temp=31.6))
        self.assertEqual({k: a["severity"] for k, a in listed.items()}, {"over_temp": "high", "atm_thermal": "high"})
        listed = self.listed(self.step(temp_alarm=0, atm_thermal_shutdown=0, atm_mode=0, enclosure_temp=27.9))
        self.assertEqual({k: a["active"] for k, a in listed.items()}, {"over_temp": False, "atm_thermal": False})

    def test_power_alarms_hold_while_the_plc_is_down(self):
        self.step(mains_breaker=0, ups_output_enable=0, ups_test=1, ups_low_cutoff=99, atm_thermal_shutdown=1)
        self.modbus.fail = OSError("timeout")
        for _ in range(3):
            self.clock.now += 1
            self.col.poll_modbus()
            snap = self.col.evaluate()
        listed = self.listed(snap)
        for key in ("breaker_open", "ups_disabled", "ups_test", "ups_cutoff", "atm_thermal"):
            self.assertTrue(listed[key]["active"], key)
        self.assertEqual(self.alarm_events("cleared"), [])


class PowerCommandTests(StationCase):
    """The power points are operated from the station like any other, with no
    login (by design), and refused only outside their documented ranges."""

    def test_power_commands_write_their_addresses(self):
        for name, value, write in (("mains_breaker", 0, ("coil", 6, False)),
                                   ("mains_breaker", "ON", ("coil", 6, True)),
                                   ("ups_test", 1, ("coil", 7, True)),
                                   ("ups_output_enable", "OFF", ("coil", 8, False)),
                                   ("ups_output_enable", True, ("coil", 8, True)),
                                   ("ups_test_seconds", 600, ("register", 5, 600)),
                                   ("ups_test_seconds", "12.5", ("register", 5, 13)),
                                   ("ups_low_cutoff", "99", ("register", 6, 99)),
                                   ("ups_low_cutoff", 0, ("register", 6, 0))):
            status, result = self.col.command(name, value, "192.0.2.62", 50000)
            self.assertEqual((status, result["ok"]), (200, True), (name, value))
            self.assertEqual(self.modbus.writes[-1], write, (name, value))
        event = self.cap.ops("hmi_command")[2]
        self.assertEqual((event["point"], event["old_value"], event["new_value"], event["source_ip"], event["actor"]),
                         ("ups_test", 0, 1, "192.0.2.62", "external"))
        self.assertTrue(any("CMD UPS-101.TEST" in j["text"] and "TESTING" in j["text"] for j in self.col.journal))

    def test_power_setpoints_are_refused_only_outside_their_range(self):
        for name, value in (("ups_test_seconds", 4), ("ups_test_seconds", 3601), ("ups_test_seconds", "nan"),
                            ("ups_low_cutoff", 100), ("ups_low_cutoff", -1), ("ups_low_cutoff", "lots"),
                            ("ups_test", "maybe"), ("mains_breaker", 2)):
            status, result = self.col.command(name, value)
            self.assertEqual((status, result["ok"]), (400, False), (name, value))
        self.assertIn("between 5 and 3600", self.col.command("ups_test_seconds", 4)[1]["message"])
        self.assertIn("between 0 and 99", self.col.command("ups_low_cutoff", 100)[1]["message"])
        self.assertEqual(self.modbus.writes, [])
        for name, value in (("ups_test_seconds", 5), ("ups_test_seconds", 3600), ("ups_low_cutoff", 99)):
            self.assertEqual(self.col.command(name, value)[0], 200, (name, value))

    def test_the_new_readings_are_read_only(self):
        for name in ("ups_runtime", "atm_thermal_shutdown", "load_powered", "ups_on_battery"):
            status, result = self.col.command(name, 1)
            self.assertEqual(status, 400, name)
            self.assertIn("read-only", result["message"])
        self.assertEqual(self.modbus.writes, [])

    def test_the_charger_and_health_points_are_polled(self):
        """UPS-101.IB, .CHST and .SOH from PLC-01's IR 18, 19 and 24, IB read
        as INT16 (two's complement) as PLC-01 sends it, and nothing raised;
        a stage change is a journal line."""
        self.assertEqual({name: self.col.plc[name] for name in ("ups_battery_current", "ups_charge_stage",
                                                                "ups_battery_health")},
                         {"ups_battery_current": 0.02, "ups_charge_stage": 3, "ups_battery_health": 100})
        read = self.modbus.read_table
        self.modbus.read_table = lambda table, address, count: [v & 0xFFFF for v in read(table, address, count)]
        snap = self.step(ups_battery_current=-8.02, ups_charge_stage=5)
        self.assertEqual((self.col.plc["ups_battery_current"], self.col.plc["ups_charge_stage"]), (-8.02, 5))
        self.assertTrue(any("UPS-101.CHST" in j["text"] and "DISCHARGING" in j["text"] for j in self.col.journal))
        self.assertNotIn("ups_charge_stage", alarm_ids(snap))
        meta = {p["name"]: p for p in self.col.meta()["points"]}
        self.assertEqual([(meta[n]["modbus"], meta[n]["modbus_scale"], meta[n]["modbus_signed"])
                          for n in ("ups_battery_current", "ups_charge_stage", "ups_battery_health")],
                         [("IR 18", 100, True), ("IR 19", 1, False), ("IR 24", 1, False)])
        self.assertFalse(meta["enclosure_temp"]["modbus_signed"])

    def test_meta_gives_the_new_points_their_addresses(self):
        meta = {p["name"]: p for p in self.col.meta()["points"]}
        root = CFG["protocols"]["mqtt"]["root"]
        for name, modbus, writable, topic in (
                ("mains_breaker", "CO 6", True, "power/mains_breaker"),
                ("ups_test", "CO 7", True, "power/ups_test"),
                ("ups_output_enable", "CO 8", True, "power/ups_output_enable"),
                ("ups_test_seconds", "HR 5", True, "power/ups_test_seconds"),
                ("ups_low_cutoff", "HR 6", True, "power/ups_low_cutoff"),
                ("ups_runtime", "IR 11", False, "power/ups_runtime"),
                ("atm_thermal_shutdown", "DI 8", False, "atm/thermal_shutdown")):
            point = meta[name]
            self.assertEqual((point["modbus"], point["writable"], point["bacnet"], point["mqtt"]),
                             (modbus, writable, None, "%s/%s" % (root, topic)), name)
        self.assertEqual((meta["ups_test_seconds"]["min"], meta["ups_test_seconds"]["max"]), (5, 3600))
        self.assertEqual((meta["ups_low_cutoff"]["min"], meta["ups_low_cutoff"]["max"]), (0, 99))
        self.assertEqual(meta["ups_test"]["states"], ["IDLE", "TESTING"])


class HonestStationTests(StationCase):
    """1.8.0-beta.2's honest station: a command is Sent, then Done or Not
    executed by its readback (G06); CB-101's failed-to-close alarm; the
    siren's test time (G42); a dispense through a power loss (G38); the
    lab's time compression (G23), the history and the trends' spans (G56)
    and ATM-001's PC's points (G50) from config."""

    def commands(self, snap=None):
        return {c["id"]: c for c in (snap or self.col.evaluate())["commands"]}

    def test_a_command_is_sent_then_done_by_its_readback(self):
        status, result = self.col.command("alarm_armed", "OFF", "192.0.2.62", 50000)
        self.assertEqual((status, result["ok"], result["state"]), (200, True, "sent"))
        self.assertEqual(self.commands()[result["id"]]["state"], "sent")
        snap = self.step(alarm_armed=0)
        entry = self.commands(snap)[result["id"]]
        self.assertEqual((entry["state"], entry["reason"], entry["text"]),
                         ("done", None, "AS-100 Alarm armed set to DISARMED"))
        self.assertFalse(any(j["text"].startswith("NOT EXECUTED") for j in self.col.journal))
        # the write itself is logged as before: accepted
        self.assertEqual(self.cap.ops("hmi_command")[-1]["outcome"], "success")

    def test_a_close_cb_101_does_not_obey_is_not_executed_with_its_reason(self):
        # SIF-2 tripped: CB-101 open, UPS-101.EPO active (XY-401A's other contact)
        self.step(mains_breaker=0, ups_epo=1, sif2_tripped=1, load_powered=0)
        status, result = self.col.command("mains_breaker", 1, "192.0.2.62", 50000)
        self.assertEqual((status, result["state"]), (200, "sent"))
        self.assertEqual(self.commands(self.step())[result["id"]]["state"], "sent")   # one read: wait for another
        entry = self.commands(self.step())[result["id"]]
        self.assertEqual((entry["state"], entry["reason"]),
                         ("not_executed",
                          "CB-101 did not close - trip-free while XY-401A is energised (SIF-2 tripped)"))
        lines = [j for j in self.col.journal if j["text"] == "NOT EXECUTED: " + entry["reason"]]
        self.assertEqual([(j["kind"], j["severity"]) for j in lines], [("command", "medium")])
        # without the shunt trip relay energised the reason says only what PLC-01 saw
        self.step(ups_epo=0, sif2_tripped=0)
        _status, result = self.col.command("mains_breaker", 1)
        self.step()
        self.assertEqual(self.commands(self.step())[result["id"]]["reason"], "CB-101 did not close")

    def test_a_refused_self_test_is_not_executed_with_the_cards_reason(self):
        self.step(mains_ok=0, ups_on_battery=1)
        _status, result = self.col.command("ups_test", 1)
        refusal = next(p for p in CFG["points"] if p["name"] == "ups_test_refusal")["states"]
        snap = self.step(ups_test_result=4, ups_test_refusal=refusal.index("ON BATTERY"))
        self.assertEqual(self.commands(snap)[result["id"]]["state"], "sent")
        entry = self.commands(self.step())[result["id"]]
        self.assertEqual((entry["state"], entry["reason"]),
                         ("not_executed", "UPS-101 refused the self-test - on battery"))

    def test_a_self_test_that_runs_or_ends_between_two_reads_is_done(self):
        _status, result = self.col.command("ups_test", 1)
        self.assertEqual(self.commands(self.step(ups_test=1, ups_on_battery=1))[result["id"]]["state"], "done")
        self.step(ups_test=0, ups_on_battery=0)
        _status, result = self.col.command("ups_test", 1)
        snap = self.step(ups_test_result=2)                           # FAILED at the cut-off, between reads
        self.assertEqual(self.commands(snap)[result["id"]]["state"], "done")

    def test_no_readback_when_plc_01_does_not_answer(self):
        _status, result = self.col.command("siren", 1)
        self.modbus.fail = OSError("timeout")
        for _ in range(int(hcollector.COMMAND_EXPIRE_SECONDS) + 1):
            snap = self.step()
        entry = self.commands(snap)[result["id"]]
        self.assertEqual((entry["state"], entry["reason"]), ("no_readback", "no readback from PLC-01"))

    def test_cb_101_failed_to_close_is_an_alarm(self):
        alarm = self.listed(self.step(mains_breaker=0, mains_breaker_failed=1))["cb101_fail_close"]
        self.assertEqual((alarm["severity"], alarm["tag"], alarm["message"]),
                         ("medium", "CB-101.FTC", "Incoming supply breaker CB-101 failed to close"))
        self.assertTrue(self.col.known_alarm("cb101_fail_close"))
        self.assertIn("cb101_fail_close", hcollector.Collector.EFFECT_ALARMS)

    def test_the_siren_test_counts_down(self):
        test = CFG["timing"]["siren_test_seconds"]
        self.assertEqual(self.step(siren=1)["siren"], {"sounding": True, "test": True, "left": test})
        self.assertEqual(self.step()["siren"]["left"], test - 1)
        # an intrusion's sounding is XA-100.DUR's, and may be extended: no count
        self.assertEqual(self.step(alarm_state=2)["siren"], {"sounding": True, "test": False, "left": None})
        self.assertFalse(self.step(siren=0, alarm_state=0)["siren"]["sounding"])
        self.assertEqual(self.col.meta()["siren_test_seconds"], test)

    def test_a_siren_sounded_with_an_intrusion_latched_is_still_a_test(self):
        # the plant gives every sounding but AS-100's own siren_test_seconds,
        # whatever AL-100 reads: the station goes by what the panel did as
        # the siren came on, not by AL-100 alone
        test = CFG["timing"]["siren_test_seconds"]
        alarm = {"sounding": True, "test": False, "left": None}
        self.assertEqual(self.step(door_closed=0, alarm_state=2, siren=1)["siren"], alarm)
        self.step(siren=0)                         # XA-100.DUR has run; AL-100 stays latched
        # sounded by hand, or over Modbus (FC5, coil 3): the plant's test time
        self.assertEqual(self.step(siren=1)["siren"], {"sounding": True, "test": True, "left": test})
        self.assertEqual(self.step()["siren"]["left"], test - 1)
        # a zone opening while it sounds: AS-100 takes the sounder over for XA-100.DUR
        self.assertEqual(self.step(motion=1)["siren"], alarm)
        self.step(siren=0, motion=0)
        # a zone opening with the siren silent sounds it again; PLC-01's tables
        # are read one after another, so the read before the siren can see it
        self.step(service_door_closed=0)
        self.assertEqual(self.step(siren=1)["siren"], alarm)
        # disarmed (which clears it), the tamper switch, a 24-hour zone,
        # latches it again; an interior zone is not watched now, so a
        # sounding after one opens is a test, which the tamper lifted again
        # (watched, armed or not) takes over
        self.step(siren=0, alarm_armed=0, alarm_state=0)
        self.assertEqual(self.step(tamper=1, alarm_state=2, siren=1)["siren"], alarm)
        self.step(siren=0)
        self.step(motion=1)
        self.assertTrue(self.step(siren=1)["siren"]["test"])
        self.step(tamper=0)
        self.assertEqual(self.step(tamper=1)["siren"], alarm)

    def test_a_dispense_through_a_power_loss_is_one_bundle(self):
        no_power = next(p for p in CFG["points"] if p["name"] == "cdm_state")["states"].index("NO POWER")
        self.step(atm_mode=1, cdm_state=1)                            # a customer's bundle picking
        starts = len(self.col.cdm_starts)
        self.step(cdm_state=no_power, load_powered=0)
        self.assertIsNotNone(self.col.cdm_cycle)
        self.step(cdm_state=1, load_powered=1)                        # where it stopped
        self.assertEqual(len(self.col.cdm_starts), starts)

    def test_the_dispenser_alarms_hold_through_a_power_loss(self):
        states = next(p for p in CFG["points"] if p["name"] == "cdm_state")["states"]
        no_power, empty = states.index("NO POWER"), states.index("EMPTY")
        self.assertEqual(set(hcollector.Collector.CDM_STATE_ALARMS) - set(hcollector.Collector.PROCESS_ALARMS),
                         set())
        # the cassettes run empty, then UPS-101's output goes off and comes back
        self.step(cdm_state=empty, cassette_level=0.0)
        for cdm in (no_power, no_power, empty):
            listed = self.listed(self.step(cdm_state=cdm, load_powered=int(cdm != no_power)))
            self.assertTrue(listed["cdm_empty"]["active"], cdm)
            self.assertNotIn("cdm_low", listed, cdm)
        # refilled to a low level, not empty: the low alarm stands through the outage
        self.step(cdm_state=0, cassette_level=10.0)
        for cdm in (no_power, 0):
            listed = self.listed(self.step(cdm_state=cdm, load_powered=int(cdm != no_power)))
            self.assertTrue(listed["cdm_low"]["active"], cdm)
        # a bundle with nobody logged in, stopped by the outage: one dispense, one alarm
        self.step(atm_mode=0, cdm_state=1, cassette_level=100.0)
        for cdm in (no_power, no_power, 1, 2):
            listed = self.listed(self.step(cdm_state=cdm, load_powered=int(cdm != no_power)))
            self.assertTrue(listed["cdm_no_session"]["active"], cdm)
        # each raised once, and returned to normal only by what the dispenser
        # then reported (the refill, the full cassettes), never by the outage
        for key, cleared in (("cdm_empty", 1), ("cdm_low", 1), ("cdm_no_session", 0)):
            self.assertEqual((len(self.alarm_events("raised", key)), len(self.alarm_events("cleared", key))),
                             (1, cleared), key)
        rtn = [j["text"] for j in self.col.journal if j["kind"] == "rtn" and j["text"].startswith("RTN CDM-101")]
        self.assertEqual(rtn, ["RTN CDM-101: Dispenser cassettes empty", "RTN CDM-101.LVL: Dispenser cassettes low"])

    def test_the_lab_compression_the_history_and_the_pcs_points_come_from_config(self):
        meta = self.col.meta()
        self.assertEqual([(e["key"], e["label"], e["kind"], e["factor"]) for e in meta["lab_compression"]],
                         [("enclosure", "enclosure", "capacity", 20),
                          ("battery_heating", "battery heating", "capacity", 20),
                          ("battery_ageing", "battery ageing", "rate", 10000)])
        self.assertEqual(meta["plant_room_temp"], CFG["physics"]["plant_room_temp"])
        # a slot's lighter battery states its own factor; no ageing, no entry
        self.assertEqual([e["factor"] for e in fconfig.lab_factors(dict(CFG["physics"],
                                                                         battery_heat_capacity_j_per_k=150))],
                         [20, 60, 10000])
        self.assertEqual([e["key"] for e in fconfig.lab_factors(dict(CFG["physics"],
                                                                      battery_ageing_lab_percent_per_hour=0))],
                         ["enclosure", "battery_heating"])
        self.assertEqual((meta["history_minutes"], meta["history_step"], meta["trend_spans"]),
                         (120.0, 5.0, [30.0, 120.0]))
        self.assertEqual(self.col.history.maxlen, 120 * 60 // 5)
        self.assertEqual((meta["thresholds"]["atm_shutdown_temp"], meta["thresholds"]["atm_restart_temp"]),
                         (CFG["physics"]["atm_shutdown_temp"], CFG["physics"]["atm_restart_temp"]))

    def test_the_spans_the_compression_and_the_feedback_time_are_checked(self):
        for name, edit in (
                ("a span past the history", lambda c: c["hmi"].update(trend_spans_minutes=[30, 240])),
                ("a span of 0", lambda c: c["hmi"].update(trend_spans_minutes=[0])),
                ("no spans", lambda c: c["hmi"].update(trend_spans_minutes=[])),
                ("an unknown mass", lambda c: c["physics"]["lab_compression"].update(
                    room={"label": "room", "real_heat_capacity_j_per_k": 1})),
                ("no real figure", lambda c: c["physics"]["lab_compression"].update(enclosure={"label": "enclosure"})),
                ("a feedback time of 0", lambda c: c["timing"].update(breaker_close_feedback_seconds=0))):
            cfg = copy.deepcopy(CFG)
            edit(cfg)
            with self.subTest(name), self.assertRaises(fconfig.ConfigError):
                fconfig.validate(cfg)


class HonestStationPageTests(unittest.TestCase):
    """The page's side of the honest station (beta.2), checked in its code;
    the headless browser on the rig drives it live."""

    def setUp(self):
        self.script = NothingTypedInTests._code(read_static("hmi.js"))
        self.page, self.css = read_static("index.html"), read_static("hmi.css")

    def fn(self, name):
        start = self.script.index("function %s(" % name)
        following = self.script.find("\n  function ", start + 1)
        return self.script[start:following if following > 0 else len(self.script)]

    # DejaVu Sans Mono, the lettering of the rig's headless browser (the page
    # loads no web font): its em box 0.928 em above the baseline and 0.236
    # below, capitals 0.742 em high (with the overshoot of O, C and G), p and
    # y 0.208 em deep, each character 0.602 em wide
    ASCENT, DESCENT, CAPS, DEPTH, ADVANCE = 0.928, 0.236, 0.742, 0.208, 0.602

    def text_y(self, ident):
        """The baseline of the page's SVG text with this id."""
        import re
        tag = re.search(r'<text [^>]*id="%s"[^>]*>' % ident, self.page).group(0)
        return float(re.search(r'\sy="([\d.]+)"', tag).group(1))

    def size(self, rule):
        """The font size of the CSS rule that starts a line with this selector."""
        import re
        return float(re.search(r"^%s \{[^}]*font-size: ([\d.]+)px" % re.escape(rule), self.css, flags=re.M).group(1))

    def em_overlap(self, above, below):
        """How far the em box of a line (baseline, size) reaches into the
        one under it, and the layout check's limit: a fifth of the smaller
        box's height."""
        (y1, s1), (y2, s2) = above, below
        return (y1 + self.DESCENT * s1) - (y2 - self.ASCENT * s2), 0.2 * (self.ASCENT + self.DESCENT) * min(s1, s2)

    def test_a_command_is_sent_and_its_readback_announced(self):
        execute = self.fn("execute")
        self.assertIn('toast((r.ok ? "Sent: " : "Refused: ") + (r.message || ""), !r.ok);', execute)
        self.assertNotIn('"Done: " : "Refused: "', execute)
        self.assertIn("if (r.ok && r.id) { sentCommands[r.id] = Date.now(); }", execute)
        commands = self.fn("renderCommands")
        for part in ('toast("Done: " + c.text);', 'toast("Not executed: " + (c.reason || c.text), true);',
                     '"No readback: "'):
            self.assertIn(part, commands)
        self.assertIn("renderCommands();", self.fn("render"))
        self.assertIn("Done only once", self.fn("confirmCommand"))

    def test_the_runtime_is_an_estimate_with_its_basis(self):
        rt = self.fn("runtimeText")
        for part in ('tag + " " + shown + " est."', '"at " + fmt("power_draw", pv("power_draw"))',
                     '">" + fmt("ups_runtime", high)', '"output off"', '"no battery"', '"at cut-off"'):
            self.assertIn(part, rt)
        self.assertLess(rt.index('"no battery"'), rt.index('"output off"'))
        mimic = self.fn("renderMimic")
        self.assertIn('setText("m-rt", fresh ? rt[0] : "COMM");', mimic)
        self.assertIn('setText("m-rt-b", fresh ? rt[1] : "");', mimic)
        self.assertIn('id="m-rt-b"', self.page)
        self.assertIn("var rt = runtimeText();", self.fn("renderPlant"))

    def test_the_runtime_and_a_failed_batterys_reading_are_a_line_apart(self):
        # UPS-101.RT over its basis, between the SUPPLY line and UPS-101.EPO
        # above and the charger's stage below, and FAILED over a failed
        # battery's reading on the plan, under UPS-101.TB's tag: no line's em
        # box reaches into the next one's by more than a fifth (the layout
        # check's rule), and a descender of the basis ("output off", "no
        # battery") stays a unit or more above the stage's capitals
        import re
        rt, basis = (self.text_y("m-rt"), self.size(".m-rt")), (self.text_y("m-rt-b"), self.size(".m-rt"))
        stage = (self.text_y("m-chg-t"), self.size("#m-chg-t, #m-chg-i"))
        failed, reading = ((self.text_y("m-tb"), self.size(".m-value.s")),
                           (self.text_y("m-tb2"), self.size(".m-value.s")))
        tag = float(re.search(r'<text class="m-tag-l" x="[\d.]+" y="([\d.]+)" data-fit="[\d.]+" '
                              r'data-tag="ups_battery_temp"', self.page).group(1))
        mode, epo = (self.text_y("m-mode"), self.size(".m-label")), (self.text_y("m-epo-t"), self.size(".m-epo-t"))
        soc, soh = (self.text_y("m-soc"), self.size(".m-value")), (self.text_y("m-soh"), self.size("#m-soh"))
        pairs = ((soc, mode), (soh, mode), (soc, epo), (soh, epo), (mode, rt), (epo, rt), (rt, basis), (basis, stage),
                 ((tag, self.size(".m-tag-l")), failed), (failed, reading))
        for above, below in pairs:
            over, limit = self.em_overlap(above, below)
            self.assertLessEqual(over, limit, (above, below))
        self.assertGreaterEqual((stage[0] - self.CAPS * stage[1]) - (basis[0] + self.DEPTH * basis[1]), 1)
        # each pair a full em apart; RT at 8.5 units, 8 px or more at 1366x768
        # and 9 px or more at 1440x900, where the one-line is drawn about
        # 1.05 and 1.12 times its units
        self.assertGreaterEqual(basis[0] - rt[0], rt[1])
        self.assertGreaterEqual(reading[0] - failed[0], failed[1])
        self.assertGreaterEqual(rt[1], 8.5)
        # a failed battery's reading clear of the enclosure's wall under it
        wall = re.search(r'<rect class="m-encl" id="m-encl" x="[\d.]+" y="([\d.]+)" width="[\d.]+" '
                         r'height="([\d.]+)"/>', self.page)
        stroke = float(re.search(r"^\.m-encl \{[^}]*stroke-width: ([\d.]+);", self.css, flags=re.M).group(1))
        self.assertLessEqual(reading[0], float(wall.group(1)) + float(wall.group(2)) - stroke / 2 - 1)

    def test_cb_101s_trip_and_failure_and_the_refusal_reason(self):
        mimic = self.fn("renderMimic")
        self.assertIn('ftc ? "mains_breaker_failed" : trp ? "mains_breaker_tripped" : "mains_breaker"', mimic)
        self.assertIn('fmt("mains_breaker_tripped", 1) + " (SHUNT)"', mimic)
        self.assertIn('fmt("mains_breaker_tripped", 1) + " (SHUNT)"', self.fn("renderPlant"))
        self.assertIn('": " + fmt("ups_test_refusal", why)', self.fn("lastTest"))

    def test_the_exit_delay_and_the_siren_test_are_shown(self):
        intrusion = self.fn("intrusionState")
        self.assertIn('return { text: "ARMING - " + exit, short: exit, zone: "", sec: "delay" };', intrusion)
        self.assertIn('fmt("alarm_state", state) + delayLeft()', intrusion)
        self.assertIn('pv("alarm_delay_left")', self.fn("delayLeft"))
        mimic = self.fn("renderMimic")
        self.assertIn('delaying && points.alarm_delay_left ? "alarm_delay_left" : "alarm_armed"', mimic)
        self.assertIn('setText("m-siren-t", "TEST " + test + " s");', mimic)
        self.assertIn('" (test " + meta.siren_test_seconds + " s; on alarm " + tagOf("siren_duration") + ")"',
                      self.fn("controlLabel"))
        self.assertIn('fitLine("cn-" + p.name, [controlLabel(p) + DOT', self.fn("renderControls"))
        # up to 1000 px high (1366x768, 1440x900) a control's label line is not
        # shown and its tooltip stands in for it: the siren's test time with it
        self.assertIn("@media (min-width: 1366px) and (min-height: 768px) and (max-height: 1000px) {\n"
                      "  .ctl .c-name { display: none; }", self.css)
        self.assertIn('row.title = controlLabel(p) + DOT + (p.modbus || "--");', self.fn("controlRow"))
        self.assertNotIn("row.title = p.label", self.fn("controlRow"))

    def test_the_dispenser_with_no_power_and_the_pc_off(self):
        mimic = self.fn("renderMimic")
        self.assertIn("var noPower = cdmState === ST.noPower;", mimic)
        self.assertIn('!fresh ? "" : noPower ? "off"', mimic)
        self.assertIn('var pcShown = pc === "booting" || (pc === "off" && (!tsd || unpowered));', mimic)
        self.assertIn('"RESTART AT " + fmt("enclosure_temp", restart)', mimic)
        self.assertIn('id="m-load-r"', self.page)
        self.assertIn('state === ST.noPower ? "off"', self.fn("renderDispenser"))
        for rule in (".m-box.off {", ".m-value.off {", ".cdm-grid span.off {"):
            self.assertIn(rule, self.css)

    def test_a_failed_battery_keeps_its_temperature(self):
        self.assertIn('setText("m-tb2", plc && failed ? fmt("ups_battery_temp", tb) : "");', self.fn("renderBattery"))
        self.assertIn('id="m-tb2"', self.page)
        self.assertIn('fmt("ups_battery_fault", 1) + " " + fmt("ups_battery_temp", tb)', self.fn("renderPlant"))

    def test_the_trends_off_scale_marks_spans_and_the_pcs_points(self):
        draw = self.fn("drawTrend")
        self.assertIn("function offScale(s, p, a) {", draw)
        self.assertIn('ctx.setLineDash(want === "off" ? [1, 3] : (s.dash || []));', draw)
        self.assertIn("if (last && last.off) { offScale(s, last, a); }", draw)
        self.assertIn("span = Math.min(t.minutes || trend.minutes, trend.minutes) * 60", draw)
        self.assertIn("[300, 600, 900, 1800, 3600]", draw)
        lines = self.fn("trendLines")
        self.assertIn('limit("atm_shutdown_temp")', lines)
        self.assertIn('limit("atm_restart_temp")', lines)
        for button in ('id="trend-span"', 'id="strend-span"'):
            self.assertIn(button, self.page)
        self.assertIn('"SPAN "', self.fn("showSpan"))
        span = self.page[self.page.index('id="trend-span"'):self.page.index('id="trend-scale"')]
        self.assertIn("(this page only)", span)

    def test_a_trend_draws_nothing_across_a_gap_or_outside_its_plot(self):
        draw = self.fn("drawTrend")
        # a gap in a pen (no reading, no samples, a row before the span) ends
        # the run of segments drawn so far, so no line is drawn across it as
        # if read; the next segment begins a path of its own with a moveTo,
        # from the first sample after the gap
        self.assertIn("var missing = v === null || v === undefined || rows[k][0] < start;", draw)
        self.assertIn("if (missing || (k > 0 && rows[k][0] - rows[k - 1][0] > 2 * trend.step)) {\n"
                      "          prev = null;\n"
                      "          if (style !== null) { ctx.stroke(); style = null; }\n"
                      "        }\n"
                      "        if (missing) { continue; }", draw)
        self.assertNotIn("{ prev = null; continue; }", draw)
        self.assertIn("if (want !== style) {\n"
                      "            if (style !== null) { ctx.stroke(); }\n"
                      '            ctx.setLineDash(want === "off" ? [1, 3] : (s.dash || []));\n'
                      "            ctx.beginPath();\n"
                      "            ctx.moveTo(prev.x, prev.y);", draw)
        # the shading where the source did not answer is kept to the plot: a
        # row older than the span (the history holds more than SPAN shows) is
        # left out, never painted leftwards over the axis labels
        self.assertIn("x1 = Math.min(L + pw, x(rows[r][0] + trend.step / 2));\n"
                      "        if (x1 > x0) { ctx.fillRect(x0, T, x1 - x0, ph); }", draw)
        fills = [line.strip() for line in draw.split("\n") if "ctx.fillRect(" in line]
        self.assertEqual(len(fills), 2)
        for line in fills:
            self.assertRegex(line, r"^if \((\w+) > (\w+)\) \{ ctx\.fillRect\(\2, T, \1 - \2, ph\); \}$")
        self.assertGreater(CFG["hmi"]["history_minutes"], CFG["hmi"]["trend_spans_minutes"][0])

    def test_the_lab_compression_is_stated(self):
        self.assertIn('id="f-lab"', self.page)
        self.assertIn('"LAB TIME " + entries.map(function (e) { return e.label + " x" + e.factor; }).join(", ")',
                      self.fn("labText"))
        self.assertIn('fitLine("f-lab"', self.fn("tick"))
        self.assertIn('labText("heat")', self.fn("renderTrendLegend"))
        self.assertIn("#f-lab {", self.css)

    def test_each_trend_title_states_the_lab_compression_at_1366x768_and_1440x900(self):
        # G23: the lab's compression on each trend's title line, before the
        # sample count, in fewer words where the full ones do not fit (its
        # factors alone, then each factor once: "LAB TIME x20", "LAB x20"),
        # the full words in the aside's tooltip
        import re
        legend = self.fn("renderTrendLegend")
        self.assertIn('var samples = lab ? [lab + DOT + count, lab, labText("heat short"), labText("heat once"), '
                      'labText("heat least"), ""]', legend)
        for aside in ("trend-aside", "strend-aside"):
            self.assertIn('$("%s").title = lab;\n    fitHead("%s", samples);' % (aside, aside), legend)
        text = self.fn("labText")
        self.assertIn('if (scope === "short" || scope === "heat short") {', text)
        self.assertIn('return (scope === "heat once" ? "LAB TIME " : "LAB ") + factors.join(", ");', text)
        # the forms as labText builds them from the heat capacities in force
        heat = [e for e in fconfig.lab_factors(CFG["physics"]) if e["kind"] != "rate"]
        once = []
        for e in heat:
            if "x%d" % e["factor"] not in once:
                once.append("x%d" % e["factor"])
        forms = ["LAB TIME " + ", ".join("%s x%d" % (e["label"], e["factor"]) for e in heat),
                 "LAB TIME " + ", ".join("x%d" % e["factor"] for e in heat), "LAB TIME " + ", ".join(once),
                 "LAB " + ", ".join(once)]
        # the room beside each title, SPAN and SCALE in the one-screen layout:
        # its column of the grid (12 px padding, 8 px gaps), less the panel's
        # border, the title line's 10 px padding and 8 px gaps and 4 px
        # between the buttons; every letter 0.602 em with 1 px of spacing, the
        # title's and the aside's at --fs-s, the buttons' at --fs-xs, each
        # button with 6 px padding and a 1 px border
        css = self.css
        for rule in ("    gap: 8px; padding: 8px 12px 6px;", "  .panel-head { padding: 4px 10px; }",
                     "  .panel-head { white-space: nowrap; letter-spacing: 1px; }",
                     "justify-content: space-between; gap: 8px;", ".panel-head .scale + .scale { margin-left: 4px; }",
                     ".panel {\n  background: var(--surface);\n  border: 1px solid var(--border);"):
            self.assertIn(rule, css)
        self.assertRegex(css, r"\.panel-head \.scale \{\n  flex: 0 0 auto; padding: 0 6px;[^}]*border: 1px solid ")
        site = [float(f) for f in re.search(r"grid-template-columns: minmax\(0, ([\d.]+)fr\) minmax\(0, ([\d.]+)fr\) "
                                             r"minmax\(0, ([\d.]+)fr\);\n    grid-template-rows", css).groups()]
        sis = [float(f) for f in re.search(r"\.grid\.sis-grid \{ grid-template-columns: minmax\(0, ([\d.]+)fr\) "
                                            r"minmax\(0, ([\d.]+)fr\) minmax\(0, ([\d.]+)fr\); \}", css).groups()]

        def font(name, w, h):
            low, vw, vh, high = (float(n) for n in re.search(r"--%s: clamp\(([\d.]+)px, ([\d.]+)vw \+ ([\d.]+)vh, "
                                                              r"([\d.]+)px\);" % name, css).groups())
            return max(low, min(high, vw * w / 100 + vh * h / 100))

        self.assertIn('setText(t.title, t.name + DOT + "last " + spanWords(t.minutes));', self.fn("showSpan"))
        span = CFG["hmi"]["trend_spans_minutes"][0]
        trends = (('name: "Trend", series', "Trend", site, 0, CFG["hmi"]["trend_axes"]),
                  ('name: "Safety trend", series', "Safety trend", sis, 1, CFG["hmi"]["sis_trend_axes"]))
        for w, h in ((1366, 768), (1440, 900)):
            char = font("fs-s", w, h) * self.ADVANCE + 1
            small = font("fs-xs", w, h) * self.ADVANCE + 1
            width = w - 2 * 12 - 2 * 8
            for literal, name, fr, column, axes in trends:
                self.assertIn(literal, self.script)
                title = name + " \u00b7 last %d minutes" % span
                buttons = ("SPAN %d MIN" % span, "SCALE %s-%s" % tuple(axes["left"]))
                room = (width * fr[column] / sum(fr) - 2 - 2 * 10 - len(title) * char
                        - sum(len(b) * small + 2 * 6 + 2 for b in buttons) - 4 - 3 * 8)
                shown = [form for form in forms if len(form) * char <= room]
                self.assertTrue(shown, (w, h, name, round(room, 1)))

    def test_the_annunciator_test_says_it_is_this_page_only(self):
        self.assertIn('id="fo-test" type="button" title="Lamp test of this display\'s annunciator (this page only)"',
                      self.page)



class DefaultsTests(unittest.TestCase):
    def test_config_without_station_settings_gets_the_same_ports_everywhere(self):
        cfg = copy.deepcopy(CFG)
        del cfg["hmi"]
        for proto in ("modbus", "bacnet", "mqtt"):
            del cfg["protocols"][proto]["hmi_source_port"]
        fconfig.apply_defaults(cfg)
        fconfig.validate(cfg)
        self.assertEqual(cfg["hmi"]["port"], 8084)
        col = Collector(cfg, Capture(), bacnet_client=FakeBacnet(FakeModbus(cfg)),
                        mqtt_factory=lambda cb: None, services=lambda: [])
        self.assertEqual(col.modbus.source_port, 47905)
        server = ModbusServer(Plant(cfg["points"], cfg["timing"], cfg["physics"]),
                              cfg["protocols"]["modbus"], cfg["points"], None, port=0)
        self.assertEqual(server.classify("127.0.0.1", 47905), ("hmi", False))
        bad = copy.deepcopy(cfg)
        bad["protocols"]["modbus"]["bms_source_port"] = 8084
        with self.assertRaises(fconfig.ConfigError):
            fconfig.validate(bad)

    def test_rejected_values_are_logged_as_submitted(self):
        col, _, cap, _, _, _ = make_collector()
        for raw, logged in ((None, None), (True, True), ("abc", "abc"), (10 ** 20, str(10 ** 20)),
                            (float("nan"), "nan"), ({"a": True}, '{"a":true}'), ([1, None], "[1,null]")):
            col.command("fan_override", raw)
            self.assertEqual(cap.ops("hmi_command")[-1]["value"], logged, raw)
        self.assertIsNone(col.command(float("nan"), 1)[1]["point"])


class ConfigTests(unittest.TestCase):
    def check(self, change):
        cfg = copy.deepcopy(CFG)
        change(cfg)
        with self.assertRaises(fconfig.ConfigError):
            fconfig.validate(cfg)

    def test_repository_config_is_valid(self):
        fconfig.validate(copy.deepcopy(CFG))

    def test_hmi_port_must_not_collide(self):
        self.check(lambda c: c["hmi"].update(port=502))
        self.check(lambda c: c["hmi"].update(port="8084"))

    def test_source_ports_are_unique(self):
        self.check(lambda c: c["protocols"]["modbus"].update(hmi_source_port=47902))
        self.check(lambda c: c["protocols"]["mqtt"].update(hmi_source_port=8084))

    def test_hmi_timings_are_positive(self):
        self.check(lambda c: c["hmi"].update(modbus_poll_seconds=0))
        self.check(lambda c: c["hmi"].update(camera_stale_seconds=True))

    def test_tags_and_states(self):
        self.check(lambda c: c["points"][1].update(tag=c["points"][0]["tag"]))
        self.check(lambda c: c["points"][6].update(states=["ONLY"]))
        self.check(lambda c: c["points"][0].update(states=["A", "B"]))


class CameraWillTests(unittest.TestCase):
    def test_connect_carries_a_retained_will(self):
        from facility import mqtt
        packet = mqtt.connect_packet("cam-1", 30, will=("a/b/camera/status", '{"online": false}', True))
        kind, _, body = mqtt.Parser().feed(packet)[0]
        self.assertEqual(kind, mqtt.CONNECT)
        flags = body[7]
        self.assertEqual(flags & 0x24, 0x24)
        self.assertEqual(mqtt.decode_connect(body)["client_id"], "cam-1")
        self.assertIn(b'{"online": false}', body)

    def test_will_carries_no_timestamp(self):
        from facility.baseline import Camera
        plant = Plant(CFG["points"], CFG["timing"], CFG["physics"], rng=random.Random(1))
        camera = Camera(plant, CFG["protocols"]["mqtt"], 0)
        self.assertNotIn("ts", json.loads(camera.status_payload(online=False, stamp=False)))

    def test_camera_offline_payload(self):
        from facility.baseline import Camera
        plant = Plant(CFG["points"], CFG["timing"], CFG["physics"], rng=random.Random(1))
        camera = Camera(plant, CFG["protocols"]["mqtt"], 0)
        self.assertEqual(json.loads(camera.status_payload())["online"], True)
        offline = json.loads(camera.status_payload(online=False))
        self.assertEqual((offline["online"], offline["recording"]), (False, False))


class PageTests(unittest.TestCase):
    """The page has no browser tests, so check the joins between its files:
    every element the script looks up by a literal id is in the page (a
    missing one throws inside render() and silently stops every panel after
    it), and every point the station's metadata names its addresses."""

    STATIC = os.path.join(os.path.dirname(__file__), "..", "facility", "hmi", "static")

    def test_every_id_the_script_uses_is_in_the_page(self):
        import re
        script = read_static("hmi.js")
        page = read_static("index.html")
        # complete literal ids only, not prefixes such as $("c-" + name)
        used = set(re.findall(r'(?:\$|setText|setCls)\("([a-z][a-z0-9-]*)"\s*[,)]', script))
        # built by buildHeader() (pill-bms: SIS-01's pill goes in before it)
        # and renderDiagnostics()
        made = {"pill-feed", "pill-bms", "hmi-row-state"}
        missing = sorted(i for i in used - made if 'id="%s"' % i not in page)
        self.assertEqual(missing, [])

    def test_the_page_loads_nothing_from_another_site(self):
        # The station is often on an isolated network: no web fonts or scripts.
        for name in ("index.html", "hmi.css", "hmi.js"):
            text = read_static(name)
            self.assertNotIn("https://", text, name)
            self.assertNotIn("http://", text.replace("http://www.w3.org/", ""), name)

    @staticmethod
    def _js_names(script, start):
        """The point names in the script's literal starting with start (an
        object's keys or an array's strings), up to its closing bracket."""
        import re
        is_object = start.rstrip().endswith("{")
        body = script[script.index(start):]
        body = body[:body.index("};" if is_object else "];")]
        body = "\n".join(line.split("//")[0] for line in body.split("\n"))
        if is_object:
            return set(re.findall(r'^\s*([a-z_]+):', body, flags=re.M))
        return set(re.findall(r'"([a-z_]+)"', body))

    def test_every_command_offers_its_buttons(self):
        # a momentary command (XY-102, UPS-101.TEST) offers only the state it
        # starts; every command the page names is one PLC-01 serves. SIS-01's
        # commands (DB2, the forces in DB100) have no Modbus address: they are
        # not station controls, they change at its cabinet or over S7.
        cfg = fconfig.load(REPO_CONFIG)
        commands = {p["name"] for p in cfg["points"] if p["kind"] == "command" and p.get("modbus")}
        named = self._js_names(read_static("hmi.js"), "var COMMANDS = {")
        self.assertEqual(named, commands)
        self.assertIn("function isControl(p) { return !!(p && p.writable && p.modbus); }", read_static("hmi.js"))

    def test_the_power_controls_are_the_writable_power_points(self):
        # the breaker, the UPS output, the self-test and its duration, the
        # cut-off and the charge mode sit under the one-line, and only there
        cfg = fconfig.load(REPO_CONFIG)
        power = {p["name"] for p in cfg["points"] if p["kind"] in ("command", "setpoint")
                 and (p.get("mqtt") or {}).get("topic", "").startswith("power/")}
        self.assertEqual(self._js_names(read_static("hmi.js"), "var POWER = ["), power)
        self.assertEqual(power, {"mains_breaker", "ups_output_enable", "ups_test", "ups_test_seconds",
                                 "ups_low_cutoff", "ups_charge_mode"})
        self.assertIn('id="power-controls"', read_static("index.html"))

    def test_nothing_on_a_title_line_is_cut(self):
        # one screen from the documented smallest size (1366x768) up, a
        # scrolling page below it; every panel title in a span of its own that
        # never shrinks, and each aside fitted to the room beside its title
        import re
        page, css, script = read_static("index.html"), read_static("hmi.css"), read_static("hmi.js")
        self.assertIn("@media (min-width: 1366px) and (min-height: 768px) {", css)
        self.assertNotIn("min-height: 680px", css)
        heads = re.findall(r'<div class="panel-head">(.*?)</div>', page)
        self.assertGreaterEqual(len(heads), 16)
        for head in heads:
            self.assertTrue(head.startswith("<span"), head)
        self.assertIn(".panel-head > span:first-child { flex: 0 0 auto; }", css)
        for aside in ("power-aside", "cam-aside", "cdm-aside", "comms-aside", "ctl-aside", "al-aside", "cab-aside",
                      "plant-aside", "set-aside"):
            self.assertIn('fitHead("%s"' % aside, script)
        self.assertIn('fitLine("sec-s"', script)
        # the header's site line and its station block never shrink
        self.assertIn(".brand { min-width: 0; flex: 0 0 auto; }", css)
        self.assertIn(".station { min-width: 0; flex: 0 0 auto; }", css)
        self.assertIn('id="h-level"', page)

    def test_the_tables_fit_their_panels(self):
        # the protocols table: the protocol under the device, the state under
        # the process; the alarm summary: two lines an alarm
        page, script = read_static("index.html"), read_static("hmi.js")
        self.assertIn("<th>Device</th><th>Connect to</th><th>Process</th><th>Status</th>", page)
        self.assertIn('dev.appendChild(el("small", "", r[1]));', script)
        self.assertIn('<tr><th colspan="5">Description</th></tr>', page)
        self.assertIn('var line = el("tr", cls + " a2");', script)

    def test_captions_the_load_box_and_the_trend(self):
        import re
        script, page = read_static("hmi.js"), read_static("index.html")
        # every caption on the plan and the one-line carries its point, so
        # pointing at it shows where it lives (marked in the page, where the
        # tag table's generator reads it)
        drawing = page[page.index('id="mimic"'):page.index('id="power-controls"')]
        captions = re.findall(r'<text [^>]*data-tag="([a-z0-9_]+)(?::[a-z0-9]+)?"[^>]*>', drawing)
        self.assertGreaterEqual(len(captions), 25)
        for tag in re.findall(r'<text [^>]*data-tag="[^"]+"[^>]*>', drawing):
            name = re.search(r'data-tag="([a-z0-9_]+)', tag).group(1)
            self.assertIn('data-point="%s"' % name, tag)
        self.assertNotIn('els[i].setAttribute("data-point"', script)
        # ATM-001 with no supply is DE-ENERGISED, not THERMAL NORMAL
        self.assertIn('setText(loadText, !fresh ? "COMM" : loadOff ? "DE-ENERGISED"', script)
        # the trend is redrawn when its box changes size, its height included
        self.assertIn("canvas.height !== Math.round(rect.height * dpr)", script)
        self.assertIn("new ResizeObserver(drawTrends)", script)

    def test_meta_gives_each_point_its_protocol_addresses(self):
        cfg = fconfig.load(REPO_CONFIG)
        points = {p["name"]: p for p in cfg["points"]}
        root = cfg["protocols"]["mqtt"]["root"]
        # what the meta builder produces for one point, from the same config
        temp = points["enclosure_temp"]
        self.assertEqual(temp["modbus"], {"table": "input_register", "address": 0, "scale": 10})
        self.assertEqual("%s/%s" % (root, temp["mqtt"]["topic"]), "mars/oly01/atm001/env/temperature")


class NothingTypedInTests(unittest.TestCase):
    """The owner's rule: no display or control is typed in. Every tag, device
    id and the asset come from config/facility.yaml, and alarm thresholds and
    tags follow it."""

    STATIC = os.path.join(os.path.dirname(__file__), "..", "facility", "hmi", "static")

    @staticmethod
    def _code(text):
        import re
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)          # block comments
        text = re.sub(r"<!--.*?-->", "", text, flags=re.S)            # HTML comments
        return "\n".join(line.split("//")[0] if "//" in line and "http" not in line else line
                         for line in text.split("\n"))

    def test_no_configured_name_is_typed_into_the_page(self):
        cfg = fconfig.load(REPO_CONFIG)
        names = {p["tag"] for p in cfg["points"] if p.get("tag")}
        names |= {d["id"] for d in cfg["hmi"]["devices"].values()}
        names |= {cfg["site"]["asset"], cfg["site"]["asset_model"], cfg["site"]["brand"], cfg["hmi"]["product"]}
        for name in ("index.html", "hmi.js"):
            code = self._code(read_static(name))
            typed = sorted(n for n in names if n in code)
            self.assertEqual(typed, [], "%s types in %s" % (name, typed))

    def test_alarm_tags_and_thresholds_follow_config(self):
        cfg = copy.deepcopy(CFG)
        for p in cfg["points"]:
            if p["name"] == "ups_on_battery":
                p["tag"] = "UPS-9.BATT"
        cfg["hmi"]["alarms"] = dict(cfg["hmi"]["alarms"], ups_low_percent=50)
        clock = Clock()
        modbus = FakeModbus(cfg)
        col = Collector(cfg, Capture(), modbus=modbus, bacnet_client=FakeBacnet(modbus),
                        mqtt_factory=lambda cb: None, services=lambda: [], clock=clock)
        settle(col, clock)
        modbus.values.update(mains_ok=0, ups_on_battery=1, ups_battery=45.0)
        col.poll_modbus()
        alarms = {a["id"]: a for a in col.evaluate()["alarms"]}
        self.assertEqual(alarms["ups_battery"]["tag"], "UPS-9.BATT")
        self.assertIn("ups_low", alarms)             # 45 % is under the configured 50 %
        self.assertEqual(col.meta()["thresholds"]["ups_low_percent"], 50)

    def test_device_names_and_trend_pens_come_from_config(self):
        cfg = copy.deepcopy(CFG)
        cfg["hmi"]["devices"]["plc"]["id"] = "PLC-77"
        cfg["hmi"]["trend"] = [{"point": "humidity", "axis": "left"}]
        clock = Clock()
        modbus = FakeModbus(cfg)
        col = Collector(cfg, Capture(), modbus=modbus, bacnet_client=FakeBacnet(modbus),
                        mqtt_factory=lambda cb: None, services=lambda: [], clock=clock)
        snap = col.evaluate()
        self.assertEqual(snap["links"]["plc"]["label"], "PLC-77")
        self.assertEqual(snap["links"]["plc"]["service"], "facility")
        self.assertEqual(col.meta()["trend"], [{"point": "humidity", "axis": "left"}])
        self.assertEqual(col.history_fields(), ("humidity",))


class LaunchBacservTests(unittest.TestCase):
    def test_objects_get_tags_labels_and_units(self):
        from facility import launch_bacserv
        env = launch_bacserv.environment(fconfig.load(REPO_CONFIG))
        self.assertEqual(env["BACNET_AV0_NAME"], "TT-101")
        self.assertEqual(env["BACNET_AV0_DESC"], "ATM enclosure temperature")
        self.assertEqual(env["BACNET_AV0_UNITS"], "62")      # degrees-Celsius
        self.assertEqual(env["BACNET_AV2_UNITS"], "29")      # percent-relative-humidity
        self.assertEqual(env["BACNET_BV3_NAME"], "ZS-101")
        self.assertIn("1 = closed", env["BACNET_BV3_DESC"])
        self.assertEqual(env["BACNET_DEVICE_MODEL"], "MIC-BMS-2000")
        # names fit bacserv's 32-byte buffer
        self.assertTrue(all(len(v) < 32 for k, v in env.items() if k.endswith("_NAME")))
        # the power and fire chain (2026-12-26): binary-value 11 to 17 and analog-value 4
        names = [env["BACNET_BV%d_NAME" % i] for i in range(11, 18)]
        self.assertEqual(names, ["SUP-401.PRE", "SUP-401.REL", "SIS-01.BYP", "UPS-101.BATT", "UPS-101.OUT",
                                 "UPS-101.BFLT", "BI-101"])
        self.assertEqual((env["BACNET_AV4_NAME"], env["BACNET_AV4_UNITS"]), ("UPS-101.TB", "62"))
        self.assertNotIn("BACNET_BV18_NAME", env)
        self.assertNotIn("BACNET_AV5_NAME", env)


if __name__ == "__main__":
    unittest.main()
