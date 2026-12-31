# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
import json
import os
import random
import socket
import struct
import threading
import time
import unittest

from facility import config as fconfig
from facility import mqtt
from facility.baseline import Camera, MainsOutage, ModbusPoller, ServiceVisit
from facility.dispenser import Dispenser
from facility.main import build
from facility.modbus_server import ModbusServer
from facility.observer import PlantObserver
from facility.plant import Plant

REPO_CONFIG = os.path.join(os.path.dirname(__file__), "..", "..", "config", "facility.yaml")


class Cap:
    def __init__(self):
        self.events = []

    def emit(self, event_type, **fields):
        event = dict(fields, event_type=event_type)
        self.events.append(event)
        return event


def make(**timing):
    cfg = fconfig.load(REPO_CONFIG)
    cfg["timing"].update(timing)
    plant = Plant(cfg["points"], cfg["timing"], cfg["physics"], rng=random.Random(4))
    cap = Cap()
    plant.add_listener(PlantObserver(plant, cap, cfg["points"]).on_change)
    return cfg, plant, cap


def wait_for(fn, seconds=5.0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if fn():
            return True
        time.sleep(0.02)
    return fn()


class Broker:
    """Just enough of an MQTT broker for the camera: it accepts connections,
    records each publish with its time, and notes a connection that drops
    without a DISCONNECT (when a real broker publishes the will)."""

    def __init__(self):
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(5)
        self.port = self.server.getsockname()[1]
        self.published, self.dropped, self.connects = [], 0, 0
        self.conns = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            self.conns.append(conn)
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        parser, clean = mqtt.Parser(), False
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                for kind, flags, body in parser.feed(data):
                    if kind == mqtt.CONNECT:
                        self.connects += 1
                        conn.sendall(bytes([0x20, 0x02, 0x00, 0x00]))
                    elif kind == mqtt.PUBLISH:
                        msg = mqtt.decode_publish(flags, body)
                        self.published.append((time.monotonic(), msg["topic"], json.loads(msg["payload"])))
                    elif kind == mqtt.DISCONNECT:
                        clean = True
        except OSError:
            pass
        finally:
            if not clean:
                self.dropped += 1
            conn.close()

    def statuses(self):
        return [(t, p) for t, topic, p in self.published if topic.endswith("/camera/status")]

    def close(self):
        self.server.close()
        for conn in self.conns:
            conn.close()


class ObserverTests(unittest.TestCase):
    def test_command_change_is_a_state_change_event(self):
        _, plant, cap = make()
        plant.write("maintenance_mode", 1, actor="external", protocol="modbus", source_ip="10.1.1.1")
        ev = cap.events[-1]
        self.assertEqual((ev["event_type"], ev["operation"], ev["point"], ev["old_value"], ev["new_value"]),
                         ("state_change", "set", "maintenance_mode", 0, 1))
        self.assertEqual((ev["protocol"], ev["source_ip"], ev["simulated"], ev["actor"]),
                         ("modbus", "10.1.1.1", False, "external"))

    def test_alarm_events(self):
        _, plant, cap = make()
        plant.write("alarm_entry_delay", 0)
        plant.set_internal("tamper", 1, actor="x")
        alarms = [e for e in cap.events if e["event_type"] == "alarm"]
        self.assertEqual([a["operation"] for a in alarms], ["intrusion"])
        plant.write("alarm_armed", 0)
        self.assertEqual([e["operation"] for e in cap.events if e["event_type"] == "alarm"],
                         ["intrusion", "cleared"])

    def test_the_exit_delay_is_a_state_change_not_an_alarm(self):
        """AL-100's EXIT DELAY (beta.2) is the panel arming: its start and end
        are state_change events (operation set), and a 24-hour zone during it
        is an intrusion alarm as from NORMAL."""
        _, plant, cap = make()
        plant.write("alarm_armed", 0)
        plant.write("alarm_armed", 1, actor="external", protocol="modbus", source_ip="10.1.1.2")
        sets = [e for e in cap.events if e["point"] == "alarm_state"]
        self.assertEqual([(e["event_type"], e["operation"], e["old_value"], e["new_value"]) for e in sets],
                         [("state_change", "set", 0, 3)])
        self.assertEqual(sets[0]["source_ip"], "10.1.1.2")
        plant.write("alarm_armed", 0)
        ends = [e for e in cap.events if e["point"] == "alarm_state"][1:]
        self.assertEqual([(e["event_type"], e["operation"], e["old_value"], e["new_value"]) for e in ends],
                         [("state_change", "set", 3, 0)])
        plant.write("alarm_armed", 1)
        plant.set_internal("tamper", 1, actor="x")
        alarms = [e for e in cap.events if e["event_type"] == "alarm"]
        self.assertEqual([(a["operation"], a["old_value"], a["new_value"]) for a in alarms], [("intrusion", 3, 2)])

    def test_sensors_are_not_events_and_telemetry_is_a_snapshot(self):
        _, plant, cap = make()
        for _ in range(20):
            plant.tick(1.0)
        self.assertEqual(cap.events, [])
        ev = PlantObserver(plant, cap, make()[0]["points"]).telemetry()
        self.assertEqual((ev["event_type"], ev["operation"], ev["simulated"]), ("telemetry", "snapshot", True))
        self.assertIn("enclosure_temp", ev["value"])
        self.assertEqual(ev["value"]["alarm_armed"], 1)


class ServiceVisitTests(unittest.TestCase):
    def test_a_visit_is_quiet_and_leaves_the_plant_as_it_found_it(self):
        cfg, plant, cap = make()
        visit = ServiceVisit(plant, cfg["timing"])
        pauses = []
        self.assertTrue(visit.visit(threading.Event(), pause=lambda s: pauses.append(s) or False))
        self.assertEqual(plant.get("alarm_state"), 0)  # maintenance mode kept it quiet
        self.assertEqual((plant.get("door_closed"), plant.get("service_door_closed"), plant.get("tamper"),
                          plant.get("motion"), plant.get("maintenance_mode")), (1, 1, 0, 0, 0))
        points = [(e["point"], e["new_value"]) for e in cap.events]
        self.assertEqual(points, [("maintenance_mode", 1), ("strike_release", 1), ("service_door_closed", 0),
                                  ("motion", 1), ("door_closed", 0), ("tamper", 1), ("tamper", 0),
                                  ("door_closed", 1), ("service_door_closed", 1), ("motion", 0),
                                  ("maintenance_mode", 0)])
        self.assertTrue(all(e["simulated"] and e["actor"] == "service-visit" for e in cap.events))
        self.assertAlmostEqual(sum(pauses), cfg["timing"]["service_visit_duration_minutes"] * 60)

    def test_the_visit_lasts_its_configured_duration(self):
        for minutes in (4, 2, 0.5):
            cfg, plant, _ = make(service_visit_duration_minutes=minutes)
            visit = ServiceVisit(plant, cfg["timing"])
            self.assertAlmostEqual(sum(visit.waits()), minutes * 60, msg=minutes)
            self.assertTrue(all(w >= 0 for w in visit.waits()))

    def test_a_visit_with_time_passing_raises_no_alarm(self):
        cfg = fconfig.load(REPO_CONFIG)
        now = [1000.0]
        plant = Plant(cfg["points"], cfg["timing"], cfg["physics"], rng=random.Random(4),
                      clock=lambda: now[0])
        cap = Cap()
        plant.add_listener(PlantObserver(plant, cap, cfg["points"]).on_change)
        dispenser = Dispenser(plant, clock=lambda: now[0])

        def pause(seconds):            # time passes: the plant and the dispenser run
            for _ in range(int(seconds)):
                now[0] += 1.0
                plant.tick(1.0, now[0])
                dispenser.step()
            return False

        self.assertTrue(ServiceVisit(plant, cfg["timing"], dispenser).visit(threading.Event(), pause=pause))
        self.assertEqual([e for e in cap.events if e["event_type"] == "alarm"], [])
        self.assertEqual(plant.get("siren"), 0)
        self.assertTrue(all(e["simulated"] for e in cap.events), [e for e in cap.events if not e["simulated"]])
        relock = [e for e in cap.events if e["point"] == "strike_release" and e["new_value"] == 0]
        self.assertEqual([(e["actor"], e["simulated"]) for e in relock], [("plant", True)])
        purge = [e["new_value"] for e in cap.events if e["point"] == "cdm_state"]
        self.assertEqual(purge, [3, 0])                  # the purge test, then idle
        self.assertEqual(plant.get("cassette_level"), 100.0)

    def test_stopping_mid_visit_restores_the_plant(self):
        cfg, plant, _ = make()
        visit = ServiceVisit(plant, cfg["timing"])
        calls = []
        visit.visit(threading.Event(), pause=lambda s: calls.append(s) or len(calls) == 3)
        self.assertEqual((plant.get("door_closed"), plant.get("service_door_closed"), plant.get("tamper"),
                          plant.get("motion"), plant.get("maintenance_mode")), (1, 1, 0, 0, 0))

    def test_without_maintenance_the_same_door_event_would_alarm(self):
        _, plant, _ = make()
        plant.write("alarm_entry_delay", 0)
        plant.set_internal("service_door_closed", 0)
        self.assertEqual(plant.get("alarm_state"), 2)

    def test_clearing_maintenance_mid_visit_is_an_outside_alarm(self):
        cfg, plant, cap = make()
        visit = ServiceVisit(plant, cfg["timing"])
        calls = []

        def pause(seconds):
            calls.append(seconds)
            if len(calls) == 2:          # the service door is open, the enclosure still shut
                plant.write("maintenance_mode", 0, actor="external", protocol="mqtt",
                            source_ip="192.0.2.66", simulated=False)
            return False

        visit.visit(threading.Event(), pause=pause)
        alarms = [e for e in cap.events if e["event_type"] == "alarm"]
        self.assertEqual(alarms[0]["operation"], "entry_delay")
        self.assertTrue(all((e["source_ip"], e["simulated"], e["actor"]) == ("192.0.2.66", False, "plant-alarm")
                            for e in alarms + [e for e in cap.events if e["point"] == "siren"]))


class MainsOutageTests(unittest.TestCase):
    def test_an_outage_puts_the_ups_on_battery_and_the_mains_comes_back(self):
        cfg, plant, cap = make()
        outage = MainsOutage(plant, dict(cfg["timing"], mains_outage_seconds=120))
        seen = []

        def pause(seconds):
            # while the mains is out: the plant runs on the UPS, and the load stays fed
            for _ in range(int(seconds)):
                plant.tick(1.0)
            seen.append((plant.get("mains_ok"), plant.get("ups_on_battery"), plant.get("ups_battery"),
                         plant.get("power_draw") > 0, plant.get("fan_speed") > 0))
            return False

        self.assertTrue(outage.outage(threading.Event(), pause=pause))
        mains, on_battery, charge, drawing, fan = seen[0]
        self.assertEqual((mains, on_battery, drawing, fan), (0, 1, True, True))
        self.assertAlmostEqual(charge, 100.0 - 120 * 410 / 36.0 / cfg["physics"]["ups_capacity_wh"], delta=0.1)
        self.assertEqual(plant.get("mains_ok"), 1)
        changes = [(e["point"], e["new_value"], e["actor"], e["simulated"]) for e in cap.events if e["point"] == "mains_ok"]
        self.assertEqual(changes, [("mains_ok", 0, "utility", True), ("mains_ok", 1, "utility", True)])
        self.assertEqual([e["point"] for e in cap.events if e["point"] == "load_powered"], [])

    def test_an_outage_longer_than_the_battery_unpowers_the_load(self):
        cfg, plant, cap = make(mains_outage_seconds=900)
        cfg["physics"]["ups_capacity_wh"] = 50          # a worn battery: about 7 minutes at 410 W
        plant = Plant(cfg["points"], cfg["timing"], cfg["physics"], rng=random.Random(4))
        plant.add_listener(PlantObserver(plant, cap, cfg["points"]).on_change)

        def pause(seconds):
            for _ in range(int(seconds)):
                plant.tick(1.0)
            return False

        MainsOutage(plant, cfg["timing"]).outage(threading.Event(), pause=pause)
        power = [(e["point"], e["new_value"], e["actor"], e["simulated"]) for e in cap.events
                 if e["point"] in ("mains_ok", "ups_on_battery", "load_powered", "atm_mode")]
        self.assertEqual(power, [("mains_ok", 0, "utility", True), ("ups_on_battery", 1, "plant", True),
                                 ("ups_on_battery", 0, "plant", True), ("load_powered", 0, "plant", True),
                                 ("mains_ok", 1, "utility", True), ("load_powered", 1, "plant", True)])
        self.assertEqual([e for e in cap.events if e["point"] == "temp_alarm"], [])

    def test_zero_interval_turns_outages_off(self):
        cfg, plant, _ = make()
        stop = threading.Event()
        MainsOutage(plant, dict(cfg["timing"], mains_outage_minutes=0)).run(stop)   # returns at once
        self.assertEqual(plant.get("mains_ok"), 1)

    def test_the_outage_moves_the_grid_not_the_breaker(self):
        cfg, plant, cap = make()
        grid = []
        outage = MainsOutage(plant, cfg["timing"])
        outage.outage(threading.Event(), pause=lambda s: grid.append((plant.grid, plant.get("mains_breaker"))) or False)
        self.assertEqual(grid, [(0, 1)])
        self.assertEqual((plant.grid, plant.get("mains_breaker"), plant.get("mains_ok")), (1, 1, 1))
        # with CB-101 opened during the outage, the mains stays out when the grid returns
        plant.write("mains_breaker", 0, actor="external", protocol="modbus", source_ip="203.0.113.5")
        outage.outage(threading.Event(), pause=lambda s: False)
        self.assertEqual((plant.grid, plant.get("mains_ok"), plant.get("ups_on_battery")), (1, 0, 1))
        mains = [(e["new_value"], e["actor"], e["source_ip"], e["simulated"]) for e in cap.events
                 if e["point"] == "mains_ok"]
        self.assertEqual(mains, [(0, "utility", None, True), (1, "utility", None, True),
                                 (0, "external", "203.0.113.5", False)])

    def test_the_shipped_outage_fails_over_and_back(self):
        """45 minutes in, 120 s on battery, then back on the mains."""
        cfg, plant, cap = make()
        outage = MainsOutage(plant, cfg["timing"])
        self.assertEqual((outage.first, outage.every, outage.duration), (45 * 60, 180 * 60, 120))
        outage.outage(threading.Event(), pause=lambda s: [plant.tick(1.0) for _ in range(int(s))] and False)
        power = [(e["point"], e["new_value"]) for e in cap.events
                 if e["point"] in ("mains_ok", "ups_on_battery", "load_powered")]
        self.assertEqual(power, [("mains_ok", 0), ("ups_on_battery", 1), ("mains_ok", 1), ("ups_on_battery", 0)])
        self.assertTrue(all(e["simulated"] for e in cap.events))


class VisitTimingTests(unittest.TestCase):
    def test_a_fresh_site_is_quiet_for_two_hours_then_a_visit_every_four(self):
        cfg, plant, _ = make()
        visit = ServiceVisit(plant, cfg["timing"])
        self.assertEqual((visit.first, visit.every), (120 * 60, 240 * 60))
        bare = ServiceVisit(plant, {})                  # a trimmed config: the same defaults
        self.assertEqual((bare.first, bare.every, bare.duration), (120 * 60, 240 * 60, 4 * 60))

    def test_the_first_visit_waits_for_its_time(self):
        cfg, plant, cap = make()
        visit = ServiceVisit(plant, cfg["timing"])
        waits = []

        class Stop:
            def wait(self, seconds):
                waits.append(seconds)
                return True                         # stop before anything happens

            def is_set(self):
                return True

        visit.run(Stop())
        self.assertEqual(waits, [120 * 60])
        self.assertEqual(cap.events, [])


class CameraTests(unittest.TestCase):
    def test_a_recording_change_is_reported_at_once(self):
        cfg, plant, _ = make(camera_boot_seconds=0.2)
        broker = Broker()
        camera = Camera(plant, cfg["protocols"]["mqtt"], 0, port=broker.port)
        stop = threading.Event()
        thread = threading.Thread(target=camera.run, args=(stop,), daemon=True)
        thread.start()
        try:
            self.assertTrue(wait_for(lambda: broker.statuses()))
            first = broker.statuses()[0][1]
            self.assertEqual((first["online"], first["recording"]), (True, True))
            switched = time.monotonic()
            plant.write("camera_record", 0, actor="external", protocol="modbus")
            self.assertTrue(wait_for(lambda: any(not p["recording"] for _, p in broker.statuses())))
            told = next(t for t, p in broker.statuses() if not p["recording"])
            self.assertLess(told - switched, 1.5)            # not at the next 30-second status
            # the UPS output goes off: the camera drops off the bus with no DISCONNECT
            plant.set_internal("ups_battery", 0.0)
            plant.set_internal("mains_ok", 0, actor="utility")
            self.assertTrue(wait_for(lambda: broker.dropped == 1, 3))
            count = len(broker.published)
            time.sleep(1.0)
            self.assertEqual(len(broker.published), count)  # dark: nothing on the bus
            before = len(broker.statuses())
            plant.set_internal("mains_ok", 1, actor="utility")
            self.assertTrue(wait_for(lambda: len(broker.statuses()) > before, 5))
            self.assertEqual(broker.connects, 2)
            self.assertTrue(broker.statuses()[-1][1]["online"])
        finally:
            stop.set()
            thread.join(5)
            broker.close()

    def test_a_camera_without_power_is_dark_and_boots_when_it_returns(self):
        cfg, plant, _ = make(camera_boot_seconds=20)
        camera = Camera(plant, cfg["protocols"]["mqtt"], 0)
        self.assertTrue(camera.awake())
        plant.set_internal("ups_battery", 0.0)
        plant.set_internal("mains_ok", 0, actor="utility")
        self.assertFalse(camera.awake())
        plant.set_internal("mains_ok", 1, actor="utility")
        self.assertFalse(camera.awake())                    # still booting
        self.assertTrue(camera.awake(now=time.monotonic() + 21))

    def test_motion_events_carry_no_image_link(self):
        cfg, plant, _ = make()
        camera = Camera(plant, cfg["protocols"]["mqtt"], 0)
        first, second = camera.event_payload("fascia"), camera.event_payload("cash slot")
        self.assertNotIn("snapshot", first)
        self.assertEqual((first["event_id"], second["event_id"]), (1, 2))
        self.assertEqual(camera.status_seconds, cfg["timing"]["camera_status_seconds"])
        self.assertEqual(camera.linger, cfg["timing"]["camera_linger_seconds"])


class ModbusPollerTests(unittest.TestCase):
    def test_bms_reads_cover_the_whole_point_map(self):
        cfg, plant, cap = make()
        poller = ModbusPoller(502, 0, cfg["points"])
        server = ModbusServer(plant, cfg["protocols"]["modbus"], cfg["points"], cap, port=0)
        tables = {function: table for table, function in ModbusPoller.TABLE_FUNCTIONS}
        self.assertEqual(sorted(set(read[0] for read in poller.reads)), [0x01, 0x02, 0x03, 0x04])
        polled = set()
        for function, address, quantity in poller.reads:
            polled |= {(tables[function], a) for a in range(address, address + quantity)}
            response = server.process(1, bytes([function]) + struct.pack(">HH", address, quantity),
                                      "127.0.0.1", 47902)
            self.assertEqual(response[0], function, "exception response for %s" % tables[function])
        # every address of the map, and nothing else, so no read is answered
        # with an exception
        self.assertEqual(polled, {(p["modbus"]["table"], p["modbus"]["address"]) for p in cfg["points"]
                                  if p.get("modbus")})
        # one read for each run of consecutive addresses: since beta.2 UPS-101's
        # card adds IR 18 and 19 (UPS-101.IB, .CHST) and IR 24 (.SOH) where the
        # design allocates them, and the honest station IR 21 and 22
        # (UPS-101.TRSN, AS-100.XT) and DI 20 and 21 (CB-101.FTC, .TRP), so a
        # cycle is seven reads, not four (three more events in each 30 s
        # cycle of the quiet start)
        self.assertEqual(poller.reads, ((0x04, 0, 15),     # IR 0 to 14, to ups_test_result
                                        (0x04, 18, 2),     # IR 18 and 19, ups_battery_current, ups_charge_stage
                                        (0x04, 21, 2),     # IR 21 and 22, ups_test_refusal, alarm_delay_left
                                        (0x04, 24, 1),     # IR 24, ups_battery_health
                                        (0x02, 0, 22),     # DI 21, mains_breaker_tripped
                                        (0x01, 0, 10),     # coil 9, ups_charge_mode
                                        (0x03, 0, 7)))     # HR 6, ups_low_cutoff


class WiringTests(unittest.TestCase):
    def test_build_wires_every_component_from_the_shipped_config(self):
        os.environ["FACILITY_CONFIG_DIR"] = os.path.dirname(REPO_CONFIG)
        os.environ["FACILITY_LOG_DIR"] = os.path.join(os.path.dirname(__file__), ".tmp-logs")
        try:
            c = build()
            # build() binds the bridge's and the simulated BMS's BACnet sockets
            self.addCleanup(c["bacnet_bridge"].client.close)
            self.addCleanup(c["bacnet_poller"].client.close)
            for name in ("modbus", "bacnet_bridge", "mqtt_bridge", "bacnet_sniffer", "mqtt_sniffer",
                         "modbus_poller", "bacnet_poller", "service_visit", "mains_outage", "camera", "observer"):
                self.assertIn(name, c)
            # Only bacserv on this host may answer the bridge or the poller
            for name in ("bacnet_bridge", "bacnet_poller"):
                self.assertEqual(c[name].client.sock.getsockname()[0], "127.0.0.1", name)
            self.assertEqual(c["emitter"].site_id, "MARS-OLY-01")
            self.assertEqual((c["emitter"].vendor, c["emitter"].product), ("GoCortex", "Facility"))
        finally:
            del os.environ["FACILITY_CONFIG_DIR"]
            del os.environ["FACILITY_LOG_DIR"]
            import shutil
            shutil.rmtree(os.path.join(os.path.dirname(__file__), ".tmp-logs"), ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
