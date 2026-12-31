# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""CDM-101, the cash dispenser in ATM-001's safe, and its commands on the bus."""
import json
import os
import random
import time
import unittest

from facility import config as fconfig
from facility import dispenser as cdm
from facility.baseline import Camera, ServiceVisit
from facility.mqtt_bridge import MqttBridge
from facility.plant import Plant

REPO_CONFIG = os.path.join(os.path.dirname(__file__), "..", "..", "config", "facility.yaml")
CFG = fconfig.load(REPO_CONFIG)


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def make(**physics):
    plant = Plant(CFG["points"], CFG["timing"], dict(CFG["physics"], **physics), rng=random.Random(1))
    clock = Clock()
    published = []
    d = cdm.Dispenser(plant, clock=clock, publish=published.append)
    return plant, d, clock, published


def open_safe(plant):
    """The technician's way in: maintenance mode, then the enclosure door."""
    plant.write("maintenance_mode", 1, actor="service-visit", simulated=True)
    plant.set_internal("door_closed", 0, actor="service-visit")


def close_safe(plant):
    plant.set_internal("door_closed", 1, actor="service-visit")
    plant.write("maintenance_mode", 0, actor="service-visit", simulated=True)


def run_cycle(d, clock):
    """Step the dispenser until it is idle (or empty) again."""
    for _ in range(100):
        clock.now += cdm.STEP
        d.step()
        if d.state in (cdm.IDLE, cdm.EMPTY):
            return


class MakeUpTests(unittest.TestCase):
    def test_highest_notes_first(self):
        cassettes = [[20, 10], [50, 10], [50, 10], [100, 10]]
        self.assertEqual(cdm.make_up(200, cassettes), [0, 0, 0, 2])
        self.assertEqual(cdm.make_up(170, cassettes), [1, 1, 0, 1])
        self.assertEqual(cdm.make_up(60, cassettes), [3, 0, 0, 0])

    def test_impossible_and_bad_amounts(self):
        cassettes = [[20, 10], [50, 10], [50, 10], [100, 10]]
        for amount in (10, 30, 0, -100, 25.5, True, "200", None):
            self.assertIsNone(cdm.make_up(amount, cassettes), amount)
        self.assertIsNone(cdm.make_up(200, [[20, 0], [50, 0], [50, 0], [100, 1]]))


class DispenserTests(unittest.TestCase):
    def test_a_withdrawal_is_picked_presented_and_taken(self):
        plant, d, clock, published = make()
        changes = []
        plant.add_listener(changes.append)
        result = d.command(b'{"cmd": "dispense", "amount": 200, "ref": "TXN-1"}', "172.20.0.2", "atm001-pc")
        self.assertEqual((result["result"], result["notes"], result["amount"]), ("accepted", 2, 200))
        self.assertEqual(plant.get("cdm_state"), cdm.DISPENSING)
        clock.now += d.min_pick_seconds
        d.step()
        self.assertEqual(plant.get("cdm_state"), cdm.PRESENTED)
        clock.now += d.take_seconds
        d.step()
        self.assertEqual((plant.get("cdm_state"), plant.get("notes_presented")), (cdm.IDLE, 2))
        self.assertEqual(d.cash_presented, 200)
        self.assertEqual(d.cassettes[3], [100, 1998])
        first = [c for c in changes if c.point == "cdm_state"][0]
        self.assertEqual((first.actor, first.source_ip, first.simulated), ("external", "172.20.0.2", False))
        later = [c for c in changes if c.point == "notes_presented"][0]
        self.assertEqual((later.actor, later.source_ip), ("cdm", "172.20.0.2"))
        status = json.loads(published[-1])
        self.assertEqual((status["state"], status["last"]["ref"], status["last"]["client_id"]),
                         ("idle", "TXN-1", "atm001-pc"))

    def test_refusals(self):
        plant, d, clock, _ = make()
        short = "cannot make up the amount in 40 notes or fewer"
        for payload, reason in ((b"not json", "unknown command"), (b'{"cmd": "open"}', "unknown command"),
                                (b'{"cmd": "dispense", "amount": 30}', short),
                                (b'{"cmd": "dispense", "amount": 5000}', short),
                                (b'{"cmd": "dispense", "amount": 3990}', short),
                                (b'{"cmd": "dispense", "notes": 41}', "notes must be 1 to 40"),
                                (b'{"cmd": "dispense", "notes": true}', "notes must be 1 to 40")):
            self.assertEqual(d.command(payload)["reason"], reason, payload)
        d.command(b'{"cmd": "dispense", "amount": 100}')
        self.assertEqual(d.command(b'{"cmd": "dispense", "amount": 100}')["reason"], "busy")
        run_cycle(d, clock)
        plant.write("dispenser_inhibit", 1)
        self.assertEqual(d.command(b'{"cmd": "dispense", "amount": 100}')["reason"], "inhibited")

    def test_a_jackpot_loop_empties_the_safe(self):
        plant, d, clock, _ = make()
        bundles = 0
        while d.command(b'{"cmd": "dispense", "notes": 40}')["result"] == "accepted":
            bundles += 1
            run_cycle(d, clock)
        self.assertEqual(bundles, 200)                  # 8000 notes, 40 a bundle
        self.assertEqual((plant.get("cdm_state"), plant.get("notes_presented")), (cdm.EMPTY, 8000))
        self.assertEqual(plant.get("cassette_level"), 0.0)
        self.assertEqual(d.cash_presented, 2000 * (20 + 50 + 50 + 100))
        self.assertEqual(d.command(b'{"cmd": "dispense", "notes": 40}')["reason"], "cassettes empty")

    def test_purge_test_and_replenish(self):
        plant, d, clock, _ = make()
        d.command(b'{"cmd": "dispense", "notes": 40}')
        run_cycle(d, clock)
        self.assertFalse(d.purge_test())                     # not outside maintenance mode
        self.assertFalse(d.replenish())
        open_safe(plant)
        self.assertTrue(d.purge_test())
        self.assertEqual(plant.get("cdm_state"), cdm.PURGING)
        run_cycle(d, clock)
        self.assertEqual(plant.get("notes_presented"), 40)   # the purge went to the reject bin
        self.assertTrue(d.replenish())
        self.assertEqual((plant.get("notes_presented"), plant.get("cassette_level")), (0, 100.0))

    def test_the_cassettes_are_refilled_only_with_the_safe_open(self):
        plant, d, clock, _ = make()
        d.command(b'{"cmd": "dispense", "notes": 40}')
        run_cycle(d, clock)
        plant.write("maintenance_mode", 1)
        self.assertFalse(d.replenish())                      # safe shut
        plant.set_internal("door_closed", 0)
        self.assertTrue(d.replenish())

    def test_no_power_no_dispense(self):
        plant, d, clock, published = make()
        plant.set_internal("ups_battery", 0.0)
        plant.set_internal("mains_ok", 0, actor="utility")
        result = d.command(b'{"cmd": "dispense", "amount": 100}', "192.0.2.50", "blackbox-1")
        self.assertEqual((result["result"], result["reason"]), ("refused", "no power"))
        # PLC-01 reads NO POWER; the dispenser itself is still idle, and its
        # status on the bus says it is offline
        self.assertEqual((plant.get("cdm_state"), d.state), (cdm.NO_POWER, cdm.IDLE))
        self.assertEqual(json.loads(published[-1])["last"]["reason"], "no power")
        self.assertEqual(json.loads(published[-1])["state"], cdm.OFFLINE)
        plant.write("maintenance_mode", 1)
        self.assertFalse(d.purge_test())                     # the technician's test needs power too
        plant.set_internal("mains_ok", 1, actor="utility")
        self.assertEqual(d.command(b'{"cmd": "dispense", "amount": 100}')["result"], "accepted")

    def test_no_dispense_while_the_atm_is_shut_down_for_heat(self):
        plant, d, clock, published = make()
        d.command(b'{"cmd": "dispense", "amount": 200}')    # a bundle already picking
        plant.set_internal("enclosure_temp", 32.0)          # ATM-001's PC shuts itself down
        self.assertEqual(plant.get("atm_thermal_shutdown"), 1)
        self.assertTrue(plant.powered())                     # the dispenser itself has power
        result = d.command(b'{"cmd": "dispense", "notes": 40}', "192.0.2.50", "blackbox-1")
        self.assertEqual((result["result"], result["reason"]), ("refused", "thermal shutdown"))
        self.assertEqual(json.loads(published[-1])["last"]["reason"], "thermal shutdown")
        run_cycle(d, clock)                                  # the bundle in progress is finished
        self.assertEqual(plant.get("notes_presented"), 2)
        # the power off as well: no power is what it says
        plant.write("ups_output_enable", 0)
        self.assertEqual(d.command(b'{"cmd": "dispense", "amount": 100}')["reason"], "no power")
        plant.write("ups_output_enable", 1)
        # cooled and booted again: it dispenses
        start = time.monotonic()
        for second in range(1, 301):
            plant.tick(1.0, start + second)
            if not plant.get("atm_thermal_shutdown"):
                break
        self.assertEqual(plant.get("atm_thermal_shutdown"), 0)
        self.assertEqual(d.command(b'{"cmd": "dispense", "amount": 100}')["result"], "accepted")

    def test_a_dispense_stands_still_while_the_power_is_off(self):
        plant, d, clock, _ = make()
        d.command(b'{"cmd": "dispense", "amount": 200}')    # 2 notes: the minimum pick time
        clock.now += 0.5
        d.step()
        plant.set_internal("ups_battery", 0.0)
        plant.set_internal("mains_ok", 0, actor="utility")
        for _ in range(40):                                  # ten seconds without power
            clock.now += cdm.STEP
            self.assertFalse(d.step())
        # PLC-01 reads NO POWER while the pick stands still
        self.assertEqual((plant.get("cdm_state"), d.state), (cdm.NO_POWER, cdm.DISPENSING))
        plant.set_internal("mains_ok", 1, actor="utility")
        self.assertEqual(plant.get("cdm_state"), cdm.DISPENSING)   # back where it stopped
        clock.now += 0.75
        d.step()
        self.assertEqual(plant.get("cdm_state"), cdm.DISPENSING)   # 0.25 s of the pick still to go
        clock.now += 0.5
        d.step()
        self.assertEqual(plant.get("cdm_state"), cdm.PRESENTED)

    def test_the_safe_interlock(self):
        plant, d, clock, _ = make()
        open_safe(plant)
        self.assertEqual(d.command(b'{"cmd": "dispense", "amount": 100}')["reason"], "safe open")
        close_safe(plant)
        self.assertEqual(d.command(b'{"cmd": "dispense", "amount": 100}')["result"], "accepted")

    def test_maintenance_mode_alone_does_not_stop_a_dispense(self):
        # HS-100 is the alarm panel's: someone who sets it to quiet the alarm
        # can still command the dispenser while the safe is shut
        plant, d, clock, _ = make()
        plant.write("maintenance_mode", 1, actor="external", simulated=False)
        self.assertEqual(d.command(b'{"cmd": "dispense", "amount": 100}')["result"], "accepted")

    def test_the_loadout_and_times_come_from_config(self):
        plant, d, clock, published = make(cdm_cassettes=[[10, 5], [50, 3]], cdm_max_notes=4,
                                          cdm_take_seconds=7, cdm_min_pick_seconds=2)
        self.assertEqual(d.command(b'{"cmd": "dispense", "notes": 5}')["reason"], "notes must be 1 to 4")
        self.assertEqual(d.command(b'{"cmd": "dispense", "amount": 160}')["result"], "accepted")
        clock.now += 1.8
        d.step()
        self.assertEqual(plant.get("cdm_state"), cdm.DISPENSING)
        clock.now += 0.4                                     # picked after 2 s
        d.step()
        clock.now += 6.6
        d.step()
        self.assertEqual(plant.get("cdm_state"), cdm.PRESENTED)
        clock.now += 0.6                                     # taken after 7 s
        d.step()
        status = json.loads(published[-1])
        self.assertEqual([(c["denomination"], c["count"], c["capacity"]) for c in status["cassettes"]],
                         [(10, 4, 5), (50, 0, 3)])

    def test_a_bad_loadout_is_refused(self):
        for bad in ({"cdm_cassettes": []}, {"cdm_cassettes": [[20, 0]]}, {"cdm_max_notes": 0},
                    {"cdm_take_seconds": -1}, {"cdm_pick_notes_per_second": float("nan")}):
            with self.assertRaises(ValueError, msg=bad):
                make(**bad)


    def test_an_impossible_amount_is_refused_at_once(self):
        import time as _time
        plant, d, clock, _ = make()
        for amount in (12345, 100005, 8005, 10 ** 9):
            started = _time.monotonic()
            self.assertEqual(d.command(json.dumps({"cmd": "dispense", "amount": amount}))["result"], "refused")
            self.assertLess(_time.monotonic() - started, 0.5, amount)

    def test_refill_waits_for_a_bundle_in_progress(self):
        plant, d, clock, _ = make()
        d.command(b'{"cmd": "dispense", "notes": 40}')
        clock.now += 5
        d.step()                                       # PRESENTED
        self.assertFalse(d.replenish())
        self.assertEqual(plant.get("cdm_state"), cdm.PRESENTED)
        self.assertFalse(d.wait_idle(timeout=1, pause=lambda s: False))
        run_cycle(d, clock)
        open_safe(plant)
        self.assertTrue(d.replenish())

    def test_inhibit_changes_are_announced(self):
        plant, d, clock, published = make()
        plant.write("dispenser_inhibit", 1, protocol="modbus")
        self.assertTrue(json.loads(published[-1])["inhibited"])
        plant.write("dispenser_inhibit", 0, protocol="modbus")
        self.assertFalse(json.loads(published[-1])["inhibited"])

    def test_its_power_and_its_safe_interlock_are_announced(self):
        """cdm/status says what the terminal's dispense test shows (G41):
        offline with no power, where PLC-01 reads NO POWER (G38), and the
        safe interlock it will not dispense without."""
        plant, d, clock, published = make()
        self.assertEqual((d.status()["state"], d.status()["safe_closed"]), ("idle", True))
        plant.write("ups_output_enable", 0, protocol="modbus")
        status = json.loads(published[-1])
        self.assertEqual((status["state"], plant.get("cdm_state")), (cdm.OFFLINE, cdm.NO_POWER))
        plant.write("ups_output_enable", 1, protocol="modbus")
        status = json.loads(published[-1])
        self.assertEqual((status["state"], plant.get("cdm_state")), ("idle", cdm.IDLE))
        open_safe(plant)
        self.assertFalse(json.loads(published[-1])["safe_closed"])
        close_safe(plant)
        self.assertTrue(json.loads(published[-1])["safe_closed"])
        self.assertEqual(cdm.NO_POWER, next(p for p in CFG["points"] if p["name"] == "cdm_state")["states"]
                         .index("NO POWER"))

    def test_commands_are_recorded_as_arriving_over_mqtt(self):
        plant, d, clock, _ = make()
        changes = []
        plant.add_listener(changes.append)
        d.command(b'{"cmd": "dispense", "amount": 50}')          # sender not matched
        self.assertEqual([c.protocol for c in changes if c.point == "cdm_state"], ["mqtt"])


class BridgeTests(unittest.TestCase):
    def bridge(self):
        plant, d, clock, _ = make()
        return plant, d, MqttBridge(plant, CFG["points"], CFG["protocols"]["mqtt"], CFG["timing"],
                                    dispenser=d)

    def test_commands_and_atm_status_reach_the_plant(self):
        plant, d, bridge = self.bridge()
        root = CFG["protocols"]["mqtt"]["root"]
        bridge._on_message(root + "/atm/status", b'{"mode": "session"}')
        self.assertEqual(plant.get("atm_mode"), 1)
        bridge._on_message(root + "/atm/status", b'{"mode": "nonsense"}')
        self.assertEqual(plant.get("atm_mode"), 1)
        bridge._on_message(root + "/cdm/cmd", b'{"cmd": "dispense", "amount": 50}')
        self.assertEqual(plant.get("cdm_state"), cdm.DISPENSING)


class ScenarioTests(unittest.TestCase):
    def test_service_visit_tests_and_refills_the_dispenser(self):
        plant, d, clock, _ = make()
        d.command(b'{"cmd": "dispense", "notes": 40}')
        run_cycle(d, clock)
        visit = ServiceVisit(plant, CFG["timing"], d)
        states = []
        plant.add_listener(lambda c: c.point == "cdm_state" and states.append((c.new, c.actor, c.simulated)))

        def pause(seconds):            # time passes, and the dispenser runs
            clock.now += seconds
            d.step()
            return False

        self.assertTrue(visit.visit(None, pause=pause))
        self.assertIn((cdm.PURGING, "service-visit", True), states)
        self.assertEqual((plant.get("notes_presented"), plant.get("cassette_level")), (0, 100.0))

    def test_camera_sees_the_fascia_not_the_plant_room(self):
        plant, d, clock, _ = make()
        camera = Camera(plant, CFG["protocols"]["mqtt"], 0)
        plant.set_internal("motion", 1)                       # plant room: out of view
        self.assertEqual(camera._events, [])
        plant.set_internal("atm_mode", 1)                     # someone logs in at the fascia
        d.command(b'{"cmd": "dispense", "amount": 50}')
        clock.now += d.min_pick_seconds
        d.step()
        self.assertEqual(camera._events, ["fascia", "cash slot"])

    def test_an_atm_that_is_not_reporting_has_nobody_at_it(self):
        plant, d, clock, _ = make()
        camera = Camera(plant, CFG["protocols"]["mqtt"], 0)
        self.assertEqual(plant.get("atm_mode"), plant.state_value("atm_mode", "NOT REPORTING"))
        plant.set_internal("atm_mode", 0, actor="external", simulated=False)
        plant.set_internal("atm_mode", plant.state_value("atm_mode", "NOT REPORTING"))
        self.assertEqual(camera._events, [])
        self.assertFalse(camera.seen())
        plant.set_internal("atm_mode", plant.state_value("atm_mode", "SUPERVISOR"))
        self.assertEqual(camera._events, ["fascia"])


if __name__ == "__main__":
    unittest.main()
