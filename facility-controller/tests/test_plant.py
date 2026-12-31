# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
import copy
import os
import random
import unittest

from facility import config as fconfig
from facility.plant import (ALARM_ENTRY_DELAY, ALARM_EXIT_DELAY, ALARM_INTRUSION, ALARM_NORMAL,
                            Plant, PlantError, check_physics, saturation_pressure)

REPO_CONFIG = os.path.join(os.path.dirname(__file__), "..", "..", "config",
                           "facility.yaml")
CFG = fconfig.load(REPO_CONFIG)
QUIET = {"temperature_noise": 0, "humidity_noise": 0, "power_noise_w": 0,
         "mains_voltage_noise": 0}
# A battery that delivers its whole capacity at any temperature and does not
# age: for the cases about the drain law itself, as the battery warms while
# it discharges.
FLAT = {"battery_capacity_table": [[25.0, 1.0]], "battery_ageing_lab_percent_per_hour": 0}


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def make_plant(timing=None, **physics):
    """A plant on the shipped config, with physics overrides (QUIET for none
    of the noise)."""
    clock = FakeClock()
    plant = Plant(CFG["points"], dict(CFG["timing"], **(timing or {})),
                  dict(CFG["physics"], **physics), rng=random.Random(1), clock=clock)
    changes = []
    plant.add_listener(changes.append)
    return plant, clock, changes


def run(plant, clock, seconds):
    for _ in range(int(seconds)):
        clock.advance(1)
        plant.tick(1.0, clock.now)


def point(name):
    return next(p for p in CFG["points"] if p["name"] == name)


def of(changes, name):
    return [c for c in changes if c.point == name]


class ConfigTests(unittest.TestCase):
    def test_shipped_config_is_valid(self):
        cfg = fconfig.load(REPO_CONFIG)
        self.assertEqual(cfg["site"]["id"], "MARS-OLY-01")
        self.assertGreaterEqual(len(cfg["points"]), 20)
        check_physics(cfg["physics"])

    def test_duplicate_modbus_address_rejected(self):
        cfg = fconfig.load(REPO_CONFIG)
        bad = copy.deepcopy(cfg)
        bad["points"][1]["modbus"]["address"] = bad["points"][0]["modbus"]["address"]
        with self.assertRaises(fconfig.ConfigError):
            fconfig.validate(bad)

    def test_writable_point_in_read_only_table_rejected(self):
        cfg = fconfig.load(REPO_CONFIG)
        bad = copy.deepcopy(cfg)
        point = next(p for p in bad["points"] if p["name"] == "alarm_armed")
        point["modbus"]["table"] = "discrete_input"
        with self.assertRaises(fconfig.ConfigError):
            fconfig.validate(bad)

    def test_bacnet_instance_out_of_range_rejected(self):
        cfg = fconfig.load(REPO_CONFIG)
        bad = copy.deepcopy(cfg)
        point = next(p for p in bad["points"] if p["name"] == "temp_setpoint")
        point["bacnet"]["instance"] = 99
        with self.assertRaises(fconfig.ConfigError):
            fconfig.validate(bad)

    def test_settings_the_controller_needs_at_start_up_are_checked(self):
        cfg = fconfig.load(REPO_CONFIG)

        def edits():
            yield "site.asset missing", lambda c: c["site"].pop("asset")
            yield "site.id blank", lambda c: c["site"].update(id=" ")
            yield "mqtt root missing", lambda c: c["protocols"]["mqtt"].pop("root")
            yield "unit_id too big", lambda c: c["protocols"]["modbus"].update(unit_id=256)
            yield "unit_id not a number", lambda c: c["protocols"]["modbus"].update(unit_id="1")
            yield "device_instance too big", \
                lambda c: c["protocols"]["bacnet"].update(device_instance=4194303)
            yield "timing not a mapping", lambda c: c.update(timing=None)
            yield "protocol not a mapping", lambda c: c["protocols"].update(bacnet=[])
            yield "point not a mapping", lambda c: c["points"].append("siren")

        for name, edit in edits():
            bad = copy.deepcopy(cfg)
            edit(bad)
            with self.subTest(name), self.assertRaises(fconfig.ConfigError):
                fconfig.validate(bad)

    def test_a_config_without_physics_still_builds(self):
        from facility import main
        cfg = fconfig.load(REPO_CONFIG)
        del cfg["physics"]
        fconfig.validate(cfg)
        os.environ["FACILITY_LOG_DIR"] = os.path.join(os.path.dirname(__file__), ".tmp-physics")
        try:
            c = main.build(cfg)
            self.addCleanup(c["bacnet_bridge"].client.close)
            self.addCleanup(c["bacnet_poller"].client.close)
            self.assertEqual(c["plant"].physics["thermal_time_constant"],
                             main.Plant(cfg["points"], cfg["timing"], {}).physics["thermal_time_constant"])
        finally:
            del os.environ["FACILITY_LOG_DIR"]
            import shutil
            shutil.rmtree(os.path.join(os.path.dirname(__file__), ".tmp-physics"),
                          ignore_errors=True)

    def test_non_positive_env_overrides_are_rejected(self):
        for bad in ("0", "-5", "nan", "inf", "-inf"):
            os.environ["FACILITY_BMS_POLL_SECONDS"] = bad
            try:
                with self.assertRaises(fconfig.ConfigError, msg=bad):
                    fconfig.load(REPO_CONFIG)
            finally:
                del os.environ["FACILITY_BMS_POLL_SECONDS"]
        os.environ["FACILITY_SERVICE_VISIT_MINUTES"] = "0"
        try:
            with self.assertRaises(fconfig.ConfigError):
                fconfig.load(REPO_CONFIG)
        finally:
            del os.environ["FACILITY_SERVICE_VISIT_MINUTES"]

    def test_non_positive_yaml_timing_is_rejected(self):
        for key, bad in (("bms_poll_seconds", 0), ("tick_seconds", -1), ("telemetry_seconds", "soon"),
                         ("mqtt_publish_seconds", True), ("bacnet_sync_seconds", float("inf"))):
            cfg = copy.deepcopy(fconfig.load(REPO_CONFIG))
            cfg["timing"][key] = bad
            with self.assertRaises(fconfig.ConfigError, msg=key):
                fconfig.validate(cfg)

    def test_plant_timings_are_checked_when_loading(self):
        for key, bad in (("siren_resound_limit", "3"), ("siren_resound_limit", -1),
                         ("siren_resound_limit", 2.5), ("siren_resound_limit", True),
                         ("thermal_cause_seconds", -1), ("thermal_cause_seconds", 0),
                         ("camera_status_seconds", 0), ("camera_status_seconds", "30"),
                         ("camera_linger_seconds", -1), ("camera_boot_seconds", float("nan")),
                         ("mains_outage_seconds", -5)):
            cfg = copy.deepcopy(CFG)
            cfg["timing"][key] = bad
            with self.assertRaises(fconfig.ConfigError, msg="%s %r" % (key, bad)):
                fconfig.validate(cfg)
        # 0 means never resound, no linger, an instant boot
        for key in ("siren_resound_limit", "camera_linger_seconds", "camera_boot_seconds"):
            cfg = copy.deepcopy(CFG)
            cfg["timing"][key] = 0
            fconfig.validate(cfg)

    def test_physics_and_dispenser_values_are_checked_when_loading(self):
        for key, bad in (("ups_capacity_wh", 0), ("fan_gain", -1), ("plant_room_rh", "wet"),
                         ("cdm_max_notes", 0), ("cdm_cassettes", []), ("cdm_take_seconds", -1)):
            cfg = copy.deepcopy(CFG)
            cfg["physics"][key] = bad
            with self.assertRaises(fconfig.ConfigError, msg=key):
                fconfig.validate(cfg)
        cfg = copy.deepcopy(CFG)
        cfg["physics"] = ["not", "a", "mapping"]
        with self.assertRaises(fconfig.ConfigError):
            fconfig.validate(cfg)

    def test_unknown_alarm_zone_type_is_a_config_error(self):
        cfg = copy.deepcopy(CFG)
        next(p for p in cfg["points"] if p["name"] == "motion")["alarm_zone"] = "perimeter"
        with self.assertRaises(fconfig.ConfigError):
            fconfig.validate(cfg)

    def test_points_the_plant_uses_by_name_are_required(self):
        for name in ("load_powered", "alarm_exit_delay"):
            cfg = copy.deepcopy(CFG)
            cfg["points"] = [p for p in cfg["points"] if p["name"] != name]
            with self.assertRaises(fconfig.ConfigError, msg=name):
                fconfig.validate(cfg)

    def test_env_override(self):
        os.environ["FACILITY_BMS_POLL_SECONDS"] = "7"
        try:
            self.assertEqual(fconfig.load(REPO_CONFIG)["timing"]["bms_poll_seconds"], 7.0)
        finally:
            del os.environ["FACILITY_BMS_POLL_SECONDS"]

    def test_unusable_physics_is_refused(self):
        for key, bad in (("ups_capacity_wh", 0), ("nominal_heat_w", -1), ("thermal_time_constant", "slow"),
                         ("natural_airflow", float("nan")), ("fan_rated_w", -5), ("door_open_airflow", True),
                         ("plant_room_temp", None)):
            with self.assertRaises(ValueError, msg=key):
                check_physics(dict(CFG["physics"], **{key: bad}))
            with self.assertRaises(ValueError, msg=key):
                Plant(CFG["points"], CFG["timing"], dict(CFG["physics"], **{key: bad}))

    def test_unknown_alarm_zone_type_is_refused(self):
        points = copy.deepcopy(CFG["points"])
        next(p for p in points if p["name"] == "tamper")["alarm_zone"] = "sometimes"
        with self.assertRaises(ValueError):
            Plant(points, CFG["timing"], CFG["physics"])

    def test_the_power_and_thermal_values_are_checked(self):
        bad = (("atm_restart_temp", 31.5), ("atm_restart_temp", 40), ("atm_shutdown_temp", 20.0),
               ("atm_pc_w", -1), ("atm_pc_w", 368), ("base_load_w", 200), ("atm_shutdown_temp", None),
               # the enclosure cools towards the plant room: the PC must be able to boot again
               ("plant_room_temp", 28.0), ("plant_room_temp", 35), ("atm_restart_temp", 18.0),
               # the draught: a floor above 0 (the enclosure always breathes), below its ceiling
               ("natural_airflow_min", 0), ("natural_airflow_min", 0.4), ("natural_rise_ref", 0),
               # UPS-101's losses
               ("ups_line_efficiency", 0), ("ups_line_efficiency", 1.2), ("ups_inverter_efficiency", "high"),
               ("ups_charger_efficiency", -0.5), ("ups_standby_w", -1),
               # the capacity table: [degC, share] pairs, rising, shares above 0
               ("battery_capacity_table", []), ("battery_capacity_table", [[25, 1.0], [0, 0.85]]),
               ("battery_capacity_table", [[0, 0]]), ("battery_capacity_table", [[0, 0.85, 1]]),
               ("battery_capacity_table", "flat"), ("battery_ageing_lab_percent_per_hour", -1),
               ("battery_cells", 0), ("battery_float_v_per_cell", -2.27))
        for key, value in bad:
            cfg = copy.deepcopy(CFG)
            cfg["physics"][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(fconfig.ConfigError):
                fconfig.validate(cfg)
            with self.subTest(key=key, value=value, where="plant"), self.assertRaises(ValueError):
                check_physics(dict(CFG["physics"], **{key: value}))
        # the edges that are allowed: a lossless inverter, a flat table, no
        # ageing, all the base load the PC's
        for key, value in (("ups_inverter_efficiency", 1), ("battery_capacity_table", [[25, 1.0]]),
                           ("battery_ageing_lab_percent_per_hour", 0), ("ups_standby_w", 0), ("atm_pc_w", 0),
                           ("atm_pc_w", 367)):
            cfg = copy.deepcopy(CFG)
            cfg["physics"][key] = value
            fconfig.validate(cfg)
        # a value left out is checked against the default of the other
        trimmed = copy.deepcopy(CFG)
        for key in ("atm_shutdown_temp", "atm_pc_w"):
            del trimmed["physics"][key]
        fconfig.validate(trimmed)
        trimmed["physics"]["atm_restart_temp"] = 35.0
        with self.assertRaises(fconfig.ConfigError):
            fconfig.validate(trimmed)

    def test_the_new_timing_and_station_settings_are_checked(self):
        for edit in (lambda c: c["timing"].update(atm_boot_seconds=-1),
                     lambda c: c["timing"].update(atm_boot_seconds="45"),
                     lambda c: c["hmi"]["alarms"].update(ups_cutoff_warning_percent=101),
                     lambda c: c["hmi"]["alarms"].update(ups_cutoff_warning_percent=-1),
                     lambda c: c["hmi"].update(self_clearing_alarms="mains_fail"),
                     lambda c: c["hmi"].update(self_clearing_alarms=["mains_fail", 3]),
                     lambda c: c["hmi"].update(self_clearing_alarms=[""])):
            cfg = copy.deepcopy(CFG)
            edit(cfg)
            with self.assertRaises(fconfig.ConfigError):
                fconfig.validate(cfg)
        for edit in (lambda c: c["timing"].update(atm_boot_seconds=0),
                     lambda c: c["hmi"]["alarms"].update(ups_cutoff_warning_percent=0),
                     lambda c: c["hmi"]["alarms"].update(ups_cutoff_warning_percent=100),
                     lambda c: c["hmi"].update(self_clearing_alarms=[])):
            cfg = copy.deepcopy(CFG)
            edit(cfg)
            fconfig.validate(cfg)

    def test_the_shipped_station_settings_and_their_defaults(self):
        self.assertEqual(CFG["hmi"]["self_clearing_alarms"], ["mains_fail", "ups_battery", "maintenance"])
        self.assertEqual(CFG["hmi"]["alarms"]["ups_cutoff_warning_percent"], 30)
        cfg = copy.deepcopy(CFG)
        del cfg["hmi"]["self_clearing_alarms"]
        del cfg["hmi"]["alarms"]["ups_cutoff_warning_percent"]
        fconfig.apply_defaults(cfg)
        self.assertEqual(cfg["hmi"]["self_clearing_alarms"], CFG["hmi"]["self_clearing_alarms"])
        self.assertEqual(cfg["hmi"]["alarms"]["ups_cutoff_warning_percent"], 30)

    def test_the_new_points_are_required(self):
        for name in ("mains_breaker", "ups_test", "ups_output_enable", "ups_test_seconds",
                     "ups_low_cutoff", "ups_runtime", "atm_thermal_shutdown"):
            cfg = copy.deepcopy(CFG)
            cfg["points"] = [p for p in cfg["points"] if p["name"] != name]
            with self.assertRaises(fconfig.ConfigError, msg=name):
                fconfig.validate(cfg)

    def test_the_contract_of_the_new_points(self):
        """Names, addresses, tags and defaults as config/facility.yaml has them."""
        expected = {
            "mains_breaker": ("CB-101", "command", ("coil", 6), "power/mains_breaker", 1),
            "ups_test": ("UPS-101.TEST", "command", ("coil", 7), "power/ups_test", 0),
            "ups_output_enable": ("UPS-101.ENA", "command", ("coil", 8), "power/ups_output_enable", 1),
            "ups_test_seconds": ("UPS-101.TDUR", "setpoint", ("holding_register", 5),
                                 "power/ups_test_seconds", 10),
            "ups_low_cutoff": ("UPS-101.LBCO", "setpoint", ("holding_register", 6), "power/ups_low_cutoff", 10),
            "ups_runtime": ("UPS-101.RT", "sensor", ("input_register", 11), "power/ups_runtime", 50),
            "atm_thermal_shutdown": ("ATM-001.TSD", "state", ("discrete_input", 8), "atm/thermal_shutdown", 0),
        }
        for name, (tag, kind, (table, address), topic, default) in expected.items():
            p = point(name)
            self.assertEqual((p["tag"], p["kind"], p["modbus"]["table"], p["modbus"]["address"],
                              p["mqtt"]["topic"], p["default"]), (tag, kind, table, address, topic, default), name)
            self.assertNotIn("bacnet", p, name)          # no BACnet objects for the new points
        self.assertEqual((point("ups_test_seconds")["minimum"], point("ups_test_seconds")["maximum"]), (5, 3600))
        self.assertEqual((point("ups_low_cutoff")["minimum"], point("ups_low_cutoff")["maximum"]), (0, 99))
        self.assertEqual(point("mains_breaker")["states"], ["OPEN", "CLOSED"])
        self.assertEqual(CFG["timing"]["atm_boot_seconds"], 45)
        self.assertEqual((CFG["timing"]["service_visit_first_minutes"], CFG["timing"]["service_visit_minutes"]),
                         (120, 240))

    def test_the_contract_of_the_charger_and_health_points(self):
        """UPS-101.IB, .CHST and .SOH where the design allocates
        them: input registers 18, 19 and 24 (IB at 0.01 A, signed), MQTT,
        no BACnet object."""
        expected = {
            "ups_battery_current": ("UPS-101.IB", "sensor", ("input_register", 18), 100,
                                    "power/ups_battery_current", 0.02),
            "ups_charge_stage": ("UPS-101.CHST", "state", ("input_register", 19), 1, "power/ups_charge_stage", 3),
            "ups_battery_health": ("UPS-101.SOH", "sensor", ("input_register", 24), 1,
                                   "power/ups_battery_health", 100.0),
        }
        for name, (tag, kind, (table, address), scale, topic, default) in expected.items():
            p = point(name)
            self.assertEqual((p["tag"], p["kind"], p["modbus"]["table"], p["modbus"]["address"],
                              p["modbus"].get("scale", 1), p["mqtt"]["topic"], p["default"]),
                             (tag, kind, table, address, scale, topic, default), name)
            self.assertNotIn("bacnet", p, name)
        self.assertIs(point("ups_battery_current")["modbus"]["signed"], True)
        self.assertEqual(point("ups_charge_stage")["states"],
                         ["OFF", "BULK", "ABSORPTION", "FLOAT", "BOOST", "DISCHARGING", "CURRENT LIMIT"])

    def test_a_signed_register_is_checked(self):
        for name, signed in (("ups_battery_current", "yes"), ("mains_breaker", True)):
            cfg = copy.deepcopy(CFG)
            next(p for p in cfg["points"] if p["name"] == name)["modbus"]["signed"] = signed
            with self.assertRaises(fconfig.ConfigError, msg=name):
                fconfig.validate(cfg)


class SteadyStateTests(unittest.TestCase):
    """The points' defaults in facility.yaml are the model's steady state, so
    the first report after a start is not a jump."""

    def test_derived_points_start_at_their_configured_defaults(self):
        plant, _, changes = make_plant(**QUIET)
        for name, places in (("fan_speed", 0), ("power_draw", 1), ("humidity", 1),
                             ("mains_voltage", 1), ("load_powered", 0), ("ups_on_battery", 0),
                             ("ups_runtime", 0), ("mains_ok", 0), ("atm_thermal_shutdown", 0),
                             ("ups_battery_temp", 1), ("ups_battery_current", 2), ("ups_charge_stage", 0),
                             ("ups_battery_health", 1)):
            self.assertAlmostEqual(plant.get(name), point(name)["default"], places=places, msg=name)
        self.assertEqual(changes, [])

    def test_the_rest_holds_with_the_ups_losses_and_the_draught(self):
        """The shipped rest is a balance: 380 W of equipment and 22.8 W of
        UPS-101's losses carried away by the fan at 60% and a draught of
        about 0.068 at the 4 degC rise, the battery's float heat at rest
        being part of base_load_w. TIC-101's feedforward gives 60%."""
        plant, clock, changes = make_plant(**QUIET)
        run(plant, clock, 1800)
        self.assertAlmostEqual(plant._te, 22.0, delta=0.005)
        self.assertEqual(plant.get("fan_speed"), 60)
        self.assertAlmostEqual(plant._natural_airflow(4.0), 0.0680, delta=0.0002)
        terms = plant.ledger["heat"]
        self.assertAlmostEqual(terms["electronics"], 379.96 - plant._rest_heat, delta=0.01)
        self.assertAlmostEqual(plant._rest_heat, 1.243, delta=0.002)
        self.assertAlmostEqual(terms["ups"], 22.85, delta=0.02)          # 10 + 3.1% of 410 + the charger's loss
        self.assertAlmostEqual(terms["battery"], plant._rest_heat, delta=0.005)
        self.assertAlmostEqual(sum(terms.values()), plant.ledger["exhaust"], delta=0.05)
        self.assertEqual(changes, [])

    def test_the_defaults_hold_when_the_plant_runs(self):
        plant, clock, changes = make_plant()
        temps, fans, power, rh = [], [], [], []
        for _ in range(600):
            run(plant, clock, 1)
            temps.append(plant.get("enclosure_temp"))
            fans.append(plant.get("fan_speed"))
            power.append(plant.get("power_draw"))
            rh.append(plant.get("humidity"))
        mean = lambda xs: sum(xs) / len(xs)
        self.assertAlmostEqual(mean(temps), point("enclosure_temp")["default"], delta=0.1)
        self.assertAlmostEqual(mean(fans), point("fan_speed")["default"], delta=1)
        self.assertAlmostEqual(mean(power), point("power_draw")["default"], delta=1.5)
        self.assertAlmostEqual(mean(rh), point("humidity")["default"], delta=0.3)
        self.assertEqual(changes, [])

    def test_the_atm_is_not_reporting_until_its_pc_says_otherwise(self):
        plant, _, _ = make_plant()
        self.assertEqual(plant.get("atm_mode"), plant.state_value("atm_mode", "NOT REPORTING"))
        plant.set_internal("atm_mode", 0, actor="external", protocol="mqtt", simulated=False)
        self.assertEqual(plant.get("atm_mode"), 0)


class FanTests(unittest.TestCase):
    def test_override_is_manual_and_zero_is_automatic(self):
        plant, clock, _ = make_plant()
        run(plant, clock, 1)
        automatic = plant.get("fan_speed")
        plant.write("fan_override", 80, protocol="modbus")
        run(plant, clock, 1)
        self.assertEqual(plant.get("fan_speed"), 80)
        plant.write("fan_override", 10, protocol="modbus")      # below what TIC-101 would choose
        run(plant, clock, 1)
        self.assertEqual(plant.get("fan_speed"), 10)
        plant.write("fan_override", 0, protocol="modbus")       # back to automatic
        run(plant, clock, 1)
        self.assertAlmostEqual(plant.get("fan_speed"), automatic, delta=5)


class WriteTests(unittest.TestCase):
    def test_command_write_reports_change(self):
        plant, _, changes = make_plant()
        change = plant.write("maintenance_mode", 1, actor="external",
                             protocol="modbus", source_ip="10.0.0.9")
        self.assertEqual((change.old, change.new), (0, 1))
        self.assertEqual(changes[0].source_ip, "10.0.0.9")
        self.assertIsNone(plant.write("maintenance_mode", 1))  # no change

    def test_read_only_and_unknown_points_refused(self):
        plant, _, _ = make_plant()
        with self.assertRaises(PlantError):
            plant.write("door_closed", 0)
        with self.assertRaises(PlantError):
            plant.write("load_powered", 0)
        with self.assertRaises(PlantError):
            plant.write("nope", 1)

    def test_setpoint_clamped(self):
        plant, _, _ = make_plant()
        plant.write("temp_setpoint", 99)
        self.assertEqual(plant.get("temp_setpoint"), 35.0)
        plant.write("temp_setpoint", -5)
        self.assertEqual(plant.get("temp_setpoint"), 10.0)

    def test_strike_release_is_momentary(self):
        plant, clock, changes = make_plant()
        plant.write("strike_release", 1, protocol="modbus")
        self.assertEqual(plant.get("strike_release"), 1)
        run(plant, clock, 9)
        self.assertEqual(plant.get("strike_release"), 1)
        run(plant, clock, 2)
        self.assertEqual(plant.get("strike_release"), 0)
        self.assertEqual(changes[-1].actor, "plant")

    def test_siren_test_times_out(self):
        plant, clock, _ = make_plant()
        plant.write("siren", 1, protocol="modbus")
        run(plant, clock, 6)
        self.assertEqual(plant.get("siren"), 0)


class AlarmTests(unittest.TestCase):
    """The panel's zones: ZS-102 is the entry route, ZS-101 and MD-101 follow
    it, XS-101 is a 24-hour zone."""

    def test_entry_route_delays_then_latches_and_sirens(self):
        plant, clock, changes = make_plant()
        plant.set_internal("service_door_closed", 0)
        self.assertEqual(plant.get("alarm_state"), ALARM_ENTRY_DELAY)
        run(plant, clock, 29)
        self.assertEqual(plant.get("alarm_state"), ALARM_ENTRY_DELAY)
        run(plant, clock, 2)
        self.assertEqual(plant.get("alarm_state"), ALARM_INTRUSION)
        self.assertEqual(plant.get("siren"), 1)
        plant.set_internal("service_door_closed", 1)  # latched: closing does not clear
        self.assertEqual(plant.get("alarm_state"), ALARM_INTRUSION)
        plant.write("alarm_armed", 0, protocol="modbus")  # disarm clears
        self.assertEqual(plant.get("alarm_state"), ALARM_NORMAL)
        self.assertEqual(plant.get("siren"), 0)
        self.assertTrue(any(c.point == "alarm_state" and c.new == ALARM_INTRUSION
                            for c in changes))

    def test_closing_the_door_does_not_cancel_the_entry_delay(self):
        plant, clock, _ = make_plant()
        plant.set_internal("service_door_closed", 0)
        run(plant, clock, 10)
        plant.set_internal("service_door_closed", 1)
        self.assertEqual(plant.get("alarm_state"), ALARM_ENTRY_DELAY)
        run(plant, clock, 25)
        self.assertEqual((plant.get("alarm_state"), plant.get("siren")), (ALARM_INTRUSION, 1))

    def test_disarming_during_the_entry_delay_clears_it(self):
        plant, clock, _ = make_plant()
        plant.set_internal("service_door_closed", 0)
        run(plant, clock, 10)
        plant.write("alarm_armed", 0)
        run(plant, clock, 60)
        self.assertEqual((plant.get("alarm_state"), plant.get("siren")), (ALARM_NORMAL, 0))

    def test_interior_zones_follow_the_entry_route(self):
        plant, clock, _ = make_plant()
        plant.set_internal("service_door_closed", 0)       # entry delay starts
        plant.set_internal("motion", 1)                     # the person walking in: waits for it
        plant.set_internal("door_closed", 0)
        self.assertEqual(plant.get("alarm_state"), ALARM_ENTRY_DELAY)
        for name in ("motion", "door_closed"):              # with no entry delay running: instant
            other, oclock, _ = make_plant()
            other.set_internal(name, 1 if name == "motion" else 0)
            self.assertEqual((other.get("alarm_state"), other.get("siren")), (ALARM_INTRUSION, 1), name)

    def test_tamper_is_a_24_hour_zone(self):
        armed, _, _ = make_plant()
        armed.set_internal("tamper", 1)                     # armed: instant, no entry delay
        self.assertEqual((armed.get("alarm_state"), armed.get("siren")), (ALARM_INTRUSION, 1))
        disarmed, clock, _ = make_plant()
        disarmed.write("alarm_armed", 0)
        disarmed.set_internal("tamper", 1)                  # disarmed: still instant
        self.assertEqual((disarmed.get("alarm_state"), disarmed.get("siren")), (ALARM_INTRUSION, 1))
        disarmed.write("alarm_armed", 0)                    # a disarm command clears it
        self.assertEqual((disarmed.get("alarm_state"), disarmed.get("siren")), (ALARM_NORMAL, 0))
        run(disarmed, clock, 5)                             # still lifted: no new alarm until it is restored
        self.assertEqual(disarmed.get("alarm_state"), ALARM_NORMAL)
        disarmed.set_internal("tamper", 0)
        disarmed.set_internal("tamper", 1)
        self.assertEqual(disarmed.get("alarm_state"), ALARM_INTRUSION)

    def test_intrusion_takes_over_a_siren_that_is_already_sounding(self):
        plant, clock, changes = make_plant()
        duration = int(plant.get("siren_duration"))
        self.assertGreater(duration, CFG["timing"]["siren_test_seconds"])
        plant.write("siren", 1, protocol="modbus")          # a siren test: a few seconds
        run(plant, clock, 1)
        plant.set_internal("tamper", 1)                     # 24-hour zone: instant intrusion
        self.assertEqual((plant.get("alarm_state"), plant.get("siren")), (ALARM_INTRUSION, 1))
        run(plant, clock, duration - 1)                     # long past the test's end
        self.assertEqual(plant.get("siren"), 1)
        run(plant, clock, 2)
        self.assertEqual(plant.get("siren"), 0)
        self.assertEqual([c.new for c in of(changes, "siren")], [1, 0])

    def test_maintenance_mode_suppresses_every_zone(self):
        plant, clock, changes = make_plant()
        plant.write("maintenance_mode", 1)
        for name, value in (("service_door_closed", 0), ("motion", 1), ("door_closed", 0), ("tamper", 1)):
            plant.set_internal(name, value)
        run(plant, clock, 60)
        self.assertEqual((plant.get("alarm_state"), plant.get("siren")), (ALARM_NORMAL, 0))
        self.assertEqual(of(changes, "alarm_state"), [])

    def test_leaving_maintenance_with_zones_open_alarms(self):
        plant, clock, _ = make_plant()
        plant.write("maintenance_mode", 1)
        plant.set_internal("service_door_closed", 0)
        plant.write("maintenance_mode", 0)
        self.assertEqual(plant.get("alarm_state"), ALARM_ENTRY_DELAY)
        plant.write("maintenance_mode", 1)
        plant.set_internal("tamper", 1)
        plant.write("maintenance_mode", 0)
        self.assertEqual(plant.get("alarm_state"), ALARM_INTRUSION)
        plant.write("maintenance_mode", 1)                  # entering maintenance clears the latch
        self.assertEqual((plant.get("alarm_state"), plant.get("siren")), (ALARM_NORMAL, 0))

    def test_arming_runs_the_exit_delay(self):
        plant, clock, _ = make_plant()
        plant.write("alarm_armed", 0)
        plant.set_internal("service_door_closed", 0)        # left open while arming
        plant.write("alarm_armed", 1)
        run(plant, clock, point("alarm_exit_delay")["default"] - 1)
        self.assertEqual(plant.get("alarm_state"), ALARM_EXIT_DELAY)   # arming: the panel says so
        run(plant, clock, 2)                                # still open when the exit delay ends
        self.assertEqual(plant.get("alarm_state"), ALARM_ENTRY_DELAY)
        closed, cclock, _ = make_plant()
        closed.write("alarm_armed", 0)
        closed.set_internal("service_door_closed", 0)
        closed.write("alarm_armed", 1)
        run(closed, cclock, 10)
        closed.set_internal("service_door_closed", 1)       # out and shut within the exit delay
        run(closed, cclock, 60)
        self.assertEqual(closed.get("alarm_state"), ALARM_NORMAL)
        quick, qclock, _ = make_plant()                     # an exit delay of 0: watched at once
        quick.write("alarm_exit_delay", 0)
        quick.write("alarm_armed", 0)
        quick.set_internal("service_door_closed", 0)
        quick.write("alarm_armed", 1)
        self.assertEqual(quick.get("alarm_state"), ALARM_ENTRY_DELAY)

    def test_a_tamper_is_instant_during_the_exit_delay(self):
        plant, _, _ = make_plant()
        plant.write("alarm_armed", 0)
        plant.write("alarm_armed", 1)
        plant.set_internal("tamper", 1)
        self.assertEqual(plant.get("alarm_state"), ALARM_INTRUSION)

    def test_siren_stops_after_duration_but_alarm_stays_latched(self):
        plant, clock, _ = make_plant()
        plant.write("alarm_entry_delay", 0)
        plant.write("siren_duration", 10)
        plant.set_internal("tamper", 1)
        self.assertEqual(plant.get("siren"), 1)
        run(plant, clock, 11)
        self.assertEqual(plant.get("siren"), 0)
        self.assertEqual(plant.get("alarm_state"), ALARM_INTRUSION)

    def test_a_latched_alarm_sounds_again_when_another_zone_opens(self):
        plant, clock, changes = make_plant(timing={"siren_resound_limit": 2})
        plant.write("siren_duration", 10)
        plant.set_internal("tamper", 1)
        run(plant, clock, 11)
        self.assertEqual(plant.get("siren"), 0)
        plant.set_internal("service_door_closed", 0)        # a new zone opens: sounds again
        self.assertEqual(plant.get("siren"), 1)
        run(plant, clock, 11)
        self.assertEqual(plant.get("siren"), 0)
        plant.set_internal("motion", 1)
        self.assertEqual(plant.get("siren"), 1)
        run(plant, clock, 11)
        plant.set_internal("door_closed", 0)                # past the limit: stays quiet
        self.assertEqual(plant.get("siren"), 0)
        self.assertEqual([c.new for c in of(changes, "siren")], [1, 0, 1, 0, 1, 0])


class CauseTests(unittest.TestCase):
    """What the plant derives carries the source and simulated flag of the
    change that caused it."""

    def test_an_alarm_caused_from_outside_is_not_simulated(self):
        plant, clock, changes = make_plant()
        plant.write("maintenance_mode", 1, actor="service-visit", simulated=True)
        plant.set_internal("service_door_closed", 0, actor="service-visit")
        plant.write("maintenance_mode", 0, actor="external", protocol="mqtt",
                    source_ip="192.0.2.7", simulated=False)
        run(plant, clock, 31)
        derived = of(changes, "alarm_state") + of(changes, "siren")
        self.assertEqual([(c.point, c.new) for c in derived],
                         [("alarm_state", ALARM_ENTRY_DELAY), ("alarm_state", ALARM_INTRUSION), ("siren", 1)])
        for change in derived:
            self.assertEqual((change.actor, change.source_ip, change.simulated),
                             ("plant-alarm", "192.0.2.7", False))

    def test_an_outside_change_is_preferred_to_the_baseline_that_completed_it(self):
        plant, clock, changes = make_plant()
        plant.write("alarm_armed", 0, actor="external", source_ip="198.51.100.4", simulated=False)
        plant.write("alarm_armed", 1, actor="external", source_ip="198.51.100.4", simulated=False)
        run(plant, clock, 31)
        plant.set_internal("service_door_closed", 0, actor="service-visit")   # the visit, later
        change = of(changes, "alarm_state")[-1]
        self.assertEqual((change.new, change.source_ip, change.simulated),
                         (ALARM_ENTRY_DELAY, "198.51.100.4", False))

    def test_with_no_outside_change_the_alarm_stays_simulated(self):
        plant, _, changes = make_plant()
        plant.set_internal("tamper", 1, actor="service-visit")
        self.assertEqual([(c.source_ip, c.simulated) for c in of(changes, "alarm_state")], [(None, True)])

    def test_a_disarm_is_attributed_to_whoever_disarmed(self):
        plant, _, changes = make_plant()
        plant.set_internal("tamper", 1)
        plant.write("alarm_armed", 0, actor="hmi", protocol="modbus", source_ip="127.0.0.1")
        cleared = of(changes, "alarm_state")[-1]
        self.assertEqual((cleared.new, cleared.source_ip, cleared.simulated), (ALARM_NORMAL, "127.0.0.1", False))

    def test_an_over_temperature_follows_the_write_that_caused_it(self):
        plant, clock, changes = make_plant()
        plant.write("fan_override", 2, actor="external", protocol="modbus",
                    source_ip="203.0.113.9", simulated=False)
        run(plant, clock, 250)                  # TAH-101, before ATM-001 shuts down
        self.assertEqual(plant.get("atm_thermal_shutdown"), 0)
        raised = of(changes, "temp_alarm")[0]
        self.assertEqual((raised.new, raised.actor, raised.source_ip, raised.simulated),
                         (1, "plant", "203.0.113.9", False))
        plant.write("fan_override", 0, actor="hmi", protocol="modbus", source_ip="127.0.0.1")
        run(plant, clock, 900)
        cleared = of(changes, "temp_alarm")[-1]
        self.assertEqual((cleared.new, cleared.source_ip, cleared.simulated), (0, "127.0.0.1", False))

    def test_an_old_write_is_not_blamed(self):
        plant, clock, changes = make_plant()
        plant.write("temp_setpoint", 23, actor="external", source_ip="203.0.113.9")
        plant.write("temp_setpoint", 22, actor="external", source_ip="203.0.113.9")   # put back
        run(plant, clock, CFG["timing"]["thermal_cause_seconds"] + 5)
        plant.set_internal("enclosure_temp", 31.0)
        run(plant, clock, 1)
        raised = of(changes, "temp_alarm")[0]
        self.assertEqual((raised.source_ip, raised.simulated), (None, True))

    def test_a_write_still_in_force_is_blamed_however_old(self):
        """A setpoint left high (or a fan left starved) is still the cause
        once thermal_cause_seconds have passed; a later write within the
        window comes first."""
        plant, clock, changes = make_plant()
        plant.write("temp_setpoint", 26, actor="external", source_ip="203.0.113.9")
        run(plant, clock, CFG["timing"]["thermal_cause_seconds"] + 5)
        plant.set_internal("enclosure_temp", 31.0)
        run(plant, clock, 1)
        raised = of(changes, "temp_alarm")[0]
        self.assertEqual((raised.actor, raised.source_ip, raised.simulated), ("plant", "203.0.113.9", False))
        plant.write("fan_override", 100, actor="hmi", protocol="modbus", source_ip="127.0.0.1")
        run(plant, clock, 300)
        cleared = of(changes, "temp_alarm")[-1]
        self.assertEqual((cleared.new, cleared.source_ip, cleared.simulated), (0, "127.0.0.1", False))

    def test_timeouts_follow_what_started_them(self):
        plant, clock, changes = make_plant()
        plant.write("strike_release", 1, actor="external", protocol="mqtt", source_ip="192.0.2.8")
        plant.write("siren", 1, actor="external", protocol="mqtt", source_ip="192.0.2.8")
        run(plant, clock, 11)
        for name in ("strike_release", "siren"):
            off = of(changes, name)[-1]
            self.assertEqual((off.new, off.actor, off.source_ip, off.simulated), (0, "plant", "192.0.2.8", False))

    def test_the_ups_changes_over_with_the_utility(self):
        plant, _, changes = make_plant()
        plant.set_internal("mains_ok", 0, actor="utility")       # EA-101 from inside: the grid
        self.assertEqual(plant.grid, 0)
        change = of(changes, "ups_on_battery")[0]
        self.assertEqual((change.new, change.actor, change.simulated), (1, "plant", True))
        mains = of(changes, "mains_ok")[0]
        self.assertEqual((mains.new, mains.actor, mains.source_ip, mains.simulated), (0, "utility", None, True))


class PowerTests(unittest.TestCase):
    def test_the_draw_follows_the_fan_by_the_affinity_law(self):
        phys = CFG["physics"]
        for speed in (2, 30, 60, 100):
            plant, clock, _ = make_plant(**QUIET)
            plant.write("fan_override", speed)
            run(plant, clock, 1)
            expected = phys["base_load_w"] + phys["fan_rated_w"] * (speed / 100.0) ** 3 + phys["camera_w"]
            self.assertAlmostEqual(plant.get("power_draw"), expected, delta=0.06, msg=speed)
        self.assertAlmostEqual(phys["base_load_w"] + phys["fan_rated_w"] + phys["camera_w"], 457.0)

    def test_the_pick_motor_draws_and_recording_does_not(self):
        plant, clock, _ = make_plant(**QUIET)
        plant.write("fan_override", 60)
        run(plant, clock, 1)
        idle = plant.get("power_draw")
        plant.write("camera_record", 0)
        run(plant, clock, 1)
        self.assertEqual(plant.get("power_draw"), idle)
        for state, extra in ((1, CFG["physics"]["pick_motor_w"]), (2, 0), (3, CFG["physics"]["pick_motor_w"]),
                             (0, 0)):
            plant.set_internal("cdm_state", state)
            run(plant, clock, 1)
            self.assertAlmostEqual(plant.get("power_draw"), idle + extra, delta=0.06, msg=state)

    def test_the_battery_drains_with_the_draw(self):
        drops = {}
        for speed in (2, 100):
            # a flat capacity table and no ageing, so the battery warming as it
            # discharges does not count
            plant, clock, _ = make_plant(**dict(QUIET, **FLAT))
            plant.write("fan_override", speed)
            plant.set_internal("mains_ok", 0, actor="utility")
            run(plant, clock, 100)
            drops[speed] = 100.0 - plant.get("ups_battery")
            draw = plant.get("power_draw")
            self.assertAlmostEqual(drops[speed], draw * 100 / 36.0 / CFG["physics"]["ups_capacity_wh"], delta=0.01)
        self.assertGreater(drops[100], drops[2] * 1.1)

    def test_ups_drains_on_mains_loss_and_recharges_with_the_charger(self):
        plant, clock, _ = make_plant()
        plant.set_internal("mains_ok", 0)
        self.assertEqual(plant.get("ups_on_battery"), 1)       # at once, as a UPS changes over
        run(plant, clock, 100)
        self.assertLess(plant.get("ups_battery"), 98.0)
        self.assertEqual(plant.get("mains_voltage"), 0.0)
        low = plant.get("ups_battery")
        plant.set_internal("mains_ok", 1)
        self.assertEqual(plant.get("ups_on_battery"), 0)
        run(plant, clock, 100)
        rate = CFG["physics"]["ups_charge_w"] / 36.0 / CFG["physics"]["ups_capacity_wh"]
        self.assertAlmostEqual(plant.get("ups_battery") - low, 100 * rate, delta=0.01)
        self.assertGreater(plant.get("mains_voltage"), 200)
        run(plant, clock, 3600)
        self.assertEqual(plant.get("ups_battery"), 100.0)

    def test_the_cut_off_unpowers_the_load(self):
        plant, clock, changes = make_plant()
        cutoff = point("ups_low_cutoff")["default"]
        self.assertEqual(plant.get("ups_low_cutoff"), 10)
        plant.set_internal("atm_mode", 1, actor="external", simulated=False)
        plant.set_internal("ups_battery", cutoff + 0.5)
        plant.set_internal("mains_ok", 0, actor="utility")
        self.assertEqual(plant.get("load_powered"), 1)
        run(plant, clock, 60)                    # 0.5% at 0.03% a second: about 17 s
        self.assertAlmostEqual(plant.get("ups_battery"), cutoff, delta=0.05)
        self.assertEqual((plant.get("load_powered"), plant.get("ups_on_battery")), (0, 0))
        self.assertEqual((plant.get("fan_speed"), plant.get("power_draw")), (0, 0.0))
        # no charge left above the cut-off: no runtime, though there is no load
        self.assertEqual(plant.get("ups_runtime"), 0)
        self.assertFalse(plant.powered())
        self.assertEqual(plant.get("atm_mode"), plant.state_value("atm_mode", "NOT REPORTING"))
        lost = of(changes, "load_powered")[0]
        self.assertEqual((lost.new, lost.actor, lost.simulated), (0, "plant", True))
        # a PC with no power reports nothing
        self.assertIsNone(plant.set_internal("atm_mode", 1, actor="external", simulated=False))
        # no power, no heat: the enclosure cools to the plant room, no alarm;
        # the battery is not drained any further. Since beta.2 the natural
        # draught falls away with the rise, so the last half degree takes
        # longer (about 18.4 degC after 1800 s, 18.2 after 2400)
        run(plant, clock, 2400)
        self.assertLess(plant.get("enclosure_temp"), CFG["physics"]["plant_room_temp"] + 0.5)
        self.assertEqual(plant.get("temp_alarm"), 0)
        self.assertAlmostEqual(plant.get("ups_battery"), cutoff, delta=0.05)
        plant.set_internal("mains_ok", 1, actor="utility")
        self.assertEqual((plant.get("load_powered"), plant.get("ups_on_battery")), (1, 0))
        run(plant, clock, 2)
        self.assertGreater(plant.get("fan_speed"), 0)
        self.assertGreater(plant.get("power_draw"), 300)
        self.assertGreater(plant.get("ups_battery"), cutoff)

    def test_a_cut_off_of_0_is_a_flat_battery(self):
        plant, clock, _ = make_plant()
        plant.write("ups_low_cutoff", 0)
        plant.set_internal("ups_battery", 0.3)
        plant.set_internal("mains_ok", 0, actor="utility")
        run(plant, clock, 30)
        self.assertEqual((plant.get("ups_battery"), plant.get("load_powered")), (0.0, 0))

    def test_heat_follows_the_powered_equipment(self):
        plant, clock, _ = make_plant(**QUIET)
        plant.write("fan_override", 60)
        run(plant, clock, 600)
        before = plant.get("enclosure_temp")
        plant.set_internal("cdm_state", 1)                  # the pick motor's 85 W heats it a little
        run(plant, clock, 600)
        # 85 W and UPS-101's line loss on them (2.6 W) against an airflow that
        # grows with the rise (0.6 + 0.068 at 4 degC): about 0.82 degC (0.89
        # before beta.2, with a constant draught and no UPS losses)
        self.assertAlmostEqual(plant.get("enclosure_temp") - before, 0.823, delta=0.03)


class PhysicsTests(unittest.TestCase):
    def test_temperature_follows_setpoint_and_raises_alarm(self):
        plant, clock, changes = make_plant()
        plant.write("temp_setpoint", 35)
        run(plant, clock, 300)                   # TAH-101 at about 4.3 minutes, ATM-001.TSD at 7
        self.assertGreater(plant.get("enclosure_temp"), 30.0)
        self.assertEqual(plant.get("temp_alarm"), 1)
        plant.write("temp_setpoint", 20)
        run(plant, clock, 900)
        self.assertEqual(plant.get("temp_alarm"), 0)

    def test_tic_101_holds_the_setpoint_with_the_fan(self):
        plant, clock, _ = make_plant()
        run(plant, clock, 900)
        self.assertAlmostEqual(plant.get("enclosure_temp"), 22.0, delta=0.5)
        at_22 = plant.get("fan_speed")
        self.assertTrue(40 <= at_22 <= 80, at_22)
        plant.write("temp_setpoint", 28)              # a warmer setpoint needs less air
        run(plant, clock, 900)
        self.assertAlmostEqual(plant.get("enclosure_temp"), 28.0, delta=0.6)
        self.assertLess(plant.get("fan_speed"), at_22)

    def test_a_warm_enclosure_speeds_the_fan_up(self):
        plant, clock, _ = make_plant()
        run(plant, clock, 1)
        steady = plant.get("fan_speed")
        plant.set_internal("enclosure_temp", 27.0)     # above the setpoint
        run(plant, clock, 1)
        self.assertGreater(plant.get("fan_speed"), steady)

    def test_forcing_the_fan_low_overheats_the_enclosure(self):
        a, ca, _ = make_plant()
        b, cb, _ = make_plant()
        b.write("fan_override", 2)                     # manual, nearly stopped
        run(a, ca, 270)
        run(b, cb, 270)                                # within a few minutes
        self.assertEqual(b.get("fan_speed"), 2)
        self.assertGreater(b.get("enclosure_temp"), 30.0)
        self.assertEqual((a.get("temp_alarm"), b.get("temp_alarm")), (0, 1))

    def test_more_air_moves_the_temperature_faster(self):
        slow, cs, _ = make_plant(**QUIET)
        fast, cf, _ = make_plant(**QUIET)
        slow.write("fan_override", 5)
        fast.write("fan_override", 100)
        for plant, clock in ((slow, cs), (fast, cf)):
            plant.set_internal("enclosure_temp", 30.0)
            run(plant, clock, 30)
        def progress(plant, start=30.0):
            target = plant._settles_at(plant._values, plant._loads(plant._values, True))
            return (start - plant.get("enclosure_temp")) / (start - target)
        self.assertGreater(progress(fast), progress(slow) * 3)

    def test_humidity_follows_the_temperature(self):
        plant, clock, _ = make_plant(**QUIET)
        phys = CFG["physics"]
        for setpoint in (28, 22):
            plant.write("temp_setpoint", setpoint)
            run(plant, clock, 900)
            temp = plant.get("enclosure_temp")
            expected = (phys["plant_room_rh"] * saturation_pressure(phys["plant_room_temp"])
                        / saturation_pressure(temp))
            self.assertAlmostEqual(plant.get("humidity"), expected, delta=0.01)
        self.assertAlmostEqual(plant.get("humidity"), 45.0, delta=0.2)
        plant.write("temp_setpoint", 30)
        run(plant, clock, 900)
        self.assertLess(plant.get("humidity"), 35.0)       # warmer air, the same moisture

    def test_an_open_enclosure_door_lets_the_plant_room_in(self):
        plant, clock, _ = make_plant(**QUIET)
        plant.write("maintenance_mode", 1)
        run(plant, clock, 300)
        closed_t, closed_rh = plant.get("enclosure_temp"), plant.get("humidity")
        plant.set_internal("door_closed", 0)
        run(plant, clock, 120)
        self.assertLess(plant.get("enclosure_temp"), closed_t - 1.0)
        self.assertGreater(plant.get("humidity"), closed_rh + 3.0)
        plant.set_internal("door_closed", 1)
        run(plant, clock, 600)
        self.assertAlmostEqual(plant.get("enclosure_temp"), closed_t, delta=0.1)

    def test_sensor_drift_is_silent(self):
        plant, clock, changes = make_plant()
        run(plant, clock, 30)
        self.assertEqual(changes, [])


def run_until(plant, clock, done, limit):
    """Tick a second at a time until done(); the seconds it took, or None."""
    for second in range(1, int(limit) + 1):
        clock.advance(1)
        plant.tick(1.0, clock.now)
        if done():
            return second
    return None


NOT_REPORTING = point("atm_mode")["states"].index("NOT REPORTING")
PC_OFF, BOOTING, PC_UP = (point("atm_pc_state")["states"].index(s) for s in ("OFF", "BOOTING", "UP"))
TRES = {s: i for i, s in enumerate(point("ups_test_result")["states"])}


class GridAndBreakerTests(unittest.TestCase):
    """EA-101 is present with the Mars grid up and CB-101 closed."""

    def test_the_mains_needs_the_grid_up_and_the_breaker_closed(self):
        plant, clock, changes = make_plant(**QUIET)
        plant.write("mains_breaker", 0, actor="external", protocol="modbus", source_ip="203.0.113.5")
        self.assertEqual((plant.grid, plant.get("mains_ok"), plant.get("ups_on_battery"),
                          plant.get("load_powered")), (1, 0, 1, 1))
        # ET-101 measures behind the breaker, with EA-101: 0 V at once, not a tick later
        self.assertEqual(plant.get("mains_voltage"), 0.0)
        run(plant, clock, 1)
        self.assertEqual(plant.get("mains_voltage"), 0.0)
        mains = of(changes, "mains_ok")[-1]
        self.assertEqual((mains.new, mains.actor, mains.source_ip, mains.simulated),
                         (0, "external", "203.0.113.5", False))
        battery = of(changes, "ups_on_battery")[-1]
        self.assertEqual((battery.new, battery.actor, battery.source_ip, battery.simulated),
                         (1, "plant", "203.0.113.5", False))
        # the grid fails and returns behind the open breaker: nothing changes
        before = len(changes)
        self.assertIsNone(plant.set_grid(0))
        self.assertIsNone(plant.set_grid(1))
        self.assertEqual(changes[before:], [])
        # closing the breaker brings the mains back
        plant.write("mains_breaker", 1, actor="hmi", protocol="modbus", source_ip="127.0.0.1")
        self.assertEqual((plant.get("mains_ok"), plant.get("ups_on_battery")), (1, 0))
        back = of(changes, "mains_ok")[-1]
        self.assertEqual((back.new, back.actor, back.source_ip, back.simulated), (1, "hmi", "127.0.0.1", False))
        self.assertEqual(plant.get("mains_voltage"), CFG["physics"]["mains_voltage"])

    def test_an_outage_and_an_open_breaker_are_independent(self):
        plant, _, changes = make_plant()
        change = plant.set_grid(0)                                   # the utility's outage
        self.assertEqual((change.point, change.new, change.actor, change.simulated),
                         ("mains_ok", 0, "utility", True))
        plant.write("mains_breaker", 0)                              # opened during the outage
        plant.set_grid(1)                                            # the grid returns: still out
        self.assertEqual(plant.get("mains_ok"), 0)
        self.assertEqual([c.new for c in of(changes, "mains_ok")], [0])
        plant.write("mains_breaker", 1)
        self.assertEqual(plant.get("mains_ok"), 1)
        self.assertEqual(plant.get("load_powered"), 1)
        self.assertEqual(of(changes, "load_powered"), [])            # carried on battery throughout


class UpsOutputTests(unittest.TestCase):
    def test_switching_the_output_off_drops_the_load_whatever_the_mains_does(self):
        plant, clock, changes = make_plant(**QUIET)
        plant.set_internal("atm_mode", 0, actor="external", protocol="mqtt", source_ip="192.0.2.20",
                           simulated=False)
        plant.write("ups_output_enable", 0, actor="external", protocol="mqtt", source_ip="198.51.100.7")
        self.assertEqual((plant.get("load_powered"), plant.get("ups_on_battery"), plant.get("mains_ok")),
                         (0, 0, 1))
        self.assertFalse(plant.powered())
        self.assertEqual((plant.get("fan_speed"), plant.get("power_draw")), (0, 0.0))
        self.assertEqual(plant.get("ups_runtime"), point("ups_runtime")["display"][1])
        self.assertEqual(plant.get("atm_mode"), NOT_REPORTING)
        for name in ("load_powered", "atm_mode"):
            change = of(changes, name)[-1]
            self.assertEqual((change.actor, change.source_ip, change.simulated),
                             ("plant", "198.51.100.7", False), name)
        # the charger still charges from the mains
        plant.set_internal("ups_battery", 50.0)
        run(plant, clock, 10)
        self.assertGreater(plant.get("ups_battery"), 50.0)
        # off on battery too, and nothing drains
        plant.set_grid(0)
        level = plant.get("ups_battery")
        run(plant, clock, 10)
        self.assertEqual((plant.get("load_powered"), plant.get("ups_on_battery"), plant.get("ups_battery")),
                         (0, 0, level))
        # on again: the load runs from the battery and ATM-001's PC boots;
        # it has not reported, so the mode stays NOT REPORTING (nothing it
        # said before the cut comes back)
        plant.write("ups_output_enable", 1, actor="external", protocol="mqtt", source_ip="198.51.100.7")
        self.assertEqual((plant.get("load_powered"), plant.get("ups_on_battery")), (1, 1))
        self.assertEqual((plant.get("atm_mode"), plant.get("atm_pc_state")), (NOT_REPORTING, BOOTING))
        self.assertEqual([c.new for c in of(changes, "atm_mode")], [0, NOT_REPORTING])
        # the load is back at once, not a tick later: the fan, the draw, the runtime
        self.assertGreater(plant.get("fan_speed"), 0)
        self.assertGreater(plant.get("power_draw"), 300)
        self.assertLess(plant.get("ups_runtime"), point("ups_runtime")["display"][1])

    def test_the_cut_off_holds_the_output_off_until_the_mains_returns(self):
        plant, clock, _ = make_plant(**QUIET)
        plant.set_internal("ups_battery", 11.0)
        plant.set_grid(0)
        seconds = run_until(plant, clock, lambda: not plant.get("load_powered"), 120)
        self.assertAlmostEqual(seconds, 1.0 / (410 / 36.0 / 380), delta=2)       # 1% at 410 W: about 33 s
        level = plant.get("ups_battery")
        plant.write("ups_low_cutoff", 0, actor="external", source_ip="203.0.113.8")   # lowered: still off
        run(plant, clock, 30)
        self.assertEqual((plant.get("load_powered"), plant.get("ups_battery")), (0, level))
        plant.write("ups_output_enable", 0)
        plant.write("ups_output_enable", 1)
        self.assertEqual(plant.get("load_powered"), 0)
        plant.set_grid(1)                                            # the mains returns: the UPS restarts
        self.assertEqual((plant.get("load_powered"), plant.get("ups_on_battery")), (1, 0))

    def test_a_cut_off_raised_to_99_drops_the_load_in_about_half_a_minute(self):
        plant, clock, changes = make_plant(**QUIET)
        plant.write("ups_low_cutoff", 99, actor="external", protocol="modbus", source_ip="203.0.113.66")
        self.assertEqual(plant.get("load_powered"), 1)               # on the mains, nothing happens yet
        plant.set_grid(0)                                            # the next utility outage
        seconds = run_until(plant, clock, lambda: not plant.get("load_powered"), 120)
        self.assertTrue(25 <= seconds <= 36, seconds)
        lost = of(changes, "load_powered")[-1]
        # the outage is the utility's, but the raised cut-off dropped the load
        self.assertEqual((lost.actor, lost.source_ip, lost.simulated), ("plant", "203.0.113.66", False))

    def test_a_battery_already_at_a_raised_cut_off_drops_the_load_as_the_grid_fails(self):
        """The utility's outage finds the battery at or below a cut-off an
        outside client raised: the load drop is that client's."""
        for battery in (96.84, 60.0, 99.0):
            plant, clock, changes = make_plant(**QUIET)
            plant.set_internal("ups_battery", battery)
            plant.write("ups_low_cutoff", 99, actor="external", protocol="modbus", source_ip="203.0.113.66")
            plant.set_grid(0)
            self.assertEqual(plant.get("load_powered"), 0, battery)
            lost = of(changes, "load_powered")[-1]
            self.assertEqual((lost.actor, lost.source_ip, lost.simulated), ("plant", "203.0.113.66", False), battery)
            mode = of(changes, "atm_mode")
            self.assertEqual(mode, [], battery)                       # never reported: nothing to silence
            mains = of(changes, "mains_ok")[-1]
            self.assertEqual((mains.actor, mains.simulated), ("utility", True), battery)

    def test_a_battery_run_down_by_a_self_test_blames_the_test_for_the_drop(self):
        """Two long self-tests take the battery to the cut-off without
        dropping the load; the utility's next outage then drops it, and that
        is the self-test's doing until the battery is full again."""
        plant, clock, changes = make_plant(**QUIET)
        plant.write("ups_test_seconds", 3600)
        plant.set_internal("ups_battery", 12.0)
        plant.write("ups_test", 1, actor="external", protocol="mqtt", source_ip="198.51.100.30")
        run_until(plant, clock, lambda: not plant.get("ups_test"), 3600)    # ends at the cut-off
        self.assertEqual(plant.get("load_powered"), 1)
        plant.set_grid(0)                                                # the utility, soon after
        run_until(plant, clock, lambda: not plant.get("load_powered"), 120)
        lost = of(changes, "load_powered")[-1]
        self.assertEqual((lost.new, lost.actor, lost.source_ip, lost.simulated),
                         (0, "plant", "198.51.100.30", False))
        # recharged to full, the self-test is no longer a cause: a drop with
        # nothing from outside behind it is the utility's
        plant.set_grid(1)
        plant.set_internal("ups_battery", 100.0)
        plant.write("ups_low_cutoff", 99, actor="service-visit", simulated=True)
        plant.set_internal("ups_battery", 98.0)
        plant.set_grid(0)
        lost = of(changes, "load_powered")[-1]
        self.assertEqual((lost.new, lost.source_ip, lost.simulated), (0, None, True))

    def test_a_self_test_started_on_a_full_battery_still_counts(self):
        """The live case: a test from 100% (a tenth of the battery, so one
        test reaches the cut-off) and the grid's outage soon after."""
        plant, clock, changes = make_plant(ups_capacity_wh=38, **dict(QUIET, **FLAT))
        self.assertEqual(plant.get("ups_battery"), 100.0)
        plant.write("ups_test_seconds", 3600)
        plant.write("ups_test", 1, actor="external", protocol="modbus", source_ip="198.51.100.31")
        draws = []
        seconds = run_until(plant, clock, lambda: draws.append(plant.get("power_draw")) or not plant.get("ups_test"), 900)
        # the load drains it, less the charger's 100 W: 410 W at the start, a little more as the
        # inverter's losses warm the enclosure and TIC-101 speeds the fan up (about 415 W on average)
        mean = sum(draws) / len(draws)
        self.assertGreater(mean, 410)
        self.assertLess(mean, 420)
        self.assertAlmostEqual(seconds, 90 / ((mean - 100) / 36.0 / 38), delta=3)    # about 391 s
        run(plant, clock, 30)
        plant.set_grid(0)
        run_until(plant, clock, lambda: not plant.get("load_powered"), 120)
        lost = of(changes, "load_powered")[-1]
        self.assertEqual((lost.new, lost.actor, lost.source_ip, lost.simulated),
                         (0, "plant", "198.51.100.31", False))

    def test_a_cut_off_raised_on_battery_drops_the_load_at_once(self):
        plant, clock, changes = make_plant(**QUIET)
        plant.set_grid(0)
        run(plant, clock, 60)
        plant.write("ups_low_cutoff", 99, actor="external", protocol="mqtt", source_ip="198.51.100.23")
        self.assertEqual((plant.get("load_powered"), plant.get("ups_on_battery")), (0, 0))
        lost = of(changes, "load_powered")[-1]
        self.assertEqual((lost.source_ip, lost.simulated), ("198.51.100.23", False))

    def test_writes_are_clamped_to_the_documented_ranges_and_never_refused(self):
        plant, _, _ = make_plant()
        for name, value, stored in (("ups_low_cutoff", 150, 99), ("ups_low_cutoff", -5, 0),
                                    ("ups_low_cutoff", 99, 99), ("ups_test_seconds", 1, 5),
                                    ("ups_test_seconds", 99999, 3600), ("ups_test_seconds", 5, 5)):
            plant.write(name, value)
            self.assertEqual(plant.get(name), stored, (name, value))
        for name in ("mains_breaker", "ups_output_enable"):
            for value in (0, 1, 0, 1):
                plant.write(name, value)
                self.assertEqual(plant.get(name), value, name)


class SelfTestTests(unittest.TestCase):
    """UPS-101.TEST: momentary, on battery with the mains present."""

    def test_a_self_test_runs_on_battery_for_its_duration(self):
        plant, clock, changes = make_plant(**dict(QUIET, **FLAT))
        plant.write("ups_test_seconds", 30)
        plant.set_internal("ups_battery", 80.0)
        plant.write("ups_test", 1, actor="external", protocol="modbus", source_ip="203.0.113.40")
        self.assertEqual((plant.get("ups_test"), plant.get("ups_on_battery"), plant.get("mains_ok"),
                          plant.get("load_powered")), (1, 1, 1, 1))
        plant.write("ups_test_seconds", 300)                # the duration was read at the start
        run(plant, clock, 29)
        self.assertEqual(plant.get("ups_test"), 1)
        run(plant, clock, 1)
        self.assertEqual((plant.get("ups_test"), plant.get("ups_on_battery")), (0, 0))
        # the load drains it while the charger, with the mains present, puts some back
        phys = CFG["physics"]
        net = (plant.get("power_draw") - phys["ups_charge_w"]) * 30 / 36.0 / phys["ups_capacity_wh"]
        self.assertAlmostEqual(80.0 - plant.get("ups_battery"), net, delta=0.01)
        for name in ("ups_test", "ups_on_battery"):
            change = of(changes, name)[-1]
            self.assertEqual((change.new, change.actor, change.source_ip, change.simulated),
                             (0, "plant", "203.0.113.40", False), name)
        self.assertEqual(of(changes, "load_powered"), [])

    def test_a_self_test_is_refused_on_battery_or_with_the_output_off(self):
        plant, _, changes = make_plant()
        plant.set_grid(0)
        self.assertIsNone(plant.write("ups_test", 1, source_ip="203.0.113.41"))
        self.assertEqual(plant.get("ups_test"), 0)
        plant.set_grid(1)
        plant.write("ups_output_enable", 0)
        self.assertIsNone(plant.write("ups_test", 1))
        self.assertEqual(plant.get("ups_test"), 0)
        plant.write("ups_output_enable", 1)
        self.assertIsNotNone(plant.write("ups_test", 1))
        self.assertIsNone(plant.write("ups_test", 1))               # already running
        self.assertEqual([c.new for c in of(changes, "ups_test")], [1])

    def test_a_self_test_ends_early_at_the_cut_off_and_never_drops_the_load(self):
        plant, clock, changes = make_plant(**dict(QUIET, **FLAT))
        plant.write("ups_test_seconds", 3600)
        plant.write("ups_low_cutoff", 50)
        plant.set_internal("ups_battery", 51.0)
        plant.write("ups_test", 1, source_ip="203.0.113.42")
        seconds = run_until(plant, clock, lambda: not plant.get("ups_test"), 3600)
        phys = CFG["physics"]
        net_rate = (410 - phys["ups_charge_w"]) / 36.0 / phys["ups_capacity_wh"]    # % a second
        self.assertAlmostEqual(seconds, 1 / net_rate, delta=3)
        self.assertEqual((plant.get("ups_on_battery"), plant.get("load_powered")), (0, 1))
        self.assertEqual(of(changes, "load_powered"), [])
        self.assertEqual(of(changes, "ups_test")[-1].source_ip, "203.0.113.42")

    def test_an_outage_a_breaker_trip_or_the_output_switched_off_ends_the_test(self):
        for name, act, cause, battery in (
                ("grid", lambda p: p.set_grid(0), (None, True), 1),
                ("breaker", lambda p: p.write("mains_breaker", 0, source_ip="203.0.113.43"),
                 ("203.0.113.43", False), 1),
                ("output", lambda p: p.write("ups_output_enable", 0, source_ip="203.0.113.44"),
                 ("203.0.113.44", False), 0)):
            plant, clock, changes = make_plant()
            plant.write("ups_test_seconds", 600)
            plant.write("ups_test", 1, source_ip="192.0.2.99")
            run(plant, clock, 5)
            act(plant)
            self.assertEqual((plant.get("ups_test"), plant.get("ups_on_battery")), (0, battery), name)
            ended = of(changes, "ups_test")[-1]
            self.assertEqual((ended.actor, ended.source_ip, ended.simulated), ("plant",) + cause, name)
            run(plant, clock, 700)                  # nothing more when the old deadline passes
            self.assertEqual([c.new for c in of(changes, "ups_test")], [1, 0], name)

    def test_writing_0_ends_the_test(self):
        plant, clock, changes = make_plant()
        plant.write("ups_test", 1)
        plant.write("ups_test", 0, source_ip="203.0.113.45")
        self.assertEqual((plant.get("ups_test"), plant.get("ups_on_battery")), (0, 0))
        run(plant, clock, 20)
        self.assertEqual([c.new for c in of(changes, "ups_test")], [1, 0])


class CapacityAndRuntimeTests(unittest.TestCase):
    """What the battery delivers follows its own temperature (UPS-101.TB,
    not TT-101), with a lead-acid battery's sign: a little more warm, less
    cold."""

    def test_the_capacity_follows_the_battery_with_the_right_sign(self):
        plant, _, _ = make_plant()
        for temp, share in ((-40.0, 0.65), (-15.0, 0.65), (0.0, 0.85), (12.5, 0.925), (22.29, 0.98374),
                            (25.0, 1.0), (31.3, 1.0084), (40.0, 1.02), (60.0, 1.02)):
            self.assertAlmostEqual(plant._capacity_share(temp), share, places=5, msg=temp)
        # warm is never less than at 25 degC, cold is: the sign the old
        # derating had the wrong way round
        self.assertGreater(plant._capacity_share(31.5), plant._capacity_share(25.0))
        self.assertLess(plant._capacity_share(10.0), plant._capacity_share(25.0))

    def test_the_runtime_figures_in_the_yaml(self):
        """About 56 minutes at 410 W to empty from full at the rest's 22.3
        degC battery, UPS-101.RT 50 at the shipped steady state (to the 10%
        cut-off), 0.03% a second on battery."""
        phys = CFG["physics"]
        plant, _, _ = make_plant()
        usable = phys["ups_capacity_wh"] * plant._capacity_share(plant._tb)
        self.assertAlmostEqual(usable, 380, delta=0.5)                  # 386 Wh at 25 degC delivers about 380
        self.assertEqual(round(usable / 410.0 * 60), 56)
        self.assertEqual(plant.get("ups_runtime"), 50)
        self.assertEqual(point("ups_runtime")["default"], 50)
        # 0.03% a second at 410 W; a 120 s outage takes 3.6%, back in about 8 minutes
        rate = 410 / 36.0 / usable
        self.assertAlmostEqual(rate, 0.03, places=3)
        self.assertAlmostEqual(120 * rate, 3.6, places=1)
        self.assertAlmostEqual(120 * rate / (phys["ups_charge_w"] / 36.0 / phys["ups_capacity_wh"]) / 60, 8.3,
                               delta=0.3)

    def test_the_battery_not_the_enclosure_sets_the_drain(self):
        drops = {}
        for name, enclosure, battery in (("rest", 22.0, 25.0), ("hot air", 30.0, 25.0), ("cold", 22.0, 0.0),
                                         ("warm", 22.0, 40.0)):
            # the enclosure and the battery held where they are, the fan fixed
            plant, clock, _ = make_plant(thermal_time_constant=1e9, battery_heat_capacity_j_per_k=1e12,
                                         battery_ageing_lab_percent_per_hour=0, **QUIET)
            plant.write("fan_override", 60)
            plant.set_internal("enclosure_temp", enclosure)
            plant._tb = battery
            plant.set_grid(0)
            run(plant, clock, 60)
            drops[name] = 100.0 - plant.get("ups_battery")
        self.assertAlmostEqual(drops["hot air"] / drops["rest"], 1.0, delta=0.001)      # TT-101 does not count
        self.assertAlmostEqual(drops["cold"] / drops["rest"], 1 / 0.85, delta=0.002)
        self.assertAlmostEqual(drops["warm"] / drops["rest"], 1 / 1.02, delta=0.002)

    def test_the_runtime_follows_the_charge_the_cut_off_and_the_load(self):
        plant, clock, _ = make_plant(**QUIET)
        run(plant, clock, 1)
        self.assertEqual(plant.get("ups_runtime"), 50)
        plant.set_internal("ups_battery", 55.0)
        self.assertEqual(plant.get("ups_runtime"), 25)               # 45% of about 380 Wh at 410 W, at once
        run(plant, clock, 1)
        self.assertEqual(plant.get("ups_runtime"), 25)
        plant.write("ups_low_cutoff", 55)
        self.assertEqual(plant.get("ups_runtime"), 0)                # with the write, not a tick later
        run(plant, clock, 1)
        self.assertEqual(plant.get("ups_runtime"), 0)
        plant.write("ups_low_cutoff", 54)
        self.assertEqual(plant.get("ups_runtime"), 1)
        plant.write("ups_low_cutoff", 10)
        plant.write("ups_output_enable", 0)                          # no load
        self.assertEqual(plant.get("ups_runtime"), 120)
        run(plant, clock, 1)
        self.assertEqual(plant.get("ups_runtime"), 120)

    def test_the_runtime_is_capped_at_its_display_range(self):
        plant, clock, _ = make_plant(**QUIET)
        plant.write("temp_setpoint", 35)                             # the fan at its minimum
        plant.set_internal("enclosure_temp", 32.0)                   # the PC shuts down: about 147 W
        run(plant, clock, 1)
        self.assertEqual(plant.get("atm_thermal_shutdown"), 1)
        self.assertLess(plant.get("power_draw"), 200)
        self.assertEqual(plant.get("ups_runtime"), 120)


class AgeingTests(unittest.TestCase):
    """Heat takes the battery's life, not tonight's runtime: UPS-101.SOH
    falls with time at the battery's own temperature above 25 degC, at a
    declared lab-accelerated rate, and a new battery brings it back."""

    def held(self, temp, seconds, **physics):
        plant, clock, _ = make_plant(battery_heat_capacity_j_per_k=1e12, **dict(QUIET, **physics))
        plant._tb = temp
        run(plant, clock, seconds)
        return plant, clock

    def test_the_rate_doubles_every_ten_degrees_above_25(self):
        rate = CFG["physics"]["battery_ageing_lab_percent_per_hour"]
        for temp, per_hour in ((20.0, 0.0), (25.0, 0.0), (31.3, 2.74), (35.0, rate), (45.0, 3 * rate)):
            plant, _ = self.held(temp, 360)
            self.assertAlmostEqual((100.0 - plant.get("ups_battery_health")) * 10, per_hour, delta=0.02,
                                   msg=temp)

    def test_the_runtime_falls_with_the_health_and_stays_after_cooling(self):
        plant, clock = self.held(35.0, 3600)                         # an hour at 35 degC: 5%
        self.assertAlmostEqual(plant.get("ups_battery_health"), 95.0, delta=0.01)
        plant._tb = 22.289                                           # cooled back to the rest
        run(plant, clock, 600)
        self.assertAlmostEqual(plant.get("ups_battery_health"), 95.0, delta=0.01)   # it stays
        self.assertAlmostEqual(plant.get("ups_runtime"), 50.02 * 0.95, delta=0.6)    # 47.5: 47 or 48
        # a new battery (only one that has failed is replaced) is back at 100
        plant._failed = True
        self.assertTrue(plant.replace_battery())
        self.assertEqual(plant.get("ups_battery_health"), 100.0)
        run(plant, clock, 1)
        self.assertEqual(plant.get("ups_runtime"), 50)

    def test_the_health_is_reported_and_the_plants_own(self):
        plant, _ = self.held(45.0, 60)
        self.assertLess(plant.get("ups_battery_health"), 100.0)
        with self.assertRaises(PlantError):
            plant.set_internal("ups_battery_health", 100.0)
        with self.assertRaises(PlantError):
            plant.write("ups_battery_health", 100.0)


class ThermalShutdownTests(unittest.TestCase):
    """ATM-001.TSD: the PC shuts down at 31.5 degC and boots again once the
    enclosure has cooled to 28 degC."""

    def test_the_setpoint_at_its_limit_shuts_the_atm_down_in_about_7_minutes(self):
        plant, clock, changes = make_plant(**QUIET)
        phys = CFG["physics"]
        plant.set_internal("atm_mode", 0, actor="external", protocol="mqtt", source_ip="192.0.2.20",
                           simulated=False)
        plant.write("temp_setpoint", 35, actor="external", protocol="modbus", source_ip="203.0.113.9")
        run(plant, clock, 1)
        self.assertEqual(plant.get("fan_speed"), phys["fan_min_speed"])
        # with the battery's flux of the first second: 32.41 (32.46 once the
        # battery has warmed with the enclosure); 32.5 before beta.2, where
        # natural_airflow is calibrated to keep it
        self.assertAlmostEqual(plant._settles_at(plant._values, plant._loads(plant._values, True)), 32.41,
                               delta=0.05)
        seconds = 1 + run_until(plant, clock, lambda: plant.get("atm_thermal_shutdown"), 900)
        self.assertAlmostEqual(seconds / 60.0, 7, delta=0.3)
        tsd = of(changes, "atm_thermal_shutdown")[0]
        self.assertEqual((tsd.new, tsd.actor, tsd.source_ip, tsd.simulated), (1, "plant", "203.0.113.9", False))
        mode = of(changes, "atm_mode")[-1]
        self.assertEqual((mode.new, mode.actor, mode.source_ip, mode.simulated),
                         (NOT_REPORTING, "plant", "203.0.113.9", False))
        # TAH-101 (30 degC) came first
        self.assertLess(changes.index(of(changes, "temp_alarm")[0]), changes.index(tsd))
        # the PC's 250 W are gone from the draw
        run(plant, clock, 1)
        expected = (phys["base_load_w"] - phys["atm_pc_w"] + phys["fan_rated_w"] * (phys["fan_min_speed"] / 100.0) ** 3
                    + phys["camera_w"])
        self.assertAlmostEqual(plant.get("power_draw"), expected, delta=0.06)

    def test_the_draw_and_the_runtime_follow_the_pc_in_the_same_tick(self):
        """The PC's 250 W leave JT-101 in the tick ATM-001.TSD goes to 1 and
        come back in the tick its boot starts, with UPS-101.RT from the same
        load: a poll never reads TSD 1 and RT for the lighter load beside a
        draw that still has the PC in it."""
        plant, clock, _ = make_plant(**QUIET)
        pc = CFG["physics"]["atm_pc_w"]
        plant.write("temp_setpoint", 35)
        steps = []
        for _ in range(900):
            state, draw = plant._pc, plant.get("power_draw")
            run(plant, clock, 1)
            values = plant.snapshot()
            load = sum(plant._loads(values, True).values())
            self.assertAlmostEqual(values["power_draw"], load, delta=0.06)
            self.assertEqual(values["ups_runtime"], plant._runtime(values))
            if plant._pc != state:
                steps.append((values["atm_thermal_shutdown"], round(values["power_draw"] - draw)))
            if len(steps) == 2:
                break
        # shut down (TSD 1, 250 W less), then the boot starts (TSD still 1, the 250 W back),
        # each beside the fan's own small change in that second
        self.assertEqual([tsd for tsd, _ in steps], [1, 1])
        self.assertAlmostEqual(steps[0][1], -pc, delta=5)
        self.assertAlmostEqual(steps[1][1], pc, delta=5)

    def test_the_fan_forced_to_1_percent_shuts_it_down_in_about_4_minutes(self):
        plant, clock, changes = make_plant(**QUIET)
        plant.write("fan_override", 1, actor="external", protocol="mqtt", source_ip="203.0.113.10")
        seconds = run_until(plant, clock, lambda: plant.get("atm_thermal_shutdown"), 900)
        self.assertAlmostEqual(seconds / 60.0, 4, delta=0.3)
        self.assertEqual(of(changes, "atm_thermal_shutdown")[0].source_ip, "203.0.113.10")
        self.assertLess(changes.index(of(changes, "temp_alarm")[0]),
                        changes.index(of(changes, "atm_thermal_shutdown")[0]))

    def test_the_atm_cools_boots_and_reports_afresh(self):
        plant, clock, changes = make_plant(**QUIET)
        plant.set_internal("atm_mode", 1, actor="external", protocol="mqtt", source_ip="192.0.2.20",
                           simulated=False)
        plant.write("temp_setpoint", 35, actor="external", source_ip="203.0.113.9")
        run_until(plant, clock, lambda: plant.get("atm_thermal_shutdown"), 900)
        self.assertEqual(plant.get("atm_pc_state"), PC_OFF)
        # while it is off a report is neither believed nor kept
        self.assertIsNone(plant.set_internal("atm_mode", 0, actor="external", protocol="mqtt",
                                             source_ip="192.0.2.21", simulated=False))
        self.assertEqual(plant.get("atm_mode"), NOT_REPORTING)
        cooled = run_until(plant, clock, lambda: plant.get("enclosure_temp") <= CFG["physics"]["atm_restart_temp"],
                           600)
        # 31.5 to 28 degC without the PC's heat: about 123 s since beta.2
        # (90 before), as UPS-101's losses, the battery warmer than the air
        # by then, and a draught that falls with the rise slow the cooling
        self.assertAlmostEqual(cooled, 123, delta=12)
        self.assertEqual((plant.get("atm_thermal_shutdown"), plant.get("atm_pc_state")), (1, BOOTING))
        run(plant, clock, 1)
        self.assertGreater(plant.get("power_draw"), 390)             # the booting PC draws again
        # a report while it boots is not believed either
        self.assertIsNone(plant.set_internal("atm_mode", 0, actor="external", protocol="mqtt",
                                             source_ip="192.0.2.21", simulated=False))
        booted = run_until(plant, clock, lambda: not plant.get("atm_thermal_shutdown"), 120)
        self.assertEqual(booted + 1, CFG["timing"]["atm_boot_seconds"])
        self.assertEqual(plant.get("atm_pc_state"), PC_UP)
        # nothing it said before comes back: NOT REPORTING until it reports
        self.assertEqual(plant.get("atm_mode"), NOT_REPORTING)
        self.assertEqual([c.new for c in of(changes, "atm_mode")], [1, NOT_REPORTING])
        # ATM-001.PC through the cycle: the thermal cause, the setpoint's writer
        self.assertEqual([(c.new, c.actor, c.source_ip, c.simulated) for c in of(changes, "atm_pc_state")],
                         [(PC_OFF, "plant", "203.0.113.9", False), (BOOTING, "plant", "203.0.113.9", False),
                          (PC_UP, "plant", "203.0.113.9", False)])
        cleared = of(changes, "atm_thermal_shutdown")[-1]
        self.assertEqual((cleared.new, cleared.actor, cleared.source_ip, cleared.simulated),
                         (0, "plant", "203.0.113.9", False))
        self.assertLess(changes.index(cleared), changes.index(of(changes, "atm_pc_state")[-1]))
        self.assertIsNotNone(plant.set_internal("atm_mode", 1, actor="external", protocol="mqtt",
                                                source_ip="192.0.2.21", simulated=False))

    def test_nothing_reported_before_the_shutdown_comes_back_with_the_boot(self):
        plant, clock, changes = make_plant(**QUIET)
        plant.set_internal("atm_mode", 1, actor="external", protocol="mqtt", source_ip="192.0.2.20",
                           simulated=False)
        plant.write("temp_setpoint", 35, actor="external", source_ip="203.0.113.9")
        run_until(plant, clock, lambda: plant.get("atm_thermal_shutdown"), 900)
        run_until(plant, clock, lambda: not plant.get("atm_thermal_shutdown"), 600)
        self.assertEqual([(c.new, c.actor, c.protocol, c.source_ip) for c in of(changes, "atm_mode")],
                         [(1, "external", "mqtt", "192.0.2.20"), (NOT_REPORTING, "plant", "internal", "203.0.113.9")])

    def test_a_held_high_setpoint_makes_the_atm_cycle(self):
        plant, clock, changes = make_plant(**QUIET)
        plant.write("temp_setpoint", 35, actor="external", source_ip="203.0.113.9")
        run(plant, clock, 1800)
        downs = [c for c in of(changes, "atm_thermal_shutdown") if c.new]
        ups = [c for c in of(changes, "atm_thermal_shutdown") if not c.new]
        self.assertGreaterEqual(len(downs), 4)
        self.assertGreaterEqual(len(ups), 3)
        # the setpoint is still 35 long after timing.thermal_cause_seconds:
        # every cycle, and every TAH-101 raise and clear, is still the write's
        self.assertGreater(clock.now - 1000.0, CFG["timing"]["thermal_cause_seconds"] * 2)
        for change in of(changes, "atm_thermal_shutdown") + of(changes, "temp_alarm"):
            self.assertEqual((change.actor, change.source_ip, change.simulated), ("plant", "203.0.113.9", False))
        # put back by the station: whatever follows is the station's
        before = len(changes)
        plant.write("temp_setpoint", 22, actor="hmi", protocol="modbus", source_ip="127.0.0.1")
        run(plant, clock, 900)
        self.assertEqual((plant.get("atm_thermal_shutdown"), plant.get("temp_alarm")), (0, 0))
        for change in changes[before:]:
            if change.point in ("atm_thermal_shutdown", "temp_alarm"):
                self.assertEqual((change.new, change.source_ip), (0, "127.0.0.1"))

    def test_a_starved_fan_left_in_place_is_still_the_cause(self):
        plant, clock, changes = make_plant(**QUIET)
        plant.write("fan_override", 1, actor="external", protocol="modbus", source_ip="203.0.113.10")
        run(plant, clock, CFG["timing"]["thermal_cause_seconds"])
        before = len(changes)
        # three and a half more cycles, all after the window: since beta.2 a
        # cycle at 1% is about 340 s (263 before), the cooling to 28 degC
        # slower with UPS-101's losses and the battery's heat
        run(plant, clock, 1200)
        late = [c for c in changes[before:] if c.point == "atm_thermal_shutdown" and c.new]
        self.assertGreaterEqual(len(late), 3)
        for change in of(changes, "atm_thermal_shutdown") + of(changes, "temp_alarm"):
            self.assertEqual((change.source_ip, change.simulated), ("203.0.113.10", False))

    def test_without_a_recent_write_the_shutdown_is_the_plants_own(self):
        plant, clock, changes = make_plant()
        plant.set_internal("enclosure_temp", 32.0)
        run(plant, clock, 1)
        tsd = of(changes, "atm_thermal_shutdown")[0]
        self.assertEqual((tsd.new, tsd.actor, tsd.source_ip, tsd.simulated), (1, "plant", None, True))

    def test_a_boot_without_power_starts_again_when_the_power_returns(self):
        plant, clock, _ = make_plant(**QUIET)
        plant.set_internal("atm_mode", 0, actor="external", protocol="mqtt", source_ip="192.0.2.20",
                           simulated=False)
        plant.set_internal("enclosure_temp", 32.0)
        self.assertEqual(plant.get("atm_thermal_shutdown"), 1)
        run_until(plant, clock, lambda: plant.get("enclosure_temp") <= 28.0, 900)    # the boot starts
        run(plant, clock, 20)
        plant.write("ups_output_enable", 0)
        # the boot is lost, and with no power the PC's thermal cut-out has
        # nothing to say: ATM-001.TSD clears
        self.assertEqual(plant.get("atm_thermal_shutdown"), 0)
        run(plant, clock, 60)
        plant.write("ups_output_enable", 1)
        self.assertEqual((plant.get("atm_thermal_shutdown"), plant.get("atm_mode")), (0, NOT_REPORTING))
        self.assertEqual(plant.get("atm_pc_state"), BOOTING)          # cooled: it boots afresh
        run(plant, clock, CFG["timing"]["atm_boot_seconds"] - 1)
        self.assertEqual(plant.get("atm_pc_state"), BOOTING)
        run(plant, clock, 1)
        # up, and silent until it reports again
        self.assertEqual((plant.get("atm_thermal_shutdown"), plant.get("atm_pc_state"), plant.get("atm_mode")),
                         (0, PC_UP, NOT_REPORTING))

    def test_a_pc_that_has_never_reported_stays_not_reporting(self):
        plant, clock, _ = make_plant()
        plant.write("ups_output_enable", 0)
        plant.write("ups_output_enable", 1)
        self.assertEqual(plant.get("atm_mode"), NOT_REPORTING)
        plant.set_internal("enclosure_temp", 32.0)
        run(plant, clock, 300)
        self.assertEqual(plant.get("atm_thermal_shutdown"), 0)       # cooled and booted
        self.assertEqual(plant.get("atm_mode"), NOT_REPORTING)

    def test_a_boot_time_of_0_is_back_as_soon_as_it_has_cooled(self):
        plant, clock, _ = make_plant(timing={"atm_boot_seconds": 0}, **QUIET)
        plant.set_internal("enclosure_temp", 32.0)
        cooled = run_until(plant, clock, lambda: plant.get("enclosure_temp") <= 28.0, 600)
        self.assertIsNotNone(cooled)
        self.assertEqual(plant.get("atm_thermal_shutdown"), 0)


class PcPowerTests(unittest.TestCase):
    """ATM-001.PC is off without power and boots when it returns, as
    after a thermal shutdown; nothing the PC said before comes back."""

    def test_the_output_switched_off_and_on(self):
        plant, clock, changes = make_plant(**QUIET)
        self.assertEqual(plant.get("atm_pc_state"), PC_UP)
        plant.set_internal("atm_mode", 0, actor="external", protocol="mqtt", source_ip="192.0.2.20", simulated=False)
        plant.write("ups_output_enable", 0, actor="external", protocol="modbus", source_ip="192.0.2.66")
        self.assertEqual((plant.get("atm_pc_state"), plant.get("atm_thermal_shutdown"), plant.get("atm_mode")),
                         (PC_OFF, 0, NOT_REPORTING))
        self.assertEqual(plant.get("power_draw"), 0.0)
        run(plant, clock, 60)
        plant.write("ups_output_enable", 1, actor="external", protocol="modbus", source_ip="192.0.2.66")
        self.assertEqual(plant.get("atm_pc_state"), BOOTING)
        self.assertGreater(plant.get("power_draw"), CFG["physics"]["base_load_w"])   # its full share
        # a report while it boots is neither believed nor kept
        self.assertIsNone(plant.set_internal("atm_mode", 1, actor="external", protocol="mqtt", source_ip="192.0.2.21",
                                             simulated=False))
        run(plant, clock, CFG["timing"]["atm_boot_seconds"] - 1)
        self.assertEqual(plant.get("atm_pc_state"), BOOTING)
        run(plant, clock, 1)
        self.assertEqual((plant.get("atm_pc_state"), plant.get("atm_mode")), (PC_UP, NOT_REPORTING))
        self.assertEqual([(c.new, c.actor, c.protocol, c.source_ip, c.simulated) for c in of(changes, "atm_pc_state")],
                         [(PC_OFF, "plant", "internal", "192.0.2.66", False),
                          (BOOTING, "plant", "internal", "192.0.2.66", False),
                          (PC_UP, "plant", "internal", "192.0.2.66", False)])
        # the PC reports afresh: believed now
        self.assertIsNotNone(plant.set_internal("atm_mode", 0, actor="external", protocol="mqtt",
                                                source_ip="192.0.2.21", simulated=False))
        self.assertEqual(of(changes, "atm_thermal_shutdown"), [])

    def test_an_outage_with_no_battery_left(self):
        """The load drops at the raised cut-off; the PC is off, boots with the
        mains and is up 45 s later."""
        plant, clock, changes = make_plant(**QUIET)
        plant.write("ups_low_cutoff", 99, source_ip="192.0.2.66")
        plant.set_grid(0)
        dropped = run_until(plant, clock, lambda: not plant.get("load_powered"), 120)
        self.assertAlmostEqual(dropped, 34, delta=2)
        self.assertEqual((plant.get("atm_pc_state"), plant.get("ups_runtime")), (PC_OFF, 0))
        self.assertEqual(of(changes, "atm_pc_state")[-1].source_ip, "192.0.2.66")      # the raised cut-off
        plant.set_grid(1)
        self.assertEqual(plant.get("atm_pc_state"), BOOTING)
        self.assertEqual(run_until(plant, clock, lambda: plant.get("atm_pc_state") == PC_UP, 120),
                         CFG["timing"]["atm_boot_seconds"])

    def test_a_boot_that_loses_its_power_starts_again(self):
        plant, clock, _ = make_plant(**QUIET)
        plant.write("ups_output_enable", 0)
        plant.write("ups_output_enable", 1)
        run(plant, clock, 30)
        plant.write("ups_output_enable", 0)
        self.assertEqual(plant.get("atm_pc_state"), PC_OFF)
        plant.write("ups_output_enable", 1)
        self.assertEqual(run_until(plant, clock, lambda: plant.get("atm_pc_state") == PC_UP, 120),
                         CFG["timing"]["atm_boot_seconds"])

    def test_power_back_into_a_hot_enclosure_is_a_thermal_shutdown(self):
        plant, clock, changes = make_plant(**QUIET)
        plant.write("ups_output_enable", 0)
        plant.set_internal("enclosure_temp", 32.0)
        self.assertEqual(plant.get("atm_thermal_shutdown"), 0)       # no power: nothing to shut down
        plant.write("ups_output_enable", 1, source_ip="192.0.2.66")
        self.assertEqual((plant.get("atm_pc_state"), plant.get("atm_thermal_shutdown")), (PC_OFF, 1))
        cooled = run_until(plant, clock, lambda: plant.get("atm_pc_state") == BOOTING, 600)
        self.assertIsNotNone(cooled)
        self.assertLessEqual(plant.get("enclosure_temp"), CFG["physics"]["atm_restart_temp"])
        run_until(plant, clock, lambda: plant.get("atm_pc_state") == PC_UP, 120)
        self.assertEqual(plant.get("atm_thermal_shutdown"), 0)

    def test_the_dispenser_still_refuses_as_before(self):
        from facility.dispenser import Dispenser
        plant, clock, _ = make_plant(**QUIET)
        dispenser = Dispenser(plant, clock=clock, publish=lambda text: None)
        plant.write("ups_output_enable", 0)
        self.assertEqual(dispenser.command(b'{"cmd": "dispense", "notes": 1}', "192.0.2.66", "x")["reason"],
                         "no power")
        plant.write("ups_output_enable", 1)
        self.assertEqual(plant.get("atm_pc_state"), BOOTING)
        # booting, powered, no thermal shutdown: the black box obeys any bus
        # client, as before (the deliberate weakness)
        self.assertEqual(dispenser.command(b'{"cmd": "dispense", "notes": 1}', "192.0.2.66", "x")["result"],
                         "accepted")


class RuntimeWithoutBatteryTests(unittest.TestCase):
    """UPS-101.RT with no battery left above the cut-off reads 0
    whatever the load; 120 only with no load and a battery with charge."""

    def test_the_runtime_at_rest_off_and_at_the_cut_off(self):
        plant, clock, _ = make_plant(**QUIET)
        self.assertEqual(plant.get("ups_runtime"), 50)
        plant.write("ups_output_enable", 0)
        self.assertEqual(plant.get("ups_runtime"), point("ups_runtime")["display"][1])   # no load, a battery
        plant.write("ups_output_enable", 1)
        plant.write("ups_low_cutoff", 99)
        self.assertEqual(plant.get("ups_runtime"), 1)
        plant.write("mains_breaker", 0)
        run_until(plant, clock, lambda: not plant.get("load_powered"), 120)
        self.assertEqual(plant.get("ups_runtime"), 0)                # was the display's high end
        run(plant, clock, 10)
        self.assertEqual(plant.get("ups_runtime"), 0)
        plant.write("ups_low_cutoff", 10)                             # charge above the cut-off again
        self.assertGreater(plant.get("ups_runtime"), 0)
        self.assertEqual(plant.get("ups_runtime"), point("ups_runtime")["display"][1])   # still no load


class SelfTestResultTests(unittest.TestCase):
    """UPS-101.TRES, how the last self-test ended, the cause's address."""

    def result(self, plant):
        return point("ups_test_result")["states"][plant.get("ups_test_result")]

    def test_passed(self):
        plant, clock, changes = make_plant(**QUIET)
        self.assertEqual(self.result(plant), "NONE")
        plant.write("ups_test", 1, protocol="modbus", source_ip="192.0.2.66")
        run(plant, clock, point("ups_test_seconds")["default"])
        self.assertEqual(self.result(plant), "PASSED")
        change = of(changes, "ups_test_result")[-1]
        self.assertEqual((change.old, change.new, change.actor, change.protocol, change.source_ip, change.simulated),
                         (TRES["NONE"], TRES["PASSED"], "plant", "internal", "192.0.2.66", False))
        self.assertLess(changes.index(of(changes, "ups_test")[-1]), changes.index(change))

    def test_failed_at_the_cut_off(self):
        plant, clock, changes = make_plant(**QUIET)
        plant.write("ups_low_cutoff", 99)
        plant.write("ups_test_seconds", 300)
        plant.write("ups_test", 1, source_ip="192.0.2.66")
        ended = run_until(plant, clock, lambda: not plant.get("ups_test"), 300)
        self.assertAlmostEqual(ended, 44, delta=4)    # 1% at 310 W net of the charger: it could not carry the load
        self.assertEqual(self.result(plant), "FAILED")
        self.assertEqual(of(changes, "ups_test_result")[-1].source_ip, "192.0.2.66")
        self.assertEqual(plant.get("load_powered"), 1)                # it never drops the load
        # it stands until a test passes
        plant.write("ups_low_cutoff", 10)
        run(plant, clock, 1200)
        self.assertEqual(self.result(plant), "FAILED")
        plant.write("ups_test_seconds", 10)
        plant.write("ups_test", 1)
        run(plant, clock, 10)
        self.assertEqual(self.result(plant), "PASSED")

    def test_aborted_by_an_outage_the_breaker_the_output_or_a_write_of_0(self):
        for name, act, ip in (("grid", lambda p: p.set_grid(0), None),
                              ("breaker", lambda p: p.write("mains_breaker", 0, source_ip="203.0.113.43"),
                               "203.0.113.43"),
                              ("output", lambda p: p.write("ups_output_enable", 0, source_ip="203.0.113.44"),
                               "203.0.113.44"),
                              ("write 0", lambda p: p.write("ups_test", 0, source_ip="203.0.113.45"), "203.0.113.45")):
            plant, clock, changes = make_plant()
            plant.write("ups_test_seconds", 600)
            plant.write("ups_test", 1, source_ip="192.0.2.99")
            run(plant, clock, 5)
            act(plant)
            self.assertEqual(self.result(plant), "ABORTED", name)
            self.assertEqual(of(changes, "ups_test_result")[-1].source_ip, ip, name)

    def test_refused(self):
        plant, _, changes = make_plant()
        plant.set_grid(0)
        self.assertIsNone(plant.write("ups_test", 1, protocol="modbus", source_ip="203.0.113.41"))
        self.assertEqual((plant.get("ups_test"), self.result(plant)), (0, "REFUSED"))
        change = of(changes, "ups_test_result")[-1]
        self.assertEqual((change.actor, change.protocol, change.source_ip, change.simulated),
                         ("plant", "internal", "203.0.113.41", False))
        with self.assertRaises(PlantError):
            plant.set_internal("ups_test_result", 0)
        with self.assertRaises(PlantError):
            plant.write("ups_test_result", 0)

    def test_refused_with_the_charge_at_or_below_the_cut_off(self):
        """A UPS does not start a test it has no charge for: refused, not
        a failed test of a battery that was never tested."""
        plant, clock, changes = make_plant(**QUIET)
        plant.write("ups_low_cutoff", 99)
        plant.write("ups_test_seconds", 300)
        plant.write("ups_test", 1, source_ip="192.0.2.66")
        run_until(plant, clock, lambda: not plant.get("ups_test"), 300)
        self.assertEqual(self.result(plant), "FAILED")
        self.assertLessEqual(plant.get("ups_battery"), 99)
        self.assertIsNone(plant.write("ups_test", 1, protocol="modbus", source_ip="203.0.113.47"))
        self.assertEqual((plant.get("ups_test"), self.result(plant)), (0, "REFUSED"))
        change = of(changes, "ups_test_result")[-1]
        self.assertEqual((change.old, change.new, change.source_ip), (TRES["FAILED"], TRES["REFUSED"], "203.0.113.47"))
        # with the cut-off lowered again the test runs
        plant.write("ups_low_cutoff", 10)
        plant.write("ups_test_seconds", 10)
        plant.write("ups_test", 1)
        self.assertEqual(plant.get("ups_test"), 1)
        run(plant, clock, 10)
        self.assertEqual(self.result(plant), "PASSED")


class VrlaRunawayTests(unittest.TestCase):
    """The runaway's heat flows only while the charger drives current
    into the battery; it is not latched."""

    def test_no_runaway_heat_with_the_charger_off(self):
        plant, clock, _ = make_plant(**QUIET)
        phys = CFG["physics"]
        plant._tb = phys["battery_runaway_temp"] + 2.0
        run(plant, clock, 1)
        self.assertTrue(plant._runaway)
        self.assertGreaterEqual(plant._battery_heat(plant._tb)[1], phys["battery_runaway_heat_w"])
        plant.set_grid(0)                                             # the charger off with the mains
        self.assertEqual(plant.get("ups_charger"), 0)
        self.assertLess(plant._battery_heat(plant._tb)[1], phys["battery_runaway_heat_w"])
        before = plant._tb
        run(plant, clock, 30)
        self.assertLess(plant._tb, before)                            # it cools: no runaway
        run(plant, clock, 600)
        self.assertFalse(plant._runaway)                              # below the runaway temperature: not latched
        self.assertEqual(plant.get("ups_battery_fault"), 0)


class EnergyLedgerTests(unittest.TestCase):
    """Energy is conserved between the battery and the enclosure: each tick
    the enclosure receives exactly the heat the battery gives off, and its
    own balance closes."""

    def test_the_enclosure_receives_what_the_battery_releases_each_tick(self):
        plant, clock, _ = make_plant(**QUIET)
        plant.write("ups_charge_mode", 1)                  # BOOST and a starved fan: the battery heats
        plant.write("fan_override", 1)
        for _ in range(900):
            run(plant, clock, 1)
            ledger, battery = plant.ledger, plant.ledger["battery"]
            # the battery's balance: what it made less what it stored is what it gave off
            released = battery["heat"] - battery["capacity"] * (battery["after"] - battery["before"]) / ledger["dt"]
            self.assertAlmostEqual(released, battery["released"], places=6)
            # the enclosure was credited with that same heat
            self.assertEqual(ledger["heat"]["battery"], battery["released"])
            # and the enclosure's warming is its heat less what the air carries away
            warming = ledger["capacity"] * (ledger["after"] - ledger["before"]) / ledger["dt"]
            self.assertAlmostEqual(warming, sum(ledger["heat"].values()) - ledger["exhaust"], places=6)

    def test_a_vented_battery_keeps_heating_the_enclosure(self):
        """After a vent the charger is cut and the battery makes no heat, but
        a battery hotter than the air still heats the enclosure until it has
        cooled: the enclosure keeps warming, above a twin whose battery is at
        the air's temperature, and over the cooling it receives all the heat
        the battery held."""
        traces = {}
        for name, battery in (("hot", 70.0), ("cool", None)):
            plant, clock, _ = make_plant(**QUIET)
            plant.write("fan_override", 60)
            plant._tb = plant._te if battery is None else battery
            plant._vent(clock.now)
            self.assertEqual((plant.get("ups_battery_fault"), plant.get("ups_charger")), (1, 0))
            start, received, trace = plant._tb, 0.0, []
            for _ in range(900):
                before = plant._te
                run(plant, clock, 1)
                received += plant.ledger["heat"]["battery"] * plant.ledger["dt"]
                trace.append((plant._te, plant._tb, plant._te - before))
            traces[name] = trace
            # it made no heat after the vent: all it gave is what it held
            self.assertAlmostEqual(received, CFG["physics"]["battery_heat_capacity_j_per_k"] * (start - plant._tb),
                                   delta=1.0)
        hot, cool = traces["hot"], traces["cool"]
        self.assertTrue(all(step > 0 for _, _, step in hot[:20]))              # still warming, charger off
        self.assertTrue(all(te < tb for te, tb, _ in hot[:300]))               # while T_b > T_e
        self.assertGreater(hot[59][0], cool[59][0] + 0.5)
        self.assertAlmostEqual(hot[-1][0], cool[-1][0], delta=0.05)          # until it has cooled


class NoiseTests(unittest.TestCase):
    """Noise is the transmitters' and the meter's: TT-101, JT-101, MT-101,
    ET-101 and UPS-101.TB read the states with it, and none of it enters
    the states the physics integrates."""

    def test_noise_never_enters_the_states(self):
        quiet, cq, _ = make_plant(**QUIET)
        noisy, cn, _ = make_plant()
        for plant in (quiet, noisy):
            plant.write("fan_override", 60)        # manual: TIC-101 would act on TT-101's noise
        offsets = []
        for second in range(600):
            if second == 300:
                for plant in (quiet, noisy):
                    plant.set_grid(0)                  # on battery: the drain and the discharge heat
            run(quiet, cq, 1)
            run(noisy, cn, 1)
            self.assertEqual((noisy._te, noisy._tb, noisy.get("ups_battery"), noisy.get("ups_battery_health")),
                             (quiet._te, quiet._tb, quiet.get("ups_battery"), quiet.get("ups_battery_health")))
            offsets.append(noisy.get("enclosure_temp") - noisy._te)
        mean = sum(offsets) / len(offsets)
        sd = (sum((x - mean) ** 2 for x in offsets) / len(offsets)) ** 0.5
        self.assertAlmostEqual(sd, CFG["physics"]["temperature_noise"], delta=0.003)    # the reading's sigma
        self.assertNotEqual(noisy.get("power_draw"), quiet.get("power_draw"))          # in JT-101's reading


class DraughtTests(unittest.TestCase):
    """The natural draught is a stack flow: it grows with the square root of
    the enclosure's rise over the plant room, within its bounds."""

    def test_the_draught_grows_with_the_rise_within_its_bounds(self):
        plant, _, _ = make_plant()
        for rise, share in ((0.0, 0.05), (2.0, 0.05), (4.0, 0.06804), (13.5, 0.125), (30.0, 0.18634),
                            (100.0, 0.30)):
            self.assertAlmostEqual(plant._natural_airflow(rise), share, places=4, msg=rise)

    def test_the_settled_rise_follows_the_law(self):
        # the fan at 1% with the PC's protection out of the way (its points
        # raised): the enclosure settles where the draught carries its heat
        plant, clock, _ = make_plant(atm_shutdown_temp=60.0, atm_restart_temp=50.0, **QUIET)
        plant.write("fan_override", 1)
        run(plant, clock, 3600)
        rise = plant._te - CFG["physics"]["plant_room_temp"]
        self.assertAlmostEqual(rise, 17.2, delta=0.3)          # 35.2 degC; 36.1 with the old constant 0.15
        heat = sum(plant.ledger["heat"].values())
        self.assertAlmostEqual(plant.ledger["exhaust"], heat, delta=0.2)
        mcp = CFG["physics"]["nominal_heat_w"] / CFG["physics"]["enclosure_heat_rise"]
        self.assertAlmostEqual(heat, mcp * (0.01 + plant._natural_airflow(rise)) * rise, delta=0.2)
        # stronger than at the shutdown point's rise, weaker at the rest's
        self.assertGreater(plant._natural_airflow(rise), plant._natural_airflow(13.5))
        self.assertLess(plant._natural_airflow(4.0), plant._natural_airflow(13.5))


STAGE = {s: i for i, s in enumerate(point("ups_charge_stage")["states"])}


class ChargeStageTests(unittest.TestCase):
    """UPS-101.CHST and UPS-101.IB, from the charger model: BOOST below the
    gassing charge is visibly charging (BULK), not overcharging."""

    def stage(self, plant):
        return point("ups_charge_stage")["states"][plant.get("ups_charge_stage")]

    def test_boost_at_85_percent_is_charging_and_at_100_is_overcharging(self):
        plant, clock, changes = make_plant(**QUIET)
        self.assertEqual((self.stage(plant), plant.get("ups_battery_current")), ("FLOAT", 0.02))
        plant.write("ups_charge_mode", 1, actor="external", protocol="modbus", source_ip="203.0.113.70")
        # full on BOOST: held at 57.6 V, the overcharge's heat over that voltage
        self.assertEqual(self.stage(plant), "BOOST")
        self.assertAlmostEqual(plant.get("ups_battery_current"), 0.17, delta=0.005)
        change = of(changes, "ups_charge_stage")[-1]
        self.assertEqual((change.old, change.new, change.actor, change.source_ip, change.simulated),
                         (STAGE["FLOAT"], STAGE["BOOST"], "plant", "203.0.113.70", False))
        # at 85%: BULK, the charger's full 110 W at 50.6 V, no overcharge, so
        # BOOST heats the battery no more than FLOAT does
        plant.set_internal("ups_battery", 85.0)
        self.assertEqual(self.stage(plant), "BULK")
        self.assertAlmostEqual(plant.get("ups_battery_current"), 2.17, delta=0.005)
        boost_heat = plant._battery_heat(plant._tb)
        plant.write("ups_charge_mode", 0)
        self.assertEqual(self.stage(plant), "BULK")
        self.assertEqual(plant._battery_heat(plant._tb), boost_heat)
        plant.write("ups_charge_mode", 1)
        # from the gassing charge on, ABSORPTION: the overcharge flows
        plant.set_internal("ups_battery", 95.0)
        self.assertEqual(self.stage(plant), "ABSORPTION")
        self.assertGreater(plant._battery_heat(plant._tb)[0], boost_heat[0])
        # full again: BOOST
        self.assertIsNotNone(run_until(plant, clock, lambda: plant.get("ups_battery") >= 100.0, 900))
        self.assertEqual(self.stage(plant), "BOOST")

    def test_the_other_stages_and_the_signed_current(self):
        plant, clock, changes = make_plant(**QUIET)
        plant.set_grid(0)
        self.assertEqual(self.stage(plant), "DISCHARGING")
        # the load over the battery's rest voltage at full: about -8.0 A
        self.assertAlmostEqual(plant.get("ups_battery_current"), -409.96 / 51.12, delta=0.01)
        change = of(changes, "ups_charge_stage")[-1]
        self.assertEqual((change.new, change.actor, change.simulated), (STAGE["DISCHARGING"], "plant", True))
        run(plant, clock, 60)
        plant.set_grid(1)
        self.assertEqual(self.stage(plant), "ABSORPTION")             # recharging above the gassing charge
        self.assertGreater(plant.get("ups_battery_current"), 2.0)
        # a self-test discharges with the charger still running: the net current
        plant.write("ups_test", 1)
        self.assertEqual(self.stage(plant), "DISCHARGING")
        self.assertLess(plant.get("ups_battery_current"), -5.0)
        plant.write("ups_test", 0)
        # no battery behind the charger (it has failed): OFF, no current
        plant._failed = True
        plant._update_supply()
        self.assertEqual((self.stage(plant), plant.get("ups_battery_current")), ("OFF", 0.0))
        # a runaway on BOOST: the charger driving it
        runaway, clock, _ = make_plant(**QUIET)
        runaway.write("ups_charge_mode", 1)
        runaway._tb = CFG["physics"]["battery_runaway_temp"] + 2.0
        run(runaway, clock, 2)
        self.assertEqual(self.stage(runaway), "CURRENT LIMIT")
        self.assertGreater(runaway.get("ups_battery_current"), 4.0)
        # the plant's own
        for name in ("ups_charge_stage", "ups_battery_current"):
            with self.assertRaises(PlantError):
                plant.set_internal(name, 1)


DELAY_LEFT = "alarm_delay_left"
REFUSAL = {s: i for i, s in enumerate(point("ups_test_refusal")["states"])}
CDM_NO_POWER = point("cdm_state")["states"].index("NO POWER")


class ExitDelayTests(unittest.TestCase):
    """1.8.0-beta.2 (G36): AL-100 reads EXIT DELAY while the exit delay
    runs, and AS-100.XT (IR 22) counts the delay that is running down."""

    def arm(self, plant, **kw):
        plant.write("alarm_armed", 0)
        plant.write("alarm_armed", 1, **kw)

    def test_arming_reads_exit_delay_and_counts_it_down(self):
        plant, clock, changes = make_plant()
        delay = point("alarm_exit_delay")["default"]
        self.arm(plant, actor="external", protocol="modbus", source_ip="198.51.100.4", simulated=False)
        self.assertEqual((plant.get("alarm_state"), plant.get(DELAY_LEFT)), (ALARM_EXIT_DELAY, delay))
        run(plant, clock, 10)
        self.assertEqual(plant.get(DELAY_LEFT), delay - 10)
        run(plant, clock, delay - 10)
        self.assertEqual((plant.get("alarm_state"), plant.get(DELAY_LEFT)), (ALARM_NORMAL, 0))
        # the start and the end, each attributed to the arming; no siren
        self.assertEqual([(c.old, c.new, c.source_ip, c.simulated) for c in of(changes, "alarm_state")],
                         [(ALARM_NORMAL, ALARM_EXIT_DELAY, "198.51.100.4", False),
                          (ALARM_EXIT_DELAY, ALARM_NORMAL, "198.51.100.4", False)])
        self.assertEqual(of(changes, "siren"), [])
        self.assertEqual(of(changes, DELAY_LEFT), [])                 # a reading: silent

    def test_a_disarm_or_maintenance_ends_it_and_maintenance_off_resumes_it(self):
        plant, clock, changes = make_plant()
        self.arm(plant)
        run(plant, clock, 5)
        plant.write("alarm_armed", 0, source_ip="192.0.2.9")
        self.assertEqual((plant.get("alarm_state"), plant.get(DELAY_LEFT)), (ALARM_NORMAL, 0))
        self.assertEqual(of(changes, "alarm_state")[-1].source_ip, "192.0.2.9")
        self.arm(plant)
        plant.write("maintenance_mode", 1)
        self.assertEqual(plant.get("alarm_state"), ALARM_NORMAL)
        run(plant, clock, 5)
        plant.write("maintenance_mode", 0)                            # still within the delay
        self.assertEqual(plant.get("alarm_state"), ALARM_EXIT_DELAY)
        self.assertEqual(plant.get(DELAY_LEFT), point("alarm_exit_delay")["default"] - 5)

    def test_a_tamper_during_it_is_an_intrusion_and_an_exit_delay_of_0_none(self):
        plant, clock, _ = make_plant()
        self.arm(plant)
        plant.set_internal("tamper", 1)
        self.assertEqual((plant.get("alarm_state"), plant.get("siren"), plant.get(DELAY_LEFT)),
                         (ALARM_INTRUSION, 1, 0))
        quick, _, changes = make_plant()
        quick.write("alarm_exit_delay", 0)
        self.arm(quick)
        self.assertNotIn(ALARM_EXIT_DELAY, [c.new for c in of(changes, "alarm_state")])

    def test_the_entry_delay_counts_down_too(self):
        plant, clock, _ = make_plant()
        plant.set_internal("service_door_closed", 0)                  # armed at start: no exit delay
        self.assertEqual((plant.get("alarm_state"), plant.get(DELAY_LEFT)),
                         (ALARM_ENTRY_DELAY, point("alarm_entry_delay")["default"]))
        run(plant, clock, 12)
        self.assertEqual(plant.get(DELAY_LEFT), point("alarm_entry_delay")["default"] - 12)
        plant.write("alarm_armed", 0)
        self.assertEqual(plant.get(DELAY_LEFT), 0)

    def test_the_new_points_are_the_plants_own(self):
        plant, _, _ = make_plant()
        for name in (DELAY_LEFT, "ups_test_refusal", "mains_breaker_failed", "mains_breaker_tripped"):
            with self.assertRaises(PlantError, msg=name):
                plant.set_internal(name, 1)
            with self.assertRaises(PlantError, msg=name):
                plant.write(name, 1)


class TestRefusalTests(unittest.TestCase):
    """1.8.0-beta.2 (G06): UPS-101.TRSN (IR 21), why UPS-101 refused its
    last self-test; NONE once a test runs."""

    def refused(self, plant, ip="203.0.113.50"):
        self.assertIsNone(plant.write("ups_test", 1, protocol="modbus", source_ip=ip))
        self.assertEqual((plant.get("ups_test"), plant.get("ups_test_result")), (0, TRES["REFUSED"]))
        return plant.get("ups_test_refusal")

    def test_each_reason(self):
        plant, clock, changes = make_plant(**QUIET)
        plant.set_grid(0)
        self.assertEqual(self.refused(plant), REFUSAL["ON BATTERY"])
        change = of(changes, "ups_test_refusal")[-1]
        self.assertEqual((change.actor, change.source_ip, change.simulated), ("plant", "203.0.113.50", False))
        # the reason comes before the result, as the card reports them
        self.assertLess(changes.index(change), changes.index(of(changes, "ups_test_result")[-1]))
        plant.set_grid(1)
        plant.write("ups_output_enable", 0)
        self.assertEqual(self.refused(plant), REFUSAL["OUTPUT OFF"])
        plant.write("ups_output_enable", 1)
        plant.set_internal("ups_battery", 5.0)
        self.assertEqual(self.refused(plant), REFUSAL["AT CUT-OFF"])
        plant.set_internal("ups_battery", 100.0)
        plant._failed = True
        self.assertEqual(self.refused(plant), REFUSAL["NO BATTERY"])
        plant._failed = False
        # a test that runs clears it
        plant.write("ups_test", 1)
        self.assertEqual((plant.get("ups_test"), plant.get("ups_test_refusal")), (1, REFUSAL["NONE"]))


class PowerLossDisplayTests(unittest.TestCase):
    """1.8.0-beta.2 (G38, G50): with UPS-101's output off CDM-101 reads NO
    POWER (IR 7) and ATM-001.TSD clears; both come back from the power."""

    def test_the_dispenser_reads_no_power_and_its_state_comes_back(self):
        plant, clock, changes = make_plant(**QUIET)
        plant.set_internal("cdm_state", 1, actor="cdm")               # picking
        plant.write("ups_output_enable", 0, protocol="modbus", source_ip="192.0.2.66")
        self.assertEqual(plant.get("cdm_state"), CDM_NO_POWER)
        change = of(changes, "cdm_state")[-1]
        self.assertEqual((change.actor, change.source_ip, change.simulated), ("plant", "192.0.2.66", False))
        # what the dispenser sets meanwhile is kept for the power's return
        self.assertIsNone(plant.set_internal("cdm_state", 0, actor="cdm"))
        self.assertEqual(plant.get("cdm_state"), CDM_NO_POWER)
        plant.write("ups_output_enable", 1)
        self.assertEqual(plant.get("cdm_state"), 0)
        plant.set_internal("cdm_state", 1, actor="cdm")
        plant.write("ups_output_enable", 0)
        plant.write("ups_output_enable", 1)
        self.assertEqual(plant.get("cdm_state"), 1)                   # where it stopped
        # the pick motor with it: the rest's 410 W and its 85
        self.assertAlmostEqual(plant.get("power_draw"), 410 + CFG["physics"]["pick_motor_w"], delta=1)

    def test_a_thermal_shutdown_clears_with_the_power(self):
        plant, clock, changes = make_plant(**QUIET)
        plant.set_internal("enclosure_temp", 32.0)
        run(plant, clock, 1)
        self.assertEqual(plant.get("atm_thermal_shutdown"), 1)
        plant.write("ups_output_enable", 0, protocol="modbus", source_ip="192.0.2.66")
        self.assertEqual((plant.get("atm_thermal_shutdown"), plant.get("atm_pc_state")), (0, PC_OFF))
        cleared = of(changes, "atm_thermal_shutdown")[-1]
        self.assertEqual((cleared.new, cleared.source_ip), (0, "192.0.2.66"))
        # power back while still hot: the boot decides afresh, and shuts down again
        plant.write("ups_output_enable", 1)
        self.assertEqual((plant.get("atm_thermal_shutdown"), plant.get("atm_pc_state")), (1, PC_OFF))


if __name__ == "__main__":
    unittest.main()
