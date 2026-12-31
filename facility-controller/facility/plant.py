# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Shared plant model for the facility controller.

One Plant instance is the single source of truth behind Modbus, BACnet and
MQTT. Protocol front ends read it with get()/snapshot() and change it with
write(); everything that changes (commands, setpoints, status, alarms) is
reported to listeners as a Change. Slowly drifting sensor values are updated
silently and reported by telemetry instead, otherwise every tick would emit
events.

Every point is either an input (a command, a setpoint, a contact the baseline
or an outside client sets) or derived from the inputs by the physics below,
with every number taken from config/facility.yaml:

  supply       the mains (EA-101, ET-101) is present while the Mars grid is up
               and the incoming breaker CB-101 is closed: two independent
               causes. UPS-101 carries the load on battery while the mains is
               out, and during a self-test (UPS-101.TEST, for UPS-101.TDUR
               seconds, ending early at the cut-off); its charge falls with
               what the load draws, from what the battery can deliver at its
               own temperature (UPS-101.TB: a little more warm, less cold)
               and state of health (UPS-101.SOH, which heat wears down), and
               rises with the charger whenever the mains is present. The
               charger's stage and the battery's current are UPS-101.CHST
               and UPS-101.IB. The output (UPS-101.OUT)
               is on while UPS-101.ENA is ON, the emergency power off input
               (UPS-101.EPO, closed by SIS-01's XY-401A) is not active, and
               the mains is present or the battery is above its cut-off
               (UPS-101.LBCO); once the battery reaches the cut-off on battery
               it stays off until the mains returns. With the output off the
               load goes dead: no fan, no draw, no heat, the camera and
               ATM-001's PC are off. UPS-101.RT is the minutes left to the
               cut-off at the present load: 0 with no battery or none left
               above the cut-off, the display's high end with no load.
               UPS-101.TRES is how the last self-test ended, and UPS-101.TRSN
               why the card refused one. CB-101 is trip-free: PLC-01 raises
               CB-101.FTC when a close command is not followed within
               timing.breaker_close_feedback_seconds, and its bell alarm
               (CB-101.TRP) reads TRIPPED once the shunt coil has opened it.
               CDM-101 reads NO POWER while the output is off.
  power        JT-101 reads the base load, FAN-101 by the fan affinity law
               (power rises with the cube of speed), the camera, and the
               dispenser's pick motor while it runs, plus the meter's noise;
               0 W unpowered. ATM-001's PC (atm_pc_w of the base load) draws
               nothing while it is off with power present (shut down for
               heat), and its full share while it boots. The noise is the
               meter's: the battery's drain and heat use the load itself.
  temperature  the enclosure is a heat balance: the powered equipment inside
               it, UPS-101's own losses (standby, line or inverter, charger)
               and the heat the battery gives off by its own temperature are
               carried away by the air from the plant room (a natural draught
               that grows with the enclosure's rise over the room, FAN-101 and
               the open enclosure door). TT-101 reads that air with its noise;
               the noise never enters the air itself. TIC-101 drives FAN-101
               to hold the setpoint; TAH-101 alarms above over_temperature.
  ATM PC       ATM-001.PC is OFF while the UPS output is off, and boots for
               timing.atm_boot_seconds when its power returns. It shuts itself
               down at atm_shutdown_temp (ATM-001.TSD), and boots once the
               enclosure has cooled to atm_restart_temp; a power loss clears
               ATM-001.TSD, and the next boot decides afresh. While it is not UP
               ATM-001.MODE reads NOT REPORTING and a report on atm/status is
               not believed; once it is UP the mode stays NOT REPORTING until
               the PC reports again. The dispenser takes no command without
               power or in a thermal shutdown.
  humidity     the enclosure's air is plant-room air, so its moisture is the
               room's and its relative humidity falls as it warms (Magnus).
  alarm panel  zones are programmed per point (alarm_zone): the entry route
               starts the entry delay, which runs to its end unless the alarm
               is disarmed or maintenance mode is entered; interior zones
               follow it (delayed while it runs, instant otherwise); 24-hour
               zones are instant, armed or not. Arming runs an exit delay
               (AL-100 EXIT DELAY), and AS-100.XT counts the delay down.
               Intrusion latches, sounds the siren, and sounds it again when
               another zone opens. Maintenance mode suppresses everything.
  battery      with UPS-101.TB configured, UPS-101's battery has a temperature
               of its own: the heat of charging, of gassing on FLOAT or BOOST
               (UPS-101.CHG, doubling every battery_heat_doubling_degc), of
               discharging and of a thermal runaway, against what it gives to
               the enclosure through a conductance that grows with FAN-101.
               What it gives the enclosure receives, every tick, so a hot
               battery keeps heating the enclosure after its charger stops. At
               battery_runaway_temp the lead-acid battery runs away on its
               charge current: it heats itself while the charger runs, and
               cutting the charger stops it; at battery_vent_temp it vents
               (UPS-101.BFLT FAILED, smoke into the plant room). Time at
               temperature above battery_heat_reference_temp wears its state
               of health down. The battery is unavailable while BI-101 is open
               or it has failed: no charge, no discharge, the load drops with
               the mains.
  SIS-01       with a sis section, the safety controller (sis.py) scans once a
               tick after the physics, and its outputs move the final
               elements after PLC-01's: XY-301A permits the charger, BI-101
               follows XY-301B, XY-401A opens CB-101 (which cannot close while
               it is energised) and closes UPS-101's emergency power off
               input (UPS-101.EPO), XY-401B empties SUP-401. SIS-01 reads the
               plant only through its transmitters: no PLC-01 state reaches
               its logic.

Each tick: the physics; the battery, the plant room's smoke and SIS-01's field
signals; SIS-01's scan; the final elements and the supply; the timers and the
alarm panel.

A change the plant derives (an alarm, the siren, the over-temperature alarm,
the UPS changing over, the ATM's thermal shutdown, ATM-001.PC, ATM-001.MODE as
the PC goes quiet) is reported with the plant as its actor, and with the
source address and simulated flag of the change that caused it, so an alarm
an outside client caused is not mistaken for the container's own activity.
EA-101 is a measurement of its inputs, so a change of it carries its cause's
actor too: utility for the grid, or whoever switched CB-101. EA-101 and ET-101
change together, and the load's fan, draw and runtime are back the moment the
UPS output is.
"""

import math
import random
import threading
import time
from collections import OrderedDict, namedtuple

from . import sis as sismod

# One reported change. actor says who or what caused it (an external client,
# the baseline service visit, or the plant itself); protocol says how it
# arrived (modbus, bacnet, mqtt, local, internal). detail, for SIS-01's
# points, is the state_change operation and value the observer reports.
Change = namedtuple(
    "Change", "point old new actor protocol source_ip simulated detail", defaults=(None,))

# What caused a change, kept per point so that what the plant derives from it
# can carry its source address and simulated flag. at is the plant's clock.
Cause = namedtuple("Cause", "actor protocol source_ip simulated at")
PLANT_CAUSE = Cause("plant", "internal", None, True, None)

ALARM_NORMAL = 0
ALARM_ENTRY_DELAY = 1
ALARM_INTRUSION = 2
# Arming runs the exit delay: AL-100 reads EXIT DELAY until it ends, and the
# entry route and interior zones are not watched meanwhile.
ALARM_EXIT_DELAY = 3
ALARM_NAMES = {ALARM_NORMAL: "normal", ALARM_ENTRY_DELAY: "entry_delay",
               ALARM_INTRUSION: "intrusion", ALARM_EXIT_DELAY: "exit_delay"}
# AS-100.XT: the seconds left of the delay that is running (exit or entry).
DELAY_LEFT_POINT = "alarm_delay_left"

# Alarm zone types, as a panel's installer programs them (alarm_zone on a
# point in facility.yaml). A zone is open while its point is not at its
# default, its normal state.
ZONE_ENTRY = "entry"           # the entry route: starts the entry delay
ZONE_FOLLOWER = "follower"     # interior: delayed only while the entry delay runs
ZONE_24_HOUR = "24_hour"       # instant, armed or not (a tamper switch)
ZONE_TYPES = (ZONE_ENTRY, ZONE_FOLLOWER, ZONE_24_HOUR)

# The panel inputs a written change can come through. An alarm is attributed
# to the latest outside change among them and the zones that tripped it.
PANEL_INPUTS = ("alarm_armed", "maintenance_mode", "alarm_entry_delay",
                "alarm_exit_delay")
# The inputs that can raise the enclosure's temperature.
THERMAL_INPUTS = ("temp_setpoint", "fan_override")
# The Mars grid behind CB-101. It is not a point (EA-101 measures the supply
# behind the breaker); the baseline's utility outage moves it with set_grid().
# Its cause is kept under this name, with the points'.
GRID = "grid"
MAINS_INPUTS = (GRID, "mains_breaker")
# The inputs UPS-101 answers at once: a change to any of them is the cause of
# what the UPS does in response. UPS-101.EPO is the emergency power off input
# SIS-01's XY-401A closes.
SUPPLY_INPUTS = MAINS_INPUTS + ("ups_output_enable", "ups_test", "ups_low_cutoff",
                                "ups_battery", "ups_epo")
# ATM-001's PC (ATM-001.PC's states): off (no power, or shut down for heat),
# booting, or up.
PC_OFF, PC_BOOTING, PC_UP = "OFF", "BOOTING", "UP"
# UPS-101.TRES's states: how the last self-test ended.
TEST_NONE, TEST_PASSED, TEST_FAILED, TEST_ABORTED, TEST_REFUSED = (
    "NONE", "PASSED", "FAILED", "ABORTED", "REFUSED")
# UPS-101.TRSN, why the card refused the last self-test, and its states.
REFUSAL_POINT = "ups_test_refusal"
REFUSAL_NONE, REFUSAL_ON_BATTERY, REFUSAL_OUTPUT_OFF, REFUSAL_NO_BATTERY, REFUSAL_CUTOFF = (
    "NONE", "ON BATTERY", "OUTPUT OFF", "NO BATTERY", "AT CUT-OFF")
# CB-101's failed-to-close discrepancy (PLC-01's) and its bell alarm contact.
BREAKER_FAILED_POINT, BREAKER_TRIPPED_POINT = "mains_breaker_failed", "mains_breaker_tripped"
# CDM-101's state as PLC-01 reports it, and the state it reads while the
# dispenser has no power.
CDM_POINT, CDM_NO_POWER = "cdm_state", "NO POWER"
# UPS-101.RT when nothing limits it (no load): its display's high end.
DEFAULT_RUNTIME_HIGH = 120
# UPS-101.CHST's states, the charger's stage as UPS-101's network card
# reports it: OFF (the charger not running), BULK (charging, no overcharge
# yet), ABSORPTION (charging, the overcharge flowing), FLOAT or BOOST (full,
# held at that mode's voltage), DISCHARGING (the battery carrying the load)
# and CURRENT LIMIT (the charger driving a runaway).
STAGE_OFF, STAGE_BULK, STAGE_ABSORPTION, STAGE_FLOAT, STAGE_BOOST, STAGE_DISCHARGING, STAGE_LIMIT = (
    "OFF", "BULK", "ABSORPTION", "FLOAT", "BOOST", "DISCHARGING", "CURRENT LIMIT")
STAGE_POINT, CURRENT_POINT, HEALTH_POINT = "ups_charge_stage", "ups_battery_current", "ups_battery_health"
# What the charge stage follows besides the charge itself: a change of one of
# these within timing.thermal_cause_seconds is the cause of a stage change.
CHARGE_INPUTS = ("ups_charge_mode", "ups_charger", "ups_on_battery", "battery_isolator",
                 "ups_battery_fault")

WRITABLE_KINDS = ("command", "setpoint")

# Saturation vapour pressure over water (Magnus formula, WMO coefficients):
# hPa, dimensionless, degC. Properties of water, not of the plant.
MAGNUS_HPA, MAGNUS_B, MAGNUS_C = 6.112, 17.62, 243.12

DEFAULT_TIMING = {
    "strike_release_seconds": 10, "siren_test_seconds": 5,
    # how many times a latched intrusion sounds the siren again (0: never)
    "siren_resound_limit": 3,
    # how long a write to the setpoint or the fan override is held to have
    # caused an over-temperature alarm
    "thermal_cause_seconds": 600,
    # ATM-001's PC boots for this long after a thermal shutdown
    "atm_boot_seconds": 45,
    # PLC-01 raises CB-101.FTC when a close command is not followed by the
    # breaker's auxiliary contact within this long
    "breaker_close_feedback_seconds": 2,
}
# The plant's physical model (see _physics). config/facility.yaml sets every
# one of these; they are here so that a trimmed config still loads.
DEFAULT_PHYSICS = {
    "over_temperature": 30.0, "over_temperature_clear_band": 1.0,
    "fan_min_speed": 5, "fan_gain": 20.0,
    "plant_room_temp": 18.0, "plant_room_rh": 57.64,
    "enclosure_heat_rise": 2.6721, "nominal_heat_w": 402.8,
    "natural_airflow": 0.125, "natural_rise_ref": 13.5,
    "natural_airflow_min": 0.05, "natural_airflow_max": 0.30, "door_open_airflow": 1.0,
    "thermal_time_constant": 36.0,
    "temperature_noise": 0.01, "humidity_noise": 0.05,
    "base_load_w": 367.0, "fan_rated_w": 60.0, "camera_w": 30.0,
    "pick_motor_w": 85.0, "power_noise_w": 3.0,
    "ups_capacity_wh": 386.0, "ups_charge_w": 100.0,
    # UPS-101's own losses, which heat the enclosure it sits in
    "ups_standby_w": 10.0, "ups_line_efficiency": 0.97, "ups_charger_efficiency": 0.88,
    "ups_inverter_efficiency": 0.88,
    # the share of its capacity the battery can deliver at its own
    # temperature (degC, share), linear between, flat beyond the ends
    "battery_capacity_table": ((-15.0, 0.65), (0.0, 0.85), (25.0, 1.0), (40.0, 1.02)),
    "battery_ageing_lab_percent_per_hour": 5.0,
    # the string's voltages, for its current (UPS-101.IB)
    "battery_cells": 24, "battery_ocv_empty": 1.98, "battery_ocv_span": 0.15,
    "battery_float_v_per_cell": 2.27, "battery_boost_v_per_cell": 2.40,
    "atm_shutdown_temp": 31.5, "atm_restart_temp": 28.0, "atm_pc_w": 250.0,
    "mains_voltage": 230.0, "mains_voltage_noise": 0.4,
    # UPS-101's battery and the plant room's smoke (see _battery)
    "battery_heat_capacity_j_per_k": 450.0,
    "battery_cooling_still_w_per_k": 2.5, "battery_cooling_fan_w_per_k": 3.0,
    "battery_float_heat_w": 1.5, "battery_boost_heat_w": 12.0,
    "battery_heat_reference_temp": 25.0, "battery_heat_doubling_degc": 10.0,
    "battery_gassing_soc": 90.0, "battery_charge_loss": 0.10, "battery_discharge_loss": 0.04,
    "battery_runaway_temp": 60.0, "battery_runaway_heat_w": 150.0,
    "battery_vent_temp": 70.0, "battery_vent_seconds": 120.0,
    "battery_temp_noise": 0.02, "battery_replacement_soc": 100.0,
    "smoke_vent_rate": 0.2, "smoke_clear_seconds": 300.0, "heat_detector_coupling": 0.1,
}
# Physics values that divide or scale the model: each must be greater than 0.
POSITIVE_PHYSICS = ("enclosure_heat_rise", "nominal_heat_w", "natural_airflow",
                    "natural_rise_ref", "natural_airflow_min", "natural_airflow_max",
                    "thermal_time_constant", "ups_capacity_wh", "plant_room_rh",
                    "over_temperature_clear_band", "battery_heat_capacity_j_per_k",
                    "battery_cooling_still_w_per_k", "battery_heat_doubling_degc",
                    "battery_vent_seconds", "smoke_clear_seconds", "battery_replacement_soc",
                    "battery_cells", "battery_ocv_empty", "battery_float_v_per_cell",
                    "battery_boost_v_per_cell")
# Physics values that may be 0 (a noise, a load, a rate) but not negative.
NON_NEGATIVE_PHYSICS = ("door_open_airflow", "temperature_noise", "humidity_noise",
                        "base_load_w", "fan_rated_w", "camera_w", "pick_motor_w",
                        "power_noise_w", "ups_charge_w", "mains_voltage",
                        "mains_voltage_noise", "fan_min_speed", "fan_gain",
                        "atm_pc_w", "battery_cooling_fan_w_per_k",
                        "battery_float_heat_w", "battery_boost_heat_w", "battery_runaway_heat_w",
                        "battery_temp_noise", "smoke_vent_rate", "battery_gassing_soc",
                        "ups_standby_w", "battery_ageing_lab_percent_per_hour", "battery_ocv_span")
# Physics values that are temperatures: any number.
TEMPERATURE_PHYSICS = ("over_temperature", "plant_room_temp", "atm_shutdown_temp", "atm_restart_temp",
                       "battery_heat_reference_temp", "battery_runaway_temp", "battery_vent_temp")
# Physics values that are fractions: 0 to 1.
FRACTION_PHYSICS = ("battery_charge_loss", "battery_discharge_loss", "heat_detector_coupling")
# Efficiencies: above 0 and at most 1.
EFFICIENCY_PHYSICS = ("ups_line_efficiency", "ups_charger_efficiency", "ups_inverter_efficiency")
# Physics values that are a charge: at most 100 (%). The battery gasses only
# above battery_gassing_soc, so it must be below 100.
PERCENT_PHYSICS = (("battery_gassing_soc", False), ("battery_replacement_soc", True))
# Pairs that must be in order, the first below the second. The enclosure
# cools towards the plant room, so ATM-001's PC could never boot again after a
# thermal shutdown if the plant room were not cooler than atm_restart_temp. A
# battery vents after its runaway, not before.
ORDERED_PHYSICS = (("natural_airflow_min", "natural_airflow_max"),
                   ("atm_restart_temp", "atm_shutdown_temp"),
                   ("plant_room_temp", "atm_restart_temp"),
                   ("battery_runaway_temp", "battery_vent_temp"))
# The battery's points: with UPS-101.TB configured the battery model runs,
# with or without SIS-01.
BATTERY_POINT = "ups_battery_temp"
# Points only the plant changes: set_internal refuses them, as write() does
# every read-only point.
PLANT_OWNED = ("battery_isolator", "ups_charger", "ups_battery_fault", "ups_battery_temp",
               "sis_mode", "sis_cpu_switch", "atm_pc_state", "ups_test_result", "ups_epo",
               STAGE_POINT, CURRENT_POINT, HEALTH_POINT, REFUSAL_POINT, BREAKER_FAILED_POINT,
               BREAKER_TRIPPED_POINT, DELAY_LEFT_POINT)
# The dispenser's pick motor runs while it is picking (DISPENSING) or purging
# (PURGING) notes; these are CDM-101's state values.
CDM_MOTOR_STATES = (1, 3)


class PlantError(Exception):
    """Raised for a write the plant refuses (unknown or read-only point)."""


def _number(value):
    return (not isinstance(value, bool) and isinstance(value, (int, float))
            and math.isfinite(value))


def _check_capacity_table(table):
    """battery_capacity_table: one or more [degC, share] pairs, the
    temperatures rising, every share greater than 0."""
    good = isinstance(table, (list, tuple)) and len(table) >= 1
    last = None
    for row in table if good else ():
        if (not isinstance(row, (list, tuple)) or len(row) != 2 or not _number(row[0])
                or not _number(row[1]) or row[1] <= 0 or (last is not None and row[0] <= last)):
            good = False
            break
        last = row[0]
    if not good:
        raise ValueError("physics.battery_capacity_table must be one or more [degC, share] pairs, "
                         "the temperatures rising and every share greater than 0, got %r" % (table,))


def check_physics(physics):
    """Raise ValueError for a physics value the model cannot use."""
    for key in POSITIVE_PHYSICS:
        if key in physics and (not _number(physics[key]) or physics[key] <= 0):
            raise ValueError("physics.%s must be a number greater than 0, got %r"
                             % (key, physics[key]))
    for key in NON_NEGATIVE_PHYSICS:
        if key in physics and (not _number(physics[key]) or physics[key] < 0):
            raise ValueError("physics.%s must be a number of 0 or more, got %r"
                             % (key, physics[key]))
    for key in TEMPERATURE_PHYSICS:
        if key in physics and not _number(physics[key]):
            raise ValueError("physics.%s must be a number, got %r" % (key, physics[key]))
    for key in EFFICIENCY_PHYSICS:
        if key in physics and (not _number(physics[key]) or not 0 < physics[key] <= 1):
            raise ValueError("physics.%s must be a number greater than 0 and at most 1, got %r"
                             % (key, physics[key]))
    if "battery_capacity_table" in physics:
        _check_capacity_table(physics["battery_capacity_table"])
    for key in FRACTION_PHYSICS:
        if key in physics and (not _number(physics[key]) or not 0 <= physics[key] <= 1):
            raise ValueError("physics.%s must be a number from 0 to 1, got %r" % (key, physics[key]))
    for key, inclusive in PERCENT_PHYSICS:
        if key in physics and _number(physics[key]) and (physics[key] > 100 or (physics[key] == 100
                                                                                 and not inclusive)):
            raise ValueError("physics.%s must be %s 100 (%%), got %r"
                             % (key, "at most" if inclusive else "below", physics[key]))
    # Relations between values: a value left out is the default
    merged = dict(DEFAULT_PHYSICS, **physics)
    for low, high in ORDERED_PHYSICS:
        if (low in physics or high in physics) and not merged[low] < merged[high]:
            raise ValueError("physics.%s (%r) must be below physics.%s (%r)"
                             % (low, merged[low], high, merged[high]))
    if ("atm_pc_w" in physics or "base_load_w" in physics) \
            and merged["atm_pc_w"] > merged["base_load_w"]:
        raise ValueError("physics.atm_pc_w (%r) is part of physics.base_load_w (%r), so it "
                         "cannot be more" % (merged["atm_pc_w"], merged["base_load_w"]))
    return physics


def coerce(point, value):
    """Convert value to the point's type and clamp it to its limits. A
    writable float is stored at the resolution of its Modbus register (0.1
    for a x10 register), rounded half up, so every protocol holds the same
    value: a BACnet or MQTT write of 22.25 is stored as 22.3."""
    kind = point.get("type", "float")
    if kind == "bool":
        return 1 if value else 0
    number = float(value)
    if not math.isfinite(number):
        # NaN would pass every limit check and spread through the physics.
        raise PlantError("not a finite number: %r" % value)
    lo, hi = point.get("minimum"), point.get("maximum")
    if lo is not None and number < lo:
        number = float(lo)
    if hi is not None and number > hi:
        number = float(hi)
    if kind == "int":
        return int(math.floor(number + 0.5))
    if point.get("kind") in WRITABLE_KINDS and point.get("modbus"):
        scale = point["modbus"].get("scale", 1)
        # the small offset keeps a value such as 22.35, stored in binary as
        # 22.34999..., rounding up as written
        number = math.floor(number * scale + 0.5 + 1e-9) / scale
    return number


def saturation_pressure(temp):
    """Saturation vapour pressure of water (hPa) at temp (degC)."""
    return MAGNUS_HPA * math.exp(MAGNUS_B * temp / (MAGNUS_C + temp))


def zone_types(points):
    """{point name: zone type} for the points programmed as alarm zones."""
    zones = OrderedDict()
    for point in points:
        zone = point.get("alarm_zone")
        if zone is None:
            continue
        if zone not in ZONE_TYPES:
            raise ValueError("%s: alarm_zone must be one of %s, got %r"
                             % (point.get("name"), ZONE_TYPES, zone))
        zones[point["name"]] = zone
    return zones


class Plant:
    PLANT_CAUSE = PLANT_CAUSE

    def __init__(self, points, timing=None, physics=None, rng=None,
                 clock=time.monotonic, sis=None, wall=time.time):
        """sis is config/facility.yaml's sis section: with one, the plant
        runs SIS-01; without one (None), there is no SIS-01 and its outputs
        read as energised for the supply (the charger permitted, BI-101
        closed). wall is the wall clock SIS-01 stamps its diagnostic buffer
        and mode changes with."""
        self.points = OrderedDict((p["name"], p) for p in points)
        self.timing = dict(DEFAULT_TIMING, **(timing or {}))
        self.physics = check_physics(dict(DEFAULT_PHYSICS, **(physics or {})))
        if sis is not None:
            sismod.check_sis(sis, points)
        self.sis_config = sis
        self._rng = rng or random.Random()
        self._clock = clock
        self._wall = wall
        self._lock = threading.RLock()
        self._listeners = []
        self._queue = []
        self._values = {name: (sismod.s7_value(p, p.get("default", 0)) if p.get("s7")
                               else coerce(p, p.get("default", 0)))
                        for name, p in self.points.items()}
        self._sis = None
        self._battery_model = BATTERY_POINT in self.points
        self._owned = {n for n in PLANT_OWNED if n in self.points}
        self._owned |= {n for n, p in self.points.items() if p.get("s7")}
        self._tb = None                 # the battery's temperature, kept to full precision
        # the enclosure's air temperature, the state TT-101 reads with its noise
        self._te = float(self._values["enclosure_temp"])
        self._soh = float(self._values.get(HEALTH_POINT, 100.0))   # the battery's state of health (%)
        self._runaway = False           # at or above battery_runaway_temp: it runs away on its charge
        self._failed = False            # the battery has vented (UPS-101.BFLT)
        self._vent_until = None         # the vent's smoke stops then
        self._vent_cause = None         # what the vent is attributed to
        self._smoke = 0.0               # the plant room's smoke at AT-401 (%/m)
        self._flux_w = 0.0              # the heat the battery gave the enclosure this tick (W)
        self._rest_heat = 0.0           # the battery's float heat at the shipped rest (W)
        self.ledger = {}                # the enclosure's heat balance of the last tick
        self._transmitter = {}          # SIS-01's field transmitters' readings
        self._cylinder_full = True      # SUP-401's agent
        self._release_was = 0           # XY-401B as the final elements last saw it
        self._zones = zone_types(points)
        self._changed = {}              # point -> Cause of its last change
        self._entry_deadline = None
        self._entry_cause = None
        self._exit_until = None
        self._exit_cause = None         # the arming that started the exit delay
        # AL-100 reads EXIT DELAY only where the config lists that state
        self._exit_state = self.state_value("alarm_state", "EXIT DELAY") == ALARM_EXIT_DELAY
        self._close_due = None          # CB-101: a refused close's feedback time ends then
        self._close_cause = None        # the close command PLC-01 is waiting on
        self._cdm_reported = None       # CDM-101's own state, held while it has no power
        self._siren_off_at = None
        self._strike_off_at = None
        self._resounds = 0
        self._last_tick = None
        self._grid = 1                  # the Mars grid behind CB-101
        self._test_until = None         # the end of a running UPS self-test
        self._test_cause = None         # what started it
        self._test_drain = None         # what started the latest self-test since the battery was full
        self._cutoff_off = False        # the UPS shut its output off at the cut-off
        self._pc = PC_UP                # ATM-001's PC (ATM-001.PC)
        self._boot_until = None
        self._boot_cause = None         # what started the boot under way
        self._draw_noise = 0.0          # JT-101's meter noise this tick (W)
        self._settle()
        if self._battery_model:
            self._settle_battery()
            self._rest_heat = self._rest_float_heat()
            self._update_load()          # UPS-101.IB with the battery's own temperature
        if sis is not None:
            self._read_field(noise=False)
            self._sis = sismod.SafetyController(self, sis, wall=wall)
            self._sis.start(self._clock())
            self._final_elements(self._clock())
        self._queue = []                 # the starting state is not a change
        self._changed = {}
        # the panel powers up quiet: whatever is open now has been seen
        self._seen = self._watched(self._clock())

    # -- reading -----------------------------------------------------------

    def add_listener(self, fn):
        """Register fn(change); called outside the plant lock, in order."""
        self._listeners.append(fn)

    def get(self, name):
        with self._lock:
            return self._values[name]

    def snapshot(self):
        with self._lock:
            return dict(self._values)

    def point(self, name):
        return self.points[name]

    def powered(self):
        """True while the UPS output supplies the load (UPS-101.OUT ON)."""
        with self._lock:
            return self._powered()

    def _powered(self):
        return bool(self._values["load_powered"])

    def _pc_up(self):
        """ATM-001's PC is running: it has power and is neither off nor
        booting."""
        return self._powered() and self._pc == PC_UP

    def state_value(self, name, state):
        """The value of a point's named state (from its states in config),
        or None if it has no such state."""
        states = self.points.get(name, {}).get("states") or []
        return states.index(state) if state in states else None

    # -- writing -----------------------------------------------------------

    def write(self, name, value, actor="external", protocol="local",
              source_ip=None, simulated=False):
        """A write from outside the plant. Returns the Change, or None if the
        value did not change. Raises PlantError for unknown or read-only
        points, which the protocol front ends turn into their own error."""
        point = self.points.get(name)
        if point is None:
            raise PlantError("unknown point %r" % name)
        if point.get("kind") not in WRITABLE_KINDS:
            raise PlantError("point %r is read-only" % name)
        if point.get("s7"):
            # SIS-01's settings and commands change only over S7 and at its
            # cabinet (sis_write, sis_download, sis_panel)
            raise PlantError("point %r is SIS-01's" % name)
        with self._lock:
            now = self._clock()
            change = self._set(name, value, actor, protocol, source_ip,
                               simulated)
            self._after_input(name, now, Cause(actor, protocol, source_ip, simulated, now))
        self._flush()
        return change

    def set_internal(self, name, value, actor="plant", protocol="internal",
                     simulated=True, source_ip=None):
        """A change made by the plant, a device in it or the baseline, allowed
        on any point, including read-only status such as a door contact.

        ATM-001.MODE set here is the PC's report (atm/status). EA-101 is
        measured behind CB-101, so setting it here sets the grid (set_grid).
        SIS-01's points and those the plant alone derives (BI-101,
        UPS-101.CHGR, UPS-101.BFLT, UPS-101.TB, UPS-101.EPO, UPS-101.TRES,
        ATM-001.PC) are refused: they change through the physics, SIS-01
        and replace_battery."""
        if name == "mains_ok":
            return self.set_grid(value, actor, protocol, source_ip, simulated)
        if name in self._owned:
            raise PlantError("point %r is the plant's own" % name)
        with self._lock:
            now = self._clock()
            cause = Cause(actor, protocol, source_ip, simulated, now)
            if name == "atm_mode" and not self._pc_up():
                # ATM-001's PC is on the UPS output, protects itself from
                # heat and boots after either: while it is not UP it reports
                # nothing, so a report now (a spoof, or a stale one) is
                # neither believed nor kept. Once it is UP the mode stays NOT
                # REPORTING until the PC itself reports.
                return None
            if name == CDM_POINT and self._cdm_reported is not None:
                # CDM-101 has no power: PLC-01 reads NO POWER, and the
                # dispenser's own state (a refill by hand, say) is kept for
                # when the power returns
                self._cdm_reported = coerce(self.points[name], value)
                return None
            change = self._set(name, value, actor, protocol, source_ip, simulated)
            self._after_input(name, now, cause)
        self._flush()
        return change

    def set_grid(self, up, actor="utility", protocol="internal", source_ip=None,
                 simulated=True):
        """The Mars grid behind CB-101 fails (up false) or returns: the
        baseline's utility outage. Returns the EA-101 Change it causes, or
        None (no change, or CB-101 is open, so the mains stays out)."""
        with self._lock:
            now = self._clock()
            up = 1 if up else 0
            change = None
            if up != self._grid:
                self._grid = up
                cause = Cause(actor, protocol, source_ip, simulated, now)
                self._changed[GRID] = cause
                start = len(self._queue)
                self._after_input(GRID, now, cause)
                change = next((c for c in self._queue[start:] if c.point == "mains_ok"), None)
        self._flush()
        return change

    @property
    def grid(self):
        """1 while the Mars grid is up (whatever CB-101 does)."""
        return self._grid

    # -- SIS-01 --------------------------------------------------------------
    #
    # Each method takes the plant's lock and calls the listeners after
    # releasing it, as write() does, so any thread may call it. A command acts
    # at once, outputs and final elements included; a setting takes effect at
    # the next scan.

    @property
    def sis(self):
        """The SafetyController, or None without a sis section."""
        return self._sis

    def _sis_call(self, fn, actor, protocol, source_ip, simulated):
        with self._lock:
            now = self._clock()
            result = fn(Cause(actor, protocol, source_ip, simulated, now), now)
            self._final_elements(now)
        self._flush()
        return result

    def sis_state(self):
        """A consistent snapshot for SIS-01's front ends (SafetyController.state),
        or None without SIS-01."""
        with self._lock:
            return self._sis.state() if self._sis is not None else None

    def sis_write(self, values, actor="external", protocol="s7", source_ip=None, simulated=False):
        """The DB2 and DB100 points of one S7 write request, {name: value} in
        item order, applied under one lock hold. Returns {name: result}: "ok"
        (a setting from the next scan, a command at once), "same" (a DB2 bit
        written with the value it has: no command), "key" (the key is in RUN;
        nothing done), "refused" (a reset or bypass SIS-01 refused, the
        reason in SIS-01.CMDR), "readonly" (a point SIS-01 owns: nothing
        done), "unknown"."""
        if self._sis is None:
            return {name: "unknown" for name in values}
        return self._sis_call(lambda cause, now: self._sis.write(values, cause),
                              actor, protocol, source_ip, simulated)

    def sis_download(self, values, actor="external", protocol="s7", source_ip=None, simulated=False):
        """DB100's work and load memory replaced at once; values maps every
        DB100 point to its value (one left out keeps its value). "ok"; "key"
        (the key not in PROGRAM: nothing done, 0xA244); "bad" for values
        None, a block that failed the S7 server's checks (0xA244)."""
        if self._sis is None:
            return "unknown"
        return self._sis_call(lambda cause, now: self._sis.download(values, cause),
                              actor, protocol, source_ip, simulated)

    def sis_control(self, request, actor="external", protocol="s7", source_ip=None, simulated=False):
        """request "stop", "warm" or "cold": "ok", "key" (the key not in
        PROGRAM; checked first, nothing done), "switch" (a restart with the
        CPU switch at STOP), "already" (no change; answered success)."""
        if self._sis is None:
            return "unknown"
        if request not in ("stop", "warm", "cold"):
            raise ValueError("unknown request %r" % (request,))
        return self._sis_call(lambda cause, now: self._sis.control(request, cause, now),
                              actor, protocol, source_ip, simulated)

    def sis_panel(self, control, sif=None, value=None, actor="hmi", protocol="local",
                  source_ip=None, simulated=False):
        """The cabinet. control "status" (nothing changes; reason is
        {"key": ..., "cpu_switch": ...}), "key" (value "RUN", "PROGRAM" or
        "REMOTE"), "cpu" (value "RUN" or "STOP"), "reset" (sif "SIF-1" or
        "SIF-2"), "bypass" (sif, value True for the BYPASS pushbutton, False
        for NORMAL). (result, reason): ("done", None or the status),
        ("refused", "cause present" | "not tripped" | "key in RUN" |
        "cpu not in RUN"), ("rejected", "bad request")."""
        if self._sis is None:
            return "rejected", "bad request"
        if control == "status":
            with self._lock:
                return self._sis.panel("status", None, None, None, self._clock())
        return self._sis_call(lambda cause, now: self._sis.panel(control, sif, value, cause, now),
                              actor, protocol, source_ip, simulated)

    def sis_inject(self, name, value, actor="proof-test", simulated=True):
        """The proof test's loop calibrator on a sensor's loop; value None
        takes it off."""
        if self._sis is None:
            return None
        return self._sis_call(lambda cause, now: self._sis.inject(name, value, cause),
                              actor, "local", None, simulated)

    def sis_proof_check(self, sif, actor="proof-test", simulated=True):
        """Whether sif may be proof-tested now: not while it is tripped or in
        demand, when the test is recorded not made (0xA254). True if it may."""
        if self._sis is None:
            return False
        return self._sis_call(lambda cause, now: self._sis.proof_check(sif),
                              actor, "local", None, simulated)

    def sis_proof_begin(self, sif, injections, min_left, actor="proof-test", simulated=True):
        """A proof test's injections ({sensor: value}) into sif's loops, made
        only if sif is not tripped or in demand (otherwise the test is
        recorded not made, 0xA254) and reads bypassed with no limit or at
        least min_left seconds left (otherwise aborted, 0xA253). True if
        injected."""
        if self._sis is None:
            return False
        return self._sis_call(lambda cause, now: self._sis.proof_begin(sif, injections, min_left, cause),
                              actor, "local", None, simulated)

    def sis_proof_end(self, sif, actor="proof-test", simulated=True):
        """The injections off, and the result recorded in the diagnostic
        buffer: "passed" (0xA251), "failed" (0xA252) or "aborted" (0xA253,
        also for a CPU that stopped during the hold). "aborted" with nothing
        more recorded when the begin was refused (0xA253 or 0xA254 then)."""
        if self._sis is None:
            return "aborted"
        return self._sis_call(lambda cause, now: self._sis.proof_end(sif, cause),
                              actor, "local", None, simulated)

    def replace_battery(self, actor="service-visit", simulated=True):
        """A technician replaces a failed battery: UPS-101.BFLT NORMAL, the
        charge at battery_replacement_soc, at the enclosure's temperature, a
        new string's state of health (100 %). False if the battery has not
        failed."""
        with self._lock:
            if not self._failed:
                return False
            now = self._clock()
            cause = Cause(actor, "local", None, simulated, now)
            self._failed, self._runaway, self._vent_until = False, False, None
            self._tb = self._te
            self._soh = 100.0
            if HEALTH_POINT in self._values:
                self._values[HEALTH_POINT] = 100.0
            self._values["ups_battery"] = float(self.physics["battery_replacement_soc"])
            if "ups_battery_fault" in self._values:
                self._set("ups_battery_fault", 0, actor, "local", None, simulated)
            self._update_supply(now, cause)
        self._flush()
        return True

    def recharge_suppression(self, actor="service-visit", simulated=True):
        """A technician recharges SUP-401's empty cylinder: PSL-401 NORMAL and
        SUP-401 ARMED. False if it is not empty."""
        with self._lock:
            if self._sis is None or self._cylinder_full:
                return False
            now = self._clock()
            cause = Cause(actor, "local", None, simulated, now)
            self._cylinder_full = True
            self._set_sis(sismod.SIS_POINTS["pressure"], 0, actor, "local", None, simulated, {"operation": "set"})
            self._sis.recharge(cause)
            self._final_elements(now)
        self._flush()
        return True

    def reclose_breaker(self, actor="service-visit", simulated=True):
        """A technician closes CB-101 by hand after SIF-2 opened it, once
        SIF-2 is reset and XY-401A is off. False if there is nothing to do."""
        with self._lock:
            last = self._changed.get("mains_breaker")
            if (self._values["mains_breaker"] or last is None or last.actor != "sis"
                    or self._shunt_energised()):
                return False
            now = self._clock()
            change = self._set("mains_breaker", 1, actor, "local", None, simulated)
            self._after_input("mains_breaker", now, Cause(actor, "local", None, simulated, now))
        self._flush()
        return change is not None

    def _after_input(self, name, now, cause):
        """What follows at once from an input (lock held): the UPS changing
        over, and the alarm panel. A disarm command clears a latched alarm
        even when the alarm was already disarmed, as entering a code on a
        real keypad does."""
        self._update_supply(now, cause if name in SUPPLY_INPUTS else None)
        disarm = name == "alarm_armed" and not self._values["alarm_armed"]
        self._evaluate_alarm(now, trigger=cause, disarm=disarm)

    def _set(self, name, value, actor, protocol, source_ip, simulated):
        """Apply a value (lock held). Queues a Change if it differs."""
        point = self.points[name]
        new = coerce(point, value)
        old = self._values[name]
        if name == "mains_breaker" and not new:
            # an open command ends PLC-01's wait on a close, and clears a
            # failed-to-close it raised
            self._close_failure_cleared(Cause(actor, protocol, source_ip, simulated, self._clock()))
        if new == old:
            return None
        if name == "ups_test" and new and not self._test_allowed():
            # UPS-101 refuses a self-test while it is on battery already, its
            # output is off, it has no battery or the charge is already at or
            # below its cut-off (there is nothing a test could run on): the
            # coil stays 0, and its network card reports the refusal
            # (UPS-101.TRES) and its reason (UPS-101.TRSN), the writer's
            cause = Cause(actor, protocol, source_ip, simulated, self._clock())
            self._test_refusal(self._refusal_reason(), cause)
            self._test_result(TEST_REFUSED, cause)
            return None
        if name == "mains_breaker" and new and self._shunt_energised():
            # CB-101 is trip-free: it cannot be closed while SIS-01's shunt
            # trip coil XY-401A is energised, and the coil reads OPEN.
            # PLC-01 waits for the auxiliary contact and raises CB-101.FTC
            # when it does not follow (tick)
            self._close_refused(Cause(actor, protocol, source_ip, simulated, self._clock()))
            return None
        self._values[name] = new
        change = Change(name, old, new, actor, protocol, source_ip, simulated)
        self._queue.append(change)
        now = self._clock()
        self._changed[name] = Cause(actor, protocol, source_ip, simulated, now)
        if name == "enclosure_temp":
            # the enclosure's air set from inside the plant (a test, a lab
            # act): the air itself, not only TT-101's reading of it
            self._te = float(new)
        elif name == "strike_release":
            self._strike_off_at = now + self.timing["strike_release_seconds"] \
                if new else None
        elif name == "siren":
            if new:
                length = (self._values["siren_duration"]
                          if actor == "plant-alarm"
                          else self.timing["siren_test_seconds"])
                self._siren_off_at = now + length
            else:
                self._siren_off_at = None
        elif name == "mains_breaker" and new:
            # a good close: PLC-01's failed-to-close and the bell alarm clear
            self._close_failure_cleared(self._changed[name])
            if self._values.get(BREAKER_TRIPPED_POINT):
                self._derived(BREAKER_TRIPPED_POINT, 0, "plant", self._changed[name])
        elif name == "alarm_armed" and new:
            # arming starts the exit delay: the entry route and interior
            # zones are not watched until it ends, and AL-100 reads EXIT
            # DELAY meanwhile (_evaluate_alarm)
            delay = self._values.get("alarm_exit_delay", 0)
            self._exit_until = now + delay if delay > 0 else None
            self._exit_cause = self._changed[name]
        elif name == "ups_test":
            # the duration is read when the test starts
            if new:
                self._test_until = now + self._values["ups_test_seconds"]
                self._test_cause = self._test_drain = self._changed[name]
                # a test that runs: the card has no refusal to report
                self._test_refusal(REFUSAL_NONE, self._changed[name])
            else:
                if actor != "plant" and self._test_until is not None:
                    # a test stopped by a write of 0 before its time
                    self._test_result(TEST_ABORTED, self._changed[name])
                self._test_until = None
        return change

    def _test_allowed(self):
        v = self._values
        return bool(v["load_powered"] and v["mains_ok"] and not v["ups_on_battery"]
                    and self._battery_available() and v["ups_battery"] > v["ups_low_cutoff"])

    def _refusal_reason(self):
        """Why UPS-101 refuses a self-test now, as its card reports it
        (UPS-101.TRSN): the output off, then the UPS on battery (the mains
        out), then no battery behind it (BI-101 open, or failed), else the
        charge at or below the cut-off."""
        v = self._values
        if not v["load_powered"]:
            return REFUSAL_OUTPUT_OFF
        if not v["mains_ok"] or v["ups_on_battery"]:
            return REFUSAL_ON_BATTERY
        if not self._battery_available():
            return REFUSAL_NO_BATTERY
        return REFUSAL_CUTOFF

    def _test_refusal(self, state, cause):
        """UPS-101.TRSN (lock held), with the cause of the refusal or of the
        test that cleared it."""
        if REFUSAL_POINT not in self._values:
            return None
        value = self.state_value(REFUSAL_POINT, state)
        if value is None:
            return None
        return self._derived(REFUSAL_POINT, value, "plant", cause or PLANT_CAUSE)

    # -- CB-101's discrepancy check and bell alarm (PLC-01's) ------------------

    def _close_refused(self, cause):
        """A close command CB-101 did not obey (lock held): PLC-01 waits
        timing.breaker_close_feedback_seconds for the auxiliary contact,
        then raises CB-101.FTC (tick). A failed-to-close already raised
        stays as it is."""
        if BREAKER_FAILED_POINT not in self._values or self._values[BREAKER_FAILED_POINT]:
            return
        if self._close_due is None:
            self._close_due = cause.at + self.timing["breaker_close_feedback_seconds"]
            self._close_cause = cause

    def _close_failure_cleared(self, cause):
        """An open command or a good close (lock held): PLC-01 stops waiting
        and clears CB-101.FTC."""
        self._close_due = self._close_cause = None
        if self._values.get(BREAKER_FAILED_POINT):
            self._derived(BREAKER_FAILED_POINT, 0, "plant", cause)

    def _check_close(self, now):
        """CB-101.FTC once the feedback time of a refused close has run with
        the breaker still open (lock held)."""
        if self._close_due is None or now < self._close_due:
            return
        cause = self._close_cause or PLANT_CAUSE
        self._close_due = self._close_cause = None
        if not self._values["mains_breaker"]:
            self._derived(BREAKER_FAILED_POINT, 1, "plant", cause)

    def _test_result(self, state, cause):
        """UPS-101.TRES (lock held): how the last self-test ended, or a
        refusal, with the cause of the end (the plant's change, the source
        address and simulated flag of what ended it)."""
        if "ups_test_result" not in self._values:
            return None
        value = self.state_value("ups_test_result", state)
        if value is None:
            return None
        cause = cause or PLANT_CAUSE
        return self._set("ups_test_result", value, "plant", "internal", cause.source_ip, cause.simulated)

    def _derived(self, name, value, actor, cause):
        """A change the plant makes because of cause (lock held)."""
        return self._set(name, value, actor, "internal", cause.source_ip, cause.simulated)

    def _set_sis(self, name, value, actor, protocol, source_ip, simulated, detail=None):
        """Apply a value SIS-01 holds as it is (lock held): no clamping and no
        refusal, a REAL that is not a number included. Queues a Change, with
        its detail for the observer, if it differs."""
        old = self._values[name]
        if sismod.same(old, value):
            return None
        self._values[name] = value
        change = Change(name, old, value, actor, protocol, source_ip, simulated, detail)
        self._queue.append(change)
        self._changed[name] = Cause(actor, protocol, source_ip, simulated, self._clock())
        return change

    # -- the battery's state, as the supply sees it ---------------------------

    def _battery_failed(self):
        return self._failed

    def _battery_available(self):
        """UPS-101 can run on its battery: BI-101 closed and the battery not
        failed."""
        closed = self._values.get("battery_isolator", 1)
        return bool(closed) and not self._failed

    def _charger_permitted(self):
        """SIS-01's XY-301A, energised to permit the charger; with no SIS-01,
        permitted."""
        if self._sis is None:
            return True
        return bool(self._values[sismod.FINAL_ELEMENTS["charger_permit"]])

    def _charger_running(self, mains=None):
        """UPS-101.CHGR: the mains present, the charger permitted, BI-101
        closed and the battery not failed."""
        mains = self._values["mains_ok"] if mains is None else mains
        return bool(mains and self._charger_permitted() and self._battery_available())

    def _shunt_energised(self):
        return self._sis is not None and bool(self._values[sismod.FINAL_ELEMENTS["breaker_trip"]])

    def _unavailable_cause(self):
        """What made the battery unavailable: BI-101 opening (SIS-01's trip or
        STOP) or the battery's vent, an outside change first."""
        causes = []
        if not self._values.get("battery_isolator", 1):
            causes.append(self._changed.get("battery_isolator"))
        if self._failed:
            causes.append(self._changed.get("ups_battery_fault") or self._vent_cause)
        return self._pick(causes, prefer_external=True)

    def _cause_of(self, names, since=None, prefer_external=False):
        """The Cause of the latest change among names (since a time, if
        given), the latest outside one first if prefer_external, or the
        plant's own if none of them has changed."""
        causes = [self._changed[n] for n in names if n in self._changed
                  and (since is None or self._changed[n].at >= since)]
        return self._pick(causes, prefer_external)

    @staticmethod
    def _pick(causes, prefer_external=False):
        """The latest of causes (an outside one first if prefer_external),
        or the plant's own if there are none (the plant's own counts as none)."""
        causes = [c for c in causes if c is not None and c.at is not None]
        if prefer_external:
            external = [c for c in causes if not c.simulated]
            causes = external or causes
        return max(causes, key=lambda c: c.at) if causes else PLANT_CAUSE

    def _flush(self):
        with self._lock:
            changes, self._queue = self._queue, []
        for change in changes:
            for listener in list(self._listeners):
                try:
                    listener(change)
                except Exception:  # a bad listener must not stop the plant
                    pass

    # -- alarm logic -------------------------------------------------------

    def _default(self, name):
        """A point's configured default, its normal state."""
        return coerce(self.points[name], self.points[name].get("default", 0))

    def _zone_open(self, name):
        """An alarm zone is open while its point is away from its default."""
        return self._values[name] != self._default(name)

    def _watched(self, now):
        """The open zones the panel is watching (lock held): none in
        maintenance mode; only 24-hour zones while disarmed or during the
        exit delay; every zone once armed."""
        v = self._values
        if v["maintenance_mode"]:
            return set()
        exiting = self._exit_until is not None and now < self._exit_until
        armed = v["alarm_armed"] and not exiting
        return {name for name, zone in self._zones.items()
                if (armed or zone == ZONE_24_HOUR) and self._zone_open(name)}

    def _exiting(self, now):
        """The exit delay is running: armed, within it, and not in
        maintenance mode (lock held)."""
        v = self._values
        return bool(v["alarm_armed"] and not v["maintenance_mode"]
                    and self._exit_until is not None and now < self._exit_until)

    def _update_delay_left(self, now):
        """AS-100.XT (lock held, a reading, silent): the whole seconds left of
        the exit delay while AL-100 reads EXIT DELAY, of the entry delay
        while it reads ENTRY DELAY, else 0."""
        if DELAY_LEFT_POINT not in self._values:
            return
        state, until = self._values["alarm_state"], None
        if state == ALARM_EXIT_DELAY:
            until = self._exit_until
        elif state == ALARM_ENTRY_DELAY:
            until = self._entry_deadline
        left = int(math.ceil(max(0.0, until - now) - 1e-9)) if until is not None else 0
        self._values[DELAY_LEFT_POINT] = left

    def _evaluate_alarm(self, now, trigger=None, disarm=False):
        """The panel (lock held). A zone acts when it opens while watched, or
        when the panel starts watching it open (the end of the exit delay, or
        maintenance mode ending). Intrusion stays latched until the alarm is
        disarmed or maintenance mode is entered. AL-100 reads EXIT DELAY while
        the exit delay runs and NORMAL again the moment it ends (its time run,
        a disarm or maintenance mode), before what the zones then do; only a
        24-hour zone acts during it."""
        self._evaluate_zones(now, trigger, disarm)
        v = self._values
        if self._exit_state and v["alarm_state"] == ALARM_NORMAL and self._exiting(now):
            self._derived("alarm_state", ALARM_EXIT_DELAY, "plant-alarm",
                          self._exit_cause or trigger or PLANT_CAUSE)
        self._update_delay_left(now)

    def _evaluate_zones(self, now, trigger=None, disarm=False):
        v = self._values
        if v["alarm_state"] == ALARM_EXIT_DELAY and not self._exiting(now):
            # the exit delay is over: its time has run (the arming's), or the
            # panel was disarmed or put in maintenance mode (that write's)
            if disarm or v["maintenance_mode"] or not v["alarm_armed"]:
                why = trigger or self._cause_of(("alarm_armed", "maintenance_mode"))
            else:
                why = self._exit_cause or PLANT_CAUSE
            self._derived("alarm_state", ALARM_NORMAL, "plant-alarm", why)
        state = v["alarm_state"]
        if state == ALARM_EXIT_DELAY:
            # nothing is latched: the panel acts as from NORMAL, and only a
            # 24-hour zone is watched
            state = ALARM_NORMAL
        if v["maintenance_mode"]:
            if state != ALARM_NORMAL:
                self._clear_alarm(trigger or self._cause_of(("maintenance_mode",)))
            self._seen = set()
            return
        watched = self._watched(now)
        opened = watched - self._seen
        self._seen = watched
        if disarm and state != ALARM_NORMAL:
            self._clear_alarm(trigger or self._cause_of(("alarm_armed",)))
            return
        if state == ALARM_ENTRY_DELAY and not v["alarm_armed"]:
            self._clear_alarm(self._cause_of(("alarm_armed",)))
            state = ALARM_NORMAL
        kinds = {self._zones[name] for name in opened}
        cause = (self._cause_of(PANEL_INPUTS + tuple(sorted(opened)), prefer_external=True)
                 if opened else None)
        if state == ALARM_NORMAL:
            if ZONE_24_HOUR in kinds:
                self._raise_intrusion(cause, now)
            elif ZONE_ENTRY in kinds:
                if v["alarm_entry_delay"] <= 0:
                    self._raise_intrusion(cause, now)
                else:
                    self._derived("alarm_state", ALARM_ENTRY_DELAY, "plant-alarm", cause)
                    self._entry_deadline = now + v["alarm_entry_delay"]
                    self._entry_cause = cause
            elif ZONE_FOLLOWER in kinds:
                self._raise_intrusion(cause, now)
        elif state == ALARM_ENTRY_DELAY:
            if ZONE_24_HOUR in kinds:
                self._raise_intrusion(cause, now)
            elif self._entry_deadline is not None and now >= self._entry_deadline:
                # the delay runs out whether or not the zone has been closed
                self._raise_intrusion(self._entry_cause or PLANT_CAUSE, now)
        elif state == ALARM_INTRUSION and opened:
            self._resound(now, cause)

    def _raise_intrusion(self, cause, now):
        self._derived("alarm_state", ALARM_INTRUSION, "plant-alarm", cause)
        if self._values["siren"]:
            # Already sounding (a siren test, or an outside write): the alarm
            # takes the sounder over for its full duration, not the rest of
            # the test's few seconds
            self._siren_off_at = now + self._values["siren_duration"]
            self._changed["siren"] = Cause("plant-alarm", "internal", cause.source_ip,
                                           cause.simulated, now)
        else:
            self._derived("siren", 1, "plant-alarm", cause)
        self._entry_deadline = None
        self._entry_cause = None
        self._resounds = 0

    def _resound(self, now, cause):
        """Another zone opened while the intrusion is latched: sound the
        siren again for its full duration, up to siren_resound_limit times."""
        if self._resounds >= self.timing["siren_resound_limit"]:
            return
        self._resounds += 1
        if self._values["siren"]:
            self._siren_off_at = now + self._values["siren_duration"]
            self._changed["siren"] = Cause("plant-alarm", "internal", cause.source_ip,
                                           cause.simulated, now)
        else:
            self._derived("siren", 1, "plant-alarm", cause)

    def _clear_alarm(self, cause):
        self._derived("alarm_state", ALARM_NORMAL, "plant-alarm", cause)
        if self._values["siren"]:
            self._derived("siren", 0, "plant-alarm", cause)
        self._entry_deadline = None
        self._entry_cause = None
        self._resounds = 0

    # -- supply ------------------------------------------------------------

    def _update_supply(self, now=None, cause=None):
        """EA-101 and UPS-101 follow their inputs (lock held). cause is the
        input change that called for this, if any; otherwise each change is
        given its own cause.

        The mains is present while the grid is up and CB-101 is closed. The
        UPS carries the load on battery while the mains is out or a
        self-test runs, and switches its output off at the cut-off, where a
        self-test ends instead; the mains brings it back. UPS-101.ENA OFF,
        or the emergency power off input (UPS-101.EPO) active, switches the
        output off whatever the mains and the battery do. With the output
        off the load is dead: FAN-101 and JT-101 read 0, and ATM-001's PC is
        off. ET-101 follows EA-101 at once, and the fan, the draw and the
        runtime are back as soon as the output is; the PC boots."""
        v = self._values
        now = self._clock() if now is None else now
        mains = 1 if self._grid and v["mains_breaker"] else 0
        if v["mains_ok"] != mains:
            # EA-101 measures its inputs: its change is whoever's moved them
            why = cause or self._cause_of(MAINS_INPUTS)
            self._set("mains_ok", mains, why.actor, "internal", why.source_ip, why.simulated)
            # ET-101 measures at the same point: 0 V the moment the mains goes
            v["mains_voltage"] = float(self.physics["mains_voltage"]) if mains else 0.0
        if mains:
            self._cutoff_off = False        # the mains is back: the UPS restarts
        if v["ups_battery"] >= 100.0 and not v["ups_test"]:
            # recharged, no test running: no self-test has left it low (one
            # that has just started on a full battery still counts)
            self._test_drain = None
        # the emergency power off input shuts the output down like the
        # output switch, and does not latch
        enabled, cutoff = v["ups_output_enable"] and not v.get("ups_epo", 0), v["ups_low_cutoff"]
        available = self._battery_available()
        why = cause
        if v["ups_test"]:
            ended = result = None
            if not mains or not enabled:
                # an outage, a breaker trip, the output switched off or the
                # emergency power off ends it
                ended = cause or self._pick([self._mains_loss_cause(), self._changed.get("ups_output_enable"),
                                             self._changed.get("ups_epo")])
                result = TEST_ABORTED
            elif not available:
                # no battery to test (BI-101 open, or failed): back on the mains
                ended, result = cause or self._unavailable_cause(), TEST_ABORTED
            elif v["ups_battery"] <= cutoff:
                # a self-test stops at the cut-off, back on the mains: the
                # battery could not carry the load for the test's duration
                ended, result = cause or self._test_cause or PLANT_CAUSE, TEST_FAILED
            if ended is not None:
                self._derived("ups_test", 0, "plant", ended)
                self._test_result(result, ended)
                why = why or ended
        if enabled and not mains and not self._cutoff_off and (not available or v["ups_battery"] <= cutoff):
            # down to the cut-off on battery, or no battery behind the UPS:
            # off until the mains returns. The mains may have gone just now
            # (cause), with the battery already at a raised cut-off, low from
            # a self-test, isolated or failed: those count too, an outside
            # change first.
            self._cutoff_off = True
            why = self._pick([why, self._cutoff_cause() if available
                              else self._pick([self._mains_loss_cause(), self._unavailable_cause()],
                                              prefer_external=True)], prefer_external=True)
        powered = 1 if enabled and (mains or (available and v["ups_battery"] > cutoff
                                              and not self._cutoff_off)) else 0
        on_battery = 1 if powered and available and (not mains or v["ups_test"]) else 0
        was_powered = v["load_powered"]
        if v["ups_on_battery"] != on_battery or was_powered != powered:
            why = why or self._cause_of(SUPPLY_INPUTS)
        if v["ups_on_battery"] != on_battery:
            self._derived("ups_on_battery", on_battery, "plant", why)
        if was_powered != powered:
            self._derived("load_powered", powered, "plant", why)
        if not powered:
            v["fan_speed"] = 0
        # ATM-001's PC loses its power with the output, and boots when it
        # is back; CDM-101 reads NO POWER meanwhile
        self._update_pc(now, why if was_powered != powered else None)
        if was_powered != powered:
            self._cdm_power(powered, why)
        if powered and not was_powered:
            # the load has its power back: the fan runs and it draws (below)
            v["fan_speed"] = self._fan_speed(v, True)
        stage_cause = why
        if "ups_charger" in v:
            charger = 1 if self._charger_running(mains) else 0
            if v["ups_charger"] != charger:
                if cause is not None:
                    reason = cause
                elif not mains:
                    reason = self._mains_loss_cause()
                elif not self._charger_permitted():
                    reason = self._changed.get(sismod.FINAL_ELEMENTS["charger_permit"]) or PLANT_CAUSE
                elif not available:
                    reason = self._unavailable_cause()
                else:
                    reason = self._pick([self._changed.get(n) for n in (
                        GRID, "mains_breaker", sismod.FINAL_ELEMENTS["charger_permit"], "battery_isolator",
                        "ups_battery_fault")])
                self._derived("ups_charger", charger, "plant", reason)
                stage_cause = stage_cause or reason
        self._update_load(stage_cause)

    def _cdm_power(self, powered, cause):
        """CDM-101 as PLC-01 reports it (lock held): NO POWER while UPS-101's
        output is off, since an unpowered dispenser reports nothing; when
        the power returns, the dispenser's own state, where it stopped (or
        what it was set to meanwhile, set_internal). cause is the supply's."""
        if CDM_POINT not in self._values:
            return
        off = self.state_value(CDM_POINT, CDM_NO_POWER)
        if off is None:
            return
        if not powered:
            if self._cdm_reported is None:
                self._cdm_reported = self._values[CDM_POINT]
                self._derived(CDM_POINT, off, "plant", cause)
        elif self._cdm_reported is not None:
            held, self._cdm_reported = self._cdm_reported, None
            self._derived(CDM_POINT, held, "plant", cause)

    def _update_load(self, cause=None):
        """JT-101, UPS-101.RT, UPS-101.CHST and UPS-101.IB from the load and
        the charger as they are now (lock held). It runs after every input
        (through _update_supply) and at the end of each tick, after ATM-001's
        PC has shut down or started to boot, so a poll never reads one from
        before a change and the other from after it: the PC's 250 W, the pick
        motor and a new UPS-101.LBCO show in both at once. JT-101 keeps this
        tick's meter noise. With the output off JT-101 reads 0, and UPS-101.RT
        the display's high end if a battery with charge above the cut-off
        stands behind the UPS (0 if none does). cause is the change a new
        charge stage follows, if this call has one."""
        v = self._values
        if self._powered():
            v["power_draw"] = round(max(0.0, sum(self._loads(v, True).values()) + self._draw_noise), 1)
        else:
            self._draw_noise = 0.0
            v["power_draw"] = 0.0
        if "ups_runtime" in v:
            v["ups_runtime"] = self._runtime(v)
        self._update_charge_state(cause)

    # -- UPS-101's charger as its network card reports it ---------------------
    #
    # The stage and the current are worked out from the charger model below
    # (_charger_output), so a different charger law changes what they read,
    # never which points they are or how they are scaled.

    def _update_charge_state(self, cause=None):
        """UPS-101.CHST (a reported change, with cause or the latest change
        of what the stage follows) and UPS-101.IB (a reading, silent), as
        they are now (lock held)."""
        v = self._values
        if STAGE_POINT not in v and CURRENT_POINT not in v:
            return
        stage = self._charge_stage()
        if STAGE_POINT in v:
            value = self.state_value(STAGE_POINT, stage)
            if value is not None and v[STAGE_POINT] != value:
                self._derived(STAGE_POINT, value, "plant", cause or self._stage_cause())
        if CURRENT_POINT in v:
            current = round(self._battery_current(stage), 2)
            v[CURRENT_POINT] = 0.0 if current == 0 else current

    def _charge_stage(self):
        """The charger's stage: DISCHARGING while the battery carries the
        load (a self-test included); OFF while the charger does not run;
        CURRENT LIMIT while it drives a runaway; FLOAT or BOOST (the charge
        mode) once the battery is full; ABSORPTION from battery_gassing_soc,
        where the overcharge current starts to flow; BULK below it, which on
        BOOST heats the battery no more than on FLOAT."""
        v = self._values
        if v["ups_on_battery"]:
            return STAGE_DISCHARGING
        if not self._charger_running():
            return STAGE_OFF
        if self._runaway:
            return STAGE_LIMIT
        if v["ups_battery"] >= 100.0:
            return STAGE_BOOST if v.get("ups_charge_mode", 0) else STAGE_FLOAT
        if v["ups_battery"] >= self.physics["battery_gassing_soc"]:
            return STAGE_ABSORPTION
        return STAGE_BULK

    def _charger_output(self, temp):
        """(stored, DC output) of UPS-101's charger, in W, with the battery
        at temp: while it runs it stores ups_charge_w below full, and its DC
        output is that plus the heat its current makes in the battery (the
        charging part of _battery_heat: the charging loss, the overcharge,
        a runaway). (0, 0) while it does not run."""
        if not self._charger_running():
            return 0.0, 0.0
        stored = self.physics["ups_charge_w"] if self._values["ups_battery"] < 100.0 else 0.0
        heat = self._battery_heat(temp)[1] if self._battery_model else 0.0
        return stored, stored + heat

    def _open_circuit_voltage(self):
        """The string's rest voltage at the present charge (V)."""
        phys = self.physics
        return phys["battery_cells"] * (phys["battery_ocv_empty"]
                                        + phys["battery_ocv_span"] * self._values["ups_battery"] / 100.0)

    def _set_voltage(self):
        """The charger's set voltage in the charge mode (V): FLOAT's or
        BOOST's, with no temperature compensation."""
        phys = self.physics
        per_cell = (phys["battery_boost_v_per_cell"] if self._values.get("ups_charge_mode", 0)
                    else phys["battery_float_v_per_cell"])
        return phys["battery_cells"] * per_cell

    def _battery_current(self, stage):
        """UPS-101.IB (A, + into the battery): the charger's DC output over
        the battery's voltage, less what the load takes from it while it
        discharges. The voltage is the set voltage once full (FLOAT, BOOST)
        and at the current limit, the rest voltage otherwise."""
        if stage == STAGE_OFF:
            return 0.0
        _, dc = self._charger_output(self._battery_temp())
        if stage == STAGE_DISCHARGING:
            load = sum(self._loads(self._values, self._powered()).values())
            return (dc - load) / self._open_circuit_voltage()
        if stage in (STAGE_FLOAT, STAGE_BOOST, STAGE_LIMIT):
            return dc / self._set_voltage()
        return dc / self._open_circuit_voltage()

    def _stage_cause(self):
        """What a charge stage change the charge itself brings (full, the
        overcharge's onset, a runaway) is attributed to: the latest change
        within timing.thermal_cause_seconds of what the stage follows, an
        outside one first; failing that the plant's own."""
        since = self._clock() - self.timing["thermal_cause_seconds"]
        names = [n for n in CHARGE_INPUTS if n in self._values]
        return self._cause_of(names, since=since, prefer_external=True)

    def _mains_loss_cause(self):
        """What is keeping the mains out: the grid, CB-101, or both."""
        causes = []
        if not self._grid:
            causes.append(self._changed.get(GRID))
        if not self._values["mains_breaker"]:
            causes.append(self._changed.get("mains_breaker"))
        return self._pick(causes, prefer_external=True)

    def _cutoff_cause(self):
        """Why the UPS has reached its cut-off on battery: what took the mains
        away, a cut-off raised above its default, and a self-test that has
        run the battery down since it was last full, an outside change
        first."""
        causes = [self._mains_loss_cause(), self._test_drain]
        if self._values["ups_low_cutoff"] > self._default("ups_low_cutoff"):
            causes.append(self._changed.get("ups_low_cutoff"))
        return self._pick(causes, prefer_external=True)

    def _capacity_share(self, temp):
        """The share of its capacity UPS-101's battery can deliver at its
        own temperature temp (degC), from battery_capacity_table: linear
        between its points and flat beyond its ends. A lead-acid battery
        delivers a little more warm (1.02 at 40 degC) and less cold (0.85 at
        0); heat costs it its life (_age), not tonight's runtime."""
        table = self.physics["battery_capacity_table"]
        if temp <= table[0][0]:
            return float(table[0][1])
        for (t0, s0), (t1, s1) in zip(table, table[1:]):
            if temp <= t1:
                return s0 + (s1 - s0) * (temp - t0) / (t1 - t0)
        return float(table[-1][1])

    def _battery_temp(self):
        """The battery's own temperature: UPS-101.TB's state with the battery
        model, the enclosure's air without it (the battery sits in it)."""
        return self._tb if self._tb is not None else self._te

    def _full_wh(self):
        """What the battery holds when full (Wh): its capacity at its state
        of health."""
        return max(1e-6, self.physics["ups_capacity_wh"] * self._soh / 100.0)

    def _usable_wh(self):
        """What it can deliver from full now (Wh): at its state of health
        and its own temperature."""
        return max(1e-6, self._full_wh() * self._capacity_share(self._battery_temp()))

    def _runtime_high(self):
        display = self.points.get("ups_runtime", {}).get("display")
        return int(display[1]) if display else DEFAULT_RUNTIME_HIGH

    def _runtime(self, v):
        """UPS-101.RT: the minutes the battery would carry the present load
        down to the cut-off, at the present charge, its state of health and
        its own temperature. 0 with no battery behind the UPS (BI-101 open,
        or failed) or none left above the cut-off, whatever the load, as a
        UPS reports with its battery disconnected or exhausted; the
        display's high end with no load and a battery with charge."""
        high = self._runtime_high()
        if not self._battery_available():
            return 0                    # no battery behind the UPS: the mains alone
        energy = (v["ups_battery"] - v["ups_low_cutoff"]) / 100.0 * self._usable_wh()
        if energy <= 0:
            return 0                    # nothing left above the cut-off
        load = sum(self._loads(v, self._powered()).values())
        if load <= 0:
            return high
        return int(math.floor(min(float(high), energy / load * 60.0) + 0.5))

    # -- ATM-001's PC ------------------------------------------------------

    def _silence_pc(self, cause):
        """ATM-001.MODE reads NOT REPORTING: the PC is not up."""
        silent = self.state_value("atm_mode", "NOT REPORTING")
        if silent is not None and self._values["atm_mode"] != silent:
            self._derived("atm_mode", silent, "plant", cause)

    def _set_pc(self, state, cause):
        """ATM-001.PC to state (lock held), and ATM-001.MODE NOT REPORTING
        while it is not UP. Nothing the PC reported before comes back when
        it is UP again: it reports afresh."""
        self._pc = state
        if "atm_pc_state" in self._values:
            value = self.state_value("atm_pc_state", state)
            if value is not None and self._values["atm_pc_state"] != value:
                self._derived("atm_pc_state", value, "plant", cause)
        if state != PC_UP:
            self._silence_pc(cause)

    def _boot(self, now, cause):
        self._boot_until = now + self.timing["atm_boot_seconds"]
        self._boot_cause = cause
        self._set_pc(PC_BOOTING, cause)

    def _update_pc(self, now, supply=None):
        """ATM-001's PC (lock held). supply is the cause of a change of the
        UPS output in the same call, if there was one.

          UP, its power lost: OFF. Any state, its power lost: ATM-001.TSD
            NORMAL (an unpowered PC drives no thermal cut-out).
          UP, TT-101 at atm_shutdown_temp: OFF, ATM-001.TSD SHUTDOWN.
          OFF after a power loss, its power back: BOOTING below
            atm_shutdown_temp; at or above it, ATM-001.TSD SHUTDOWN.
          OFF with ATM-001.TSD SHUTDOWN, powered, TT-101 at or below
            atm_restart_temp: BOOTING.
          BOOTING, its power lost: OFF; TT-101 at atm_shutdown_temp: OFF,
            ATM-001.TSD SHUTDOWN.
          BOOTING for atm_boot_seconds: UP, ATM-001.TSD NORMAL.

        It draws its power again from the start of the boot. Each change
        carries the cause of what moved it: the supply's for a cut and the
        boot after it, the thermal one for a heat shutdown and its boot. The
        PC's thermal protection has its own sensor in the enclosure's air,
        not TT-101 (PLC-01's)."""
        phys, v = self.physics, self._values
        thermal = "atm_thermal_shutdown" in v
        temp = self._te
        hot = thermal and temp >= phys["atm_shutdown_temp"]
        if not self._powered():
            if self._pc != PC_OFF:
                self._boot_until = self._boot_cause = None
                self._set_pc(PC_OFF, supply or self._cause_of(SUPPLY_INPUTS))
            if thermal and v["atm_thermal_shutdown"]:
                # a PC with no power drives no thermal cut-out: ATM-001.TSD
                # clears, and the boot when the power returns decides afresh
                # (at or above atm_shutdown_temp it shuts down again)
                self._derived("atm_thermal_shutdown", 0, "plant", supply or self._cause_of(SUPPLY_INPUTS))
            return
        if self._pc in (PC_UP, PC_BOOTING) and hot:
            cause = self._thermal_cause(now)
            self._boot_until = self._boot_cause = None
            if not v["atm_thermal_shutdown"]:
                self._derived("atm_thermal_shutdown", 1, "plant", cause)
            self._set_pc(PC_OFF, cause)
            return
        if self._pc == PC_OFF:
            if not (thermal and v["atm_thermal_shutdown"]):
                # its power is back after a cut
                if hot:
                    self._derived("atm_thermal_shutdown", 1, "plant", self._thermal_cause(now))
                else:
                    self._boot(now, supply or self._cause_of(SUPPLY_INPUTS))
            elif temp <= phys["atm_restart_temp"]:
                self._boot(now, self._thermal_cause(now))
        if self._pc == PC_BOOTING and now >= self._boot_until:
            if thermal and v["atm_thermal_shutdown"]:
                cause = self._thermal_cause(now)
                self._derived("atm_thermal_shutdown", 0, "plant", cause)
            else:
                cause = self._boot_cause or PLANT_CAUSE
            self._boot_until = self._boot_cause = None
            self._set_pc(PC_UP, cause)

    # -- time --------------------------------------------------------------

    def tick(self, dt=None, now=None):
        """Advance the plant. Called about once a second."""
        now = self._clock() if now is None else now
        if dt is None:
            dt = 1.0 if self._last_tick is None else max(0.0,
                                                         now - self._last_tick)
        self._last_tick = now
        with self._lock:
            self._physics(dt, now)
            if self._battery_model:
                self._battery(dt, now)
            self._age(dt)
            if self._sis is not None:
                self._read_field()
                self._sis.tick(now)
            self._final_elements(now)
            if self._test_until is not None and now >= self._test_until:
                # the self-test has run its time: passed, back to the mains
                cause = self._test_cause or PLANT_CAUSE
                self._derived("ups_test", 0, "plant", cause)
                self._test_result(TEST_PASSED, cause)
                self._update_supply(now, cause)
            # PLC-01's check of a close command CB-101 did not obey
            self._check_close(now)
            if self._strike_off_at is not None and now >= self._strike_off_at:
                self._derived("strike_release", 0, "plant", self._cause_of(("strike_release",)))
            if self._siren_off_at is not None and now >= self._siren_off_at:
                self._derived("siren", 0, "plant", self._cause_of(("siren",)))
            self._evaluate_alarm(now)
        self._flush()

    def _fan_speed(self, v, powered):
        """FAN-101's speed (%): 0 without power; the override when it is above
        0 (manual); otherwise TIC-101's output, the speed at which the
        enclosure would settle at the setpoint with its nominal heat (the
        draught at the setpoint's rise counted in), plus fan_gain % per degree
        TT-101 reads it above the setpoint, between fan_min_speed and 100."""
        if not powered:
            return 0
        if v["fan_override"] > 0:
            return int(v["fan_override"])
        phys = self.physics
        rise = v["temp_setpoint"] - phys["plant_room_temp"]
        needed = ((phys["enclosure_heat_rise"] / rise - self._natural_airflow(rise)) * 100.0
                  if rise > 0 else 100.0)
        output = needed + phys["fan_gain"] * (v["enclosure_temp"] - v["temp_setpoint"])
        return int(math.floor(min(100.0, max(phys["fan_min_speed"], output)) + 0.5))

    def _loads(self, v, powered):
        """What each part of the load draws (W). The fan follows the affinity
        law: its power goes with the cube of its speed. ATM-001's PC, part of
        the base load, draws nothing while it is off with power present (shut
        down for heat) and its full share while it boots."""
        if not powered:
            return {"base": 0.0, "fan": 0.0, "camera": 0.0, "pick": 0.0}
        phys = self.physics
        base = phys["base_load_w"] - (phys["atm_pc_w"] if self._pc == PC_OFF else 0.0)
        return {"base": base,
                "fan": phys["fan_rated_w"] * (v["fan_speed"] / 100.0) ** 3,
                "camera": phys["camera_w"],
                "pick": phys["pick_motor_w"] if v.get("cdm_state") in CDM_MOTOR_STATES else 0.0}

    def _natural_airflow(self, rise):
        """The enclosure's natural draught, as a fraction of the fan's full
        flow, at a rise of rise degrees over the plant room: a stack flow,
        growing with the square root of the rise, natural_airflow at
        natural_rise_ref, between natural_airflow_min and natural_airflow_max."""
        phys = self.physics
        draught = phys["natural_airflow"] * math.sqrt(max(0.0, rise) / phys["natural_rise_ref"])
        return min(phys["natural_airflow_max"], max(phys["natural_airflow_min"], draught))

    def _airflow(self, v, temp=None):
        """Air through the enclosure, as a fraction of the fan's full flow,
        with its air at temp (the present air if None): the natural draught,
        the fan, and the open enclosure door."""
        phys = self.physics
        temp = self._te if temp is None else temp
        airflow = self._natural_airflow(temp - phys["plant_room_temp"]) + v["fan_speed"] / 100.0
        if not v["door_closed"]:
            airflow += phys["door_open_airflow"]
        return airflow

    def _enclosure_mcp(self):
        """W/K the enclosure's air carries to the plant room at an airflow of
        1: nominal_heat_w over enclosure_heat_rise, the rise that heat gives
        at that airflow."""
        phys = self.physics
        return phys["nominal_heat_w"] / phys["enclosure_heat_rise"]

    def _ups_losses(self, v, load, dc):
        """UPS-101's own losses (W), all of which heat the enclosure it sits
        in: its standby electronics while it is alive (the mains present, or
        a battery behind it that has not reached the cut-off), its line loss
        (1/ups_line_efficiency - 1 of the load) on the mains or its
        inverter's (1/ups_inverter_efficiency - 1) on battery, and its
        charger's (1/ups_charger_efficiency - 1 of its DC output dc)."""
        phys = self.physics
        if not (v["mains_ok"] or (self._battery_available() and not self._cutoff_off)):
            return 0.0                  # shut down at the cut-off, or nothing to run on
        losses = phys["ups_standby_w"]
        if self._powered():
            efficiency = phys["ups_inverter_efficiency"] if v["ups_on_battery"] else phys["ups_line_efficiency"]
            losses += (1.0 / efficiency - 1.0) * load
        if dc > 0:
            losses += (1.0 / phys["ups_charger_efficiency"] - 1.0) * dc
        return losses

    def _enclosure_heat(self, v, loads, dc):
        """The heat into the enclosure's air (W) by source: the powered
        equipment inside it (everything but the camera, which is on the
        canopy outside), UPS-101's losses and the heat the battery gives it
        (this tick's flux, G (T_b - T_e), signed). base_load_w was set with
        the battery's float heat at the shipped rest inside it, so while the
        load is powered the electronics' share is base_load_w less that
        (battery_rest_heat): at rest the battery adds nothing the shipped
        figures do not hold, and whatever it gives beyond that it adds."""
        electronics = loads["base"] + loads["fan"] + loads["pick"]
        if self._powered():
            electronics -= self._rest_heat
        return {"electronics": electronics, "ups": self._ups_losses(v, sum(loads.values()), dc),
                "battery": self._flux_w}

    def _settles_at(self, v, loads):
        """Where the enclosure's air would settle with the heat it has now
        and the fan as it is: the temperature at which the air through it
        (which grows with the rise) carries that heat to the plant room,
        found by bisection."""
        phys = self.physics
        room = phys["plant_room_temp"]
        _, dc = self._charger_output(self._battery_temp())
        heat = sum(self._enclosure_heat(v, loads, dc).values())
        if heat <= 0:
            return room
        mcp, low, high = self._enclosure_mcp(), 0.0, 200.0
        for _ in range(60):
            rise = (low + high) / 2.0
            if mcp * self._airflow(v, room + rise) * rise < heat:
                low = rise
            else:
                high = rise
        return room + (low + high) / 2.0

    def _humidity(self, temp):
        """The enclosure's relative humidity (%): its air is plant-room air,
        so it holds the room's moisture at the enclosure's temperature."""
        phys = self.physics
        rh = (phys["plant_room_rh"] * saturation_pressure(phys["plant_room_temp"])
              / saturation_pressure(temp))
        return min(100.0, max(0.0, rh))

    def _settle(self):
        """Make the derived points agree with the inputs before anything reads
        them: with the shipped defaults this is the model's steady state, so
        the first report is not a jump."""
        v, phys = self._values, self.physics
        self._update_supply()
        self._queue = []                 # the starting state is not a change
        self._changed = {}
        powered = self._powered()
        v["fan_speed"] = self._fan_speed(v, powered)
        v["humidity"] = round(self._humidity(self._te), 2)
        v["mains_voltage"] = float(phys["mains_voltage"]) if v["mains_ok"] else 0.0
        self._update_load()

    def _physics(self, dt, now):
        """Advance the plant by dt seconds (lock held). Readings change
        silently; the status points they drive (UPS mode and output, a
        self-test's end, TAH-101, ATM-001's thermal shutdown) are reported as
        changes."""
        v, rng, phys = self._values, self._rng, self.physics
        self._update_supply(now)
        powered = self._powered()
        v["fan_speed"] = self._fan_speed(v, powered)
        loads = self._loads(v, powered)
        self._draw_noise = rng.gauss(0, phys["power_noise_w"]) if powered else 0.0
        v["power_draw"] = round(max(0.0, sum(loads.values()) + self._draw_noise), 1) if powered else 0.0
        # UPS-101: the charger fills the battery while it runs (the mains
        # present, SIS-01 permitting it, BI-101 closed, the battery not
        # failed), up to what it holds at its state of health; while the
        # load runs from the battery (on battery, or a self-test) the load
        # itself, not JT-101's reading of it, drains what it can deliver at
        # its own temperature (Wh to %: / 36 / Wh).
        stored, dc = self._charger_output(self._battery_temp())
        if stored > 0:
            v["ups_battery"] = round(min(100.0, v["ups_battery"] + stored * dt / 36.0 / self._full_wh()), 4)
        if v["ups_on_battery"]:
            load = sum(loads.values())
            v["ups_battery"] = round(max(0.0, v["ups_battery"] - load * dt / 36.0 / self._usable_wh()), 4)
            self._update_supply(now)        # at the cut-off: the output goes off, a test ends
            if not self._powered():
                loads = self._loads(v, False)
        # The enclosure's air: C dT/dt = heat - mcp A (T - T_room), C being
        # thermal_time_constant x mcp, moved there by its explicit step. The
        # battery's flux is taken once, here, and the battery loses this same
        # flux in _battery: what it gives is what the enclosure receives.
        room = phys["plant_room_temp"]
        self._flux_w = (self._battery_conductance(v) * (self._tb - self._te)
                        if self._battery_model and self._tb is not None else 0.0)
        terms = self._enclosure_heat(v, loads, dc)
        heat = sum(terms.values())
        airflow, mcp = self._airflow(v), self._enclosure_mcp()
        step = min(1.0, dt * airflow / phys["thermal_time_constant"])
        self.ledger = {"dt": dt, "heat": terms, "exhaust": mcp * airflow * (self._te - room),
                       "capacity": phys["thermal_time_constant"] * mcp, "step": step, "before": self._te}
        self._te += (room + heat / (mcp * airflow) - self._te) * step
        self.ledger["after"] = self._te
        # TT-101 reads the air with its noise; the noise stays in the reading
        noise = rng.gauss(0, phys["temperature_noise"]) if dt > 0 else 0.0
        v["enclosure_temp"] = round(self._te + noise, 3)
        over = phys["over_temperature"]
        if v["enclosure_temp"] >= over and not v["temp_alarm"]:
            self._derived("temp_alarm", 1, "plant", self._thermal_cause(now))
        elif v["enclosure_temp"] <= over - phys["over_temperature_clear_band"] and v["temp_alarm"]:
            self._derived("temp_alarm", 0, "plant", self._thermal_cause(now))
        # ATM-001's PC protects itself from the heat, after TAH-101
        self._update_pc(now)
        noise = rng.gauss(0, phys["humidity_noise"]) if dt > 0 else 0.0
        v["humidity"] = round(min(100.0, max(0.0, self._humidity(self._te) + noise)), 2)
        if v["mains_ok"]:
            v["mains_voltage"] = round(phys["mains_voltage"] + rng.gauss(0, phys["mains_voltage_noise"]), 1)
        else:
            v["mains_voltage"] = 0.0
        # JT-101 with the PC's change of state, and UPS-101.RT, .CHST and .IB
        # with the new charge, in the same tick
        self._update_load()

    # -- UPS-101's battery and the plant room's smoke --------------------------

    def _battery_conductance(self, v):
        """W/K from the battery to the enclosure air: still air, plus the
        fan's share."""
        phys = self.physics
        return (phys["battery_cooling_still_w_per_k"]
                + phys["battery_cooling_fan_w_per_k"] * v["fan_speed"] / 100.0)

    def _battery_heat(self, temp):
        """(the heat the battery makes, the part of it the charger drives),
        in W, at temp: charging below full, gassing (FLOAT's or BOOST's
        overcharge, doubling every battery_heat_doubling_degc, from
        battery_gassing_soc up) and a runaway's while the charger runs, and
        discharging while the UPS is on battery. The battery is lead-acid
        (VRLA): its runaway is driven by the charge current, so its heat
        flows only while the charger drives current into it at or above
        battery_runaway_temp, and cutting the charger (SIF-1's XY-301A,
        BI-101, the mains) stops it. The discharge's heat is a share of the
        load itself."""
        v, phys = self._values, self.physics
        heat = charging = 0.0
        if self._failed:
            return heat, charging
        if self._charger_running(v["mains_ok"]):
            soc = v["ups_battery"]
            if soc < 100.0:
                charging += phys["ups_charge_w"] * phys["battery_charge_loss"]
            gassing = min(1.0, max(0.0, (soc - phys["battery_gassing_soc"])
                                   / (100.0 - phys["battery_gassing_soc"])))
            factor = 2.0 ** ((temp - phys["battery_heat_reference_temp"]) / phys["battery_heat_doubling_degc"])
            boost = bool(v.get("ups_charge_mode", 0))
            charging += (phys["battery_boost_heat_w"] if boost else phys["battery_float_heat_w"]) * gassing * factor
            if self._runaway:
                charging += phys["battery_runaway_heat_w"]
        heat = charging
        if v["ups_on_battery"]:
            heat += sum(self._loads(v, self._powered()).values()) * phys["battery_discharge_loss"]
        return heat, charging

    def _settle_battery(self):
        """T_b's steady state with the fan, the draw and the charge as they
        are, so the first report is not a jump."""
        v, phys = self._values, self.physics
        temp = self._te
        for _ in range(200):
            heat, _ = self._battery_heat(temp)
            temp = min(self._te + heat / self._battery_conductance(v), phys["battery_runaway_temp"])
        self._tb = temp
        v[BATTERY_POINT] = round(temp, 3)

    def _rest_float_heat(self):
        """The battery's float heat (W) full on FLOAT with the enclosure and
        the fan as the plant starts, the shipped rest: base_load_w was set
        with it inside, so the enclosure takes the battery's flux less this
        while the load is powered (_enclosure_heat)."""
        phys, g = self.physics, self._battery_conductance(self._values)
        temp, heat = self._te, 0.0
        for _ in range(50):
            heat = phys["battery_float_heat_w"] * 2.0 ** ((temp - phys["battery_heat_reference_temp"])
                                                         / phys["battery_heat_doubling_degc"])
            temp = self._te + heat / g
        return heat

    def _battery(self, dt, now):
        """The battery's temperature, its runaway and vent, and the plant
        room's smoke, by dt seconds (lock held). The battery loses the flux
        the enclosure received this tick (_physics), so the heat it gives off
        is conserved."""
        v, phys, rng = self._values, self.physics, self._rng
        temp = self._tb
        heat, _ = self._battery_heat(temp)
        temp += (heat - self._flux_w) * dt / phys["battery_heat_capacity_j_per_k"]
        self.ledger["battery"] = {"heat": heat, "released": self._flux_w, "before": self._tb, "after": temp,
                                  "capacity": phys["battery_heat_capacity_j_per_k"]}
        self._tb = temp
        # at or above battery_runaway_temp the overcharge current runs away
        # with the heat; it is not latched: it lasts while the battery is that
        # hot (and its heat only while the charger runs, _battery_heat)
        self._runaway = not self._failed and temp >= phys["battery_runaway_temp"]
        if not self._failed and temp >= phys["battery_vent_temp"]:
            self._vent(now)
        source = phys["smoke_vent_rate"] if self._vent_until is not None and now < self._vent_until else 0.0
        self._smoke = max(0.0, self._smoke + (source - self._smoke / phys["smoke_clear_seconds"]) * dt)
        noise = rng.gauss(0, phys["battery_temp_noise"]) if dt > 0 else 0.0
        v[BATTERY_POINT] = round(temp + noise, 3)

    def _age(self, dt):
        """The battery's state of health (UPS-101.SOH) by dt seconds (lock
        held): it falls by battery_ageing_lab_percent_per_hour for every
        doubling of the ageing rate above battery_heat_reference_temp
        (2^((T_b - ref) / battery_heat_doubling_degc) - 1 of it), at the
        battery's own temperature; nothing at or below the reference. A
        lab-accelerated rate, about ten thousand times a real string's, so
        heat held for an hour shows; a failed battery no longer ages, and a
        new one starts at 100 %."""
        if self._failed or dt <= 0:
            return
        phys = self.physics
        excess = 2.0 ** ((self._battery_temp() - phys["battery_heat_reference_temp"])
                         / phys["battery_heat_doubling_degc"]) - 1.0
        if excess > 0:
            self._soh = max(0.0, self._soh - phys["battery_ageing_lab_percent_per_hour"] * excess * dt / 3600.0)
        if HEALTH_POINT in self._values:
            self._values[HEALTH_POINT] = round(self._soh, 3)

    def _vent(self, now):
        """The battery vents: it has failed (UPS-101.BFLT), its charge is gone,
        the runaway is over, and its smoke fills the plant room for
        battery_vent_seconds."""
        cause = self._battery_cause(now)
        self._vent_cause = cause
        self._failed, self._runaway = True, False
        self._vent_until = now + self.physics["battery_vent_seconds"]
        self._values["ups_battery"] = 0.0
        if "ups_battery_fault" in self._values:
            self._derived("ups_battery_fault", 1, "plant", cause)
        self._update_supply(now)

    def _battery_cause(self, now):
        """What the battery's heating is attributed to: SIF-1's causes with
        SIS-01, otherwise the latest write still in force among what heats
        it."""
        if self._sis is not None:
            cause = self._sis.battery_cause(now)
            if cause is not None:
                return cause
        since = now - self.timing["thermal_cause_seconds"]
        names = [n for n in THERMAL_INPUTS + ("ups_charge_mode",) if n in self._values]
        return self._pick([self._changed[n] for n in names if n in self._changed
                           and (self._changed[n].at >= since or self._values[n] != self._default(n))],
                          prefer_external=True)

    def _read_field(self, noise=True):
        """SIS-01's field transmitters (lock held): TT-301A to C on the
        battery with their calibration offsets, TT-401 at the plant room's
        ceiling, AT-401's smoke."""
        cfg = self.sis_config.get("sensors") or {}
        phys, rng = self.physics, self._rng

        def gauss(sigma):
            return rng.gauss(0, sigma) if noise else 0.0

        temp = self._battery_temp()
        offsets = cfg.get("tt301_offsets") or [0.0] * len(sismod.BATTERY_SENSORS)
        for name, offset in zip(sismod.BATTERY_SENSORS, offsets):
            if name in self.points:
                self._transmitter[name] = temp + offset + gauss(cfg.get("tt301_noise", 0.0))
        room = phys["plant_room_temp"]
        if sismod.HEAT_SENSOR in self.points:
            # the enclosure's air itself, not TT-101's reading of it
            self._transmitter[sismod.HEAT_SENSOR] = (room + phys["heat_detector_coupling"]
                                                     * (self._te - room)
                                                     + gauss(cfg.get("heat_noise", 0.0)))
        if sismod.SMOKE_SENSOR in self.points:
            self._transmitter[sismod.SMOKE_SENSOR] = max(0.0, self._smoke + gauss(cfg.get("smoke_noise", 0.0)))

    def _final_elements(self, now):
        """The final elements follow SIS-01's outputs (lock held), in every
        mode, after anything PLC-01 did: BI-101 follows its coil XY-301B, an
        energised XY-401A opens CB-101 and closes UPS-101's emergency power
        off input (UPS-101.EPO follows it, energised or not), the end of
        XY-401B's release pulse empties SUP-401's cylinder (PSL-401 LOW).
        Then the supply, so EA-101, UPS-101.BATT, .OUT and .CHGR follow at
        once."""
        if self._sis is None and not self._battery_model:
            return
        breaker = None
        if self._sis is not None:
            v, fe = self._values, sismod.FINAL_ELEMENTS
            coil = v[fe["isolator_coil"]]
            if "battery_isolator" in v and v["battery_isolator"] != coil:
                why = self._changed.get(fe["isolator_coil"]) or PLANT_CAUSE
                self._set("battery_isolator", coil, "sis", "internal", why.source_ip, why.simulated)
            if v[fe["breaker_trip"]] and v["mains_breaker"]:
                why = self._changed.get(fe["breaker_trip"]) or PLANT_CAUSE
                if self._set("mains_breaker", 0, "sis", "internal", why.source_ip, why.simulated):
                    breaker = self._changed["mains_breaker"]
                    if BREAKER_TRIPPED_POINT in v:
                        # the shunt coil opened it: its bell alarm contact
                        # says tripped, until it is next closed
                        self._derived(BREAKER_TRIPPED_POINT, 1, "plant", why)
            epo = 1 if v[fe["breaker_trip"]] else 0
            if "ups_epo" in v and v["ups_epo"] != epo:
                # the same relay's other contact: UPS-101's remote emergency
                # power off input, which does not latch in the UPS
                why = self._changed.get(fe["breaker_trip"]) or PLANT_CAUSE
                if self._set("ups_epo", epo, "plant", "internal", why.source_ip, why.simulated):
                    breaker = breaker or self._changed["ups_epo"]
            release = v[fe["release"]]
            if self._release_was and not release and self._cylinder_full:
                self._cylinder_full = False
                why = self._changed.get(fe["release"]) or PLANT_CAUSE
                self._set_sis(sismod.SIS_POINTS["pressure"], 1, "sis", "internal", why.source_ip,
                              why.simulated, {"operation": "set"})
            self._release_was = release
        self._update_supply(now, breaker)

    def _thermal_cause(self, now):
        """The over-temperature alarm and ATM-001's thermal shutdown follow
        the latest write to the setpoint or the fan override within
        thermal_cause_seconds; failing that, the latest of those writes that
        still holds its point away from its default, however old (a setpoint
        left high or a fan left starved keeps the ATM cycling); with
        neither, the plant's own."""
        since = now - self.timing["thermal_cause_seconds"]
        return self._pick([self._changed[n] for n in THERMAL_INPUTS if n in self._changed
                           and (self._changed[n].at >= since or self._values[n] != self._default(n))])
