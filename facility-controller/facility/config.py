# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Load and validate config/facility.yaml, the facility controller's point map."""

import math
import os

import yaml

from .dispenser import DEFAULT_CDM, check_cdm
from .plant import DEFAULT_PHYSICS, check_physics, zone_types
from .sis import check_points, check_sis

DEFAULT_CONFIG_DIR = "/app/config"

KINDS = ("sensor", "state", "command", "setpoint")
TYPES = ("bool", "int", "float")
MODBUS_TABLES = ("coil", "discrete_input", "holding_register", "input_register")
# Tables a client can write: only coils and holding registers.
MODBUS_WRITABLE = ("coil", "holding_register")
# Every timing value is a delay or a duration, so each must be a finite number
# greater than 0. A zero would make a poller spin without pausing.
POSITIVE_TIMING = (
    "tick_seconds", "telemetry_seconds", "mqtt_publish_seconds",
    "bacnet_sync_seconds", "bms_poll_seconds", "service_visit_minutes",
    "service_visit_first_minutes", "service_visit_duration_minutes",
    "strike_release_seconds", "siren_test_seconds", "thermal_cause_seconds",
    "camera_status_seconds", "sis_historian_seconds", "breaker_close_feedback_seconds",
)
# Timings where 0 is meaningful: no linger after a person leaves, a camera or
# an ATM PC that is back the moment it can be, and outages turned off.
NON_NEGATIVE_TIMING = (
    "camera_linger_seconds", "camera_boot_seconds", "atm_boot_seconds",
    "mains_outage_minutes", "mains_outage_first_minutes", "mains_outage_seconds",
)
# The plant monitoring station's settings that are delays or durations.
POSITIVE_HMI = (
    "modbus_poll_seconds", "bacnet_poll_seconds", "services_poll_seconds",
    "camera_stale_seconds", "history_minutes", "history_step_seconds", "sis_poll_seconds",
)
# Every fixed source port the container's own clients use. They identify those
# clients in the logs, so each must be unique and differ from the listening ports.
SOURCE_PORTS = (
    ("modbus", "bms_source_port"), ("modbus", "hmi_source_port"),
    ("bacnet", "bridge_source_port"), ("bacnet", "bms_source_port"), ("bacnet", "hmi_source_port"),
    ("mqtt", "plant_source_port"), ("mqtt", "camera_source_port"), ("mqtt", "hmi_source_port"),
    ("s7", "hmi_source_port"), ("s7", "historian_source_port"),
)
# The protocols the plant always serves; protocols.s7 is SIS-01's, required
# only with a sis section.
PROTOCOLS = ("modbus", "bacnet", "mqtt")
# The plant monitoring station's defaults. load() fills them in when
# facility.yaml leaves them out (a config from before the station, for
# example), so the station's clients and the request loggers always agree on
# which source ports are the station's. s7's only with a sis section.
HMI_SOURCE_PORTS = {"modbus": 47905, "bacnet": 47906, "mqtt": 47907, "s7": 47908}
HMI_DEFAULT_PORT = 8084
# What the station uses when config/facility.yaml leaves something out. The
# shipped file sets every one of these; they are here once so that a trimmed
# config (a test's, for one) still loads. sis only with a sis section.
HMI_DEVICES = {
    "plc": {"id": "PLC-01", "service": "facility"},
    "bms": {"id": "BMS-01", "service": "bacserv"},
    "bus": {"id": "BUS-01", "service": "mosquitto"},
    "cam": {"id": "CAM-01", "service": "facility"},
    "sis": {"id": "SIS-01", "service": "facility"},
    "station": {"id": "HMI-01", "service": "hmi"},
}
# What exists only with SIS-01: the station's device, its source port and its
# trend.
SIS_ONLY_DEVICES = ("sis",)
SIS_ONLY_SOURCE_PORTS = ("s7",)
HMI_ALARMS = {
    "ups_low_percent": 20, "cassette_low_percent": 20, "warning_percent": 40,
    "over_temperature_warning_margin": 2.0, "cash_out_bundles": 3, "cash_out_window_seconds": 60,
    "ups_cutoff_warning_percent": 30,
    "ups_battery_temp_warning": 40.0, "sis_heartbeat_seconds": 5,
    "sis_bpcs_tolerance": 3.0, "sis_bpcs_seconds": 30,
}
HMI_SIS_TREND = [
    {"point": "sis_tt301a", "axis": "left"}, {"point": "sis_tt301b", "axis": "left"},
    {"point": "sis_tt301c", "axis": "left"}, {"point": "ups_battery_temp", "axis": "left"},
    {"point": "enclosure_temp", "axis": "left"}, {"point": "sis_at401", "axis": "right"},
]
# protocols.s7, SIS-01's S7comm settings: whole numbers, each between these.
S7_SETTINGS = {"rack": (0, 7), "max_pdu": (240, 960), "max_jobs": (1, 8), "max_connections": (1, 64)}
# hmi.alarms values compared with a percentage setpoint: 0 to 100.
HMI_PERCENT_ALARMS = ("ups_cutoff_warning_percent",)
# The station's alarms that leave its list once they return to normal, with
# no acknowledgement: the routine ones.
HMI_SELF_CLEARING_ALARMS = ["mains_fail", "ups_battery", "maintenance"]
# How far a BACnet reading may differ from the PLC's before the station calls
# it a mismatch: per sensor, a default for the others, and one for setpoints.
HMI_BMS_TOLERANCE = {"default": 1.0, "setpoint": 0.05, "enclosure_temp": 1.5, "humidity": 3.0, "ups_battery": 3.0}
HMI_MQTT_CLIENT_ID = "hmi-siteview-01"
HMI_TREND = [
    {"point": "enclosure_temp", "axis": "left"}, {"point": "temp_setpoint", "axis": "left"},
    {"point": "humidity", "axis": "right"}, {"point": "ups_battery", "axis": "right"},
    {"point": "cassette_level", "axis": "right"},
]
# The trends' operating ranges, {side: [low, high]}: a side with no entry is
# drawn on the union of its pens' display ranges. hmi.trend_axes is the site
# trend's, hmi.sis_trend_axes the SIS-01 display's (with SIS-01 only).
HMI_TREND_AXES = {"left": [10, 50]}
HMI_SIS_TREND_AXES = {"left": [10, 80], "right": [0, 25]}
TREND_SIDES = ("left", "right")
# The station's history (minutes, and seconds between samples), when
# hmi.history_minutes and hmi.history_step_seconds are left out; the trends'
# spans (hmi.trend_spans_minutes) are then the whole history alone.
HMI_HISTORY_MINUTES = 120
HMI_HISTORY_STEP_SECONDS = 5
# physics.lab_compression: each compressed mass or rate, the real-life figure
# its entry gives, and the lab figure in force it is compared with. A heat
# capacity is compressed by real / lab, a rate by lab / real.
LAB_FIGURES = {
    "enclosure": ("real_heat_capacity_j_per_k", "capacity",
                  lambda p: p["thermal_time_constant"] * p["nominal_heat_w"] / p["enclosure_heat_rise"]),
    "battery_heating": ("real_heat_capacity_j_per_k", "capacity", lambda p: p["battery_heat_capacity_j_per_k"]),
    "battery_ageing": ("real_percent_per_hour", "rate", lambda p: p["battery_ageing_lab_percent_per_hour"]),
}
# The BACnet objects bacnet-stack 0.8.5's bacserv provides: type -> (object
# type number, how many instances exist). The plant's own objects are the
# first eleven binary values and four analog values; binary-value 10 is
# BMS-01's fire alarm from SIS-01, binary-value 11 to 17 the power and fire
# chain a plant-room BMS gets (SUP-401's pre-discharge and release,
# SIS-01's bypass status, UPS-101 on battery, its output, a failed battery
# and the battery isolator) and analog-value 4 the battery's
# temperature (MAX_BINARY_VALUES 18 and MAX_ANALOG_VALUES 5 in
# bacnet/bacserv-facility.patch, which must agree).
BACNET_TYPES = {"analog-value": (2, 5), "binary-value": (5, 18)}


class ConfigError(Exception):
    pass


def config_dir():
    return os.environ.get("FACILITY_CONFIG_DIR", DEFAULT_CONFIG_DIR)


def load(path=None):
    """Read facility.yaml, apply environment overrides and validate it."""
    path = path or os.path.join(config_dir(), "facility.yaml")
    with open(path, "r", encoding="utf-8") as handle:
        cfg = yaml.safe_load(handle)
    if not isinstance(cfg, dict):
        raise ConfigError("%s is not a mapping" % path)
    _apply_env(cfg)
    apply_defaults(cfg)
    validate(cfg)
    return cfg


def has_sis(cfg):
    """True when the config has SIS-01 (a sis section)."""
    return cfg.get("sis") is not None


def apply_defaults(cfg):
    """Fill in the station's port and source ports if they are missing. The
    station's SIS-01 device, its S7 source port and its SIS trend exist only
    with a sis section: without one they are taken out, so a config without
    SIS-01 runs exactly as one from before it."""
    sis = has_sis(cfg)
    if cfg.get("hmi") is None:
        cfg["hmi"] = {}
    if isinstance(cfg["hmi"], dict):
        hmi = cfg["hmi"]
        hmi.setdefault("port", HMI_DEFAULT_PORT)
        devices = hmi.setdefault("devices", {})
        if isinstance(devices, dict):
            for key, device in HMI_DEVICES.items():
                if key in SIS_ONLY_DEVICES and not sis:
                    devices.pop(key, None)
                elif isinstance(devices.get(key), dict):
                    for field, value in device.items():
                        devices[key].setdefault(field, value)
                else:
                    devices.setdefault(key, dict(device))
        alarms = hmi.setdefault("alarms", {})
        if isinstance(alarms, dict):
            for key, value in HMI_ALARMS.items():
                alarms.setdefault(key, value)
        hmi.setdefault("self_clearing_alarms", list(HMI_SELF_CLEARING_ALARMS))
        hmi.setdefault("trend", [dict(pen) for pen in HMI_TREND])
        hmi.setdefault("trend_axes", {side: list(span) for side, span in HMI_TREND_AXES.items()})
        if sis:
            hmi.setdefault("sis_trend", [dict(pen) for pen in HMI_SIS_TREND])
            hmi.setdefault("sis_trend_axes", {side: list(span) for side, span in HMI_SIS_TREND_AXES.items()})
        else:
            hmi.pop("sis_trend", None)
            hmi.pop("sis_trend_axes", None)
        tolerance = hmi.setdefault("bms_tolerance", {})
        if isinstance(tolerance, dict):
            for key, value in HMI_BMS_TOLERANCE.items():
                tolerance.setdefault(key, value)
    mqtt_section = (cfg.get("protocols") or {}).get("mqtt")
    if isinstance(mqtt_section, dict):
        mqtt_section.setdefault("hmi_client_id", HMI_MQTT_CLIENT_ID)
    for proto, port in HMI_SOURCE_PORTS.items():
        if proto in SIS_ONLY_SOURCE_PORTS and not sis:
            continue
        section = (cfg.get("protocols") or {}).get(proto)
        if isinstance(section, dict):
            section.setdefault("hmi_source_port", port)
    return cfg


def _env_number(env):
    """An environment override that must be a number above 0, or None if it
    is not set."""
    raw = os.environ.get(env)
    if not raw:
        return None
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError("%s must be a number, got %r" % (env, raw))
    if not math.isfinite(value) or value <= 0:
        raise ConfigError("%s must be greater than 0, got %r" % (env, raw))
    return value


def _apply_env(cfg):
    # An empty section in the file loads as None: treat it as empty, and
    # leave anything else that is not a mapping for validate() to name
    for section in ("site", "timing"):
        if cfg.get(section) is None:
            cfg[section] = {}
    site, timing = cfg["site"], cfg["timing"]
    if not (isinstance(site, dict) and isinstance(timing, dict)):
        return
    if os.environ.get("FACILITY_SITE_ID"):
        site["id"] = os.environ["FACILITY_SITE_ID"]
    for env, key in (("FACILITY_BMS_POLL_SECONDS", "bms_poll_seconds"),
                     ("FACILITY_SERVICE_VISIT_MINUTES", "service_visit_minutes")):
        value = _env_number(env)
        if value is not None:
            timing[key] = value
    # A short slot's battery: a smaller heat capacity heats and cools it
    # faster (150 J/K brings SIF-1's trip from about 15 minutes to 5).
    value = _env_number("FACILITY_BATTERY_HEAT_CAPACITY")
    if value is not None:
        if cfg.get("physics") is None:
            cfg["physics"] = {}
        if isinstance(cfg["physics"], dict):
            cfg["physics"]["battery_heat_capacity_j_per_k"] = value


def _is_number(value):
    return (not isinstance(value, bool) and isinstance(value, (int, float))
            and math.isfinite(value))


def _is_port(value):
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value < 65536


def _validate_ports(cfg):
    protocols = cfg["protocols"]
    listening = {}
    for proto in PROTOCOLS + ("s7",):
        if proto not in protocols:
            continue
        port = protocols[proto].get("port")
        if not _is_port(port):
            raise ConfigError("protocols.%s.port must be a port number, got %r" % (proto, port))
        if port in listening:
            raise ConfigError("protocols.%s.port %d is already %s" % (proto, port, listening[port]))
        listening[port] = "protocols.%s.port" % proto
    hmi = cfg.get("hmi")
    if isinstance(hmi, dict):
        port = hmi.get("port", HMI_DEFAULT_PORT)
        if not _is_port(port):
            raise ConfigError("hmi.port must be a port number, got %r" % (port,))
        if port in listening:
            raise ConfigError("hmi.port %d is already %s" % (port, listening[port]))
        listening[port] = "hmi.port"
    seen = dict(listening)
    for proto, key in SOURCE_PORTS:
        if key not in (protocols.get(proto) or {}):
            continue
        port = protocols[proto][key]
        where = "protocols.%s.%s" % (proto, key)
        if not _is_port(port):
            raise ConfigError("%s must be a port number, got %r" % (where, port))
        if port in seen:
            raise ConfigError("%s %d is already used by %s" % (where, port, seen[port]))
        seen[port] = where


def _validate_hmi(hmi):
    if not isinstance(hmi, dict):
        raise ConfigError("hmi must be a mapping")
    for key in POSITIVE_HMI:
        if key in hmi and (not _is_number(hmi[key]) or hmi[key] <= 0):
            raise ConfigError("hmi.%s must be a number greater than 0, got %r" % (key, hmi[key]))
    for key in ("product", "version", "operator", "access_level", "supervisor_socket"):
        if key in hmi and not isinstance(hmi[key], str):
            raise ConfigError("hmi.%s must be a string" % key)
    devices = hmi.get("devices", {})
    if not isinstance(devices, dict):
        raise ConfigError("hmi.devices must be a mapping")
    for key, device in devices.items():
        if (not isinstance(device, dict) or not isinstance(device.get("id"), str) or not device.get("id")
                or not isinstance(device.get("service", ""), str)):
            raise ConfigError("hmi.devices.%s needs an id (and a service name)" % key)
    alarms = hmi.get("alarms", {})
    if not isinstance(alarms, dict):
        raise ConfigError("hmi.alarms must be a mapping")
    for key, value in alarms.items():
        if not _is_number(value) or value < 0:
            raise ConfigError("hmi.alarms.%s must be a number of 0 or more, got %r" % (key, value))
        if key in HMI_PERCENT_ALARMS and value > 100:
            raise ConfigError("hmi.alarms.%s is a percentage: 0 to 100, got %r" % (key, value))
    clearing = hmi.get("self_clearing_alarms", [])
    if not isinstance(clearing, list) or not all(isinstance(name, str) and name for name in clearing):
        raise ConfigError("hmi.self_clearing_alarms must be a list of alarm names, got %r" % (clearing,))
    tolerance = hmi.get("bms_tolerance", {})
    if not isinstance(tolerance, dict) or not all(_is_number(v) and v >= 0 for v in tolerance.values()):
        raise ConfigError("hmi.bms_tolerance must map names to numbers of 0 or more")
    for key in ("trend", "sis_trend"):
        trend = hmi.get(key, [])
        if not isinstance(trend, list) or not all(
                isinstance(pen, dict) and isinstance(pen.get("point"), str) and pen.get("axis") in TREND_SIDES
                for pen in trend):
            raise ConfigError("hmi.%s must be a list of {point, axis: left|right}" % key)
    spans = hmi.get("trend_spans_minutes")
    if spans is not None:
        history = hmi.get("history_minutes", HMI_HISTORY_MINUTES)
        if (not isinstance(spans, list) or not spans or not all(_is_number(x) and x > 0 for x in spans)
                or (_is_number(history) and any(x > history for x in spans))):
            raise ConfigError("hmi.trend_spans_minutes must be a list of minutes greater than 0, each at most "
                              "hmi.history_minutes (%r), got %r" % (history, spans))
    for key in ("trend_axes", "sis_trend_axes"):
        axes = hmi.get(key, {})
        if axes is None:
            axes = {}
        if not isinstance(axes, dict) or any(side not in TREND_SIDES for side in axes):
            raise ConfigError("hmi.%s must map left and right to [low, high]" % key)
        for side, span in axes.items():
            if (not isinstance(span, list) or len(span) != 2 or not all(_is_number(x) for x in span)
                    or not span[0] < span[1]):
                raise ConfigError("hmi.%s.%s must be [low, high], two numbers with low below high, got %r"
                                  % (key, side, span))


def _check_lab_compression(section):
    """physics.lab_compression: a mapping of LAB_FIGURES' keys to {label, the
    real-life figure greater than 0}."""
    if section is None:
        return
    if not isinstance(section, dict):
        raise ConfigError("physics.lab_compression must be a mapping")
    for key, entry in section.items():
        if key not in LAB_FIGURES:
            raise ConfigError("physics.lab_compression.%s: must be one of %s"
                              % (key, ", ".join(sorted(LAB_FIGURES))))
        real = LAB_FIGURES[key][0]
        if (not isinstance(entry, dict) or not isinstance(entry.get("label"), str) or not entry["label"].strip()
                or not _is_number(entry.get(real)) or entry[real] <= 0):
            raise ConfigError("physics.lab_compression.%s needs a label and %s, a number greater than 0"
                              % (key, real))


def _round_factor(factor):
    """A compression factor as the station states it: a whole number, to two
    significant figures from 100 up (x20, x60, x10000)."""
    if factor >= 100:
        digits = int(math.floor(math.log10(factor))) - 1
        return int(round(factor / 10 ** digits) * 10 ** digits)
    return int(round(factor))


def lab_factors(physics):
    """The lab's time compression in force, [{key, label, kind, factor}] in the
    order physics.lab_compression lists them: each mass's real heat capacity
    over the lab's, each rate's lab rate over the real one, from the values
    the plant runs with (an environment override included). An entry whose
    lab figure is 0 or less (the ageing switched off) is left out."""
    physics = physics or {}
    merged = dict(DEFAULT_PHYSICS, **physics)
    out = []
    for key, entry in (physics.get("lab_compression") or {}).items():
        if key not in LAB_FIGURES or not isinstance(entry, dict):
            continue
        real_key, how, lab_of = LAB_FIGURES[key]
        try:
            lab, real = float(lab_of(merged)), float(entry.get(real_key))
        except (KeyError, TypeError, ValueError, ZeroDivisionError):
            continue
        if not (math.isfinite(lab) and math.isfinite(real)) or lab <= 0 or real <= 0:
            continue
        factor = real / lab if how == "capacity" else lab / real
        out.append({"key": key, "label": str(entry.get("label", key)), "kind": how, "factor": _round_factor(factor)})
    return out


def _validate_s7(s7):
    """protocols.s7, SIS-01's S7comm settings."""
    if not isinstance(s7, dict):
        raise ConfigError("protocols.s7 must be a mapping")
    for key, (low, high) in S7_SETTINGS.items():
        value = s7.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ConfigError("protocols.s7.%s must be a whole number from %d to %d, got %r"
                              % (key, low, high, value))
    slots = s7.get("slots")
    if (not isinstance(slots, list) or not slots or len(set(slots)) != len(slots)
            or not all(isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= 31 for x in slots)):
        raise ConfigError("protocols.s7.slots must be a list of different slot numbers from 0 to 31, got %r"
                          % (slots,))
    idle = s7.get("idle_seconds")
    if not _is_number(idle) or idle <= 0:
        raise ConfigError("protocols.s7.idle_seconds must be a number greater than 0, got %r" % (idle,))
    for key in ("hmi_source_port", "historian_source_port"):
        if key not in s7:
            raise ConfigError("protocols.s7.%s is missing" % key)


def validate(cfg):
    """Raise ConfigError for anything that would give two points the same
    address, or reference something a protocol cannot provide."""
    for section in ("site", "protocols", "timing", "points"):
        if section not in cfg:
            raise ConfigError("missing section %r" % section)
    for section in ("site", "protocols", "timing"):
        if not isinstance(cfg[section], dict):
            raise ConfigError("%s must be a mapping" % section)
    if not isinstance(cfg["points"], list) or not all(isinstance(p, dict) for p in cfg["points"]):
        raise ConfigError("points must be a list of mappings")
    sis = cfg.get("sis")
    if sis is not None and not isinstance(sis, dict):
        raise ConfigError("sis must be a mapping")
    for proto in PROTOCOLS + (("s7",) if sis is not None else ()):
        if proto not in cfg["protocols"]:
            raise ConfigError("missing protocols.%s" % proto)
        if not isinstance(cfg["protocols"][proto], dict):
            raise ConfigError("protocols.%s must be a mapping" % proto)
    if "s7" in cfg["protocols"]:
        _validate_s7(cfg["protocols"]["s7"])
    # What the controller reads at start-up without a default of its own
    for key in ("id", "asset"):
        value = cfg["site"].get(key)
        if not isinstance(value, str) or not value.strip():
            raise ConfigError("site.%s must be a non-empty string, got %r" % (key, value))
    root = cfg["protocols"]["mqtt"].get("root")
    if not isinstance(root, str) or not root.strip("/ "):
        raise ConfigError("protocols.mqtt.root must be a non-empty string, got %r" % (root,))
    for proto, key, high in (("modbus", "unit_id", 255),
                             ("bacnet", "device_instance", 4194302)):
        value = cfg["protocols"][proto].get(key)
        if value is not None and (isinstance(value, bool) or not isinstance(value, int)
                                  or not 0 <= value <= high):
            raise ConfigError("protocols.%s.%s must be a whole number from 0 to %d, got %r"
                              % (proto, key, high, value))
    for key in POSITIVE_TIMING:
        if key in cfg["timing"]:
            value = cfg["timing"][key]
            if (isinstance(value, bool) or not isinstance(value, (int, float))
                    or not math.isfinite(value) or value <= 0):
                raise ConfigError("timing.%s must be a number greater than 0, got %r"
                                  % (key, value))
    for key in NON_NEGATIVE_TIMING:
        value = cfg["timing"].get(key)
        if value is not None and (not _is_number(value) or value < 0):
            raise ConfigError("timing.%s must be a number of 0 or more, got %r" % (key, value))
    limit = cfg["timing"].get("siren_resound_limit")
    if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit < 0):
        raise ConfigError("timing.siren_resound_limit must be a whole number of 0 or more "
                          "(0: never), got %r" % (limit,))
    physics = cfg.get("physics")
    if physics is None:
        physics = {}
    if not isinstance(physics, dict):
        raise ConfigError("physics must be a mapping")
    # The plant and the dispenser refuse these at start-up; refuse them here,
    # where the message names the file.
    try:
        check_physics(physics)
        check_cdm({key: physics.get(key, value) for key, value in DEFAULT_CDM.items()})
    except ValueError as exc:
        raise ConfigError(str(exc))
    _check_lab_compression(physics.get("lab_compression"))
    _validate_ports(cfg)
    if "hmi" in cfg:
        _validate_hmi(cfg["hmi"])
    seen = {"name": set(), "modbus": set(), "bacnet": set(), "mqtt": set(), "tag": set()}
    for point in cfg["points"]:
        name = point.get("name")
        if not name or name in seen["name"]:
            raise ConfigError("missing or duplicate point name %r" % name)
        seen["name"].add(name)
        if point.get("kind") not in KINDS:
            raise ConfigError("%s: kind must be one of %s" % (name, KINDS))
        if point.get("type") not in TYPES:
            raise ConfigError("%s: type must be one of %s" % (name, TYPES))
        if "default" not in point:
            raise ConfigError("%s: missing default" % name)
        tag = point.get("tag")
        if tag is not None:
            if not isinstance(tag, str) or not tag or tag in seen["tag"]:
                raise ConfigError("%s: tag must be a unique, non-empty string" % name)
            seen["tag"].add(tag)
        states = point.get("states")
        if states is not None:
            if (not isinstance(states, list) or len(states) < 2
                    or not all(isinstance(x, str) and x for x in states)):
                raise ConfigError("%s: states must be a list of at least two names" % name)
            if point["type"] == "bool" and len(states) != 2:
                raise ConfigError("%s: a bool point needs exactly two states" % name)
            if point["type"] == "float":
                raise ConfigError("%s: a float point cannot have states" % name)
        display = point.get("display")
        if display is not None and (not isinstance(display, list) or len(display) != 2
                                    or not all(_is_number(x) for x in display) or display[0] >= display[1]):
            raise ConfigError("%s: display must be [low, high] with low < high" % name)
        writable = point["kind"] in ("command", "setpoint")
        modbus = point.get("modbus")
        if modbus:
            table = modbus.get("table")
            if table not in MODBUS_TABLES:
                raise ConfigError("%s: modbus.table must be one of %s"
                                  % (name, MODBUS_TABLES))
            if writable != (table in MODBUS_WRITABLE):
                raise ConfigError("%s: a %s point cannot live in %s"
                                  % (name, point["kind"], table))
            key = (table, modbus.get("address"))
            if not isinstance(key[1], int) or key in seen["modbus"]:
                raise ConfigError("%s: bad or duplicate modbus address %r"
                                  % (name, key))
            seen["modbus"].add(key)
            if table in ("holding_register", "input_register"):
                scale = modbus.get("scale", 1)
                if scale not in (1, 10, 100):
                    raise ConfigError("%s: modbus.scale must be 1, 10 or 100"
                                      % name)
            # a register a client reads as INT16 (two's complement); the
            # server encodes negative values that way whatever this says
            signed = modbus.get("signed", False)
            if not isinstance(signed, bool) or (signed and table not in ("holding_register", "input_register")):
                raise ConfigError("%s: modbus.signed must be true or false, and true only on a register"
                                  % name)
        bacnet = point.get("bacnet")
        if bacnet:
            spec = BACNET_TYPES.get(bacnet.get("type"))
            if spec is None:
                raise ConfigError("%s: bacnet.type must be one of %s"
                                  % (name, sorted(BACNET_TYPES)))
            instance = bacnet.get("instance")
            if not isinstance(instance, int) or not 0 <= instance < spec[1]:
                raise ConfigError("%s: bacnet.instance %r out of range for %s"
                                  % (name, instance, bacnet["type"]))
            key = (bacnet["type"], instance)
            if key in seen["bacnet"]:
                raise ConfigError("%s: duplicate bacnet object %r" % (name, key))
            seen["bacnet"].add(key)
        mqtt = point.get("mqtt")
        if mqtt:
            topic = mqtt.get("topic")
            if not topic or topic in seen["mqtt"]:
                raise ConfigError("%s: missing or duplicate mqtt topic %r"
                                  % (name, topic))
            seen["mqtt"].add(topic)
    # The alarm logic and baseline use these by name.
    needed = {"alarm_armed", "maintenance_mode", "alarm_state", "door_closed",
              "service_door_closed", "tamper", "motion", "siren",
              "strike_release", "alarm_entry_delay", "alarm_exit_delay",
              "siren_duration", "enclosure_temp", "temp_setpoint", "temp_alarm",
              "humidity", "ups_battery", "mains_ok", "mains_voltage",
              "ups_on_battery", "load_powered", "power_draw", "camera_record",
              "fan_override", "fan_speed", "atm_mode", "cdm_state",
              "notes_presented", "cassette_level", "dispenser_inhibit",
              "mains_breaker", "ups_test", "ups_output_enable", "ups_test_seconds",
              "ups_low_cutoff", "ups_runtime", "atm_thermal_shutdown"}
    missing = needed - seen["name"]
    if missing:
        raise ConfigError("points missing that the plant needs: %s"
                          % sorted(missing))
    try:
        zone_types(cfg["points"])
        # SIS-01: where it holds each point over S7, and its own section.
        # Without a sis section no point may have an s7 block.
        check_points(cfg["points"], sis)
        if sis is not None:
            check_sis(sis, cfg["points"])
    except ValueError as exc:
        raise ConfigError(str(exc))
    hmi = cfg.get("hmi") if isinstance(cfg.get("hmi"), dict) else {}
    for key in ("trend", "sis_trend"):
        for pen in hmi.get(key, []):
            if isinstance(pen, dict) and pen.get("point") not in seen["name"]:
                raise ConfigError("hmi.%s: no point named %r" % (key, pen.get("point")))
    return cfg
