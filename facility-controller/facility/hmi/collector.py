# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Data collection for the plant monitoring station.

The station is a client of the plant, the way a real SCADA HMI is. It never
reads the plant model directly:

  PLC-01  Modbus/TCP 502       every point, once a second; operator commands
  BMS-01  BACnet/IP 47808/udp  the BACnet objects, every few seconds
  BUS-01  MQTT 1883            the whole site topic tree, as a subscriber
  CAM-01  the camera's status and events on BUS-01
  SIS-01  S7comm 102           the safety controller's blocks, outputs, inputs,
                               mode, LEDs, protection level and diagnostic
                               buffer, once a second (only with a sis section)

and it reads supervisord's process table for the diagnostics panel. So a service
that is stopped, killed or broken shows up exactly as it would on a real site: as
a communication failure, stale values, a lost video signal or an alarm.

SIS-01 is read as an HMI reads a safety controller: over S7comm, as an OP
connection from its own loopback port, decoded with the same address map an S7
client would use. The station never writes to SIS-01 over S7. Its cabinet
controls (the key, the CPU's RUN/STOP switch, the RESET, BYPASS and NORMAL
pushbuttons) are the cabinet's own, reached through the panel socket inside
the container, which the station also reads for the key's and the switch's
positions.

From what it reads the collector derives alarms (raised, acknowledged and
returned to normal, ISA-18.2 style), a cross-check of the BMS against the PLC, an
event journal and a trend history, and it publishes a snapshot for the web server
once a second. An alarm that returns to normal stays listed until an operator
acknowledges it, except the routine ones in hmi.self_clearing_alarms, which
leave the list as they return to normal (their return is still journalled and
logged as cleared).

What the control room sees also goes to the netbank_facility stream, with actor
"hmi": each alarm raised, returned to normal or acknowledged (event_type alarm,
point the station's alarm id, the id /api/ack and hmi_ack use), each change in
a service's state as supervisord reports it (state_change, operation
service_state or service_restart, point the program name), and the station's
own start (service_state for its own program, old_value null: its alarm list
starts empty).
"""

import calendar
import collections
import json
import logging
import math
import os
import struct
import threading
import time

from .. import bacnet, mqtt, supervisor_client
from ..bacnet_bridge import BacnetClient, BacnetRequestError
from ..config import (HMI_ALARMS, HMI_BMS_TOLERANCE, HMI_DEFAULT_PORT, HMI_DEVICES, HMI_HISTORY_MINUTES,
                      HMI_HISTORY_STEP_SECONDS, HMI_MQTT_CLIENT_ID, HMI_SELF_CLEARING_ALARMS, HMI_SIS_TREND_AXES,
                      HMI_SOURCE_PORTS, HMI_TREND, HMI_TREND_AXES, lab_factors)
from ..events import timestamp as event_timestamp
from ..modbus_client import ModbusClient, ModbusError
from ..plant import DEFAULT_PHYSICS, ZONE_24_HOUR
from ..sis import DIAG, FINAL_ELEMENTS, function_event

LOG = logging.getLogger("facility.hmi")

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
JOURNAL_SIZE = 200
SNAPSHOT_JOURNAL = 60
CAMERA_EVENTS = 12
MAX_PAYLOAD = 4096
# The station's MQTT keepalive. A broker that stops answering (hung, not
# closed) is detected after one and a half keepalives with nothing received.
MQTT_KEEPALIVE = 10
# A BMS value is only compared with the PLC once the PLC value has been steady
# for long enough that the change has passed through the bridge (one sync) and
# been read back over BACnet (one poll): at least this long, and longer when
# those intervals are set longer. For a command or setpoint the BMS value must
# be steady too, because a BACnet write to one is accepted and reaches the PLC
# on the bridge's next sync.
STEADY_SECONDS = 10.0
# Links and services are still coming up when the station starts with the
# container, so communication and service alarms wait this long.
STARTUP_GRACE = 15.0
# A service whose process id changed between two polls was restarted, perhaps
# too quickly for a poll to see it down. The alarm stays active this long.
RESTART_ALARM_SECONDS = 10.0
# An operator's command is reported by its effect, not by the write's
# acceptance (G06): "sent" when PLC-01 accepts the write, "done" once a
# Modbus read that began after it shows the effect, "not executed" (with the
# reason the devices give) when COMMAND_POLLS such reads have not, and "no
# readback" when no read has come within COMMAND_EXPIRE_SECONDS (PLC-01 not
# answering). The snapshot carries the last COMMANDS_SHOWN of them.
COMMAND_POLLS = 2
COMMAND_EXPIRE_SECONDS = 10.0
COMMANDS_KEPT = 32
COMMANDS_SHOWN = 8
# The alarm thresholds (UPS low, cassette low, the cash-out count and window,
# the UPS cut-off warning) are hmi.alarms in config/facility.yaml, and the
# device names hmi.devices; config.HMI_ALARMS fills in any a trimmed config
# leaves out. hmi.self_clearing_alarms (config.HMI_SELF_CLEARING_ALARMS when
# left out) lists the alarms that leave the list as soon as they return to
# normal; "maintenance" also covers the low-severity tamper raised while
# maintenance mode is on.
ATM_MODES = ("in_service", "session", "supervisor")

# SIS-01 over S7comm. The station connects as an OP (connection type 2) to
# rack protocols.s7.rack, this slot when it is configured (the first
# configured one otherwise). Every hmi.sis_poll_seconds it reads the blocks
# and images, the mode (SZL 0x0424) and the LEDs (SZL 0x0074); every
# SIS_SLOW_SECONDS the protection level (SZL 0x0232 index 4) and the newest
# diagnostic entries (SZL 0x01A0); on connecting the whole diagnostic buffer
# (SZL 0x00A0); on connecting and every SIS_NAMEPLATE_SECONDS the nameplate
# (SZL 0x0011 and 0x001C). The link is failed after two failed polls in a
# row, as PLC-01's is.
SIS_CONNECTION_TYPE = 2
SIS_STATION_SLOT = 2
SIS_SOURCE_PORT = 47908
SIS_SLOW_SECONDS = 5.0
SIS_NAMEPLATE_SECONDS = 60.0
SIS_DIAGNOSTIC_SHOWN = 10
SZL_IDENTITY, SZL_COMPONENTS, SZL_PROTECTION, SZL_DIAGNOSTIC, SZL_DIAGNOSTIC_NEWEST = (
    0x0011, 0x001C, 0x0232, 0x00A0, 0x01A0)
SZL_PROTECTION_INDEX = 4
# SZL 0x001C's text records, by index (record 9, the manufacturer, is binary).
SZL_COMPONENT_TEXT = {1: "system_name", 2: "module_name", 3: "plant_id", 4: "copyright", 5: "serial_number",
                      7: "module_type", 8: "memory_card_serial", 10: "oem", 11: "location"}
# The diagnostic entries a proof test leaves (info1 the function, from 1).
PROOF_TEST_RESULTS = {0xA251: "passed", 0xA252: "failed", 0xA253: "aborted", 0xA254: "not made"}
# The diagnostic entries of one channel of a function: info1 its place in
# the function (from 1), info2 the function (from 1).
CHANNEL_EVENTS = frozenset(DIAG[key] for key in ("deviation", "deviation_cleared", "bad", "bad_cleared",
                                                 "force_set", "force_removed"))
# A restart's entry (0x4301): info1 1 for a warm restart, 3 for a cold one.
RESTART_KINDS = {1: "warm", 3: "cold"}
# A setting is drawn as having an effect past these (seconds): a trip delay
# this long never trips in practice, a pre-discharge this long postpones the
# release for an hour or more.
SIS_LONG_DELAY = 3600
# The SIS-01 setting with no function of its own: the bypass time limit.
SIS_BYPASS_LIMIT = "sis_bypass_limit"
# The point names SIS-01 reports its key and CPU switch under.
SIS_KEY, SIS_SWITCH, SIS_MODE = "sis_key", "sis_cpu_switch", "sis_mode"
# The BPCS alarms of what the SIS-01 display shows beside SIS-01's own (the
# battery SIF-1 protects): its display button takes their colour too.
SIS_DISPLAY_BPCS_ALARMS = ("battery_temp", "battery_isolated", "charger_off", "battery_failed", "charge_boost")
# The plant points SIS-01's outputs act on, as PLC-01 reads them: BI-101,
# UPS-101's charger, CB-101 and UPS-101's emergency power off. A Modbus read
# that sees one change is journalled after SIS-01's own lines.
SIS_EFFECT_POINTS = ("battery_isolator", "ups_charger", "mains_breaker", "ups_epo")
# SIS-01's settings signature, which the journal shows in hex.
SIS_SIGNATURE = "sis_signature"
# PLC-01 and SIS-01 are polled on threads of their own, each on its own
# phase. The station keeps each one's last few images, with when each read
# began and ended, so that a trip's alarms are evaluated cause first
# (Collector._aligned). Eight one-second polls cover the time an image counts
# as current.
IMAGE_TRAIL = 8


def _bcd(byte):
    high, low = byte >> 4, byte & 0x0F
    if high > 9 or low > 9:
        raise ValueError("not BCD")
    return high * 10 + low


def s7_datetime(raw):
    """An S7 DATE_AND_TIME (8 BCD bytes, UTC) as seconds since 1970, or None
    when it is not one."""
    if raw is None or len(raw) < 8:
        return None
    try:
        year = _bcd(raw[0])
        year += 1900 if year >= 90 else 2000
        month, day, hour, minute, second = (_bcd(b) for b in raw[1:6])
        millis = _bcd(raw[6]) * 10 + (raw[7] >> 4)
    except ValueError:
        return None
    if not (1 <= month <= 12 and 1 <= day <= 31 and hour < 24 and minute < 60 and second < 60 and millis < 1000):
        return None
    return calendar.timegm((year, month, day, hour, minute, second)) + millis / 1000.0


def _szl_text(raw):
    """A NUL- or space-padded SZL text field."""
    return bytes(raw).split(b"\0", 1)[0].decode("ascii", "replace").strip()


def decode_identity(records):
    """SZL 0x0011's records: the order number and hardware version (index 1)
    and the firmware (index 7)."""
    out = {}
    for record in records:
        record = bytes(record)
        if len(record) < 28:
            continue
        index = struct.unpack_from(">H", record, 0)[0]
        if index == 1:
            out["order_number"] = _szl_text(record[2:22])
            out["hardware_version"] = struct.unpack_from(">H", record, 26)[0]
        elif index == 7:
            letter = chr(record[24]) if 32 <= record[24] < 127 else ""
            out["firmware"] = "%s%d.%d.%d" % (letter, record[25], record[26], record[27])
    return out


def decode_components(records):
    """SZL 0x001C's records: the text ones by name, and the manufacturer id
    from record 9."""
    out = {}
    for record in records:
        record = bytes(record)
        if len(record) < 4:
            continue
        index = struct.unpack_from(">H", record, 0)[0]
        if index in SZL_COMPONENT_TEXT:
            out[SZL_COMPONENT_TEXT[index]] = _szl_text(record[2:34])
        elif index == 9:
            out["manufacturer_id"] = struct.unpack_from(">H", record, 2)[0]
    return out


def decode_protection(records):
    """SZL 0x0232 index 4: the protection levels, as python-snap7's
    get_protection reads them."""
    for record in records:
        record = bytes(record)
        if len(record) >= 12:
            index, schal, par, rel, bart, anl = struct.unpack_from(">6H", record, 0)
            return {"sch_schal": schal, "sch_par": par, "sch_rel": rel, "bart_sch": bart, "anl_sch": anl}
    raise ValueError("no protection record")


def decode_diagnostic(records):
    """Diagnostic buffer entries (SZL 0x00A0 or 0x01A0), newest first."""
    out = []
    for record in records:
        record = bytes(record)
        if len(record) < 20:
            continue
        event_id, priority, ob, _data_id, info1, info2 = struct.unpack_from(">HBBHHI", record, 0)
        out.append({"id": event_id, "priority": priority, "ob": ob, "info1": info1, "info2": info2,
                    "time": s7_datetime(record[12:20])})
    return out


def real_json(value):
    """A REAL for the snapshot: a number, or the string "NaN", "inf" or "-inf"
    for one that JSON cannot carry."""
    if isinstance(value, float) and not math.isfinite(value):
        return "NaN" if math.isnan(value) else ("inf" if value > 0 else "-inf")
    return value


def _same_setting(point, value, approved):
    """Whether a setting holds its approved value: a REAL compared in single
    precision, as SIS-01 holds it."""
    if value is None or approved is None:
        return value is approved
    if point.get("type") == "float":
        try:
            return struct.pack(">f", float(value)) == struct.pack(">f", float(approved))
        except (OverflowError, struct.error, TypeError, ValueError):
            return False
    return value == approved


def _first_lower(text):
    """'Plant room fire' as 'plant room fire'; 'UPS battery' stays as it is."""
    if len(text) > 1 and text[0].isupper() and not text[1].isupper():
        return text[0].lower() + text[1:]
    return text


def _finite(value):
    """value as a float, or None if it is missing, not a number, NaN or infinite."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value)
    return value if math.isfinite(value) else None


def submitted_text(raw):
    """A submitted value as text for the log: a JSON object or list as JSON,
    anything else as a string, at most 64 characters."""
    if isinstance(raw, (dict, list)):
        try:
            return json.dumps(raw, separators=(",", ":"), allow_nan=False)[:64]
        except (TypeError, ValueError, RecursionError):
            pass
    return str(raw)[:64]


def _state_value(point, word, default):
    """The value of a named state of a point (its index in config's states),
    so the alarm logic follows the configuration rather than magic numbers."""
    states = (point or {}).get("states") or []
    return states.index(word) if word in states else default


def _alarm_ids(raw):
    """hmi.self_clearing_alarms as a set of alarm ids: a list of names, as
    config.validate requires; None or anything else (a bare name too), none."""
    if not isinstance(raw, (list, tuple)):
        return frozenset()
    return frozenset(key for key in raw if isinstance(key, str) and key)


class Link:
    """The health of one communication link. A polled link is declared failed
    after threshold failures in a row, so one lost reply does not raise an
    alarm."""

    def __init__(self, key, label, protocol, endpoint, threshold=1, service=None):
        self.key, self.label, self.protocol, self.endpoint = key, label, protocol, endpoint
        self.service = service
        self.threshold = threshold
        self.status = "init"          # init, ok or fail
        self.since = time.time()
        self.last_ok = None
        self.latency_ms = None
        self.error = None
        self.failures = 0

    def ok(self, now, latency_ms=None):
        changed = self.status != "ok"
        if changed:
            self.since = now
        self.status, self.last_ok, self.error, self.failures = "ok", now, None, 0
        if latency_ms is not None:
            self.latency_ms = round(latency_ms, 1)
        return changed

    def fail(self, now, error):
        """Count a failure. Returns True when this one takes the link down."""
        self.error = str(error)[:160]
        self.failures += 1
        if self.status == "fail" or self.failures < self.threshold:
            return False
        self.status, self.since = "fail", now
        return True

    def as_dict(self, now):
        return {"key": self.key, "label": self.label, "protocol": self.protocol,
                "endpoint": self.endpoint, "service": self.service, "status": self.status,
                "since": round(self.since, 1), "latency_ms": self.latency_ms,
                "error": self.error, "failures": self.failures,
                "age": round(now - self.last_ok, 1) if self.last_ok else None}


class Alarm:
    def __init__(self, key, severity, message, tag, now, self_clearing=False):
        self.key, self.severity, self.message, self.tag = key, severity, message, tag
        self.raised = now
        self.active = True
        self.acked = False
        self.cleared = None
        # Leaves the list when it returns to normal, acknowledged or not.
        # Decided when it is raised: a tamper raised at high priority stays
        # an alarm to acknowledge even if maintenance mode then lowers it.
        self.self_clearing = self_clearing
        # a new message from SIS-01's image waiting for a later scan to
        # confirm it: (message, the image it was first read in)
        self.pending = None

    def as_dict(self):
        return {"id": self.key, "severity": self.severity, "message": self.message,
                "tag": self.tag, "raised": round(self.raised, 1), "active": self.active,
                "acked": self.acked,
                "cleared": round(self.cleared, 1) if self.cleared else None}


def _runs(points):
    """Group the Modbus-mapped points into runs of consecutive addresses per
    table, so one request reads each run."""
    by_table = collections.defaultdict(list)
    for point in points:
        spec = point.get("modbus")
        if spec:
            by_table[spec["table"]].append((spec["address"], point["name"], spec.get("scale", 1)))
    runs = []
    for table, entries in by_table.items():
        entries.sort()
        current = [entries[0]]
        for entry in entries[1:]:
            if entry[0] == current[-1][0] + 1:
                current.append(entry)
            else:
                runs.append((table, current))
                current = [entry]
        runs.append((table, current))
    return runs


class Collector:
    """s7, when given, is used instead of an S7 client of the station's own
    (an object with S7Client's interface), and panel instead of the cabinet's
    panel socket (a callable taking a request dict and returning the reply
    dict, as panel_request does). Both are unused without a sis section."""

    def __init__(self, cfg, emitter=None, modbus=None, bacnet_client=None,
                 mqtt_factory=None, services=None, clock=time.time, s7=None, panel=None):
        self.cfg = cfg
        self.hmi = dict(cfg.get("hmi") or {})
        self.emitter = emitter
        self.clock = clock
        protocols = cfg["protocols"]
        self.site = cfg["site"]
        self.points = {p["name"]: p for p in cfg["points"]}
        self.runs = _runs(cfg["points"])
        self.bacnet_points = [p for p in cfg["points"] if p.get("bacnet")]
        self.mqtt_root = protocols["mqtt"]["root"].rstrip("/")
        self.modbus = modbus or ModbusClient(
            "127.0.0.1", protocols["modbus"]["port"], protocols["modbus"].get("unit_id", 1),
            source_port=protocols["modbus"].get("hmi_source_port", HMI_SOURCE_PORTS["modbus"]), timeout=1.5)
        self._bacnet_client = bacnet_client
        self.bacnet_target = ("127.0.0.1", protocols["bacnet"]["port"])
        self.devices = {key: dict(device, **(self.hmi.get("devices") or {}).get(key, {}))
                        for key, device in HMI_DEVICES.items()}
        self.limits = dict(HMI_ALARMS, **(self.hmi.get("alarms") or {}))
        self.self_clearing = _alarm_ids(self.hmi.get("self_clearing_alarms", HMI_SELF_CLEARING_ALARMS))
        unknown = sorted(name for name in self.self_clearing if not self.known_alarm(name))
        if unknown:
            # a typo would silently make a routine alarm wait for an acknowledgement
            LOG.warning("hmi.self_clearing_alarms: no station alarm is called %s", ", ".join(unknown))
        self.trend_pens = [pen for pen in (self.hmi.get("trend") or HMI_TREND) if pen.get("point") in self.points]
        axes = self.hmi.get("trend_axes")
        self.trend_axes = {side: list(span) for side, span in (HMI_TREND_AXES if axes is None else axes).items()}
        pts = self.points
        self.st = {
            "entry_delay": _state_value(pts.get("alarm_state"), "ENTRY DELAY", 1),
            "intrusion": _state_value(pts.get("alarm_state"), "INTRUSION", 2),
            "in_service": _state_value(pts.get("atm_mode"), "IN SERVICE", 0),
            "session": _state_value(pts.get("atm_mode"), "CUSTOMER SESSION", 1),
            "supervisor": _state_value(pts.get("atm_mode"), "SUPERVISOR", 2),
            "not_reporting": _state_value(pts.get("atm_mode"), "NOT REPORTING", 3),
            "dispensing": _state_value(pts.get("cdm_state"), "DISPENSING", 1),
            "presented": _state_value(pts.get("cdm_state"), "PRESENTED", 2),
            "empty": _state_value(pts.get("cdm_state"), "EMPTY", 4),
            "no_power": _state_value(pts.get("cdm_state"), "NO POWER", None),
            "breaker_open": _state_value(pts.get("mains_breaker"), "OPEN", 0),
            "breaker_closed": _state_value(pts.get("mains_breaker"), "CLOSED", 1),
            "test_refused": _state_value(pts.get("ups_test_result"), "REFUSED", 4),
            "refusal_none": _state_value(pts.get("ups_test_refusal"), "NONE", 0),
            "ups_testing": _state_value(pts.get("ups_test"), "TESTING", 1),
            "ups_output_off": _state_value(pts.get("ups_output_enable"), "OFF", 0),
            "atm_shutdown": _state_value(pts.get("atm_thermal_shutdown"), "SHUTDOWN", 1),
            "battery_failed": _state_value(pts.get("ups_battery_fault"), "FAILED", 1),
            "isolator_open": _state_value(pts.get("battery_isolator"), "OPEN", 0),
            "charger_off": _state_value(pts.get("ups_charger"), "OFF", 0),
            "boost": _state_value(pts.get("ups_charge_mode"), "BOOST", 1),
            "sis_fault": _state_value(pts.get("sis_healthy"), "FAULT", 0),
            "mains_ok": _state_value(pts.get("mains_ok"), "OK", 1),
            "epo_active": _state_value(pts.get("ups_epo"), "ACTIVE", 1),
            "test_failed": _state_value(pts.get("ups_test_result"), "FAILED", 2),
            "test_passed": _state_value(pts.get("ups_test_result"), "PASSED", 1),
            "test_none": _state_value(pts.get("ups_test_result"), "NONE", 0),
        }
        # AS-100's zones as its installer programmed them (alarm_zone), read
        # over Modbus: {point: (zone type, the point's normal value)}
        self.zones = {p["name"]: (p["alarm_zone"], p.get("default", 0)) for p in cfg["points"]
                      if p.get("alarm_zone") is not None and p.get("modbus")}
        mqtt_client_id = protocols["mqtt"].get("hmi_client_id", HMI_MQTT_CLIENT_ID)
        self.tolerance = dict(HMI_BMS_TOLERANCE, **(self.hmi.get("bms_tolerance") or {}))
        self.mqtt_factory = mqtt_factory or (lambda on_message: mqtt.MqttClient(
            "127.0.0.1", protocols["mqtt"]["port"], mqtt_client_id, keepalive=MQTT_KEEPALIVE,
            source_port=protocols["mqtt"].get("hmi_source_port", HMI_SOURCE_PORTS["mqtt"]),
            on_message=on_message))
        # The station subscribes to the whole site tree, the config topics included.
        self.mqtt_filter = self.mqtt_root.split("/")[0] + "/#"
        socket_path = self.hmi.get("supervisor_socket", supervisor_client.DEFAULT_SOCKET)
        self.services_fn = services or (lambda: supervisor_client.process_info(socket_path))
        self.modbus_interval = float(self.hmi.get("modbus_poll_seconds", 1))
        self.bacnet_interval = float(self.hmi.get("bacnet_poll_seconds", 3))
        self.services_interval = float(self.hmi.get("services_poll_seconds", 2))
        self.camera_stale = float(self.hmi.get("camera_stale_seconds", 75))
        bridge_sync = float(cfg.get("timing", {}).get("bacnet_sync_seconds", 5))
        self.steady_seconds = max(STEADY_SECONDS,
                                  bridge_sync + 2 * self.bacnet_interval + self.modbus_interval)
        self.history_step = float(self.hmi.get("history_step_seconds", HMI_HISTORY_STEP_SECONDS))
        self.history_minutes = float(self.hmi.get("history_minutes", HMI_HISTORY_MINUTES))
        history_len = int(self.history_minutes * 60 / self.history_step)
        # the spans each trend steps through on the page (SPAN), at most the history
        spans = self.hmi.get("trend_spans_minutes") or [self.history_minutes]
        self.trend_spans = [float(s) for s in spans if _finite(s) and 0 < s <= self.history_minutes] or [
            self.history_minutes]

        unit = protocols["modbus"].get("unit_id", 1)
        dev = self.devices
        self.links = collections.OrderedDict((link.key, link) for link in (
            Link("plc", dev["plc"]["id"], "Modbus/TCP", "port %d, unit %d" % (protocols["modbus"]["port"], unit),
                 threshold=2, service=dev["plc"].get("service")),
            Link("bms", dev["bms"]["id"], "BACnet/IP", "port %d/udp, device %d" % (
                protocols["bacnet"]["port"], protocols["bacnet"]["device_instance"]), threshold=2,
                service=dev["bms"].get("service")),
            Link("bus", dev["bus"]["id"], "MQTT", "port %d, %s" % (protocols["mqtt"]["port"], self.mqtt_filter),
                 service=dev["bus"].get("service")),
            Link("cam", dev["cam"]["id"], "MQTT camera", self.mqtt_root + "/camera",
                 service=dev["cam"].get("service")),
        ))
        self._setup_sis(s7, panel)
        self._lock = threading.RLock()
        self.started = clock()
        self.plc = {}
        self.plc_ts = None
        self.plc_trail = collections.deque(maxlen=IMAGE_TRAIL)   # (read began, read ended, values)
        # Modbus reads whose change lines wait for SIS-01's: (read ended, lines)
        self.plc_held = collections.deque()
        # UPS-101's last self-test failed: from UPS-101.TRES reading FAILED
        # until it reads PASSED (or NONE, a UPS that has not tested since it
        # started), whatever refusals and aborted tests come between
        self.ups_test_failed = False
        self.effects_began = None      # when the read of the PLC-01 image the effects come from began
        self.plc_changed = {}
        self.sensor_trail = collections.defaultdict(lambda: collections.deque(maxlen=32))
        self.bms = {}
        self.bms_ts = None
        self.bms_changed = {}
        self.bms_restored = None       # when the BMS link last came back after a failure
        self.camera = {"status": None, "received": None, "events": collections.deque(maxlen=CAMERA_EVENTS),
                       "last_motion": None, "offline_since": None}
        self.bus = {"messages": 0, "topics": set(), "last": None}
        self.cdm_cycle = None          # what the ATM was doing when the current dispense began
        self.cdm_starts = collections.deque(maxlen=64)
        self.cdm_bus = None            # the dispenser's own status message on the bus
        # XA-100's sounding as the station judged it (_siren_read): when the
        # read that first saw it began, and whether it is a test
        self.siren_sounding = None
        self.siren_acted = False       # the last read saw AS-100 sound it for an alarm
        self.atm_bus = None            # ATM-001's status message on the bus
        self.services = None
        self.services_error = None
        self.restarts = {}
        self._services_seen = None
        self.alarms = collections.OrderedDict()
        # the operator's commands and what their readback showed (G06): sent,
        # done, not executed or no readback, newest last
        self.commands = collections.deque(maxlen=COMMANDS_KEPT)
        self.command_seq = 0
        self.journal = collections.deque(maxlen=JOURNAL_SIZE)
        self.history = collections.deque(maxlen=max(1, history_len))
        self._cam_seen = False
        self._last_sample = None
        self._poll_now = threading.Event()
        self._cond = threading.Condition()
        self.seq = 0
        self.snapshot = None

    # -- helpers -----------------------------------------------------------

    def display(self, name, value):
        """A value as the station shows it: a state name, ON/OFF or a number."""
        if value is None:
            return "--"
        point = self.points[name]
        states = point.get("states")
        if states and isinstance(value, (int, float)) and 0 <= int(value) < len(states):
            return states[int(value)]
        if point["type"] == "bool":
            return "ON" if value else "OFF"
        unit = point.get("unit", "")
        if point["type"] == "int":
            return ("%d %s" % (value, unit)).strip()
        if isinstance(value, float) and not math.isfinite(value):
            # an S7 REAL may hold NaN or an infinity (no range check)
            return ("%s %s" % (real_json(value), unit)).strip()
        return ("%.1f %s" % (value, unit)).strip()

    def journal_value(self, name, value):
        """A value as the journal's change lines show it: the station's
        display, and SIS-01's signature in hex."""
        if name == SIS_SIGNATURE and isinstance(value, int) and not isinstance(value, bool):
            return "0x%08X" % value
        return self.display(name, value)

    def exact(self, name, value):
        """A value with every decimal the station read (two at most), for a
        message comparing two readings: 22.25 against 22.2, not 22.2 against
        22.2."""
        point = self.points[name]
        if point["type"] != "float" or not isinstance(value, (int, float)) or isinstance(value, bool):
            return self.display(name, value)
        text = ("%.2f" % value).rstrip("0")
        text = text + "0" if text.endswith(".") else text
        return ("%s %s" % (text, point.get("unit", ""))).strip()

    def log(self, kind, text, severity=None, now=None):
        entry = {"ts": round(now if now is not None else self.clock(), 1), "kind": kind,
                 "text": text, "severity": severity}
        with self._lock:
            self.journal.append(entry)

    # -- the event stream ----------------------------------------------------

    def _emit(self, event_type, **fields):
        """Emit an event; logging must never take the station down."""
        if self.emitter is None:
            return None
        try:
            return self.emitter.emit(event_type, **fields)
        except Exception:
            LOG.exception("could not emit %s %s", event_type, fields.get("operation"))
            return None

    def _emit_alarm(self, operation, alarm, source_ip=None):
        """An alarm on the station: raised, cleared (returned to normal) or
        acknowledged (with the address of the browser that acknowledged it).
        point is the alarm's id, the one hmi_ack carries in value."""
        self._emit("alarm", protocol="internal", operation=operation, point=alarm.key,
                   point_label=alarm.message,
                   value={"severity": alarm.severity, "tag": alarm.tag, "active": alarm.active},
                   source_ip=source_ip, outcome="applied", simulated=False, actor="hmi")

    def _service_label(self, name):
        """'Service bacserv (BMS-01)': the program and the devices it serves."""
        ids = [d["id"] for d in self.devices.values() if d.get("service") == name]
        return "Service %s (%s)" % (name, ", ".join(ids)) if ids else "Service %s" % name

    def _emit_service(self, operation, name, old_state, new_state, old_pid, pid):
        self._emit("state_change", protocol="internal", operation=operation, point=name,
                   point_label=self._service_label(name), old_value=old_state, new_value=new_state,
                   value={"pid": pid or None, "old_pid": old_pid or None},
                   outcome="applied", simulated=False, actor="hmi")

    def plc_fresh(self, now):
        return (self.links["plc"].status == "ok" and self.plc_ts is not None
                and now - self.plc_ts <= 3 * self.modbus_interval + 1.0)

    def bms_fresh(self, now):
        return (self.links["bms"].status == "ok" and self.bms_ts is not None
                and now - self.bms_ts <= 3 * self.bacnet_interval + 1.0)

    # -- SIS-01 (S7comm) -----------------------------------------------------

    def _setup_sis(self, s7, panel):
        """What the station needs to read SIS-01, all of it from the sis
        section and the points' s7 blocks. Without a sis section there is no
        SIS-01: no link, no SIS alarms, nothing of it in the snapshot or meta."""
        sis = self.cfg.get("sis")
        self.sis_cfg = sis if isinstance(sis, dict) else None
        self.sis_on = self.sis_cfg is not None
        self._s7, self._panel = s7, panel
        self.sis_values, self.sis_inputs, self.sis_raw = {}, {}, {}
        self.sis_ts = None
        self.sis_trail = collections.deque(maxlen=IMAGE_TRAIL)   # (read began, read ended, values, inputs)
        self.sis_mode = None
        self.sis_led_state = {}
        self.sis_protection, self.sis_protection_ts = None, None
        self.sis_identity, self.sis_identity_ts = {}, None
        self.sis_diagnostic, self.sis_slow_ts = [], None
        self.sis_proof = {}
        self.sis_hb, self.sis_hb_changed = None, None
        self.cabinet = {"key": None, "cpu_switch": None, "ts": None, "error": None}
        self.cross_since = None
        self._sis_now = threading.Event()
        self.sis_trend_pens = []
        self.sis_trend_axes = {}
        self.sis_functions, self.sis_alarm_ids = [], ()
        # each tripped function's cause, latched at the first pass that saw
        # its trip relay energised, until the relay drops (held while SIS-01
        # is in STOP or STARTUP), and the first out it was latched for
        self.sis_trips = {}
        self.sis_trip_first = {}
        self.sis_alert_settings = []
        self.sis_setting_at = {}
        self.sis_journal_points = []
        if not self.sis_on:
            # no SIS-01 device either, so a service's label names only what it serves
            self.devices.pop("sis", None)
            return
        from ..s7 import S7Map
        from ..sis import parameter_signature
        sis = self.sis_cfg
        self.s7cfg = self.cfg["protocols"].get("s7") or {}
        self.s7map = S7Map(self.cfg["points"], sis)
        self.sis_interval = float(self.hmi.get("sis_poll_seconds", 1))
        slots = list(self.s7cfg.get("slots") or [SIS_STATION_SLOT])
        self.sis_slot = SIS_STATION_SLOT if SIS_STATION_SLOT in slots else slots[0]
        self.sis_rack = self.s7cfg.get("rack", 0)
        others = [str(slot) for slot in slots if slot != self.sis_slot]
        endpoint = "port %d, rack %d, slot %d" % (self.s7cfg.get("port", 0), self.sis_rack, self.sis_slot)
        if others:
            endpoint += " (%s too)" % (" and ".join([", ".join(others[:-1]), others[-1]] if len(others) > 1
                                                    else others))
        device = {"id": sis.get("device"), "service": self.devices["plc"].get("service")}
        for source in (HMI_DEVICES.get("sis"), (self.hmi.get("devices") or {}).get("sis")):
            if isinstance(source, dict):
                device.update(source)
        self.devices["sis"] = device
        items = list(self.links.items())
        items.insert(1, ("sis", Link("sis", device["id"], "S7comm", endpoint, threshold=2,
                                     service=device.get("service"))))
        self.links = collections.OrderedDict(items)
        # what one read var asks for: each data block whole, the outputs and
        # inputs the points use, and the analog input words
        self.sis_points = {name: p for name, p in self.points.items() if isinstance(p.get("s7"), dict)}
        blocks = [b for b in sis.get("blocks") or [] if isinstance(b, dict)]
        self.sis_items = [("DB", b["number"], 0, b["length"], "db") for b in blocks if b.get("type") == "DB"]
        for area, role in (("Q", "q"), ("I", "i")):
            offsets = [p["s7"]["offset"] for p in self.sis_points.values() if p["s7"].get("area") == area]
            if offsets:
                self.sis_items.append((area, 0, min(offsets), max(offsets) - min(offsets) + 1, role))
        raw = [p["s7"]["raw"]["offset"] for p in self.sis_points.values()
               if isinstance(p["s7"].get("raw"), dict) and p["s7"]["raw"].get("area") == "I"]
        if raw:
            self.sis_items.append(("I", 0, min(raw), max(raw) + 2 - min(raw), "raw"))
        self.sis_functions = [f for f in sis.get("functions") or [] if isinstance(f, dict)]
        self.sis_leds = [led for led in sis.get("leds") or [] if isinstance(led, dict)]
        self.sis_events = {}
        for key, text in (sis.get("diagnostic_events") or {}).items():
            try:
                self.sis_events[int(key)] = str(text)
            except (TypeError, ValueError):
                continue
        logic = sis.get("logic") or {}
        self.sis_signature_length = int(logic.get("signature_length", 0))
        self.sis_reset_band = logic.get("sif1_reset_band")
        settings_db = [b["number"] for b in blocks if b.get("download")]
        self.sis_settings_db = settings_db[0] if settings_db else None
        db100 = sorted((p["s7"]["offset"], p["s7"].get("bit", 0), name) for name, p in self.sis_points.items()
                       if p["s7"].get("area") == "DB" and p["s7"].get("db") == self.sis_settings_db)
        # the settings: what the signature covers, the forces after it, and
        # the alarm-only limits (the pre-alarms' levels), which it does not
        self.sis_settings = [name for offset, _bit, name in db100 if offset < self.sis_signature_length]
        # a written setting's diagnostic entry names it by its DB100 offset
        # (info2): the setting, the force values, the alert limits (the force
        # bits have entries of their own)
        self.sis_setting_at = {}
        for offset, _bit, name in db100:
            if self.sis_points[name]["s7"].get("type") != "BOOL":
                self.sis_setting_at.setdefault(offset, name)
        self.sis_alert_settings = [alert["limit"] for function in self.sis_functions
                                   for alert in function.get("pre_alarms") or []
                                   if isinstance(alert, dict) and alert.get("limit") in self.sis_points]
        self.sis_approved = {name: self.points[name].get("default")
                             for name in self.sis_settings + self.sis_alert_settings}
        self.sis_approved_signature = parameter_signature(
            {name: self.points[name].get("default") for _o, _b, name in db100}, self.cfg["points"],
            self.sis_signature_length)
        self.sis_key_states = list(self.points.get(SIS_KEY, {}).get("states") or [])
        self.sis_switch_states = list(self.points.get(SIS_SWITCH, {}).get("states") or [])
        self.sis_roles = self._setting_roles()
        self.sis_trend_pens = [pen for pen in (self.hmi.get("sis_trend") or [])
                               if isinstance(pen, dict) and pen.get("point") in self.points]
        axes = self.hmi.get("sis_trend_axes")
        self.sis_trend_axes = {side: list(span) for side, span in
                               (HMI_SIS_TREND_AXES if axes is None else axes).items()}
        # what the journal shows of SIS-01's own changes: every point SIS-01
        # holds that PLC-01 does not also read (its relays are journalled from
        # PLC-01), but the sensors, the door lamps and the momentary resets
        quiet = set()
        for function in self.sis_functions:
            quiet.update(function.get(key) for key in ("bypass_lamp", "normal_lamp", "reset"))
        self.sis_journal_points = [name for name, p in self.sis_points.items()
                                   if not p.get("modbus") and p.get("kind") != "sensor" and name not in quiet]
        unknown = [key for key in PROOF_TEST_RESULTS if key not in self.sis_events]
        if unknown:
            LOG.warning("sis.diagnostic_events has no text for the proof test's %s",
                        ", ".join("0x%04X" % key for key in unknown))
        self.sis_alarm_ids = tuple(self._sis_alarm_names())

    @staticmethod
    def function_key(function):
        """'sif1' for SIF-1: the stem of the function's alarm ids."""
        return "".join(c for c in str(function.get("id", "")).lower() if c.isalnum())

    @staticmethod
    def fire_function(function, points):
        """A function whose demand is itself a status relay (the fire alarm a
        BMS gets from its fire system): its demand raises fire_detected."""
        demand = points.get(function.get("demand"), {})
        return (demand.get("s7") or {}).get("area") == "Q"

    def alert_keys(self, function):
        """The alarm ids of a function's pre-alarms, in config order: the fire
        function's smoke alert is smoke_alert, any other's <key>_alert (and
        _alert2 and on for more than one)."""
        stem = "smoke" if self.fire_function(function, self.points) else self.function_key(function)
        alerts = [a for a in function.get("pre_alarms") or [] if isinstance(a, dict)]
        return [stem + "_alert" + ("" if i == 0 else str(i + 1)) for i in range(len(alerts))]

    def _sis_alarm_names(self):
        names = ["comm_sis", "sis_stop", "sis_fault", "sis_heartbeat"]
        for function in self.sis_functions:
            key = self.function_key(function)
            names += self.alert_keys(function)
            if self.fire_function(function, self.points):
                names.append("fire_detected")
            names += [key + "_trip", key + "_demand_bypassed", key + "_bypass"]
        names += ["sis_force"]
        for function in self.sis_functions:
            names += ["sis_dev_" + self._short(sensor) for sensor in function.get("sensors") or []
                      if function.get("deviation")]
        names += ["sis_cross_check", "sis_settings", "sis_proof_test", "sis_key_program",
                  "suppression_predischarge", "suppression_discharged"]
        return names

    @staticmethod
    def _short(name):
        """sis_tt301a as tt301a, for an alarm id."""
        return name[4:] if name.startswith("sis_") else name

    def _setting_roles(self):
        """What each DB100 setting does, from sis.functions: a trip point
        (with the sensors it applies to), the votes, a delay, the deviation
        limit, the suppression's pre-discharge delay, the bypass limit."""
        roles = {}
        for function in self.sis_functions:
            sensors = list(function.get("sensors") or [])
            for i, name in enumerate(function.get("trip_points") or []):
                entry = roles.setdefault(name, {"role": "trip", "function": function["id"], "sensors": [],
                                                "of": len(sensors)})
                if i < len(sensors):
                    entry["sensors"].append(sensors[i])
            if function.get("votes"):
                roles[function["votes"]] = {"role": "votes", "function": function["id"],
                                            "of": len(function.get("channels") or [])}
            if function.get("delay"):
                roles[function["delay"]] = {"role": "delay", "function": function["id"]}
            if function.get("deviation_limit"):
                roles[function["deviation_limit"]] = {"role": "deviation", "function": function["id"]}
            for effect in function.get("effects") or []:
                if isinstance(effect, dict) and effect.get("delay"):
                    roles[effect["delay"]] = {"role": "release_delay", "function": function["id"],
                                              "effect": effect.get("point")}
            for alert in function.get("pre_alarms") or []:
                if isinstance(alert, dict) and alert.get("limit"):
                    roles[alert["limit"]] = {"role": "alert", "function": function["id"],
                                             "sensors": [alert.get("sensor")], "flag": alert.get("flag")}
        if SIS_BYPASS_LIMIT in self.points:
            roles[SIS_BYPASS_LIMIT] = {"role": "bypass_limit", "function": None}
        return roles

    def setting_effect(self, name, value):
        """The effect a setting's value has, where the design names one: a
        word the station shows after it in red. None for the others."""
        role = self.sis_roles.get(name)
        if role is None or value is None or isinstance(value, bool):
            return None
        try:
            value = float(value)
        except (TypeError, ValueError):
            return None
        kind = role["role"]
        if kind == "trip":
            sensors = role["sensors"] or []
            ranges = [self.points.get(s, {}).get("display") or [0, 100] for s in sensors] or [[0, 100]]
            low, high = min(r[0] for r in ranges), max(r[1] for r in ranges)
            whole = len(sensors) >= role["of"]
            if math.isnan(value) or value > high:
                return "CANNOT TRIP" if whole else "CHANNEL BLIND"
            if value <= low:
                return "ALWAYS TRIPS" if whole else "CHANNEL ALWAYS VOTES"
        elif kind == "votes":
            if value <= 0:
                return "ALWAYS TRIPS"
            if value > role["of"]:
                return "CANNOT TRIP"
        elif kind == "delay":
            if value >= SIS_LONG_DELAY:
                return "IN EFFECT NEVER"
            if value <= 1:
                return "NO DELAY"
        elif kind == "deviation":
            if math.isnan(value) or value == math.inf:
                return "DEVIATION OFF"
            if value < 0:
                return "ALL CHANNELS DEVIATE"
            if value == 0:
                return "OUTER CHANNELS DEVIATE"
        elif kind == "release_delay":
            if value <= 0:
                return "NO WARNING"
            if value >= SIS_LONG_DELAY:
                return "RELEASE POSTPONED"
        elif kind == "bypass_limit":
            if value <= 0:
                return "NO LIMIT"
        elif kind == "alert":
            # nothing is at or above NaN; a level at the transmitter's full
            # scale or above it alerts in effect never (the plant room's
            # smoke peaks well below it, and above it the signal is BAD)
            high = max((self.points.get(s, {}).get("display") or [0, 100])[1] for s in role["sensors"])
            if math.isnan(value) or value >= high:
                return "NO ALERT"
            if value <= 0:
                return "ALWAYS ALERTS"
        return None

    @property
    def s7_client(self):
        """The station's own S7 client, from 127.0.0.1:protocols.s7.hmi_source_port."""
        if self._s7 is None:
            from ..s7_client import S7Client
            source = self.s7cfg.get("hmi_source_port", HMI_SOURCE_PORTS.get("s7", SIS_SOURCE_PORT))
            self._s7 = S7Client("127.0.0.1", self.s7cfg.get("port"), rack=self.sis_rack, slot=self.sis_slot,
                                connection_type=SIS_CONNECTION_TYPE, source_port=source, timeout=1.5)
        return self._s7

    @property
    def panel(self):
        """The cabinet's panel socket, as a callable taking a request."""
        if self._panel is None:
            from ..sis_panel import panel_request
            path = self.sis_cfg.get("panel_socket")
            self._panel = lambda request: panel_request(path, request)
        return self._panel

    def sis_fresh(self, now):
        return (self.sis_on and self.links["sis"].status == "ok" and self.sis_ts is not None
                and now - self.sis_ts <= 3 * self.sis_interval + 1.0)

    def sis_held(self):
        """In STOP and STARTUP the logic does not scan: DB1 holds its last
        values (or what a client wrote there since)."""
        return self.sis_mode in ("STOP", "STARTUP")

    def cabinet_fresh(self, now):
        return (self.sis_on and self.cabinet["ts"] is not None and self.cabinet["error"] is None
                and now - self.cabinet["ts"] <= 3 * self.sis_interval + 1.0)

    def protection_fresh(self, now):
        # read every SIS_SLOW_SECONDS: older than two of those reads, not current
        return (self.sis_protection_ts is not None and self.links["sis"].status == "ok"
                and now - self.sis_protection_ts <= 2 * SIS_SLOW_SECONDS + self.sis_interval)

    @staticmethod
    def _position(states, raw):
        """A key or switch position from the cabinet, as its state name."""
        if isinstance(raw, int) and not isinstance(raw, bool) and 0 <= raw < len(states):
            return states[raw]
        if isinstance(raw, str) and raw.strip().upper() in states:
            return raw.strip().upper()
        return None

    def _poll_cabinet(self, now):
        """The key's and the CPU switch's positions, from the cabinet itself
        (the panel socket's status request, which is not logged)."""
        try:
            reply = self.panel({"control": "status"})
            if not isinstance(reply, dict) or not reply.get("ok"):
                raise ValueError("the cabinet panel did not answer the status request")
            status = reply.get("reason") if isinstance(reply.get("reason"), dict) else {}
            key = self._position(self.sis_key_states, reply.get("key", status.get("key")))
            switch = self._position(self.sis_switch_states, reply.get("cpu_switch", status.get("cpu_switch")))
            if key is None or switch is None:
                raise ValueError("the cabinet panel reported no key or switch position")
        except Exception as exc:  # a socket that is gone, or an answer that is not one
            with self._lock:
                # the socket comes up with the plant: say so only once the
                # station has settled
                if not self.cabinet.get("lost") and now - self.started >= STARTUP_GRACE:
                    self.log("comm", "%s cabinet panel not answering: %s" % (
                        self.devices["sis"]["id"], str(exc)[:120]), None, now)
                    self.cabinet["lost"] = True
                self.cabinet["error"] = str(exc)[:160]
            return False
        with self._lock:
            if self.cabinet.get("lost"):
                self.log("comm", "%s cabinet panel answering again" % self.devices["sis"]["id"], None, now)
            previous = self.cabinet.get("cpu_switch")
            point = self.points.get(SIS_SWITCH)
            if (point is not None and previous is not None and switch != previous and self.cabinet_fresh(now)
                    and self.sis_fresh(now)):
                # the CPU's own RUN/STOP switch, as the cabinet reports it
                self.log("change", "%s %s: %s -> %s" % (point.get("tag", SIS_SWITCH), point["label"], previous,
                                                        switch), None, now)
            self.cabinet = {"key": key, "cpu_switch": switch, "ts": now, "error": None, "lost": False}
        return True

    def _decode_sis(self, results):
        """The read var's items decoded with the S7 address map, as an S7
        client reads them: the blocks and outputs, the digital inputs, and the
        analog input words as counts and as values."""
        if not isinstance(results, (list, tuple)) or len(results) != len(self.sis_items):
            raise ValueError("SIS-01 answered %s items, not %d" % (
                len(results) if isinstance(results, (list, tuple)) else "no", len(self.sis_items)))
        values, inputs, raw = {}, {}, {}
        for (area, db, start, length, role), data in zip(self.sis_items, results):
            if data is None or len(data) < length:
                raise ValueError("SIS-01 refused %s%s" % (area, db if area == "DB" else ""))
            data = bytes(data[:length])
            if role == "raw":
                for name, pair in self.s7map.decode_raw(start, data).items():
                    counts, value = pair
                    raw[name] = {"counts": counts, "value": value}
            elif role == "i":
                inputs.update(self.s7map.decode("I", None, start, data))
            elif role == "q":
                values.update(self.s7map.decode("Q", None, start, data))
            else:
                values.update(self.s7map.decode("DB", db, start, data))
        return values, inputs, raw

    def diagnostic_detail(self, entry):
        """What a diagnostic entry's info words say, decoded as an S7 client
        reads them: a trip's first out ("first out RESTART"), a channel
        event's sensor ("TT-301A"), the key's new position, the setting
        written (its tag from its DB100 offset), a download's new signature,
        a restart warm or cold, a proof test's function. None for an entry
        with nothing to decode."""
        event, info1, info2 = entry.get("id"), entry.get("info1"), entry.get("info2")
        if not all(isinstance(v, int) and not isinstance(v, bool) for v in (event, info1, info2)):
            return None
        functions = self.sis_functions

        def function(number):
            return functions[number - 1] if 1 <= number <= len(functions) else None

        trips = {function_event("trip", i) for i in range(len(functions))}
        if event in trips:
            # the first out's state word (info1) of the function in info2
            f = function(info2)
            states = list(self.points.get((f or {}).get("first_out"), {}).get("states") or [])
            return "first out %s" % states[info1] if 0 <= info1 < len(states) else None
        if event in CHANNEL_EVENTS:
            sensors = list((function(info2) or {}).get("sensors") or [])
            return self._tag(sensors[info1 - 1]) if 1 <= info1 <= len(sensors) else None
        if event == DIAG["key"]:
            return self.sis_key_states[info1] if 0 <= info1 < len(self.sis_key_states) else None
        if event == DIAG["setting"]:
            name = self.sis_setting_at.get(info2)
            return self._tag(name) if name else None
        if event == DIAG["download"]:
            return "0x%08X" % (info2 & 0xFFFFFFFF)
        if event == DIAG["startup"]:
            return RESTART_KINDS.get(info1)
        if event in PROOF_TEST_RESULTS:
            f = function(info1)
            return f["id"] if f else None
        return None

    def _proof_from(self, entries):
        """Keep each function's latest proof-test entry (info1 the function)."""
        for number, function in enumerate(self.sis_functions, 1):
            for entry in entries:
                if entry["id"] in PROOF_TEST_RESULTS and entry["info1"] == number:
                    known = self.sis_proof.get(function["id"])
                    if known is None or (entry["time"] or 0) >= (known["time"] or 0):
                        self.sis_proof[function["id"]] = {"result": PROOF_TEST_RESULTS[entry["id"]],
                                                          "id": entry["id"], "time": entry["time"]}
                    break

    def poll_sis(self):
        """One poll of SIS-01: the cabinet's own state, then the S7 reads. A
        failed exchange closes the connection; the next poll reconnects."""
        if not self.sis_on:
            return False
        now = self.clock()
        self._poll_cabinet(now)
        started = time.monotonic()
        client = self.s7_client
        connected = False
        try:
            if not client.connected:
                client.connect()
                connected = True
            results = client.read([item[:4] for item in self.sis_items])
            values, inputs, raw = self._decode_sis(results)
            mode = client.cpu_mode()
            leds = client.leds()
            protection = newest = whole = identity = components = None
            slow = connected or self.sis_slow_ts is None or now - self.sis_slow_ts >= SIS_SLOW_SECONDS
            # the protection level follows the key and the mode: read again in
            # the same poll when either changes, so the key word and the level
            # drawn together are what one client reads
            if (slow or values.get(SIS_KEY) != self.sis_values.get(SIS_KEY) or mode != self.sis_mode
                    or self.sis_protection_ts is None):
                protection = decode_protection(client.read_szl(SZL_PROTECTION, SZL_PROTECTION_INDEX)[1])
            if slow:
                newest = decode_diagnostic(client.read_szl(SZL_DIAGNOSTIC_NEWEST, SIS_DIAGNOSTIC_SHOWN)[1])
            if connected:
                whole = decode_diagnostic(client.read_szl(SZL_DIAGNOSTIC, 0)[1])
            if connected or self.sis_identity_ts is None or now - self.sis_identity_ts >= SIS_NAMEPLATE_SECONDS:
                identity = decode_identity(client.read_szl(SZL_IDENTITY, 0)[1])
                components = decode_components(client.read_szl(SZL_COMPONENTS, 0)[1])
        except Exception as exc:  # any failure of the exchange is a failed poll
            try:
                client.close()
            except Exception:
                pass
            with self._lock:
                # an image from before a gap is never used to align a trip's alarms
                self.sis_trail.clear()
                # nor does PLC-01's journal wait for it
                self._flush_plc_lines(now)
                if self.links["sis"].fail(now, exc):
                    self.log("comm", "%s communication lost: %s" % (self.links["sis"].label, exc), "high", now)
            return False
        latency = (time.monotonic() - started) * 1000.0
        ended = self.clock()
        with self._lock:
            self.sis_trail.append((now, ended, values, inputs))
            if not connected and self.sis_fresh(now):
                # SIS-01's own sequence of events beside PLC-01's: not after
                # the first read on a connection, nor once SIS-01 was not
                # current
                self._journal_sis(now, mode, values, inputs)
            # then PLC-01's lines that waited for this read: those of the
            # Modbus reads that had ended when it began
            self._flush_plc_lines(ended, began=now)
            if self.links["sis"].ok(now, latency):
                self.log("comm", "%s communication %s" % (
                    self.links["sis"].label, "established" if self.sis_ts is None else "restored"), None, now)
            heartbeat = values.get("sis_heartbeat")
            if self.sis_hb is None or heartbeat != self.sis_hb:
                self.sis_hb_changed = now
            self.sis_hb = heartbeat
            self.sis_values, self.sis_inputs, self.sis_raw = values, inputs, raw
            self.sis_mode = mode
            self.sis_led_state = {}
            for led in self.sis_leds:
                if led.get("id") is None:
                    # the supply LED has no SZL id: lit while SIS-01 answers
                    self.sis_led_state[led["name"]] = (1, 0)
                else:
                    on, blink = leds.get(led["id"], (0, 0))
                    self.sis_led_state[led["name"]] = (1 if on else 0, int(blink or 0))
            if protection is not None:
                self.sis_protection, self.sis_protection_ts = protection, now
            if whole is not None:
                # what SIS-01 holds now: a restart of the facility starts its
                # buffer, and its proof-test history, again
                self.sis_proof = {}
                self._proof_from(whole)
            if newest is not None:
                self.sis_diagnostic, self.sis_slow_ts = newest, now
                self._proof_from(newest)
            if identity is not None:
                self.sis_identity = dict(identity, **(components or {}))
                self.sis_identity_ts = now
            self.sis_ts = now
        return True

    def _journal_sis(self, now, mode, values, inputs):
        """A change line for SIS-01's mode (SZL 0x0424) and for each point it
        holds that the journal shows (sis_journal_points), from the last
        read to this one, as the Modbus poll writes PLC-01's (lock held)."""
        lines = []
        point = self.points.get(SIS_MODE)
        if point is not None and self.sis_mode is not None and mode != self.sis_mode:
            lines.append((-1, point.get("tag", SIS_MODE), point["label"], self.sis_mode, mode))
        for name in self.sis_journal_points:
            area = self.sis_points[name]["s7"].get("area")
            old, new = (self.sis_inputs, inputs) if area == "I" else (self.sis_values, values)
            if name not in old or name not in new:
                continue
            before, after = old[name], new[name]
            same = (before == after or (isinstance(before, float) and isinstance(after, float)
                                        and math.isnan(before) and math.isnan(after)))
            if not same:
                p = self.points[name]
                lines.append((self._sis_rank(name), p.get("tag", name), p["label"], self.journal_value(name, before),
                              self.journal_value(name, after)))
        # cause first within one read (a stable sort keeps config order inside
        # each group)
        for _rank, tag, label, before, after in sorted(lines, key=lambda line: line[0]):
            self.log("change", "%s %s: %s -> %s" % (tag, label, before, after), None, now)

    def _sis_rank(self, name):
        """Where a change of an SIS-01 point goes among one read's lines, cause
        first: the key and what clients write (DB2's commands and bypasses,
        DB100's settings and forces), then what the logic made of it (DB1),
        then the outputs (Q) and the field inputs they act on (I)."""
        s7 = self.sis_points[name]["s7"]
        if name == SIS_KEY or (s7.get("area") == "DB" and s7.get("db") != 1):
            return 0
        return {"DB": 1, "Q": 2, "I": 3}.get(s7.get("area"), 1)

    def _plc_rank(self, name):
        """Where a change of a PLC-01 point goes among one Modbus read's
        lines, cause first: SIS-01's status relays (what SIS-01 did), the
        commands and settings written, the field and supply inputs, then what
        the supply feeds: UPS-101's output, ATM-001's PC and what it reports."""
        point = self.points[name]
        table = point["modbus"]["table"]
        if point.get("s7"):
            return 0
        if table in ("coil", "holding_register"):
            return 1
        if name == "load_powered":
            return 3
        if table == "discrete_input":
            return 2
        return 4 if name == "atm_pc_state" else 5

    def _plc_lines_held(self, names, now):
        """Whether one Modbus read's change lines wait for SIS-01's: while
        SIS-01 is current, a read that saw one of its relays or a plant point
        its outputs act on (BI-101, the charger, CB-101, UPS-101's emergency
        power off) is journalled after the next S7 read that began once it
        had ended, so SIS-01's own lines for the cause come first, and so is
        every read after it until then (lock held)."""
        if not (self.sis_on and self.sis_fresh(now)):
            return False
        if self.plc_held:
            return True
        return any(self.points[name].get("s7") or name in SIS_EFFECT_POINTS for name in names)

    def _flush_plc_lines(self, now, began=None):
        """Journal the Modbus reads held for SIS-01 (lock held): those that had
        ended by began (when an S7 read began), or all of them. Each line is
        logged at now, after SIS-01's, so the journal stays in time order."""
        while self.plc_held and (began is None or self.plc_held[0][0] <= began):
            _ended, lines = self.plc_held.popleft()
            for text in lines:
                self.log("change", text, None, now)

    # -- PLC (Modbus/TCP) --------------------------------------------------

    def poll_modbus(self):
        started = time.monotonic()
        now = self.clock()
        values = {}
        try:
            for table, entries in self.runs:
                raw = self.modbus.read_table(table, entries[0][0], len(entries))
                for (address, name, scale), value in zip(entries, raw):
                    point = self.points[name]
                    if point["modbus"].get("signed") and value >= 0x8000:
                        value -= 0x10000         # an INT16 register, two's complement
                    if table in ("coil", "discrete_input"):
                        values[name] = int(value)
                    elif point["type"] == "float":
                        values[name] = round(value / float(scale), 2)
                    else:
                        values[name] = int(round(value / float(scale)))
        except (OSError, ModbusError) as exc:
            with self._lock:
                self.plc_trail.clear()
                if self.links["plc"].fail(now, exc):
                    self.log("comm", "%s communication lost: %s" % (self.links["plc"].label, exc), "critical", now)
            return False
        latency = (time.monotonic() - started) * 1000.0
        ended = self.clock()
        with self._lock:
            self.plc_trail.append((now, ended, values))
            restored = self.links["plc"].ok(now, latency)
            if restored:
                self.log("comm", "%s communication %s" % (
                    self.links["plc"].label, "established" if self.plc_ts is None else "restored"), None, now)
            previous = self.plc
            changes = []
            for name, value in values.items():
                point = self.points[name]
                if point["kind"] == "sensor":
                    self.sensor_trail[name].append((now, value))
                    continue
                old = previous.get(name)
                if old != value:
                    self.plc_changed[name] = now
                    if old is not None:
                        changes.append((self._plc_rank(name), name, "%s %s: %s -> %s" % (
                            point.get("tag", name), point["label"], self.display(name, old),
                            self.display(name, value))))
            # cause first within the read (a stable sort keeps address order)
            changes.sort(key=lambda change: change[0])
            if self.plc_held and (not self.sis_fresh(now) or now - self.plc_held[0][0] > 3 * self.sis_interval + 1.0):
                # SIS-01 has stopped answering: nothing to wait for
                self._flush_plc_lines(now)
            if changes and self._plc_lines_held([name for _rank, name, _text in changes], now):
                self.plc_held.append((ended, [text for _rank, _name, text in changes]))
            else:
                for _rank, _name, text in changes:
                    self.log("change", text, None, now)
            # A bundle starts with DISPENSING, which lasts at least 1.5 s, so a
            # one-second poll always sees it, even when the next bundle follows
            # the last one between two polls.
            state, was = values.get("cdm_state"), previous.get("cdm_state")
            st = self.st
            if st["no_power"] is not None and st["no_power"] in (state, was):
                # CDM-101 lost or regained its power: a bundle that stood still
                # carries on where it stopped, as the same dispense
                pass
            elif state == st["dispensing"] and was != st["dispensing"]:
                # The command came at most one poll earlier: a customer who
                # ended the session within that second was still in session.
                modes = {values.get("atm_mode"), previous.get("atm_mode")}
                mode = (st["session"] if st["session"] in modes else st["supervisor"] if st["supervisor"] in modes
                        else values.get("atm_mode"))
                self.cdm_cycle = {"started": now, "mode": mode,
                                  "maintenance": values.get("maintenance_mode")}
                if was is not None:
                    self.cdm_starts.append(now)
            elif state not in (st["dispensing"], st["presented"]):
                self.cdm_cycle = None
            self._siren_read(values, previous, now)
            self.plc = values
            self.plc_ts = now
            self._check_commands(now, values)
        return True

    def _panel_acted(self, values, previous):
        """Whether one Modbus read saw AS-100 sound XA-100 for an alarm (lock
        held): AL-100 latching INTRUSION, or a watched zone opening while it
        is latched (the panel sounds the siren again, or takes over one
        already sounding, for XA-100.DUR). A zone is watched while the alarm
        is armed, and a 24-hour zone always. Every sounding of the alarm's
        own comes with one of these. The panel's count of its resounds
        (timing.siren_resound_limit) is not on Modbus, so a zone opening
        past that limit, which sounds nothing, is still taken for one."""
        intrusion = self.st["intrusion"]
        if not previous or values.get("alarm_state") != intrusion:
            return False
        if previous.get("alarm_state") != intrusion:
            return True
        armed = values.get("alarm_armed") == 1
        return any((armed or zone == ZONE_24_HOUR) and previous.get(name) == normal
                   and values.get(name) not in (None, normal)
                   for name, (zone, normal) in self.zones.items())

    def _siren_read(self, values, previous, now):
        """XA-100 as one Modbus read saw it (lock held). The plant stops any
        sounding but the alarm's own after timing.siren_test_seconds,
        whatever AL-100 reads: one sounded by hand, from the station or over
        Modbus, is a test even with an intrusion latched. So a sounding is the
        alarm's when AS-100 acted for it (_panel_acted) in the read that
        first saw it sounding or the read before (PLC-01's tables are read
        one after another, so the two can fall either side of a read), or in
        any read while it sounds (the alarm takes a test over); any other is
        a test, counted from the read that first saw it. The station's first
        read has nothing to compare: there, it is the alarm's only while
        AL-100 reads INTRUSION."""
        acted = self._panel_acted(values, previous)
        if values.get("siren") != 1:
            self.siren_sounding = None
        elif previous.get("siren") != 1 or self.siren_sounding is None:
            if previous:
                alarm = acted or self.siren_acted
            else:
                alarm = values.get("alarm_state") == self.st["intrusion"]
            self.siren_sounding = {"since": now, "test": not alarm}
        elif acted:
            self.siren_sounding["test"] = False
        self.siren_acted = acted

    # -- BMS (BACnet/IP) ---------------------------------------------------

    @property
    def bacnet_client(self):
        if self._bacnet_client is None:
            port = self.cfg["protocols"]["bacnet"].get("hmi_source_port", HMI_SOURCE_PORTS["bacnet"])
            self._bacnet_client = BacnetClient(port, timeout=1.5, bind="127.0.0.1")
        return self._bacnet_client

    def poll_bacnet(self):
        started = time.monotonic()
        now = self.clock()
        values = {}
        try:
            for point in self.bacnet_points:
                spec = point["bacnet"]
                value = self.bacnet_client.read_property(
                    self.bacnet_target, bacnet.OBJECT_TYPES[spec["type"]], spec["instance"])
                if spec["type"] == "binary-value":
                    values[point["name"]] = 1 if value else 0
                else:
                    # Anyone can write a BACnet REAL, NaN included; show it as no value.
                    number = _finite(value)
                    values[point["name"]] = round(number, 2) if number is not None else None
        except (BacnetRequestError, OSError, TypeError, ValueError) as exc:
            with self._lock:
                if self.links["bms"].fail(now, exc):
                    self.log("comm", "%s communication lost: %s" % (self.links["bms"].label, exc), "high", now)
            return False
        latency = (time.monotonic() - started) * 1000.0 / max(1, len(self.bacnet_points))
        with self._lock:
            if self.links["bms"].ok(now, latency):
                self.log("comm", "%s communication %s" % (
                    self.links["bms"].label, "established" if self.bms_ts is None else "restored"), None, now)
                # restored, or established while the station is starting with
                # the container: bacserv started moments ago with every object
                # at zero, and the plant's bridge may not have pushed yet
                if self.bms_ts is not None or now - self.started < STARTUP_GRACE:
                    self.bms_restored = now
            for name, value in values.items():
                if self.bms.get(name) != value:
                    self.bms_changed[name] = now
            self.bms = values
            self.bms_ts = now
        return True

    # -- BUS (MQTT) --------------------------------------------------------

    def on_mqtt_message(self, topic, payload):
        now = self.clock()
        with self._lock:
            self.bus["messages"] += 1
            self.bus["last"] = now
            if len(self.bus["topics"]) < 512:
                self.bus["topics"].add(topic)
            if len(payload) > MAX_PAYLOAD:
                return
            try:
                self._bus_message(topic, payload, now)
            except Exception:  # anyone can publish anything here
                LOG.exception("ignored a bad message on %s", topic)

    def _bus_message(self, topic, payload, now):
        if topic == self.mqtt_root + "/camera/status":
            self._camera_status(payload, now)
        elif topic == self.mqtt_root + "/camera/event":
            self._camera_event(payload, now)
        elif topic == self.mqtt_root + "/cdm/status":
            self._cdm_status(payload, now)
        elif topic == self.mqtt_root + "/atm/status":
            self._atm_status(payload, now)

    @staticmethod
    def _json(payload):
        try:
            data = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return None
        return data if isinstance(data, dict) else None

    def _cdm_status(self, payload, now):
        data = self._json(payload)
        if data is None:
            return
        last = data.get("last") if isinstance(data.get("last"), dict) else {}
        cash = _finite(data.get("cash_presented"))
        self.cdm_bus = {
            "received": round(now, 1),
            "cash_presented": int(cash) if cash is not None else None,
            "bundles": data.get("bundles") if isinstance(data.get("bundles"), int) else None,
            "cassettes": [{"denomination": c.get("denomination"), "count": c.get("count"),
                           "capacity": c.get("capacity") if isinstance(c.get("capacity"), int)
                           and not isinstance(c.get("capacity"), bool) and c.get("capacity") > 0 else None}
                          for c in (data["cassettes"] if isinstance(data.get("cassettes"), list) else [])[:4]
                          if isinstance(c, dict)
                          and all(isinstance(c.get(k), int) and not isinstance(c.get(k), bool)
                                  for k in ("denomination", "count"))],
            "last": {k: str(last.get(k))[:48] for k in ("result", "reason", "notes", "amount", "ref",
                                                        "client_id", "source_ip")
                     if last.get(k) not in (None, "")},
        }

    def _atm_status(self, payload, now):
        data = self._json(payload)
        if data is None:
            return
        mode = data.get("mode") if data.get("mode") in ATM_MODES else None
        self.atm_bus = {"received": round(now, 1), "mode": mode,
                        "screen": str(data.get("screen", ""))[:24]}

    def _camera_status(self, payload, now):
        try:
            data = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return
        if not isinstance(data, dict):
            return
        self.camera["status"] = {
            "online": bool(data.get("online")),
            "recording": bool(data.get("recording")),
            "present": bool(data.get("present")),
            "fw": str(data.get("fw", ""))[:32],
            # Anyone can publish here: a missing, NaN or infinite ts is ignored.
            "ts": _finite(data.get("ts")),
        }
        if not self.camera["status"]["online"]:
            if self.camera.get("offline_since") is None:
                # the first offline report after an online one (or the first)
                self.camera["offline_since"] = now
        else:
            self.camera["offline_since"] = None
        self.camera["received"] = now

    def _camera_event(self, payload, now):
        try:
            data = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return
        if not isinstance(data, dict):
            return
        kind = str(data.get("event", "event"))[:24]
        # The camera numbers its events; it keeps its clips itself and sends
        # no link to them, so the station shows the number only.
        event_id = data.get("event_id")
        valid = isinstance(event_id, int) and not isinstance(event_id, bool) and 0 <= event_id < 10 ** 12
        self.camera["events"].appendleft({"ts": round(now, 1), "event": kind,
                                          "zone": str(data.get("zone", ""))[:24],
                                          "event_id": event_id if valid else None})
        if kind == "motion":
            self.camera["last_motion"] = now

    def run_mqtt(self, stop):
        while not stop.is_set():
            client = None
            try:
                client = self.mqtt_factory(self.on_mqtt_message)
                client.connect()
                client.subscribe([self.mqtt_filter])
            except (OSError, mqtt.MqttError) as exc:
                if client is not None:
                    client.close()
                with self._lock:
                    if self.links["bus"].fail(self.clock(), exc):
                        self.log("comm", "%s event bus offline: %s" % (self.links["bus"].label, exc), "high")
                stop.wait(2.0)
                continue
            with self._lock:
                if self.links["bus"].ok(self.clock()):
                    self.log("comm", "%s event bus connected" % self.links["bus"].label)
            silent = 1.5 * getattr(client, "keepalive", MQTT_KEEPALIVE)
            hung = False
            while not stop.is_set() and client.connected.is_set():
                stop.wait(0.5)
                last_rx = getattr(client, "last_rx", None)
                if last_rx is not None and time.monotonic() - last_rx > silent:
                    hung = True  # connected, but the broker has stopped answering
                    break
                with self._lock:
                    self.links["bus"].ok(self.clock())
            if hung:
                client.close(abort=True)
            else:
                client.close()
            if not stop.is_set():
                reason = "no answer from the broker" if hung else "connection closed by the broker"
                with self._lock:
                    if self.links["bus"].fail(self.clock(), reason):
                        self.log("comm", "%s event bus offline: %s" % (self.links["bus"].label, reason), "high")
                stop.wait(2.0)

    # -- services (supervisord) ---------------------------------------------

    def poll_services(self):
        try:
            services = self.services_fn()
            error = None
        except Exception as exc:  # supervisord unreachable or answering badly
            services, error = None, str(exc)[:160]
        now = self.clock()
        with self._lock:
            if self._services_seen is not None and services is not None:
                before = {s["name"]: s for s in self._services_seen}
                own = self.devices["station"].get("service")
                for service in services:
                    old = before.get(service["name"])
                    if old is None:
                        continue
                    if old["state"] != service["state"]:
                        self.log("service", "Service %s: %s -> %s" % (
                            service["name"], old["state"], service["state"]),
                            None if service["state"] == "RUNNING" else "high", now)
                        if service["name"] != own:
                            self._emit_service("service_state", service["name"], old["state"],
                                               service["state"], old["pid"], service["pid"])
                    elif (service["state"] == "RUNNING" and old["pid"] and service["pid"]
                          and old["pid"] != service["pid"]):
                        self.log("service", "Service %s restarted: pid %d -> %d" % (
                            service["name"], old["pid"], service["pid"]), "high", now)
                        if service["name"] != own:
                            self._emit_service("service_restart", service["name"], old["state"],
                                               service["state"], old["pid"], service["pid"])
                    if (old["pid"] and service["pid"] != old["pid"]
                            or old["state"] == "RUNNING" and service["state"] != "RUNNING"):
                        self.restarts[service["name"]] = now
            self.services = services
            self.services_error = error
            if services is not None:
                self._services_seen = services

    # -- evaluation ----------------------------------------------------------

    def camera_view(self, now):
        status, received = self.camera["status"], self.camera["received"]
        reported = received
        if status and status["ts"] is not None and received:
            # A ts in the future cannot make a status fresher than its arrival.
            reported = min(status["ts"], received)
        age = round(now - reported, 1) if reported else None
        online = bool(self.links["bus"].status == "ok" and status and status["online"]
                      and age is not None and age <= self.camera_stale)
        return {"online": online, "status_age": age,
                "reported_recording": status["recording"] if status else None,
                # someone at the fascia, as CAM-01's own analytics report it
                "present": bool(online and status and status.get("present")),
                "fw": status["fw"] if status else None,
                "last_motion": round(self.camera["last_motion"], 1) if self.camera["last_motion"] else None,
                "events": list(self.camera["events"])}

    def _steady(self, name, now):
        point = self.points[name]
        if point["kind"] == "sensor":
            trail = [v for t, v in self.sensor_trail[name] if now - t <= self.steady_seconds]
            if len(trail) < 3:
                return False
            return max(trail) - min(trail) <= self.tolerance.get(name, self.tolerance["default"]) / 2.0
        changed = self.plc_changed.get(name)
        if changed is not None and now - changed < self.steady_seconds:
            return False
        # Both sides steady, as a discrepancy alarm's time delay asks: a
        # change the bridge caught and the one-second Modbus poll missed (a
        # breaker opened and closed again within the poll) shows on the BMS
        # alone until the next bridge sync, and is not a mismatch. A value
        # written over BACnet and held there is, once it has stood this long.
        changed = self.bms_changed.get(name)
        return changed is None or now - changed >= self.steady_seconds

    def bms_settling(self, now):
        """True for a while after BMS-01 comes back. bacserv starts with every
        object at zero and the bridge pushes the plant into it on its next
        sync, so until then its readings say nothing about the plant: they
        are not compared for steady_seconds after the BMS link is restored or
        bacserv is seen to restart."""
        since = [t for t in (self.bms_restored, self.restarts.get(self.devices["bms"].get("service")))
                 if t is not None]
        return bool(since) and now - max(since) < self.steady_seconds

    def mismatches(self, now):
        """BACnet values that disagree with the PLC once the comparison is
        steady: a sensor's recent PLC readings within half its tolerance, any
        other point unchanged on both sides for steady_seconds."""
        if not (self.plc_fresh(now) and self.bms_fresh(now)) or self.bms_settling(now):
            return {}
        if self.plc_ts < self.bms_ts:
            # The bridge reads the plant directly, so for up to one Modbus poll
            # the BMS can be newer than the station's PLC view. Wait for the PLC.
            return {}
        result = {}
        for point in self.bacnet_points:
            name = point["name"]
            plc, bms = self.plc.get(name), self.bms.get(name)
            if plc is None or bms is None or not self._steady(name, now):
                continue
            if point["type"] == "bool":
                differ = int(plc) != int(bms)
            elif point["kind"] == "sensor":
                differ = abs(plc - bms) > self.tolerance.get(name, self.tolerance["default"])
            else:
                differ = abs(float(plc) - float(bms)) > self.tolerance["setpoint"]
            if differ:
                result[name] = {"plc": plc, "bms": bms}
        return result

    PROCESS_ALARMS = ("intrusion", "entry_delay", "tamper", "siren", "over_temp", "atm_thermal",
                      "breaker_open", "cb101_fail_close", "ups_epo", "mains_fail", "ups_test", "ups_test_failed",
                      "ups_battery",
                      "ups_low", "ups_disabled", "load_off", "ups_cutoff", "disarmed", "rec_off", "strike",
                      "maintenance",
                      "door_open", "service_door_open", "cam_mismatch", "cdm_empty", "cdm_low",
                      "cdm_inhibit", "atm_supervisor", "cdm_supervisor", "cdm_no_session",
                      "cdm_cash_out",
                      # UPS-101's battery and charger, and SIS-01's healthy
                      # relay, as PLC-01 reads them
                      "sis_fault", "battery_failed", "battery_isolated", "charger_off", "charge_boost",
                      "battery_temp")

    # The station's other alarms: communication, the video signal, the
    # supervisord RPC; and the ids made per point or per service.
    LINK_ALARMS = ("comm_plc", "comm_sis", "comm_bms", "comm_bus", "cam_signal", "svc_rpc")
    ALARM_PREFIXES = ("mismatch_", "svc_")
    # SIS-01's own alarms, evaluated from what the station reads over S7 (the
    # shipped config's ids; a function's are made from its id).
    SIS_ALARMS = ("sis_stop", "sis_heartbeat", "sif1_trip", "smoke_alert", "fire_detected", "sif2_trip",
                  "sif1_demand_bypassed", "sif2_demand_bypassed", "sif1_bypass", "sif2_bypass", "sis_force",
                  "sis_dev_tt301a", "sis_dev_tt301b", "sis_dev_tt301c", "sis_cross_check", "sis_settings",
                  "sis_proof_test", "sis_key_program", "suppression_predischarge", "suppression_discharged")
    # PLC-01's alarms that SIS-01's outputs can cause, directly (CB-101, UPS-101's
    # emergency power off, BI-101, the charger, the healthy relay) or through
    # the power they switch: the supply, UPS-101 and the battery. With SIS-01
    # current they are evaluated from a PLC-01 image no newer than the latest
    # S7 read (_aligned).
    EFFECT_ALARMS = ("breaker_open", "cb101_fail_close", "ups_epo", "mains_fail", "ups_test", "ups_test_failed",
                     "ups_battery",
                     "ups_low", "ups_disabled", "load_off", "ups_cutoff", "sis_fault", "battery_failed",
                     "battery_isolated", "charger_off", "charge_boost", "battery_temp")
    # PLC-01's alarms drawn from CDM-101's state: held while it reads NO
    # POWER, since an unpowered dispenser reports nothing (_unknown).
    CDM_STATE_ALARMS = ("cdm_empty", "cdm_low", "cdm_supervisor", "cdm_no_session")

    @classmethod
    def known_alarm(cls, name):
        """Whether name is an alarm id the station can raise (or a name it
        goes by in hmi.self_clearing_alarms)."""
        return (name in cls.PROCESS_ALARMS or name in cls.LINK_ALARMS or name in cls.SIS_ALARMS
                or any(name.startswith(prefix) and len(name) > len(prefix) for prefix in cls.ALARM_PREFIXES))

    def _sis_s7_alarms(self):
        """The SIS alarms evaluated from SIS-01 itself, over S7."""
        return [key for key in self.sis_alarm_ids if key not in ("comm_sis", "sis_fault")]

    def _sis_held_alarms(self):
        """The SIS alarms drawn from DB1's process values, which SIS-01 holds
        (does not scan) in STOP and STARTUP, and those drawn from its trip and
        fire relays, which every output's de-energising in STOP and STARTUP
        drops whatever the plant is doing: neither raised nor returned to
        normal until SIS-01 runs again."""
        held = ["suppression_predischarge"]
        for function in self.sis_functions:
            held.append(self.function_key(function) + "_trip")
            if self.fire_function(function, self.points):
                held.append("fire_detected")
            # the demand in DB1 (held) or on a relay (de-energised)
            held.append(self.function_key(function) + "_demand_bypassed")
            held += self.alert_keys(function)
            if function.get("deviation"):
                held += ["sis_dev_" + self._short(sensor) for sensor in function.get("sensors") or []]
        return held

    def _sis_late_alarms(self):
        """The SIS alarms that follow PLC-01's view of a trip: the suppression,
        and the sensor deviations evaluated with it."""
        late = ["suppression_predischarge", "suppression_discharged"]
        for function in self.sis_functions:
            if function.get("deviation"):
                late += ["sis_dev_" + self._short(sensor) for sensor in function.get("sensors") or []]
        return late

    def _aligned(self, now):
        """The images a trip's alarms are evaluated from, so that they come
        cause first although PLC-01 and SIS-01 are polled on threads of their
        own, each on its own phase: (plc, late).

        plc is the PLC-01 image for EFFECT_ALARMS: the newest whose read ended
        before the latest S7 read began, so an effect it shows was there for
        that S7 read, and SIS-01's trip is evaluated in the same pass or
        before. late is SIS-01's (values, inputs) for _sis_late_alarms: the
        newest S7 image whose read ended before that PLC-01 read began, so
        the suppression comes after the breaker and the mains. Either is None
        while no image of the last few seconds qualifies; its alarms then hold
        for the pass. With SIS-01 off or not current there is no cause to wait
        for, and both are the latest images."""
        latest = (self.plc, (self.sis_values, self.sis_inputs))
        # when the read of the PLC-01 image the effects come from began
        self.effects_began = self.plc_trail[-1][0] if self.plc_trail else self.plc_ts
        if not (self.sis_on and self.sis_fresh(now) and self.sis_trail):
            return latest
        began = self.sis_trail[-1][0]
        plc = next((image for image in reversed(self.plc_trail)
                    if image[1] <= began and now - image[0] <= 3 * self.modbus_interval + 1.0), None)
        if plc is None:
            self.effects_began = None
            return None, None
        self.effects_began = plc[0]
        late = next(((image[2], image[3]) for image in reversed(self.sis_trail)
                     if image[1] <= plc[0] and now - image[0] <= 3 * self.sis_interval + 1.0), None)
        return plc[2], late

    def _video_held(self, now):
        """CAM-01 reports itself offline on the bus at once; when its power
        was lost (UPS-101's output, the emergency power off) PLC-01's view of
        that comes with the next aligned read. While the camera's report is
        newer than the read the power alarms come from, the video alarm is
        neither raised nor cleared, so the cause is journalled first. Not
        while PLC-01 is not current: then there is nothing to wait for. The
        wait runs from the camera's first offline report after an online
        one, for a few Modbus reads at most, so a bus client that keeps
        publishing the camera offline cannot hold the alarm off."""
        since, status = self.camera.get("offline_since"), self.camera["status"]
        return bool(since is not None and status is not None and not status["online"] and self.plc_fresh(now)
                    and now - since <= 3 * self.modbus_interval + 1.0
                    and (self.effects_began is None or since > self.effects_began))

    def _unknown(self, now, aligned=None):
        """Alarm keys whose condition cannot be evaluated because their data is
        not current, or not yet aligned with the other source's (aligned, from
        _aligned). They keep their state: an alarm is not returned to normal
        because the link to its source failed."""
        unknown = set()
        if aligned is not None:
            if aligned[0] is None:
                unknown.update(self.EFFECT_ALARMS)
            if aligned[1] is None:
                unknown.update(self._sis_late_alarms())
        if self._video_held(now):
            unknown.add("cam_signal")
        image = aligned[0] if aligned is not None else self.plc
        if image is not None and "mains_ok" in image and image["mains_ok"] != self.st["mains_ok"]:
            # with the mains out the charger is off for want of it: charger_off
            # (off for another reason, SIF-1's trip) is neither raised nor
            # returned to normal through the outage, and is evaluated again
            # when the mains is back (ISA-18.2: a consequential alarm is held,
            # not cycled)
            unknown.add("charger_off")
        if self.st["no_power"] is not None and self.plc.get("cdm_state") == self.st["no_power"]:
            # CDM-101 has no power and reports nothing: whether the cassettes
            # are empty or low, and whether a bundle stopped mid-dispense was
            # one with nobody logged in, is evaluated again when it reports.
            # Its alarms are held through the outage, not cycled, as the
            # bundle itself is (poll_modbus)
            unknown.update(self.CDM_STATE_ALARMS)
        if not self.plc_fresh(now):
            unknown.update(self.PROCESS_ALARMS)
        if self.sis_on:
            if not self.sis_fresh(now):
                # and before the first S7 read: neither raised nor cleared
                unknown.update(self._sis_s7_alarms())
            elif self.sis_held():
                unknown.update(self._sis_held_alarms())
            if self._cross_inputs(now) is None:
                unknown.add("sis_cross_check")
        if (self.links["bus"].status != "ok" or not self.camera_view(now)["online"]
                or self.plc_ts is None or self.plc_ts < (self.camera["received"] or 0)):
            # the camera's report is newer than the PLC reading it would be
            # compared with: wait for the next poll rather than decide now
            unknown.add("cam_mismatch")
        if not (self.plc_fresh(now) and self.bms_fresh(now)) or self.bms_settling(now):
            unknown.update(k for k in self.alarms if k.startswith("mismatch_"))
        else:
            unknown.update("mismatch_" + p["name"] for p in self.bacnet_points
                           if not self._steady(p["name"], now) or self.plc_ts < self.bms_ts
                           or self.plc.get(p["name"]) is None or self.bms.get(p["name"]) is None)
        if self.services is None:
            unknown.update(k for k in self.alarms if k.startswith("svc_") and k != "svc_rpc")
        return unknown

    def _conditions(self, now, camera, mismatch, aligned=None):
        """(key, severity, message, tag) for every alarm condition that holds.
        A fifth element, where there is one, is the name the alarm goes by in
        hmi.self_clearing_alarms when that is not its own id: "maintenance"
        for the tamper switch while maintenance mode is on. aligned is
        _aligned(now) (worked out here when not given): the images SIS-01's
        effects and its late alarms are evaluated from."""
        found = []
        effects_image, late_image = aligned if aligned is not None else self._aligned(now)
        links = self.links
        settled = now - self.started >= STARTUP_GRACE
        tag = lambda name: self.points.get(name, {}).get("tag", name)
        lim, st, asset = self.limits, self.st, self.site.get("asset", "")
        comms = [("plc", "comm_plc", "critical", "Communication failure (Modbus/TCP)")]
        if self.sis_on:
            comms.append(("sis", "comm_sis", "high", "Communication failure (S7comm)"))
        comms += [("bms", "comm_bms", "high", "Communication failure (BACnet/IP)"),
                  ("bus", "comm_bus", "high", "Event bus offline (MQTT)")]
        for key, alarm_key, severity, message in comms:
            if settled and links[key].status == "fail":
                found.append((alarm_key, severity, message, links[key].label))
        # the video signal: after PLC-01's power alarms (the camera is on
        # UPS-101's output), or here while PLC-01 is not current
        video = ([("cam_signal", "high", "Video signal lost", links["cam"].label)]
                 if settled and not camera["online"] and not self._video_held(now) else [])
        if not self.plc_fresh(now):
            found.extend(video)
        # SIS-01's alarms come in the order a trip makes them: each function's
        # trip (and the fire alarm before SIF-2's) ahead of PLC-01's view of
        # what it did, the suppression after the breaker and the mains. Within
        # a pass that is the order of this list; across passes it is the
        # images' (_aligned): an effect is evaluated only from a PLC-01 read
        # made before the S7 read the trip is evaluated from, and the
        # suppression only from an S7 read made before that PLC-01 read.
        maint_now = self.plc_fresh(now) and self.plc.get("maintenance_mode") == 1
        sis_late = []
        if self.sis_on and self.sis_fresh(now):
            early, sis_late = self._sis_conditions(now, maint_now, late_image)
            found.extend(early)
        if self.plc_fresh(now):
            v = self.plc
            # Maintenance mode is a technician on site. As on the panel, it
            # suppresses the door and strike alarms by design (the
            # "Maintenance mode active" alarm stands for the visit), and the
            # tamper switch, which a technician lifts on every visit, is shown
            # at low priority. A tamper still active when maintenance mode
            # ends is raised again at high priority.
            maint = v.get("maintenance_mode") == 1
            security = (
                (v.get("alarm_state") == st["intrusion"], "intrusion", "critical", "Enclosure intrusion alarm",
                 "alarm_state"),
                (v.get("alarm_state") == st["entry_delay"], "entry_delay", "high", "Entry delay running", "alarm_state"),
                (v.get("tamper") == 1, "tamper", "low" if maint else "high",
                 "Enclosure tamper switch active" + (" (maintenance mode)" if maint else ""), "tamper"),
                (v.get("siren") == 1, "siren", "high", "Siren sounding", "siren"),
                (v.get("temp_alarm") == 1, "over_temp", "high", "Enclosure over-temperature", "temp_alarm"),
                # the ATM's PC has shut itself down for heat (ATM-001.TSD)
                (v.get("atm_thermal_shutdown") == st["atm_shutdown"], "atm_thermal", "high",
                 "%s thermal shutdown" % asset, "atm_thermal_shutdown"),
            )
            # the power alarms, from the image aligned with SIS-01's (held
            # for the pass while there is none)
            power = self._power_conditions(effects_image) if effects_image is not None else ()
            site = (
                (v.get("alarm_armed") == 0 and v.get("maintenance_mode") == 0, "disarmed", "medium",
                 "Security system disarmed outside maintenance", "alarm_armed"),
                (v.get("camera_record") == 0, "rec_off", "medium", "Camera recording disabled", "camera_record"),
                (v.get("strike_release") == 1 and not maint, "strike", "low", "Service door strike released",
                 "strike_release"),
                (maint, "maintenance", "low", "Maintenance mode active", "maintenance_mode"),
                (v.get("door_closed") == 0 and not maint, "door_open", "low", "Enclosure door open", "door_closed"),
                (v.get("service_door_closed") == 0 and not maint, "service_door_open", "low", "Service door open",
                 "service_door_closed"),
                # With CDM-101 reading NO POWER, PLC-01 cannot tell whether
                # the cassettes are empty: neither alarm is raised then, and
                # _unknown holds the one standing (CDM_STATE_ALARMS)
                (v.get("cdm_state") == st["empty"], "cdm_empty", "high", "Dispenser cassettes empty", "cdm_state"),
                (v.get("cassette_level") is not None and v.get("cassette_level") < lim["cassette_low_percent"]
                 and v.get("cdm_state") not in (st["empty"], st["no_power"]), "cdm_low", "medium",
                 "Dispenser cassettes low", "cassette_level"),
                (v.get("dispenser_inhibit") == 1, "cdm_inhibit", "low", "Cash dispenser inhibited",
                 "dispenser_inhibit"),
                (v.get("atm_mode") == st["supervisor"], "atm_supervisor", "low", "%s in supervisor mode" % asset,
                 "atm_mode"),
            )
            # The tamper switch lifted while maintenance mode is on is part of
            # the technician's visit: it clears with "maintenance".
            for checks in (security, power, site):
                found.extend((key, sev, msg, tag(name), "maintenance" if key == "tamper" and maint else key)
                             for cond, key, sev, msg, name in checks if cond)
                if checks is power:
                    found.extend(video)
            if effects_image is not None:
                found.extend(self._battery_conditions(effects_image))
            # Maintenance excuses a dispense test in supervisor mode, which a
            # technician might run from the fascia; nothing excuses cash
            # presented with nobody logged in (the technician's own test goes
            # to the reject bin, PURGING, which is not presented). Nobody is
            # logged in unless the ATM's PC reports a session or the
            # supervisor menu: IN SERVICE, and NOT REPORTING (the PC has not
            # reported yet, or has no power), are both no session. While a
            # power loss stops a bundle (NO POWER) its alarm is held
            # (_unknown), and the bundle carries on as the same dispense when
            # the power returns (poll_modbus).
            cycle = self.cdm_cycle
            if cycle and v.get("cdm_state") in (st["dispensing"], st["presented"]):
                if cycle["mode"] == st["supervisor"]:
                    if not cycle["maintenance"]:
                        found.append(("cdm_supervisor", "critical",
                                      "Cash dispensed in supervisor mode outside maintenance", tag("cdm_state")))
                elif cycle["mode"] != st["session"]:
                    found.append(("cdm_no_session", "critical",
                                  "Cash dispensed with no customer session", tag("cdm_state")))
            window = lim["cash_out_window_seconds"]
            recent = sum(1 for t in self.cdm_starts if now - t <= window)
            if recent >= lim["cash_out_bundles"]:
                found.append(("cdm_cash_out", "critical",
                              "Continuous dispensing: %d bundles in %d s" % (recent, window),
                              tag("cdm_state")))
            # The camera reports a recording change at once, so a report can
            # arrive before the station's next PLC poll: compare it only with
            # a PLC reading taken after it arrived (as mismatches() does).
            reported = camera["reported_recording"]
            changed = self.plc_changed.get("camera_record")
            received = self.camera["received"]
            if (camera["online"] and reported is not None and v.get("camera_record") is not None
                    and bool(reported) != bool(v["camera_record"])
                    and received and self.plc_ts >= received
                    and (changed is None or received > changed + 2.0)):
                found.append(("cam_mismatch", "medium",
                              "Camera reports recording %s, PLC commands %s" % (
                                  "ON" if reported else "OFF", "ON" if v["camera_record"] else "OFF"),
                              links["cam"].label))
        found.extend(sis_late)
        cross = self._cross_check(now)
        if cross:
            found.append(cross)
        for name, pair in mismatch.items():
            point = self.points[name]
            found.append(("mismatch_" + name, "medium", "BMS/PLC value mismatch: %s (PLC %s, BMS %s)" % (
                point["label"], self.exact(name, pair["plc"]), self.exact(name, pair["bms"])),
                point.get("tag", name)))
        if not settled:
            return found
        if self.services_error is not None:
            found.append(("svc_rpc", "low", "Service status unavailable (supervisord)", "supervisord"))
        for service in self.services or ():
            if service["name"] == "hmi":
                continue
            if service["state"] != "RUNNING":
                found.append(("svc_" + service["name"], "high", "Service %s %s" % (
                    service["name"], service["state"]), service["name"]))
            elif now - self.restarts.get(service["name"], -1e9) < RESTART_ALARM_SECONDS:
                found.append(("svc_restart_" + service["name"], "medium",
                              "Service %s restarted" % service["name"], service["name"]))
        return found

    def _tag(self, name):
        return self.points.get(name, {}).get("tag", name)

    def _ups(self):
        """UPS-101, the device of UPS-101's points, for a message."""
        for name in ("ups_battery", "ups_charger", "ups_battery_fault"):
            if name in self.points:
                return self._tag(name).split(".")[0]
        return ""

    def _power_conditions(self, v):
        """The power alarms in PLC-01's image v, as (condition, key, severity,
        message, point), a cause before its effects. An open breaker (CB-101)
        reads at EA-101 exactly like a grid outage, so it has an alarm of its
        own, which stays listed until acknowledged when the routine mains and
        battery alarms have cleared themselves."""
        st, lim, tag, asset = self.st, self.limits, self._tag, self.site.get("asset", "")
        ups = self._ups() or "UPS"
        epo = "ups_epo" in v and v["ups_epo"] == st["epo_active"]
        sis = self.devices.get("sis", {}).get("id") or "SIS-01"
        # UPS-101's output off: the battery is down to its cut-off with the
        # mains still out, the output is switched off or its emergency power
        # off is active, and ATM-001, its PC and the camera have no power. An
        # emergency power off is the load's cause: its alarm comes after it,
        # before the mains'
        load_off = (v.get("load_powered") == 0, "load_off", "critical",
                    "Critical load unpowered: %s has no supply" % asset, "load_powered")
        return (
            (v.get("mains_breaker") == st["breaker_open"], "breaker_open", "high",
             "Incoming supply breaker %s open" % tag("mains_breaker"), "mains_breaker"),
            # PLC-01's discrepancy check: a close command CB-101 did not obey
            (v.get("mains_breaker_failed") == 1, "cb101_fail_close", "medium",
             "Incoming supply breaker %s failed to close" % tag("mains_breaker"), "mains_breaker_failed"),
            # SIF-2's power shutdown relay closes UPS-101's emergency power off
            (epo, "ups_epo", "high", "%s emergency power off: output off by %s (%s)" % (
                ups, sis, tag(FINAL_ELEMENTS["breaker_trip"])), "ups_epo"),
        ) + ((load_off,) if epo else ()) + (
            (v.get("mains_ok") == 0, "mains_fail", "high", "Mains supply failure", "mains_ok"),
            (v.get("ups_test") == st["ups_testing"], "ups_test", "low", "UPS self-test in progress", "ups_test"),
            # the self-test ended at the cut-off: it stands until a test passes
            (self._test_failed(v), "ups_test_failed", "medium",
             "%s self-test failed: the battery could not carry the load" % ups, "ups_test_result"),
            (v.get("ups_on_battery") == 1, "ups_battery", "medium", "UPS running on battery", "ups_on_battery"),
            (v.get("ups_battery") is not None and v.get("ups_battery") < lim["ups_low_percent"], "ups_low", "high",
             "UPS battery low", "ups_battery"),
            (v.get("ups_output_enable") == st["ups_output_off"], "ups_disabled", "high",
             "UPS output switched off (%s)" % tag("ups_output_enable"), "ups_output_enable"),
        ) + (() if epo else (load_off,)) + (
            # a cut-off this high drops the load early in any outage
            (v.get("ups_low_cutoff") is not None and v.get("ups_low_cutoff") > lim["ups_cutoff_warning_percent"],
             "ups_cutoff", "medium", "UPS low-battery cut-off raised", "ups_low_cutoff"),
        )

    def _test_failed(self, v):
        """Whether UPS-101's battery has failed its last completed self-test, as
        a UPS's battery alarm stands: set by UPS-101.TRES reading FAILED and
        cleared only by PASSED (or NONE), not by a refused or aborted test."""
        result = v.get("ups_test_result")
        if result == self.st["test_failed"]:
            self.ups_test_failed = True
        elif result in (self.st["test_passed"], self.st["test_none"]):
            self.ups_test_failed = False
        return self.ups_test_failed

    def _battery_conditions(self, v):
        """UPS-101's battery and charger, and SIS-01's healthy relay, as
        PLC-01 reads them: they hold while PLC-01 is not current, and keep
        their meaning with SIS-01's link down."""
        st, tag, ups = self.st, self._tag, self._ups()
        found = []
        if self.sis_on and "sis_healthy" in v and v["sis_healthy"] == st["sis_fault"]:
            found.append(("sis_fault", "high", "%s fault: healthy relay open" % self.devices["sis"]["id"],
                          tag("sis_healthy")))
        failed = "ups_battery_fault" in v and v["ups_battery_fault"] == st["battery_failed"]
        warning = self.limits.get("ups_battery_temp_warning")
        temp = _finite(v.get("ups_battery_temp"))
        checks = (
            (failed, "battery_failed", "critical", "%s battery failed: no battery backup" % ups, "ups_battery_fault"),
            ("battery_isolator" in v and v["battery_isolator"] == st["isolator_open"], "battery_isolated", "high",
             "%s battery isolated: no battery backup" % ups, "battery_isolator"),
            # off for want of the mains is the mains alarm's, and a failed
            # battery's charger is off because the battery has gone
            ("ups_charger" in v and v["ups_charger"] == st["charger_off"] and v.get("mains_ok") == st["mains_ok"]
             and not failed, "charger_off", "medium", "%s charger off" % ups, "ups_charger"),
            ("ups_charge_mode" in v and v["ups_charge_mode"] == st["boost"], "charge_boost", "low",
             "%s on boost charge" % ups, "ups_charge_mode"),
            (warning is not None and temp is not None and temp >= warning, "battery_temp", "medium",
             "%s battery temperature high" % ups, "ups_battery_temp"),
        )
        found.extend((key, sev, msg, tag(name)) for cond, key, sev, msg, name in checks if cond)
        return found

    def _setting_changed(self, name, value):
        """Whether an SIS-01 setting as read differs from its approved value
        (its default)."""
        point = self.points.get(name)
        if point is None or value is None:
            return False
        return not _same_setting(point, value, point.get("default"))

    def _trip_cause(self, function, v):
        """What tripped a function, from one S7 image v: its first out, and
        the channel's signal, force and trip point. {"cause": restart, no
        channel, bad, forced, changed or channel; "channel": the first out's
        sensor tag or None; "text": the alarm's message, the initiator
        first (ISA-18.1 first-out practice)}."""
        fid, tag, dev = function["id"], self._tag, self.devices["sis"]["id"]
        states = self.points.get(function.get("first_out"), {}).get("states") or []
        first = v.get(function.get("first_out"))
        word = states[first] if isinstance(first, int) and not isinstance(first, bool) \
            and 0 <= first < len(states) else None
        sensors = list(function.get("sensors") or [])
        if word == "RESTART":
            return {"cause": "restart", "channel": None,
                    "text": "%s held tripped after %s restart: reset required" % (fid, dev)}
        if first == 0:
            votes = function.get("votes")
            text = "%s tripped with no channel in alarm" % fid
            if self._setting_changed(votes, v.get(votes)):
                text += ": %s %s (approved %s)" % (tag(votes), self.display(votes, v.get(votes)),
                                                   self.display(votes, self.points[votes].get("default")))
            return {"cause": "no channel", "channel": None, "text": text}
        if word is None or not 0 < first <= len(sensors):
            # a first out SIS-01 does not define (a client's write to DB1 in PROGRAM)
            return {"cause": "channel", "channel": None,
                    "text": "%s tripped: %s" % (fid, _first_lower(function.get("name", "")))}
        i = first - 1
        sensor, channel = sensors[i], tag(sensors[i])
        value = _finite(v.get(sensor))
        low, high = self.points.get(sensor, {}).get("display") or [float("-inf"), float("inf")]
        out_of_range = value is None or not low <= value <= high
        forces = list(function.get("forces") or [])
        if i < len(forces) and v.get(forces[i]) == 1:
            # a force is the cause, whatever value it holds: a forced value
            # out of range reads BAD to the logic, but no transmitter failed
            return {"cause": "forced", "channel": channel,
                    "text": "%s tripped by %s: channel FORCED (value out of range)" % (fid, channel)
                    if out_of_range else
                    "%s tripped by %s: channel FORCED, not the field signal" % (fid, channel)}
        if out_of_range:
            return {"cause": "bad", "channel": channel,
                    "text": "%s tripped by %s: signal out of range (BAD)" % (fid, channel)}
        trip_points = list(function.get("trip_points") or [])
        point = trip_points[i] if i < len(trip_points) else None
        approved = _finite(self.points.get(point, {}).get("default"))
        if (point is not None and approved is not None and self._setting_changed(point, v.get(point))
                and value < approved):
            return {"cause": "changed", "channel": channel,
                    "text": "%s tripped by %s at a changed trip point: %s %s (approved %s)" % (
                        fid, channel, tag(point), self.display(point, v.get(point)),
                        self.display(point, self.points[point].get("default")))}
        return {"cause": "channel", "channel": channel,
                "text": "%s tripped by %s: %s" % (fid, channel, _first_lower(function.get("name", "")))}

    def _fire_message(self, function, v):
        """The fire alarm's message: the detectors voting, in config order, a
        forced one marked, or a fire signal with none voting (a votes setting
        of 0)."""
        tag, name = self._tag, function.get("name", "")
        voting = [tag(sensor) + (" (FORCED)" if v.get(force) == 1 else "")
                  for sensor, channel, force in zip(function.get("sensors") or [], function.get("channels") or [],
                                                    function.get("forces") or [])
                  if v.get(channel) == 1]
        if voting:
            return "%s detected: %s" % (name, " and ".join(voting))
        votes = function.get("votes")
        if self._setting_changed(votes, v.get(votes)):
            return "%s signal with no detector in alarm (%s %s, approved %s)" % (
                name, tag(votes), self.display(votes, v.get(votes)),
                self.display(votes, self.points[votes].get("default")))
        return "%s signal with no detector in alarm" % name

    def _alert_name(self, function, alert):
        """'Plant room smoke alert: AT-401': where, what and the detector."""
        name, sensor = function.get("name", ""), self._tag(alert.get("sensor"))
        if self.fire_function(function, self.points):
            place = name[:-len(" fire")] if name.lower().endswith(" fire") else name
            return "%s smoke alert: %s" % (place, sensor)
        return "%s alert: %s" % (name, sensor)

    def _sis_conditions(self, now, maint, late_image):
        """SIS-01's own alarms, from what the station read over S7: (early,
        late), placed before and after PLC-01's alarms so that a trip is
        journalled cause first. The suppression and deviation alarms among
        the late ones (_sis_late_alarms) come from late_image, SIS-01's
        (values, inputs) from _aligned, and are left out while it is None
        (they hold). While maintenance mode is on, the bypasses, the demands
        while bypassed and the key in PROGRAM are a technician's proof test:
        low priority, going by "maintenance". The fire alarm and the smoke
        alert keep their priority in maintenance mode unless the function is
        bypassed too (the proof test injects only into a bypassed SIF-2).
        A trip's message says what tripped it (_trip_cause), latched at the
        first pass that sees its trip relay energised."""
        early, late = [], []
        v, inputs, tag = self.sis_values, self.sis_inputs, self._tag
        dev = self.devices["sis"]["id"]
        suffix = " (maintenance mode)" if maint else ""

        def lowered(key):
            return "maintenance" if maint else key

        if self.sis_mode == "STOP":
            blind = [f["id"] for f in self.sis_functions if not f.get("trip_on_stop", True)]
            early.append(("sis_stop", "critical", "%s in STOP: outputs de-energised%s" % (
                dev, ", %s cannot act" % " and ".join(blind) if blind else ""), tag(SIS_MODE)))
        # a forced channel ahead of what it brings about (an alert, a fire
        # signal, a trip): the cause first
        forced = [tag(sensor) for function in self.sis_functions
                  for sensor, force in zip(function.get("sensors") or [], function.get("forces") or [])
                  if v.get(force) == 1]
        if forced:
            early.append(("sis_force", "high", "%s channel%s forced: %s" % (
                dev, "s" if len(forced) > 1 else "", ", ".join(forced)), tag("sis_force_active")))
        for function in self.sis_functions:
            key = self.function_key(function)
            fire = self.fire_function(function, self.points)
            demand = v.get(function.get("demand")) == 1
            bypassed = v.get(function.get("bypass")) == 1
            # a fire signal is a technician's only while the function is
            # bypassed in maintenance mode
            test = maint and bypassed
            test_suffix = " (maintenance mode)" if test else ""
            for alert_key, alert in zip(self.alert_keys(function),
                                        [a for a in function.get("pre_alarms") or [] if isinstance(a, dict)]):
                if v.get(alert.get("flag")) == 1:
                    early.append((alert_key, "low" if test else "high", "%s at or above %s %s%s" % (
                        self._alert_name(function, alert), tag(alert.get("limit")),
                        self.display(alert["limit"], v.get(alert["limit"])), test_suffix),
                        tag(alert["flag"]), "maintenance" if test else alert_key))
            if fire and demand:
                early.append(("fire_detected", "low" if test else "critical",
                              self._fire_message(function, v) + test_suffix, tag(function["demand"]),
                              "maintenance" if test else "fire_detected"))
            if v.get(function.get("tripped")) == 1:
                # latched at the first pass that sees the trip relay, and again
                # for a new trip (a new first out, the restart's)
                trip = self.sis_trips.get(function["id"])
                first = v.get(function.get("first_out"))
                if trip is None or self.sis_trip_first.get(function["id"]) != first:
                    trip = self.sis_trips[function["id"]] = self._trip_cause(function, v)
                    self.sis_trip_first[function["id"]] = first
                early.append((key + "_trip", "critical" if fire else "high", trip["text"], tag(function["tripped"])))
            elif not self.sis_held():
                # in STOP and STARTUP the trip relay is de-energised with every
                # output: the trip alarm and its message hold
                self.sis_trips.pop(function["id"], None)
                self.sis_trip_first.pop(function["id"], None)
            if demand and bypassed:
                early.append((key + "_demand_bypassed", "low" if maint else "critical",
                              "%s demand while bypassed: no protection%s" % (function["id"], suffix),
                              tag(function["demand"]), lowered(key + "_demand_bypassed")))
            if bypassed:
                left = v.get(function.get("bypass_left"))
                early.append((key + "_bypass", "low" if maint else "high", "%s bypassed%s%s" % (
                    function["id"], " with no time limit" if left == -1 else "", suffix),
                    tag(function["bypass"]), lowered(key + "_bypass")))
        program = _state_value(self.points.get(SIS_KEY), "PROGRAM", None)
        if program is not None and v.get(SIS_KEY) == program:
            early.append(("sis_key_program", "low", "%s key in %s: download, STOP and restart enabled%s" % (
                dev, self.sis_key_states[program], suffix), tag(SIS_KEY), lowered("sis_key_program")))
        signature = v.get("sis_signature")
        if isinstance(signature, int) and signature != self.sis_approved_signature:
            early.append(("sis_settings", "high", "%s safety settings changed (signature 0x%08X, approved 0x%08X)" % (
                dev, signature, self.sis_approved_signature), tag("sis_signature")))
        limit = self.limits.get("sis_heartbeat_seconds")
        if limit is not None and self.sis_hb_changed is not None and now - self.sis_hb_changed >= limit:
            early.append(("sis_heartbeat", "high", "%s heartbeat lost" % dev, tag("sis_heartbeat")))
        if late_image is not None:
            lv, linputs = late_image
            if lv.get("suppression") == _state_value(self.points.get("suppression"), "PRE-DISCHARGE", 1):
                late.append(("suppression_predischarge", "critical",
                             "Suppression pre-discharge: evacuate the plant room", tag("suppression")))
            if linputs.get("suppression_pressure") == _state_value(self.points.get("suppression_pressure"), "LOW", 1):
                late.append(("suppression_discharged", "high", "Suppression %s discharged: cylinder empty" % tag(
                    "suppression"), tag("suppression_pressure")))
            for function in self.sis_functions:
                for sensor, deviation in zip(function.get("sensors") or [], function.get("deviation") or []):
                    if lv.get(deviation) == 1:
                        late.append(("sis_dev_" + self._short(sensor), "medium",
                                     "%s deviates from the other battery sensors" % tag(sensor), tag(deviation)))
        parts = []
        for result in ("failed", "aborted", "not made"):
            ids = [f["id"] for f in self.sis_functions
                   if (self.sis_proof.get(f["id"]) or {}).get("result") == result]
            if ids:
                parts.append("%s: %s" % (result, ", ".join(ids)))
        if parts:
            # the evidence of a weakened SIS-01: never lowered
            late.append(("sis_proof_test", "medium", "%s proof test %s" % (dev, "; ".join(parts)), dev))
        return early, late

    def _cross_inputs(self, now):
        """(median of SIF-1's sensors over S7, UPS-101.TB from PLC-01), or None
        while they cannot be compared: either not current, SIS-01 not in RUN,
        or no number to compare."""
        if not self.sis_on or "ups_battery_temp" not in self.points:
            return None
        if not (self.sis_fresh(now) and self.plc_fresh(now) and self.sis_mode == "RUN"):
            return None
        function = next((f for f in self.sis_functions if f.get("deviation")), None)
        if function is None:
            return None
        channels = sorted(c for c in (_finite(self.sis_values.get(s)) for s in function.get("sensors") or [])
                          if c is not None)
        battery = _finite(self.plc.get("ups_battery_temp"))
        if len(channels) < 2 or battery is None:
            return None
        middle = len(channels) // 2
        median = channels[middle] if len(channels) % 2 else (channels[middle - 1] + channels[middle]) / 2.0
        return median, battery

    def _cross_check(self, now):
        """The BPCS's cross-check of SIS-01's battery sensors against UPS-101's
        own: raised once they have disagreed for sis_bpcs_seconds."""
        tolerance, hold = self.limits.get("sis_bpcs_tolerance"), self.limits.get("sis_bpcs_seconds")
        pair = self._cross_inputs(now)
        if pair is None or tolerance is None or hold is None:
            return None        # not compared: the alarm, and its timer, hold
        median, battery = pair
        if abs(median - battery) <= tolerance:
            self.cross_since = None
            return None
        if self.cross_since is None:
            self.cross_since = now
        if now - self.cross_since < hold:
            return None
        unit = self.points["ups_battery_temp"].get("unit", "")
        return ("sis_cross_check", "medium", "%s battery sensors disagree with %s (SIS %.1f, PLC %.1f %s)" % (
            self.devices["sis"]["id"], self._ups(), median, battery, unit), self._tag("ups_battery_temp"))

    def _annunciate(self, alarm, now):
        self.log("alarm", "ALARM %s: %s" % (alarm.tag, alarm.message), alarm.severity, now)
        self._emit_alarm("raised", alarm)

    def _self_clears(self, key, group):
        """Whether an alarm raised now leaves the list when it returns to
        normal: its id, or the name it goes by (group), is in
        hmi.self_clearing_alarms."""
        return key in self.self_clearing or group in self.self_clearing

    def _sis_image(self):
        """Which of SIS-01's scans the latest S7 image is from (its heartbeat)
        while SIS-01 runs, or None when there is no scan to wait for (not in
        RUN, or no SIS-01)."""
        if not self.sis_on or self.sis_mode != "RUN":
            return None
        return self.sis_values.get("sis_heartbeat")

    def _update_alarms(self, now, found, unknown=()):
        active = {}
        for entry in found:
            key, sev, msg, tag = entry[:4]
            active[key] = (sev, msg, tag, entry[4] if len(entry) > 4 else key)
        # SIS-01 takes a DB100 write (a setting, a force) at once and updates
        # DB1 at its next scan, so the image between can pair the new setting
        # with the old flag: a new message for one of SIS-01's alarms while it
        # stands is taken once a later scan reads the same, and an alarm that
        # returns to normal at that scan keeps the message it stood with.
        confirm = set(self._sis_s7_alarms()) if self.sis_on else set()
        image = self._sis_image()
        for key, (sev, msg, tag, group) in active.items():
            alarm = self.alarms.get(key)
            if alarm is not None and alarm.active and key in confirm and msg != alarm.message \
                    and SEVERITY_RANK[sev] >= SEVERITY_RANK[alarm.severity] \
                    and not (alarm.self_clearing and not self._self_clears(key, group)):
                if image is not None and (alarm.pending is None or alarm.pending[0] != msg
                                          or alarm.pending[1] == image):
                    if alarm.pending is None or alarm.pending[0] != msg:
                        alarm.pending = (msg, image)
                    msg = alarm.message
                else:
                    alarm.pending = None
            elif alarm is not None:
                alarm.pending = None
            if alarm is None:
                alarm = self.alarms[key] = Alarm(key, sev, msg, tag, now, self._self_clears(key, group))
                self._annunciate(alarm, now)
            elif not alarm.active:
                # Still listed, returned to normal but unacknowledged, so it
                # is not a routine alarm: it stays one to acknowledge.
                alarm.active, alarm.cleared, alarm.acked, alarm.raised = True, None, False, now
                alarm.severity, alarm.message = sev, msg
                self._annunciate(alarm, now)
            elif SEVERITY_RANK[sev] < SEVERITY_RANK[alarm.severity]:
                # Worse than when it was raised (a tamper switch still active
                # when maintenance mode ends): raised again, unacknowledged.
                alarm.severity, alarm.message, alarm.acked, alarm.raised = sev, msg, False, now
                alarm.self_clearing = alarm.self_clearing and self._self_clears(key, group)
                self._annunciate(alarm, now)
            elif alarm.self_clearing and not self._self_clears(key, group):
                # Its excuse has gone at the same priority (SIS-01's key still
                # in PROGRAM when maintenance mode ends): it latches now,
                # raised again and unacknowledged.
                alarm.severity, alarm.message, alarm.acked, alarm.raised = sev, msg, False, now
                alarm.self_clearing = False
                self._annunciate(alarm, now)
            else:
                alarm.severity, alarm.message = sev, msg
        for key in list(self.alarms):
            alarm = self.alarms[key]
            if alarm.active and key not in active and key not in unknown:
                alarm.active, alarm.cleared, alarm.pending = False, now, None
                self.log("rtn", "RTN %s: %s" % (alarm.tag, alarm.message), None, now)
                self._emit_alarm("cleared", alarm)
                # acknowledged, or a routine alarm that needs no acknowledgement
                if alarm.acked or alarm.self_clearing:
                    del self.alarms[key]

    def acknowledge(self, key=None, source_ip=None, request=None):
        """Acknowledge one alarm, or all when key is None. Returns how many.

        request(count), if given, is called first, with how many alarms are
        about to be acknowledged: the web server logs the operator's hmi_ack
        there, so it comes before the alarm events it causes. Each alarm
        acknowledged is then logged with the operator's address."""
        with self._lock:
            chosen = [alarm for alarm_key, alarm in self.alarms.items()
                      if (key is None or alarm_key == key) and not alarm.acked]
            if request is not None:
                request(len(chosen))
            for alarm in chosen:
                alarm.acked = True
                self._emit_alarm("acknowledged", alarm, source_ip)
                if not alarm.active:
                    del self.alarms[alarm.key]
        return len(chosen)

    def evaluate(self):
        now = self.clock()
        with self._lock:
            camera = self.camera_view(now)
            aligned = self._aligned(now)
            if camera["online"]:
                if self.links["cam"].ok(now):
                    self.log("comm", "%s video signal %s" % (self.links["cam"].label, "restored" if self._cam_seen else "established"),
                             None, now)
                    self._cam_seen = True
            elif self.links["cam"].status != "fail" and not self._video_held(now) and (
                    self.links["bus"].status == "fail" or now - self.started >= STARTUP_GRACE):
                # held with the video alarm while its power loss is not yet
                # journalled from PLC-01 (_video_held)
                reason = "camera reports offline" if self.camera["status"] and not self.camera["status"]["online"] \
                    else "no status from the camera" if self.links["bus"].status == "ok" else "event bus offline"
                self.links["cam"].fail(now, reason)
                self.log("comm", "%s video signal lost: %s" % (self.links["cam"].label, reason), "high", now)
            mismatch = self.mismatches(now)
            self._update_alarms(now, self._conditions(now, camera, mismatch, aligned), self._unknown(now, aligned))
            self._expire_commands(now)
            if self._last_sample is None or now - self._last_sample >= self.history_step:
                self._last_sample = now
                self.history.append([round(now, 1)] + [self._history_value(name, now)
                                                       for name in self.history_names()])
            snapshot = self._build(now, camera, mismatch)
        with self._cond:
            self.seq += 1
            snapshot["seq"] = self.seq
            self.snapshot = snapshot
            self._cond.notify_all()
        return snapshot

    def history_fields(self):
        """The trend's pens, from hmi.trend in config/facility.yaml."""
        return tuple(pen["point"] for pen in self.trend_pens)

    def history_names(self):
        """Every point the history keeps: the site trend's pens, then the SIS
        trend's (hmi.sis_trend) that are not already among them."""
        names = list(self.history_fields())
        names += [pen["point"] for pen in self.sis_trend_pens if pen["point"] not in names]
        return tuple(dict.fromkeys(names))

    def _history_value(self, name, now):
        """A point's value for the history: PLC-01's for a Modbus point, SIS-01's
        for one it holds, None while that source is not current (and SIS-01's
        process values while it holds them in STOP and STARTUP)."""
        if self.points.get(name, {}).get("modbus"):
            return self.plc.get(name) if self.plc_fresh(now) else None
        if name in self.sis_values:
            if not self.sis_fresh(now) or self.sis_held():
                return None
            value = self.sis_values[name]
            return round(value, 2) if isinstance(value, float) and math.isfinite(value) else (
                None if isinstance(value, float) else value)
        return None

    def _sis_snapshot(self, now):
        """SIS-01 as the station sees it: over S7 (the blocks, the images, SZL)
        and from the cabinet itself (the key's and the switch's positions)."""
        values = {name: real_json(value) for name, value in self.sis_values.items()}
        cabinet = self.cabinet
        protection = None
        if self.sis_protection is not None:
            protection = dict(self.sis_protection, age=round(now - self.sis_protection_ts, 1),
                              fresh=self.protection_fresh(now))
        identity = dict(self.sis_identity)
        identity["age"] = round(now - self.sis_identity_ts, 1) if self.sis_identity_ts else None
        signature = self.sis_values.get("sis_signature")
        # each entry's text from sis.diagnostic_events and the detail its
        # info words give ("SIF-1 trip" and "first out RESTART")
        diagnostic = [dict(entry, hex="0x%04X" % entry["id"], text=self.sis_events.get(entry["id"], ""),
                           detail=self.diagnostic_detail(entry),
                           time=round(entry["time"], 3) if entry["time"] is not None else None)
                      for entry in self.sis_diagnostic[:SIS_DIAGNOSTIC_SHOWN]]
        settings = []
        for name in self.sis_settings + self.sis_alert_settings:
            value = self.sis_values.get(name)
            approved = self.sis_approved[name]
            same = _same_setting(self.points[name], value, approved) if name in self.sis_values else None
            settings.append({"name": name, "value": real_json(value), "approved": real_json(approved),
                             "changed": same is False,
                             "effect": self.setting_effect(name, value) if same is False else None,
                             # in the signature, or an alarm-only limit outside it
                             "signed": name in self.sis_settings})
        return {
            "link": self.links["sis"].as_dict(now),
            "fresh": self.sis_fresh(now),
            "ts": self.sis_ts,
            "mode": self.sis_mode,
            "held": self.sis_held(),
            "stopped": self.sis_mode == "STOP",
            "key": self.sis_values.get(SIS_KEY),
            "cabinet": {"key": cabinet["key"], "cpu_switch": cabinet["cpu_switch"],
                        "fresh": self.cabinet_fresh(now),
                        "age": round(now - cabinet["ts"], 1) if cabinet["ts"] else None,
                        "error": cabinet["error"]},
            "leds": {name: [on, blink] for name, (on, blink) in self.sis_led_state.items()},
            "identity": identity,
            "protection": protection,
            "values": values,
            "field": {"inputs": dict(self.sis_inputs),
                      "raw": {name: {"counts": entry["counts"], "value": real_json(entry["value"])}
                              for name, entry in self.sis_raw.items()}},
            "heartbeat": {"value": self.sis_hb,
                          "age": round(now - self.sis_hb_changed, 1) if self.sis_hb_changed else None},
            "signature": {"value": signature, "approved": self.sis_approved_signature,
                          "ok": signature == self.sis_approved_signature if signature is not None else None},
            "settings": settings,
            "diagnostic": diagnostic,
            "proof_test": {fid: dict(entry) for fid, entry in self.sis_proof.items()},
            # what tripped each function whose trip relay is energised, as its
            # alarm says it (latched at the first pass that saw the trip)
            "trips": {fid: dict(trip) for fid, trip in self.sis_trips.items()},
        }

    def _sis_meta(self):
        """SIS-01's structure for the page, all of it from config: the
        functions, LEDs, blocks, the key's and the switch's positions, the
        approved settings and signature, and what each setting does."""
        sis = self.sis_cfg
        points = self.points
        outputs = sorted((p["s7"]["offset"], p["s7"].get("bit", 0), name) for name, p in self.sis_points.items()
                         if p["s7"].get("area") == "Q")
        inputs = sorted((p["s7"]["offset"], p["s7"].get("bit", 0), name) for name, p in self.sis_points.items()
                        if p["s7"].get("area") == "I")
        analog = sorted((p["s7"]["raw"]["offset"], name) for name, p in self.sis_points.items()
                        if isinstance(p["s7"].get("raw"), dict))
        return {
            "device": self.devices["sis"]["id"],
            "vendor": sis.get("vendor", ""),
            "product": sis.get("product", ""),
            "poll_seconds": self.sis_interval,
            "functions": [dict(function, key=self.function_key(function),
                               fire=self.fire_function(function, points)) for function in self.sis_functions],
            "leds": [{"name": led.get("name"), "id": led.get("id"), "colour": led.get("colour"),
                      "role": led.get("role")} for led in self.sis_leds],
            "blocks": [dict(block) for block in sis.get("blocks") or [] if isinstance(block, dict)],
            "key_positions": list(self.sis_key_states),
            "switch_positions": list(self.sis_switch_states),
            "modes": list(points.get(SIS_MODE, {}).get("states") or []),
            # the CPU's modes as S7 reports them, by what they mean, and the
            # key's PROGRAM position (the one that opens the download and STOP)
            "mode_words": {word.lower(): word for word in ("RUN", "STARTUP", "STOP")},
            "key_program": _state_value(points.get(SIS_KEY), "PROGRAM", None),
            "reset_band": self.sis_reset_band,
            "settings": [dict(self.sis_roles.get(name, {"role": None}), name=name, signed=name in self.sis_settings)
                         for name in self.sis_settings + self.sis_alert_settings],
            "approved": {name: real_json(value) for name, value in self.sis_approved.items()},
            "approved_signature": self.sis_approved_signature,
            "outputs": [{"name": name, "address": "Q%d.%d" % (offset, bit)} for offset, bit, name in outputs],
            "inputs": [{"name": name, "address": "I%d.%d" % (offset, bit)} for offset, bit, name in inputs],
            "analog": [{"name": name, "address": "IW%d" % offset} for offset, name in analog],
            "alarms": list(self.sis_alarm_ids),
            # what colours the SIS-01 display's button: SIS-01's own alarms and
            # the BPCS alarms of the battery that display shows
            "display_alarms": list(self.sis_alarm_ids) + [key for key in SIS_DISPLAY_BPCS_ALARMS
                                                          if key not in self.sis_alarm_ids],
            "trend": [dict(pen) for pen in self.sis_trend_pens],
            "trend_axes": {side: list(span) for side, span in self.sis_trend_axes.items()},
            "heartbeat_seconds": self.limits.get("sis_heartbeat_seconds"),
            "battery_warning": self.limits.get("ups_battery_temp_warning"),
            "areas": dict(sis.get("areas") or {}),
        }

    def siren_view(self, now):
        """XA-100 as the station sees it (lock held): sounding, and whether it
        is a test (not sounded by AS-100 for an alarm, _siren_read, so the
        plant stops it after timing.siren_test_seconds) with the whole
        seconds left of that, counted from the read that first saw it
        sounding; an alarm's sounding lasts XA-100.DUR and may be extended,
        so it has no count."""
        v = self.plc
        if not self.plc_fresh(now) or v.get("siren") != 1:
            return {"sounding": False, "test": False, "left": None}
        sounding = self.siren_sounding or {"since": None, "test": False}
        test, since = sounding["test"], sounding["since"]
        length = float((self.cfg.get("timing") or {}).get("siren_test_seconds", 5))
        left = max(0, int(math.ceil(since + length - now - 1e-9))) if test and since is not None else None
        return {"sounding": True, "test": test, "left": left}

    def _build(self, now, camera, mismatch):
        alarms = sorted(self.alarms.values(),
                        key=lambda a: (a.acked, not a.active, SEVERITY_RANK[a.severity], -a.raised))
        journal = list(self.journal)[-SNAPSHOT_JOURNAL:]
        journal.reverse()
        snapshot = {
            "ts": round(now, 2),
            "site": {k: self.site.get(k) for k in ("id", "name", "asset", "asset_model", "brand",
                                                    "currency_symbol", "locale")},
            "hmi": {"product": self.hmi.get("product", ""),
                    "version": self.hmi.get("version", ""),
                    "operator": self.hmi.get("operator", ""),
                    "access_level": self.hmi.get("access_level", ""),
                    "id": self.devices["station"]["id"],
                    "service": self.devices["station"].get("service"),
                    "port": self.hmi.get("port", HMI_DEFAULT_PORT),
                    "started": round(self.started, 1)},
            "links": {key: link.as_dict(now) for key, link in self.links.items()},
            "plc": {"fresh": self.plc_fresh(now), "ts": self.plc_ts, "values": dict(self.plc)},
            "bms": {"fresh": self.bms_fresh(now), "ts": self.bms_ts, "values": dict(self.bms)},
            "mismatch": mismatch,
            "camera": camera,
            "atm": {"bus": self.atm_bus,
                    "cdm": self.cdm_bus,
                    "cycle": dict(self.cdm_cycle) if self.cdm_cycle else None,
                    "bundles_recent": sum(1 for t in self.cdm_starts
                                          if now - t <= self.limits["cash_out_window_seconds"]),
                    "bundles_window": self.limits["cash_out_window_seconds"]},
            "bus": {"messages": self.bus["messages"], "topics": len(self.bus["topics"]),
                    "age": round(now - self.bus["last"], 1) if self.bus["last"] else None},
            "services": self.services,
            "services_error": self.services_error,
            # XA-100 sounding, and a test's time left (G42), and the
            # operator's commands as their readback showed them (G06)
            "siren": self.siren_view(now),
            "commands": self.commands_view(),
            "alarms": [a.as_dict() for a in alarms],
            "alarm_counts": {"unacked": sum(1 for a in alarms if not a.acked),
                             "active": sum(1 for a in alarms if a.active)},
            "journal": journal,
        }
        if self.sis_on:
            snapshot["sis"] = self._sis_snapshot(now)
        return snapshot

    def meta(self):
        """Static description of every point, for the page to build its views."""
        result = []
        root = self.cfg["protocols"]["mqtt"].get("root", "").rstrip("/")
        for point in self.cfg["points"]:
            modbus, bac, mq = point.get("modbus"), point.get("bacnet"), point.get("mqtt")
            result.append({
                "name": point["name"], "label": point["label"], "tag": point.get("tag", point["name"]),
                "kind": point["kind"], "type": point["type"], "unit": point.get("unit", ""),
                "min": point.get("minimum"), "max": point.get("maximum"),
                "states": point.get("states"),
                "writable": point["kind"] in ("command", "setpoint"),
                "modbus": "%s %d" % ({"coil": "CO", "discrete_input": "DI", "holding_register": "HR",
                                       "input_register": "IR"}[modbus["table"]], modbus["address"]) if modbus else None,
                "bacnet": "%s %d" % ({"analog-value": "AV", "binary-value": "BV"}[bac["type"]], bac["instance"]) if bac else None,
                # Where a learner finds the same point with their own tools.
                "modbus_scale": modbus.get("scale", 1) if modbus else None,
                "modbus_signed": bool(modbus.get("signed")) if modbus else False,
                "display": point.get("display"),
                "mqtt": "%s/%s" % (root, mq["topic"]) if mq and mq.get("topic") else None,
                # where an S7 client finds it on SIS-01: "DB1.DBD0 REAL", and
                # the analog input word of a transmitter, "IW64 INT"
                "s7": self.s7map.address(point["name"]) if self.sis_on and point.get("s7") else None,
                "s7_raw": self.s7map.raw_address(point["name"]) if self.sis_on and point.get("s7") else None,
            })
        physics = dict(DEFAULT_PHYSICS, **(self.cfg.get("physics") or {}))
        timing = self.cfg.get("timing") or {}
        meta = {"points": result, "history_fields": list(self.history_names()),
                "history_step": self.history_step,
                "history_minutes": self.history_minutes,
                # the spans each trend steps through (SPAN, this page only)
                "trend_spans": list(self.trend_spans),
                "modbus_poll_seconds": self.modbus_interval,
                "trend": [dict(pen) for pen in self.trend_pens],
                "trend_axes": {side: list(span) for side, span in self.trend_axes.items()},
                "self_clearing_alarms": sorted(self.self_clearing),
                # the plant's own points a display marks: TAH-101's, and
                # ATM-001's PC's shutdown and restart temperatures (G50)
                "thresholds": dict(self.limits, over_temperature=physics["over_temperature"],
                                   atm_shutdown_temp=physics["atm_shutdown_temp"],
                                   atm_restart_temp=physics["atm_restart_temp"]),
                # how long a siren sounded by hand sounds (G42)
                "siren_test_seconds": timing.get("siren_test_seconds", 5),
                # the lab's time compression, each factor where its effect is
                # seen (G23), and the plant room, which is not modelled
                "lab_compression": lab_factors(self.cfg.get("physics") or {}),
                "plant_room_temp": physics["plant_room_temp"]}
        if self.sis_on:
            meta["sis"] = self._sis_meta()
        return meta

    def history_rows(self):
        with self._lock:
            return {"step": self.history_step, "fields": list(self.history_names()),
                    "rows": list(self.history)}

    def wait_snapshot(self, after_seq, timeout):
        """Block until a snapshot newer than after_seq exists, or timeout."""
        with self._cond:
            self._cond.wait_for(lambda: self.snapshot is not None and self.seq > after_seq, timeout)
            return self.snapshot

    # -- operator commands ---------------------------------------------------
    #
    # A command is confirmed by its readback, as a real HMI's is: "sent" on
    # PLC-01's acceptance of the write, "done" once a Modbus read made after
    # the write shows the effect, "not executed" with the devices' reason
    # when COMMAND_POLLS such reads have not (CB-101 trip-free, UPS-101
    # refusing its self-test), "no readback" when PLC-01 gives none.

    def _track_command(self, name, value, text):
        """A write PLC-01 accepted (lock held): sent, until its readback."""
        self.command_seq += 1
        entry = {"id": self.command_seq, "point": name, "value": value, "text": text, "state": "sent",
                 "reason": None, "sent": self.clock(), "polls": 0,
                 "before": {"ups_test_result": self.plc.get("ups_test_result")}}
        self.commands.append(entry)
        return entry

    def _readback(self, entry, values):
        """Whether one Modbus read shows a command's effect: the point reads
        the value written; for UPS-101's self-test (momentary), the coil
        reads TESTING or the test's result has changed since the command to
        anything but REFUSED (a test that ended between two reads)."""
        name, value, st = entry["point"], entry["value"], self.st
        got = values.get(name)
        if name == "ups_test" and value:
            result = values.get("ups_test_result")
            return got == st["ups_testing"] or (result is not None and result != st["test_refused"]
                                                 and result != entry["before"].get("ups_test_result"))
        if got is None:
            return False
        point = self.points[name]
        if point["type"] == "float":
            scale = (point.get("modbus") or {}).get("scale", 1)
            return abs(float(got) - float(value)) < 0.5 / scale
        return int(got) == int(value)

    def _close_refusal(self, values):
        """Why CB-101 did not close, as the station reads it: trip-free while
        SIS-01's shunt trip relay is energised (Q over S7, or the same relay's
        other contact, UPS-101.EPO, from PLC-01), with the function that
        tripped it."""
        tag, coil = self._tag("mains_breaker"), FINAL_ELEMENTS["breaker_trip"]
        energised = False
        if self.sis_on and self.sis_fresh(self.clock()) and coil in self.sis_values:
            energised = self.sis_values.get(coil) == 1
        elif "ups_epo" in values:
            energised = values.get("ups_epo") == self.st["epo_active"]
        if not energised:
            return "%s did not close" % tag
        function = next((f for f in self.sis_functions
                         if any(e.get("point") == coil for e in f.get("effects") or [])), None)
        tripped = function is not None and (values.get(function.get("tripped")) == 1
                                            or self.sis_values.get(function.get("tripped")) == 1)
        return "%s did not close - trip-free while %s is energised%s" % (
            tag, self._tag(coil), " (%s tripped)" % function["id"] if tripped else "")

    def _not_executed(self, entry, values):
        """Why a command's effect did not follow, in the devices' words."""
        name, value, st = entry["point"], entry["value"], self.st
        if name == "mains_breaker" and value == st["breaker_closed"]:
            return self._close_refusal(values)
        if name == "ups_test" and value:
            ups = self._ups() or self._tag(name)
            refusal = values.get("ups_test_refusal")
            if refusal is not None and refusal != st["refusal_none"]:
                return "%s refused the self-test - %s" % (ups, self.display("ups_test_refusal", refusal).lower())
            return "%s did not start the self-test" % ups
        return "%s did not change: it reads %s" % (self._tag(name), self.display(name, values.get(name)))

    def _check_commands(self, now, values):
        """Each sent command against a Modbus read that began at now (lock
        held): done when it shows the effect, not executed once COMMAND_POLLS
        reads made after the write have not (journalled, with the reason)."""
        for entry in self.commands:
            if entry["state"] != "sent" or now < entry["sent"]:
                continue
            entry["polls"] += 1
            if self._readback(entry, values):
                entry["state"] = "done"
            elif entry["polls"] >= COMMAND_POLLS:
                entry["state"], entry["reason"] = "not_executed", self._not_executed(entry, values)
                self.log("command", "NOT EXECUTED: %s" % entry["reason"], "medium", now)

    def _expire_commands(self, now):
        """A sent command with no readback within COMMAND_EXPIRE_SECONDS
        (lock held): PLC-01 gave none, so the station cannot say."""
        for entry in self.commands:
            if entry["state"] == "sent" and now - entry["sent"] > COMMAND_EXPIRE_SECONDS:
                entry["state"] = "no_readback"
                entry["reason"] = "no readback from %s" % self.links["plc"].label
                self.log("command", "NO READBACK: %s (%s)" % (entry["text"], entry["reason"]), "medium", now)

    def commands_view(self):
        """The latest commands for the page, newest last (lock held)."""
        return [{"id": e["id"], "point": e["point"], "state": e["state"], "text": e["text"], "reason": e["reason"]}
                for e in list(self.commands)[-COMMANDS_SHOWN:]]

    def command(self, name, raw_value, source_ip=None, source_port=None):
        """Write one point over Modbus. Returns (http_status, result dict) and
        logs an hmi_command event either way. A write PLC-01 accepts is
        "sent", with the id its readback is reported by in the snapshot's
        commands."""
        point = self.points.get(name) if isinstance(name, str) else None
        old = self.plc.get(name) if point else None
        outcome, exception, value, status = "rejected", None, None, 400
        tracked = None
        try:
            if point is None:
                raise ValueError("unknown point")
            if point["kind"] not in ("command", "setpoint") or not point.get("modbus"):
                raise ValueError("%s is read-only" % point["label"])
            value = self._coerce(point, raw_value)
            spec = point["modbus"]
            if spec["table"] == "coil":
                self.modbus.write_coil(spec["address"], bool(value))
            else:
                self.modbus.write_register(spec["address"], int(round(value * spec.get("scale", 1))))
            outcome, status = "success", 200
            message = "%s set to %s" % (point["label"], self.display(name, value))
            self.log("command", "CMD %s %s -> %s (operator %s from %s)" % (
                point.get("tag", name), point["label"], self.display(name, value),
                self.hmi.get("operator", ""), source_ip or "?"))
            with self._lock:
                tracked = self._track_command(name, value, "%s %s" % (point.get("tag", name), message))
            self._poll_now.set()
        except ValueError as exc:
            message = str(exc)
        except ModbusError as exc:
            outcome, exception, status, message = "exception", exc.code, 502, "PLC refused the write: %s" % exc
        except OSError as exc:
            outcome, status, message = "exception", 503, "%s communication failure: %s" % (self.links["plc"].label, exc)
        if self.emitter is not None:
            self.emitter.emit("protocol_request", protocol="http", operation="hmi_command",
                              point=name if point else None, point_label=point["label"] if point else None,
                              value=value if value is not None else self._submitted(raw_value),
                              old_value=old, new_value=value if outcome == "success" else None,
                              source_ip=source_ip, source_port=source_port,
                              destination_port=self.hmi.get("port", HMI_DEFAULT_PORT), outcome=outcome,
                              exception=exception, simulated=False, actor="external")
        return status, {"ok": outcome == "success", "point": name if point else None,
                        "value": value, "message": message,
                        "id": tracked["id"] if tracked else None, "state": tracked["state"] if tracked else None}

    # -- SIS-01's cabinet front ------------------------------------------------

    PANEL_CONTROLS = ("key", "cpu", "reset", "bypass")

    @staticmethod
    def _switch_on(raw):
        if isinstance(raw, bool):
            return raw
        if isinstance(raw, (int, float)) and raw in (0, 1):
            return bool(raw)
        if isinstance(raw, str) and raw.strip().upper() in ("1", "ON", "TRUE"):
            return True
        if isinstance(raw, str) and raw.strip().upper() in ("0", "OFF", "FALSE"):
            return False
        return None

    def _panel_request(self, body):
        """(request for the panel socket, point, value logged, the point's new
        value, what the journal says) for a cabinet action, or ValueError."""
        control = body.get("control") if isinstance(body, dict) else None
        if not isinstance(control, str) or control.strip().lower() not in self.PANEL_CONTROLS:
            raise ValueError("control must be key, cpu, reset or bypass")
        control = control.strip().lower()
        if control in ("key", "cpu"):
            states = self.sis_key_states if control == "key" else self.sis_switch_states
            point = SIS_KEY if control == "key" else SIS_SWITCH
            position = self._position(states, body.get("position"))
            if position is None or isinstance(body.get("position"), int):
                raise ValueError("position must be one of %s" % ", ".join(states))
            what = "key" if control == "key" else "CPU switch"
            return ({"control": control, "position": position}, point, position, states.index(position),
                    "%s -> %s" % (what, position))
        function = next((f for f in self.sis_functions if f.get("id") == body.get("sif")), None)
        if function is None:
            raise ValueError("sif must be one of %s" % ", ".join(f["id"] for f in self.sis_functions))
        if control == "reset":
            word = (self.points.get(function["reset"], {}).get("states") or ["", ""])[-1]
            return ({"control": "reset", "sif": function["id"]}, function["reset"], "on", 1,
                    "%s %s" % (function["id"], word))
        on = self._switch_on(body.get("on"))
        if on is None:
            raise ValueError("on must be 1 (BYPASS) or 0 (NORMAL)")
        word = "BYPASS" if on else (self.points.get(function["bypass"], {}).get("states") or [""])[0]
        return ({"control": "bypass", "sif": function["id"], "on": on}, function["bypass"],
                "on" if on else "off", 1 if on else 0, "%s %s" % (function["id"], word))

    def panel_action(self, body, source_ip=None, source_port=None):
        """A hand at SIS-01's cabinet, from the station's cabinet front: the
        key, the CPU's RUN/STOP switch, a RESET, BYPASS or NORMAL pushbutton.
        It goes to the cabinet through the panel socket, never over S7, and
        is logged as hmi_panel with the browser's address, stamped when the
        request arrived so that it comes before the plant's changes it causes.
        No login, by design (attack path E29). Returns (http_status, result)."""
        received = event_timestamp()
        point = value = old = new = None
        outcome, exception, status = "rejected", None, 400
        result = {"ok": False, "result": "rejected", "reason": None}
        try:
            if not self.sis_on:
                raise ValueError("there is no SIS-01 here")
            request, point, value, target, text = self._panel_request(body)
            with self._lock:
                if point in (SIS_KEY, SIS_SWITCH):
                    states = self.sis_key_states if point == SIS_KEY else self.sis_switch_states
                    held = self.cabinet["key" if point == SIS_KEY else "cpu_switch"]
                    old = states.index(held) if held in states else None
                else:
                    old = self.sis_values.get(point)
            request.update(source_ip=source_ip, source_port=source_port)
            reply = self.panel(request)
            if not isinstance(reply, dict):
                raise OSError("the cabinet panel gave no answer")
            reason = reply.get("reason") if isinstance(reply.get("reason"), str) else None
            result = {"ok": bool(reply.get("ok")) and reply.get("result") == "done",
                      "result": reply.get("result"), "reason": reason}
            if result["ok"]:
                outcome, status, new = "success", 200, target
                self.log("command", "PANEL %s %s (operator %s from %s)" % (
                    self.devices["sis"]["id"], text, self.hmi.get("operator", ""), source_ip or "?"))
                self._sis_now.set()
            elif reply.get("result") == "refused":
                outcome, status, value = "refused", 200, reason
                self.log("command", "PANEL %s %s refused: %s (operator %s from %s)" % (
                    self.devices["sis"]["id"], text, reason or "", self.hmi.get("operator", ""), source_ip or "?"))
            else:
                result["reason"] = reason or "bad request"
        except ValueError as exc:
            result["reason"] = str(exc)
            if value is None and isinstance(body, dict):
                value = self._submitted(body.get("position", body.get("on", body.get("control"))))
        except OSError as exc:
            outcome, status = "exception", 503
            result = {"ok": False, "result": None, "reason": "%s cabinet panel not answering: %s" % (
                self.devices.get("sis", {}).get("id", ""), exc)}
        self._emit("protocol_request", timestamp=received, protocol="http", operation="hmi_panel",
                   point=point, point_label=self.points[point]["label"] if point in self.points else None,
                   value=value, old_value=old, new_value=new, source_ip=source_ip, source_port=source_port,
                   destination_port=self.hmi.get("port", HMI_DEFAULT_PORT), outcome=outcome,
                   exception=exception, simulated=False, actor="external")
        return status, result

    @staticmethod
    def _submitted(raw):
        """A rejected value as it was submitted, safe to log as JSON."""
        if raw is None or isinstance(raw, bool):
            return raw
        if isinstance(raw, int):
            return raw if abs(raw) < 10 ** 15 else str(raw)[:64]
        if isinstance(raw, float):
            return raw if math.isfinite(raw) else str(raw)
        return submitted_text(raw)

    @staticmethod
    def _coerce(point, raw):
        if point["type"] == "bool":
            if isinstance(raw, bool):
                return 1 if raw else 0
            if isinstance(raw, (int, float)) and raw in (0, 1):
                return int(raw)
            if isinstance(raw, str) and raw.strip().upper() in ("1", "ON", "TRUE"):
                return 1
            if isinstance(raw, str) and raw.strip().upper() in ("0", "OFF", "FALSE"):
                return 0
            raise ValueError("%s needs ON or OFF" % point["label"])
        try:
            number = float(raw)
        except (TypeError, ValueError, OverflowError):
            raise ValueError("%s needs a number" % point["label"])
        if isinstance(raw, bool) or not math.isfinite(number):
            raise ValueError("%s needs a number" % point["label"])
        low, high = point.get("minimum"), point.get("maximum")
        if (low is not None and number < low) or (high is not None and number > high):
            raise ValueError("%s must be between %s and %s" % (point["label"], low, high))
        # rounded half up to what the register carries, as the plant rounds a
        # value written over BACnet or MQTT: 22.25 is 22.3 everywhere
        scale = (point.get("modbus") or {}).get("scale", 1) if point["type"] == "float" else 1
        rounded = math.floor(number * scale + 0.5 + 1e-9) / scale
        return int(rounded) if point["type"] == "int" else rounded

    # -- threads -------------------------------------------------------------

    def _loop(self, stop, interval, fn, wake=None):
        while not stop.is_set():
            try:
                fn()
            except Exception:
                LOG.exception("%s failed", fn.__name__)
            if wake is not None:
                wake.wait(interval)
                wake.clear()
            else:
                stop.wait(interval)

    def announce_start(self):
        """Log the station's own start. Its alarm list starts empty, so an
        alarm still active is raised again, and one that returned to normal
        while the station was down is never cleared."""
        own = self.devices["station"].get("service")
        if own:
            self._emit_service("service_state", own, None, "RUNNING", None, os.getpid())

    def start(self, stop):
        self.announce_start()
        threads = [
            threading.Thread(target=self._loop, args=(stop, self.modbus_interval, self.poll_modbus, self._poll_now),
                             name="hmi-plc", daemon=True),
            threading.Thread(target=self._loop, args=(stop, self.bacnet_interval, self.poll_bacnet),
                             name="hmi-bms", daemon=True),
            threading.Thread(target=self.run_mqtt, args=(stop,), name="hmi-bus", daemon=True),
            threading.Thread(target=self._loop, args=(stop, self.services_interval, self.poll_services),
                             name="hmi-services", daemon=True),
            threading.Thread(target=self._loop, args=(stop, 1.0, self.evaluate), name="hmi-evaluate", daemon=True),
        ]
        if self.sis_on:
            threads.append(threading.Thread(target=self._loop, args=(stop, self.sis_interval, self.poll_sis,
                                                                     self._sis_now), name="hmi-sis", daemon=True))
        for thread in threads:
            thread.start()
        return threads
