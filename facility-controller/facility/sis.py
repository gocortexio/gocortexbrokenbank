# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
SIS-01, the site's safety instrumented system (config/facility.yaml, sis).

A fictional Mars Industrial Controls MIC-SIS-2000 safety controller in the
plant room, engineered over S7comm. Its state is plant state: the plant owns
one SafetyController, and every method here is called with the plant's lock
held, so the S7 server, the station's cabinet front and the other protocols
all see one controller.

  channels     a channel's value is its force value while its force bit in
               DB100 is set, otherwise its field signal (the transmitter, or
               the proof test's injection while there is one). Outside its
               transmitter's range, or not a number, it is BAD and votes.
               Otherwise it votes at or above its trip point (IEEE 754
               comparisons: nothing is at or above NaN).
  functions    a function's demand is its voting channels reaching its votes
               setting; a demand that has stood for its delay (an on-delay
               timer, in seconds: one scan a second) trips it, unless it is
               bypassed. A trip latches until a reset, which is refused
               while the cause remains (unless the function is bypassed).
               SIF-1 de-energises to trip, so a CPU in STOP trips it in
               effect; SIF-2 energises to trip, so a CPU in STOP cannot act
               on it. A trip's event names what tripped it: a channel, the
               restart, or no channel at all, with the forced and BAD
               channels and the function's settings that were not at their
               approved values.
  pre-alarms   alerts short of a trip (SIF-2's smoke alert AAH-401): a flag
               set every RUN scan while a channel's value is at or above its
               limit, a DB100 setting outside the signature. Alarm only: no
               vote, no delay, no latch, no diagnostic entry.
  suppression  SIF-2's trip starts SUP-401's pre-discharge: the countdown
               from SUP-401.DLY, then the release solenoid for
               logic.release_pulse_seconds, once until a technician recharges
               the cylinder. The release panel's status relays to PLC-01 and
               BMS-01 are energised while it is in pre-discharge and once it
               has discharged.
  independence SIS-01 reads the plant only through its own transmitters
               (the battery's temperature, the plant room's heat and smoke):
               no PLC-01, BMS-01 or bus state reaches its logic.
  modes        RUN scans once a plant tick; STOP holds DB1 and de-energises
               every output; a warm or cold restart passes through STARTUP
               for logic.startup_seconds with the outputs de-energised.
  door lamps   every lamp on the cabinet door is lit by an output, so all of
               them are dark in STOP and STARTUP: each function's TRIPPED and
               RESET lamps by contacts of its trip relay, its BYPASS and
               NORMAL lamps by outputs of their own (bypass_lamp, lit while
               it is bypassed; normal_lamp, lit while it is not).
  the key      RUN refuses every S7 write and control; REMOTE takes writes to
               DB2 and DB100 only; PROGRAM takes everything. Turned only at
               the cabinet, as is the CPU's own RUN/STOP switch, which works
               in any key position.

Every change SIS-01 derives has actor sis and the source address and simulated
flag of its cause: for a function, the latest outside change among what could
have brought its demand about (the process inputs, its settings, its bypass,
the bypass limit, its forces and injections), as the plant's own derived
changes do.
"""

import calendar
import math
import struct
import time
import zlib
from collections import deque

# The parameter block: the one block a client may download, and the one the
# signature covers. The commands block.
PARAMETER_DB = 100
COMMAND_DB = 2
# S7 memory areas a point may live in, and the types a point may have, with
# their size in bytes (BOOL is one bit) and their encoding (big-endian).
S7_AREAS = ("DB", "I", "Q", "M")
S7_SIZES = {"BOOL": 0, "BYTE": 1, "INT": 2, "WORD": 2, "DINT": 4, "DWORD": 4, "REAL": 4}
S7_FORMATS = {"BYTE": ">B", "INT": ">h", "WORD": ">H", "DINT": ">i", "DWORD": ">I", "REAL": ">f"}
# The Python type of a point for each S7 type.
S7_POINT_TYPES = {"BOOL": "bool", "BYTE": "int", "INT": "int", "WORD": "int", "DINT": "int",
                  "DWORD": "int", "REAL": "float"}
# The analog input word a raw field signal is read as.
RAW_TYPE = "INT"

MODE_STOP, MODE_STARTUP, MODE_RUN = "STOP", "STARTUP", "RUN"
MODES = (MODE_STOP, MODE_STARTUP, MODE_RUN)
KEY_RUN, KEY_PROGRAM, KEY_REMOTE = "RUN", "PROGRAM", "REMOTE"
KEYS = (KEY_RUN, KEY_PROGRAM, KEY_REMOTE)
SWITCH_STOP, SWITCH_RUN = "STOP", "RUN"
SUP_ARMED, SUP_PRE, SUP_DISCHARGED = "ARMED", "PRE-DISCHARGE", "DISCHARGED"
CMD_NONE, CMD_DONE = "NONE", "DONE"
# A refusal's reason (as Plant.sis_panel gives it) and SIS-01.CMDR's state.
REFUSALS = {
    "cause present": "REFUSED: CAUSE PRESENT",
    "not tripped": "REFUSED: NOT TRIPPED",
    "key in RUN": "REFUSED: KEY IN RUN",
    "cpu not in RUN": "REFUSED: CPU NOT IN RUN",
}
FIRST_OUT_NONE, FIRST_OUT_RESTART = "NONE", "RESTART"

# The points SIS-01 has by name, besides those its functions name.
SIS_POINTS = {
    "healthy": "sis_healthy", "bypassed": "sis_bypassed", "force_active": "sis_force_active",
    "key": "sis_key", "suppression": "suppression", "countdown": "suppression_countdown",
    "pressure": "suppression_pressure", "heartbeat": "sis_heartbeat", "signature": "sis_signature",
    "mode": "sis_mode", "cpu_switch": "sis_cpu_switch", "command_result": "sis_command_result",
    "bypass_limit": "sis_bypass_limit",
}
# The outputs to the final elements the plant moves, by what each does.
FINAL_ELEMENTS = {
    "charger_permit": "sif1_charger_relay",     # XY-301A: UPS-101's charger permitted
    "isolator_coil": "sif1_isolator_relay",     # XY-301B: BI-101 held closed
    "breaker_trip": "sif2_cb_trip",             # XY-401A: CB-101's shunt trip coil
    "release": "sif2_release",                  # XY-401B: SUP-401's release solenoid
    "sounder": "sif2_sounder",                  # XA-401
}
# The plant points SIS-01 acts on or reads, which a config with a sis section
# must have.
PLANT_POINTS = ("battery_isolator", "ups_charger", "ups_battery_fault", "ups_battery_temp",
                "ups_charge_mode", "mains_breaker", "enclosure_temp")
# What the plant knows how to produce a field signal for: the battery's three
# transmitters (with sis.sensors.tt301_offsets, in this order), the plant
# room's heat detector and its smoke detector.
BATTERY_SENSORS = ("sis_tt301a", "sis_tt301b", "sis_tt301c")
HEAT_SENSOR, SMOKE_SENSOR = "sis_tt401", "sis_at401"
FIELD_SENSORS = BATTERY_SENSORS + (HEAT_SENSOR, SMOKE_SENSOR)
# What can raise the battery's temperature: the inputs a battery function's
# demand is attributed to, with its own settings.
PROCESS_INPUTS = ("temp_setpoint", "fan_override", "ups_charge_mode")
# What the LEDs SIS-01 drives show, by their role in sis.leds (which names them
# and gives their SZL ids): the group fault, the bus interface's fault, a
# force, RUN and STOP. The supply LED has no SZL id: the station lights it
# while SIS-01 answers.
LED_ROLES = ("fault", "bus", "force", "run", "stop")
LED_SUPPLY = "supply"
LED_COLOURS = ("red", "green", "yellow", "amber")
# The diagnostic events SIS-01 records. A function's own events are these plus
# 0x10 for each function after the first.
DIAG = {
    "startup": 0x4301, "run": 0x4302, "stop_switch": 0x4303, "stop_s7": 0x4304,
    "trip": 0xA301, "reset": 0xA201, "reset_refused": 0xA202, "bypass_set": 0xA303,
    "bypass_removed": 0xA203, "bypass_expired": 0xA204, "demand_bypassed": 0xA305,
    "inhibited": 0xA306,
    "predischarge": 0xA321, "released": 0xA322, "predischarge_stopped": 0xA221,
    "deviation": 0xA331, "deviation_cleared": 0xA231, "bad": 0xA332, "bad_cleared": 0xA232,
    "force_set": 0xA333, "force_removed": 0xA233,
    "key": 0xA241, "setting": 0xA242, "download": 0xA243, "download_refused": 0xA244,
    "proof_passed": 0xA251, "proof_failed": 0xA252, "proof_aborted": 0xA253, "proof_not_made": 0xA254,
}
FUNCTION_EVENTS = ("trip", "reset", "reset_refused", "bypass_set", "bypass_removed",
                   "bypass_expired", "demand_bypassed", "inhibited")
MAX_FUNCTIONS = 2
# Lengths of the identity strings SZL 0x0011 and 0x001C report.
IDENTITY_LENGTHS = {
    "order_number": 20, "system_name": 24, "module_name": 24, "serial_number": 24,
    "copyright": 26, "plant_id": 32, "module_type": 32, "location": 32, "memory_card_serial": 32,
}
SIEMENS_MANUFACTURER_ID = 0x002A
PROGRAM_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"
S7_EPOCH = calendar.timegm((1984, 1, 1, 0, 0, 0, 0, 0, 0))


def function_event(name, index):
    """The diagnostic id of a function's event: SIF-1's, plus 0x10 for each
    function after it."""
    return DIAG[name] + 0x10 * index


def float32(value):
    """A REAL as an S7 CPU holds it: IEEE 754 single precision. NaN and the
    infinities are kept."""
    return struct.unpack(">f", struct.pack(">f", float(value)))[0]


def _wrap(value, fmt):
    """An integer stored in an S7 word or double word of format fmt."""
    bits = struct.calcsize(fmt) * 8
    value = int(value) & ((1 << bits) - 1)
    if fmt in (">h", ">i") and value >= 1 << (bits - 1):
        value -= 1 << bits
    return value


def s7_value(point, value):
    """value as SIS-01 holds the point: a BOOL 0 or 1, a REAL in single
    precision (any value, NaN included), an integer wrapped into its word."""
    s7 = point.get("s7")
    kind = s7.get("type") if s7 else None
    if point.get("type") == "bool" or kind == "BOOL":
        return 1 if value else 0
    if kind == "REAL" or (kind is None and point.get("type") == "float"):
        return float32(value)
    if kind in S7_FORMATS:
        return _wrap(value, S7_FORMATS[kind])
    return int(value)


def same(a, b):
    """Equal as stored: two NaNs are the same value."""
    if isinstance(a, float) and isinstance(b, float) and math.isnan(a) and math.isnan(b):
        return True
    return a == b


def encode(points, values, db, length):
    """The bytes of data block db (its first length bytes) holding values
    (point name -> value; a point left out reads its default)."""
    data = bytearray(length)
    for point in points:
        s7 = point.get("s7")
        if not s7 or s7.get("area") != "DB" or s7.get("db") != db:
            continue
        value = values.get(point["name"], point.get("default", 0))
        offset = s7["offset"]
        if s7["type"] == "BOOL":
            if offset < length and value:
                data[offset] |= 1 << s7.get("bit", 0)
            continue
        fmt = S7_FORMATS[s7["type"]]
        if offset + struct.calcsize(fmt) > length:
            continue
        if fmt == ">f":
            packed = struct.pack(fmt, float(value))
        else:
            packed = struct.pack(fmt, _wrap(value, fmt))
        data[offset:offset + len(packed)] = packed
    return bytes(data)


def parameter_signature(values, points, length):
    """The CRC-32 of DB100's first length bytes for values (point name ->
    value), encoded as SIS-01 holds them: REAL ">f", INT ">h", WORD ">H",
    DWORD ">I", BOOL bits in their byte, other bytes 0."""
    return zlib.crc32(encode(points, values, PARAMETER_DB, length)) & 0xFFFFFFFF


def program_time(text):
    """sis.program_date as a wall-clock time (UTC)."""
    return calendar.timegm(time.strptime(text, PROGRAM_DATE_FORMAT))


def median(values):
    """The median, with a value that is not a number sorted above every
    other."""
    ordered = sorted(values, key=lambda x: (math.isnan(x), x))
    n = len(ordered)
    if n % 2:
        return ordered[n // 2]
    return (ordered[n // 2 - 1] + ordered[n // 2]) / 2.0


# -- config checks ---------------------------------------------------------

def _number(value):
    return (not isinstance(value, bool) and isinstance(value, (int, float))
            and math.isfinite(value))


def _whole(value, low=None, high=None):
    return (isinstance(value, int) and not isinstance(value, bool)
            and (low is None or value >= low) and (high is None or value <= high))


def _text(value, length=None, empty=False):
    return (isinstance(value, str) and (empty or value != "")
            and all(32 <= ord(c) < 127 for c in value)
            and (length is None or len(value) <= length))


def check_points(points, sis):
    """Raise ValueError for a point's s7 block that SIS-01 could not hold:
    an area, type, bit or offset it does not have, an INT, WORD, DWORD, DINT
    or REAL at an odd offset, two points in the same bytes, a point outside
    its block or area, a point a client may change outside DB2 and DB100 or
    with a block of another protocol, a point in DB100 a client may not
    change, an I or Q point that is not a BOOL state, a raw signal on
    anything but a sensor or as anything but an INT word in I. Without a sis
    section no point may have an s7 block."""
    blocks = {}
    areas = {}
    if sis is not None:
        blocks = {b["number"]: b for b in sis.get("blocks", []) if isinstance(b, dict) and b.get("type") == "DB"}
        areas = sis.get("areas") or {}
    used = {}

    def claim(name, area, db, offset, size, bit):
        key = (area, db)
        if bit is not None:
            spots = [(offset, bit)]
        else:
            spots = [(offset + i, b) for i in range(size) for b in range(8)]
        for spot in spots:
            other = used.setdefault(key, {}).get(spot)
            if other is not None and other != name:
                raise ValueError("%s: its s7 address overlaps %s's" % (name, other))
            used[key][spot] = name

    def place(name, s7, raw=False):
        if not isinstance(s7, dict):
            raise ValueError("%s: s7 must be a mapping" % name)
        area, kind = s7.get("area"), s7.get("type")
        if area not in S7_AREAS:
            raise ValueError("%s: s7.area must be one of %s" % (name, S7_AREAS))
        if kind not in S7_SIZES:
            raise ValueError("%s: s7.type must be one of %s" % (name, sorted(S7_SIZES)))
        offset = s7.get("offset")
        if not _whole(offset, 0):
            raise ValueError("%s: s7.offset must be a whole number of 0 or more" % name)
        bit = s7.get("bit")
        if kind == "BOOL":
            if not _whole(bit, 0, 7):
                raise ValueError("%s: a BOOL needs s7.bit 0 to 7" % name)
        elif bit is not None:
            raise ValueError("%s: only a BOOL has s7.bit" % name)
        size = max(1, S7_SIZES[kind])
        if S7_SIZES[kind] >= 2 and offset % 2:
            raise ValueError("%s: an S7 %s lives at an even offset, not %d" % (name, kind, offset))
        db = None
        if area == "DB":
            db = s7.get("db")
            if db not in blocks:
                raise ValueError("%s: s7.db %r is not a data block in sis.blocks" % (name, db))
            limit = blocks[db].get("length", 0)
        else:
            if "db" in s7:
                raise ValueError("%s: only a DB point has s7.db" % name)
            limit = areas.get(area, 0)
        if not _whole(limit, 1) or offset + size > limit:
            raise ValueError("%s: s7 %s offset %d is outside the %s's %r bytes"
                             % (name, kind, offset, "block" if area == "DB" else "area", limit))
        claim(name + (" (raw)" if raw else ""), area, db, offset, size, bit if kind == "BOOL" else None)
        return area, db, kind

    for point in points:
        s7 = point.get("s7")
        if s7 is None:
            continue
        name = point.get("name")
        if sis is None:
            raise ValueError("%s: an s7 block needs a sis section (SIS-01)" % name)
        area, db, kind = place(name, s7)
        if S7_POINT_TYPES[kind] != point.get("type"):
            raise ValueError("%s: an S7 %s is a %s point, not %r"
                             % (name, kind, S7_POINT_TYPES[kind], point.get("type")))
        writable = point.get("kind") in ("command", "setpoint")
        if writable:
            if area != "DB" or db not in (COMMAND_DB, PARAMETER_DB):
                raise ValueError("%s: a point a client may change lives in DB%d or DB%d"
                                 % (name, COMMAND_DB, PARAMETER_DB))
            for proto in ("modbus", "bacnet", "mqtt"):
                if point.get(proto):
                    raise ValueError("%s: only SIS-01 changes it, so it has no %s block" % (name, proto))
        elif area == "DB" and db == PARAMETER_DB:
            raise ValueError("%s: DB%d holds only points a client may change" % (name, PARAMETER_DB))
        if area in ("I", "Q") and (kind != "BOOL" or point.get("kind") != "state"):
            raise ValueError("%s: an I or Q point is a BOOL state" % name)
        raw = s7.get("raw")
        if raw is not None:
            if point.get("kind") != "sensor":
                raise ValueError("%s: only a sensor has a raw field signal" % name)
            if not isinstance(raw, dict) or raw.get("area") != "I" or raw.get("type") != RAW_TYPE:
                raise ValueError("%s: s7.raw is an INT word in the I area" % name)
            place(name, raw, raw=True)


def _point(points, name, where, kind=None, ptype=None, area=None, db=None, states=None):
    point = points.get(name)
    if point is None:
        raise ValueError("%s: no point named %r" % (where, name))
    if kind is not None and point.get("kind") not in ((kind,) if isinstance(kind, str) else kind):
        raise ValueError("%s: %s must be a %s point" % (where, name, kind))
    if ptype is not None and point.get("type") != ptype:
        raise ValueError("%s: %s must be a %s point" % (where, name, ptype))
    s7 = point.get("s7") or {}
    if area is not None and s7.get("area") not in ((area,) if isinstance(area, str) else area):
        raise ValueError("%s: %s must be in SIS-01's %s area" % (where, name, area))
    if db is not None and s7.get("db") != db:
        raise ValueError("%s: %s must be in DB%d" % (where, name, db))
    if states is not None:
        have = point.get("states") or []
        missing = [s for s in states if s not in have]
        if missing:
            raise ValueError("%s: %s needs the states %s" % (where, name, missing))
    return point


def check_sis(sis, points, logic_timing=None):
    """Raise ValueError for a sis section the controller cannot run: its
    identity, settings, logic constants, LEDs, functions, blocks, areas,
    diagnostic events and proof test. points is the point list."""
    if not isinstance(sis, dict):
        raise ValueError("sis must be a mapping")
    for key in ("device", "vendor", "product"):
        if not _text(sis.get(key)):
            raise ValueError("sis.%s must be a non-empty string" % key)
    for key, length in IDENTITY_LENGTHS.items():
        if not _text(sis.get(key), length):
            raise ValueError("sis.%s must be printable ASCII of at most %d characters" % (key, length))
    if not _whole(sis.get("hardware_version"), 0, 0xFFFF):
        raise ValueError("sis.hardware_version must be a whole number from 0 to 65535")
    firmware = sis.get("firmware")
    if not (isinstance(firmware, list) and len(firmware) == 3 and all(_whole(x, 0, 255) for x in firmware)):
        raise ValueError("sis.firmware must be three whole numbers from 0 to 255")
    manufacturer = sis.get("manufacturer_id")
    if not _whole(manufacturer, 1, 0xFFFF) or manufacturer == SIEMENS_MANUFACTURER_ID:
        raise ValueError("sis.manufacturer_id must be a fictional id from 1 to 0xFFFF, not Siemens' 0x002A")
    for key in ("block_author", "block_family"):
        if not _text(sis.get(key), 8):
            raise ValueError("sis.%s must be printable ASCII of at most 8 characters" % key)
    try:
        if program_time(sis.get("program_date")) < S7_EPOCH:
            raise ValueError("before 1984")
    except (TypeError, ValueError):
        raise ValueError("sis.program_date must be %s, from 1984-01-01, got %r"
                         % (PROGRAM_DATE_FORMAT, sis.get("program_date")))
    socket_path = sis.get("panel_socket")
    if not (isinstance(socket_path, str) and socket_path.startswith("/")):
        raise ValueError("sis.panel_socket must be an absolute path")
    by_name = {p.get("name"): p for p in points if isinstance(p, dict)}
    # the blocks and areas
    blocks = sis.get("blocks")
    if not isinstance(blocks, list) or not blocks:
        raise ValueError("sis.blocks must be a list of blocks")
    seen = set()
    for block in blocks:
        if (not isinstance(block, dict) or block.get("type") not in ("DB", "OB")
                or not _whole(block.get("number"), 1, 0xFFFF) or not _text(block.get("name"), 8)
                or not _whole(block.get("length"), 1, 0xFFFF)
                or not isinstance(block.get("download", False), bool)):
            raise ValueError("sis.blocks: each block needs type DB or OB, a number, a name of at most "
                             "8 characters and a length, got %r" % (block,))
        key = (block["type"], block["number"])
        if key in seen:
            raise ValueError("sis.blocks: %s%d twice" % key)
        seen.add(key)
    downloadable = [b for b in blocks if b.get("download")]
    if [(b["type"], b["number"]) for b in downloadable] != [("DB", PARAMETER_DB)]:
        raise ValueError("sis.blocks: DB%d, and only it, is downloadable" % PARAMETER_DB)
    for number in (1, COMMAND_DB, PARAMETER_DB):
        if ("DB", number) not in seen:
            raise ValueError("sis.blocks: DB%d is missing" % number)
    areas = sis.get("areas")
    if not isinstance(areas, dict):
        raise ValueError("sis.areas must be a mapping")
    for key in ("I", "Q", "M", "T", "C"):
        if not _whole(areas.get(key), 1 if key in ("I", "Q", "M") else 0, 0xFFFF):
            raise ValueError("sis.areas.%s must be a whole number" % key)
    # the logic constants
    logic = sis.get("logic")
    if not isinstance(logic, dict):
        raise ValueError("sis.logic must be a mapping")
    for key in ("startup_seconds", "sif1_reset_band"):
        if not _number(logic.get(key)) or logic[key] < 0:
            raise ValueError("sis.logic.%s must be a number of 0 or more" % key)
    for key in ("deviation_delay_seconds", "release_pulse_seconds"):
        if not _number(logic.get(key)) or logic[key] <= 0:
            raise ValueError("sis.logic.%s must be a number greater than 0" % key)
    if not _whole(logic.get("diagnostic_entries"), 1, 500):
        raise ValueError("sis.logic.diagnostic_entries must be a whole number from 1 to 500")
    hysteresis = logic.get("channel_hysteresis", {})
    channels = {name for fn in (sis.get("functions") or []) if isinstance(fn, dict)
                for name in (fn.get("channels") or [])}
    if not isinstance(hysteresis, dict) or any(
            name not in channels or not _number(band) or band < 0 for name, band in hysteresis.items()):
        raise ValueError("sis.logic.channel_hysteresis must map trip channels of sis.functions to "
                         "numbers of 0 or more")
    db100 = next(b for b in blocks if (b["type"], b["number"]) == ("DB", PARAMETER_DB))
    if not _whole(logic.get("signature_length"), 1, db100["length"]):
        raise ValueError("sis.logic.signature_length must be a whole number from 1 to DB%d's length"
                         % PARAMETER_DB)
    sensors = sis.get("sensors")
    if not isinstance(sensors, dict):
        raise ValueError("sis.sensors must be a mapping")
    offsets = sensors.get("tt301_offsets")
    if not (isinstance(offsets, list) and len(offsets) == len(BATTERY_SENSORS) and all(_number(x) for x in offsets)):
        raise ValueError("sis.sensors.tt301_offsets must be %d numbers" % len(BATTERY_SENSORS))
    for key in ("tt301_noise", "heat_noise", "smoke_noise"):
        if not _number(sensors.get(key)) or sensors[key] < 0:
            raise ValueError("sis.sensors.%s must be a number of 0 or more" % key)
    # the LEDs
    leds = sis.get("leds")
    if not isinstance(leds, list):
        raise ValueError("sis.leds must be a list")
    names, ids, roles = set(), set(), set()
    for led in leds:
        if (not isinstance(led, dict) or not _text(led.get("name"), 8) or led["name"] in names
                or led.get("colour") not in LED_COLOURS
                or led.get("role") not in LED_ROLES + (LED_SUPPLY,) or led["role"] in roles
                or not (led.get("id") is None or _whole(led.get("id"), 1, 255))
                or (led.get("id") is not None and led["id"] in ids)):
            raise ValueError("sis.leds: each LED needs a unique name, a colour (%s), a unique role (%s) and a "
                             "unique SZL id from 1 to 255 or null, got %r"
                             % (", ".join(LED_COLOURS), ", ".join(LED_ROLES + (LED_SUPPLY,)), led))
        names.add(led["name"])
        roles.add(led["role"])
        if (led.get("id") is None) != (led["role"] == LED_SUPPLY):
            raise ValueError("sis.leds: the %s LED %s an SZL id" % (
                led["role"], "has no" if led["role"] == LED_SUPPLY else "needs"))
        if led.get("id") is not None:
            ids.add(led["id"])
    missing = [role for role in LED_ROLES if role not in roles]
    if missing:
        raise ValueError("sis.leds: SIS-01 drives a %s LED" % " and a ".join(missing))
    # the diagnostic events
    events = sis.get("diagnostic_events")
    if not isinstance(events, dict):
        raise ValueError("sis.diagnostic_events must be a mapping")
    for event_id, text in events.items():
        if not _whole(event_id, 0, 0xFFFF) or event_id >> 8 not in (0x43, 0xA2, 0xA3) or not _text(text, 128):
            raise ValueError("sis.diagnostic_events: %r must be an id 0x43xx, 0xA2xx or 0xA3xx with its text"
                             % (event_id,))
    functions = sis.get("functions")
    if not isinstance(functions, list) or not 1 <= len(functions) <= MAX_FUNCTIONS:
        raise ValueError("sis.functions must be a list of 1 to %d functions" % MAX_FUNCTIONS)
    needed = [DIAG[k] for k in DIAG if k not in FUNCTION_EVENTS]
    needed += [function_event(k, i) for i in range(len(functions)) for k in FUNCTION_EVENTS]
    missing = sorted(set(needed) - set(events))
    if missing:
        raise ValueError("sis.diagnostic_events: no text for %s" % ", ".join("0x%04X" % m for m in missing))
    # the points SIS-01 has by name
    for role, name in SIS_POINTS.items():
        _point(by_name, name, "sis")
    _point(by_name, SIS_POINTS["key"], "sis", "state", "int", "DB", 1, KEYS)
    _point(by_name, SIS_POINTS["mode"], "sis", "state", "int", states=MODES)
    if by_name[SIS_POINTS["mode"]].get("s7") or by_name[SIS_POINTS["cpu_switch"]].get("s7"):
        raise ValueError("sis: %s and %s are in no block" % (SIS_POINTS["mode"], SIS_POINTS["cpu_switch"]))
    _point(by_name, SIS_POINTS["cpu_switch"], "sis", "state", "bool", states=(SWITCH_STOP, SWITCH_RUN))
    if by_name[SIS_POINTS["cpu_switch"]]["states"] != [SWITCH_STOP, SWITCH_RUN]:
        raise ValueError("sis: %s's states are STOP, RUN" % SIS_POINTS["cpu_switch"])
    _point(by_name, SIS_POINTS["command_result"], "sis", "state", "int", "DB", COMMAND_DB,
           (CMD_NONE, CMD_DONE) + tuple(REFUSALS.values()))
    _point(by_name, SIS_POINTS["suppression"], "sis", "state", "int", "DB", 1,
           (SUP_ARMED, SUP_PRE, SUP_DISCHARGED))
    _point(by_name, SIS_POINTS["countdown"], "sis", "sensor", "int", "DB", 1)
    _point(by_name, SIS_POINTS["pressure"], "sis", "state", "bool", "I")
    _point(by_name, SIS_POINTS["heartbeat"], "sis", "sensor", "int", "DB", 1)
    _point(by_name, SIS_POINTS["signature"], "sis", "state", "int", "DB", 1)
    _point(by_name, SIS_POINTS["healthy"], "sis", "state", "bool", "Q")
    _point(by_name, SIS_POINTS["bypassed"], "sis", "state", "bool", "Q")
    _point(by_name, SIS_POINTS["force_active"], "sis", "state", "bool", "DB", 1)
    _point(by_name, SIS_POINTS["bypass_limit"], "sis", "setpoint", "int", "DB", PARAMETER_DB)
    for name in FINAL_ELEMENTS.values():
        _point(by_name, name, "sis", "state", "bool", "Q")
    for name in PLANT_POINTS:
        _point(by_name, name, "sis needs the plant point")
    # the functions
    ids_seen, used = set(), set()
    lamps, relays = set(), {SIS_POINTS["healthy"], SIS_POINTS["bypassed"]}
    alerts, roles = [], set(SIS_POINTS.values())
    for index, fn in enumerate(functions):
        where = "sis.functions[%d]" % index
        if not isinstance(fn, dict) or not _text(fn.get("id"), 16) or fn["id"] in ids_seen:
            raise ValueError("%s needs a unique id" % where)
        ids_seen.add(fn["id"])
        where = "sis.functions %s" % fn["id"]
        if not _text(fn.get("name"), 64):
            raise ValueError("%s needs a name" % where)
        sensors_ = fn.get("sensors")
        if not isinstance(sensors_, list) or not sensors_:
            raise ValueError("%s: sensors must be a list of points" % where)
        n = len(sensors_)
        for key in ("channels", "trip_points", "forces", "force_values"):
            if not isinstance(fn.get(key), list) or len(fn[key]) != n:
                raise ValueError("%s: %s must list one point for each sensor" % (where, key))
        for name in sensors_:
            if name not in FIELD_SENSORS:
                raise ValueError("%s: the plant gives no field signal for %r" % (where, name))
            point = _point(by_name, name, where, "sensor", "float", "DB", 1)
            if not (point.get("s7") or {}).get("raw") or not point.get("display"):
                raise ValueError("%s: %s needs a raw field signal and a display range" % (where, name))
        for name in fn["channels"]:
            _point(by_name, name, where, "state", "bool", "DB", 1)
        for name in fn["trip_points"] + fn["force_values"]:
            _point(by_name, name, where, "setpoint", "float", "DB", PARAMETER_DB)
        for name in fn["forces"]:
            _point(by_name, name, where, "command", "bool", "DB", PARAMETER_DB)
        deviation = fn.get("deviation")
        if deviation is not None:
            if not isinstance(deviation, list) or len(deviation) != n or n < 3:
                raise ValueError("%s: deviation lists one point for each of three or more sensors" % where)
            for name in deviation:
                _point(by_name, name, where, "state", "bool", "DB", 1)
            _point(by_name, fn.get("deviation_limit"), where, "setpoint", "float", "DB", PARAMETER_DB)
        for key in ("votes", "delay"):
            _point(by_name, fn.get(key), where, "setpoint", "int", "DB", PARAMETER_DB)
        _point(by_name, fn.get("demand"), where, "state", "bool", ("DB", "Q"))
        _point(by_name, fn.get("tripped"), where, "state", "bool", "Q")
        relays.update((fn.get("demand"), fn.get("tripped")))
        # the door's BYPASS and NORMAL lamps: outputs wired to the door only
        for key in ("bypass_lamp", "normal_lamp"):
            name = fn.get(key)
            lamp = _point(by_name, name, "%s %s" % (where, key), "state", "bool", "Q")
            if any(lamp.get(proto) for proto in ("modbus", "bacnet", "mqtt")):
                raise ValueError("%s: %s lights a lamp on the cabinet door and is wired to nothing else, so it "
                                 "has no modbus, bacnet or mqtt block" % (where, name))
            if name in lamps:
                raise ValueError("%s: %s lights two lamps" % (where, name))
            lamps.add(name)
        for key in ("bypass", "reset"):
            _point(by_name, fn.get(key), where, "command", "bool", "DB", COMMAND_DB)
        _point(by_name, fn.get("bypass_left"), where, "sensor", "int", "DB", 1)
        # the pre-alarms: a flag in DB1 and a limit in DB100 outside the
        # signature for a sensor of the function's own
        pre = fn.get("pre_alarms", [])
        if not isinstance(pre, list):
            raise ValueError("%s: pre_alarms must be a list" % where)
        for alert in pre:
            if not isinstance(alert, dict):
                raise ValueError("%s: each pre-alarm is a mapping of sensor, flag and limit" % where)
            if alert.get("sensor") not in sensors_:
                raise ValueError("%s: a pre-alarm's sensor must be one of the function's sensors, got %r"
                                 % (where, alert.get("sensor")))
            _point(by_name, alert.get("flag"), where, "state", "bool", "DB", 1)
            limit = _point(by_name, alert.get("limit"), where, "setpoint", "float", "DB", PARAMETER_DB)
            if limit["s7"]["offset"] < logic["signature_length"]:
                raise ValueError("%s: %s is an alarm-only limit: it lives in DB%d outside the signature "
                                 "(offset %d or more)" % (where, alert["limit"], PARAMETER_DB,
                                                          logic["signature_length"]))
            alerts.extend((alert["flag"], alert["limit"]))
        tags = [by_name[s].get("tag") for s in sensors_]
        expected = [FIRST_OUT_NONE] + tags + ([FIRST_OUT_RESTART] if fn.get("trip_on_restart") else [])
        first = _point(by_name, fn.get("first_out"), where, "state", "int", "DB", 1)
        if first.get("states") != expected:
            raise ValueError("%s: %s's states must be %s" % (where, fn["first_out"], expected))
        for key in ("trip_on_stop", "trip_on_restart"):
            if not isinstance(fn.get(key, False), bool):
                raise ValueError("%s: %s must be true or false" % (where, key))
        effects = fn.get("effects")
        if not isinstance(effects, list) or not effects:
            raise ValueError("%s: effects must be a list" % where)
        releases = 0
        for effect in effects:
            if not isinstance(effect, dict):
                raise ValueError("%s: each effect is a mapping" % where)
            name = effect.get("point")
            if name not in FINAL_ELEMENTS.values():
                raise ValueError("%s: %r is not an output to a final element" % (where, name))
            if name in used:
                raise ValueError("%s: %s is an effect of two functions" % (where, name))
            used.add(name)
            if effect.get("delay") is not None or effect.get("once"):
                releases += 1
                if name != FINAL_ELEMENTS["release"] or fn.get("trip_on_stop"):
                    raise ValueError("%s: only the release, of a function that energises to trip, has a "
                                     "delay and acts once" % where)
                _point(by_name, effect.get("delay"), where, "setpoint", "int", "DB", PARAMETER_DB)
                roles.add(effect.get("delay"))
        if releases > 1:
            raise ValueError("%s: one release at most" % where)
        # the release panel's status relays: outputs of their own, wired to
        # PLC-01, BMS-01 and the bus
        for key in ("predischarge_relay", "released_relay"):
            name = fn.get(key)
            if name is None:
                continue
            if not releases:
                raise ValueError("%s: only a function with a release has a %s" % (where, key))
            _point(by_name, name, "%s %s" % (where, key), "state", "bool", "Q")
            if name in relays or name in used or name in FINAL_ELEMENTS.values() or name in lamps:
                raise ValueError("%s: %s is the %s and another output too" % (where, name, key))
            relays.add(name)
        for key in ("sensors", "channels", "trip_points", "forces", "force_values", "deviation"):
            roles.update(fn.get(key) or [])
        roles.update(fn.get(key) for key in ("deviation_limit", "votes", "delay", "demand", "tripped", "bypass",
                                             "bypass_left", "bypass_lamp", "normal_lamp", "reset", "first_out"))
    shared = sorted(lamps & (relays | used | set(FINAL_ELEMENTS.values())))
    if shared:
        raise ValueError("sis.functions: %s lights a door lamp and is another output too" % ", ".join(shared))
    shared = sorted(set(name for name in alerts if alerts.count(name) > 1) | (set(alerts) & (roles | relays | used)))
    if shared:
        raise ValueError("sis.functions: %s is a pre-alarm's flag or limit and has another part too"
                         % ", ".join(shared))
    # the shipped settings: the points take their defaults from here
    defaults = sis.get("defaults")
    if not isinstance(defaults, dict) or "key" not in defaults:
        raise ValueError("sis.defaults must be a mapping with the key's position")
    if not _whole(defaults["key"], 0, len(KEYS) - 1):
        raise ValueError("sis.defaults.key must be 0 (RUN), 1 (PROGRAM) or 2 (REMOTE)")
    for key, value in defaults.items():
        name = key if key in by_name else "sis_" + key
        if not _number(value) or name not in by_name:
            raise ValueError("sis.defaults.%s must be a number for a point of SIS-01's" % key)
        if not same(float(by_name[name].get("default", 0)), float(value)):
            raise ValueError("sis.defaults.%s (%r) and %s's default (%r) differ"
                             % (key, value, name, by_name[name].get("default")))
    proof = sis.get("proof_test")
    if not isinstance(proof, dict):
        raise ValueError("sis.proof_test must be a mapping")
    if not _whole(proof.get("every_visits"), 0):
        raise ValueError("sis.proof_test.every_visits must be a whole number of 0 or more")
    for key in ("margin", "hold_seconds", "step_seconds"):
        if not _number(proof.get(key)) or proof[key] <= 0:
            raise ValueError("sis.proof_test.%s must be a number greater than 0" % key)
    if proof["hold_seconds"] >= logic["deviation_delay_seconds"]:
        raise ValueError("sis.proof_test.hold_seconds must be below sis.logic.deviation_delay_seconds, "
                         "or the two injected channels raise a deviation")
    return sis


# -- the controller ----------------------------------------------------------

class _Effect:
    def __init__(self, cfg):
        self.point = cfg["point"]
        self.delay = cfg.get("delay")
        self.once = bool(cfg.get("once"))
        self.release = self.delay is not None or self.once


class _Function:
    """One safety instrumented function: its points, from config, and its
    state, which is SIS-01's."""

    def __init__(self, index, cfg, points):
        self.index = index
        self.number = index + 1
        self.cfg = cfg
        self.id = cfg["id"]
        self.key = self.id.lower().replace("-", "")
        self.sensors = list(cfg["sensors"])
        self.tags = [points[s].get("tag") or s for s in self.sensors]
        self.ranges = [tuple(points[s]["display"]) for s in self.sensors]
        self.channels = list(cfg["channels"])
        self.trip_points = list(cfg["trip_points"])
        self.forces = list(cfg["forces"])
        self.force_values = list(cfg["force_values"])
        self.deviation = list(cfg.get("deviation") or [])
        self.deviation_limit = cfg.get("deviation_limit")
        self.votes = cfg["votes"]
        self.delay = cfg["delay"]
        self.demand = cfg["demand"]
        self.tripped_point = cfg["tripped"]
        self.bypass = cfg["bypass"]
        self.bypass_left = cfg["bypass_left"]
        self.bypass_lamp = cfg["bypass_lamp"]       # the door's BYPASS lamp: lit while bypassed
        self.normal_lamp = cfg["normal_lamp"]       # the door's NORMAL lamp: lit while not bypassed
        self.reset_point = cfg["reset"]
        self.first_out = cfg["first_out"]
        self.first_out_states = points[self.first_out]["states"]
        self.effects = [_Effect(e) for e in cfg["effects"]]
        self.release = next((e for e in self.effects if e.release), None)
        # the alerts short of the trip: (the sensor's place, the flag, the limit)
        self.pre_alarms = [(self.sensors.index(a["sensor"]), a["flag"], a["limit"])
                           for a in cfg.get("pre_alarms") or []]
        self.alerts = [False] * len(self.pre_alarms)
        # the release panel's status relays (pre-discharge, released)
        self.predischarge_relay = cfg.get("predischarge_relay")
        self.released_relay = cfg.get("released_relay")
        self.deenergise = bool(cfg.get("trip_on_stop"))
        self.trip_on_restart = bool(cfg.get("trip_on_restart"))
        self.battery = any(s in BATTERY_SENSORS for s in self.sensors)
        self.fire = any(s in (HEAT_SENSOR, SMOKE_SENSOR) for s in self.sensors)
        n = len(self.sensors)
        self.values = [0.0] * n
        self.bad = [False] * n
        self.voting = [False] * n
        self.dev = [False] * n
        self.dev_since = [None] * n
        self.median = None
        self.clear()
        self.bypassed = False
        self.left = 0               # SIF-n.BYT: 0 none, -1 no limit
        self.limit = 0              # the limit the bypass was set with (0 none)
        self.sup = SUP_ARMED
        self.countdown = 0
        self.pulse = 0
        self.released = False       # the release has acted for this trip
        self.proof = None

    def clear(self):
        """The trip and its timers, as a warm restart leaves a function that
        comes up clear."""
        self.tripped = False
        self.first = 0              # SIF-n.FO
        self.first_voter = None
        self.count = 0              # consecutive scans with demand, the first 1
        self.demanding = False
        self.held = False           # the trip held back by the bypass recorded for this demand
        self.logged = False         # the demand while bypassed recorded for this demand
        self.trip_cause = None
        self.trip_detail = None

    def event(self, name):
        return function_event(name, self.index)

    def restart_value(self):
        return (self.first_out_states.index(FIRST_OUT_RESTART)
                if FIRST_OUT_RESTART in self.first_out_states else 0)


class SafetyController:
    """SIS-01. Plant creates one with the config's sis section; every method
    is called with the plant's lock held."""

    def __init__(self, plant, cfg, wall=time.time):
        self.plant = plant
        self.cfg = cfg
        self.logic = cfg["logic"]
        self.sensor_cfg = cfg.get("sensors") or {}
        self.proof_cfg = cfg.get("proof_test") or {}
        self._wall = wall
        points = plant.points
        self.functions = [_Function(i, f, points) for i, f in enumerate(cfg["functions"])]
        hysteresis = self.logic.get("channel_hysteresis") or {}
        for f in self.functions:
            # each channel's clearing band, outside DB100 (sis.logic)
            f.hysteresis = [float(hysteresis.get(name, 0.0)) for name in f.channels]
        self.by_id = {f.id: f for f in self.functions}
        self.names = dict(SIS_POINTS)
        self.s7_points = [n for n, p in points.items() if p.get("s7")]
        self.q_points = [n for n in self.s7_points if points[n]["s7"]["area"] == "Q"]
        self.db100_points = [n for n in self.s7_points
                             if points[n]["s7"]["area"] == "DB" and points[n]["s7"].get("db") == PARAMETER_DB]
        self.force_points = {}
        self.force_value_points = {}
        for f in self.functions:
            for i, name in enumerate(f.forces):
                self.force_points[name] = (f, i)
            for i, name in enumerate(f.force_values):
                self.force_value_points[name] = (f, i)
        self.sensor_function = {s: f for f in self.functions for s in f.sensors}
        self.fire_function = next((f for f in self.functions if f.release is not None), None)
        self.q_owner = {}
        self.lamp_points = set()
        for f in self.functions:
            for e in f.effects:
                self.q_owner[e.point] = f
            self.q_owner[f.tripped_point] = f
            if f.demand in self.q_points:
                self.q_owner[f.demand] = f
            for name in (f.bypass_lamp, f.normal_lamp):
                self.q_owner[name] = f
                self.lamp_points.add(name)
            for name in (f.predischarge_relay, f.released_relay):
                if name is not None:
                    self.q_owner[name] = f
        self.mode = MODE_RUN
        self.first_scan = False
        self.startup_until = None
        self.startup_cold = False
        self.scan_count = 0
        self.sf = False
        self.injections = {}        # sensor -> (value, Cause)
        self.inject_causes = {}     # sensor -> Cause of its latest injection (or removal)
        self.inject_scans = {}      # sensor -> the scan count when that happened
        self.diag = deque(maxlen=int(self.logic["diagnostic_entries"]))
        self.mode_event = DIAG["run"]
        self.mode_time = self._wall()
        self.mode_cause = None
        self.last_command = None
        length = int(self.logic["signature_length"])
        self.signature_length = length
        self.approved = parameter_signature(
            {n: plant._default(n) for n in self.db100_points}, list(points.values()), length)
        self.load_memory = {n: plant._values[n] for n in self.db100_points}
        self.db100_time = float(program_time(cfg["program_date"]))
        # which DB100 offset each setting is at, for its diagnostic entry
        self.offsets = {n: points[n]["s7"]["offset"] for n in self.db100_points}
        self.pulse_scans = int(math.ceil(float(self.logic["release_pulse_seconds"])))

    # -- names and values --------------------------------------------------

    def _v(self, name):
        return self.plant._values[name]

    def _state(self, name, label):
        return self.plant.points[name]["states"].index(label)

    def _label(self, name):
        states = self.plant.points[name].get("states") or []
        value = self._v(name)
        return states[value] if isinstance(value, int) and 0 <= value < len(states) else str(value)

    def key(self):
        return self._label(self.names["key"])

    def cpu_switch(self):
        return SWITCH_RUN if self._v(self.names["cpu_switch"]) else SWITCH_STOP

    def forced(self):
        return any(self._v(n) for n in self.force_points)

    def field(self, name):
        """A sensor's field signal: the proof test's injection while there is
        one, otherwise its transmitter."""
        if name in self.injections:
            return self.injections[name][0]
        return self.plant._transmitter.get(name, 0.0)

    def channel_value(self, f, i):
        """What the logic uses: the force value while forced, otherwise the
        field signal, as a REAL."""
        if self._v(f.forces[i]):
            return float32(self._v(f.force_values[i]))
        return float32(self.field(f.sensors[i]))

    def _record(self, event_id, info1=0, info2=0):
        self.diag.appendleft({"id": event_id, "info1": int(info1), "info2": int(info2), "time": self._wall()})

    # -- writing points ----------------------------------------------------

    def _put(self, name, value, cause, actor="sis", protocol="internal", detail=None):
        """Set an SIS-01 point (lock held); queues a Change if it differs."""
        cause = cause or self.plant.PLANT_CAUSE
        point = self.plant.points[name]
        new = s7_value(point, value)
        old = self._v(name)
        if same(old, new):
            return None
        return self.plant._set_sis(name, new, actor, protocol, cause.source_ip, cause.simulated,
                                   self._detail(name, old, new, detail))

    def _put_as(self, name, value, cause, detail=None):
        """A point changed by whoever caused it (an S7 client, the cabinet)."""
        return self._put(name, value, cause, cause.actor, cause.protocol, detail)

    def _detail(self, name, old, new, extra):
        """The state_change operation and value for a change of name."""
        names = self.names
        for f in self.functions:
            if name == f.tripped_point:
                if new:
                    return {"operation": "sis_trip", "value": f.trip_detail}
                return {"operation": "sis_reset" if self.mode == MODE_RUN else "set"}
            if name == f.demand:
                return {"operation": "sis_demand", "value": {"sif": f.id, "bypassed": f.bypassed}}
            if name == f.bypass:
                return {"operation": "sis_bypass", "value": extra}
            if name in f.channels:
                return {"operation": "sis_channel"}
            if name in f.deviation:
                tag = f.tags[f.deviation.index(name)]
                return {"operation": "sis_vote_deviation", "value": {"channel": tag, "median": f.median}}
            for i, flag, limit in f.pre_alarms:
                if name == flag:
                    return {"operation": "sis_alert", "value": {"channel": f.tags[i], "limit": self._v(limit)}}
        if name in self.force_points or name in self.force_value_points:
            f, i = self.force_points.get(name) or self.force_value_points[name]
            return {"operation": "sis_force", "value": {"channel": f.tags[i]}}
        if name in self.db100_points:
            return {"operation": "sis_parameter", "value": {"block": "DB%d" % PARAMETER_DB,
                                                            "offset": self.offsets[name]}}
        if name == names["key"]:
            return {"operation": "sis_key"}
        if name == names["cpu_switch"]:
            return {"operation": "sis_switch"}
        if name == names["mode"]:
            return {"operation": "sis_mode"}
        if name == names["signature"]:
            return {"operation": "sis_signature", "value": {"approved": self.approved}}
        if name == names["suppression"]:
            return {"operation": "sis_suppression"}
        if name == names["command_result"] and self.last_command is not None:
            return {"operation": "sis_command", "value": self.last_command}
        return {"operation": "set"}

    def _signature_now(self):
        plant = self.plant
        return parameter_signature({n: plant._values[n] for n in self.db100_points},
                                   list(plant.points.values()), self.signature_length)

    def _update_live(self, cause):
        """The CPU's own values, live in every mode: the signature and the
        force flag."""
        self._put(self.names["signature"], self._signature_now(), cause)
        self._put(self.names["force_active"], 1 if self.forced() else 0, cause)

    # -- the image -----------------------------------------------------------

    def _outputs(self):
        """{Q point: value}: what the program drives in RUN; every output is
        de-energised in STOP and STARTUP, the door lamps' included."""
        q = {name: 0 for name in self.q_points}
        if self.mode != MODE_RUN:
            return q
        for f in self.functions:
            for e in f.effects:
                if e.release:
                    on = f.pulse > 0
                elif f.deenergise:
                    on = not f.tripped
                else:
                    on = f.tripped
                q[e.point] = 1 if on else 0
            q[f.tripped_point] = 1 if f.tripped else 0
            if f.demand in q:
                q[f.demand] = 1 if f.demanding else 0
            q[f.bypass_lamp] = 1 if f.bypassed else 0
            q[f.normal_lamp] = 0 if f.bypassed else 1
            # the release panel's contacts: pre-discharge through the release
            # pulse, released while the cylinder is empty
            if f.predischarge_relay is not None:
                q[f.predischarge_relay] = 1 if f.sup == SUP_PRE else 0
            if f.released_relay is not None:
                q[f.released_relay] = 1 if f.sup == SUP_DISCHARGED else 0
        q[self.names["healthy"]] = 0 if self.sf else 1
        q[self.names["bypassed"]] = 1 if any(f.bypassed for f in self.functions) else 0
        return q

    def _publish(self, causes, default):
        """Write the program's image (lock held): DB1 in RUN, the outputs in
        every mode. causes maps a function's index to the cause of its
        changes."""
        names = self.names

        def cause_of(f):
            return causes.get(f.index, default) if f is not None else default

        if self.mode == MODE_RUN:
            for f in self.functions:
                c = cause_of(f)
                for i, s in enumerate(f.sensors):
                    self._put(s, f.values[i], c)
                for i, name in enumerate(f.channels):
                    self._put(name, f.voting[i], c)
                for i, name in enumerate(f.deviation):
                    self._put(name, f.dev[i], c)
                for k, (_i, flag, _limit) in enumerate(f.pre_alarms):
                    self._put(flag, f.alerts[k], c)
                if f.demand not in self.q_points:
                    self._put(f.demand, f.demanding, c)
                self._put(f.bypass_left, f.left, c)
                self._put(f.first_out, f.first, c)
            fire = self.fire_function
            if fire is not None:
                self._put(names["suppression"], self._state(names["suppression"], fire.sup), cause_of(fire))
                self._put(names["countdown"], fire.countdown, cause_of(fire))
        outputs = self._outputs()
        for name in self.q_points:
            c = default
            f = self.q_owner.get(name)
            if self.mode != MODE_RUN:
                pass                    # de-energised by the STOP or the restart
            elif name in self.lamp_points:
                c = cause_of(f)         # a door lamp follows the bypass, whatever tripped
            elif f is not None and name == f.released_relay and not outputs[name]:
                c = cause_of(f)         # the released contact opens with a recharge
            elif f is not None and name != f.demand and f.tripped and f.trip_cause is not None:
                c = f.trip_cause        # what a trip moves carries the trip's cause
            elif f is not None:
                c = cause_of(f)
            elif name == names["bypassed"]:
                c = self.plant._pick([self.plant._changed.get(g.bypass) for g in self.functions])
            self._put(name, outputs[name], c)

    # -- causes --------------------------------------------------------------

    def function_cause(self, f, now):
        """What f's demand and trip are attributed to: the latest change
        within timing.thermal_cause_seconds, or still held away from its
        default however old, among what could have brought it about, an
        outside one first; with none, the plant's own."""
        plant = self.plant
        if f.bypassed:
            # A proof test: while an injection is on a bypassed function's
            # channel, and at the first scan after it comes off, what the
            # function does (its channels, its demand, the trip held back) is
            # the test signal's doing, whatever else changed lately.
            tests = [self.injections[s][1] for s in f.sensors if s in self.injections]
            tests += [self.inject_causes[s] for s in f.sensors
                      if s not in self.injections and s in self.inject_causes
                      and self.inject_scans.get(s, -1) >= self.scan_count]
            if tests:
                return plant._pick(tests)
        since = now - plant.timing["thermal_cause_seconds"]
        names = list(f.trip_points) + [f.votes, f.delay, f.bypass, self.names["bypass_limit"]]
        names += list(f.forces) + list(f.force_values)
        # an alert's limit: a level written over S7 brings an alert about or
        # ends one
        names += [limit for _i, _flag, limit in f.pre_alarms]
        if f.deviation_limit:
            names.append(f.deviation_limit)
        names += [e.delay for e in f.effects if e.delay]
        if f.battery:
            names += [n for n in PROCESS_INPUTS if n in plant.points]
        causes = []
        for n in names:
            c = plant._changed.get(n)
            if c is not None and c.at is not None and (c.at >= since or self._held(n)):
                causes.append(c)
        for s in f.sensors:
            if s in self.injections:
                causes.append(self.injections[s][1])
            else:
                c = self.inject_causes.get(s)
                if c is not None and c.at >= since:
                    causes.append(c)
        if f.fire and plant._vent_cause is not None:
            if plant._battery_failed() or plant._vent_cause.at >= since:
                causes.append(plant._vent_cause)
        return plant._pick(causes, prefer_external=True)

    def _held(self, name):
        """A point held away from its configured default."""
        point = self.plant.points[name]
        default = point.get("default", 0)
        if point.get("s7"):
            return not same(self._v(name), s7_value(point, default))
        return not same(self._v(name), self.plant._default(name))

    def battery_cause(self, now):
        """The cause the battery's vent is given: a battery function's."""
        f = next((f for f in self.functions if f.battery), None)
        return self.function_cause(f, now) if f is not None else None

    # -- the scan ------------------------------------------------------------

    def start(self, now):
        """The facility process starting: a cold start from the shipped
        settings, straight into RUN with nothing tripped (lock held)."""
        self._record(DIAG["startup"], 3)
        self._record(DIAG["run"])
        self.mode, self.mode_event, self.mode_time = MODE_RUN, DIAG["run"], self._wall()
        cause = self.plant.PLANT_CAUSE
        for f in self.functions:
            self._evaluate(f, now, 0, cause, trip=False)
        self.sf = any(any(f.bad) or any(f.dev) for f in self.functions)
        self._publish({}, cause)
        self._update_live(cause)

    def tick(self, now):
        """One plant tick (lock held): STARTUP counts down to RUN; in RUN the
        logic scans; in STOP nothing happens."""
        if self.mode == MODE_STARTUP and now >= self.startup_until:
            cause = self.mode_cause or self.plant.PLANT_CAUSE
            self.mode, self.startup_until, self.first_scan = MODE_RUN, None, True
            self.mode_event, self.mode_time = DIAG["run"], self._wall()
            self._record(DIAG["run"])
            self._put(self.names["mode"], self._state(self.names["mode"], MODE_RUN), cause)
        if self.mode == MODE_RUN:
            self.scan(now)

    def scan(self, now):
        """One scan of the program (lock held, CPU in RUN): the bypasses count
        down, the suppression sequence moves on, the channels are read and
        voted, the trips latch, and the image is written."""
        number = self.scan_count + 1
        causes = {f.index: self.function_cause(f, now) for f in self.functions}
        for f in self.functions:
            if f.bypassed and f.left > 0:
                f.left -= 1
                if f.left == 0:
                    self._remove_bypass(f, causes[f.index], expired=True)
        for f in self.functions:
            if f.release is not None:
                self._advance_release(f)
        for f in self.functions:
            self._evaluate(f, now, number, causes[f.index])
        for f in self.functions:
            if f.release is not None:
                self._start_release(f)
        self.sf = any(any(f.bad) or any(f.dev) for f in self.functions)
        self.scan_count = number
        hb = self.names["heartbeat"]
        self._put(hb, (int(self._v(hb)) + 1) & 0xFFFF, self.plant.PLANT_CAUSE)
        if self.first_scan:
            # the first scan after a restart: what it changes, the restart did
            default, self.first_scan = self.mode_cause or self.plant.PLANT_CAUSE, False
            causes = {f.index: default for f in self.functions}
        else:
            default = self.plant._pick(list(causes.values()), prefer_external=True)
        self._publish(causes, default)

    def _evaluate(self, f, now, number, cause, trip=True):
        """f's channels, deviation, vote, demand and trip timer (lock held)."""
        v = self.plant._values
        n = len(f.sensors)
        values = [self.channel_value(f, i) for i in range(n)]
        bad = [not (lo <= x <= hi) for x, (lo, hi) in zip(values, f.ranges)]
        for i in range(n):
            if bad[i] != f.bad[i] and trip:
                self._record(DIAG["bad"] if bad[i] else DIAG["bad_cleared"], i + 1, f.number)
        # a channel votes at or above its trip point, and one that already
        # votes clears only below the trip point less its hysteresis, so noise
        # at the trip point does not toggle it (compared as IEEE 754: nothing
        # is at or above, or held by, a trip point that is not a number)
        voting = [bad[i] or values[i] >= v[f.trip_points[i]]
                  or (f.voting[i] and values[i] > v[f.trip_points[i]] - f.hysteresis[i]) for i in range(n)]
        f.values, f.bad, f.voting = values, bad, voting
        # the alerts: the channel's value at or above its limit, compared as
        # IEEE 754 (nothing is at or above NaN; a limit of 0 or less always
        # alerts); a BAD signal alerts only by its value
        f.alerts = [values[i] >= v[limit] for i, _flag, limit in f.pre_alarms]
        if f.deviation:
            m = median(values)
            f.median = m
            limit = v[f.deviation_limit]
            delay = float(self.logic["deviation_delay_seconds"])
            for i in range(n):
                deviating = abs(values[i] - m) > limit
                if deviating:
                    if f.dev_since[i] is None:
                        f.dev_since[i] = now
                    flag = now - f.dev_since[i] >= delay
                else:
                    f.dev_since[i], flag = None, False
                if flag != f.dev[i]:
                    self._record(DIAG["deviation"] if flag else DIAG["deviation_cleared"], i + 1, f.number)
                    f.dev[i] = flag
        count = sum(1 for x in voting if x)
        if count == 0:
            f.first_voter = None
        elif f.first_voter is None:
            f.first_voter = voting.index(True)
        demand = count >= v[f.votes]
        f.demanding = demand
        if not trip:
            return
        if demand:
            f.count += 1
            if f.bypassed and not f.logged:
                self._record(f.event("demand_bypassed"), 0, f.number)
                f.logged = True
            if f.proof is not None and f.proof["demand_scan"] is None:
                f.proof["demand_scan"] = number
        else:
            f.count, f.held, f.logged = 0, False, False
        # an on-delay: the trip once the demand has stood SIF-n.DLY seconds,
        # the first scan with demand being 0 s (0 or less: on that scan)
        if demand and f.count - 1 >= v[f.delay]:
            if f.bypassed:
                if not f.held:
                    self._record(f.event("inhibited"), 0, f.number)
                    f.held = True
                    if f.proof is not None and f.proof["held_scan"] is None:
                        f.proof["held_scan"] = number
            elif not f.tripped:
                self._trip(f, cause)

    def _trip(self, f, cause, first=None):
        """f trips (first is the first out a restart gives it). The event's
        value says what tripped it: cause "channel" (the first out is a
        channel), "restart" or "no channel" (a votes setting met with no
        channel voting), the channels forced and BAD at the trip, and the
        function's own trip points, votes and delay not at their approved
        values."""
        f.tripped = True
        f.first = (f.first_voter + 1 if f.first_voter is not None else 0) if first is None else first
        f.trip_cause = cause
        states = f.first_out_states
        restart = first is not None and f.trip_on_restart and first == f.restart_value()
        settings = list(dict.fromkeys(f.trip_points)) + [f.votes, f.delay]
        f.trip_detail = {
            "sif": f.id,
            "first_out": states[f.first] if 0 <= f.first < len(states) else str(f.first),
            "votes": "%doo%d" % (int(self._v(f.votes)), len(f.sensors)),
            "channels": {tag: f.values[i] for i, tag in enumerate(f.tags)},
            "cause": "restart" if restart else ("no channel" if f.first == 0 else "channel"),
            "forced": [tag for i, tag in enumerate(f.tags) if self._v(f.forces[i])],
            "bad": [tag for i, tag in enumerate(f.tags) if f.bad[i]],
            "changed": [self.plant.points[name].get("tag") or name for name in settings if self._held(name)],
        }
        self._record(f.event("trip"), f.first, f.number)

    def _advance_release(self, f):
        """The suppression sequence, one scan on: the release pulse ends, or
        the pre-discharge counts down and releases at 0."""
        if f.pulse > 0:
            f.pulse -= 1
            if f.pulse == 0:
                f.sup = SUP_DISCHARGED
        elif f.sup == SUP_PRE:
            f.countdown -= 1
            if f.countdown <= 0:
                self._release(f)

    def _start_release(self, f):
        """A tripped, unbypassed function with its cylinder armed and no
        release yet for this trip starts the pre-discharge (at once with a
        delay of 0 or less). A trip that finds the cylinder empty opens
        CB-101 and sounds only: a recharge before its reset does not release
        for it."""
        if not f.tripped or f.bypassed or f.released or f.pulse:
            return
        if f.sup == SUP_DISCHARGED:
            f.released = True
            return
        if f.sup != SUP_ARMED:
            return
        delay = int(self._v(f.release.delay)) if f.release.delay else 0
        if delay <= 0:
            self._release(f)
        else:
            f.sup, f.countdown = SUP_PRE, delay
            self._record(DIAG["predischarge"], 0, f.number)

    def _release(self, f):
        f.countdown, f.pulse, f.released = 0, self.pulse_scans, True
        self._record(DIAG["released"], 0, f.number)

    def _stop_predischarge(self, f):
        """A pre-discharge stops (a bypass, a reset, a STOP): back to ARMED. A
        release under way has emptied the cylinder."""
        if f.pulse > 0:
            f.pulse, f.sup = 0, SUP_DISCHARGED
        elif f.sup == SUP_PRE:
            f.sup, f.countdown = SUP_ARMED, 0
            self._record(DIAG["predischarge_stopped"], 0, f.number)

    # -- commands ------------------------------------------------------------

    def _command_result(self, label, cause, command):
        self.last_command = command
        name = self.names["command_result"]
        self._put_as(name, self._state(name, label), cause)

    def _refuse(self, reason, cause, command):
        self._command_result(REFUSALS[reason], cause, command)
        return reason

    def _done(self, cause, command):
        self._command_result(CMD_DONE, cause, command)
        return "done"

    def _cause_present(self, f):
        """The reset's check: SIF-1's vote met at its trip point less the
        reset band, another function's at its trip points."""
        v = self.plant._values
        band = float(self.logic.get("%s_reset_band" % f.key, 0.0) or 0.0)
        votes = 0
        for i in range(len(f.sensors)):
            x = self.channel_value(f, i)
            lo, hi = f.ranges[i]
            if not (lo <= x <= hi) or x >= v[f.trip_points[i]] - band:
                votes += 1
        return votes >= v[f.votes]

    def reset(self, f, cause):
        """A reset request from DB2 or the cabinet's RESET pushbutton."""
        command = {"command": "reset", "sif": f.id}
        if self.mode != MODE_RUN:
            return self._refuse("cpu not in RUN", cause, command)
        if not f.tripped:
            return self._refuse("not tripped", cause, command)
        if not f.bypassed and self._cause_present(f):
            self._record(f.event("reset_refused"), 0, f.number)
            return self._refuse("cause present", cause, command)
        f.tripped, f.first, f.trip_detail = False, 0, None
        if f.release is not None:
            self._stop_predischarge(f)
            f.released = False
        self._record(f.event("reset"), 0, f.number)
        self._publish({f.index: cause}, cause)
        return self._done(cause, command)

    def set_bypass(self, f, cause, cabinet=False):
        """Set f's bypass (DB2, or the cabinet's BYPASS pushbutton)."""
        command = {"command": "bypass", "sif": f.id}
        if cabinet and self.key() == KEY_RUN:
            return self._refuse("key in RUN", cause, command)
        if self.mode != MODE_RUN:
            return self._refuse("cpu not in RUN", cause, command)
        if f.bypassed:
            return self._done(cause, command)
        limit = int(self._v(self.names["bypass_limit"]))
        f.bypassed = True
        f.left = limit if limit > 0 else -1
        f.limit = max(0, limit)
        self._put_as(f.bypass, 1, cause, {"sif": f.id, "action": "on", "limit_seconds": f.limit})
        self._record(f.event("bypass_set"), 0, f.number)
        if f.release is not None:
            self._stop_predischarge(f)
        self._publish({f.index: cause}, cause)
        return self._done(cause, command)

    def remove_bypass(self, f, cause):
        """Remove f's bypass (DB2, or the cabinet's NORMAL pushbutton): in any
        mode and key position."""
        self._remove_bypass(f, cause)
        return self._done(cause, {"command": "normal", "sif": f.id})

    def _remove_bypass(self, f, cause, expired=False, actor=None):
        if not f.bypassed:
            return
        f.bypassed, f.left = False, 0
        detail = {"sif": f.id, "action": "expired" if expired else "off", "limit_seconds": f.limit}
        if expired or actor == "sis":
            self._put(f.bypass, 0, cause, detail=detail)
        else:
            self._put_as(f.bypass, 0, cause, detail)
        self._record(f.event("bypass_expired" if expired else "bypass_removed"), 0, f.number)
        self._drop_injections(f, cause)
        if self.mode == MODE_RUN:
            self._publish({f.index: cause}, cause)

    def _drop_injections(self, f, cause):
        """The bypass has ended: a proof-test injection on its channels comes
        off at once, before any scan reads them, and the test is aborted."""
        dropped = False
        for s in f.sensors:
            if s in self.injections:
                del self.injections[s]
                self.inject_causes[s] = cause
                self.inject_scans[s] = self.scan_count
                dropped = True
        if f.proof is not None and dropped and not f.proof["aborted"]:
            f.proof["aborted"] = True
            self._record(DIAG["proof_aborted"], f.number)

    def turn_key(self, position, cause):
        name = self.names["key"]
        if self.key() == position:
            return
        self._put_as(name, self._state(name, position), cause)
        self._record(DIAG["key"], self._state(name, position))

    def stop(self, cause, event_id):
        """The CPU to STOP: every output de-energised at once, DB1 held."""
        self.mode, self.startup_until = MODE_STOP, None
        self.mode_event, self.mode_time, self.mode_cause = event_id, self._wall(), cause
        self._record(event_id)
        for f in self.functions:
            if f.release is not None:
                self._stop_predischarge(f)
            if f.proof is not None and not f.proof["aborted"]:
                # a proof test under way cannot finish: the logic stops scanning
                f.proof["aborted"] = True
                self._record(DIAG["proof_aborted"], f.number)
        fire = self.fire_function
        if fire is not None:
            names = self.names
            self._put(names["suppression"], self._state(names["suppression"], fire.sup), cause)
            self._put(names["countdown"], fire.countdown, cause)
        self._put_as(self.names["mode"], self._state(self.names["mode"], MODE_STOP), cause)
        self._publish({}, cause)

    def restart(self, cold, cause, now):
        """A warm or cold restart from STOP: STARTUP with the outputs
        de-energised, then RUN after logic.startup_seconds. A cold restart
        reloads DB100 from load memory and starts DB1 afresh first, so a
        function that comes up tripped is tripped with the approved settings,
        no force and the channels as DB1 then holds them."""
        plant = self.plant
        self.mode, self.startup_cold = MODE_STARTUP, cold
        self.startup_until = now + float(self.logic["startup_seconds"])
        self.mode_event, self.mode_time, self.mode_cause = DIAG["startup"], self._wall(), cause
        self._record(DIAG["startup"], 3 if cold else 1)
        self._put_as(self.names["mode"], self._state(self.names["mode"], MODE_STARTUP), cause)
        if cold:
            for name in self.db100_points:
                change = self._put(name, self.load_memory[name], cause)
                if change is not None and name in self.force_points:
                    f, i = self.force_points[name]
                    self._record(DIAG["force_set"] if change.new else DIAG["force_removed"], i + 1, f.number)
            for f in self.functions:
                flags = [flag for _i, flag, _limit in f.pre_alarms]
                for name in [f.first_out, f.bypass_left] + f.channels + f.deviation + f.sensors + flags:
                    self._put(name, plant._default(name), cause)
                if f.demand not in self.q_points:
                    self._put(f.demand, plant._default(f.demand), cause)
                f.dev = [False] * len(f.sensors)
                f.alerts = [False] * len(f.pre_alarms)
                f.values = [self._v(s) for s in f.sensors]
                f.bad = [False] * len(f.sensors)
            # DB2 back to its initial values is not a command: SIS-01.CMDR
            # goes back to NONE as a plain set
            self.last_command = None
            for key in ("suppression", "countdown", "command_result"):
                self._put(self.names[key], plant._default(self.names[key]), cause)
            self._put(self.names["heartbeat"], 0, cause)
        for f in self.functions:
            self._remove_bypass(f, cause, actor="sis")
            f.dev_since = [None] * len(f.sensors)
            if f.release is not None:
                self._stop_predischarge(f)
            if f.trip_on_restart:
                f.clear()
                f.trip_detail = None
                self._trip(f, cause, first=f.restart_value())
            else:
                f.clear()
                f.released = False
        self._update_live(cause)
        self._publish({}, cause)

    # -- the front ends ------------------------------------------------------

    def write(self, values, cause):
        """The DB2 and DB100 points of one S7 write request, in item order."""
        results = {}
        key = self.key()
        points = self.plant.points
        for name, value in values.items():
            point = points.get(name)
            if point is None:
                results[name] = "unknown"
                continue
            s7 = point.get("s7") or {}
            if (s7.get("area") != "DB" or s7.get("db") not in (COMMAND_DB, PARAMETER_DB)
                    or point.get("kind") not in ("command", "setpoint")):
                results[name] = "readonly"
                continue
            if key == KEY_RUN:
                results[name] = "key"
                continue
            if s7["db"] == PARAMETER_DB:
                self._setting(name, value, cause)
                results[name] = "ok"
                continue
            f = next((f for f in self.functions if name in (f.reset_point, f.bypass)), None)
            if f is None:
                results[name] = "readonly"
            elif name == f.reset_point:
                results[name] = "same" if not value else (
                    "ok" if self.reset(f, cause) == "done" else "refused")
            elif (1 if value else 0) == self._v(f.bypass):
                results[name] = "same"
            elif value:
                results[name] = "ok" if self.set_bypass(f, cause) == "done" else "refused"
            else:
                self.remove_bypass(f, cause)
                results[name] = "ok"
        self._update_live(cause)
        return results

    def _setting(self, name, value, cause):
        """A DB100 point stored at once, as written (no range check)."""
        change = self._put_as(name, value, cause)
        if change is None:
            return
        if name in self.force_points:
            f, i = self.force_points[name]
            self._record(DIAG["force_set"] if change.new else DIAG["force_removed"], i + 1, f.number)
        else:
            self._record(DIAG["setting"], 0, self.offsets[name])

    def download(self, values, cause):
        """DB100's work and load memory replaced at once; values maps the
        DB100 points to their values, None for a block that failed its
        checks."""
        if values is None or self.key() != KEY_PROGRAM:
            self._record(DIAG["download_refused"])
            return "key" if values is not None else "bad"
        for name in self.db100_points:
            value = values.get(name, self._v(name))
            change = self._put_as(name, value, cause)
            if change is not None and name in self.force_points:
                f, i = self.force_points[name]
                self._record(DIAG["force_set"] if change.new else DIAG["force_removed"], i + 1, f.number)
            self.load_memory[name] = self._v(name)
        self.db100_time = self._wall()
        self._update_live(cause)
        self._record(DIAG["download"], 0, self._v(self.names["signature"]))
        return "ok"

    def control(self, request, cause, now):
        """PLC STOP, warm and cold restart over S7."""
        if self.key() != KEY_PROGRAM:
            return "key"
        if request == "stop":
            if self.mode == MODE_STOP:
                return "already"
            self.stop(cause, DIAG["stop_s7"])
            return "ok"
        if self.cpu_switch() == SWITCH_STOP:
            return "switch"
        if self.mode != MODE_STOP:
            return "already"
        self.restart(request == "cold", cause, now)
        return "ok"

    def panel(self, control, sif, value, cause, now):
        """The cabinet: (result, reason)."""
        if control == "status":
            return "done", {"key": self.key(), "cpu_switch": self.cpu_switch()}
        if control == "key":
            if value not in KEYS:
                return "rejected", "bad request"
            self.turn_key(value, cause)
            return "done", None
        if control == "cpu":
            if value not in (SWITCH_RUN, SWITCH_STOP):
                return "rejected", "bad request"
            if value == self.cpu_switch():
                return "done", None
            name = self.names["cpu_switch"]
            self._put_as(name, 1 if value == SWITCH_RUN else 0, cause)
            if value == SWITCH_STOP:
                if self.mode != MODE_STOP:
                    self.stop(cause, DIAG["stop_switch"])
            elif self.mode == MODE_STOP:
                self.restart(False, cause, now)
            return "done", None
        f = self.by_id.get(sif)
        if f is None or control not in ("reset", "bypass"):
            return "rejected", "bad request"
        if control == "reset":
            result = self.reset(f, cause)
        elif value is True or value == 1:
            result = self.set_bypass(f, cause, cabinet=True)
        elif value is False or value == 0:
            result = self.remove_bypass(f, cause)
        else:
            return "rejected", "bad request"
        return ("done", None) if result == "done" else ("refused", result)

    def inject(self, name, value, cause):
        """The proof test's loop calibrator on a sensor: value replaces its
        field signal; None takes it off."""
        if name not in self.sensor_function:
            raise KeyError(name)
        if value is None:
            if self.injections.pop(name, None) is not None:
                self.inject_causes[name] = cause
                self.inject_scans[name] = self.scan_count
        else:
            self.injections[name] = (float(value), cause)
            self.inject_causes[name] = cause
            self.inject_scans[name] = self.scan_count

    def proof_check(self, sif):
        """Whether f may be proof-tested now. Never while it is tripped or in
        demand: a fire, or an exercise's trip, is not a test, and bypassing a
        function in demand would hold back its trip (SIF-2's pre-discharge
        stops). A function in that state is recorded not tested (0xA254) and
        left alone."""
        f = self.by_id[sif]
        if f.tripped or f.demanding:
            f.proof = None
            self._record(DIAG["proof_not_made"], f.number)
            return False
        return True

    def proof_begin(self, sif, injections, min_left, cause):
        """Inject a proof test's signals into f's loops if f is not tripped
        or in demand (otherwise not tested, 0xA254) and reads bypassed with no
        limit or at least min_left seconds left (otherwise aborted, 0xA253).
        Returns True if injected."""
        f = self.by_id[sif]
        if not self.proof_check(sif):
            return False
        if not f.bypassed or not (f.left == -1 or f.left >= min_left):
            f.proof = None
            self._record(DIAG["proof_aborted"], f.number)
            return False
        f.proof = {"inject_scan": self.scan_count, "demand_scan": None, "held_scan": None, "aborted": False}
        for name, value in injections.items():
            self.inject(name, value, cause)
        return True

    def proof_end(self, sif, cause):
        """Take the injections off and record the result: passed when the
        demand came at the first scan after the injection and the trip held
        back came within the function's approved delay of it. A test with no
        scan since the injection (the CPU stopped) is aborted, not failed: the
        function was never exercised."""
        f = self.by_id[sif]
        for s in f.sensors:
            self.inject(s, None, cause)
        proof, f.proof = f.proof, None
        if proof is None or proof["aborted"]:
            return "aborted"
        if proof["demand_scan"] is None and self.scan_count <= proof["inject_scan"]:
            self._record(DIAG["proof_aborted"], f.number)
            return "aborted"
        approved = int(self.plant._default(f.delay))
        demand, held = proof["demand_scan"], proof["held_scan"]
        passed = (demand is not None and demand == proof["inject_scan"] + 1 and held is not None
                  and held - demand <= max(0, approved))
        self._record(DIAG["proof_passed"] if passed else DIAG["proof_failed"], f.number)
        return "passed" if passed else "failed"

    def recharge(self, cause):
        """A technician's recharge of SUP-401's cylinder."""
        f = self.fire_function
        if f is None or f.sup != SUP_DISCHARGED:
            return False
        f.sup = SUP_ARMED
        if self.mode == MODE_RUN:
            self._put(self.names["suppression"], self._state(self.names["suppression"], SUP_ARMED), cause)
            # the release panel's released contact opens with the recharge
            self._publish({f.index: cause}, cause)
        return True

    # -- reading -------------------------------------------------------------

    def leds(self):
        """{LED name: (on, blink)} for each LED with an SZL id. The bus
        interface's fault LED stays dark: no bus fault is simulated."""
        run, startup = self.mode == MODE_RUN, self.mode == MODE_STARTUP
        state = {
            "fault": (1 if self.sf else 0, 0), "bus": (0, 0), "force": (1 if self.forced() else 0, 0),
            "run": (1, 0) if run else ((1, 1) if startup else (0, 0)),
            "stop": (0, 0) if run else (1, 0),
        }
        return {led["name"]: state[led["role"]] for led in self.cfg.get("leds", [])
                if led.get("id") is not None and led.get("role") in state}

    def state(self):
        v = self.plant._values
        return {
            "mode": self.mode, "key": self.key(), "cpu_switch": self.cpu_switch(),
            "scan": self.scan_count, "leds": self.leds(),
            "mode_event": self.mode_event, "mode_time": self.mode_time,
            "signature": v[self.names["signature"]], "approved_signature": self.approved,
            "diagnostic": [dict(e) for e in self.diag],
            "values": {name: v[name] for name in self.s7_points},
            "field": {s: self.field(s) for s in self.sensor_function},
            "load_memory": dict(self.load_memory),
            "db100_time": self.db100_time,
        }
