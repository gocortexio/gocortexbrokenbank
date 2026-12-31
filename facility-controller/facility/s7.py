# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
S7comm for SIS-01: data types, the address map, MC7 blocks and SZL records.

Written from public protocol knowledge (RFC 1006 and ISO 8073 for the
transport, the S7comm layout as Wireshark's dissector documents it), for the
S7 server (s7_server.py), the client the station and the historian use
(s7_client.py) and the tests. Nothing here keeps state: the plant holds
SIS-01's state and the server its transport.

The map follows config/facility.yaml: a point with an s7 block lives in a data
block (DB1 SIS_STAT, DB2 SIS_CMD, DB100 SAFE_PAR) or in the I, Q or M area, at
a byte offset (and a bit for a BOOL), big-endian, REAL as IEEE 754 single
precision. A sensor with a raw block is also an analog input word in I: INT
counts, 0 to 27648 over the point's display range, as an S7 analog input
module reports 4 to 20 mA.
"""

import math
import struct
import zlib
from collections import namedtuple
from datetime import datetime, timedelta, timezone

# -- memory areas and data types ---------------------------------------------

AREA_CODES = {"I": 0x81, "Q": 0x82, "M": 0x83, "DB": 0x84, "C": 0x1C, "T": 0x1D}
AREA_NAMES = {code: name for name, code in AREA_CODES.items()}
# The default sizes of the areas that are not data blocks, in bytes (T and C:
# how many timers and counters, two bytes each). sis.areas overrides them.
AREA_SIZES = {"I": 128, "Q": 128, "M": 256, "T": 64, "C": 64}

# The transport size of a request item (the data type of an S7 ANY pointer),
# and the size of one element of it in bytes.
TS_BIT, TS_BYTE, TS_CHAR, TS_WORD, TS_INT, TS_DWORD, TS_DINT, TS_REAL = range(1, 9)
TS_COUNTER, TS_TIMER = 0x1C, 0x1D
ITEM_SIZES = {TS_BIT: 1, TS_BYTE: 1, TS_CHAR: 1, TS_WORD: 2, TS_INT: 2, TS_DWORD: 4,
              TS_DINT: 4, TS_REAL: 4, TS_COUNTER: 2, TS_TIMER: 2}
ITEM_TYPE_NAMES = {TS_BIT: "BIT", TS_BYTE: "BYTE", TS_CHAR: "CHAR", TS_WORD: "WORD",
                   TS_INT: "INT", TS_DWORD: "DWORD", TS_DINT: "DINT", TS_REAL: "REAL",
                   TS_COUNTER: "COUNTER", TS_TIMER: "TIMER"}

# The transport size of a data item (in a read answer or a write request):
# 0x03, 0x04 and 0x05 carry their length in bits, 0x06, 0x07 and 0x09 in bytes.
DTS_NULL, DTS_BIT, DTS_BYTE, DTS_INT, DTS_DINT, DTS_REAL, DTS_OCTET = 0x00, 0x03, 0x04, 0x05, 0x06, 0x07, 0x09
DTS_BIT_LENGTHS = (DTS_BIT, DTS_BYTE, DTS_INT)
DTS_BYTE_LENGTHS = (DTS_DINT, DTS_REAL, DTS_OCTET)
# The data transport size a read answer gives each item transport size.
READ_DATA_TS = {TS_BIT: DTS_BIT, TS_BYTE: DTS_BYTE, TS_CHAR: DTS_BYTE, TS_WORD: DTS_BYTE,
                TS_INT: DTS_INT, TS_DWORD: DTS_BYTE, TS_DINT: DTS_BYTE, TS_REAL: DTS_REAL,
                TS_COUNTER: DTS_OCTET, TS_TIMER: DTS_OCTET}

# Item return codes.
RC_SUCCESS = 0xFF
RC_ACCESS = 0x03          # object access not allowed
RC_ADDRESS = 0x05         # address out of range
RC_TYPE = 0x06            # data type not supported
RC_INCONSISTENT = 0x07    # data type inconsistent
RC_NO_OBJECT = 0x0A       # object does not exist

# The types an s7 block in config/facility.yaml may name: size in bytes and
# struct format (BOOL is a bit in its byte).
TYPES = {"BOOL": (1, None), "BYTE": (1, ">B"), "INT": (2, ">h"), "WORD": (2, ">H"),
         "DINT": (4, ">i"), "DWORD": (4, ">I"), "REAL": (4, ">f")}
INTEGER_LIMITS = {"BYTE": (0, 0xFF), "INT": (-0x8000, 0x7FFF), "WORD": (0, 0xFFFF),
                  "DINT": (-0x80000000, 0x7FFFFFFF), "DWORD": (0, 0xFFFFFFFF)}
FLOAT32_MAX = 3.4028234663852886e38

# An S7 analog input module: 0 to 27648 counts over the measuring range, an
# overrange up to 32511 and an underrange down to -4864; beyond them it reports
# 32767 (overflow) or -32768 (underflow).
RAW_SPAN = 27648
RAW_OVERRANGE = 32511
RAW_UNDERRANGE = -4864
RAW_OVERFLOW = 32767
RAW_UNDERFLOW = -32768


def area_name(area):
    """"DB", "I", "Q", "M", "C" or "T" for an area given by name or code."""
    if isinstance(area, str):
        name = area.upper()
        if name in AREA_CODES:
            return name
        raise ValueError("unknown S7 area %r" % area)
    if area in AREA_NAMES:
        return AREA_NAMES[area]
    raise ValueError("unknown S7 area %r" % (area,))


def clamp_int(type_name, value):
    """An integer as an INT, WORD, DINT, DWORD or BYTE holds it: limited to
    its range, a value that is not a number as 0."""
    low, high = INTEGER_LIMITS[type_name]
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0
    if math.isnan(number):
        return 0
    if number >= high:
        return high
    if number <= low:
        return low
    return int(math.floor(number + 0.5))


def as_float32(value):
    """A number as a REAL holds it: IEEE 754 single precision, a finite
    value beyond its range as an infinity of the same sign."""
    number = float(value)
    if math.isfinite(number) and abs(number) > FLOAT32_MAX:
        number = math.copysign(math.inf, number)
    return struct.unpack(">f", struct.pack(">f", number))[0]


def encode_value(type_name, value):
    """The bytes of a value of an s7 type other than BOOL, big-endian."""
    size, fmt = TYPES[type_name]
    if fmt is None:
        raise ValueError("a BOOL is a bit, not bytes")
    if type_name == "REAL":
        return struct.pack(fmt, as_float32(value))
    return struct.pack(fmt, clamp_int(type_name, value))


def decode_value(type_name, data):
    """A value of an s7 type other than BOOL from its bytes."""
    size, fmt = TYPES[type_name]
    if fmt is None or len(data) != size:
        raise ValueError("%d bytes are not a %s" % (len(data), type_name))
    return struct.unpack(fmt, bytes(data))[0]


def to_counts(value, low, high):
    """A field signal as an analog input module's INT counts: 0 to 27648 over
    low to high, rounded half up, then the over- and underrange, and 32767 above
    it or for a signal that is not a number, -32768 below."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return RAW_OVERFLOW
    if math.isnan(number) or number == math.inf:
        return RAW_OVERFLOW
    if number == -math.inf:
        return RAW_UNDERFLOW
    counts = math.floor((number - low) / (high - low) * RAW_SPAN + 0.5)
    if counts > RAW_OVERRANGE:
        return RAW_OVERFLOW
    if counts < RAW_UNDERRANGE:
        return RAW_UNDERFLOW
    return int(counts)


def from_counts(counts, low, high):
    """The signal an analog input word stands for: infinity for overflow
    (32767) and minus infinity for underflow (-32768)."""
    if counts >= RAW_OVERFLOW:
        return math.inf
    if counts <= RAW_UNDERFLOW:
        return -math.inf
    return low + counts * (high - low) / RAW_SPAN


# -- the address map ---------------------------------------------------------

Location = namedtuple("Location", "area db offset bit type")


def _location(spec):
    area = area_name(spec["area"])
    return Location(area, spec.get("db") if area == "DB" else None, int(spec["offset"]),
                    spec.get("bit") if spec["type"] == "BOOL" else None, spec["type"])


def location_size(loc):
    return TYPES[loc.type][0]


def format_address(loc):
    """The S7 address of a location as STEP 7 writes it: DB1.DBD0, DB1.DBX20.0,
    Q0.1, IW64, MB3."""
    if loc.area == "DB":
        if loc.type == "BOOL":
            return "DB%d.DBX%d.%d" % (loc.db, loc.offset, loc.bit)
        letter = {1: "B", 2: "W", 4: "D"}[location_size(loc)]
        return "DB%d.DB%s%d" % (loc.db, letter, loc.offset)
    if loc.type == "BOOL":
        return "%s%d.%d" % (loc.area, loc.offset, loc.bit)
    letter = {1: "B", 2: "W", 4: "D"}[location_size(loc)]
    return "%s%s%d" % (loc.area, letter, loc.offset)


def put_location(buf, start, loc, value):
    """Write value into buf (which holds the area from byte start) at loc."""
    at = loc.offset - start
    if loc.type == "BOOL":
        mask = 1 << loc.bit
        if value:
            buf[at] |= mask
        else:
            buf[at] &= ~mask & 0xFF
    else:
        buf[at:at + location_size(loc)] = encode_value(loc.type, value)


def get_location(buf, start, loc):
    at = loc.offset - start
    if loc.type == "BOOL":
        return (buf[at] >> loc.bit) & 1
    return decode_value(loc.type, buf[at:at + location_size(loc)])


class S7Map:
    """Where SIS-01 holds each point, from config/facility.yaml's points and
    sis section. Areas are named "DB", "I", "Q", "M" (codes are accepted too);
    db is the data block's number, or None outside a DB."""

    def __init__(self, points, sis_cfg):
        sis_cfg = sis_cfg or {}
        self.config = {p["name"]: p for p in points}
        self.blocks = list(sis_cfg.get("blocks") or [])
        self.db_lengths = {int(b["number"]): int(b["length"]) for b in self.blocks
                           if b.get("type") == "DB"}
        areas = dict(AREA_SIZES)
        areas.update({k: int(v) for k, v in (sis_cfg.get("areas") or {}).items()})
        self.area_sizes = areas
        self.points = {}        # name -> Location, in config order
        self.raw = {}           # name -> Location of its analog input word
        for point in points:
            spec = point.get("s7")
            if not spec:
                continue
            self.points[point["name"]] = _location(spec)
            if spec.get("raw"):
                self.raw[point["name"]] = _location(spec["raw"])

    # -- addresses

    def area_length(self, area, db=None):
        """The size of an area in bytes (a DB's length), or None if there is
        no such DB. T and C are counted in timers and counters."""
        area = area_name(area)
        if area == "DB":
            return self.db_lengths.get(db)
        return self.area_sizes.get(area)

    def address(self, name):
        """"DB1.DBD0 REAL", "Q0.1 BOOL": where a point lives, with its type."""
        loc = self.points[name]
        return "%s %s" % (format_address(loc), loc.type)

    def raw_address(self, name):
        """"IW64 INT" for a sensor's analog input word, or None."""
        loc = self.raw.get(name)
        return None if loc is None else "%s %s" % (format_address(loc), loc.type)

    def location(self, name):
        return self.points[name]

    # -- images

    def _default(self, name):
        return self.config[name].get("default", 0)

    def images(self, values, field=None):
        """The bytes SIS-01's memory holds for values ({point: value}) and the
        field signals of the sensors with a raw word ({point: value}): each DB
        at its length and the I and Q areas, keyed ("DB", number), ("I", None)
        and ("Q", None). A point missing from values takes its default; a raw
        word missing from field takes the point's value."""
        values = values or {}
        field = field or {}
        images = {("DB", n): bytearray(length) for n, length in self.db_lengths.items()}
        images[("I", None)] = bytearray(self.area_sizes["I"])
        images[("Q", None)] = bytearray(self.area_sizes["Q"])
        for name, loc in self.points.items():
            key = (loc.area, loc.db)
            if key in images:
                value = values.get(name)
                put_location(images[key], 0, loc, self._default(name) if value is None else value)
        for name, loc in self.raw.items():
            signal = field.get(name)
            if signal is None:
                signal = values.get(name, self._default(name))
            low, high = self.display(name)
            put_location(images[("I", None)], 0, loc, to_counts(signal, low, high))
        return images

    def display(self, name):
        display = self.config[name].get("display") or [0, 100]
        return float(display[0]), float(display[1])

    def decode(self, area, db, start, data):
        """{point: value} for every point wholly inside data, which holds the
        area (or DB) from byte start. BOOL as 0 or 1, REAL as a float, the
        integer types as int. The analog input words are decode_raw's."""
        area = area_name(area)
        end = start + len(data)
        out = {}
        for name, loc in self.points.items():
            if loc.area != area or (area == "DB" and loc.db != db):
                continue
            if loc.offset >= start and loc.offset + location_size(loc) <= end:
                out[name] = get_location(data, start, loc)
        return out

    def decode_raw(self, start, data):
        """{sensor: (counts, value)} for every analog input word wholly inside
        data, which holds the I area from byte start. value is the signal the
        counts stand for (infinity for overflow, minus infinity for underflow)."""
        end = start + len(data)
        out = {}
        for name, loc in self.raw.items():
            if loc.offset >= start and loc.offset + 2 <= end:
                counts = get_location(data, start, loc)
                low, high = self.display(name)
                out[name] = (counts, from_counts(counts, low, high))
        return out

    def points_in(self, area, db, start, length):
        """The points whose bytes overlap start to start + length in an area
        (or DB), in address order: what a write of those bytes touches."""
        area = area_name(area)
        end = start + length
        found = []
        for name, loc in self.points.items():
            if loc.area != area or (area == "DB" and loc.db != db):
                continue
            if loc.offset < end and loc.offset + location_size(loc) > start:
                found.append((loc.offset, loc.bit or 0, name))
        return [name for _, _, name in sorted(found)]


# -- time ----------------------------------------------------------------------

S7_EPOCH = datetime(1984, 1, 1, tzinfo=timezone.utc)


def _utc(when):
    if isinstance(when, datetime):
        return when if when.tzinfo else when.replace(tzinfo=timezone.utc)
    return datetime.fromtimestamp(float(when), timezone.utc)


def parse_program_date(text):
    """sis.program_date ("2026-03-14 09:12:00", UTC) as a POSIX time."""
    return datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()


def bcd(value):
    return ((value // 10) << 4) | (value % 10)


def from_bcd(byte):
    high, low = byte >> 4, byte & 0x0F
    if high > 9 or low > 9:
        raise ValueError("0x%02x is not BCD" % byte)
    return high * 10 + low


def s7_weekday(dt):
    """1 Sunday to 7 Saturday."""
    return dt.isoweekday() % 7 + 1


def timestamp6(when):
    """S7's 6-byte time of a block: milliseconds since midnight (4 bytes) and
    days since 1984-01-01 (2 bytes)."""
    dt = _utc(when)
    days = (dt.date() - S7_EPOCH.date()).days
    ms = ((dt.hour * 60 + dt.minute) * 60 + dt.second) * 1000 + dt.microsecond // 1000
    return struct.pack(">IH", ms, max(0, min(days, 0xFFFF)))


def parse_timestamp6(data):
    ms, days = struct.unpack(">IH", bytes(data[:6]))
    return (S7_EPOCH + timedelta(days=days, milliseconds=ms)).timestamp()


def date_and_time(when):
    """An S7 DATE_AND_TIME: eight BCD bytes, UTC. The year has two digits (90
    to 99 the 1990s, 00 to 89 the 2000s); the last byte holds the millisecond's
    units digit and the weekday (1 Sunday)."""
    dt = _utc(when)
    ms = dt.microsecond // 1000
    return bytes([bcd(dt.year % 100), bcd(dt.month), bcd(dt.day), bcd(dt.hour),
                  bcd(dt.minute), bcd(dt.second), bcd(ms // 10),
                  ((ms % 10) << 4) | s7_weekday(dt)])


def parse_date_and_time(data):
    data = bytes(data[:8])
    year = from_bcd(data[0])
    year += 2000 if year < 90 else 1900
    ms = from_bcd(data[6]) * 10 + (data[7] >> 4)
    dt = datetime(year, from_bcd(data[1]), from_bcd(data[2]), from_bcd(data[3]),
                  from_bcd(data[4]), from_bcd(data[5]), ms * 1000, tzinfo=timezone.utc)
    return dt.timestamp()


def clock_bytes(when):
    """The ten bytes of a read clock answer: 0, the century, then year, month,
    day, hour, minute and second, the milliseconds (three digits) and the
    weekday, BCD, UTC."""
    dt = _utc(when)
    ms = dt.microsecond // 1000
    return bytes([0x00, bcd(dt.year // 100), bcd(dt.year % 100), bcd(dt.month), bcd(dt.day),
                  bcd(dt.hour), bcd(dt.minute), bcd(dt.second), bcd(ms // 10),
                  ((ms % 10) << 4) | s7_weekday(dt)])


# -- MC7 blocks ----------------------------------------------------------------

# Block kinds: the type byte a request names it by, the MC7 subblock type and
# the language of SIS-01's blocks of that kind (5 DB, 1 STL).
BLOCK_KINDS = {"OB": (0x38, 0x08), "DB": (0x41, 0x0A), "SDB": (0x42, 0x0B), "FC": (0x43, 0x0C),
               "SFC": (0x44, 0x0D), "FB": (0x45, 0x0E), "SFB": (0x46, 0x0F)}
BLOCK_BY_TYPE = {code: kind for kind, (code, _) in BLOCK_KINDS.items()}
BLOCK_BY_SUBTYPE = {sub: kind for kind, (_, sub) in BLOCK_KINDS.items()}
LANGUAGES = {"DB": 0x05, "OB": 0x01}
# The order list blocks answers in (python-snap7 needs exactly these seven).
LIST_ORDER = ("OB", "FB", "FC", "DB", "SDB", "SFC", "SFB")
MC7_HEADER = 36
MC7_FOOTER = 36
BLOCK_VERSION = 0x10
BLOCK_ATTRIBUTE = 0x01
OB1_BODY = b"\x65\x00"     # MC7's block end


def checksum(body):
    """The block checksum of this lab: the low 16 bits of the CRC-32 of the
    body (the real algorithm is not public)."""
    return zlib.crc32(bytes(body)) & 0xFFFF


def _name8(text):
    return str(text or "").encode("ascii", "replace")[:8].ljust(8, b"\x00")


def build_block(kind, number, body, author="", family="", name="", code_time=0.0,
                interface_time=None, version=BLOCK_VERSION):
    """A block as it is uploaded and downloaded: the 36-byte header, the body
    (a DB's bytes, OB1's block end) and the 36-byte footer."""
    body = bytes(body)
    total = MC7_HEADER + len(body) + MC7_FOOTER
    stamp = timestamp6(code_time)
    istamp = timestamp6(code_time if interface_time is None else interface_time)
    header = (b"\x70\x70" + bytes([0x01, BLOCK_ATTRIBUTE, LANGUAGES.get(kind, 0x01),
                                   BLOCK_KINDS[kind][1]])
              + struct.pack(">HI", number, total) + bytes(4) + stamp + istamp + bytes(6)
              + struct.pack(">H", len(body)))
    footer = (_name8(author) + _name8(family) + _name8(name) + bytes([version])
              + struct.pack(">H", checksum(body)))
    return header + body + footer.ljust(MC7_FOOTER, b"\x00")


def parse_block(data):
    """The parts of an MC7 block, or ValueError if it is not one: its kind,
    number, language, body, load memory length and the names in its footer."""
    data = bytes(data)
    if len(data) < MC7_HEADER + MC7_FOOTER:
        raise ValueError("a block is at least %d bytes" % (MC7_HEADER + MC7_FOOTER))
    if data[0:2] != b"\x70\x70":
        raise ValueError("not an MC7 block (no 0x7070)")
    kind = BLOCK_BY_SUBTYPE.get(data[5])
    if kind is None:
        raise ValueError("unknown block type 0x%02x" % data[5])
    number, total = struct.unpack(">HI", data[6:12])
    body_length = struct.unpack(">H", data[34:36])[0]
    if total != len(data) or MC7_HEADER + body_length + MC7_FOOTER != len(data):
        raise ValueError("the block's lengths do not agree")
    body = data[MC7_HEADER:MC7_HEADER + body_length]
    footer = data[MC7_HEADER + body_length:]
    return {"kind": kind, "number": number, "language": data[4], "body": body,
            "load_length": total, "code_time": parse_timestamp6(data[16:22]),
            "interface_time": parse_timestamp6(data[22:28]),
            "author": footer[0:8].rstrip(b"\x00").decode("ascii", "replace"),
            "family": footer[8:16].rstrip(b"\x00").decode("ascii", "replace"),
            "name": footer[16:24].rstrip(b"\x00").decode("ascii", "replace"),
            "version": footer[24], "checksum": struct.unpack(">H", footer[25:27])[0]}


def block_info(kind, number, block):
    """The 78 bytes block info answers for a block (python-snap7 refuses any
    other length)."""
    parts = parse_block(block)
    body = parts["body"]
    data = (bytes([0x01, BLOCK_KINDS[kind][0]]) + struct.pack(">HH", 74, 0) + b"pp" + b"\x00"
            + bytes([BLOCK_ATTRIBUTE, parts["language"], BLOCK_KINDS[kind][1]])
            + struct.pack(">HI", number, parts["load_length"]) + bytes(4)
            + bytes(block[16:22]) + bytes(block[22:28]) + bytes(6)
            + struct.pack(">H", len(body))
            + bytes(block[MC7_HEADER + len(body):MC7_HEADER + len(body) + 24])
            + bytes([parts["version"], 0]) + struct.pack(">H", parts["checksum"]) + bytes(8))
    assert len(data) == 78
    return data


def block_address(kind, number, filesystem):
    """The 9-byte name a block goes by in upload and download: _0, the type's
    character (A for DB, 8 for OB), five digits and the file system (A active,
    P passive)."""
    return b"_0" + bytes([BLOCK_KINDS[kind][0]]) + ("%05d" % number).encode("ascii") + filesystem


def parse_block_address(name):
    """(kind, number, filesystem) from a 9-byte block name, or None."""
    name = bytes(name)
    if len(name) != 9 or name[0:2] != b"_0":
        return None
    kind = BLOCK_BY_TYPE.get(name[2])
    digits = name[3:8]
    if kind is None or not digits.isdigit():
        return None
    return kind, int(digits), name[8:9]


# -- SZL -------------------------------------------------------------------------

class SzlError(Exception):
    """An SZL id or index SIS-01 does not answer (0xD401)."""

    code = 0xD401


# The SZL ids answered, as SZL 0x0000 lists them (the 0x0Fxx header-only forms
# are answered too, and not listed).
SZL_IDS = (0x0000, 0x0011, 0x0111, 0x001C, 0x011C, 0x0424, 0x0074, 0x0019, 0x0174,
           0x0131, 0x0132, 0x0232, 0x00A0, 0x01A0)
# The record length of each list, for the 0x0Fxx header-only answers.
SZL_RECORD_LENGTHS = {0x00: 2, 0x11: 28, 0x1C: 34, 0x24: 20, 0x74: 4, 0x19: 4, 0x31: 40,
                      0x32: 40, 0xA0: 20}
MODE_NIBBLES = {"RUN": 0x08, "STOP": 0x04, "STARTUP": 0x05}
MODE_COLD_STARTUP = 0x06
KEY_LEVELS = {"PROGRAM": 1, "REMOTE": 2, "RUN": 3}
# bart_sch, the mode selector's position as SZL 0x0232 reports it: RUN 1,
# RUN-P 2, STOP 3; 0 (undefined) for the vendor's REMOTE position.
KEY_BART = {"RUN": 1, "PROGRAM": 2, "REMOTE": 0}
BART_STOP = 3


def _text(value, length, pad=b"\x00"):
    return str(value or "").encode("ascii", "replace")[:length].ljust(length, pad)


def szl_0011_records(sis_cfg):
    """SZL 0x0011's three 28-byte records: index, MlfB (20), BGTyp, Ausbg,
    Ausbe. nmap's s7-info reads them at fixed offsets: the byte after the
    order number (BGTyp's high byte, 0) ends the string it reads."""
    order = _text(sis_cfg.get("order_number"), 20, b" ")
    hardware = int(sis_cfg.get("hardware_version") or 0) & 0xFFFF
    firmware = (list(sis_cfg.get("firmware") or []) + [0, 0, 0])[:3]
    module = struct.pack(">H", 0x0001) + order + struct.pack(">HHH", 0x00C0, 0, hardware)
    basic = struct.pack(">H", 0x0006) + order + struct.pack(">HHH", 0x00C0, 0, hardware)
    fw = (struct.pack(">H", 0x0007) + b" " * 20 + struct.pack(">H", 0x00C0)
          + bytes([ord("V"), firmware[0] & 0xFF, firmware[1] & 0xFF, firmware[2] & 0xFF]))
    return [module, basic, fw]


def szl_001c_records(sis_cfg):
    """SZL 0x001C's 34-byte records, index then 32 bytes, in index order.
    There is no index 6, as on real CPUs: python-snap7's get_cpu_info reads the
    sixth record as the module type (index 7)."""
    def rec(index, payload):
        return struct.pack(">H", index) + payload

    manufacturer = int(sis_cfg.get("manufacturer_id") or 0) & 0xFFFF
    return [
        rec(1, _text(sis_cfg.get("system_name"), 32)),
        rec(2, _text(sis_cfg.get("module_name"), 32)),
        rec(3, _text(sis_cfg.get("plant_id"), 32)),
        rec(4, _text(sis_cfg.get("copyright"), 32)),
        rec(5, _text(sis_cfg.get("serial_number"), 32)),
        rec(7, _text(sis_cfg.get("module_type"), 32)),
        rec(8, _text(sis_cfg.get("memory_card_serial"), 32)),
        rec(9, struct.pack(">HHH", manufacturer, 0, 0) + bytes(26)),
        rec(10, bytes(32)),
        rec(11, _text(sis_cfg.get("location"), 32)),
    ]


def szl_0424_record(state):
    """SZL 0x0424: the last mode change. bzu-id carries the current mode in
    its low nibble (8 RUN, 4 STOP, 5 STARTUP after a warm restart, 6 after a
    cold one) and 0 in its high nibble."""
    mode = state.get("mode", "RUN")
    nibble = MODE_NIBBLES.get(mode, 0x04)
    if mode == "STARTUP":
        for entry in state.get("diagnostic") or []:
            if entry.get("id") == 0x4301:
                if entry.get("info1") == 3:
                    nibble = MODE_COLD_STARTUP
                break
    return (struct.pack(">HBB", int(state.get("mode_event") or 0x4302) & 0xFFFF, 0xFF, nibble)
            + bytes(4) + bytes(4) + date_and_time(state.get("mode_time") or 0.0))


def led_records(state, leds_cfg):
    """A 4-byte record for each LED with an SZL id, in sis.leds order: the id
    (high byte 0, a standard CPU), on, blink (0 steady, 1 2 Hz, 2 0.5 Hz)."""
    leds = state.get("leds") or {}
    records = []
    for led in leds_cfg or []:
        if led.get("id") is None:
            continue
        on, blink = (tuple(leds.get(led["name"]) or (0, 0)) + (0, 0))[:2]
        records.append(struct.pack(">HBB", int(led["id"]) & 0xFF, 1 if on else 0, int(blink or 0) & 0xFF))
    return records


def protection_record(state):
    """SZL 0x0232 index 4: index, sch_schal, sch_par, sch_rel, bart_sch,
    anl_sch. The level rises with what the key refuses: 1 PROGRAM, 2 REMOTE,
    3 RUN; no password (sch_par 0); bart_sch 3 with the CPU switch at STOP."""
    key = state.get("key", "REMOTE")
    level = KEY_LEVELS.get(key, 3)
    bart = BART_STOP if state.get("cpu_switch") == "STOP" else KEY_BART.get(key, 0)
    return struct.pack(">HHHHHH", 0x0004, level, 0, level, bart, 0) + bytes(28)


def comm_record(max_pdu, max_connections):
    """SZL 0x0131 index 1: communication capabilities (python-snap7's
    get_cp_info): index, max PDU, max connections, MPI rate, bus rate."""
    return struct.pack(">HHHII", 0x0001, max_pdu, max_connections, 187500, 0) + bytes(26)


def diagnostic_record(entry):
    """One diagnostic buffer entry: the 20-byte S7 record. The CPU's own mode
    events (0x43xx) have priority class and OB 0xFF, the program's 1 and 1."""
    event = int(entry.get("id") or 0) & 0xFFFF
    own = (event >> 8) == 0x43
    return (struct.pack(">HBBHHI", event, 0xFF if own else 1, 0xFF if own else 1, 0,
                        int(entry.get("info1") or 0) & 0xFFFF, int(entry.get("info2") or 0) & 0xFFFFFFFF)
            + date_and_time(entry.get("time") or 0.0))


def szl_answer(szl_id, index, state, sis_cfg, max_pdu=480, max_connections=16):
    """The records SIS-01 answers for an SZL id and index:
    (record_length, records, count), count being the number the header gives
    (for the 0x0Fxx forms, the list's count with no records). state is
    Plant.sis_state(). SzlError for an id or index SIS-01 does not answer."""
    if szl_id & 0xFF00 == 0x0F00:
        list_id = szl_id & 0x00FF
        if list_id not in SZL_RECORD_LENGTHS:
            raise SzlError()
        base = list_id
        if list_id == 0x24:
            base = 0x0424
        elif list_id == 0x32:
            base = 0x0232
        elif list_id == 0x31:
            base = 0x0131
        default_index = {0x0131: 1, 0x0232: 4}.get(base, 0)
        length, records, count = szl_answer(base, default_index, state, sis_cfg, max_pdu, max_connections)
        return length, [], count
    if szl_id == 0x0000 and index == 0:
        records = [struct.pack(">H", i) for i in SZL_IDS]
        return 2, records, len(records)
    if szl_id == 0x0011:
        records = szl_0011_records(sis_cfg)
        return 28, records, len(records)
    if szl_id == 0x0111:
        for record in szl_0011_records(sis_cfg):
            if struct.unpack(">H", record[:2])[0] == index:
                return 28, [record], 1
        raise SzlError()
    if szl_id == 0x001C:
        records = szl_001c_records(sis_cfg)
        return 34, records, len(records)
    if szl_id == 0x011C:
        for record in szl_001c_records(sis_cfg):
            if struct.unpack(">H", record[:2])[0] == index:
                return 34, [record], 1
        raise SzlError()
    if szl_id == 0x0424 and index == 0:
        return 20, [szl_0424_record(state)], 1
    if szl_id in (0x0074, 0x0019) and index == 0:
        records = led_records(state, sis_cfg.get("leds"))
        return 4, records, len(records)
    if szl_id == 0x0174:
        for record in led_records(state, sis_cfg.get("leds")):
            if struct.unpack(">H", record[:2])[0] == index:
                return 4, [record], 1
        raise SzlError()
    if szl_id == 0x0131 and index == 1:
        return 40, [comm_record(max_pdu, max_connections)], 1
    if szl_id in (0x0132, 0x0232) and index == 4:
        return 40, [protection_record(state)], 1
    if szl_id == 0x00A0 and index == 0:
        records = [diagnostic_record(e) for e in state.get("diagnostic") or []]
        return 20, records, len(records)
    if szl_id == 0x01A0:
        records = [diagnostic_record(e) for e in (state.get("diagnostic") or [])[:index]]
        return 20, records, len(records)
    raise SzlError()


def parse_led_records(records):
    """{led_id: (on, blink)} from SZL 0x0074 records."""
    out = {}
    for record in records:
        led_id, on, blink = struct.unpack(">HBB", bytes(record[:4]))
        out[led_id] = (on, blink)
    return out


def parse_protection(record):
    """SZL 0x0232 index 4's record as a dict."""
    _, schal, par, rel, bart, anl = struct.unpack(">HHHHHH", bytes(record[:12]))
    return {"sch_schal": schal, "sch_par": par, "sch_rel": rel, "bart_sch": bart, "anl_sch": anl}


def parse_mode(record):
    """"RUN", "STARTUP" or "STOP" from SZL 0x0424's record."""
    nibble = record[3] & 0x0F
    if nibble == 0x08:
        return "RUN"
    if nibble in (0x05, 0x06, 0x07):
        return "STARTUP"
    return "STOP"


def parse_diagnostic(record):
    """One diagnostic buffer record as {"id", "info1", "info2", "time"}."""
    event, _, _, _, info1, info2 = struct.unpack(">HBBHHI", bytes(record[:12]))
    try:
        when = parse_date_and_time(record[12:20])
    except ValueError:
        when = None
    return {"id": event, "info1": info1, "info2": info2, "time": when}


# -- framing -------------------------------------------------------------------

TPKT_VERSION = 3
TPKT_MAX = 4 + 1024 + 3
COTP_CR, COTP_CC, COTP_DR, COTP_DC, COTP_DT, COTP_ER = 0xE0, 0xD0, 0x80, 0xC0, 0xF0, 0x70
COTP_TPDU_SIZE, COTP_CALLING, COTP_CALLED = 0xC0, 0xC1, 0xC2
COTP_EOT = 0x80
S7_PROTOCOL_ID = 0x32
ROSCTR_JOB, ROSCTR_ACK, ROSCTR_ACK_DATA, ROSCTR_USERDATA = 0x01, 0x02, 0x03, 0x07

# Job functions.
FN_CPU_SERVICES = 0x00
FN_READ_VAR, FN_WRITE_VAR = 0x04, 0x05
FN_REQUEST_DOWNLOAD, FN_DOWNLOAD_BLOCK, FN_DOWNLOAD_ENDED = 0x1A, 0x1B, 0x1C
FN_START_UPLOAD, FN_UPLOAD, FN_END_UPLOAD = 0x1D, 0x1E, 0x1F
FN_PI_SERVICE, FN_PLC_STOP = 0x28, 0x29
FN_SETUP = 0xF0

# Userdata groups.
UD_BLOCK, UD_SZL, UD_SECURITY, UD_TIME = 0x03, 0x04, 0x05, 0x07
UD_REQUEST_METHOD, UD_ANSWER_METHOD = 0x11, 0x12


class FrameError(ValueError):
    """Bytes that are not the S7 PDU or TPDU they claim to be."""


def tpkt(payload):
    return struct.pack(">BBH", TPKT_VERSION, 0, len(payload) + 4) + bytes(payload)


def cotp_dt(data, last=True):
    return bytes([0x02, COTP_DT, COTP_EOT if last else 0x00]) + bytes(data)


def cotp_params(raw):
    """{code: value} from the variable part of a CR or CC."""
    params = {}
    at = 0
    while at + 2 <= len(raw):
        code, length = raw[at], raw[at + 1]
        if at + 2 + length > len(raw):
            raise FrameError("truncated COTP parameter")
        params[code] = bytes(raw[at + 2:at + 2 + length])
        at += 2 + length
    if at != len(raw):
        raise FrameError("trailing byte in the COTP parameters")
    return params


def cotp_cr(src_ref, calling, called, tpdu_size=0x0A):
    """A connection request with the calling and called TSAPs (two bytes
    each) and the TPDU size code (None for none)."""
    params = (bytes([COTP_CALLING, 2]) + struct.pack(">H", calling)
              + bytes([COTP_CALLED, 2]) + struct.pack(">H", called))
    if tpdu_size is not None:
        params += bytes([COTP_TPDU_SIZE, 1, tpdu_size])
    fixed = struct.pack(">BHHB", COTP_CR, 0, src_ref, 0)
    return bytes([len(fixed) + len(params)]) + fixed + params


def s7_pdu(rosctr, ref, param=b"", data=b"", error=None):
    """An S7 PDU: Job and Userdata have a 10-byte header, Ack and Ack_Data a
    12-byte one with the error class and code (error, 16 bits)."""
    header = struct.pack(">BBHHHH", S7_PROTOCOL_ID, rosctr, 0, ref & 0xFFFF, len(param), len(data))
    if rosctr in (ROSCTR_ACK, ROSCTR_ACK_DATA):
        header += struct.pack(">H", (error or 0) & 0xFFFF)
    return header + bytes(param) + bytes(data)


S7Pdu = namedtuple("S7Pdu", "rosctr ref error param data")


def parse_pdu(pdu):
    """The parts of an S7 PDU, or FrameError: the header's lengths must match
    the PDU exactly."""
    pdu = bytes(pdu)
    if len(pdu) < 10 or pdu[0] != S7_PROTOCOL_ID:
        raise FrameError("not an S7 PDU")
    rosctr = pdu[1]
    ref, plen, dlen = struct.unpack(">HHH", pdu[4:10])
    at, error = 10, 0
    if rosctr in (ROSCTR_ACK, ROSCTR_ACK_DATA):
        if len(pdu) < 12:
            raise FrameError("short Ack header")
        error = struct.unpack(">H", pdu[10:12])[0]
        at = 12
    if at + plen + dlen != len(pdu):
        raise FrameError("the S7 header's lengths do not match the PDU")
    return S7Pdu(rosctr, ref, error, pdu[at:at + plen], pdu[at + plen:])


def userdata_param(group, subfunction, sequence=0, method=UD_REQUEST_METHOD, answer=False,
                   data_ref=0, last=0, error=0):
    """A Userdata parameter: 8 bytes for a request (method 0x11), 12 for an
    answer or a follow-up (method 0x12), which add the data unit reference,
    the last-data-unit flag and an error code."""
    type_group = (0x80 if answer else 0x40) | (group & 0x0F)
    if method == UD_REQUEST_METHOD and not answer:
        return bytes([0x00, 0x01, 0x12, 0x04, method, type_group, subfunction & 0xFF, sequence & 0xFF])
    return (bytes([0x00, 0x01, 0x12, 0x08, method, type_group, subfunction & 0xFF, sequence & 0xFF,
                   data_ref & 0xFF, last & 0xFF]) + struct.pack(">H", error & 0xFFFF))


Userdata = namedtuple("Userdata", "method kind group subfunction sequence data_ref last error")


def parse_userdata_param(param):
    """The fields of a Userdata parameter, or FrameError."""
    param = bytes(param)
    if len(param) < 8 or param[0] != 0x00 or param[2] != 0x12:
        raise FrameError("not a Userdata parameter")
    length = param[3]
    if length not in (4, 8) or len(param) != 4 + length:
        raise FrameError("bad Userdata parameter length")
    data_ref = last = error = 0
    if length == 8:
        data_ref, last = param[8], param[9]
        error = struct.unpack(">H", param[10:12])[0]
    return Userdata(param[4], param[5] >> 4, param[5] & 0x0F, param[6], param[7], data_ref, last, error)


def data_item(return_code, transport_size, payload, length=None):
    """A data item: return code, transport size, length (in bits for 0x03 to
    0x05 unless given), payload."""
    payload = bytes(payload)
    if length is None:
        length = len(payload) * 8 if transport_size in (DTS_BYTE, DTS_INT) else len(payload)
    return struct.pack(">BBH", return_code, transport_size, length) + payload


def data_byte_count(transport_size, length):
    """How many bytes a data item of this transport size and length holds, or
    None for a transport size a data item cannot have."""
    if transport_size in DTS_BIT_LENGTHS:
        return (length + 7) // 8
    if transport_size in DTS_BYTE_LENGTHS:
        return length
    return None


def item_spec(transport_size, count, db, area, address):
    """A request item (S7 ANY): 0x12, 0x0A, syntax 0x10, transport size,
    count, DB number, area, 3-byte address."""
    return (bytes([0x12, 0x0A, 0x10, transport_size]) + struct.pack(">HHB", count, db, area)
            + struct.pack(">I", address & 0xFFFFFF)[1:])
