# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The S7comm codec: data types, raw counts, the address map, time, MC7 blocks,
SZL records and framing (facility/s7.py)."""

import math
import os
import struct
import unittest
import zlib
from datetime import datetime, timezone

import yaml

from facility import config as fconfig
from facility import s7

REPO_CONFIG = os.path.join(os.path.dirname(__file__), "..", "..", "config", "facility.yaml")
SHIPPED_DB100 = "423400000002000540400000426400004100000000010003001e0708"
APPROVED_SIGNATURE = 0x0952ADB6


def load_config():
    """The shipped config as the S7 map reads it (the points and the sis
    section), without the plant's validation."""
    with open(REPO_CONFIG, "r", encoding="utf-8") as handle:
        cfg = yaml.safe_load(handle)
    fconfig.apply_defaults(cfg)
    return cfg


CFG = load_config()


def defaults():
    return {p["name"]: p["default"] for p in CFG["points"] if p.get("s7")}


class TypeTests(unittest.TestCase):
    def test_every_type_both_ways(self):
        cases = [("BYTE", 0, "00"), ("BYTE", 255, "ff"), ("INT", -1, "ffff"), ("INT", 32767, "7fff"),
                 ("INT", -32768, "8000"), ("WORD", 65535, "ffff"), ("WORD", 2, "0002"),
                 ("DINT", -2, "fffffffe"), ("DWORD", 0x0952ADB6, "0952adb6"),
                 ("REAL", 45.0, "42340000"), ("REAL", -1.5, "bfc00000")]
        for type_name, value, expected in cases:
            with self.subTest(type_name, value=value):
                self.assertEqual(s7.encode_value(type_name, value).hex(), expected)
                self.assertEqual(s7.decode_value(type_name, bytes.fromhex(expected)), value)

    def test_integers_are_limited_to_their_type(self):
        self.assertEqual(s7.encode_value("INT", 40000), s7.encode_value("INT", 32767))
        self.assertEqual(s7.encode_value("INT", -40000), s7.encode_value("INT", -32768))
        self.assertEqual(s7.encode_value("WORD", -3), b"\x00\x00")
        self.assertEqual(s7.encode_value("INT", 2.5), b"\x00\x03")     # half up
        self.assertEqual(s7.encode_value("INT", float("nan")), b"\x00\x00")

    def test_reals_not_a_number_and_infinities(self):
        self.assertTrue(math.isnan(s7.decode_value("REAL", s7.encode_value("REAL", float("nan")))))
        self.assertEqual(s7.decode_value("REAL", s7.encode_value("REAL", math.inf)), math.inf)
        self.assertEqual(s7.decode_value("REAL", s7.encode_value("REAL", -math.inf)), -math.inf)
        # beyond single precision: an infinity of the same sign, not an error
        self.assertEqual(s7.decode_value("REAL", s7.encode_value("REAL", 1e39)), math.inf)
        self.assertEqual(s7.decode_value("REAL", s7.encode_value("REAL", -1e39)), -math.inf)
        self.assertAlmostEqual(s7.as_float32(22.59), 22.59, places=5)

    def test_a_bool_is_a_bit_in_its_byte(self):
        buf = bytearray(2)
        loc = s7.Location("DB", 2, 1, 3, "BOOL")
        s7.put_location(buf, 0, loc, 1)
        self.assertEqual(buf, b"\x00\x08")
        self.assertEqual(s7.get_location(buf, 0, loc), 1)
        s7.put_location(buf, 0, loc, 0)
        self.assertEqual(buf, b"\x00\x00")
        with self.assertRaises(ValueError):
            s7.encode_value("BOOL", 1)

    def test_area_names(self):
        self.assertEqual(s7.area_name(0x84), "DB")
        self.assertEqual(s7.area_name("q"), "Q")
        with self.assertRaises(ValueError):
            s7.area_name(0x99)


class RawCountTests(unittest.TestCase):
    def test_counts_over_the_display_range(self):
        self.assertEqual(s7.to_counts(0.0, 0, 100), 0)
        self.assertEqual(s7.to_counts(100.0, 0, 100), 27648)
        self.assertEqual(s7.to_counts(50.0, 0, 100), 13824)
        self.assertEqual(s7.to_counts(22.59, 0, 100), 6246)     # TT-301A at rest
        self.assertEqual(s7.to_counts(22.09, 0, 100), 6107)
        self.assertEqual(s7.to_counts(22.39, 0, 100), 6190)
        self.assertEqual(s7.to_counts(12.5, 0, 25), 13824)      # AT-401

    def test_rounded_half_up(self):
        # over 0 to 27648 a count is one unit, so the half is exact
        self.assertEqual(s7.to_counts(10.5, 0, 27648), 11)
        self.assertEqual(s7.to_counts(10.49, 0, 27648), 10)
        self.assertEqual(s7.to_counts(-10.5, 0, 27648), -10)

    def test_the_limits(self):
        top = 100.0 * 32511 / 27648
        self.assertEqual(s7.to_counts(top, 0, 100), 32511)      # the overrange's end
        self.assertEqual(s7.to_counts(top + 0.01, 0, 100), 32767)
        bottom = -100.0 * 4864 / 27648
        self.assertEqual(s7.to_counts(bottom, 0, 100), -4864)
        self.assertEqual(s7.to_counts(bottom - 0.01, 0, 100), -32768)
        self.assertEqual(s7.to_counts(float("nan"), 0, 100), 32767)
        self.assertEqual(s7.to_counts(math.inf, 0, 100), 32767)
        self.assertEqual(s7.to_counts(-math.inf, 0, 100), -32768)
        self.assertEqual(s7.to_counts(None, 0, 100), 32767)

    def test_back_to_the_signal(self):
        self.assertAlmostEqual(s7.from_counts(6246, 0, 100), 22.591, places=3)
        self.assertEqual(s7.from_counts(32767, 0, 100), math.inf)
        self.assertEqual(s7.from_counts(-32768, 0, 100), -math.inf)
        self.assertAlmostEqual(s7.from_counts(13824, 0, 25), 12.5)


class MapTests(unittest.TestCase):
    def setUp(self):
        self.map = s7.S7Map(CFG["points"], CFG["sis"])

    def test_address_strings(self):
        cases = {"sis_tt301a": "DB1.DBD0 REAL", "sis_tahh301a": "DB1.DBX20.0 BOOL",
                 "sis_tda301c": "DB1.DBX20.7 BOOL", "sis_key": "DB1.DBW22 INT",
                 "sis_heartbeat": "DB1.DBW32 WORD", "sis_signature": "DB1.DBD34 DWORD",
                 "sif1_bypass": "DB2.DBX0.2 BOOL", "sis_command_result": "DB2.DBW2 INT",
                 "sif1_trip_point": "DB100.DBD0 REAL", "at401_force": "DB100.DBX28.4 BOOL",
                 "sif1_isolator_relay": "Q0.1 BOOL", "sif2_demand": "Q1.1 BOOL",
                 "sif1_bypass_lamp": "Q1.2 BOOL", "sif1_normal_lamp": "Q1.3 BOOL",
                 "sif2_bypass_lamp": "Q1.4 BOOL", "sif2_normal_lamp": "Q1.5 BOOL",
                 "suppression_pressure": "I0.0 BOOL"}
        for name, expected in cases.items():
            with self.subTest(name):
                self.assertEqual(self.map.address(name), expected)
        self.assertEqual(self.map.raw_address("sis_tt301a"), "IW64 INT")
        self.assertEqual(self.map.raw_address("sis_at401"), "IW72 INT")
        self.assertIsNone(self.map.raw_address("sis_key"))

    def test_lengths_from_the_sis_section(self):
        self.assertEqual(self.map.db_lengths, {1: 42, 2: 4, 100: 54})
        self.assertEqual(self.map.area_length("DB", 100), 54)
        self.assertIsNone(self.map.area_length("DB", 3))
        self.assertEqual(self.map.area_length("I"), 128)
        self.assertEqual(self.map.area_length(0x83), 256)
        self.assertEqual(self.map.area_length("T"), 64)

    def test_the_shipped_settings_and_their_signature(self):
        images = self.map.images(defaults())
        db100 = images[("DB", 100)]
        self.assertEqual(len(db100), 54)
        self.assertEqual(db100[:28].hex(), SHIPPED_DB100)
        self.assertEqual(zlib.crc32(bytes(db100[:28])), APPROVED_SIGNATURE)
        self.assertEqual(struct.unpack(">5f", db100[30:50]), (25.0, 25.0, 25.0, 20.0, 0.0))
        # AAH-401.SP after the forces, outside the signature: 2.0 %/m
        self.assertEqual(db100[50:54].hex(), "40000000")

    def test_the_outputs_at_rest(self):
        images = self.map.images(defaults())
        # XY-301A, XY-301B and SIS-01.HLTH energised in QB0, and in QB1 the
        # door's NORMAL lamps for both functions (Q1.3, Q1.5): Q 2328
        self.assertEqual(images[("Q", None)][:2].hex(), "2328")
        self.assertEqual(len(images[("Q", None)]), 128)
        self.assertEqual(images[("DB", 1)][22:24], b"\x00\x02")       # the key in REMOTE

    def test_raw_words_from_the_field(self):
        field = {"sis_tt301a": 22.59, "sis_tt301b": 22.09, "sis_tt301c": 22.39,
                 "sis_tt401": 18.4, "sis_at401": float("nan")}
        values = dict(defaults(), sis_tt301a=25.0)       # a force shows in DB1 only
        images = self.map.images(values, field)
        i_area = images[("I", None)]
        self.assertEqual(struct.unpack(">5h", i_area[64:74]), (6246, 6107, 6190, 5087, 32767))
        self.assertEqual(struct.unpack(">f", images[("DB", 1)][0:4])[0], 25.0)
        raw = self.map.decode_raw(64, i_area[64:74])
        self.assertEqual(raw["sis_tt301a"][0], 6246)
        self.assertAlmostEqual(raw["sis_tt301a"][1], 22.59, places=2)
        self.assertEqual(raw["sis_at401"], (32767, math.inf))
        self.assertEqual(self.map.decode_raw(65, i_area[65:70]).keys(), {"sis_tt301b", "sis_tt301c"})

    def test_decode_round_trip_and_only_whole_points(self):
        values = dict(defaults(), sif1_trip_point=150.0, sif1_votes=4, tt301b_force=1,
                      sis_heartbeat=65535, sis_signature=0xDEADBEEF)
        images = self.map.images(values)
        db100 = self.map.decode("DB", 100, 0, images[("DB", 100)])
        self.assertEqual(db100["sif1_trip_point"], 150.0)
        self.assertEqual(db100["sif1_votes"], 4)
        self.assertEqual(db100["tt301b_force"], 1)
        self.assertEqual(db100["tt301a_force"], 0)
        db1 = self.map.decode("DB", 1, 0, images[("DB", 1)])
        self.assertEqual(db1["sis_heartbeat"], 65535)
        self.assertEqual(db1["sis_signature"], 0xDEADBEEF)
        # bytes 2 to 7 hold SIF-1.VOTE and SIF-1.DLY whole, and half of two REALs
        part = self.map.decode("DB", 100, 2, images[("DB", 100)][2:8])
        self.assertEqual(sorted(part), ["sif1_delay", "sif1_votes"])
        self.assertEqual(self.map.decode("Q", None, 0, images[("Q", None)][:2])["sis_healthy"], 1)

    def test_points_in_a_written_range(self):
        self.assertEqual(self.map.points_in("DB", 2, 0, 1),
                         ["sif1_reset", "sif2_reset", "sif1_bypass", "sif2_bypass"])
        self.assertEqual(self.map.points_in("DB", 100, 2, 2), ["sif1_trip_point"])
        self.assertEqual(self.map.points_in("DB", 100, 0, 7),
                         ["sif1_trip_point", "sif1_votes", "sif1_delay"])
        self.assertEqual(self.map.points_in("DB", 100, 29, 1), [])     # the spare byte
        self.assertEqual(self.map.points_in("Q", None, 1, 1),
                         ["sis_bypassed", "sif2_demand", "sif1_bypass_lamp", "sif1_normal_lamp", "sif2_bypass_lamp",
                          "sif2_normal_lamp", "sup_predischarge_relay", "sup_released_relay"])
        self.assertEqual(self.map.points_in("DB", 100, 50, 4), ["sif2_smoke_alert"])
        self.assertEqual(self.map.points_in("DB", 1, 21, 1), ["sif1_demand", "sis_force_active", "sis_aah401"])


class TimeTests(unittest.TestCase):
    def test_the_block_timestamp(self):
        when = datetime(2026, 3, 14, 9, 12, 0, tzinfo=timezone.utc).timestamp()
        stamp = s7.timestamp6(when)
        ms, days = struct.unpack(">IH", stamp)
        self.assertEqual(ms, (9 * 60 + 12) * 60 * 1000)
        self.assertEqual(days, (datetime(2026, 3, 14) - datetime(1984, 1, 1)).days)
        self.assertEqual(s7.parse_timestamp6(stamp), when)
        self.assertEqual(s7.timestamp6(datetime(1984, 1, 1, tzinfo=timezone.utc)), bytes(6))
        self.assertEqual(s7.parse_program_date("2026-03-14 09:12:00"), when)

    def test_date_and_time(self):
        when = datetime(2026, 12, 25, 13, 4, 59, 123000, tzinfo=timezone.utc)
        data = s7.date_and_time(when)
        # 2026-12-25 was a Friday: weekday 6 (1 Sunday)
        self.assertEqual(data.hex(), "261225130459" + "12" + "36")
        self.assertEqual(s7.parse_date_and_time(data), when.timestamp())
        self.assertEqual(s7.date_and_time(datetime(1999, 1, 1, tzinfo=timezone.utc))[0], 0x99)

    def test_the_clock(self):
        when = datetime(2026, 12, 25, 13, 4, 59, 123000, tzinfo=timezone.utc)
        self.assertEqual(s7.clock_bytes(when).hex(), "0020" + "261225130459" + "12" + "36")
        with self.assertRaises(ValueError):
            s7.from_bcd(0x1A)


class BlockTests(unittest.TestCase):
    def make(self):
        body = bytes.fromhex(SHIPPED_DB100) + bytes(22)
        return s7.build_block("DB", 100, body, "MIC", "SIS2000", "SAFE_PAR",
                              s7.parse_program_date("2026-03-14 09:12:00")), body

    def test_the_mc7_layout(self):
        block, body = self.make()
        self.assertEqual(len(block), 122)            # 36 + 50 + 36
        self.assertEqual(block[0:2], b"\x70\x70")
        self.assertEqual(block[2], 0x01)
        self.assertEqual(block[4], 0x05)             # language DB
        self.assertEqual(block[5], 0x0A)             # type DB
        self.assertEqual(struct.unpack(">HI", block[6:12]), (100, 122))
        self.assertEqual(block[12:16], bytes(4))
        self.assertEqual(struct.unpack(">H", block[34:36])[0], 50)
        self.assertEqual(block[36:86], body)
        footer = block[86:]
        self.assertEqual(footer[0:8], b"MIC\x00\x00\x00\x00\x00")
        self.assertEqual(footer[8:16], b"SIS2000\x00")
        self.assertEqual(footer[16:24], b"SAFE_PAR")
        self.assertEqual(footer[24], 0x10)
        self.assertEqual(struct.unpack(">H", footer[25:27])[0], zlib.crc32(body) & 0xFFFF)
        self.assertEqual(footer[27:], bytes(9))

    def test_parse_round_trip_and_bad_blocks(self):
        block, body = self.make()
        parts = s7.parse_block(block)
        self.assertEqual((parts["kind"], parts["number"], parts["body"], parts["load_length"]),
                         ("DB", 100, body, 122))
        self.assertEqual(parts["name"], "SAFE_PAR")
        for bad in (block[:-1], b"\x71" + block[1:], block[:5] + b"\x99" + block[6:],
                    block[:34] + b"\x00\x31" + block[36:], block[:8] + b"\x00\x00\x00\x7b" + block[12:]):
            with self.subTest(bad=bad[:12].hex()), self.assertRaises(ValueError):
                s7.parse_block(bad)

    def test_ob1_is_its_block_end(self):
        block = s7.build_block("OB", 1, s7.OB1_BODY, "MIC", "SIS2000", "CYCLE", 0)
        self.assertEqual(len(block), 74)
        self.assertEqual((block[4], block[5]), (0x01, 0x08))
        self.assertEqual(block[36:38], b"\x65\x00")

    def test_block_info_is_78_bytes(self):
        block, body = self.make()
        info = s7.block_info("DB", 100, block)
        self.assertEqual(len(info), 78)
        self.assertEqual(info[0:2], b"\x01\x41")
        self.assertEqual(struct.unpack(">H", info[2:4])[0], 74)
        self.assertEqual(info[6:8], b"pp")
        self.assertEqual((info[9], info[10], info[11]), (0x01, 0x05, 0x0A))
        self.assertEqual(struct.unpack(">HI", info[12:18]), (100, 122))
        self.assertEqual(info[22:28], block[16:22])
        self.assertEqual(info[28:34], block[22:28])
        self.assertEqual(struct.unpack(">H", info[40:42])[0], 50)
        self.assertEqual(info[42:66], block[86:110])
        self.assertEqual(info[66], 0x10)
        self.assertEqual(struct.unpack(">H", info[68:70])[0], zlib.crc32(body) & 0xFFFF)
        self.assertEqual(info[70:], bytes(8))

    def test_block_addresses(self):
        self.assertEqual(s7.block_address("DB", 100, b"P"), b"_0A00100P")
        self.assertEqual(s7.block_address("OB", 1, b"A"), b"_0800001A")
        self.assertEqual(s7.parse_block_address(b"_0A00100A"), ("DB", 100, b"A"))
        self.assertIsNone(s7.parse_block_address(b"_0Z00100A"))
        self.assertIsNone(s7.parse_block_address(b"_0A0010xA"))


class SzlTests(unittest.TestCase):
    def state(self, **changes):
        state = {"mode": "RUN", "key": "REMOTE", "cpu_switch": "RUN", "mode_event": 0x4302,
                 "mode_time": 1798200000.0, "diagnostic": [],
                 "leds": {"SF": (0, 0), "BF1": (0, 0), "FRCE": (0, 0), "RUN": (1, 0), "STOP": (0, 0)}}
        state.update(changes)
        return state

    def test_0011_the_module_and_its_firmware(self):
        length, records, count = s7.szl_answer(0x0011, 0x0001, self.state(), CFG["sis"])
        self.assertEqual((length, count, len(records)), (28, 3, 3))
        module, basic, firmware = records
        self.assertEqual(module[:2], b"\x00\x01")
        self.assertEqual(module[2:22], b"MIC 2315-7FS02-0AB0 ")
        self.assertEqual(module[22], 0)            # BGTyp's high byte ends nmap's string
        self.assertEqual(module[22:24], b"\x00\xc0")
        self.assertEqual(module[24:28], b"\x00\x00\x00\x04")
        self.assertEqual(basic[:2], b"\x00\x06")
        self.assertEqual(basic[2:22], module[2:22])
        self.assertEqual(firmware[:2], b"\x00\x07")
        self.assertEqual(firmware[2:22], b" " * 20)
        self.assertEqual(firmware[24:28], b"V\x03\x03\x04")     # V3.3.4
        self.assertEqual(s7.szl_answer(0x0111, 7, self.state(), CFG["sis"])[1], [firmware])
        with self.assertRaises(s7.SzlError):
            s7.szl_answer(0x0111, 2, self.state(), CFG["sis"])

    def test_001c_the_identity(self):
        length, records, count = s7.szl_answer(0x001C, 0, self.state(), CFG["sis"])
        self.assertEqual((length, count), (34, 10))
        self.assertEqual([struct.unpack(">H", r[:2])[0] for r in records], [1, 2, 3, 4, 5, 7, 8, 9, 10, 11])
        text = {struct.unpack(">H", r[:2])[0]: r[2:].rstrip(b"\x00").decode() for r in records}
        self.assertEqual(text[1], "SIS-01")
        self.assertEqual(text[2], "SIS-01 MIC-SIS-2000")
        self.assertEqual(text[3], "MARS-OLY-01 PLANT ROOM")
        self.assertEqual(text[4], "Original MIC Equipment")
        self.assertEqual(text[5], "S M-2SF7Q4190731")
        self.assertEqual(text[7], "CPU 2315F-2 SIS")
        self.assertEqual(text[11], "Plant room, cabinet SIS-01")
        manufacturer = records[7]
        self.assertEqual(manufacturer[2:8], b"\x0b\x2e\x00\x00\x00\x00")
        self.assertNotEqual(manufacturer[2:4], b"\x00\x2a")    # not Siemens
        self.assertEqual(records[8][2:], bytes(32))
        data = b"".join(records)
        # python-snap7's get_cpu_info offsets, counted from the record count's end
        payload = struct.pack(">HH", 34, 10) + data
        self.assertEqual(payload[6:30].rstrip(b"\x00"), b"SIS-01")
        self.assertEqual(payload[176:208].rstrip(b"\x00"), b"CPU 2315F-2 SIS")
        self.assertEqual(s7.szl_answer(0x011C, 5, self.state(), CFG["sis"])[1], [records[4]])
        with self.assertRaises(s7.SzlError):
            s7.szl_answer(0x011C, 6, self.state(), CFG["sis"])

    def test_0424_the_mode(self):
        cases = [("RUN", [], 0x08), ("STOP", [], 0x04),
                 ("STARTUP", [{"id": 0x4301, "info1": 1}], 0x05),
                 ("STARTUP", [{"id": 0x4301, "info1": 3}], 0x06)]
        for mode, diagnostic, nibble in cases:
            with self.subTest(mode, diagnostic=diagnostic):
                _, records, _ = s7.szl_answer(0x0424, 0, self.state(mode=mode, mode_event=0x4303,
                                                                   diagnostic=diagnostic), CFG["sis"])
                record = records[0]
                self.assertEqual(len(record), 20)
                self.assertEqual(record[0:2], b"\x43\x03")
                self.assertEqual(record[2], 0xFF)
                self.assertEqual(record[3], nibble)
                self.assertEqual(record[4:12], bytes(8))
                self.assertEqual(s7.parse_date_and_time(record[12:20]), 1798200000.0)
        with self.assertRaises(s7.SzlError):
            s7.szl_answer(0x0424, 1, self.state(), CFG["sis"])

    def test_the_leds(self):
        state = self.state(leds={"SF": (1, 0), "BF1": (0, 0), "FRCE": (1, 0), "RUN": (1, 1),
                                 "STOP": (1, 0)})
        _, records, _ = s7.szl_answer(0x0074, 0, state, CFG["sis"])
        self.assertEqual([r.hex() for r in records], ["00010100", "000b0000", "00060100", "00040101",
                                                      "00050100"])
        self.assertEqual(s7.szl_answer(0x0019, 0, state, CFG["sis"])[1], records)
        self.assertEqual(s7.szl_answer(0x0174, 4, state, CFG["sis"])[1], [bytes.fromhex("00040101")])
        self.assertEqual(s7.parse_led_records(records)[4], (1, 1))
        with self.assertRaises(s7.SzlError):
            s7.szl_answer(0x0174, 2, state, CFG["sis"])

    def test_protection_follows_the_key(self):
        cases = [("RUN", "RUN", (3, 0, 3, 1, 0)), ("REMOTE", "RUN", (2, 0, 2, 0, 0)),
                 ("PROGRAM", "RUN", (1, 0, 1, 2, 0)), ("RUN", "STOP", (3, 0, 3, 3, 0)),
                 ("REMOTE", "STOP", (2, 0, 2, 3, 0)), ("PROGRAM", "STOP", (1, 0, 1, 3, 0))]
        for key, switch, expected in cases:
            for szl_id in (0x0232, 0x0132):
                with self.subTest(key=key, switch=switch, szl=hex(szl_id)):
                    _, records, _ = s7.szl_answer(szl_id, 4, self.state(key=key, cpu_switch=switch),
                                                  CFG["sis"])
                    self.assertEqual(len(records[0]), 40)
                    self.assertEqual(struct.unpack(">6H", records[0][:12]), (4,) + expected)
        with self.assertRaises(s7.SzlError):
            s7.szl_answer(0x0232, 0, self.state(), CFG["sis"])

    def test_communication_capabilities(self):
        _, records, _ = s7.szl_answer(0x0131, 1, self.state(), CFG["sis"], 480, 16)
        self.assertEqual(len(records[0]), 40)
        self.assertEqual(struct.unpack(">HHHII", records[0][:14]), (1, 480, 16, 187500, 0))

    def test_the_diagnostic_buffer(self):
        diagnostic = [{"id": 0xA241, "info1": 1, "info2": 0, "time": 1798200000.5},
                      {"id": 0x4302, "info1": 0, "info2": 0, "time": 1798100000.0}]
        _, records, count = s7.szl_answer(0x00A0, 0, self.state(diagnostic=diagnostic), CFG["sis"])
        self.assertEqual(count, 2)
        self.assertEqual(records[0][:12].hex(), "a24101010000000100000000")
        self.assertEqual(records[1][:4].hex(), "4302ffff")
        self.assertEqual(s7.parse_diagnostic(records[0])["time"], 1798200000.5)
        self.assertEqual(s7.szl_answer(0x01A0, 1, self.state(diagnostic=diagnostic), CFG["sis"])[1],
                         records[:1])

    def test_the_lists_and_their_headers(self):
        length, records, count = s7.szl_answer(0x0000, 0, self.state(), CFG["sis"])
        ids = [struct.unpack(">H", r)[0] for r in records]
        self.assertEqual(length, 2)
        self.assertIn(0x0424, ids)
        self.assertNotIn(0x0F11, ids)
        for szl_id, expected in ((0x0F11, (28, 3)), (0x0F1C, (34, 10)), (0x0F74, (4, 5)),
                                 (0x0F00, (2, len(ids))), (0x0FA0, (20, 0)), (0x0F32, (40, 1))):
            with self.subTest(hex(szl_id)):
                length, records, count = s7.szl_answer(szl_id, 0, self.state(), CFG["sis"])
                self.assertEqual((length, count), expected)
                self.assertEqual(records, [])
        for szl_id, index in ((0x0D91, 0), (0x0F99, 0), (0x0131, 2), (0x00A0, 1)):
            with self.subTest(hex(szl_id)), self.assertRaises(s7.SzlError):
                s7.szl_answer(szl_id, index, self.state(), CFG["sis"])


class FramingTests(unittest.TestCase):
    def test_tpkt_and_dt(self):
        self.assertEqual(s7.tpkt(b"\x02\xf0\x80"), b"\x03\x00\x00\x07\x02\xf0\x80")
        self.assertEqual(s7.cotp_dt(b"x", last=False), b"\x02\xf0\x00x")

    def test_a_connection_request(self):
        cr = s7.cotp_cr(0x0001, 0x0100, 0x0102, 0x0A)
        self.assertEqual(cr.hex(), "11e00000000100c1020100c2020102c0010a")
        params = s7.cotp_params(cr[7:])
        self.assertEqual(params, {0xC1: b"\x01\x00", 0xC2: b"\x01\x02", 0xC0: b"\x0a"})
        self.assertNotIn(0xC0, s7.cotp_params(s7.cotp_cr(1, 0x100, 0x102, None)[7:]))
        with self.assertRaises(s7.FrameError):
            s7.cotp_params(b"\xc1\x05\x01")

    def test_pdus(self):
        job = s7.s7_pdu(s7.ROSCTR_JOB, 7, b"\xf0\x00", b"")
        self.assertEqual(job.hex(), "320100000007000200" + "00" + "f000")
        parsed = s7.parse_pdu(job)
        self.assertEqual((parsed.rosctr, parsed.ref, parsed.param, parsed.data), (1, 7, b"\xf0\x00", b""))
        ack = s7.s7_pdu(s7.ROSCTR_ACK_DATA, 7, b"\x04\x00", error=0x8500)
        self.assertEqual(s7.parse_pdu(ack).error, 0x8500)
        with self.assertRaises(s7.FrameError):
            s7.parse_pdu(job + b"\x00")
        with self.assertRaises(s7.FrameError):
            s7.parse_pdu(b"\x31" + job[1:])

    def test_userdata_parameters(self):
        request = s7.userdata_param(s7.UD_SZL, 0x01)
        self.assertEqual(request.hex(), "0001120411440100")
        answer = s7.userdata_param(s7.UD_SZL, 0x01, 5, method=0x12, answer=True, data_ref=5, last=1,
                                   error=0xD401)
        self.assertEqual(answer.hex(), "000112081284010505" + "01" + "d401")
        fields = s7.parse_userdata_param(answer)
        self.assertEqual((fields.kind, fields.group, fields.sequence, fields.data_ref, fields.last,
                          fields.error), (8, 4, 5, 5, 1, 0xD401))
        with self.assertRaises(s7.FrameError):
            s7.parse_userdata_param(b"\x00\x01\x12\x08\x12\x84\x01")

    def test_data_items_and_their_lengths(self):
        self.assertEqual(s7.data_item(0xFF, s7.DTS_BYTE, b"\x01\x02").hex(), "ff0400100102")
        self.assertEqual(s7.data_item(0xFF, s7.DTS_REAL, bytes(4)).hex(), "ff07000400000000")
        self.assertEqual(s7.data_item(0xFF, s7.DTS_BIT, b"\x01", 1).hex(), "ff03000101")
        self.assertEqual(s7.data_byte_count(s7.DTS_BIT, 1), 1)
        self.assertEqual(s7.data_byte_count(s7.DTS_INT, 16), 2)
        self.assertEqual(s7.data_byte_count(s7.DTS_OCTET, 3), 3)
        self.assertEqual(s7.data_byte_count(s7.DTS_DINT, 4), 4)
        self.assertIsNone(s7.data_byte_count(0x08, 4))
        self.assertEqual(s7.item_spec(s7.TS_BYTE, 42, 1, 0x84, 0).hex(), "120a1002002a000184000000")
        self.assertEqual(s7.item_spec(s7.TS_BIT, 1, 0, 0x82, 1 * 8 + 1).hex(), "120a10010001000082000009")


if __name__ == "__main__":
    unittest.main()
