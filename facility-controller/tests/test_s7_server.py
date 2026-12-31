# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SIS-01's S7comm server (facility/s7_server.py) over loopback sockets: with a
fake plant for the protocol, and with the real plant for the key matrix, the
shared state and the signature when the plant has SIS-01."""

import os
import random
import socket
import struct
import threading
import time
import unittest
import zlib
from unittest import mock

from facility import s7, s7_server
from facility.events import FIELDS
from facility.s7_client import S7Client, S7Error
from facility.s7_server import S7Server
from tests.s7_harness import (
    CFG, COLD_PARAM, DELE_PARAM, GARB_PARAM, INSE_PARAM, KEYS, MODU_PARAM, SNAP7_DELE_PARAM,
    STOP_PARAM, WARM_PARAM, FakePlant, Harness, closed_with_fin, connected, cotp_connect,
    db100_block, download, download_request_param, exchange, pi_param, read_items, read_param,
    recv_pdu, recv_tpkt, send_pdu, send_tpkt, setup, szl, ud_request, write_request)

DB, I_AREA, Q_AREA, M_AREA, C_AREA, T_AREA = 0x84, 0x81, 0x82, 0x83, 0x1C, 0x1D
JOB, ACK_DATA, USERDATA = s7.ROSCTR_JOB, s7.ROSCTR_ACK_DATA, s7.ROSCTR_USERDATA


class ServerCase(unittest.TestCase):
    plant_class = FakePlant

    def setUp(self):
        self.h = Harness(self.plant_class())
        self.addCleanup(self.h.close)
        self.plant = self.h.plant

    def turn(self, key=None, cpu=None):
        if key is not None:
            self.plant.sis_panel("key", value=key)
        if cpu is not None:
            self.plant.sis_panel("cpu", value=cpu)


class TransportTests(ServerCase):
    def test_the_connection_confirm(self):
        sock = self.h.raw()
        cc = cotp_connect(sock, called=0x0102, calling=0x0100, tpdu=0x09, src_ref=0x1234)
        self.assertEqual(cc[0] + 1, len(cc))
        self.assertEqual(cc[1], 0xD0)
        dst, src, klass = struct.unpack(">HHB", cc[2:7])
        self.assertEqual(dst, 0x1234)
        self.assertNotEqual(src, 0)
        self.assertEqual(klass, 0)
        self.assertEqual(s7.cotp_params(cc[7:]), {0xC0: b"\x09", 0xC1: b"\x01\x00", 0xC2: b"\x01\x02"})
        other = cotp_connect(self.h.raw(), src_ref=0x1234)
        self.assertNotEqual(struct.unpack(">H", other[4:6])[0], src)    # one reference per connection

    def test_tpdu_sizes(self):
        for asked, answered in ((0x07, 0x07), (0x08, 0x08), (0x09, 0x09), (0x0A, 0x0A),
                                (0x0B, 0x0A), (0x0D, 0x0A)):
            with self.subTest(asked=asked):
                cc = cotp_connect(self.h.raw(), tpdu=asked)
                self.assertEqual(s7.cotp_params(cc[7:])[0xC0], bytes([answered]))
        cc = cotp_connect(self.h.raw(), tpdu=None)
        self.assertNotIn(0xC0, s7.cotp_params(cc[7:]))      # none asked, none answered: 128 bytes

    def test_answers_split_across_dt_tpdus(self):
        whole = connected(self.h)
        send_pdu(whole, s7.s7_pdu(USERDATA, 5, s7.userdata_param(4, 1),
                                  s7.data_item(0xFF, 9, struct.pack(">HH", 0x001C, 0), 4)))
        one, flags = recv_pdu(whole)
        self.assertEqual(flags, [True])
        self.assertGreater(len(one), 253)
        for code, room in ((0x08, 253), (0x07, 125)):
            with self.subTest(tpdu=code):
                sock = connected(self.h, tpdu=code)
                send_pdu(sock, s7.s7_pdu(USERDATA, 5, s7.userdata_param(4, 1),
                                         s7.data_item(0xFF, 9, struct.pack(">HH", 0x001C, 0), 4)))
                split, flags = recv_pdu(sock)
                self.assertEqual(split, one)
                self.assertEqual(flags, [False] * (len(flags) - 1) + [True])
                self.assertEqual(len(flags), -(-len(one) // room))
        # with no TPDU size asked, 128 applies
        sock = self.h.raw()
        cotp_connect(sock, tpdu=None)
        setup(sock)
        send_pdu(sock, s7.s7_pdu(USERDATA, 5, s7.userdata_param(4, 1),
                                 s7.data_item(0xFF, 9, struct.pack(">HH", 0x001C, 0), 4)), room=125)
        split, flags = recv_pdu(sock)
        self.assertEqual(split, one)
        self.assertEqual(len(flags), -(-len(one) // 125))

    def test_the_client_splits_too(self):
        for code in (0x08, 0x09):
            with self.subTest(tpdu=code):
                client = self.h.client(tpdu=code)
                self.assertEqual(client.tpdu_size, 1 << code)
                length, records = client.read_szl(0x001C)
                self.assertEqual((length, len(records)), (34, 10))
                self.assertEqual(client.read([("DB", 1, 0, 42), ("DB", 100, 0, 50)])[1][:28].hex(),
                                 "423400000002000540400000426400004100000000010003001e0708")

    def test_tsaps_accepted_and_refused(self):
        for tsap in (0x0102, 0x0101, 0x0100, 0x0200, 0x0202, 0x0302, 0x1002):
            with self.subTest(accepted=hex(tsap)):
                cc = cotp_connect(self.h.raw(), called=tsap)
                self.assertIsNotNone(cc)
                self.assertEqual(cc[1], 0xD0)
        for tsap in (0x0103, 0x0122, 0x0002, 0x1102, 0x0142):
            with self.subTest(refused=hex(tsap)):
                sock = self.h.raw()
                self.assertIsNone(cotp_connect(sock, called=tsap))
        rejected = [e for e in self.h.events.of("connect") if e["outcome"] == "rejected"]
        self.assertEqual([e["s7_tsap"] for e in rejected], ["0103", "0122", "0002", "1102", "0142"])
        self.assertEqual(rejected[0]["value"], {"type": 1, "rack": 0, "slot": 3, "tpdu": 1024})
        # no calling TSAP, or a called TSAP that is not two bytes
        no_calling = bytes([0x0E, 0xE0, 0, 0, 0, 1, 0, 0xC2, 2, 1, 2, 0xC0, 1, 0x0A])
        long_called = bytes([0x12, 0xE0, 0, 0, 0, 1, 0, 0xC1, 2, 1, 0, 0xC2, 3, 1, 2, 3, 0xC0, 1, 0x0A])
        for cr in (no_calling, long_called):
            sock = self.h.raw()
            send_tpkt(sock, cr)
            self.assertIsNone(recv_tpkt(sock))

    def test_dt_parts_are_put_together(self):
        sock = self.h.raw()
        cotp_connect(sock)
        pdu = s7.s7_pdu(JOB, 1, struct.pack(">BBHHH", 0xF0, 0, 1, 1, 480))
        for i, byte in enumerate(pdu):
            send_tpkt(sock, s7.cotp_dt(bytes([byte]), last=i == len(pdu) - 1))
        answer, _ = recv_pdu(sock)
        self.assertEqual(s7.parse_pdu(answer).param[:2], b"\xf0\x00")
        # parts beyond the PDU granted close the connection
        for _ in range(3):
            send_tpkt(sock, s7.cotp_dt(bytes(200), last=False))
        self.assertTrue(closed_with_fin(sock))

    def test_dr_and_fin_close(self):
        sock = connected(self.h)
        send_tpkt(sock, bytes([6, 0x80, 0, 1, 0, 1, 0]))
        self.assertTrue(closed_with_fin(sock))
        sock = connected(self.h)
        sock.shutdown(socket.SHUT_WR)
        started = time.monotonic()
        self.assertTrue(closed_with_fin(sock))
        self.assertLess(time.monotonic() - started, 1.0)

    def test_closes_are_fin_never_reset(self):
        for name, action in (
                ("bad tsap", lambda s: cotp_connect(s, called=0x0105)),
                ("bad tsap and more bytes", lambda s: (send_tpkt(s, s7.cotp_cr(1, 0x100, 0x105)),
                                                       s.sendall(b"\x03\x00\x00\x09" + bytes(5)))),
                ("before setup", lambda s: (cotp_connect(s), send_pdu(s, s7.s7_pdu(JOB, 1, read_param(
                    (2, 1, 1, DB, 0))))))):
            with self.subTest(name):
                sock = self.h.raw()
                action(sock)
                self.assertTrue(closed_with_fin(sock))

    def test_bad_tpkt_or_cotp_headers_close(self):
        for name, frame in (("version", b"\x04\x00\x00\x07\x02\xf0\x80"),
                            ("too short", b"\x03\x00\x00\x06\x02\xf0"),
                            ("too long", b"\x03\x00\x07\xd0"),
                            ("reserved", b"\x03\x01\x00\x07\x02\xf0\x80"),
                            ("cotp length", b"\x03\x00\x00\x07\x09\xe0\x00")):
            with self.subTest(name):
                sock = self.h.raw()
                sock.sendall(frame)
                self.assertTrue(closed_with_fin(sock))
        # a DT before any CR
        sock = self.h.raw()
        send_tpkt(sock, s7.cotp_dt(b"\x32\x01"))
        self.assertTrue(closed_with_fin(sock))


    def test_malformed_input_is_logged(self):
        """Bytes that are not a TPKT and COTP TPDU are logged connect, rejected,
        malformed before the CR, and unsupported_function, rejected,
        malformed after it; a connection that sends nothing is not logged."""
        cases = (("tpkt length 3", b"\x03\x00\x00\x03"), ("tpkt length 6", b"\x03\x00\x00\x06\x02\xf0"),
                 ("tpkt length 2000", b"\x03\x00\x07\xd0" + bytes(64)),
                 ("tpkt version 2", b"\x02\x00\x00\x16" + bytes(18)),
                 ("a CR whose length indicator runs past it", s7.tpkt(bytes([0x30, 0xE0, 0, 0, 0x12, 0x34, 0]))),
                 ("two bytes, then the end", b"\x03\x00"))
        for name, frame in cases:
            with self.subTest(name):
                self.h.events.clear()
                sock = self.h.raw()
                sock.sendall(frame)
                if name.startswith("two bytes"):
                    sock.shutdown(socket.SHUT_WR)
                self.assertTrue(closed_with_fin(sock))
                time.sleep(0.1)
                connects = self.h.events.of("connect")
                self.assertEqual([(e["outcome"], e["value"]) for e in connects], [("rejected", "malformed")], name)
        for name, frame in (("a second CR", s7.tpkt(s7.cotp_cr(1, 0x0100, 0x0102, 0x0A))),
                            ("tpkt length 2000", b"\x03\x00\x07\xd0" + bytes(64))):
            with self.subTest(name):
                self.h.events.clear()
                sock = connected(self.h)
                sock.sendall(frame)
                self.assertTrue(closed_with_fin(sock))
                time.sleep(0.1)
                other = self.h.events.of("unsupported_function")
                self.assertEqual([(e["outcome"], e["value"], e["function_code"]) for e in other],
                                 [("rejected", "malformed", None)], name)
        self.h.events.clear()
        sock = self.h.raw()                    # the health check: nothing sent
        sock.close()
        time.sleep(0.3)
        self.assertEqual(self.h.events.events, [])


class SetupTests(ServerCase):
    def test_the_pdu_and_jobs_granted(self):
        for asked, granted in ((480, 480), (960, 480), (240, 240), (300, 300), (100, 240)):
            with self.subTest(asked=asked):
                sock = self.h.raw()
                cotp_connect(sock)
                answer = setup(sock, pdu=asked, jobs=8)
                self.assertEqual(answer.rosctr, ACK_DATA)
                self.assertEqual(answer.error, 0)
                self.assertEqual(answer.param, struct.pack(">BBHHH", 0xF0, 0, 2, 2, granted))
        sock = self.h.raw()
        cotp_connect(sock)
        self.assertEqual(setup(sock, jobs=1).param[2:6], b"\x00\x01\x00\x01")
        # a second setup on the same connection is answered the same way
        self.assertEqual(setup(sock, pdu=240, jobs=1).param, struct.pack(">BBHHH", 0xF0, 0, 1, 1, 240))
        events = self.h.events.of("setup_communication")
        self.assertEqual(events[-1]["value"], {"pdu": 240, "jobs": 1})
        self.assertEqual(events[-1]["function_code"], 0xF0)


class ReadTests(ServerCase):
    def setUp(self):
        super().setUp()
        self.sock = connected(self.h)

    def read(self, *items):
        answer = exchange(self.sock, JOB, read_param(*items))
        self.assertEqual(answer.rosctr, ACK_DATA)
        return answer

    def test_every_area_and_transport_size(self):
        cases = [
            ((2, 42, 1, DB, 0), 0x04, 42 * 8, 42), ((3, 2, 2, DB, 0), 0x04, 16, 2),
            ((4, 1, 1, DB, 22 * 8), 0x04, 16, 2), ((5, 1, 1, DB, 22 * 8), 0x05, 16, 2),
            ((6, 1, 1, DB, 34 * 8), 0x04, 32, 4), ((7, 1, 100, DB, 0), 0x04, 32, 4),
            ((8, 5, 100, DB, 30 * 8), 0x07, 20, 20), ((1, 1, 0, Q_AREA, 5), 0x03, 1, 1),
            ((2, 74, 0, I_AREA, 0), 0x04, 74 * 8, 74), ((2, 2, 0, Q_AREA, 0), 0x04, 16, 2),
            ((2, 256, 0, M_AREA, 0), 0x04, 2048, 256), ((0x1C, 4, 0, C_AREA, 0), 0x09, 8, 8),
            ((0x1D, 64, 0, T_AREA, 0), 0x09, 128, 128)]
        for item, ts, length, size in cases:
            with self.subTest(item=item):
                [(code, got_ts, got_length, data)] = read_items(self.read(item))
                self.assertEqual((code, got_ts, got_length, len(data)), (0xFF, ts, length, size))

    def test_the_values_read(self):
        [(_, _, _, db1), (_, _, _, q), (_, _, _, bit), (_, _, _, real)] = read_items(self.read(
            (2, 42, 1, DB, 0), (2, 2, 0, Q_AREA, 0), (1, 1, 0, Q_AREA, 1), (8, 1, 100, DB, 0)))
        self.assertEqual(struct.unpack(">f", db1[0:4])[0], 22.600000381469727)
        self.assertEqual(db1[22:24], b"\x00\x02")
        self.assertEqual(q.hex(), "2328")
        self.assertEqual(bit, b"\x01")
        self.assertEqual(struct.unpack(">f", real)[0], 45.0)
        [(_, _, _, t)] = read_items(self.read((0x1D, 2, 0, T_AREA, 4)))
        self.assertEqual(t, bytes(4))

    def test_fill_bytes_after_an_odd_length_but_the_last(self):
        answer = self.read((2, 1, 0, I_AREA, 0), (2, 3, 1, DB, 0), (2, 1, 0, Q_AREA, 0))
        data = answer.data
        self.assertEqual(data[:6], b"\xff\x04\x00\x08\x00\x00")         # 1 byte, then a fill
        self.assertEqual(data[6:10], b"\xff\x04\x00\x18")
        self.assertEqual(len(data), 6 + 4 + 3 + 1 + 4 + 1)               # no fill after the last
        self.assertEqual([i[3] for i in read_items(answer)][2], b"\x23")

    def test_several_items_and_the_limits(self):
        twenty = [(2, 2, 1, DB, 2 * i * 8) for i in range(20)]
        self.assertEqual(len(read_items(self.read(*twenty))), 20)
        answer = exchange(self.sock, JOB, read_param(*(twenty + [(2, 1, 1, DB, 0)])))
        self.assertEqual((answer.error, answer.param), (0x8500, b"\x04\x00"))
        # an answer that would not fit the PDU: 14 + 260 + 132 + 132 = 538 > 480
        answer = exchange(self.sock, JOB, read_param((2, 256, 0, M_AREA, 0), (2, 128, 0, I_AREA, 0),
                                                     (2, 128, 0, Q_AREA, 0)))
        self.assertEqual(answer.error, 0x8500)
        self.assertEqual(answer.data, b"")
        # exactly the PDU: 14 + 4 + 462
        sock = connected(self.h, pdu=480)
        self.assertEqual(exchange(sock, JOB, read_param((2, 256, 0, M_AREA, 0), (2, 128, 0, I_AREA, 0),
                                                        (2, 62, 0, Q_AREA, 0))).error, 0)
        refused = [e for e in self.h.events.of("read_var") if e["exception"] == 0x8500]
        self.assertEqual(len(refused), 2)

    def test_item_errors(self):
        cases = [((2, 4, 3, DB, 0), 0x0A), ((2, 4, 1, DB, 40 * 8), 0x05), ((2, 1, 0, 0x99, 0), 0x05),
                 ((1, 2, 1, DB, 0), 0x06), ((0x1C, 1, 1, DB, 0), 0x06), ((2, 2, 0, T_AREA, 0), 0x06),
                 ((0x1D, 1, 0, C_AREA, 0), 0x06), ((0x1C, 1, 0, C_AREA, 64), 0x05),
                 ((0x0E, 1, 1, DB, 0), 0x06), ((2, 1, 0, Q_AREA, 128 * 8), 0x05),
                 ((2, 2, 1, DB, 3), 0x05), ((2, 0, 1, DB, 0), 0x05)]
        for item, code in cases:
            with self.subTest(item=item):
                [(got, ts, length, data)] = read_items(self.read(item))
                self.assertEqual((got, ts, length, data), (code, 0, 0, b""))
        mixed = read_items(self.read((2, 4, 3, DB, 0), (2, 1, 1, DB, 0)))
        self.assertEqual([m[0] for m in mixed], [0x0A, 0xFF])
        event = self.h.events.of("read_var")[-1]
        self.assertEqual((event["outcome"], event["exception"]), ("exception", 0x0A))

    def test_a_request_larger_than_the_pdu(self):
        # 10 + 14 + 4 + 470 = 498 bytes, in one DT, at a PDU of 480
        param, data = write_request((2, 470, 0, M_AREA, 0, 4, 3760, bytes(470)))
        answer = exchange(self.sock, JOB, param, data)
        self.assertEqual((answer.error, answer.param), (0x8500, b"\x05\x00"))
        self.assertEqual(self.h.events.of("write_var")[-1]["exception"], 0x8500)


class WriteTests(ServerCase):
    def write(self, *items, sock=None):
        param, data = write_request(*items)
        answer = exchange(sock or self.sock, JOB, param, data)
        self.assertEqual((answer.rosctr, answer.error, answer.param[:1]), (ACK_DATA, 0, b"\x05"))
        return list(answer.data)

    def read(self, *items):
        return [i[3] for i in read_items(exchange(self.sock, JOB, read_param(*items)))]

    def writes(self):
        return [c for c in self.plant.calls if c[0] == "write"]

    def setUp(self):
        super().setUp()
        self.turn(key="PROGRAM")
        self.sock = connected(self.h)

    def test_python_snap7s_data_transport_sizes(self):
        # BIT as 0x03 length 1 (db_write_bool's bit form), DINT as 0x05 in bits, CHAR as 0x09
        self.assertEqual(self.write((1, 1, 2, DB, 0 * 8 + 2, 0x03, 1, b"\x01")), [0xFF])
        self.assertEqual(self.writes()[-1][1], {"sif1_bypass": 1})
        self.assertEqual(self.write((7, 1, 100, DB, 0, 0x05, 32, struct.pack(">f", 150.0))), [0xFF])
        self.assertEqual(self.writes()[-1][1], {"sif1_trip_point": 150.0})
        self.assertEqual(self.write((3, 3, 0, M_AREA, 8, 0x09, 3, b"abc")), [0xFF])
        self.assertEqual(self.read((2, 3, 0, M_AREA, 8)), [b"abc"])
        # REAL as 0x07 in bytes, WORD as 0x04 in bits
        self.assertEqual(self.write((8, 1, 100, DB, 8 * 8, 0x07, 4, struct.pack(">f", 2.5)),
                                    (4, 1, 100, DB, 6 * 8, 0x04, 16, b"\x00\x09")), [0xFF, 0xFF])
        self.assertEqual(self.writes()[-1][1], {"sif1_deviation_limit": 2.5, "sif1_delay": 9})

    def test_a_wrong_byte_count_or_data_type(self):
        self.assertEqual(self.write((2, 4, 100, DB, 0, 0x04, 16, b"\x00\x01")), [0x07])
        self.assertEqual(self.write((5, 1, 100, DB, 4 * 8, 0x08, 2, b"\x00\x01")), [0x07])
        self.assertEqual(self.write((1, 1, 2, DB, 2, 0x03, 1, b"\x01\x00"[:1]),
                                    (2, 2, 100, DB, 4 * 8, 0x04, 8, b"\x00")), [0xFF, 0x07])
        self.assertEqual(len(self.writes()), 1)          # the good item only

    def test_the_write_table(self):
        for mode in ("RUN", "STOP"):
            with self.subTest(mode=mode):
                if mode == "STOP":
                    self.plant.sis_control("stop")
                self.plant.calls.clear()
                scan = self.plant.scan
                # DB100: to the plant, and it reads back as the plant holds it
                self.assertEqual(self.write((5, 1, 100, DB, 4 * 8, 0x05, 16, b"\x00\x04")), [0xFF])
                self.assertEqual(self.writes()[-1][1], {"sif1_votes": 4})
                self.assertEqual(self.read((2, 2, 100, DB, 4 * 8)), [b"\x00\x04"])
                # DB2's spare bits and byte: kept as written, not to the plant
                self.assertEqual(self.write((2, 1, 2, DB, 1 * 8, 0x04, 8, b"\x5a")), [0xFF])
                self.assertEqual(self.write((1, 1, 2, DB, 0 * 8 + 6, 0x03, 1, b"\x01")), [0xFF])
                self.assertEqual(self.read((2, 2, 2, DB, 0)), [b"\x40\x5a"])
                # DB2.DBW2 (SIS-01.CMDR): acknowledged, never kept
                self.assertEqual(self.write((4, 1, 2, DB, 2 * 8, 0x04, 16, b"\x00\x05")), [0xFF])
                self.assertEqual(self.read((2, 2, 2, DB, 2 * 8)), [b"\x00\x00"])
                # M: kept
                self.assertEqual(self.write((2, 2, 0, M_AREA, 100 * 8, 0x04, 16, b"\xbe\xef")), [0xFF])
                self.assertEqual(self.read((2, 2, 0, M_AREA, 100 * 8)), [b"\xbe\xef"])
                # DB1: kept until the next scan; KEY and CRC never
                self.assertEqual(self.write((8, 1, 1, DB, 0, 0x07, 4, struct.pack(">f", 25.0)),
                                            (4, 1, 1, DB, 22 * 8, 0x04, 16, b"\x00\x00"),
                                            (6, 1, 1, DB, 34 * 8, 0x04, 32, b"\x00\x00\x00\x00")),
                                 [0xFF, 0xFF, 0xFF])
                db1 = self.read((2, 42, 1, DB, 0))[0]
                self.assertEqual(struct.unpack(">f", db1[0:4])[0], 25.0)
                self.assertEqual(db1[22:24], b"\x00\x01")                      # PROGRAM
                self.assertEqual(struct.unpack(">I", db1[34:38])[0], self.plant.signature())
                self.plant.tick()
                db1 = self.read((2, 4, 1, DB, 0))[0]
                if mode == "RUN":
                    self.assertNotEqual(struct.unpack(">f", db1)[0], 25.0)     # rewritten by the scan
                else:
                    self.assertEqual(struct.unpack(">f", db1)[0], 25.0)        # a stopped CPU holds it
                    self.assertEqual(self.plant.scan, scan)
                # I and Q: acknowledged and never kept
                before = self.read((2, 2, 0, Q_AREA, 0), (2, 2, 0, I_AREA, 64))
                self.assertEqual(self.write((2, 2, 0, Q_AREA, 0, 0x04, 16, b"\xff\xff"),
                                            (2, 2, 0, I_AREA, 64 * 8, 0x04, 16, b"\x00\x00")),
                                 [0xFF, 0xFF])
                self.assertEqual(self.read((2, 2, 0, Q_AREA, 0), (2, 2, 0, I_AREA, 64)), before)
                # T and C: refused
                self.assertEqual(self.write((0x1D, 1, 0, T_AREA, 0, 0x09, 2, b"\x00\x01"),
                                            (0x1C, 1, 0, C_AREA, 0, 0x09, 2, b"\x00\x01")), [0x03, 0x03])
                # nothing but DB100 and the CMDR write reached the plant
                self.assertEqual([sorted(c[1]) for c in self.writes()],
                                 [["sif1_votes"], ["sis_command_result"]])
        # a restart: the first scan after it rewrites DB1
        self.plant.sis_control("warm")
        self.plant.tick()
        self.plant.tick()
        self.assertNotEqual(struct.unpack(">f", self.read((2, 4, 1, DB, 0))[0])[0], 25.0)

    def test_a_real_written_in_two_items(self):
        self.plant.calls.clear()
        raw = struct.pack(">f", 150.0)
        self.assertEqual(self.write((2, 2, 100, DB, 0, 0x04, 16, raw[:2]),
                                    (2, 2, 100, DB, 2 * 8, 0x04, 16, raw[2:])), [0xFF, 0xFF])
        self.assertEqual(self.writes(), [("write", {"sif1_trip_point": 150.0}, "external", "127.0.0.1")])

    def test_one_plant_call_for_a_request_of_several_points(self):
        self.plant.calls.clear()
        self.assertEqual(self.write((5, 1, 100, DB, 4 * 8, 0x05, 16, b"\x00\x03"),
                                    (1, 1, 2, DB, 3, 0x03, 1, b"\x01"),
                                    (5, 1, 100, DB, 20 * 8, 0x05, 16, b"\x00\x02")), [0xFF] * 3)
        writes = self.writes()
        self.assertEqual(len(writes), 1)
        # in item order; a BIT touches its own point only
        self.assertEqual(list(writes[0][1].items()),
                         [("sif1_votes", 3), ("sif2_bypass", 1), ("sif2_votes", 2)])
        # a whole byte of DB2 touches its four commands
        self.assertEqual(self.write((2, 1, 2, DB, 0, 0x04, 8, b"\x00")), [0xFF])
        self.assertEqual(list(self.writes()[-1][1]),
                         ["sif1_reset", "sif2_reset", "sif1_bypass", "sif2_bypass"])

    def test_the_key_on_writes(self):
        for key, expected in (("REMOTE", [0xFF, 0x03, 0xFF, 0x03, 0x03, 0x03]),
                              ("RUN", [0x03] * 6), ("PROGRAM", [0xFF] * 6)):
            with self.subTest(key=key):
                self.turn(key=key)
                self.plant.calls.clear()
                got = self.write((5, 1, 100, DB, 4 * 8, 0x05, 16, b"\x00\x02"),
                                 (2, 1, 1, DB, 0, 0x04, 8, b"\x00"),
                                 (1, 1, 2, DB, 2, 0x03, 1, b"\x00"),
                                 (2, 1, 0, M_AREA, 0, 0x04, 8, b"\x00"),
                                 (2, 1, 0, I_AREA, 0, 0x04, 8, b"\x00"),
                                 (2, 1, 0, Q_AREA, 0, 0x04, 8, b"\x00"))
                self.assertEqual(got, expected)
                event = self.h.events.of("write_var")[-1]
                self.assertEqual(event["outcome"], "success" if key == "PROGRAM" else "refused")
                self.assertEqual([i["code"] for i in event["value"]], expected)
                if key == "RUN":
                    self.assertEqual(self.writes(), [])      # a refusal reaches nothing


class PipelineTests(ServerCase):
    def test_requests_sent_before_any_answer_are_answered_in_order(self):
        sock = connected(self.h)
        for ref in range(1, 5):
            send_pdu(sock, s7.s7_pdu(JOB, ref, read_param((2, 10 * ref, 1, DB, 0))))
        refs, sizes = [], []
        for _ in range(4):
            answer = s7.parse_pdu(recv_pdu(sock)[0])
            refs.append(answer.ref)
            sizes.append(len(read_items(answer)[0][3]))
        self.assertEqual(refs, [1, 2, 3, 4])
        self.assertEqual(sizes, [10, 20, 30, 40])


class SzlTests(ServerCase):
    NMAP_COTP = bytes.fromhex("0300001611e00000001400c1020100c2020102c0010a")
    NMAP_SETUP = bytes.fromhex("0300001902f08032010000000000080000f0000001000101e0")
    NMAP_0011 = bytes.fromhex("0300002102f080320700000000000800080001120411440100ff09000400110001")
    NMAP_001C = bytes.fromhex("0300002102f080320700000000000800080001120411440100ff090004001c0001")

    def test_nmaps_s7_info_reads_every_field(self):
        sock = self.h.raw()

        def send(frame):
            sock.sendall(frame)
            length = struct.unpack(">H", sock.recv(4, socket.MSG_WAITALL)[2:4])[0]
            return b"\x00\x00\x00\x00" + sock.recv(length - 4, socket.MSG_WAITALL)

        self.assertEqual(send(self.NMAP_COTP)[5], 0xD0)
        self.assertEqual(send(self.NMAP_SETUP)[7], 0x32)
        send(self.NMAP_0011)
        first = send(self.NMAP_0011)

        def z(data, at):          # Lua's string.unpack("z", data, at): 1-based, to the NUL
            return data[at - 1:data.index(b"\x00", at - 1)].decode()

        self.assertGreaterEqual(len(first), 125)
        self.assertEqual(z(first, 44), "MIC 2315-7FS02-0AB0 ")
        self.assertEqual(z(first, 72), "MIC 2315-7FS02-0AB0 ")
        self.assertEqual(".".join(str(b) for b in first[122:125]), "3.3.4")
        second = send(self.NMAP_001C)
        self.assertNotEqual(second[30], 0x1C)        # so s7-info adds 4 to its offsets
        self.assertEqual(z(second, 44), "SIS-01")
        self.assertEqual(z(second, 78), "SIS-01 MIC-SIS-2000")
        self.assertEqual(z(second, 180), "S M-2SF7Q4190731")
        self.assertEqual(z(second, 112), "MARS-OLY-01 PLANT ROOM")
        self.assertEqual(z(second, 146), "Original MIC Equipment")
        reads = self.h.events.of("read_szl")
        self.assertEqual([(e["s7_szl_id"], e["s7_szl_index"]) for e in reads],
                         [(0x11, 1), (0x11, 1), (0x1C, 1)])

    def test_one_part_answers(self):
        sock = connected(self.h)
        fields, code, ts, payload, answer = szl(sock, 0x0424)
        self.assertEqual(answer.param[4:10], b"\x12\x84\x01\x00\x00\x00")
        self.assertEqual((fields.error, code, ts), (0, 0xFF, 0x09))
        self.assertEqual(payload[:8], struct.pack(">HHHH", 0x0424, 0, 20, 1))
        self.assertEqual(payload[8 + 3], 0x08)

    def test_parts_at_a_pdu_of_240(self):
        sock = connected(self.h, pdu=240)
        whole = s7.szl_answer(0x001C, 0, self.plant.sis_state(), CFG["sis"])
        fields, code, ts, first, answer = szl(sock, 0x001C)
        self.assertEqual(fields.last, 1)
        self.assertNotEqual(fields.sequence, 0)
        self.assertEqual(fields.sequence, fields.data_ref)
        self.assertEqual(first[:8], struct.pack(">HHHH", 0x001C, 0, 34, 10))
        self.assertLessEqual(len(answer.param) + len(answer.data) + 10, 240)
        parts = [first[8:]]
        conversation = fields.sequence
        while fields.last:
            fields, code, ts, part, answer = ud_request(sock, 4, 1, sequence=conversation, follow_up=True)
            self.assertEqual((fields.sequence, fields.data_ref, fields.error), (conversation,) * 2 + (0,))
            self.assertEqual(len(part) % 34, 0)
            parts.append(part)
        self.assertEqual(b"".join(parts), b"".join(whole[1]))
        self.assertEqual(len(self.h.events.of("read_szl")), 1)      # one event a request

    def test_the_diagnostic_buffer_in_parts_at_480(self):
        with self.plant.lock:
            for n in range(64):
                self.plant._diag(0xA242, 0, n)
        client = self.h.client()
        entries = client.diagnostic()
        self.assertEqual(len(entries), 64)
        self.assertEqual([e["info2"] for e in entries[:3]], [63, 62, 61])
        sock = connected(self.h)
        fields, _, _, first, _ = szl(sock, 0x00A0)
        self.assertEqual(fields.last, 1)
        self.assertEqual(len(first), 8 + 22 * 20)
        self.assertEqual(len(client.diagnostic(10)), 10)

    def test_a_follow_up_with_nothing_in_progress_and_one_abandoned(self):
        sock = connected(self.h, pdu=240)
        fields, code, ts, payload, _ = ud_request(sock, 4, 1, sequence=7, follow_up=True)
        self.assertEqual((fields.error, code, ts, payload), (0x8104, 0x0A, 0, b""))
        first, *_ = szl(sock, 0x001C)
        szl(sock, 0x0424)                       # any other request abandons the answer in parts
        fields, code, _, _, _ = ud_request(sock, 4, 1, sequence=first.sequence, follow_up=True)
        self.assertEqual((fields.error, code), (0x8104, 0x0A))
        # a new answer in parts gets a new conversation id
        again, *_ = szl(sock, 0x001C)
        self.assertNotEqual(again.sequence, first.sequence)

    def test_a_job_between_the_parts_abandons_them(self):
        sock = connected(self.h, pdu=240)
        first, *_ = szl(sock, 0x001C)
        self.assertEqual(first.last, 1)
        answer = exchange(sock, JOB, read_param((2, 2, 1, DB, 0)))
        self.assertEqual(answer.error, 0)
        fields, code, _, _, _ = ud_request(sock, 4, 1, sequence=first.sequence, follow_up=True)
        self.assertEqual((fields.error, code), (0x8104, 0x0A))

    def test_an_szl_not_answered(self):
        sock = connected(self.h)
        for szl_id, index in ((0x0D91, 0), (0x0011 | 0x0F00 | 0x0090, 0), (0x0232, 1)):
            with self.subTest(hex(szl_id)):
                fields, code, ts, payload, answer = szl(sock, szl_id, index)
                self.assertEqual((fields.error, code, ts, payload), (0xD401, 0x0A, 0, b""))
                self.assertEqual(answer.data, b"\x0a\x00\x00\x00")
        event = self.h.events.of("read_szl")[-1]
        self.assertEqual((event["outcome"], event["exception"]), ("exception", 0xD401))

    def test_every_szl_with_the_client(self):
        client = self.h.client()
        for szl_id, index, length, count in ((0x0000, 0, 2, 14), (0x0011, 0, 28, 3), (0x0111, 1, 28, 1),
                                             (0x001C, 0, 34, 10), (0x011C, 9, 34, 1), (0x0424, 0, 20, 1),
                                             (0x0074, 0, 4, 5), (0x0019, 0, 4, 5), (0x0174, 6, 4, 1),
                                             (0x0131, 1, 40, 1), (0x0132, 4, 40, 1), (0x0232, 4, 40, 1),
                                             (0x00A0, 0, 20, 0), (0x01A0, 5, 20, 0), (0x0F11, 0, 28, 0),
                                             (0x0FA0, 0, 20, 0)):
            with self.subTest(hex(szl_id)):
                got_length, records = client.read_szl(szl_id, index)
                self.assertEqual((got_length, len(records)), (length, count))
        self.assertEqual(client.cpu_mode(), "RUN")
        self.assertEqual(client.leds()[4], (1, 0))
        self.assertEqual(client.protection()["sch_rel"], 2)


class UserdataTests(ServerCase):
    def setUp(self):
        super().setUp()
        self.sock = connected(self.h)

    def test_unknown_groups_and_set_clock(self):
        for group, sub in ((0x01, 0x01), (0x02, 0x01), (0x04, 0x02), (0x03, 0x04), (0x06, 0x01),
                           (0x07, 0x02), (0x05, 0x03)):
            with self.subTest(group=group, sub=sub):
                fields, code, ts, payload, answer = ud_request(self.sock, group, sub, b"\x00" * 10)
                self.assertEqual((fields.error, code, ts, payload), (0x8104, 0x0A, 0, b""))
                self.assertEqual((fields.group, fields.subfunction, fields.kind), (group, sub, 8))
        self.assertEqual(self.h.events.of("set_clock")[-1]["exception"], 0x8104)
        self.assertEqual(self.h.events.of("unsupported_function")[0]["function_code"], 0x0101)

    def test_the_passwords(self):
        password = bytes([0x55 ^ c for c in b"secret  "])
        fields, code, ts, payload, _ = ud_request(self.sock, 5, 1, password)
        self.assertEqual((fields.error, code, ts, payload), (0xD605, 0x0A, 0, b""))
        fields, code, ts, payload, answer = ud_request(self.sock, 5, 2)
        self.assertEqual((fields.error, code, ts, payload), (0, 0x0A, 0, b""))
        set_event, clear_event = self.h.events.of("set_password")[0], self.h.events.of("clear_password")[0]
        self.assertEqual((set_event["outcome"], set_event["exception"], set_event["value"]),
                         ("refused", 0xD605, {"length": 8}))
        self.assertNotIn(password.hex(), str(set_event))
        self.assertEqual((clear_event["outcome"], clear_event["function_code"]), ("success", 0x0502))

    def test_the_clock(self):
        fields, code, ts, payload, _ = ud_request(self.sock, 7, 1)
        self.assertEqual((fields.error, code, ts, len(payload)), (0, 0xFF, 0x09, 10))
        self.assertEqual(payload[:2], b"\x00\x20")
        client = self.h.client()
        self.assertLess(abs(client.clock() - time.time()), 2.0)

    def test_the_blocks(self):
        fields, code, _, payload, _ = ud_request(self.sock, 3, 1)
        self.assertEqual(len(payload), 28)
        self.assertEqual([payload[i:i + 4].hex() for i in range(0, 28, 4)],
                         ["30380001", "30450000", "30430000", "30410003", "30420000", "30440000", "30460000"])
        _, _, _, dbs, _ = ud_request(self.sock, 3, 2, b"\x30\x41")
        self.assertEqual(dbs.hex(), "00010105" "00020105" "00640105")
        _, _, _, obs, _ = ud_request(self.sock, 3, 2, b"\x30\x38")
        self.assertEqual(obs.hex(), "00010101")
        fields, code, _, _, _ = ud_request(self.sock, 3, 2, b"\x30\x43")
        self.assertEqual((fields.error, code), (0xD20E, 0x0A))
        _, _, _, info, _ = ud_request(self.sock, 3, 3, b"\x30\x41" + b"00100" + b"A")
        self.assertEqual(len(info), 78)
        self.assertEqual(struct.unpack(">HI", info[12:18]), (100, 126))
        self.assertEqual(info[58:66], b"SAFE_PAR")
        _, _, _, ob1, _ = ud_request(self.sock, 3, 3, b"\x30\x38" + b"00001" + b"A")
        self.assertEqual((ob1[1], ob1[10], ob1[11], struct.unpack(">H", ob1[40:42])[0]), (0x38, 1, 8, 2))
        fields, code, _, _, _ = ud_request(self.sock, 3, 3, b"\x30\x41" + b"00005" + b"A")
        self.assertEqual((fields.error, code), (0xD209, 0x0A))
        self.assertEqual([e["s7_block"] for e in self.h.events.of("block_info")], ["DB100", "OB1", "DB5"])


class UploadTests(ServerCase):
    def upload(self, sock, name):
        start = exchange(sock, JOB, bytes([0x1D, 0, 0, 0, 0, 0, 0, 0, 9]) + name)
        if start.error:
            return start, None
        self.assertEqual(len(start.param), 16)
        self.assertEqual(start.param[:7], b"\x1d\x00\x01\x00\x00\x00\x00")
        self.assertEqual(start.param[8], 0x07)
        upload_id, data = start.param[7], b""
        while True:
            part = exchange(sock, JOB, bytes([0x1E, 0, 0, 0, 0, 0, 0, upload_id]))
            length, marker = struct.unpack(">HH", part.data[:4])
            self.assertEqual((marker, length), (0x00FB, len(part.data) - 4))
            data += part.data[4:]
            if part.param == b"\x1e\x00":
                break
            self.assertEqual(part.param, b"\x1e\x01")
        end = exchange(sock, JOB, bytes([0x1F, 0, 0, 0, 0, 0, 0, upload_id]))
        self.assertEqual((end.param, end.data), (b"\x1f", b""))
        return start, data

    def test_upload_byte_for_byte(self):
        sock = connected(self.h)
        start, block = self.upload(sock, b"_0A00100A")
        self.assertEqual(start.param[9:16], b"0000126")
        expected = s7.build_block("DB", 100, s7.S7Map(CFG["points"], CFG["sis"]).images(
            self.plant.sis_state()["values"])[("DB", 100)], "MIC", "SIS2000", "SAFE_PAR",
            s7.parse_program_date("2026-03-14 09:12:00"))
        self.assertEqual(block, expected)
        _, ob1 = self.upload(sock, b"_0800001A")
        self.assertEqual(ob1[36:38], b"\x65\x00")
        _, db1 = self.upload(sock, b"_0A00001A")
        self.assertEqual(len(db1), 36 + 42 + 36)
        start, _ = self.upload(sock, b"_0A00003A")
        self.assertEqual(start.error, 0xD209)
        events = self.h.events.of("upload")
        self.assertEqual([(e["s7_block"], e["quantity"]) for e in events],
                         [("DB100", 126), ("OB1", 74), ("DB1", 114), ("DB3", None)])

    def test_upload_in_parts_at_240(self):
        sock = connected(self.h, pdu=240)
        with self.plant.lock:
            self.plant.values["sif1_trip_point"] = 150.0
        _, block = self.upload(sock, b"_0A00100A")
        self.assertEqual(struct.unpack(">f", block[36:40])[0], 150.0)


class DownloadTests(ServerCase):
    def setUp(self):
        super().setUp()
        self.turn(key="PROGRAM")

    def test_the_reversed_exchange(self):
        sock = connected(self.h)
        values = self.plant.sis_state()["values"]
        block = db100_block(values, sif1_trip_point=150.0, sif1_votes=4)
        answer, jobs = download(sock, block)
        self.assertEqual((answer.error, answer.param, answer.data), (0, b"\x1a", b""))
        self.assertEqual(len(jobs), 2)
        # download ended's bytes 2 and 3 are its error code: 0
        for raw, function, unknown in zip(jobs, (0x1B, 0x1C), (1, 0)):
            self.assertEqual(len(raw), 28)
            self.assertEqual(raw[0:2], b"\x32\x01")
            self.assertEqual(struct.unpack(">HH", raw[6:10]), (18, 0))
            self.assertEqual(raw[10:], bytes([function, 0, unknown, 0, 0, 0, 0, 0, 9]) + b"_0A00100P")
        # activated once the client acknowledges download ended
        for _ in range(50):
            if any(c[0] == "download" for c in self.plant.calls):
                break
            time.sleep(0.02)
        [call] = [c for c in self.plant.calls if c[0] == "download"]
        self.assertEqual(call[1]["sif1_trip_point"], 150.0)
        self.assertEqual(len(call[1]), 21)          # every DB100 point
        event = self.h.events.of("download")[-1]
        self.assertEqual((event["outcome"], event["s7_block"], event["quantity"]), ("success", "DB100", 126))
        self.assertEqual(event["value"], {"changed": ["sif1_trip_point", "sif1_votes"]})

    def test_the_key_and_other_blocks(self):
        block = db100_block(self.plant.sis_state()["values"])
        for key, db100, db1 in (("REMOTE", 0xD241, 0xD241), ("RUN", 0xD241, 0xD241), ("PROGRAM", None, 0xD242)):
            with self.subTest(key=key):
                self.turn(key=key)
                sock = connected(self.h)
                answer, jobs = download(sock, block)
                self.assertEqual(answer.error or None, db100)
                answer = exchange(sock, JOB, download_request_param(b"_0A00001P", 114, 42), ref=4)
                self.assertEqual(answer.error, db1)
        refused = [e for e in self.h.events.of("download") if e["outcome"] == "refused"]
        self.assertEqual([e["exception"] for e in refused], [0xD241] * 4 + [0xD242])
        self.assertEqual(refused[0]["exception"], 53825)
        self.assertEqual(len([c for c in self.plant.calls if c[0] == "download"]), 1)

    def test_a_bad_block_is_not_activated(self):
        good = db100_block(self.plant.sis_state()["values"])
        for name, block in (("magic", b"\x71" + good[1:]), ("number", good[:6] + b"\x00\x65" + good[8:]),
                            ("body", good[:34] + b"\x00\x31" + good[36:])):
            with self.subTest(name):
                self.plant.calls.clear()
                answer, _ = download(connected(self.h), block)
                self.assertEqual(answer.error, 0)
                for _ in range(50):
                    if self.plant.calls:
                        break
                    time.sleep(0.02)
                self.assertEqual(self.plant.calls[0][:2], ("download", None))
                self.assertEqual(self.plant.diagnostic[0]["id"], 0xA244)
                event = self.h.events.of("download")[-1]
                self.assertEqual(event["outcome"], "refused")
                self.assertEqual(event["value"]["changed"], [])

    def test_one_download_at_a_time_and_nothing_else_during_it(self):
        first = connected(self.h)
        answer = exchange(first, JOB, download_request_param(), ref=3)
        self.assertEqual(answer.error, 0)
        job, _ = recv_pdu(first)
        self.assertEqual(s7.parse_pdu(job).param[0], 0x1B)
        second = connected(self.h)
        self.assertEqual(exchange(second, JOB, download_request_param(), ref=3).error, 0x8302)
        during = exchange(first, JOB, read_param((2, 1, 1, DB, 0)), ref=8)
        self.assertEqual((during.ref, during.error), (8, 0x8401))
        fields, code, _, _, _ = szl(first, 0x0424)
        self.assertEqual((fields.error, code), (0x8401, 0x0A))

    def test_a_client_that_stops_answering(self):
        self.h.server.download_timeout = 0.4
        first = connected(self.h)
        self.assertEqual(exchange(first, JOB, download_request_param(), ref=3).error, 0)
        recv_pdu(first)
        time.sleep(0.8)
        # abandoned with nothing applied; the connection stays, and another may download
        self.assertEqual(exchange(first, JOB, read_param((2, 1, 1, DB, 0)), ref=8).error, 0)
        event = self.h.events.of("download")[-1]
        self.assertEqual((event["outcome"], event["value"]["reason"]), ("refused", "no answer from the client"))
        answer, _ = download(connected(self.h), db100_block(self.plant.sis_state()["values"]))
        self.assertEqual(answer.error, 0)
        self.assertNotIn("download", [c[0] for c in self.plant.calls][:-1])

    def test_a_client_that_closes_during_it(self):
        first = connected(self.h)
        exchange(first, JOB, download_request_param(), ref=3)
        recv_pdu(first)
        first.close()
        for _ in range(50):
            if self.h.server.downloading is None:
                break
            time.sleep(0.02)
        self.assertIsNone(self.h.server.downloading)
        self.assertEqual(self.h.events.of("download")[-1]["value"]["reason"], "the connection closed")


class ControlTests(ServerCase):
    def control(self, sock, param, ref=5):
        answer = exchange(sock, JOB, param, ref=ref)
        self.assertEqual(answer.rosctr, ACK_DATA)
        self.assertEqual((answer.param, answer.data), (param[:1], b""))
        return answer.error

    def test_the_key_matrix_on_control(self):
        cases = {"RUN": (0xD241, 0xD241, 0xD241, 0xD241, 0xD241, 0, 0x8104, 0x8104),
                 "REMOTE": (0xD241, 0xD241, 0xD241, 0xD241, 0xD241, 0, 0x8104, 0x8104),
                 "PROGRAM": (0, 0, 0, 0, 0, 0, 0x8104, 0x8104)}
        for key, expected in cases.items():
            with self.subTest(key=key):
                self.turn(key=key)
                sock = connected(self.h)
                got = []
                for param in (STOP_PARAM, WARM_PARAM, COLD_PARAM, GARB_PARAM, MODU_PARAM, INSE_PARAM,
                              DELE_PARAM, SNAP7_DELE_PARAM):
                    got.append(self.control(sock, param))
                self.assertEqual(tuple(got), expected)
                self.plant.tick()

    def test_stop_and_the_restarts(self):
        self.turn(key="PROGRAM")
        sock = connected(self.h)
        self.assertEqual(self.control(sock, STOP_PARAM), 0)
        self.assertEqual(self.plant.mode, "STOP")
        self.assertEqual(self.control(sock, STOP_PARAM), 0)            # a STOP in STOP succeeds
        self.assertEqual(self.control(sock, WARM_PARAM), 0)
        self.assertEqual(self.plant.mode, "STARTUP")
        self.plant.tick()
        self.assertEqual(self.control(sock, WARM_PARAM), 0)            # a start in RUN succeeds
        events = self.h.events.of("plc_start")
        self.assertEqual([e["value"] for e in events], [{"restart": "warm"}, {"restart": "warm"}])
        self.assertEqual([c[1] for c in self.plant.calls if c[0] == "control"], ["stop", "stop", "warm", "warm"])

    def test_the_cpu_switch_holds_a_stop(self):
        for key, code in (("PROGRAM", 0xD081), ("REMOTE", 0xD241), ("RUN", 0xD241)):
            with self.subTest(key=key):
                self.turn(key=key, cpu="STOP")
                sock = connected(self.h)
                self.assertEqual(self.control(sock, WARM_PARAM), code)
                self.assertEqual(self.control(sock, COLD_PARAM), code)
                self.assertEqual(self.plant.mode, "STOP")
                self.turn(cpu="RUN")
                self.plant.tick()

    def test_a_cold_restart_clears_the_servers_memory(self):
        self.turn(key="PROGRAM")
        sock = connected(self.h)
        param, data = write_request((2, 2, 0, M_AREA, 0, 0x04, 16, b"\x12\x34"),
                                    (2, 1, 2, DB, 8, 0x04, 8, b"\x77"))
        exchange(sock, JOB, param, data)
        self.control(sock, STOP_PARAM)
        self.control(sock, WARM_PARAM)
        self.plant.tick()
        self.assertEqual([i[3] for i in read_items(exchange(sock, JOB, read_param(
            (2, 2, 0, M_AREA, 0), (2, 1, 2, DB, 8))))], [b"\x12\x34", b"\x77"])     # a warm restart keeps them
        self.control(sock, STOP_PARAM)
        self.control(sock, COLD_PARAM)
        self.assertEqual([i[3] for i in read_items(exchange(sock, JOB, read_param(
            (2, 2, 0, M_AREA, 0), (2, 1, 2, DB, 8))))], [b"\x00\x00", b"\x00"])

    def test_events_for_control(self):
        sock = connected(self.h)
        self.control(sock, STOP_PARAM)
        self.control(sock, INSE_PARAM)
        self.control(sock, DELE_PARAM)
        self.control(sock, pi_param(b"_XYZW"))
        stop, = self.h.events.of("plc_stop")
        self.assertEqual((stop["outcome"], stop["exception"], stop["function_code"]), ("refused", 53825, 0x29))
        insert, = self.h.events.of("insert_block")
        self.assertEqual((insert["outcome"], insert["s7_block"]), ("success", "DB100"))
        delete, = self.h.events.of("delete_block")
        self.assertEqual((delete["outcome"], delete["exception"]), ("exception", 0x8104))
        other, = self.h.events.of("plc_control")
        self.assertEqual(other["value"]["service"], "_XYZW")
        self.assertFalse([c for c in self.plant.calls if c[0] == "control"])


class ErrorTableTests(ServerCase):
    def test_unknown_rosctr_and_functions(self):
        sock = connected(self.h)
        answer = exchange(sock, 0x05, b"\x04\x00")
        self.assertEqual((answer.rosctr, answer.error), (ACK_DATA, 0x8104))
        for function in (0x00, 0x1B, 0x1C, 0x99):
            with self.subTest(function=hex(function)):
                answer = exchange(sock, JOB, bytes([function, 0, 0, 0]))
                self.assertEqual((answer.rosctr, answer.error, answer.param[:1]), (ACK_DATA, 0x8104, bytes([function])))
        unsupported = self.h.events.of("unsupported_function")
        self.assertEqual([e["function_code"] for e in unsupported], [4, 0x00, 0x1B, 0x1C, 0x99])
        self.assertTrue(all(e["exception"] == 0x8104 for e in unsupported))

    def test_an_error_answer_has_its_functions_layout(self):
        """Wireshark reads an error answer's parameter as the function's own
        answer: a setup communication's eight bytes, a start upload's status,
        upload id and block length, a read var's item count."""
        sock = connected(self.h)
        answer = exchange(sock, JOB, b"\xf0\x00")             # a short second setup
        self.assertEqual((answer.error, answer.param), (0x8500, b"\xf0" + bytes(7)))
        answer = exchange(sock, JOB, bytes([0x1D, 0, 0, 0, 0, 0, 0, 0, 9]) + b"_0A00007A")
        self.assertEqual((answer.error, answer.param), (0xD209, b"\x1d" + bytes(8)))
        answer = exchange(sock, JOB, bytes([0x04, 0]))
        self.assertEqual((answer.error, answer.param), (0x8500, b"\x04\x00"))
        for function in (0x00, 0x1A, 0x1E, 0x28, 0x29):
            with self.subTest(function=hex(function)):
                answer = exchange(sock, JOB, bytes([function]))
                self.assertEqual(answer.param[:1], bytes([function]))

    def test_a_malformed_pdu(self):
        sock = connected(self.h)
        # the header's lengths do not match the PDU
        send_pdu(sock, s7.s7_pdu(JOB, 6, b"\x04\x01") + b"\x00\x00")
        answer = s7.parse_pdu(recv_pdu(sock)[0])
        self.assertEqual((answer.ref, answer.error), (6, 0x8500))
        # not S7 at all
        send_pdu(sock, b"\x00" * 12)
        self.assertTrue(closed_with_fin(sock))


class LimitTests(ServerCase):
    def test_sixteen_outside_connections_and_the_reserve(self):
        socks = [connected(self.h) for _ in range(16)]
        extra = self.h.raw()
        self.assertIsNone(cotp_connect(extra))
        self.assertEqual(self.h.events.of("connect")[-1]["value"], "connection limit")
        station = self.h.station()
        self.assertTrue(station.connected)
        historian = self.h.historian()
        self.assertEqual(historian.read([("DB", 1, 0, 42)])[0][22:24], b"\x00\x02")
        socks[0].close()
        time.sleep(0.2)
        self.assertIsNotNone(cotp_connect(self.h.raw()))

    def test_the_idle_close_is_a_fin(self):
        self.h.server.idle_seconds = 0.5
        sock = connected(self.h)
        started = time.monotonic()
        self.assertTrue(closed_with_fin(sock, timeout=3))
        self.assertGreater(time.monotonic() - started, 0.4)
        sock = self.h.raw()                    # one that never sends its CR
        self.assertTrue(closed_with_fin(sock, timeout=3))


    def test_a_client_that_stops_reading_is_closed_when_idle(self):
        """A client that sends requests and never reads the answers is closed
        once its last complete request is idle_seconds old, and its slot is
        free again: the answers it has not read are dropped, and it ends with a
        FIN, not a reset."""
        self.h.server.idle_seconds = 1.0
        patcher = mock.patch.object(s7_server, "CLOSE_LINGER", 0.5)
        patcher.start()
        self.addCleanup(patcher.stop)
        sock = self.h.raw()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        self.assertIsNotNone(cotp_connect(sock))
        setup(sock, 480)
        # small socket buffers on both sides, so that the answers back up into
        # the server's own buffer at once, as over a slow or full network
        for conn in list(self.h.server._connections):
            conn.writer.transport.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        request = s7.tpkt(s7.cotp_dt(s7.s7_pdu(JOB, 1, read_param((2, 256, 0, M_AREA, 0), (2, 128, 0, I_AREA, 0),
                                                                      (2, 60, 0, Q_AREA, 0)))))
        count, frame = 600, 4 + 3 + 470        # about 290 kB of answers, never read
        sock.settimeout(5)
        try:
            sock.sendall(request * count)
        except socket.timeout:
            pass                               # the server stopped reading: what is wanted
        deadline = time.monotonic() + 15
        while self.h.server._outside and time.monotonic() < deadline:
            time.sleep(0.2)
        self.assertEqual(self.h.server._outside, 0)
        while self.h.server._connections and time.monotonic() < deadline:
            time.sleep(0.2)
        self.assertEqual(len(self.h.server._connections), 0)
        sock.settimeout(10)
        received = 0
        while True:
            chunk = sock.recv(65536)           # a reset would raise here
            if not chunk:
                break
            received += len(chunk)
        self.assertLess(received, count * frame)


class EventTests(ServerCase):
    def test_every_event_carries_every_key(self):
        client = self.h.client()
        client.read([("DB", 1, 0, 42), ("Q", None, 0, 2)])
        client.read_szl(0x0424)
        for event in self.h.events.events:
            self.assertEqual(list(event), list(FIELDS))
            self.assertEqual((event["protocol"], event["destination_port"]), ("s7", self.h.port))

    def test_the_fields(self):
        client = self.h.client(slot=1, connection_type=1)
        connect, setup_event = self.h.events.of("connect")[0], self.h.events.of("setup_communication")[0]
        self.assertEqual((connect["s7_tsap"], connect["outcome"], connect["function_code"]), ("0101", "success", None))
        self.assertEqual(connect["value"], {"type": 1, "rack": 0, "slot": 1, "tpdu": 1024})
        self.assertEqual((connect["actor"], connect["simulated"], connect["source_ip"]), ("external", False, "127.0.0.1"))
        self.assertIsInstance(connect["source_port"], int)
        self.assertEqual(setup_event["value"], {"pdu": 480, "jobs": 2})
        client.read([("DB", 100, 0, 8), ("Q", None, 0, 2)])
        read = self.h.events.of("read_var")[-1]
        self.assertEqual((read["s7_area"], read["s7_db"], read["address"], read["quantity"]), ("DB", 100, 0, 2))
        self.assertEqual(read["value"][0], {"area": "DB", "db": 100, "start": 0, "type": "BYTE", "count": 8,
                                            "code": 255})
        self.assertEqual(read["point"], "sif1_trip_point,sif1_votes,sif1_delay,sif1_charger_relay")
        self.assertEqual(client.write("M", None, 0, bytes(range(100))), 0x03)
        write = self.h.events.of("write_var")[-1]
        self.assertEqual((write["outcome"], write["exception"], write["s7_area"]), ("refused", 3, "M"))
        self.assertEqual(len(bytes.fromhex(write["value"][0]["data"])), 64)

    def test_what_is_not_logged(self):
        station = self.h.station()
        station.read([("DB", 1, 0, 42), ("DB", 2, 0, 4), ("DB", 100, 0, 50), ("Q", None, 0, 2),
                      ("I", None, 0, 1), ("I", None, 64, 10)])
        station.cpu_mode()
        station.leds()
        station.read_szl(0x0232, 4)
        sock = self.h.raw()                    # the health check: closed before its CR
        sock.close()
        time.sleep(0.3)
        self.assertEqual(self.h.events.events, [])

    def test_the_historian_is_simulated(self):
        historian = self.h.historian()
        historian.read([("DB", 1, 0, 42), ("Q", None, 0, 2)])
        events = self.h.events.events
        self.assertEqual([e["operation"] for e in events], ["connect", "setup_communication", "read_var"])
        self.assertTrue(all(e["actor"] == "historian" and e["simulated"] for e in events))
        self.assertEqual(events[0]["s7_tsap"], "0302")

    def test_the_station_answer_is_148_bytes(self):
        sock = connected(self.h, source_port=self.h.server.hmi_port, called=0x0202)
        send_pdu(sock, s7.s7_pdu(JOB, 2, read_param((2, 42, 1, DB, 0), (2, 4, 2, DB, 0), (2, 50, 100, DB, 0),
                                                    (2, 2, 0, Q_AREA, 0), (2, 1, 0, I_AREA, 0),
                                                    (2, 10, 0, I_AREA, 64 * 8))))
        answer, _ = recv_pdu(sock)
        self.assertEqual(len(answer), 148)


class HostileInputTests(ServerCase):
    def assert_still_serving(self):
        client = self.h.client()
        self.assertEqual(client.read([("DB", 100, 0, 4)])[0], b"\x42\x34\x00\x00")
        client.close()

    def test_fragments_and_a_slow_drip(self):
        sock = self.h.raw()
        frame = s7.tpkt(s7.cotp_cr(1, 0x100, 0x102))
        for byte in frame:
            sock.send(bytes([byte]))
            time.sleep(0.005)
        self.assertEqual(recv_tpkt(sock)[1], 0xD0)
        pdu = s7.s7_pdu(JOB, 1, struct.pack(">BBHHH", 0xF0, 0, 1, 1, 480))
        frames = b"".join(s7.tpkt(s7.cotp_dt(bytes([b]), last=i == len(pdu) - 1)) for i, b in enumerate(pdu))
        for at in range(0, len(frames), 3):
            sock.send(frames[at:at + 3])
            time.sleep(0.002)
        self.assertEqual(s7.parse_pdu(recv_pdu(sock)[0]).param[0], 0xF0)
        self.assert_still_serving()

    def test_false_lengths(self):
        self.h.server.idle_seconds = 0.6
        sock = self.h.raw()
        sock.sendall(b"\x03\x00\x03\xe8" + bytes(10))      # a TPKT that never arrives whole
        self.assert_still_serving()
        self.assertTrue(closed_with_fin(sock, timeout=3))
        sock = connected(self.h)
        send_tpkt(sock, bytes([0x05, 0xF0, 0x80]) + bytes(10))   # a DT whose length indicator lies
        self.assertTrue(closed_with_fin(sock))
        sock = connected(self.h)
        send_pdu(sock, s7.s7_pdu(JOB, 3, b"\x04\x14" + bytes(10)))   # 20 items announced, none there
        self.assertEqual(s7.parse_pdu(recv_pdu(sock)[0]).error, 0x8500)
        send_pdu(sock, s7.s7_pdu(JOB, 4, read_param((2, 1, 1, DB, 0)))[:-3])   # header longer than the PDU
        self.assertEqual(s7.parse_pdu(recv_pdu(sock)[0]).error, 0x8500)
        self.assert_still_serving()

    def test_random_bytes_from_a_fixed_seed(self):
        rng = random.Random(20261225)
        for n in range(90):
            sock = self.h.raw()
            try:
                if n % 3:
                    cotp_connect(sock)
                    if n % 3 == 2:
                        setup(sock)
                    blob = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 300)))
                    if n % 2:
                        send_pdu(sock, blob)
                    else:
                        sock.sendall(blob)
                else:
                    sock.sendall(bytes(rng.randrange(256) for _ in range(rng.randrange(1, 300))))
                sock.settimeout(0.1)
                try:
                    while sock.recv(4096):
                        pass
                except (socket.timeout, ConnectionError):
                    pass
            finally:
                sock.close()
        self.assert_still_serving()

    def test_no_request_costs_more_than_a_few_milliseconds(self):
        server, costs = self.h.server, []
        handle = server._on_pdu

        async def timed(conn, raw):
            # the event loop thread's own CPU time: the client runs in this
            # process too, and wall time would count its turns at the GIL
            started = time.thread_time()
            try:
                await handle(conn, raw)
            finally:
                costs.append(time.thread_time() - started)

        server._on_pdu = timed
        client = self.h.client()
        sock = connected(self.h)
        requests = [
            lambda: client.read([("DB", 1, 0, 42), ("DB", 2, 0, 4), ("DB", 100, 0, 50), ("Q", None, 0, 2),
                                 ("I", None, 0, 1), ("I", None, 64, 10)]),
            lambda: client.read_szl(0x001C), lambda: client.read_szl(0x0011),
            lambda: client.read_szl(0x0424), lambda: client.read_szl(0x0074),
            lambda: exchange(sock, JOB, read_param(*[(2, 2, 1, DB, 2 * i * 8) for i in range(20)])),
            lambda: exchange(sock, JOB, read_param((2, 256, 0, M_AREA, 0), (2, 128, 0, I_AREA, 0),
                                                   (2, 128, 0, Q_AREA, 0))),
        ]
        for _ in range(20):
            for request in requests:
                request()
        # the server's own work on each PDU, answer written: a few
        # milliseconds. The ceiling allows for a virtual machine shared with
        # other work, whose threads' CPU time includes the host's steal; it
        # still catches work that grows with the input
        costs.sort()
        median, p95, slowest = costs[len(costs) // 2], costs[int(len(costs) * 0.95)], costs[-1]
        summary = "%d PDUs: median %.2f ms, 95%% %.2f ms, slowest %.2f ms" % (
            len(costs), median * 1000, p95 * 1000, slowest * 1000)
        self.assertGreaterEqual(len(costs), 140, summary)
        self.assertLess(median, 0.005, summary)
        self.assertLess(slowest, 0.1, summary)


# -- shared state, with the fake plant and with the real one ---------------------------

class ModePerConnection(S7Server):
    """A fault planted on purpose: the CPU's mode kept per connection, as it
    would be if a connection cached what it first read. The shared-state test
    must fail with it."""

    def _state(self, conn):
        state = dict(super()._state(conn))
        if not hasattr(conn, "planted_mode"):
            conn.planted_mode = (state["mode"], state["mode_event"], state["leds"], state["scan"])
        state["mode"], state["mode_event"], state["leds"], state["scan"] = conn.planted_mode
        return state


def shared_state(harness, tick):
    """The shared-state scenario with the key in PROGRAM. Returns what went
    wrong (empty when every connection sees the one SIS-01)."""
    failures = []

    def check(condition, what):
        if not condition:
            failures.append(what)

    harness.plant.sis_panel("key", value="PROGRAM")
    one, two = harness.client(slot=2, connection_type=1), harness.client(slot=1, connection_type=3)
    check(two.cpu_mode() == "RUN", "client 2 sees RUN first")
    beat = two.read([("DB", 1, 32, 2)])[0]
    try:
        one.job(STOP_PARAM)
    except S7Error as exc:
        check(False, "client 1's STOP refused 0x%04x" % exc.code)
    check(two.cpu_mode() == "STOP", "client 2 sees STOP")
    tick()
    tick()
    check(two.read([("DB", 1, 32, 2)])[0] == beat, "client 2 sees a still heartbeat")
    check(two.leds().get(5) == (1, 0), "client 2 sees the STOP LED lit")
    check(one.write("DB", 100, 4, b"\x00\x03") == 0xFF, "client 1 writes DB100")
    check(two.read([("DB", 100, 4, 2)])[0] == b"\x00\x03", "client 2 reads client 1's DB100 write")
    check(one.write("DB", 1, 0, struct.pack(">f", 22.5)) == 0xFF, "client 1 writes DB1 in STOP")
    tick()
    check(two.read([("DB", 1, 0, 4)])[0] == struct.pack(">f", 22.5), "client 2 reads client 1's DB1 bytes")
    harness.plant.sis_panel("key", value="REMOTE")
    try:
        two.job(WARM_PARAM)
        check(False, "client 2's restart accepted in REMOTE")
    except S7Error as exc:
        check(exc.code == 0xD241, "client 2's restart refused with 0xD241")
    check(one.write("DB", 1, 0, struct.pack(">f", 1.0)) == 0x03, "client 1's DB1 write refused in REMOTE")
    check(one.protection()["sch_rel"] == 2 and two.protection()["sch_rel"] == 2, "both read level 2")
    one.close()
    two.close()
    return failures


class SharedStateTests(unittest.TestCase):
    """Nothing about SIS-01 is kept per connection. Set S7_PLANTED_FAULT=1 to
    run test_shared_state with the planted fault, which must make it fail."""

    def run_scenario(self, server_class):
        h = Harness(FakePlant(), server_class=server_class)
        try:
            return shared_state(h, h.plant.tick)
        finally:
            h.close()

    def test_shared_state(self):
        planted = os.environ.get("S7_PLANTED_FAULT") == "1"
        failures = self.run_scenario(ModePerConnection if planted else S7Server)
        self.assertEqual(failures, [])

    def test_the_planted_fault_is_caught(self):
        failures = self.run_scenario(ModePerConnection)
        self.assertIn("client 2 sees STOP", failures)


# -- the real plant -------------------------------------------------------------------------

class Clock:
    """The plant's clock, advanced a second a tick by the test."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def real_plant(clock=None):
    """The plant with SIS-01 from the shipped config, or None while the plant
    has no SIS-01 or the shipped config does not load."""
    try:
        from facility import config as fconfig
        from facility.plant import Plant
        cfg = fconfig.load(os.path.join(os.path.dirname(__file__), "..", "..", "config", "facility.yaml"))
        if not hasattr(Plant, "sis_state"):
            return None, None
        return Plant(cfg["points"], cfg["timing"], cfg["physics"], rng=random.Random(1),
                     clock=clock or Clock(), sis=cfg["sis"]), cfg
    except Exception:
        return None, None


HAVE_REAL_PLANT = real_plant()[0] is not None


@unittest.skipUnless(HAVE_REAL_PLANT, "the plant has no SIS-01")
class RealPlantTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.plant, self.cfg = real_plant(self.clock)
        self.h = Harness(self.plant, cfg=self.cfg)
        self.addCleanup(self.h.close)
        # the plant's own events, state_change among them, in the same capture
        from facility.observer import PlantObserver
        self.plant.add_listener(PlantObserver(self.plant, self.h.events, self.cfg["points"]).on_change)

    def tick(self):
        self.clock.now += 1.0
        self.plant.tick(1.0, now=self.clock.now)

    def turn(self, key=None, cpu=None):
        if key is not None:
            self.assertEqual(self.plant.sis_panel("key", value=key)[0], "done")
        if cpu is not None:
            self.assertEqual(self.plant.sis_panel("cpu", value=cpu)[0], "done")

    def settle(self):
        """The CPU back in RUN with the switch at RUN, the key in PROGRAM."""
        self.turn(key="PROGRAM", cpu="RUN")
        for _ in range(10):
            if self.plant.sis_state()["mode"] == "RUN":
                return
            self.tick()
        self.fail("SIS-01 did not come back to RUN")

    def changes(self):
        return [e for e in self.h.events.events if e["event_type"] == "state_change"]

    def snapshot(self):
        state = self.plant.sis_state()
        images = s7.S7Map(self.cfg["points"], self.cfg["sis"]).images(state["values"], state["field"])
        return (state["signature"], state["mode"], bytes(images[("DB", 100)]), bytes(images[("Q", None)][:2]),
                state["load_memory"], state["db100_time"])

    def test_the_signature_cross_check(self):
        client = self.h.client()
        db100 = client.read([("DB", 100, 0, 50)])[0]
        crc = struct.unpack(">I", client.read([("DB", 1, 34, 4)])[0])[0]
        self.assertEqual(zlib.crc32(db100[:28]), crc)
        self.assertEqual(crc, self.plant.sis_state()["signature"])
        self.assertEqual(crc, 0x0952ADB6)
        self.turn(key="REMOTE")
        self.assertEqual(client.write("DB", 100, 0, struct.pack(">f", 150.0)), 0xFF)
        db100 = client.read([("DB", 100, 0, 50)])[0]
        crc = struct.unpack(">I", client.read([("DB", 1, 34, 4)])[0])[0]
        self.assertEqual(zlib.crc32(db100[:28]), crc)
        self.assertEqual(crc, self.plant.sis_state()["signature"])
        self.assertNotEqual(crc, 0x0952ADB6)

    def test_the_smoke_alert_level_over_s7(self):
        """Over S7comm: DB100 is 54 bytes, AAH-401.SP (DBD50) outside the
        signature, written in REMOTE with no range check; AAH-401 is
        DB1.DBX21.2, an alert with no trip."""
        client = self.h.client()
        self.addCleanup(client.close)
        db100 = client.read([("DB", 100, 0, 54)])[0]
        self.assertEqual((len(db100), db100[50:54].hex(), zlib.crc32(db100[:28])), (54, "40000000", 0x0952ADB6))
        self.turn(key="REMOTE")
        self.assertEqual(client.write("DB", 100, 50, struct.pack(">f", 25.0)), 0xFF)
        self.tick()
        self.assertEqual(struct.unpack(">I", client.read([("DB", 1, 34, 4)])[0])[0], 0x0952ADB6)
        self.assertEqual(struct.unpack(">f", client.read([("DB", 100, 50, 4)])[0])[0], 25.0)
        event = [e for e in self.changes() if e["point"] == "sif2_smoke_alert"][-1]
        self.assertEqual((event["operation"], event["value"]), ("sis_parameter", {"block": "DB100", "offset": 50}))
        entry = self.plant.sis_state()["diagnostic"][0]
        self.assertEqual((entry["id"], entry["info2"]), (0xA242, 50))
        # back to 2.0, AT-401 forced at 4.0: AAH-401 set, SIF-2 not in demand
        self.assertEqual(client.write("DB", 100, 50, struct.pack(">f", 2.0)), 0xFF)
        self.assertEqual(client.write("DB", 100, 46, struct.pack(">f", 4.0)), 0xFF)
        self.assertEqual(client.write("DB", 100, 28, bytes([0x10])), 0xFF)
        self.tick()
        self.assertEqual(client.read([("DB", 1, 21, 1)])[0][0] & 0x06, 0x06)      # FRCE and AAH-401
        self.assertEqual(client.read([("Q", None, 0, 2)])[0][1] & 0x02, 0)        # SIF-2.DMD not energised
        alert = [e for e in self.changes() if e["point"] == "sis_aah401"][-1]
        self.assertEqual((alert["operation"], alert["new_value"], alert["value"]["channel"]), ("sis_alert", 1, "AT-401"))

    def test_a_download_of_db100_needs_its_54_bytes(self):
        """A saved 50-byte DB100 (from before AAH-401.SP) is refused with
        0xA244; the 54-byte block is activated, the signature unchanged."""
        self.turn(key="PROGRAM")
        body = bytes(s7.S7Map(self.cfg["points"], self.cfg["sis"]).images(
            self.plant.sis_state()["values"])[("DB", 100)])
        self.assertEqual(len(body), 54)
        sock = connected(self.h)
        self.addCleanup(sock.close)
        download(sock, s7.build_block("DB", 100, body[:50], "MIC", "SIS2000", "SAFE_PAR", 0))
        for _ in range(50):
            if self.h.events.of("download"):
                break
            time.sleep(0.02)
        event = self.h.events.of("download")[-1]
        self.assertEqual((event["outcome"], event["value"]["reason"]), ("refused", "the body is not 54 bytes"))
        self.assertEqual(self.plant.sis_state()["diagnostic"][0]["id"], 0xA244)
        sock2 = connected(self.h)
        self.addCleanup(sock2.close)
        download(sock2, db100_block(self.plant.sis_state()["values"], sif2_smoke_alert=6.0))
        for _ in range(50):
            if self.plant.get("sif2_smoke_alert") == 6.0:
                break
            time.sleep(0.02)
        state = self.plant.sis_state()
        self.assertEqual((self.plant.get("sif2_smoke_alert"), state["signature"], state["load_memory"]["sif2_smoke_alert"]),
                         (6.0, 0x0952ADB6, 6.0))
        self.assertEqual(self.h.events.of("download")[-1]["quantity"], 126)

    def requests(self):
        return [e for e in self.h.events.of() if e["event_type"] == "protocol_request"]

    def test_shared_state_with_the_real_plant(self):
        h = self.h
        if os.environ.get("S7_PLANTED_FAULT") == "1":
            h = Harness(self.plant, cfg=self.cfg, server_class=ModePerConnection)
            self.addCleanup(h.close)
        self.assertEqual(shared_state(h, self.tick), [])

    def test_the_planted_fault_is_caught_with_the_real_plant(self):
        h = Harness(self.plant, cfg=self.cfg, server_class=ModePerConnection)
        self.addCleanup(h.close)
        self.assertIn("client 2 sees STOP", shared_state(h, self.tick))

    def test_the_key_matrix(self):
        levels = {"RUN": (3, 0, 3, 1, 0), "REMOTE": (2, 0, 2, 0, 0), "PROGRAM": (1, 0, 1, 2, 0)}
        writes = {  # area, db, offset, data
            "DB2": ("DB", 2, 1, b"\x00"), "DB100": ("DB", 100, 6, b"\x00\x05"),
            "DB1": ("DB", 1, 0, b"\x00"), "M": ("M", None, 0, b"\x00"),
            "I": ("I", None, 0, b"\x00"), "Q": ("Q", None, 0, b"\x23")}
        allowed = {"RUN": set(), "REMOTE": {"DB2", "DB100"},
                   "PROGRAM": {"DB2", "DB100", "DB1", "M", "I", "Q"}}
        refusing = [download_request_param(), download_request_param(b"_0A00001P", 114, 42),
                    STOP_PARAM, WARM_PARAM, COLD_PARAM, GARB_PARAM, MODU_PARAM]
        for switch in ("RUN", "STOP"):
            for key in ("RUN", "PROGRAM", "REMOTE"):
                with self.subTest(key=key, switch=switch):
                    self.settle()
                    self.turn(key=key, cpu=switch)
                    client = self.h.client(slot=2, connection_type=1)
                    sock = connected(self.h)
                    # answered alike in every position: setup (above), read var,
                    # every SZL, the block functions, upload, the clock, the passwords
                    self.assertEqual(len(client.read([("DB", 1, 0, 42), ("DB", 2, 0, 4), ("DB", 100, 0, 50),
                                                      ("Q", None, 0, 2), ("I", None, 0, 1), ("I", None, 64, 10),
                                                      ("M", None, 0, 4)])), 7)
                    for szl_id, index in ((0x0000, 0), (0x0011, 0), (0x0111, 1), (0x001C, 0), (0x011C, 1),
                                          (0x0424, 0), (0x0074, 0), (0x0019, 0), (0x0174, 4), (0x0131, 1),
                                          (0x0132, 4), (0x0232, 4), (0x00A0, 0), (0x01A0, 10), (0x0F11, 0)):
                        client.read_szl(szl_id, index)
                    self.assertEqual(len(client.userdata(3, 1)[1]), 28)
                    self.assertEqual(client.userdata(3, 2, b"\x30\x41")[1][:2], b"\x00\x01")
                    self.assertEqual(len(client.userdata(3, 3, b"\x30\x41" + b"00100A")[1]), 78)
                    self.assertLess(abs(client.clock() - time.time()), 5)
                    with self.assertRaises(S7Error) as caught:
                        client.userdata(5, 1, bytes(8))
                    self.assertEqual(caught.exception.code, 0xD605)
                    client.userdata(5, 2)
                    start = exchange(sock, JOB, bytes([0x1D, 0, 0, 0, 0, 0, 0, 0, 9]) + b"_0A00100A")
                    self.assertEqual((start.error, start.param[9:16]), (0, b"0000126"))
                    # the protection level and the mode, from SZL
                    protection = client.protection()
                    expected = levels[key][:3] + ((3,) if switch == "STOP" else levels[key][3:4]) + (0,)
                    self.assertEqual(tuple(protection[k] for k in ("sch_schal", "sch_par", "sch_rel", "bart_sch",
                                                                   "anl_sch")), expected)
                    self.assertEqual(client.cpu_mode(), "STOP" if switch == "STOP" else "RUN")
                    # write var to each area on its own
                    for name, (area, db, offset, data) in writes.items():
                        code = client.write(area, db, offset, data)
                        self.assertEqual(code, 0xFF if name in allowed[key] else 0x03, name)
                    for code_area, area in ((0x1D, T_AREA), (0x1C, C_AREA)):
                        param, payload = write_request((code_area, 1, 0, area, 0, 0x09, 2, b"\x00\x01"))
                        self.assertEqual(client.job(param, payload).data, b"\x03")
                    # what the key refuses changes nothing and is logged refused
                    before, changes = self.snapshot(), len(self.changes())
                    logged = len(self.requests())
                    for param in (refusing if key != "PROGRAM" else
                                  [download_request_param(b"_0A00001P", 114, 42)]
                                  + ([WARM_PARAM, COLD_PARAM] if switch == "STOP" else [])):
                        with self.assertRaises(S7Error) as caught:
                            client.job(param)
                        if key != "PROGRAM":
                            self.assertEqual(caught.exception.code, 0xD241)
                        elif param[0] == 0x1A:
                            self.assertEqual(caught.exception.code, 0xD242)
                        else:
                            self.assertEqual(caught.exception.code, 0xD081)
                    if key == "RUN":
                        param, payload = write_request((5, 1, 100, DB, 4 * 8, 0x05, 16, b"\x00\x04"),
                                                       (1, 1, 2, DB, 2, 0x03, 1, b"\x01"))
                        self.assertEqual(client.job(param, payload).data, b"\x03\x03")
                    self.assertEqual(self.snapshot(), before)
                    self.assertEqual(len(self.changes()), changes)
                    for event in self.requests()[logged:]:
                        self.assertEqual(event["outcome"], "refused", event["operation"])
                        self.assertIn(event["exception"], (0xD241, 0xD242, 0xD081, 3))
                    # always: _INSE succeeds, _DELE is not implemented
                    client.job(INSE_PARAM)
                    with self.assertRaises(S7Error) as caught:
                        client.job(DELE_PARAM)
                    self.assertEqual(caught.exception.code, 0x8104)
                    if key == "PROGRAM" and switch == "RUN":
                        # accepted: the download (activated at once), STOP, both
                        # restarts, compress and copy RAM to ROM
                        answer, jobs = download(sock, db100_block(self.plant.sis_state()["values"]))
                        self.assertEqual((answer.error, len(jobs)), (0, 2))
                        for _ in range(50):
                            if self.plant.sis_state()["diagnostic"][0]["id"] == 0xA243:
                                break
                            time.sleep(0.02)
                        self.assertEqual(self.plant.sis_state()["diagnostic"][0]["id"], 0xA243)
                        client.job(GARB_PARAM)
                        client.job(MODU_PARAM)
                        for restart in (WARM_PARAM, COLD_PARAM):
                            client.job(STOP_PARAM)
                            self.assertEqual(client.cpu_mode(), "STOP")
                            client.job(restart)
                            self.assertEqual(self.plant.sis_state()["mode"], "STARTUP")
                            for _ in range(10):
                                self.tick()
                            self.assertEqual(client.cpu_mode(), "RUN")
                    client.close()
                    sock.close()
        # SZL 0x0424 and 0x0074 read the same whatever the key: a key turn
        # is not a mode change, and lights or darkens no LED
        for switch in ("RUN", "STOP"):
            self.settle()
            self.turn(cpu=switch)
            client = self.h.client()
            seen = []
            for key in ("RUN", "PROGRAM", "REMOTE", "RUN"):
                self.turn(key=key)
                seen.append((client.read_szl(0x0424)[1], client.read_szl(0x0074)[1]))
            self.assertEqual(seen.count(seen[0]), 4, switch)
            self.assertEqual(s7.parse_mode(seen[0][0][0]), switch)
            client.close()

    def test_the_q_image_and_the_door_lamps(self):
        """QB0 and QB1 over S7 in each state, the door's lamp outputs Q1.2 to
        Q1.5 among them; a write to Q is refused in REMOTE and RUN, and
        acknowledged and never kept in PROGRAM, as before."""
        client = self.h.client()
        self.addCleanup(client.close)

        def q():
            return client.read([("Q", None, 0, 2)])[0].hex()

        def ticks(n):
            for _ in range(n):
                self.tick()

        self.assertEqual(q(), "2328")                                 # at rest: NORMAL lit for both
        self.assertEqual([client.read([("Q", None, 1, 1)])[0]], [b"\x28"])
        for key in ("REMOTE", "RUN"):
            self.turn(key=key)
            self.assertEqual(client.write("Q", None, 1, b"\x00"), 0x03, key)
            self.assertEqual(q(), "2328", key)
        self.turn(key="PROGRAM")
        self.assertEqual(client.write("Q", None, 0, b"\x00\x14"), 0xFF)
        self.assertEqual(q(), "2328")                                 # acknowledged, never kept
        self.turn(key="REMOTE")
        # a bypass on each function: its BYPASS lamp lit, its NORMAL lamp dark
        for sif, expected in (("SIF-1", "2325"), ("SIF-2", "2319")):
            self.assertEqual(self.plant.sis_panel("bypass", sif=sif, value=1)[0], "done")
            self.assertEqual(q(), expected, sif)
            self.assertEqual(self.plant.sis_panel("bypass", sif=sif, value=0)[0], "done")
            self.assertEqual(q(), "2328", sif)
        # SIF-1 tripped: TRIPPED and RESET from its relay Q0.6
        for sensor in ("sis_tt301a", "sis_tt301b"):
            self.plant.sis_inject(sensor, 50.0)
        ticks(6)
        self.assertEqual(q(), "6028")
        for sensor in ("sis_tt301a", "sis_tt301b"):
            self.plant.sis_inject(sensor, None)
        self.tick()
        self.assertEqual(self.plant.sis_panel("reset", sif="SIF-1")[0], "done")
        # SIF-2 tripped and discharged, the fire still detected, then gone
        self.plant.sis_inject("sis_at401", 13.0)
        for _ in range(60):
            self.tick()
            if self.plant.sis_state()["values"]["suppression"] == 2:
                break
        # SUP-401.REL (Q1.7) energised once the cylinder is empty, with the
        # fire still detected (Q1.1), then without it
        self.assertEqual(q(), "b7aa")
        self.plant.sis_inject("sis_at401", None)
        self.tick()
        self.assertEqual(q(), "b7a8")
        self.assertEqual(self.plant.sis_panel("reset", sif="SIF-2")[0], "done")
        # STOP: every output off, the lamps' and the release panel's included
        self.turn(key="PROGRAM")
        client.job(STOP_PARAM)
        self.assertEqual(q(), "0000")
        # a warm and a cold restart: dark in STARTUP, then SIF-1 tripped
        # (RESTART), NORMAL lit, and SUP-401.REL again (the cylinder is
        # still empty: a restart does not recharge it)
        for restart in (WARM_PARAM, COLD_PARAM):
            client.job(restart)
            self.assertEqual(q(), "0000")
            ticks(3)
            self.assertEqual((client.cpu_mode(), q()), ("RUN", "60a8"))
            self.assertEqual(self.plant.sis_panel("reset", sif="SIF-1")[0], "done")
            self.assertEqual(q(), "23a8")
            client.job(STOP_PARAM)

    def test_mixed_items_in_remote(self):
        self.turn(key="REMOTE")
        sock = connected(self.h)
        before = self.plant.sis_state()["values"]["sif1_votes"]
        param, data = write_request((5, 1, 100, DB, 4 * 8, 0x05, 16, b"\x00\x03"),
                                    (2, 1, 1, DB, 0, 0x04, 8, b"\x99"))
        answer = exchange(sock, JOB, param, data)
        self.assertEqual(list(answer.data), [0xFF, 0x03])
        self.tick()
        self.assertEqual(self.plant.sis_state()["values"]["sif1_votes"], 3)
        self.assertNotEqual(before, 3)
        self.assertNotEqual(read_items(exchange(sock, JOB, read_param((2, 1, 1, DB, 0))))[0][3], b"\x99")


if __name__ == "__main__":
    unittest.main()
