# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
A small S7comm client, and the site historian that uses it.

The plant monitoring station reads SIS-01 with S7Client as an HMI does: one
connection it keeps open, connection type OP, from a fixed loopback source port
so the server can tell it from everyone else. The historian (simulated site
activity) reads SIS-01's status and outputs on a schedule from its own fixed
port. The tests use the client too, with a small TPDU so that answers arrive
split across several DT TPDUs.

Not thread-safe: one client per thread. Two kinds of failure are kept apart,
as in the Modbus client: S7Error is an answer from SIS-01 that refuses a
request (the link is fine), OSError means the link itself failed, and the
connection is then dropped.
"""

import logging
import socket
import struct
import time
from datetime import datetime, timezone

from . import s7

LOG = logging.getLogger("facility.s7_client")

CALLING_TSAP = 0x0100


class S7Error(Exception):
    """SIS-01 refused a request: code is the header or parameter error (or the
    item's return code for S7ItemError)."""

    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code


class S7ItemError(S7Error):
    """An item of a read or write var failed: index is its place in the
    request, code its return code."""

    def __init__(self, index, code):
        super().__init__("item %d: return code 0x%02x" % (index, code), code)
        self.index = index


class S7ProtocolError(OSError):
    """The answer did not match the request; the connection is dropped."""


class S7Client:
    def __init__(self, host="127.0.0.1", port=102, rack=0, slot=2, connection_type=2,
                 source_port=0, timeout=1.5, pdu=480, tpdu=0x0A, bind_host="127.0.0.1"):
        self.host, self.port = host, port
        self.rack, self.slot, self.connection_type = rack, slot, connection_type
        self.source_port = source_port
        self.timeout = timeout
        self.requested_pdu = pdu
        self.tpdu_code = tpdu
        self.bind_host = bind_host
        self.sock = None
        self.pdu_size = 0
        self.tpdu_size = 128
        self.jobs = 0
        self._ref = 0

    @property
    def connected(self):
        return self.sock is not None

    @property
    def called_tsap(self):
        return (self.connection_type << 8) | (self.rack << 5) | self.slot

    # -- connection ------------------------------------------------------------

    def connect(self):
        """TCP, COTP and setup communication. S7Error if SIS-01 answers with
        an error, OSError if the link fails or the CR gets no CC."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(self.timeout)
        try:
            if self.source_port:
                sock.bind((self.bind_host, self.source_port))
            sock.connect((self.host, self.port))
        except OSError:
            sock.close()
            raise
        self.sock = sock
        try:
            self._cotp_connect()
            self._setup()
        except Exception:
            self.close()
            raise

    def close(self):
        sock, self.sock = self.sock, None
        if sock is None:
            return
        try:
            # Reset rather than close gracefully, so a fixed source port is not
            # left in TIME_WAIT and the next connect can bind it straight away.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        except OSError:
            pass
        sock.close()

    def _read_exact(self, count):
        data = b""
        while len(data) < count:
            chunk = self.sock.recv(count - len(data))
            if not chunk:
                raise S7ProtocolError("connection closed by SIS-01")
            data += chunk
        return data

    def _read_tpkt(self):
        version, _, length = struct.unpack(">BBH", self._read_exact(4))
        if version != s7.TPKT_VERSION or length < 7:
            raise S7ProtocolError("not a TPKT")
        return self._read_exact(length - 4)

    def _cotp_connect(self):
        cr = s7.cotp_cr(0x0001, CALLING_TSAP, self.called_tsap, self.tpdu_code)
        self.sock.sendall(s7.tpkt(cr))
        cc = self._read_tpkt()
        if len(cc) < 7 or cc[1] & 0xF0 != s7.COTP_CC:
            raise S7ProtocolError("no connection confirm")
        params = s7.cotp_params(cc[7:cc[0] + 1])
        size = params.get(s7.COTP_TPDU_SIZE)
        self.tpdu_size = 1 << size[0] if size and 7 <= size[0] <= 13 else 128

    def _setup(self):
        param = struct.pack(">BBHHH", s7.FN_SETUP, 0, 2, 2, self.requested_pdu)
        answer = self.job(param)
        if len(answer.param) < 8:
            raise S7ProtocolError("short setup communication answer")
        _, _, calling, _, pdu = struct.unpack(">BBHHH", answer.param[:8])
        self.jobs, self.pdu_size = calling, pdu

    # -- PDUs --------------------------------------------------------------------

    def _next_ref(self):
        self._ref = self._ref % 0xFFFF + 1
        return self._ref

    def send_pdu(self, pdu):
        """An S7 PDU in as many DT TPDUs as the TPDU size needs."""
        room = self.tpdu_size - 3
        frames = b""
        for at in range(0, len(pdu), room):
            frames += s7.tpkt(s7.cotp_dt(pdu[at:at + room], last=at + room >= len(pdu)))
        self.sock.sendall(frames)

    def receive_pdu(self):
        """One S7 PDU, its DT parts put together."""
        data = b""
        while True:
            tpdu = self._read_tpkt()
            if len(tpdu) < 3 or tpdu[0] != 2 or tpdu[1] != s7.COTP_DT:
                raise S7ProtocolError("not a COTP DT")
            data += tpdu[3:]
            if tpdu[2] & s7.COTP_EOT:
                return s7.parse_pdu(data)
            if len(data) > 65536:
                raise S7ProtocolError("an S7 PDU longer than 64 KiB")

    def exchange(self, rosctr, param, data=b""):
        """Send a request and return the answer to it (an S7Pdu). OSError,
        and the connection dropped, if the link fails or the answer does not
        match."""
        if self.sock is None:
            raise S7ProtocolError("not connected")
        ref = self._next_ref()
        try:
            self.send_pdu(s7.s7_pdu(rosctr, ref, param, data))
            answer = self.receive_pdu()
        except (OSError, s7.FrameError) as exc:
            self.close()
            if isinstance(exc, OSError):
                raise
            raise S7ProtocolError(str(exc))
        if answer.ref != ref:
            self.close()
            raise S7ProtocolError("answer to PDU %d, expected %d" % (answer.ref, ref))
        return answer

    def job(self, param, data=b""):
        """A Job; S7Error if the Ack_Data carries an error."""
        answer = self.exchange(s7.ROSCTR_JOB, param, data)
        if answer.rosctr not in (s7.ROSCTR_ACK, s7.ROSCTR_ACK_DATA):
            self.close()
            raise S7ProtocolError("not an acknowledgement")
        if answer.error:
            raise S7Error("S7 error 0x%04x" % answer.error, answer.error)
        return answer

    def userdata(self, group, subfunction, payload=b"", sequence=0, follow_up=False):
        """A Userdata request (or a follow-up): (parameter fields, payload).
        S7Error with the parameter's error code if there is one."""
        if follow_up:
            param = s7.userdata_param(group, subfunction, sequence, method=s7.UD_ANSWER_METHOD)
            data = struct.pack(">BBH", s7.RC_NO_OBJECT, s7.DTS_NULL, 0)
        else:
            param = s7.userdata_param(group, subfunction, sequence)
            if payload:
                data = s7.data_item(s7.RC_SUCCESS, s7.DTS_OCTET, payload, len(payload))
            else:
                data = struct.pack(">BBH", s7.RC_NO_OBJECT, s7.DTS_NULL, 0)
        answer = self.exchange(s7.ROSCTR_USERDATA, param, data)
        if answer.rosctr != s7.ROSCTR_USERDATA:
            self.close()
            raise S7ProtocolError("not a Userdata answer")
        fields = s7.parse_userdata_param(answer.param)
        if fields.error:
            raise S7Error("S7 error 0x%04x" % fields.error, fields.error)
        body = b""
        if len(answer.data) >= 4:
            length = struct.unpack(">H", answer.data[2:4])[0]
            body = bytes(answer.data[4:4 + length])
        return fields, body

    # -- reading and writing ---------------------------------------------------------

    @staticmethod
    def _area(area):
        return s7.AREA_CODES[s7.area_name(area)]

    def _pack(self, items):
        """Split byte ranges into requests that fit the PDU both ways:
        [[(index, area, db, start, length)], ...], a range too long for one
        answer cut into pieces."""
        budget = self.pdu_size - 18
        pieces = []
        for index, (area, db, start, length) in enumerate(items):
            at = 0
            while True:
                size = min(length - at, budget)
                pieces.append((index, area, db, start + at, size))
                at += size
                if at >= length:
                    break
        requests, current, answer, request = [], [], 14, 14
        for piece in pieces:
            need = 4 + piece[4] + 1
            if current and (len(current) >= 20 or answer + need > self.pdu_size
                            or request + 12 > self.pdu_size):
                requests.append(current)
                current, answer, request = [], 14, 14
            current.append(piece)
            answer += need
            request += 12
        if current:
            requests.append(current)
        return requests

    def read(self, items):
        """Read byte ranges: items [(area, db, start, length)] ("DB", "I", "Q",
        "M" or their codes; db None outside a DB). Returns [bytes or None], None
        for an item SIS-01 refused."""
        results = [b""] * len(items)
        failed = set()
        for request in self._pack(items):
            param = bytes([s7.FN_READ_VAR, len(request)]) + b"".join(
                s7.item_spec(s7.TS_BYTE, length, db or 0, self._area(area), start * 8)
                for _, area, db, start, length in request)
            answer = self.job(param)
            data, at = answer.data, 0
            for i, (index, _, _, _, length) in enumerate(request):
                if at + 4 > len(data):
                    self.close()
                    raise S7ProtocolError("short read answer")
                code, dts, field = struct.unpack(">BBH", data[at:at + 4])
                count = s7.data_byte_count(dts, field) or 0
                payload = data[at + 4:at + 4 + count]
                at += 4 + count + (1 if count % 2 and i < len(request) - 1 else 0)
                if code != s7.RC_SUCCESS or len(payload) != length:
                    failed.add(index)
                    continue
                results[index] += payload
        return [None if i in failed else bytes(r) for i, r in enumerate(results)]

    def write(self, area, db, start, data):
        """Write bytes with one item: the item's return code, 0xFF on
        success."""
        data = bytes(data)
        if 14 + 12 + 4 + len(data) > self.pdu_size:
            raise ValueError("%d bytes do not fit one write at a PDU of %d" % (len(data), self.pdu_size))
        param = bytes([s7.FN_WRITE_VAR, 1]) + s7.item_spec(s7.TS_BYTE, len(data), db or 0,
                                                             self._area(area), start * 8)
        answer = self.job(param, s7.data_item(0x00, s7.DTS_BYTE, data))
        if len(answer.data) != 1:
            self.close()
            raise S7ProtocolError("a write answer is one return code")
        return answer.data[0]

    def read_szl(self, szl_id, index=0):
        """(record_length, [records]) of an SZL, its parts put together."""
        fields, body = self.userdata(s7.UD_SZL, 0x01, struct.pack(">HH", szl_id, index))
        if len(body) < 8:
            raise S7ProtocolError("short SZL answer")
        record_length, count = struct.unpack(">HH", body[4:8])
        data = body[8:]
        reference = fields.data_ref
        for _ in range(256):
            if not fields.last:
                break
            fields, part = self.userdata(s7.UD_SZL, 0x01, sequence=fields.sequence, follow_up=True)
            if fields.data_ref != reference:
                self.close()
                raise S7ProtocolError("a part of another answer")
            data += part
        if record_length == 0:
            return 0, []
        records = [data[i:i + record_length] for i in range(0, len(data), record_length)]
        return record_length, records[:count]

    def cpu_mode(self):
        """"RUN", "STARTUP" or "STOP", from SZL 0x0424."""
        _, records = self.read_szl(0x0424, 0)
        if not records:
            raise S7ProtocolError("SZL 0x0424 without a record")
        return s7.parse_mode(records[0])

    def leds(self):
        """{led_id: (on, blink)}, from SZL 0x0074."""
        _, records = self.read_szl(0x0074, 0)
        return s7.parse_led_records(records)

    def protection(self):
        """SZL 0x0232 index 4: sch_schal, sch_par, sch_rel, bart_sch, anl_sch."""
        _, records = self.read_szl(0x0232, 4)
        if not records:
            raise S7ProtocolError("SZL 0x0232 without a record")
        return s7.parse_protection(records[0])

    def diagnostic(self, count=None):
        """The diagnostic buffer, newest first (SZL 0x00A0), or its newest
        count entries (SZL 0x01A0)."""
        if count is None:
            _, records = self.read_szl(0x00A0, 0)
        else:
            _, records = self.read_szl(0x01A0, count)
        return [s7.parse_diagnostic(r) for r in records]

    def clock(self):
        """SIS-01's clock as a POSIX time (UTC)."""
        _, body = self.userdata(s7.UD_TIME, 0x01)
        if len(body) != 10:
            raise S7ProtocolError("a clock answer is ten bytes")
        year = s7.from_bcd(body[1]) * 100 + s7.from_bcd(body[2])
        ms = s7.from_bcd(body[8]) * 10 + (body[9] >> 4)
        return datetime(year, s7.from_bcd(body[3]), s7.from_bcd(body[4]), s7.from_bcd(body[5]),
                        s7.from_bcd(body[6]), s7.from_bcd(body[7]), ms * 1000,
                        tzinfo=timezone.utc).timestamp()


class S7Historian:
    """The site historian: a look-alike of the plant data historian that
    every site has. It connects once from its fixed loopback port (its connect
    and setup are logged, simulated) first_delay seconds after the start, then
    reads SIS-01's status block (DB1) and outputs (QB0 to QB1) every interval on
    that connection. It never writes and never reads DB100."""

    def __init__(self, port, source_port, interval, host="127.0.0.1", first_delay=20.0,
                 status_db=1, status_length=42, outputs=2, connection_type=3, slot=2):
        self.port, self.source_port, self.interval = port, source_port, interval
        self.host = host
        self.first_delay = first_delay
        self.items = [("DB", status_db, 0, status_length), ("Q", None, 0, outputs)]
        self.client = S7Client(host, port, slot=slot, connection_type=connection_type,
                               source_port=source_port, timeout=3.0)
        self.reads = 0

    def poll_once(self):
        if not self.client.connected:
            self.client.connect()
        try:
            values = self.client.read(self.items)
        except S7Error:
            values = None
        self.reads += 1
        return values

    def run(self, stop):
        stop.wait(self.first_delay)
        while not stop.is_set():
            started = time.monotonic()
            try:
                self.poll_once()
            except OSError as exc:
                LOG.debug("historian read failed: %s", exc)
                self.client.close()
            except Exception:
                LOG.exception("historian read failed")
                self.client.close()
            stop.wait(max(0.0, self.interval - (time.monotonic() - started)))
        self.client.close()
