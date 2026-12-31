# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
S7comm server for SIS-01, the site's safety controller (ISO-on-TCP, port 102).

Written from public protocol knowledge (RFC 1006, ISO 8073 class 0 and the
S7comm layout Wireshark's dissector documents) so that every request can be
logged with its client's address, as the Modbus server is. Like the real
controllers it imitates it has no authentication and no password: what a
client may do depends only on SIS-01's key, which is turned at the cabinet.

SIS-01's state is the plant's, read with Plant.sis_state() and changed with
sis_write, sis_download and sis_control, so every connection sees the same
controller. Kept here: each connection's transport (its TPDU and PDU sizes, an
answer in parts, an upload or a download in progress) and the server's own
memory, one store for every connection: the bytes of DB1 a client wrote (they
read back until the next scan rewrites DB1), DB2's and DB100's spare bytes
and the M area.

Every request is checked in full, logged, and only then applied, so the
protocol_request comes before the state_change it causes. A request the key
refuses changes nothing and is logged with outcome refused.
"""

import asyncio
import logging
import struct
import time
from collections import OrderedDict

from . import s7

LOG = logging.getLogger("facility.s7")

LOOPBACK = ("127.0.0.1", "::1", "::ffff:127.0.0.1")

# Errors, as the header of an Ack_Data (class and code) or the parameter of a
# Userdata answer carries them.
ERR_NOT_IMPLEMENTED = 0x8104   # service not implemented on the module
ERR_RESOURCES = 0x8302         # another download is under way
ERR_SEQUENCE = 0x8401          # invalid service sequence (a job during a download)
ERR_FRAME = 0x8500             # wrong frames: too large, too many items, malformed
ERR_MODE = 0xD081              # function not permitted in the current mode
ERR_NO_BLOCK = 0xD209          # block not found
ERR_NO_BLOCKS = 0xD20E         # no block of that type
ERR_PROTECTION = 0xD241        # not permitted at the current protection level
ERR_F_BLOCK = 0xD242           # protection violation while processing F blocks
ERR_SZL = 0xD401               # information function unavailable
ERR_NO_PASSWORD = 0xD605       # legitimisation not possible: no password

MAX_ITEMS = 20
# A CPU grants at least this PDU: below it an SZL answer cannot be cut at its
# record boundaries.
MIN_PDU = 240
DOWNLOAD_TIMEOUT = 10.0
# After the server closes its side it reads and drops what the client still
# sends, for at most this long, so the close is a FIN and never a reset.
CLOSE_LINGER = 2.0
# What the station's connection does that is not logged: it only reads.
READ_OPERATIONS = ("connect", "setup_communication", "read_var", "read_szl", "list_blocks",
                   "list_blocks_of_type", "block_info", "read_clock", "upload")
USERDATA_OPERATIONS = {
    (s7.UD_SZL, 0x01): "read_szl",
    (s7.UD_BLOCK, 0x01): "list_blocks", (s7.UD_BLOCK, 0x02): "list_blocks_of_type",
    (s7.UD_BLOCK, 0x03): "block_info",
    (s7.UD_SECURITY, 0x01): "set_password", (s7.UD_SECURITY, 0x02): "clear_password",
    (s7.UD_TIME, 0x01): "read_clock", (s7.UD_TIME, 0x02): "set_clock",
}
PI_PROGRAM, PI_INSERT, PI_COMPRESS, PI_COPY, PI_DELETE = (b"P_PROGRAM", b"_INSE", b"_GARB",
                                                          b"_MODU", b"_DELE")
# DB1's bytes that are the CPU's own and always read true, whatever a client
# writes: SIS-01.KEY and SIS-01.CRC.
CPU_OWNED_POINTS = ("sis_key", "sis_signature")


class Refused(Exception):
    """An error answer: code is the 16-bit error, outcome how it is logged."""

    def __init__(self, code, outcome="exception"):
        super().__init__("S7 error 0x%04x" % code)
        self.code = code
        self.outcome = outcome


class Close(Exception):
    """The connection is closed (with FIN) without an answer."""


class Item:
    """One request item of a read or write var."""

    __slots__ = ("area", "db", "transport", "count", "byte", "bit", "code", "size", "data", "spec")

    def __init__(self):
        self.area = self.db = self.byte = self.bit = None
        self.transport = self.count = 0
        self.code = s7.RC_SUCCESS
        self.size = 0          # bytes the item reads or writes
        self.data = b""        # a write's data
        self.spec = b""


class Download:
    """A download of DB100 in progress on one connection."""

    def __init__(self, kind, number, name, load_length, body_length, deadline):
        self.kind, self.number, self.name = kind, number, name
        self.load_length, self.body_length = load_length, body_length
        self.deadline = deadline
        self.data = bytearray()
        self.stage = "data"         # then "ended"
        self.bad = None             # why the block will not be activated


class Connection:
    """One client's transport. Nothing about SIS-01 is kept here."""

    def __init__(self, reader, writer, peer, actor, simulated, quiet, reserved):
        self.reader, self.writer = reader, writer
        self.ip, self.port = peer[0], peer[1]
        self.actor, self.simulated = actor, simulated
        self.quiet = quiet              # the station: its reads are not logged
        self.reserved = reserved        # the station and the historian: outside the limit
        self.connected = False          # COTP connection confirmed
        self.counted = False
        self.task = None
        self.tsap = None
        self.cotp_ref = 0
        self.tpdu = 128                 # TPDU size, the 3-byte DT header included
        self.pdu = 1024                 # the PDU before setup communication
        self.setup = False
        self.parts = bytearray()
        self.last_request = 0.0
        self.pending = None             # an answer in parts
        self.conversation = 0
        self.uploads = {}               # upload id -> the block's bytes
        self.upload_id = 0
        self.download = None

    @property
    def tsap_text(self):
        return None if self.tsap is None else "%04X" % self.tsap


class S7Server:
    def __init__(self, plant, s7_cfg, sis_cfg, points, emitter=None, port=None,
                 clock=time.monotonic, wall=time.time):
        self.plant = plant
        self.cfg = s7_cfg or {}
        self.sis = sis_cfg or {}
        self.points = {p["name"]: p for p in points}
        self.map = s7.S7Map(points, self.sis)
        self.emitter = emitter
        self.port = port if port is not None else int(self.cfg.get("port", 102))
        self.rack = int(self.cfg.get("rack", 0))
        self.slots = tuple(int(s) for s in self.cfg.get("slots", (0, 1, 2)))
        self.max_pdu = int(self.cfg.get("max_pdu", 480))
        self.max_jobs = int(self.cfg.get("max_jobs", 2))
        self.max_connections = int(self.cfg.get("max_connections", 16))
        self.idle_seconds = float(self.cfg.get("idle_seconds", 180))
        self.hmi_port = int(self.cfg.get("hmi_source_port", 47908))
        self.historian_port = int(self.cfg.get("historian_source_port", 47909))
        self.clock, self.wall = clock, wall
        self.download_timeout = DOWNLOAD_TIMEOUT
        self._server = None
        self._connections = set()
        self._outside = 0
        self._cotp_ref = 0
        self._job_ref = 0
        self.downloading = None         # the connection with a download under way
        self.program_time = s7.parse_program_date(self.sis["program_date"]) \
            if self.sis.get("program_date") else 0.0
        # the blocks: the status block (DB1), the command block (DB2), the
        # parameter block (DB100, the one a client may download) and OB1
        self.blocks = OrderedDict()
        for block in self.sis.get("blocks") or []:
            self.blocks[(block["type"], int(block["number"]))] = block
        self.status_db = self._db_of("sis_signature", 1)
        self.command_db = self._db_of("sis_command_result", 2)
        self.parameter_db = next((n for (kind, n), b in self.blocks.items()
                                  if kind == "DB" and b.get("download")), 100)
        self._covered = {n: self._covered_bits(n) for n in self.map.db_lengths}
        self._owned = set()
        for name in CPU_OWNED_POINTS:
            loc = self.map.points.get(name)
            if loc is not None and loc.area == "DB":
                self._owned.update(range(loc.offset, loc.offset + s7.location_size(loc)))
        # the server's own memory, one store for every connection
        self.m = bytearray(self.map.area_sizes["M"])
        self.db1_written = {}           # offset -> (byte, scan count when written)
        self.spare = {n: bytearray(length) for n, length in self.map.db_lengths.items()}
        self.spare_load = bytearray(self.map.db_lengths.get(self.parameter_db, 0))

    def _db_of(self, name, default):
        loc = self.map.points.get(name)
        return loc.db if loc is not None and loc.area == "DB" else default

    def _covered_bits(self, db):
        """A mask of the bits of a DB that belong to a point."""
        mask = bytearray(self.map.db_lengths[db])
        for loc in self.map.points.values():
            if loc.area != "DB" or loc.db != db:
                continue
            if loc.type == "BOOL":
                mask[loc.offset] |= 1 << loc.bit
            else:
                for i in range(loc.offset, loc.offset + s7.location_size(loc)):
                    mask[i] = 0xFF
        return mask

    # -- SIS-01's memory, as clients read it --------------------------------

    def _state(self, conn):
        """SIS-01's state for a request on conn: the plant's, the same for
        every connection."""
        return self.plant.sis_state()

    def _images(self, state):
        """Every area as a client reads it now: the plant's image, DB1 with the
        bytes a client wrote since the last scan, the spare bytes of DB2 and
        DB100, and M."""
        images = self.map.images(state.get("values") or {}, state.get("field") or {})
        scan = state.get("scan")
        db1 = images.get(("DB", self.status_db))
        if db1 is not None:
            for offset, (byte, written_at) in list(self.db1_written.items()):
                if written_at == scan:
                    db1[offset] = byte
                else:
                    del self.db1_written[offset]
        for db in (self.command_db, self.parameter_db):
            image = images.get(("DB", db))
            if image is not None:
                covered, spare = self._covered[db], self.spare[db]
                for i in range(len(image)):
                    image[i] = (image[i] & covered[i]) | (spare[i] & ~covered[i] & 0xFF)
        images[("M", None)] = self.m
        return images

    def _block_bytes(self, kind, number, state):
        """A block of sis.blocks as uploaded: DB100 from work memory, DB1 and
        DB2 as a client reads them now, OB1 its block end."""
        block = self.blocks[(kind, number)]
        if kind == "DB":
            body = bytes(self._images(state)[("DB", number)])
        else:
            body = s7.OB1_BODY
        stamp = self.program_time
        if kind == "DB" and number == self.parameter_db:
            stamp = state.get("db100_time") or self.program_time
        return s7.build_block(kind, number, body, self.sis.get("block_author", ""),
                              self.sis.get("block_family", ""), block.get("name", ""), stamp, stamp)

    # -- transport -----------------------------------------------------------

    def classify(self, ip, port):
        """(actor, simulated, quiet, reserved) for a client address."""
        if ip in LOOPBACK and port == self.hmi_port:
            return "hmi", False, True, True
        if ip in LOOPBACK and port == self.historian_port:
            return "historian", True, False, True
        return "external", False, False, False

    async def start(self, host="0.0.0.0"):
        self._server = await asyncio.start_server(self._client, host, self.port)
        sock = self._server.sockets[0].getsockname()
        self.port = sock[1]
        LOG.info("s7comm (SIS-01) listening on %s:%s", sock[0], sock[1])
        return self._server

    async def stop(self):
        if self._server:
            self._server.close()
            tasks = [conn.task for conn in list(self._connections) if conn.task is not None]
            for conn in list(self._connections):
                conn.writer.close()
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            await self._server.wait_closed()

    async def _client(self, reader, writer):
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        conn = Connection(reader, writer, peer[:2], *self.classify(peer[0], peer[1]))
        conn.task = asyncio.current_task()
        conn.last_request = self.clock()
        self._connections.add(conn)
        try:
            await self._serve(conn)
        except (asyncio.IncompleteReadError, ConnectionError, Close, OSError):
            pass
        except Exception:  # a malformed request must never take the server down
            LOG.exception("s7 connection failed")
        finally:
            self._abandon_download(conn, "the connection closed")
            self._connections.discard(conn)
            if conn.counted:
                self._outside -= 1
            await self._close(conn)

    async def _close(self, conn):
        """A FIN after the last answer, never a reset: the answers drain,
        the sending side closes, and what the client still sends is read and
        dropped until it closes too (or CLOSE_LINGER passes). A client that
        has stopped reading its answers is closed the same way: what it has
        not read is dropped, and the FIN follows what the kernel still holds
        for it."""
        writer = conn.writer
        try:
            if not writer.is_closing():
                try:
                    await asyncio.wait_for(writer.drain(), CLOSE_LINGER)
                except asyncio.TimeoutError:
                    pass                # a client that stopped reading
                if writer.can_write_eof():
                    writer.write_eof()
                end = self.clock() + CLOSE_LINGER
                while True:
                    left = end - self.clock()
                    if left <= 0:
                        break
                    chunk = await asyncio.wait_for(conn.reader.read(4096), left)
                    if not chunk:
                        break
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), CLOSE_LINGER)
            except (asyncio.TimeoutError, ConnectionError, OSError):
                # answers still queued for a client that does not read them:
                # dropped, with nothing of its own left unread
                writer.transport.abort()

    def _deadline(self, conn):
        deadline = conn.last_request + self.idle_seconds
        if conn.download is not None:
            deadline = min(deadline, conn.download.deadline)
        return deadline

    async def _read_tpdu(self, conn):
        """One TPKT's payload (a COTP TPDU), or None at the end of the stream.
        A connection with no complete request for idle_seconds is closed. A
        TPKT that is not one (a bad header, or the stream ending or going
        quiet part way through) is logged as malformed and closes."""
        while True:
            left = self._deadline(conn) - self.clock()
            got = False
            try:
                if left <= 0:
                    raise asyncio.TimeoutError()
                first = await asyncio.wait_for(conn.reader.read(1), left)
                if not first:
                    return None
                got = True
                rest = await asyncio.wait_for(conn.reader.readexactly(3), max(0.01, self._deadline(conn) - self.clock()))
                header = first + rest
                version, reserved, length = struct.unpack(">BBH", header)
                if version != s7.TPKT_VERSION or reserved != 0 or not 7 <= length <= s7.TPKT_MAX:
                    self._malformed(conn)
                    raise Close()
                return await asyncio.wait_for(conn.reader.readexactly(length - 4),
                                              max(0.01, self._deadline(conn) - self.clock()))
            except asyncio.IncompleteReadError:
                self._malformed(conn)
                raise Close()
            except asyncio.TimeoutError:
                if conn.download is not None and self.clock() >= conn.download.deadline:
                    if got:
                        self._malformed(conn)
                        raise Close()
                    self._abandon_download(conn, "no answer from the client")
                    continue
                if got:
                    self._malformed(conn)
                raise Close()

    def _malformed(self, conn):
        """Bytes that are not a TPKT and COTP TPDU: logged connect, rejected,
        before the connection is confirmed, and unsupported_function,
        rejected, after it. A connection that sends nothing (the health
        check) never comes here."""
        if conn.connected:
            self._log(conn, "unsupported_function", outcome="rejected", value="malformed")
        else:
            self._log(conn, "connect", outcome="rejected", value="malformed")

    async def _serve(self, conn):
        while True:
            tpdu = await self._read_tpdu(conn)
            if tpdu is None:
                return
            if len(tpdu) < 2 or tpdu[0] + 1 > len(tpdu):
                self._malformed(conn)
                raise Close()
            kind = tpdu[1] & 0xF0
            if not conn.connected:
                if kind != s7.COTP_CR:
                    self._malformed(conn)
                    raise Close()
                await self._on_cr(conn, tpdu)
                continue
            if kind == s7.COTP_DR:
                return
            if kind != s7.COTP_DT or tpdu[0] != 2:
                self._malformed(conn)
                raise Close()
            last = bool(tpdu[2] & s7.COTP_EOT)
            data = tpdu[3:]
            if not last:
                # parts are put together up to the PDU granted (1024 before
                # setup communication); more closes the connection
                conn.parts += data
                if len(conn.parts) > conn.pdu:
                    self._malformed(conn)
                    raise Close()
                continue
            if conn.parts:
                conn.parts += data
                if len(conn.parts) > conn.pdu:
                    self._malformed(conn)
                    raise Close()
                data, conn.parts = bytes(conn.parts), bytearray()
            conn.last_request = self.clock()
            await self._on_pdu(conn, bytes(data))

    async def _on_cr(self, conn, tpdu):
        """A connection request: answered with a CC, or refused with no CC
        and the connection closed."""
        li = tpdu[0]
        if li < 6 or li + 1 != len(tpdu):
            self._log(conn, "connect", outcome="rejected", value="malformed")
            raise Close()
        client_ref = struct.unpack(">H", tpdu[4:6])[0]
        try:
            params = s7.cotp_params(tpdu[7:])
        except s7.FrameError:
            self._log(conn, "connect", outcome="rejected", value="malformed")
            raise Close()
        called, calling = params.get(s7.COTP_CALLED), params.get(s7.COTP_CALLING)
        tpdu_code = params.get(s7.COTP_TPDU_SIZE)
        code = None
        if tpdu_code is not None and len(tpdu_code) == 1:
            code = min(max(tpdu_code[0], 0x07), 0x0A)
        if called is not None and len(called) == 2:
            conn.tsap = struct.unpack(">H", called)[0]
        value = None
        if conn.tsap is not None:
            value = {"type": conn.tsap >> 8, "rack": (conn.tsap & 0xFF) >> 5,
                     "slot": conn.tsap & 0x1F, "tpdu": 1 << (code if code else 7)}
        ok = (conn.tsap is not None and calling is not None
              and 0x01 <= value["type"] <= 0x10 and value["rack"] == self.rack
              and value["slot"] in self.slots)
        if not ok:
            self._log(conn, "connect", outcome="rejected", value=value or "malformed")
            raise Close()
        if not conn.reserved and self._outside >= self.max_connections:
            self._log(conn, "connect", outcome="rejected", value="connection limit")
            raise Close()
        self._log(conn, "connect", value=value)
        self._cotp_ref = self._cotp_ref % 0xFFFF + 1
        conn.cotp_ref = self._cotp_ref
        conn.tpdu = 1 << (code if code else 7)
        cc_params = b""
        if code is not None:
            cc_params += bytes([s7.COTP_TPDU_SIZE, 1, code])
        cc_params += bytes([s7.COTP_CALLING, len(calling)]) + calling
        cc_params += bytes([s7.COTP_CALLED, len(called)]) + called
        fixed = struct.pack(">BHHB", s7.COTP_CC, client_ref, conn.cotp_ref, 0x00)
        cc = bytes([len(fixed) + len(cc_params)]) + fixed + cc_params
        conn.writer.write(s7.tpkt(cc))
        await conn.writer.drain()
        conn.connected = True
        if not conn.reserved:
            conn.counted = True
            self._outside += 1

    async def _send(self, conn, pdu):
        """An S7 PDU in as many DT TPDUs as the TPDU size needs, each in its
        own TPKT, the end-of-TSDU bit on the last only."""
        room = conn.tpdu - 3
        frames = []
        for at in range(0, len(pdu), room):
            part = pdu[at:at + room]
            frames.append(s7.tpkt(s7.cotp_dt(part, last=at + room >= len(pdu))))
        conn.writer.write(b"".join(frames))
        # a client that sends requests and stops reading the answers is idle
        # too: closed once its last complete request is idle_seconds old
        try:
            await asyncio.wait_for(conn.writer.drain(), max(0.01, self._deadline(conn) - self.clock()))
        except asyncio.TimeoutError:
            raise Close()

    # -- S7 PDUs ---------------------------------------------------------------

    async def _on_pdu(self, conn, raw):
        try:
            pdu = s7.parse_pdu(raw)
        except s7.FrameError:
            # not S7, or its header does not match its length
            if len(raw) >= 10 and raw[0] == s7.S7_PROTOCOL_ID and conn.setup:
                ref = struct.unpack(">H", raw[4:6])[0]
                self._log(conn, "unsupported_function", outcome="exception",
                          exception=ERR_FRAME, value=raw[:16].hex())
                await self._send(conn, s7.s7_pdu(s7.ROSCTR_ACK_DATA, ref, error=ERR_FRAME))
                return
            self._log(conn, "unsupported_function", outcome="rejected", value=raw[:16].hex())
            raise Close()
        function = pdu.param[0] if pdu.param else None
        if not conn.setup:
            if pdu.rosctr == s7.ROSCTR_JOB and function == s7.FN_SETUP:
                await self._setup(conn, pdu)
                return
            self._log(conn, "unsupported_function", outcome="rejected",
                      function_code=function, value="before setup communication")
            raise Close()
        if not (pdu.rosctr == s7.ROSCTR_USERDATA and len(pdu.param) > 4
                and pdu.param[4] == s7.UD_ANSWER_METHOD):
            # any request but a follow-up abandons an answer in parts
            conn.pending = None
        if conn.download is not None:
            if pdu.rosctr == s7.ROSCTR_ACK_DATA:
                await self._download_answer(conn, pdu)
                return
            # any other job on this connection waits for the download
            await self._refuse_during_download(conn, pdu, raw)
            return
        if len(raw) > conn.pdu:
            await self._too_large(conn, pdu, raw)
            return
        if pdu.rosctr == s7.ROSCTR_JOB:
            await self._job(conn, pdu, raw)
        elif pdu.rosctr == s7.ROSCTR_USERDATA:
            await self._userdata(conn, pdu, raw)
        else:
            self._log(conn, "unsupported_function", outcome="exception", function_code=function,
                      exception=ERR_NOT_IMPLEMENTED, value=raw[:16].hex())
            await self._send(conn, self._job_error(pdu, ERR_NOT_IMPLEMENTED))

    def _job_error(self, pdu, code):
        """An Ack_Data with an error and no data. The parameter has the layout
        of the function's own answer, its fields 0, so that a dissector which
        reads it as that answer finds every field: a read or write var's item
        count; a setup communication's eight bytes; a start upload's status,
        upload id and an empty block length. Otherwise the function alone."""
        function = pdu.param[0] if pdu.param else 0
        param = bytes([function])
        if function in (s7.FN_READ_VAR, s7.FN_WRITE_VAR):
            param += b"\x00"
        elif function == s7.FN_SETUP:
            param += bytes(7)
        elif function == s7.FN_START_UPLOAD:
            param += bytes(8)
        return s7.s7_pdu(s7.ROSCTR_ACK_DATA, pdu.ref, param, error=code)

    async def _too_large(self, conn, pdu, raw):
        if pdu.rosctr == s7.ROSCTR_USERDATA:
            try:
                ud = s7.parse_userdata_param(pdu.param)
                group, sub = ud.group, ud.subfunction
            except s7.FrameError:
                group, sub = 0, 0
            self._log(conn, USERDATA_OPERATIONS.get((group, sub), "unsupported_function"),
                      function_code=group * 256 + sub, outcome="exception", exception=ERR_FRAME)
            await self._send(conn, self._ud_error(pdu.ref, group, sub, ERR_FRAME))
            return
        function = pdu.param[0] if pdu.param else None
        self._log(conn, self._job_operation(function), function_code=function,
                  outcome="exception", exception=ERR_FRAME)
        await self._send(conn, self._job_error(pdu, ERR_FRAME))

    @staticmethod
    def _job_operation(function):
        return {s7.FN_SETUP: "setup_communication", s7.FN_READ_VAR: "read_var",
                s7.FN_WRITE_VAR: "write_var", s7.FN_REQUEST_DOWNLOAD: "download",
                s7.FN_START_UPLOAD: "upload", s7.FN_PLC_STOP: "plc_stop",
                s7.FN_PI_SERVICE: "plc_control"}.get(function, "unsupported_function")

    async def _refuse_during_download(self, conn, pdu, raw):
        if pdu.rosctr == s7.ROSCTR_USERDATA:
            try:
                ud = s7.parse_userdata_param(pdu.param)
                group, sub = ud.group, ud.subfunction
            except s7.FrameError:
                group, sub = 0, 0
            self._log(conn, USERDATA_OPERATIONS.get((group, sub), "unsupported_function"),
                      function_code=group * 256 + sub, outcome="exception", exception=ERR_SEQUENCE)
            await self._send(conn, self._ud_error(pdu.ref, group, sub, ERR_SEQUENCE))
            return
        function = pdu.param[0] if pdu.param else None
        self._log(conn, self._job_operation(function), function_code=function,
                  outcome="exception", exception=ERR_SEQUENCE)
        await self._send(conn, self._job_error(pdu, ERR_SEQUENCE))

    async def _job(self, conn, pdu, raw):
        function = pdu.param[0] if pdu.param else None
        handler = {
            s7.FN_SETUP: self._setup, s7.FN_READ_VAR: self._read_var,
            s7.FN_WRITE_VAR: self._write_var, s7.FN_REQUEST_DOWNLOAD: self._request_download,
            s7.FN_START_UPLOAD: self._start_upload, s7.FN_UPLOAD: self._upload,
            s7.FN_END_UPLOAD: self._end_upload, s7.FN_PI_SERVICE: self._pi_service,
            s7.FN_PLC_STOP: self._plc_stop,
        }.get(function)
        if handler is None:
            self._log(conn, "unsupported_function", function_code=function, outcome="exception",
                      exception=ERR_NOT_IMPLEMENTED, value=raw[:16].hex())
            await self._send(conn, self._job_error(pdu, ERR_NOT_IMPLEMENTED))
            return
        await handler(conn, pdu)

    async def _setup(self, conn, pdu):
        param = pdu.param
        if len(param) < 8:
            self._log(conn, "setup_communication", function_code=s7.FN_SETUP,
                      outcome="exception", exception=ERR_FRAME)
            if conn.setup:
                await self._send(conn, self._job_error(pdu, ERR_FRAME))
                return
            raise Close()
        calling, called, pdu_size = struct.unpack(">HHH", param[2:8])
        calling = max(1, min(calling, self.max_jobs))
        called = max(1, min(called, self.max_jobs))
        granted = max(MIN_PDU, min(pdu_size, self.max_pdu))
        conn.pdu, conn.setup = granted, True
        self._log(conn, "setup_communication", function_code=s7.FN_SETUP,
                  value={"pdu": granted, "jobs": calling})
        answer = struct.pack(">BBHHH", s7.FN_SETUP, 0, calling, called, granted)
        await self._send(conn, s7.s7_pdu(s7.ROSCTR_ACK_DATA, pdu.ref, answer))

    # -- read and write var ----------------------------------------------------

    def _parse_items(self, param):
        """The request items of a read or write var, or Refused (0x8500) for a
        parameter that is not one, or more than 20 items."""
        if len(param) < 2:
            raise Refused(ERR_FRAME)
        count = param[1]
        if count < 1 or count > MAX_ITEMS or len(param) != 2 + 12 * count:
            raise Refused(ERR_FRAME)
        items = []
        for i in range(count):
            spec = param[2 + 12 * i:14 + 12 * i]
            item = Item()
            item.spec = spec
            if spec[0] != 0x12 or spec[1] != 0x0A or spec[2] != 0x10:
                item.code = s7.RC_ADDRESS
                items.append(item)
                continue
            item.transport = spec[3]
            item.count, db, area = struct.unpack(">HHB", spec[4:9])
            address = struct.unpack(">I", b"\x00" + spec[9:12])[0]
            self._check_item(item, area, db, address)
            items.append(item)
        return items

    def _check_item(self, item, area_code, db, address):
        """Fill in an item's area, size and return code."""
        area = s7.AREA_NAMES.get(area_code)
        if area is None:
            item.code = s7.RC_ADDRESS
            return
        item.area = area
        item.db = db if area == "DB" else None
        if area == "DB" and db not in self.map.db_lengths:
            item.code = s7.RC_NO_OBJECT
            return
        ts = item.transport
        if ts not in s7.ITEM_SIZES:
            item.code = s7.RC_TYPE
            return
        if area in ("C", "T"):
            if ts != {"C": s7.TS_COUNTER, "T": s7.TS_TIMER}[area]:
                item.code = s7.RC_TYPE
                return
            # timers and counters are addressed by their number
            item.byte = address
            if item.count < 1 or address + item.count > self.map.area_sizes[area]:
                item.code = s7.RC_ADDRESS
                return
            item.size = 2 * item.count
            return
        if ts in (s7.TS_COUNTER, s7.TS_TIMER):
            item.code = s7.RC_TYPE
            return
        if ts == s7.TS_BIT and item.count != 1:
            item.code = s7.RC_TYPE
            return
        item.byte, bit = address >> 3, address & 7
        if ts == s7.TS_BIT:
            item.bit = bit
        elif bit:
            item.code = s7.RC_ADDRESS
            return
        length = self.map.area_length(area, item.db)
        item.size = 1 if ts == s7.TS_BIT else item.count * s7.ITEM_SIZES[ts]
        if item.count < 1 or item.byte + item.size > length:
            item.code = s7.RC_ADDRESS
            item.size = 0

    @staticmethod
    def _item_value(item, code=None, data=None):
        value = {"area": item.area, "db": item.db, "start": item.byte,
                 "type": s7.ITEM_TYPE_NAMES.get(item.transport, item.transport),
                 "count": item.count, "code": item.code if code is None else code}
        if item.bit is not None:
            value["bit"] = item.bit
        if data is not None:
            value["data"] = data
        return value

    def _item_points(self, items):
        names = []
        for item in items:
            if item.code != s7.RC_SUCCESS or item.area not in ("DB", "I", "Q", "M"):
                continue
            for name in self._touched(item):
                if name not in names:
                    names.append(name)
        return ",".join(names[:4]) or None

    def _first_area(self, items):
        item = items[0] if items else None
        if item is None:
            return {}
        return {"s7_area": item.area, "s7_db": item.db, "address": item.byte}

    @staticmethod
    def _outcome(codes):
        bad = [c for c in codes if c != s7.RC_SUCCESS]
        if not bad:
            return "success", None
        if s7.RC_ACCESS in bad:
            return "refused", s7.RC_ACCESS
        return "exception", bad[0]

    async def _read_var(self, conn, pdu):
        try:
            items = self._parse_items(pdu.param)
        except Refused as exc:
            self._log(conn, "read_var", function_code=s7.FN_READ_VAR, outcome="exception",
                      exception=exc.code)
            await self._send(conn, self._job_error(pdu, exc.code))
            return
        # the answer's size, worked out before it is built
        size = 14
        for i, item in enumerate(items):
            n = item.size if item.code == s7.RC_SUCCESS else 0
            size += 4 + n + (1 if n % 2 and i < len(items) - 1 else 0)
        info = dict(self._first_area(items), quantity=len(items), point=self._item_points(items))
        if size > conn.pdu:
            self._log(conn, "read_var", function_code=s7.FN_READ_VAR, outcome="exception",
                      exception=ERR_FRAME, value=[self._item_value(i) for i in items], **info)
            await self._send(conn, self._job_error(pdu, ERR_FRAME))
            return
        state = self._state(conn)
        images = self._images(state)
        data = bytearray()
        for i, item in enumerate(items):
            if item.code != s7.RC_SUCCESS:
                data += struct.pack(">BBH", item.code, s7.DTS_NULL, 0)
                continue
            if item.area in ("C", "T"):
                payload = bytes(item.size)
            else:
                image = images[(item.area, item.db)]
                payload = bytes(image[item.byte:item.byte + item.size])
                if item.transport == s7.TS_BIT:
                    payload = bytes([(payload[0] >> item.bit) & 1])
            dts = s7.READ_DATA_TS[item.transport]
            length = 1 if dts == s7.DTS_BIT else None
            data += s7.data_item(s7.RC_SUCCESS, dts, payload, length)
            if len(payload) % 2 and i < len(items) - 1:
                data += b"\x00"
        outcome, exception = self._outcome([item.code for item in items])
        self._log(conn, "read_var", function_code=s7.FN_READ_VAR, outcome=outcome,
                  exception=exception, value=[self._item_value(i) for i in items], **info)
        await self._send(conn, s7.s7_pdu(s7.ROSCTR_ACK_DATA, pdu.ref,
                                         bytes([s7.FN_READ_VAR, len(items)]), data))

    def _parse_write_data(self, items, data):
        """Each write item's data, read by its data item's own transport size
        and length (not matched against the item's type), or Refused (0x8500)
        if the data part is not as many data items as the request has."""
        at = 0
        for i, item in enumerate(items):
            if at + 4 > len(data):
                raise Refused(ERR_FRAME)
            dts, length = data[at + 1], struct.unpack(">H", data[at + 2:at + 4])[0]
            count = s7.data_byte_count(dts, length)
            known = count is not None
            if count is None:
                count = length
            if at + 4 + count > len(data):
                raise Refused(ERR_FRAME)
            item.data = bytes(data[at + 4:at + 4 + count])
            at += 4 + count
            if count % 2 and i < len(items) - 1:
                at += 1
            if item.code != s7.RC_SUCCESS:
                continue
            if not known or count != item.size:
                item.code = s7.RC_INCONSISTENT
        if at != len(data):
            raise Refused(ERR_FRAME)

    async def _write_var(self, conn, pdu):
        try:
            items = self._parse_items(pdu.param)
            self._parse_write_data(items, pdu.data)
        except Refused as exc:
            self._log(conn, "write_var", function_code=s7.FN_WRITE_VAR, outcome="exception",
                      exception=exc.code)
            await self._send(conn, self._job_error(pdu, exc.code))
            return
        state = self._state(conn)
        key = state.get("key")
        plant_dbs = (self.command_db, self.parameter_db)
        # access: T and C are never written; DB1, M, I and Q need the key in
        # PROGRAM; DB2 and DB100 PROGRAM or REMOTE (the plant checks again)
        for item in items:
            if item.code != s7.RC_SUCCESS:
                continue
            if item.area in ("C", "T"):
                item.code = s7.RC_ACCESS
            elif item.area == "DB" and item.db in plant_dbs:
                if key == "RUN":
                    item.code = s7.RC_ACCESS
            elif key != "PROGRAM":
                item.code = s7.RC_ACCESS
        # the blocks as they will read after the whole request
        images = self._images(state)
        working = {db: bytearray(images[("DB", db)]) for db in plant_dbs if ("DB", db) in images}
        touched = []
        for item in items:
            if item.code != s7.RC_SUCCESS or item.area != "DB" or item.db not in working:
                continue
            self._apply_bytes(working[item.db], item)
            for name in self._touched(item):
                if name not in touched:
                    touched.append(name)
        values = OrderedDict()
        decoded = {db: self.map.decode("DB", db, 0, image) for db, image in working.items()}
        for name in touched:
            loc = self.map.points[name]
            values[name] = decoded[loc.db][name]
        budget = [64]

        def hex_of(item):
            part = item.data[:budget[0]]
            budget[0] -= len(part)
            return part.hex()

        value = [self._item_value(i, data=hex_of(i)) for i in items]
        outcome, exception = self._outcome([item.code for item in items])
        self._log(conn, "write_var", function_code=s7.FN_WRITE_VAR, outcome=outcome,
                  exception=exception, value=value, quantity=len(items),
                  point=self._item_points(items), **self._first_area(items))
        # apply: the DB2 and DB100 points in one sis_write, the server's own
        # bytes here
        results = {}
        if values:
            results = self.plant.sis_write(values, actor=conn.actor, protocol="s7",
                                           source_ip=conn.ip, simulated=conn.simulated) or {}
        scan = state.get("scan")
        for item in items:
            if item.code != s7.RC_SUCCESS:
                continue
            if item.area == "DB" and item.db in working:
                if any(results.get(n) == "key" for n in self._touched(item)):
                    item.code = s7.RC_ACCESS
                    continue
                self._keep_spare(item.db, working[item.db])
            elif item.area == "DB" and item.db == self.status_db:
                image = bytearray(images[("DB", item.db)])
                self._apply_bytes(image, item)
                for offset in range(item.byte, item.byte + item.size):
                    if offset not in self._owned:
                        self.db1_written[offset] = (image[offset], scan)
            elif item.area == "M":
                self._apply_bytes(self.m, item)
            # I and Q are acknowledged and never kept: they always read the
            # plant's image, as a real CPU overwrites them every scan
        codes = bytes(item.code for item in items)
        await self._send(conn, s7.s7_pdu(s7.ROSCTR_ACK_DATA, pdu.ref,
                                         bytes([s7.FN_WRITE_VAR, len(items)]), codes))

    def _touched(self, item):
        """The points a write item changes: every point in its bytes, or for
        a BIT the point at that bit (and none at another bit of the byte)."""
        names = self.map.points_in(item.area, item.db, item.byte, max(item.size, 1))
        if item.transport != s7.TS_BIT:
            return names
        return [n for n in names
                if self.map.points[n].type != "BOOL" or self.map.points[n].bit == item.bit]

    @staticmethod
    def _apply_bytes(image, item):
        if item.transport == s7.TS_BIT:
            mask = 1 << item.bit
            if item.data[:1] and item.data[0] & 1:
                image[item.byte] |= mask
            else:
                image[item.byte] &= ~mask & 0xFF
        else:
            image[item.byte:item.byte + item.size] = item.data

    def _keep_spare(self, db, image):
        """The spare bits of DB2 and DB100, which no point holds, are kept as
        written (in work memory)."""
        covered, spare = self._covered[db], self.spare[db]
        for i in range(len(image)):
            spare[i] = image[i] & ~covered[i] & 0xFF

    # -- Userdata ----------------------------------------------------------------

    def _ud_answer(self, ref, group, sub, payload=b"", sequence=0, data_ref=0, last=0,
                   error=0, return_code=s7.RC_SUCCESS, transport=s7.DTS_OCTET):
        param = s7.userdata_param(group, sub, sequence, method=s7.UD_ANSWER_METHOD, answer=True,
                                  data_ref=data_ref, last=last, error=error)
        if error or return_code != s7.RC_SUCCESS:
            data = struct.pack(">BBH", return_code if return_code != s7.RC_SUCCESS else s7.RC_NO_OBJECT,
                               s7.DTS_NULL, 0)
        else:
            data = s7.data_item(s7.RC_SUCCESS, transport, payload, len(payload))
        return s7.s7_pdu(s7.ROSCTR_USERDATA, ref, param, data)

    def _ud_error(self, ref, group, sub, code):
        """An error goes in the parameter's error code, with data return code
        0x0A, transport size 0 and length 0."""
        return self._ud_answer(ref, group, sub, error=code, return_code=s7.RC_NO_OBJECT)

    async def _userdata(self, conn, pdu, raw):
        try:
            ud = s7.parse_userdata_param(pdu.param)
        except s7.FrameError:
            self._log(conn, "unsupported_function", outcome="exception",
                      exception=ERR_NOT_IMPLEMENTED, value=raw[:16].hex())
            group = pdu.param[5] & 0x0F if len(pdu.param) > 6 else 0
            sub = pdu.param[6] if len(pdu.param) > 6 else 0
            await self._send(conn, self._ud_error(pdu.ref, group, sub, ERR_NOT_IMPLEMENTED))
            return
        group, sub = ud.group, ud.subfunction
        function = group * 256 + sub
        operation = USERDATA_OPERATIONS.get((group, sub))
        if ud.method == s7.UD_ANSWER_METHOD:
            # a follow-up asks for the next part of an answer in progress
            pending = conn.pending
            if pending is None or (pending["group"], pending["sub"]) != (group, sub) \
                    or ud.sequence != pending["id"]:
                self._log(conn, operation or "unsupported_function", function_code=function,
                          outcome="exception", exception=ERR_NOT_IMPLEMENTED)
                await self._send(conn, self._ud_error(pdu.ref, group, sub, ERR_NOT_IMPLEMENTED))
                return
            payload = pending["parts"].pop(0)
            more = 1 if pending["parts"] else 0
            if not more:
                conn.pending = None
            await self._send(conn, self._ud_answer(pdu.ref, group, sub, payload, pending["id"],
                                                   pending["id"], more))
            return
        payload = b""
        if len(pdu.data) >= 4:
            length = struct.unpack(">H", pdu.data[2:4])[0]
            payload = bytes(pdu.data[4:4 + length])
        if operation is None:
            self._log(conn, "unsupported_function", function_code=function, outcome="exception",
                      exception=ERR_NOT_IMPLEMENTED, value=raw[:16].hex())
            await self._send(conn, self._ud_error(pdu.ref, group, sub, ERR_NOT_IMPLEMENTED))
            return
        handler = getattr(self, "_ud_" + operation)
        info = {}
        try:
            answer = handler(conn, pdu, group, sub, payload, info)
        except Refused as exc:
            self._log(conn, operation, function_code=function, outcome=exc.outcome,
                      exception=exc.code, **info)
            await self._send(conn, self._ud_error(pdu.ref, group, sub, exc.code))
            return
        self._log(conn, operation, function_code=function, **info)
        await self._send(conn, answer)

    def _parts(self, conn, pdu, group, sub, header, records, record_length):
        """An answer in one part if it fits the PDU, otherwise in parts cut at
        record boundaries, only the first with the list's header, the rest
        sent on the client's follow-ups."""
        room = conn.pdu - (10 + 12 + 4)
        whole = header + b"".join(records)
        if len(whole) <= room:
            return self._ud_answer(pdu.ref, group, sub, whole)
        per_first = max(1, (room - len(header)) // record_length)
        per_part = max(1, room // record_length)
        parts = [header + b"".join(records[:per_first])]
        for at in range(per_first, len(records), per_part):
            parts.append(b"".join(records[at:at + per_part]))
        conn.conversation = conn.conversation % 255 + 1
        conn.pending = {"group": group, "sub": sub, "id": conn.conversation, "parts": parts[1:]}
        return self._ud_answer(pdu.ref, group, sub, parts[0], conn.conversation,
                               conn.conversation, 1)

    def _ud_read_szl(self, conn, pdu, group, sub, payload, info):
        if len(payload) < 4:
            raise Refused(ERR_SZL)
        szl_id, index = struct.unpack(">HH", payload[:4])
        info.update(s7_szl_id=szl_id, s7_szl_index=index)
        state = self._state(conn)
        try:
            record_length, records, count = s7.szl_answer(
                szl_id, index, state, self.sis, self.max_pdu, self.max_connections)
        except s7.SzlError:
            raise Refused(ERR_SZL)
        header = struct.pack(">HHHH", szl_id, index, record_length, count)
        return self._parts(conn, pdu, group, sub, header, records, record_length)

    def _ud_list_blocks(self, conn, pdu, group, sub, payload, info):
        counts = {kind: 0 for kind in s7.LIST_ORDER}
        for kind, _ in self.blocks:
            counts[kind] = counts.get(kind, 0) + 1
        data = b"".join(struct.pack(">BBH", 0x30, s7.BLOCK_KINDS[kind][0], counts[kind])
                        for kind in s7.LIST_ORDER)
        return self._ud_answer(pdu.ref, group, sub, data)

    def _ud_list_blocks_of_type(self, conn, pdu, group, sub, payload, info):
        kind = s7.BLOCK_BY_TYPE.get(payload[1]) if len(payload) >= 2 else None
        info["s7_block"] = kind
        numbers = sorted(n for k, n in self.blocks if k == kind)
        if not numbers:
            raise Refused(ERR_NO_BLOCKS)
        data = b"".join(struct.pack(">HBB", n, 0x01, s7.LANGUAGES.get(kind, 0x01)) for n in numbers)
        return self._ud_answer(pdu.ref, group, sub, data)

    def _ud_block_info(self, conn, pdu, group, sub, payload, info):
        kind = s7.BLOCK_BY_TYPE.get(payload[1]) if len(payload) >= 7 else None
        digits = bytes(payload[2:7]) if len(payload) >= 7 else b""
        number = int(digits) if digits.isdigit() else None
        if kind is not None and number is not None:
            info["s7_block"] = "%s%d" % (kind, number)
        if (kind, number) not in self.blocks:
            raise Refused(ERR_NO_BLOCK)
        block = self._block_bytes(kind, number, self._state(conn))
        return self._ud_answer(pdu.ref, group, sub, s7.block_info(kind, number, block))

    def _ud_set_password(self, conn, pdu, group, sub, payload, info):
        # logged with the password's length only, never its bytes
        info["value"] = {"length": len(payload)}
        raise Refused(ERR_NO_PASSWORD, outcome="refused")

    def _ud_clear_password(self, conn, pdu, group, sub, payload, info):
        info["value"] = {"length": len(payload)}
        # the empty acknowledgement real CPUs send
        return self._ud_answer(pdu.ref, group, sub, return_code=s7.RC_NO_OBJECT)

    def _ud_read_clock(self, conn, pdu, group, sub, payload, info):
        return self._ud_answer(pdu.ref, group, sub, s7.clock_bytes(self.wall()))

    def _ud_set_clock(self, conn, pdu, group, sub, payload, info):
        # SIS-01 keeps the site's time
        raise Refused(ERR_NOT_IMPLEMENTED)

    # -- upload ------------------------------------------------------------------

    def _find_block(self, name):
        parsed = s7.parse_block_address(name)
        if parsed is None:
            return None
        kind, number, _ = parsed
        return (kind, number) if (kind, number) in self.blocks else None

    async def _start_upload(self, conn, pdu):
        param = pdu.param
        name = b""
        if len(param) >= 9:
            name = bytes(param[9:9 + param[8]])
        parsed = s7.parse_block_address(name)
        block = self._find_block(name)
        info = {"s7_block": "%s%d" % parsed[:2] if parsed else None}
        if block is None:
            self._log(conn, "upload", function_code=s7.FN_START_UPLOAD, outcome="exception",
                      exception=ERR_NO_BLOCK, **info)
            await self._send(conn, self._job_error(pdu, ERR_NO_BLOCK))
            return
        data = self._block_bytes(block[0], block[1], self._state(conn))
        conn.upload_id = conn.upload_id % 255 + 1
        conn.uploads = {conn.upload_id: bytearray(data)}
        self._log(conn, "upload", function_code=s7.FN_START_UPLOAD, quantity=len(data), **info)
        answer = (bytes([s7.FN_START_UPLOAD, 0x00, 0x01, 0, 0, 0, 0, conn.upload_id, 0x07])
                  + ("%07d" % len(data)).encode("ascii"))
        await self._send(conn, s7.s7_pdu(s7.ROSCTR_ACK_DATA, pdu.ref, answer))

    async def _upload(self, conn, pdu):
        upload_id = pdu.param[7] if len(pdu.param) >= 8 else None
        data = conn.uploads.get(upload_id)
        if data is None:
            await self._send(conn, self._job_error(pdu, ERR_SEQUENCE))
            return
        room = conn.pdu - 18
        part, rest = bytes(data[:room]), data[room:]
        conn.uploads[upload_id] = rest
        more = 1 if rest else 0
        await self._send(conn, s7.s7_pdu(s7.ROSCTR_ACK_DATA, pdu.ref, bytes([s7.FN_UPLOAD, more]),
                                         struct.pack(">HH", len(part), 0x00FB) + part))

    async def _end_upload(self, conn, pdu):
        upload_id = pdu.param[7] if len(pdu.param) >= 8 else None
        conn.uploads.pop(upload_id, None)
        await self._send(conn, s7.s7_pdu(s7.ROSCTR_ACK_DATA, pdu.ref, bytes([s7.FN_END_UPLOAD])))

    # -- download ------------------------------------------------------------------

    def _next_job_ref(self):
        self._job_ref = self._job_ref % 0xFFFF + 1
        return self._job_ref

    def _download_job(self, function, name):
        """SIS-01's own Job driving a download: exactly 28 bytes. In download
        block the bytes after the function status are 0x01 0x00; in download
        ended they are the download's error code, 0 (Wireshark shows a
        non-zero one as an error)."""
        status = b"\x01\x00" if function == s7.FN_DOWNLOAD_BLOCK else b"\x00\x00"
        param = bytes([function, 0x00]) + status + bytes([0, 0, 0, 0, len(name)]) + name
        return s7.s7_pdu(s7.ROSCTR_JOB, self._next_job_ref(), param)

    async def _request_download(self, conn, pdu):
        param = pdu.param
        name, sizes = b"", b""
        try:
            name = bytes(param[9:9 + param[8]])
            at = 9 + param[8]
            sizes = bytes(param[at + 1:at + 1 + param[at]])
        except IndexError:
            pass
        parsed = s7.parse_block_address(name)
        info = {"s7_block": "%s%d" % parsed[:2] if parsed else None}
        load_length = body_length = None
        if len(sizes) == 13 and sizes[1:].isdigit():
            load_length, body_length = int(sizes[1:7]), int(sizes[7:13])
            info["quantity"] = load_length
        state = self._state(conn)
        code = None
        if state.get("key") != "PROGRAM":
            code = ERR_PROTECTION
        elif parsed is None or parsed[:2] != ("DB", self.parameter_db) or load_length is None:
            code = ERR_F_BLOCK
        elif self.downloading is not None:
            code = ERR_RESOURCES
        if code is not None:
            self._log(conn, "download", function_code=s7.FN_REQUEST_DOWNLOAD, outcome="refused",
                      exception=code, **info)
            await self._send(conn, self._job_error(pdu, code))
            return
        conn.download = Download("DB", self.parameter_db, name, load_length, body_length,
                                 self.clock() + self.download_timeout)
        conn.download.info = info
        self.downloading = conn
        await self._send(conn, s7.s7_pdu(s7.ROSCTR_ACK_DATA, pdu.ref, bytes([s7.FN_REQUEST_DOWNLOAD])))
        await self._send(conn, self._download_job(s7.FN_DOWNLOAD_BLOCK, name))

    async def _download_answer(self, conn, pdu):
        """The client's answers to SIS-01's download block (0x1B) and download
        ended (0x1C) jobs."""
        download = conn.download
        download.deadline = self.clock() + self.download_timeout
        function = pdu.param[0] if pdu.param else None
        if pdu.error or function not in (s7.FN_DOWNLOAD_BLOCK, s7.FN_DOWNLOAD_ENDED):
            self._abandon_download(conn, "the client refused the download")
            return
        if function == s7.FN_DOWNLOAD_BLOCK and download.stage == "data":
            more = pdu.param[1] if len(pdu.param) == 2 else None
            ok = more in (0, 1) and len(pdu.data) >= 4
            if ok:
                length, marker = struct.unpack(">HH", pdu.data[:4])
                ok = marker == 0x00FB and length == len(pdu.data) - 4
            if not ok:
                download.bad = "a malformed part"
                more = 0
            else:
                download.data += pdu.data[4:]
                if len(download.data) > download.load_length:
                    download.bad = "longer than the request said"
                    more = 0
            if more:
                await self._send(conn, self._download_job(s7.FN_DOWNLOAD_BLOCK, download.name))
            else:
                download.stage = "ended"
                await self._send(conn, self._download_job(s7.FN_DOWNLOAD_ENDED, download.name))
            return
        if function == s7.FN_DOWNLOAD_ENDED and download.stage == "ended":
            self._finish_download(conn)
            return
        self._abandon_download(conn, "out of sequence")

    def _check_block(self, download):
        if download.bad:
            return download.bad
        try:
            parts = s7.parse_block(download.data)
        except ValueError as exc:
            return str(exc)
        if parts["kind"] != "DB" or parts["number"] != self.parameter_db:
            return "not DB%d" % self.parameter_db
        if len(parts["body"]) != self.map.db_lengths[self.parameter_db]:
            return "the body is not %d bytes" % self.map.db_lengths[self.parameter_db]
        if parts["load_length"] != download.load_length or len(parts["body"]) != download.body_length:
            return "the lengths do not agree with the request"
        return None

    def _finish_download(self, conn):
        download = conn.download
        conn.download = None
        if self.downloading is conn:
            self.downloading = None
        info = dict(download.info, quantity=len(download.data))
        problem = self._check_block(download)
        if problem is not None:
            self._log(conn, "download", function_code=s7.FN_REQUEST_DOWNLOAD, outcome="refused",
                      value={"changed": [], "reason": problem}, **info)
            self._download_refused_entry(conn)
            return
        body = s7.parse_block(download.data)["body"]
        values = self.map.decode("DB", self.parameter_db, 0, body)
        state = self._state(conn)
        current = self.map.images(state.get("values") or {}).get(("DB", self.parameter_db))
        changed = [name for name, loc in self.map.points.items()
                   if loc.area == "DB" and loc.db == self.parameter_db
                   and self._bytes_of(body, loc) != self._bytes_of(current, loc)]
        predicted = state.get("key") == "PROGRAM"
        self._log(conn, "download", function_code=s7.FN_REQUEST_DOWNLOAD,
                  outcome="success" if predicted else "refused",
                  exception=None if predicted else ERR_PROTECTION, value={"changed": changed}, **info)
        result = self.plant.sis_download(values, actor=conn.actor, protocol="s7",
                                         source_ip=conn.ip, simulated=conn.simulated)
        if result == "ok":
            covered = self._covered[self.parameter_db]
            spare = bytearray(b & ~c & 0xFF for b, c in zip(body, covered))
            self.spare[self.parameter_db] = spare
            self.spare_load = bytearray(spare)

    @staticmethod
    def _bytes_of(image, loc):
        if loc.type == "BOOL":
            return (image[loc.offset] >> loc.bit) & 1
        return bytes(image[loc.offset:loc.offset + s7.location_size(loc)])

    def _download_refused_entry(self, conn):
        """A block that failed the check is not activated, and SIS-01 records
        0xA244: Plant.sis_download with no values records the refusal."""
        try:
            self.plant.sis_download(None, actor=conn.actor, protocol="s7", source_ip=conn.ip,
                                    simulated=conn.simulated)
        except Exception:  # an older plant without the refusal
            LOG.debug("plant did not record the refused download", exc_info=True)

    def _abandon_download(self, conn, reason):
        download = conn.download
        if download is None:
            return
        conn.download = None
        if self.downloading is conn:
            self.downloading = None
        self._log(conn, "download", function_code=s7.FN_REQUEST_DOWNLOAD, outcome="refused",
                  value={"changed": [], "reason": reason},
                  **dict(download.info, quantity=len(download.data)))

    # -- PLC control -----------------------------------------------------------------

    @staticmethod
    def _parse_pi(param):
        """(service, argument) of a PI service request: the function, seven
        bytes, the argument's length (2) and the argument, the service name's
        length (1) and the name. None if it is not one."""
        try:
            arg_length = struct.unpack(">H", param[8:10])[0]
            argument = bytes(param[10:10 + arg_length])
            at = 10 + arg_length
            name_length = param[at]
            name = bytes(param[at + 1:at + 1 + name_length])
            if len(name) != name_length or at + 1 + name_length != len(param):
                return None
            return name, argument
        except (IndexError, struct.error):
            return None

    @staticmethod
    def _block_in(argument):
        """The block an _INSE argument names, as "DB100", or None."""
        for at in range(len(argument) - 5):
            kind = s7.BLOCK_BY_TYPE.get(argument[at])
            digits = argument[at + 1:at + 6]
            if kind is not None and digits.isdigit():
                return "%s%d" % (kind, int(digits))
        return None

    async def _control_answer(self, conn, pdu, code=None):
        function = pdu.param[0]
        await self._send(conn, s7.s7_pdu(s7.ROSCTR_ACK_DATA, pdu.ref, bytes([function]),
                                         error=code))

    async def _pi_service(self, conn, pdu):
        parsed = self._parse_pi(pdu.param)
        if parsed is None:
            service = PI_DELETE if bytes(pdu.param).endswith(PI_DELETE) else None
            argument = b""
        else:
            service, argument = parsed
        function = s7.FN_PI_SERVICE
        if service == PI_PROGRAM and argument in (b"", b"C "):
            restart = "cold" if argument == b"C " else "warm"
            await self._control(conn, pdu, restart, "plc_start", {"restart": restart})
            return
        if service == PI_INSERT:
            # an insert changes nothing more, in any key position
            self._log(conn, "insert_block", function_code=function, s7_block=self._block_in(argument),
                      value={"service": "_INSE"})
            await self._control_answer(conn, pdu)
            return
        if service in (PI_COMPRESS, PI_COPY):
            value = {"service": service.decode("ascii")}
            if self._state(conn).get("key") != "PROGRAM":
                self._log(conn, "plc_control", function_code=function, outcome="refused",
                          exception=ERR_PROTECTION, value=value)
                await self._control_answer(conn, pdu, ERR_PROTECTION)
                return
            self._log(conn, "plc_control", function_code=function, value=value)
            await self._control_answer(conn, pdu)
            return
        if service == PI_DELETE:
            self._log(conn, "delete_block", function_code=function, outcome="exception",
                      exception=ERR_NOT_IMPLEMENTED, s7_block=self._block_in(argument),
                      value={"service": "_DELE"})
        else:
            self._log(conn, "plc_control", function_code=function, outcome="exception",
                      exception=ERR_NOT_IMPLEMENTED,
                      value={"service": service.decode("ascii", "replace") if service else None,
                             "data": bytes(pdu.param[:16]).hex()})
        await self._control_answer(conn, pdu, ERR_NOT_IMPLEMENTED)

    async def _plc_stop(self, conn, pdu):
        param = pdu.param
        name = bytes(param[7:7 + param[6]]) if len(param) >= 7 else b""
        if name != PI_PROGRAM or len(param) != 7 + len(name):
            self._log(conn, "plc_stop", function_code=s7.FN_PLC_STOP, outcome="exception",
                      exception=ERR_NOT_IMPLEMENTED, value={"service": name.decode("ascii", "replace")})
            await self._control_answer(conn, pdu, ERR_NOT_IMPLEMENTED)
            return
        await self._control(conn, pdu, "stop", "plc_stop", None)

    async def _control(self, conn, pdu, request, operation, value):
        """STOP, a warm or a cold restart: the key in PROGRAM (checked first),
        and for a restart the CPU switch at RUN."""
        state = self._state(conn)
        function = pdu.param[0]
        code = None
        if state.get("key") != "PROGRAM":
            code = ERR_PROTECTION
        elif request != "stop" and state.get("cpu_switch") == "STOP":
            code = ERR_MODE
        if code is not None:
            # refused: nothing reaches the plant, so nothing changes
            self._log(conn, operation, function_code=function, outcome="refused", exception=code,
                      value=value)
            await self._control_answer(conn, pdu, code)
            return
        self._log(conn, operation, function_code=function, value=value)
        result = self.plant.sis_control(request, actor=conn.actor, protocol="s7",
                                        source_ip=conn.ip, simulated=conn.simulated)
        code = {"key": ERR_PROTECTION, "switch": ERR_MODE}.get(result)
        if code is None and request == "cold" and result == "ok":
            # DB100 from load memory; DB1, DB2 and M back to their initial values
            self.m[:] = bytes(len(self.m))
            self.db1_written.clear()
            for db in self.spare:
                if db != self.parameter_db:
                    self.spare[db][:] = bytes(len(self.spare[db]))
            self.spare[self.parameter_db] = bytearray(self.spare_load)
        await self._control_answer(conn, pdu, code)

    # -- logging -------------------------------------------------------------------

    def _log(self, conn, operation, function_code=None, outcome="success", exception=None, **fields):
        if self.emitter is None:
            return
        if conn.quiet and operation in READ_OPERATIONS:
            return
        self.emitter.emit(
            "protocol_request", protocol="s7", operation=operation, function_code=function_code,
            s7_tsap=conn.tsap_text, source_ip=conn.ip, source_port=conn.port,
            destination_port=self.port, outcome=outcome, exception=exception,
            simulated=conn.simulated, actor=conn.actor, **fields)
