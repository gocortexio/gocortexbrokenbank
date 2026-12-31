# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Modbus/TCP server for the facility controller.

Written from the specification (MODBUS Application Protocol V1.1b3) rather
than on a library so that every request can be logged with its client
address. Like most real Modbus devices it has no authentication at all: any
host that can reach port 502 can read the plant and write its coils and
holding registers. That is the point of the lesson, not an oversight.

Supported: read coils (1), read discrete inputs (2), read holding registers
(3), read input registers (4), write single coil (5), write single register
(6), write multiple coils (15), write multiple registers (16), report server
id (17) and read device identification (43 / 14). Anything else is answered
with exception 1 (illegal function). A setpoint written outside its range is
clamped by the plant: the protocol leaves the meaning of a register's value to
the application, and exception 3 is for a malformed request, not a value out
of range (Application Protocol V1.1b3, section 7).

Holding registers are signed 16-bit values, as most SCADA tools write them:
0xFFCE is -50, which the plant clamps to the setpoint's minimum. A register is
read unsigned only where the point's range reaches 0x8000 or beyond.

A write is checked in full first, then logged, then applied, so the
protocol_request always comes before the state_change it causes, as it does
for BACnet and MQTT.
"""

import asyncio
import logging
import math
import struct

from .config import HMI_SOURCE_PORTS
from .plant import PlantError, WRITABLE_KINDS

LOG = logging.getLogger("facility.modbus")

# What read device identification (and report server id) answers when
# config/facility.yaml's protocols.modbus leaves something out. The shipped
# file sets each of them; user_application_name falls back to the site's name.
IDENTITY = {
    "vendor_name": "Mars Industrial Controls", "product_code": "MIC-PLC-2000",
    "revision": "v3.2.1", "vendor_url": "https://mars-industrial.example",
    "product_name": "Site Alarm and Access Controller",
}

EXC_ILLEGAL_FUNCTION = 0x01
EXC_ILLEGAL_ADDRESS = 0x02
EXC_ILLEGAL_VALUE = 0x03
EXC_SERVER_FAILURE = 0x04
EXC_GATEWAY_NO_RESPONSE = 0x0B

OPERATIONS = {
    0x01: "read_coils", 0x02: "read_discrete_inputs",
    0x03: "read_holding_registers", 0x04: "read_input_registers",
    0x05: "write_single_coil", 0x06: "write_single_register",
    0x0F: "write_multiple_coils", 0x10: "write_multiple_registers",
    0x11: "report_server_id", 0x2B: "read_device_identification",
}
LOOPBACK = ("127.0.0.1", "::1", "::ffff:127.0.0.1")
READ_FUNCTIONS = (0x01, 0x02, 0x03, 0x04, 0x11, 0x2B)


class ModbusException(Exception):
    def __init__(self, code):
        super().__init__("modbus exception %02x" % code)
        self.code = code


class RegisterMap:
    """Maps each table's addresses to plant points."""

    def __init__(self, points):
        self.tables = {"coil": {}, "discrete_input": {},
                       "holding_register": {}, "input_register": {}}
        for point in points:
            modbus = point.get("modbus")
            if modbus:
                self.tables[modbus["table"]][modbus["address"]] = (
                    point["name"], modbus.get("scale", 1))

    def span(self, table, address, quantity):
        """The (point, scale) pairs for a range, or an illegal-address error
        if any address in it is not mapped."""
        entries = []
        for addr in range(address, address + quantity):
            entry = self.tables[table].get(addr)
            if entry is None:
                raise ModbusException(EXC_ILLEGAL_ADDRESS)
            entries.append(entry)
        return entries


class ModbusServer:
    def __init__(self, plant, modbus_cfg, points, emitter=None, port=None, site_name=None):
        self.plant = plant
        self.cfg = modbus_cfg
        self.map = RegisterMap(points)
        self.points = {p["name"]: p for p in points}
        self.emitter = emitter
        self.port = port if port is not None else modbus_cfg.get("port", 502)
        self.unit_id = modbus_cfg.get("unit_id", 1)
        self.site_name = site_name
        # The container's own clients connect from fixed loopback ports.
        # Anything else, even from loopback, is treated as external.
        #   bms_source_port  the simulated BMS poller: logged, simulated
        #   hmi_source_port  the plant monitoring station: its once-a-second
        #                    reads are housekeeping and are not logged, its
        #                    writes are an operator's commands and are logged
        #                    with actor "hmi" (not simulated)
        self.bms_port = modbus_cfg.get("bms_source_port", 47902)
        self.hmi_port = modbus_cfg.get("hmi_source_port", HMI_SOURCE_PORTS["modbus"])
        self._server = None

    def identity(self, key):
        """A device identity string from protocols.modbus, or its default."""
        if key == "user_application_name":
            return str(self.cfg.get(key) or self.site_name or "")
        return str(self.cfg.get(key) or IDENTITY[key])

    def classify(self, peer_ip, peer_port):
        """(actor, simulated) for a client address."""
        if peer_ip in LOOPBACK and peer_port == self.bms_port:
            return "bms-poller", True
        if peer_ip in LOOPBACK and peer_port == self.hmi_port:
            return "hmi", False
        return "external", False

    # -- protocol ----------------------------------------------------------

    def process(self, unit, pdu, peer_ip="127.0.0.1", peer_port=0):
        """Handle one request PDU. Returns the response PDU. Emits one log
        event per request, before any change the request makes: a write is
        checked in full, logged, and only then applied to the plant."""
        info = {"function_code": pdu[0] if pdu else None, "unit_id": unit,
                "address": None, "quantity": None, "value": None,
                "point": None, "writes": []}
        fc = pdu[0] if pdu else 0
        actor, simulated = self.classify(peer_ip, peer_port)
        try:
            # Modbus/TCP addresses a server by its IP address, so a directly
            # attached device answers its own unit id and also 0xFF (the
            # recommended value) and 0 (the Messaging on TCP/IP guide, 4.4.2).
            if unit not in (self.unit_id, 0x00, 0xFF):
                raise ModbusException(EXC_GATEWAY_NO_RESPONSE)
            response = self._dispatch(fc, pdu[1:], info)
            outcome, exception = "success", None
        except ModbusException as exc:
            response = bytes([fc | 0x80, exc.code])
            outcome, exception = "exception", exc.code
            info["writes"] = []
        except Exception:  # never let a malformed request kill the server
            LOG.exception("modbus request failed")
            response = bytes([fc | 0x80, EXC_SERVER_FAILURE])
            outcome, exception = "exception", EXC_SERVER_FAILURE
            info["writes"] = []
        if not (actor == "hmi" and fc in READ_FUNCTIONS):
            self._log(info, outcome, exception, peer_ip, peer_port, actor, simulated)
        try:
            for name, value in info["writes"]:
                self.plant.write(name, value, actor=actor, protocol="modbus",
                                 source_ip=peer_ip, simulated=simulated)
        except Exception:  # checked above, so this is not expected
            LOG.exception("modbus write could not be applied")
            response = bytes([fc | 0x80, EXC_SERVER_FAILURE])
        return response

    def _dispatch(self, fc, data, info):
        if fc in (0x01, 0x02, 0x03, 0x04):
            return self._read(fc, data, info)
        if fc == 0x05:
            return self._write_single_coil(data, info)
        if fc == 0x06:
            return self._write_single_register(data, info)
        if fc == 0x0F:
            return self._write_multiple_coils(data, info)
        if fc == 0x10:
            return self._write_multiple_registers(data, info)
        if fc == 0x11:
            return self._report_server_id()
        if fc == 0x2B:
            return self._device_identification(data, info)
        raise ModbusException(EXC_ILLEGAL_FUNCTION)

    @staticmethod
    def _unpack(fmt, data):
        try:
            return struct.unpack(fmt, data[:struct.calcsize(fmt)])
        except struct.error:
            raise ModbusException(EXC_ILLEGAL_VALUE)

    def _to_register(self, point_name, scale):
        """A value as its register holds it: scaled, rounded half up (22.25
        at x10 is 223, as the plant rounds a setpoint written as 22.25), and
        negative numbers as 16-bit two's complement."""
        value = self.plant.get(point_name)
        return int(math.floor(value * scale + 0.5 + 1e-9)) & 0xFFFF

    def _read(self, fc, data, info):
        address, quantity = self._unpack(">HH", data)
        info.update(address=address, quantity=quantity)
        bits = fc in (0x01, 0x02)
        if quantity < 1 or quantity > (2000 if bits else 125):
            raise ModbusException(EXC_ILLEGAL_VALUE)
        table = {0x01: "coil", 0x02: "discrete_input",
                 0x03: "holding_register", 0x04: "input_register"}[fc]
        entries = self.map.span(table, address, quantity)
        info["point"] = ",".join(e[0] for e in entries[:4])
        if bits:
            raw = bytearray((quantity + 7) // 8)
            for i, (name, _) in enumerate(entries):
                if self.plant.get(name):
                    raw[i // 8] |= 1 << (i % 8)
            return bytes([fc, len(raw)]) + bytes(raw)
        regs = [self._to_register(name, scale) for name, scale in entries]
        return bytes([fc, len(regs) * 2]) + struct.pack(">%dH" % len(regs), *regs)

    def _writable(self, table, address):
        """The point at a coil or holding register, refused with illegal
        address if there is none or the plant would not take a write."""
        name, scale = self.map.span(table, address, 1)[0]
        if self.points[name].get("kind") not in WRITABLE_KINDS:
            raise ModbusException(EXC_ILLEGAL_ADDRESS)
        return name, scale

    def _queue_coil(self, address, on, info):
        name, _ = self._writable("coil", address)
        info["writes"].append((name, 1 if on else 0))

    def _queue_register(self, address, raw, info):
        name, scale = self._writable("holding_register", address)
        info["writes"].append((name, self.register_value(name, scale, raw)))

    def register_value(self, name, scale, raw):
        """A holding register's raw 16 bits as the engineering value. Signed
        (two's complement), as SCADA tools write INT16, unless the point's
        range needs the unsigned top half."""
        top = self.points[name].get("maximum")
        if raw >= 0x8000 and not (top is not None and top * scale >= 0x8000):
            raw -= 0x10000
        return raw / float(scale)

    def _write_single_coil(self, data, info):
        address, raw = self._unpack(">HH", data)
        info.update(address=address, quantity=1, value=raw)
        if raw not in (0x0000, 0xFF00):
            raise ModbusException(EXC_ILLEGAL_VALUE)
        info["point"] = self.map.span("coil", address, 1)[0][0]
        info["value"] = 1 if raw else 0
        self._queue_coil(address, raw == 0xFF00, info)
        return bytes([0x05]) + data[:4]

    def _write_single_register(self, data, info):
        address, raw = self._unpack(">HH", data)
        info.update(address=address, quantity=1, value=raw)
        info["point"] = self.map.span("holding_register", address, 1)[0][0]
        self._queue_register(address, raw, info)
        return bytes([0x06]) + data[:4]

    def _write_multiple_coils(self, data, info):
        address, quantity, count = self._unpack(">HHB", data)
        info.update(address=address, quantity=quantity)
        payload = data[5:]
        if (quantity < 1 or quantity > 1968 or count != (quantity + 7) // 8
                or len(payload) != count):
            raise ModbusException(EXC_ILLEGAL_VALUE)
        entries = self.map.span("coil", address, quantity)  # validate first
        info["point"] = ",".join(e[0] for e in entries[:4])
        info["value"] = [(payload[i // 8] >> (i % 8)) & 1 for i in range(quantity)]
        for i in range(quantity):
            self._queue_coil(address + i, info["value"][i], info)
        return bytes([0x0F]) + struct.pack(">HH", address, quantity)

    def _write_multiple_registers(self, data, info):
        address, quantity, count = self._unpack(">HHB", data)
        info.update(address=address, quantity=quantity)
        payload = data[5:]
        if (quantity < 1 or quantity > 123 or count != quantity * 2
                or len(payload) != count):
            raise ModbusException(EXC_ILLEGAL_VALUE)
        entries = self.map.span("holding_register", address, quantity)
        info["point"] = ",".join(e[0] for e in entries[:4])
        values = list(struct.unpack(">%dH" % quantity, payload))
        info["value"] = values
        for i, raw in enumerate(values):
            self._queue_register(address + i, raw, info)
        return bytes([0x10]) + struct.pack(">HH", address, quantity)

    def _report_server_id(self):
        """Function 17: a byte count, the server id, the run indicator (0xFF,
        running), then device-specific data. nmap's modbus-discover prints
        this as the slave id data."""
        data = (self.identity("product_code").encode("ascii", "replace") + b"\xff" +
                ("%s %s %s" % (self.identity("vendor_name"), self.identity("product_name"),
                               self.identity("revision"))).encode("ascii", "replace"))[:250]
        return bytes([0x11, len(data)]) + data

    def _device_identification(self, data, info):
        mei, code, object_id = self._unpack(">BBB", data)
        if mei != 0x0E:
            raise ModbusException(EXC_ILLEGAL_FUNCTION)
        info.update(address=object_id, quantity=code)
        objects = {
            0x00: self.identity("vendor_name"),
            0x01: self.identity("product_code"),
            0x02: self.identity("revision"),
            0x03: self.identity("vendor_url"),
            0x04: self.identity("product_name"),
            0x05: self.identity("product_code"),
            0x06: self.identity("user_application_name"),
        }
        if code in (0x01, 0x02, 0x03):
            # Stream access. Each category includes the one below it (basic
            # 0x00-0x02, regular up to 0x7F, extended up to 0xFF), and the
            # stream starts at the object asked for, or at 0 if there is none.
            limit = {0x01: 0x02, 0x02: 0x7F, 0x03: 0xFF}[code]
            ids = [i for i in sorted(objects) if i <= limit]
            start = object_id if object_id in ids else 0
            chosen = [i for i in ids if i >= start]
        elif code == 0x04:
            if object_id not in objects:
                raise ModbusException(EXC_ILLEGAL_ADDRESS)
            chosen = [object_id]
        else:
            raise ModbusException(EXC_ILLEGAL_VALUE)
        body = b""
        for oid in chosen:
            value = objects[oid].encode("ascii", "replace")[:245]
            body += bytes([oid, len(value)]) + value
        return (bytes([0x2B, 0x0E, code, 0x82, 0x00, 0x00, len(chosen)]) + body)

    # -- logging -----------------------------------------------------------

    def _log(self, info, outcome, exception, peer_ip, peer_port, actor, simulated):
        if self.emitter is None:
            return
        self.emitter.emit(
            "protocol_request", protocol="modbus",
            operation=OPERATIONS.get(info["function_code"], "unsupported_function"),
            function_code=info["function_code"], unit_id=info["unit_id"],
            address=info["address"], quantity=info["quantity"],
            point=info["point"], value=info["value"], source_ip=peer_ip,
            source_port=peer_port, destination_port=self.port,
            outcome=outcome, exception=exception, simulated=simulated,
            actor=actor)

    # -- transport ---------------------------------------------------------

    async def _client(self, reader, writer):
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        try:
            while True:
                header = await reader.readexactly(7)
                tid, proto, length, unit = struct.unpack(">HHHB", header)
                if proto != 0 or length < 2 or length > 254:
                    break  # not Modbus/TCP: drop the connection
                pdu = await reader.readexactly(length - 1)
                response = self.process(unit, pdu, peer[0], peer[1])
                writer.write(struct.pack(">HHHB", tid, 0, len(response) + 1, unit)
                             + response)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    async def start(self, host="0.0.0.0"):
        self._server = await asyncio.start_server(self._client, host, self.port)
        sock = self._server.sockets[0].getsockname()
        self.port = sock[1]
        LOG.info("modbus/tcp listening on %s:%s", sock[0], sock[1])
        return self._server

    async def stop(self):
        if self._server:
            self._server.close()
            await self._server.wait_closed()
