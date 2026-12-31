# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
A small Modbus/TCP client.

The plant monitoring station's link to PLC-01. It keeps one connection open,
reconnects on the next request after a failure, and binds a fixed source port
when asked to, so the server can tell the station from everyone else.

Two kinds of failure are kept apart: ModbusError is an exception response from
the server (the link is fine, the request was refused), and OSError, including
ModbusProtocolError, means the link itself failed.
"""

import socket
import struct
import threading

READ_COILS, READ_DISCRETE_INPUTS = 0x01, 0x02
READ_HOLDING_REGISTERS, READ_INPUT_REGISTERS = 0x03, 0x04
WRITE_SINGLE_COIL, WRITE_SINGLE_REGISTER = 0x05, 0x06

TABLE_FUNCTIONS = {
    "coil": READ_COILS, "discrete_input": READ_DISCRETE_INPUTS,
    "holding_register": READ_HOLDING_REGISTERS, "input_register": READ_INPUT_REGISTERS,
}
EXCEPTION_NAMES = {
    1: "illegal function", 2: "illegal data address", 3: "illegal data value",
    4: "server device failure", 11: "gateway target device failed to respond",
}


class ModbusError(Exception):
    """The server answered with an exception response."""

    def __init__(self, function, code):
        super().__init__("function %d: exception %d (%s)"
                         % (function, code, EXCEPTION_NAMES.get(code, "unknown")))
        self.function = function
        self.code = code


class ModbusProtocolError(OSError):
    """The reply did not match the request; the connection is dropped."""


class ModbusClient:
    def __init__(self, host="127.0.0.1", port=502, unit_id=1, source_port=0,
                 timeout=2.0, bind_host="127.0.0.1"):
        self.host, self.port, self.unit_id = host, port, unit_id
        self.source_port = source_port
        self.timeout = timeout
        self.bind_host = bind_host
        self.sock = None
        self._tid = 0
        self._lock = threading.Lock()

    @property
    def connected(self):
        return self.sock is not None

    def connect(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(self.timeout)
        try:
            if self.source_port:
                sock.bind((self.bind_host, self.source_port))
            sock.connect((self.host, self.port))
        except OSError:
            sock.close()
            raise
        self.sock = sock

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
                raise ModbusProtocolError("connection closed by the server")
            data += chunk
        return data

    def transact(self, pdu):
        """Send one request PDU and return the response PDU."""
        with self._lock:
            if self.sock is None:
                self.connect()
            self._tid = (self._tid + 1) & 0xFFFF
            try:
                self.sock.sendall(struct.pack(">HHHB", self._tid, 0, len(pdu) + 1,
                                              self.unit_id) + pdu)
                tid, proto, length, _ = struct.unpack(">HHHB", self._read_exact(7))
                if tid != self._tid or proto != 0 or not 2 <= length <= 254:
                    raise ModbusProtocolError("unexpected reply header")
                response = self._read_exact(length - 1)
            except OSError:
                self.close()
                raise
        if response[0] == pdu[0] | 0x80:
            raise ModbusError(pdu[0], response[1] if len(response) > 1 else 0)
        if response[0] != pdu[0]:
            self.close()
            raise ModbusProtocolError("reply for function %d, expected %d" % (response[0], pdu[0]))
        return response

    def read_bits(self, function, address, count):
        response = self.transact(bytes([function]) + struct.pack(">HH", address, count))
        if len(response) < 2 or response[1] != (count + 7) // 8 or len(response) != 2 + response[1]:
            self.close()
            raise ModbusProtocolError("bad bit read length")
        return [(response[2 + i // 8] >> (i % 8)) & 1 for i in range(count)]

    def read_registers(self, function, address, count):
        response = self.transact(bytes([function]) + struct.pack(">HH", address, count))
        if len(response) != 2 + 2 * count or response[1] != 2 * count:
            self.close()
            raise ModbusProtocolError("bad register read length")
        return list(struct.unpack(">%dH" % count, response[2:]))

    def read_table(self, table, address, count):
        function = TABLE_FUNCTIONS[table]
        if table in ("coil", "discrete_input"):
            return self.read_bits(function, address, count)
        return self.read_registers(function, address, count)

    def write_coil(self, address, on):
        self.transact(bytes([WRITE_SINGLE_COIL]) + struct.pack(">HH", address, 0xFF00 if on else 0))

    def write_register(self, address, value):
        if not 0 <= value <= 0xFFFF:
            raise ValueError("register value out of range: %r" % value)
        self.transact(bytes([WRITE_SINGLE_REGISTER]) + struct.pack(">HH", address, value))
