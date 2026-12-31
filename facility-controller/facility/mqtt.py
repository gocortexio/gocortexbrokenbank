# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
A small MQTT 3.1.1 codec and client.

The codec decodes the packets the sniffer logs (CONNECT, PUBLISH, SUBSCRIBE,
UNSUBSCRIBE, DISCONNECT) and encodes the ones the plant's own client sends.
The client does QoS 0 publish and subscribe, which is all the plant needs:
it publishes retained state and listens for command topics. It is not a
general MQTT library.
"""

import logging
import socket
import struct
import threading
import time

LOG = logging.getLogger("facility.mqtt")

CONNECT, CONNACK, PUBLISH, SUBSCRIBE, SUBACK = 1, 2, 3, 8, 9
UNSUBSCRIBE, UNSUBACK, PINGREQ, PINGRESP, DISCONNECT = 10, 11, 12, 13, 14
MAX_REMAINING = 268435455
MAX_BUFFER = 1 << 20


class MqttError(Exception):
    pass


def _remaining(length):
    out = bytearray()
    while True:
        digit, length = length % 128, length // 128
        out.append(digit | (0x80 if length else 0))
        if not length:
            return bytes(out)


def _string(text):
    raw = text.encode("utf-8")
    return struct.pack(">H", len(raw)) + raw


def packet(kind, flags, body):
    return bytes([(kind << 4) | flags]) + _remaining(len(body)) + body


def connect_packet(client_id, keepalive=60, username=None, password=None, will=None):
    """will is (topic, payload, retain): the message the broker publishes for
    this client if its connection drops without a DISCONNECT."""
    flags = 0x02  # clean session
    body = _string("MQTT") + bytes([4])
    payload = _string(client_id)
    if will is not None:
        topic, message, retain = will
        if isinstance(message, str):
            message = message.encode("utf-8")
        flags |= 0x04 | (0x20 if retain else 0)
        payload += _string(topic) + struct.pack(">H", len(message)) + message
    if username is not None:
        flags |= 0x80
        payload += _string(username)
        if password is not None:
            flags |= 0x40
            payload += _string(password)
    return packet(CONNECT, 0, body + bytes([flags]) + struct.pack(">H", keepalive) + payload)


def publish_packet(topic, payload, retain=False):
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    return packet(PUBLISH, 1 if retain else 0, _string(topic) + payload)


def subscribe_packet(packet_id, filters):
    body = struct.pack(">H", packet_id)
    for topic in filters:
        body += _string(topic) + b"\x00"
    return packet(SUBSCRIBE, 2, body)


PINGREQ_PACKET = bytes([PINGREQ << 4, 0])
DISCONNECT_PACKET = bytes([DISCONNECT << 4, 0])


class Parser:
    """Reassembles MQTT control packets from a byte stream."""

    def __init__(self):
        self.buffer = bytearray()

    def feed(self, data):
        """Add bytes; return the complete (kind, flags, body) packets."""
        self.buffer += data
        if len(self.buffer) > MAX_BUFFER:
            self.buffer.clear()
            raise MqttError("buffer overflow")
        packets = []
        while len(self.buffer) >= 2:
            first = self.buffer[0]
            length, multiplier, index = 0, 1, 1
            while True:
                if index >= len(self.buffer):
                    return packets  # remaining length incomplete
                digit = self.buffer[index]
                index += 1
                length += (digit & 0x7F) * multiplier
                if not digit & 0x80:
                    break
                multiplier *= 128
                if multiplier > 128 ** 3:
                    self.buffer.clear()
                    raise MqttError("bad remaining length")
            if length > MAX_REMAINING:
                self.buffer.clear()
                raise MqttError("remaining length too large")
            if len(self.buffer) < index + length:
                return packets
            packets.append((first >> 4, first & 0x0F,
                            bytes(self.buffer[index:index + length])))
            del self.buffer[:index + length]
        return packets


def _read_string(body, pos):
    if pos + 2 > len(body):
        raise MqttError("truncated string length")
    (length,) = struct.unpack(">H", body[pos:pos + 2])
    end = pos + 2 + length
    if end > len(body):
        raise MqttError("truncated string")
    return body[pos + 2:end].decode("utf-8", "replace"), end


# MQTT 5 (protocol level 5) adds a properties block to CONNECT, PUBLISH,
# SUBSCRIBE and UNSUBSCRIBE: a variable byte integer length, then the
# properties. These are the property identifiers and how each is encoded, so
# a property can be skipped, or read when it matters (the topic alias).
_PROPERTY_TYPES = {
    0x01: "byte", 0x02: "int4", 0x03: "string", 0x08: "string", 0x09: "binary",
    0x0B: "varint", 0x11: "int4", 0x12: "string", 0x13: "int2", 0x15: "string",
    0x16: "binary", 0x17: "byte", 0x18: "int4", 0x19: "byte", 0x1A: "string",
    0x1C: "string", 0x1F: "string", 0x21: "int2", 0x22: "int2", 0x23: "int2",
    0x24: "byte", 0x25: "byte", 0x26: "pair", 0x27: "int4", 0x28: "byte",
    0x29: "byte", 0x2A: "byte",
}
TOPIC_ALIAS = 0x23


def _varint(body, pos):
    """A variable byte integer: (value, position after it)."""
    value, multiplier = 0, 1
    for _ in range(4):
        if pos >= len(body):
            raise MqttError("truncated variable byte integer")
        digit = body[pos]
        pos += 1
        value += (digit & 0x7F) * multiplier
        if not digit & 0x80:
            return value, pos
        multiplier *= 128
    raise MqttError("malformed variable byte integer")


def _properties(body, pos):
    """Read an MQTT 5 properties block at pos: ({id: value}, position after
    it). Values are kept for the integer properties only; an identifier this
    codec does not know ends the walk, and the block is still skipped whole."""
    length, pos = _varint(body, pos)
    end = pos + length
    if end > len(body):
        raise MqttError("truncated properties")
    found = {}
    while pos < end:
        pid = body[pos]
        pos += 1
        kind = _PROPERTY_TYPES.get(pid)
        if kind is None:
            break
        if kind == "byte":
            found[pid], pos = body[pos], pos + 1
        elif kind == "int2":
            found[pid], pos = struct.unpack(">H", body[pos:pos + 2])[0], pos + 2
        elif kind == "int4":
            found[pid], pos = struct.unpack(">I", body[pos:pos + 4])[0], pos + 4
        elif kind == "varint":
            found[pid], pos = _varint(body, pos)
        elif kind in ("string", "binary"):
            _, pos = _read_string(body, pos)
        else:  # pair: user property, two strings
            _, pos = _read_string(body, pos)
            _, pos = _read_string(body, pos)
    return found, end


def decode_connect(body):
    name, pos = _read_string(body, 0)
    if pos + 4 > len(body):
        raise MqttError("truncated connect")
    level, flags, keepalive = body[pos], body[pos + 1], struct.unpack(">H", body[pos + 2:pos + 4])[0]
    pos += 4
    if level == 5:
        _, pos = _properties(body, pos)
    client_id, pos = _read_string(body, pos)
    info = {"protocol": name, "level": level, "keepalive": keepalive,
            "client_id": client_id, "username": None}
    if flags & 0x04:  # will: (MQTT 5: properties,) topic, then message
        if level == 5:
            _, pos = _properties(body, pos)
        _, pos = _read_string(body, pos)
        if pos + 2 > len(body):
            return info
        pos += 2 + struct.unpack(">H", body[pos:pos + 2])[0]
    if flags & 0x80 and pos + 2 <= len(body):
        info["username"], pos = _read_string(body, pos)
    return info


def decode_publish(flags, body, level=4):
    """level is the protocol level the client gave in CONNECT: 5 for MQTT 5,
    whose PUBLISH carries properties after the topic (and packet id)."""
    qos = (flags >> 1) & 3
    topic, pos = _read_string(body, 0)
    if qos:
        pos += 2
    alias = None
    if level == 5:
        props, pos = _properties(body, pos)
        alias = props.get(TOPIC_ALIAS)
    return {"topic": topic, "qos": qos, "retain": bool(flags & 1),
            "dup": bool(flags & 8), "payload": body[pos:], "alias": alias}


def decode_filters(body, with_qos, level=4):
    """SUBSCRIBE and UNSUBSCRIBE bodies: a packet id, (MQTT 5: properties,)
    then topic filters. In MQTT 5 the byte after each SUBSCRIBE filter holds
    more subscription options; the QoS is still its low two bits."""
    pos, filters = 2, []
    if level == 5:
        _, pos = _properties(body, pos)
    while pos < len(body):
        topic, pos = _read_string(body, pos)
        qos = None
        if with_qos:
            if pos >= len(body):
                raise MqttError("truncated subscribe")
            qos = body[pos] & 3
            pos += 1
        filters.append((topic, qos))
    return filters


def is_wildcard(topic_filter):
    return "+" in topic_filter or "#" in topic_filter


class MqttClient:
    """QoS 0 client on a fixed source port, with a reader thread."""

    def __init__(self, host, port, client_id, source_port=0, keepalive=30,
                 on_message=None, timeout=5.0, will=None):
        self.host, self.port, self.client_id = host, port, client_id
        self.will = will
        self.source_port = source_port
        self.keepalive = keepalive
        self.on_message = on_message
        self.timeout = timeout
        self.sock = None
        # monotonic time of the last bytes from the broker; the keepalive's
        # PINGRESP keeps it current, so a hung broker shows as silence
        self.last_rx = None
        self.connected = threading.Event()
        self.closed = threading.Event()
        self._send_lock = threading.Lock()
        self._packet_id = 0

    def connect(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(self.timeout)
        try:
            if self.source_port:  # a fixed port, so the sniffer can recognise us
                sock.bind(("0.0.0.0", self.source_port))
            sock.connect((self.host, self.port))
            sock.sendall(connect_packet(self.client_id, self.keepalive, will=self.will))
            parser = Parser()
            while True:
                data = sock.recv(1024)
                if not data:
                    raise MqttError("connection closed during connect")
                packets = parser.feed(data)
                if packets:
                    kind, _, body = packets[0]
                    if kind != CONNACK or len(body) < 2 or body[1] != 0:
                        raise MqttError("connect refused")
                    leftover = packets[1:]
                    break
        except Exception:
            if self.source_port:
                # reset, so a fixed source port is not left in TIME_WAIT
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                except OSError:
                    pass
            sock.close()
            raise
        self.sock = sock
        self.last_rx = time.monotonic()
        self.closed.clear()
        self.connected.set()
        threading.Thread(target=self._read, args=(parser, leftover),
                         name="mqtt-" + self.client_id, daemon=True).start()
        threading.Thread(target=self._ping, name="mqtt-ping", daemon=True).start()

    def _send(self, data):
        with self._send_lock:
            self.sock.sendall(data)

    def publish(self, topic, payload, retain=False):
        self._send(publish_packet(topic, payload, retain))

    def subscribe(self, filters):
        self._packet_id = (self._packet_id % 65535) + 1
        self._send(subscribe_packet(self._packet_id, filters))

    def _dispatch(self, kind, flags, body):
        if kind == PUBLISH and self.on_message:
            message = decode_publish(flags, body)
            try:
                self.on_message(message["topic"], message["payload"])
            except Exception:  # a bad message must not drop the connection
                LOG.exception("handler failed for %s", message["topic"])

    def _read(self, parser, leftover):
        try:
            for kind, flags, body in leftover:
                self._dispatch(kind, flags, body)
            self.sock.settimeout(None)
            while not self.closed.is_set():
                data = self.sock.recv(4096)
                if not data:
                    break
                self.last_rx = time.monotonic()
                for kind, flags, body in parser.feed(data):
                    self._dispatch(kind, flags, body)
        except (OSError, MqttError):
            pass
        finally:
            self.connected.clear()
            self.closed.set()

    def _ping(self):
        while not self.closed.wait(self.keepalive / 2.0):
            try:
                self._send(PINGREQ_PACKET)
            except OSError:
                return

    def close(self, abort=False):
        """Disconnect. abort resets the connection instead, for a broker that
        has stopped answering: it frees a fixed source port at once, where a
        normal close would hold it until the broker side closes too."""
        self.closed.set()
        sock = self.sock
        if sock is not None:
            try:
                if abort:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    # close() alone does not release a socket the reader
                    # thread is blocked on; shutdown() wakes it first.
                    sock.shutdown(socket.SHUT_RDWR)
                else:
                    self._send(DISCONNECT_PACKET)
            except OSError:
                pass  # the broker has gone already: there is no one to tell
            finally:
                # always, or a broker that dropped first leaves the socket open
                try:
                    sock.close()
                except OSError:
                    pass
        self.connected.clear()
