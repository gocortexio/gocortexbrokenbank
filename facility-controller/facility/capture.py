# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
One passive AF_PACKET capture feeding the protocol sniffers.

bacserv and the MQTT broker log almost nothing about who talks to them, so the
facility controller watches the wire instead. A single raw socket (it needs the
NET_RAW capability that Docker and Kubernetes grant by default) hands UDP
datagrams and TCP segments for the watched ports to the sniffers. The capture
is passive: it never sends and never alters traffic, so the services see
exactly what they would anywhere else.
"""

import logging
import socket
import struct
import threading

LOG = logging.getLogger("facility.capture")
ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4


def parse_ip(raw):
    """Decode an Ethernet frame carrying IPv4 UDP or TCP. Returns a dict with
    proto ('udp' or 'tcp'), src_ip, src_port, dst_ip, dst_port, payload and,
    for TCP, seq and flags; or None for anything else."""
    if len(raw) < 14 + 20 + 8:
        return None
    ethertype = struct.unpack(">H", raw[12:14])[0]
    offset = 14
    if ethertype == 0x8100 and len(raw) >= 18:  # 802.1Q tag
        ethertype = struct.unpack(">H", raw[16:18])[0]
        offset = 18
    if ethertype != 0x0800:
        return None
    version_ihl = raw[offset]
    ihl = (version_ihl & 0x0F) * 4
    protocol = raw[offset + 9]
    if version_ihl >> 4 != 4 or ihl < 20 or protocol not in (6, 17):
        return None
    if struct.unpack(">H", raw[offset + 6:offset + 8])[0] & 0x3FFF:
        return None  # an IP fragment
    total = struct.unpack(">H", raw[offset + 2:offset + 4])[0]
    end = min(len(raw), offset + total) if total else len(raw)
    result = {"src_ip": socket.inet_ntoa(raw[offset + 12:offset + 16]),
              "dst_ip": socket.inet_ntoa(raw[offset + 16:offset + 20])}
    transport = offset + ihl
    if protocol == 17:
        if end < transport + 8:
            return None
        src_port, dst_port, length = struct.unpack(">HHH", raw[transport:transport + 6])
        result.update(proto="udp", src_port=src_port, dst_port=dst_port,
                      payload=raw[transport + 8:transport + length])
        return result
    if end < transport + 20:
        return None
    src_port, dst_port, seq = struct.unpack(">HHI", raw[transport:transport + 8])
    data_offset = (raw[transport + 12] >> 4) * 4
    if data_offset < 20 or end < transport + data_offset:
        return None
    result.update(proto="tcp", src_port=src_port, dst_port=dst_port, seq=seq,
                  flags=raw[transport + 13],
                  payload=raw[transport + data_offset:end])
    return result


class Capture:
    """Dispatches watched traffic: udp[port](src_ip, src_port, dst_port,
    payload) and tcp[port](src_ip, src_port, dst_port, seq, flags, payload),
    where port is the destination port."""

    def __init__(self, udp=None, tcp=None):
        self.udp = udp or {}
        self.tcp = tcp or {}

    def dispatch(self, packet):
        if packet["proto"] == "udp":
            handler = self.udp.get(packet["dst_port"])
            if handler:
                handler(packet["src_ip"], packet["src_port"], packet["dst_port"],
                        packet["payload"])
        else:
            handler = self.tcp.get(packet["dst_port"])
            if handler:
                handler(packet["src_ip"], packet["src_port"], packet["dst_port"],
                        packet["seq"], packet["flags"], packet["payload"])

    def run(self, stop):
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                 socket.htons(ETH_P_ALL))
        except (AttributeError, PermissionError, OSError) as exc:
            LOG.error("packet capture disabled (needs AF_PACKET and NET_RAW): %s", exc)
            return
        sock.settimeout(1.0)
        LOG.info("capturing udp %s tcp %s", sorted(self.udp), sorted(self.tcp))
        while not stop.is_set():
            try:
                raw, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if addr[2] == PACKET_OUTGOING:
                continue  # loopback shows every packet twice
            packet = parse_ip(raw)
            if packet is None:
                continue
            try:
                self.dispatch(packet)
            except Exception:
                LOG.exception("capture handler failed")
        sock.close()

    def start(self, stop):
        thread = threading.Thread(target=self.run, args=(stop,),
                                  name="capture", daemon=True)
        thread.start()
        return thread
