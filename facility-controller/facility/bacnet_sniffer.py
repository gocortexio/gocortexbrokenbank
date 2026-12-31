# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Logs the BACnet/IP traffic that other hosts send to bacserv.

bacserv logs nothing, so the shared passive capture (capture.py) hands this
sniffer every datagram sent to UDP port 47808. It decodes each one and emits a
protocol_request event with the source address, the BVLC function, the
service and, for ReadProperty and WriteProperty, the object, property and
value. A WritePropertyMultiple is logged once for each property it writes,
each event with that object, property, value and priority, so a write sent
that way is as visible as one sent with WriteProperty. The capture does not
touch bacserv, so the vulnerable service sees exactly what it would anywhere
else.

Only requests are logged (traffic *to* port 47808). The container's own
housekeeping is suppressed: the bridge sends from a fixed source port and is
dropped; the BMS poller sends from another fixed port and is logged with
simulated = true. A broadcast I-Am that bacserv sends in answer to a Who-Is is
not logged either.
"""

import logging

from . import bacnet, capture
from .config import HMI_SOURCE_PORTS

LOG = logging.getLogger("facility.bacnet.sniffer")
LOOPBACK_PREFIX = "127."


def parse_packet(raw):
    """Decode an Ethernet frame into (src_ip, src_port, dst_ip, dst_port,
    payload) for an IPv4 UDP datagram, or None."""
    packet = capture.parse_ip(raw)
    if packet is None or packet["proto"] != "udp":
        return None
    return (packet["src_ip"], packet["src_port"], packet["dst_ip"],
            packet["dst_port"], packet["payload"])


class BacnetSniffer:
    def __init__(self, emitter, bacnet_cfg, write_log=None, local_ips=(),
                 bridge_port=None, bms_port=None, hmi_port=None):
        self.emitter = emitter
        self.port = bacnet_cfg.get("port", 47808)
        self.bridge_port = bridge_port or bacnet_cfg.get("bridge_source_port", 47900)
        self.bms_port = bms_port or bacnet_cfg.get("bms_source_port", 47901)
        # The plant monitoring station reads the BMS every few seconds. That is
        # housekeeping, like the bridge, and is not logged.
        self.hmi_port = hmi_port or bacnet_cfg.get("hmi_source_port", HMI_SOURCE_PORTS["bacnet"])
        self.write_log = write_log
        self.local_ips = set(local_ips)
        self.seen = 0

    def handle(self, src_ip, src_port, dst_port, payload):
        """Process one datagram. Returns the emitted event (the first, for a
        WritePropertyMultiple that writes several properties), or None."""
        if dst_port != self.port:
            return None
        loopback = src_ip.startswith(LOOPBACK_PREFIX)
        if loopback and src_port in (self.bridge_port, self.hmi_port):
            return None
        info = bacnet.parse_frame(payload)
        if info is None:
            return None
        if (src_ip in self.local_ips or loopback) and info.get("service") == "i-am" \
                and src_port == self.port:
            return None  # bacserv answering a Who-Is
        baseline = loopback and src_port == self.bms_port
        writes = info.get("writes")
        if writes is None:
            writes = [{k: info.get(k) for k in ("object", "property", "value", "priority")}]
        who_is = info.get("who_is_range")
        events = []
        for write in writes or [dict.fromkeys(("object", "property", "value", "priority"))]:
            value = write["value"]
            if value is None and who_is:
                value = "%d-%d" % who_is
            self.seen += 1
            events.append(self.emitter.emit(
                "protocol_request", protocol="bacnet",
                operation=info.get("service") or info["bvlc_function"],
                bacnet_service=info.get("service"),
                bacnet_object=write["object"],
                bacnet_property=write["property"],
                bvlc_function=info["bvlc_function"],
                value=value if not isinstance(value, float) else round(value, 3),
                bacnet_priority=write["priority"],  # write priority, 1 (highest) to 16
                source_ip=src_ip, source_port=src_port, destination_port=dst_port,
                outcome="malformed" if info.get("malformed") else "request",
                simulated=baseline,
                actor="bms-poller" if baseline else "external"))
        if (self.write_log is not None and info.get("service") in bacnet.WRITE_SERVICES
                and not baseline):
            # The bridge attributes the change it finds on an object to the
            # last address that wrote it, and releases the slot it wrote at.
            # Recorded after the request is logged, so a sync landing now
            # cannot log the state_change before the write that caused it.
            # The present-value written lets it tell a write that left the
            # value as it was from no write at all.
            for write in writes:
                if write["object"]:
                    value = write["value"]
                    if write["property"] != "present-value" or isinstance(value, bool) \
                            or not isinstance(value, (int, float)):
                        value = None
                    self.write_log.record(write["object"], src_ip,
                                          write["priority"] or 16, value=value)
        return events[0]
