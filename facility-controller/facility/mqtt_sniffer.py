# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Logs MQTT activity against the facility broker.

Mosquitto is configured the way a careless installation is: anonymous clients
allowed, no topic ACLs. It does not say who published what, so this sniffer
reassembles each client's TCP stream from the capture, decodes the MQTT control
packets and emits one protocol_request event per CONNECT, PUBLISH, SUBSCRIBE
(one per topic filter, flagged when it uses a wildcard), UNSUBSCRIBE and
DISCONNECT, with the client's real address and its client id.

Only client-to-broker traffic is logged. The plant's own client is suppressed
(it is identified by its fixed source port); the simulated camera, which has
its own fixed port, is logged with simulated = true.
"""

import logging
import time

from . import mqtt
from .config import HMI_SOURCE_PORTS

LOG = logging.getLogger("facility.mqtt.sniffer")
FIN, SYN, RST = 0x01, 0x02, 0x04
FLOW_IDLE_SECONDS = 600
MAX_FLOWS = 512
MAX_PAYLOAD_CHARS = 200
LOOPBACK_PREFIX = "127."

OPERATIONS = {mqtt.CONNECT: "connect", mqtt.PUBLISH: "publish",
              mqtt.SUBSCRIBE: "subscribe", mqtt.UNSUBSCRIBE: "unsubscribe",
              mqtt.DISCONNECT: "disconnect"}


class _Flow:
    def __init__(self, expected):
        self.parser = mqtt.Parser()
        self.expected = expected
        self.client_id = None
        self.level = 4      # protocol level from CONNECT: 4 is 3.1.1, 5 is MQTT 5
        self.aliases = {}   # MQTT 5 topic aliases this client has set up
        self.last = time.monotonic()


class MqttSniffer:
    def __init__(self, emitter, mqtt_cfg, write_log=None, plant_port=47904,
                 camera_port=47903, hmi_port=None):
        self.emitter = emitter
        self.port = mqtt_cfg.get("port", 1883)
        self.write_log = write_log
        self.plant_port = plant_port
        self.camera_port = camera_port
        # The plant monitoring station's subscription, not logged.
        self.hmi_port = hmi_port or mqtt_cfg.get("hmi_source_port", HMI_SOURCE_PORTS["mqtt"])
        self.flows = {}
        self.seen = 0

    def handle_tcp(self, src_ip, src_port, dst_port, seq, flags, payload):
        """Process one TCP segment sent to the broker. Returns the events."""
        key = (src_ip, src_port)
        loopback = src_ip.startswith(LOOPBACK_PREFIX)
        if loopback and src_port in (self.plant_port, self.hmi_port):
            return []
        if flags & SYN:
            self.flows[key] = _Flow((seq + 1) & 0xFFFFFFFF)
            return []
        closing = flags & (FIN | RST)
        if not payload:
            if closing:
                self.flows.pop(key, None)
            return []
        # A segment can carry the client's last packets and its FIN together
        # (mosquitto_pub's PUBLISH and DISCONNECT often do): decode it first,
        # then forget the flow.
        try:
            return self._segment(key, src_ip, src_port, loopback, seq, payload)
        finally:
            if closing:
                self.flows.pop(key, None)

    def _segment(self, key, src_ip, src_port, loopback, seq, payload):
        flow = self.flows.get(key)
        if flow is None:
            self._evict()
            flow = self.flows[key] = _Flow(seq)  # joined mid-connection
        flow.last = time.monotonic()
        end = (seq + len(payload)) & 0xFFFFFFFF
        delta = (flow.expected - seq) & 0xFFFFFFFF
        if delta == 0:
            pass
        elif delta < 0x80000000:  # starts before what we have: retransmission
            if delta >= len(payload):
                return []
            payload = payload[delta:]
        else:  # a gap: resynchronise on this segment
            flow.parser = mqtt.Parser()
        flow.expected = end
        try:
            packets = flow.parser.feed(payload)
        except mqtt.MqttError:
            return []
        events = []
        for kind, pflags, body in packets:
            try:
                event = self._packet(flow, src_ip, src_port, loopback, kind, pflags, body)
            except mqtt.MqttError:
                continue
            events.extend(event)
        return events

    def _evict(self):
        if len(self.flows) < MAX_FLOWS:
            return
        oldest = sorted(self.flows.items(), key=lambda kv: kv[1].last)[:MAX_FLOWS // 4]
        for key, _ in oldest:
            del self.flows[key]

    def _packet(self, flow, src_ip, src_port, loopback, kind, pflags, body):
        if kind not in OPERATIONS:
            return []
        baseline = loopback and src_port == self.camera_port
        common = {"protocol": "mqtt", "operation": OPERATIONS[kind],
                  "source_ip": src_ip, "source_port": src_port,
                  "destination_port": self.port, "outcome": "request",
                  "simulated": baseline,
                  "actor": "camera" if baseline else "external"}
        events = []
        publisher = None
        if kind == mqtt.CONNECT:
            info = mqtt.decode_connect(body)
            flow.client_id = info["client_id"]
            flow.level = info["level"]
            flow.aliases = {}
            events.append(dict(common, mqtt_client_id=flow.client_id))
        elif kind == mqtt.PUBLISH:
            message = mqtt.decode_publish(pflags, body, flow.level)
            if message["alias"] is not None:
                # MQTT 5: a topic alias set up once, then sent with an empty topic
                if message["topic"]:
                    flow.aliases[message["alias"]] = message["topic"]
                else:
                    message["topic"] = flow.aliases.get(message["alias"], "")
            text = message["payload"].decode("utf-8", "replace")[:MAX_PAYLOAD_CHARS]
            if self.write_log is not None and not baseline:
                publisher = (message["topic"], src_ip, flow.client_id)
            events.append(dict(common, mqtt_client_id=flow.client_id,
                               mqtt_topic=message["topic"], mqtt_qos=message["qos"],
                               mqtt_retain=message["retain"], mqtt_wildcard=False,
                               value=text))
        elif kind in (mqtt.SUBSCRIBE, mqtt.UNSUBSCRIBE):
            for topic, qos in mqtt.decode_filters(body, kind == mqtt.SUBSCRIBE, flow.level):
                events.append(dict(common, mqtt_client_id=flow.client_id,
                                   mqtt_topic=topic, mqtt_qos=qos,
                                   mqtt_wildcard=mqtt.is_wildcard(topic)))
        else:
            events.append(dict(common, mqtt_client_id=flow.client_id))
        emitted = []
        for fields in events:
            self.seen += 1
            emitted.append(self.emitter.emit("protocol_request", **fields))
        # Only now hand the publisher to the bridge: a bridge waiting in
        # PublishLog.take() applies the change at once, and the request must
        # be logged before the state_change it causes.
        if publisher is not None:
            self.write_log.record(*publisher)
        return emitted
