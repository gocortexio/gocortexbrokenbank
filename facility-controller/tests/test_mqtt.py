# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
import json
import os
import random
import socket
import struct
import threading
import time
import unittest
from unittest import mock

from facility import config as fconfig
from facility import mqtt
from facility.bacnet_bridge import WriteLog
from facility.mqtt_bridge import MqttBridge, PublishLog, format_value, parse_value, sensor_deadbands
from facility.mqtt_sniffer import FIN, SYN, MqttSniffer
from facility.plant import Plant

REPO_CONFIG = os.path.join(os.path.dirname(__file__), "..", "..", "config", "facility.yaml")


def h(text):
    return bytes.fromhex(text.replace(" ", ""))


class CodecTests(unittest.TestCase):
    def test_spec_vectors(self):
        self.assertEqual(mqtt.connect_packet("a", 60), h("10 0D 00 04 4D 51 54 54 04 02 00 3C 00 01 61"))
        self.assertEqual(mqtt.publish_packet("a/b", "hi"), h("30 07 00 03 61 2F 62 68 69"))
        self.assertEqual(mqtt.publish_packet("a/b", "hi", retain=True)[0], 0x31)
        self.assertEqual(mqtt.subscribe_packet(1, ["a/#"]), h("82 08 00 01 00 03 61 2F 23 00"))

    def test_remaining_length_multibyte(self):
        payload = b"x" * 300
        pkt = mqtt.publish_packet("t", payload)
        self.assertEqual(pkt[1:3], h("AF 02"))  # 303 = 0xAF 0x02
        (kind, flags, body), = mqtt.Parser().feed(pkt)
        self.assertEqual(mqtt.decode_publish(flags, body)["payload"], payload)

    def test_parser_reassembles_split_and_coalesced(self):
        stream = mqtt.publish_packet("a", "1") + mqtt.publish_packet("b", "22") + mqtt.PINGREQ_PACKET
        parser, got = mqtt.Parser(), []
        for i in range(len(stream)):
            got += parser.feed(stream[i:i + 1])
        self.assertEqual([k for k, _, _ in got], [mqtt.PUBLISH, mqtt.PUBLISH, mqtt.PINGREQ])
        self.assertEqual(len(mqtt.Parser().feed(stream)), 3)

    def test_decoders(self):
        info = mqtt.decode_connect(mqtt.connect_packet("cam-1", 30, "bms-svc", "pw")[2:])
        self.assertEqual((info["client_id"], info["keepalive"], info["username"], info["level"]),
                         ("cam-1", 30, "bms-svc", 4))
        _, flags, body = mqtt.Parser().feed(mqtt.subscribe_packet(7, ["a/+", "b/#", "c"]))[0]
        self.assertEqual(mqtt.decode_filters(body, True), [("a/+", 0), ("b/#", 0), ("c", 0)])
        self.assertTrue(mqtt.is_wildcard("a/+") and mqtt.is_wildcard("#") and not mqtt.is_wildcard("a/b"))
        pub = mqtt.decode_publish(0x03, h("00 01 74 00 09 61"))  # qos 1: has a packet id
        self.assertEqual((pub["topic"], pub["qos"], pub["payload"]), ("t", 1, b"a"))

    def test_garbage_never_raises_anything_but_mqtterror(self):
        rng = random.Random(5)
        good = mqtt.connect_packet("client", 30, "u", "p") + mqtt.publish_packet("t/x", "payload")
        for _ in range(3000):
            blob = bytearray(good)
            for _ in range(rng.randint(1, 4)):
                blob[rng.randrange(len(blob))] = rng.randrange(256)
            try:
                for kind, flags, body in mqtt.Parser().feed(bytes(blob)):
                    for fn in (mqtt.decode_connect, lambda b: mqtt.decode_publish(flags, b),
                               lambda b: mqtt.decode_filters(b, True)):
                        try:
                            fn(body)
                        except mqtt.MqttError:
                            pass
            except mqtt.MqttError:
                pass


class Cap:
    def __init__(self):
        self.events = []

    def emit(self, event_type, **fields):
        event = dict(fields, event_type=event_type)
        self.events.append(event)
        return event


class SnifferTests(unittest.TestCase):
    def setUp(self):
        self.cap = Cap()
        self.log = PublishLog()
        self.sniffer = MqttSniffer(self.cap, {"port": 1883}, self.log, plant_port=47904, camera_port=47903)
        self.seq = {}

    def send(self, ip, port, data, flags=0x18):
        seq = self.seq.get((ip, port), 1000)
        self.seq[(ip, port)] = seq + len(data)
        return self.sniffer.handle_tcp(ip, port, 1883, seq, flags, data)

    def syn(self, ip, port):
        self.seq[(ip, port)] = 1001
        return self.sniffer.handle_tcp(ip, port, 1883, 1000, SYN, b"")

    def test_connect_subscribe_publish_attributed_to_the_client(self):
        self.syn("10.8.8.8", 50000)
        self.send("10.8.8.8", 50000, mqtt.connect_packet("evil-1", 60))
        self.send("10.8.8.8", 50000, mqtt.subscribe_packet(1, ["mars/#", "mars/oly01/atm001/security/siren/set"]))
        self.send("10.8.8.8", 50000, mqtt.publish_packet("mars/oly01/atm001/security/siren/set", "ON"))
        ops = [(e["operation"], e.get("mqtt_topic"), e.get("mqtt_wildcard"), e.get("value")) for e in self.cap.events]
        self.assertEqual(ops[0], ("connect", None, None, None))
        self.assertEqual(ops[1][:3], ("subscribe", "mars/#", True))
        self.assertEqual(ops[2][:3], ("subscribe", "mars/oly01/atm001/security/siren/set", False))
        self.assertEqual(ops[3], ("publish", "mars/oly01/atm001/security/siren/set", False, "ON"))
        self.assertTrue(all(e["mqtt_client_id"] == "evil-1" for e in self.cap.events))
        self.assertTrue(all(e["source_ip"] == "10.8.8.8" and e["simulated"] is False for e in self.cap.events))
        self.assertEqual(self.log.take("mars/oly01/atm001/security/siren/set", wait=0), ("10.8.8.8", "evil-1"))

    def test_publish_is_logged_before_the_bridge_can_take_it(self):
        # The bridge applies a publish as soon as the publisher is recorded,
        # so the request has to be emitted first.
        order = []

        class Log:
            def record(self, topic, source_ip, client_id):
                order.append(("record", topic))

        class Emitter:
            def emit(self, event_type, **fields):
                order.append(("emit", fields["operation"]))
                return fields

        sniffer = MqttSniffer(Emitter(), {"port": 1883}, Log(), plant_port=47904, camera_port=47903)
        sniffer.handle_tcp("10.8.8.8", 50010, 1883, 1000, SYN, b"")
        sniffer.handle_tcp("10.8.8.8", 50010, 1883, 1001, 0x18,
                           mqtt.publish_packet("mars/oly01/atm001/security/siren/set", "ON"))
        self.assertEqual(order, [("emit", "publish"),
                                 ("record", "mars/oly01/atm001/security/siren/set")])

    def test_packet_split_across_segments(self):
        self.syn("10.8.8.9", 50001)
        pkt = mqtt.connect_packet("split-client", 30)
        self.assertEqual(self.send("10.8.8.9", 50001, pkt[:5]), [])
        events = self.send("10.8.8.9", 50001, pkt[5:])
        self.assertEqual(events[0]["mqtt_client_id"], "split-client")

    def test_retransmitted_segment_is_not_logged_twice(self):
        self.syn("10.8.8.9", 50002)
        pkt = mqtt.publish_packet("t", "x")
        self.send("10.8.8.9", 50002, mqtt.connect_packet("c", 30))
        seq = self.seq[("10.8.8.9", 50002)]
        self.sniffer.handle_tcp("10.8.8.9", 50002, 1883, seq, 0x18, pkt)
        again = self.sniffer.handle_tcp("10.8.8.9", 50002, 1883, seq, 0x18, pkt)
        self.assertEqual(again, [])
        self.assertEqual(len([e for e in self.cap.events if e["operation"] == "publish"]), 1)

    def test_joining_mid_connection_still_decodes_publishes(self):
        events = self.send("10.8.8.7", 50003, mqtt.publish_packet("t/a", "v"))
        self.assertEqual((events[0]["operation"], events[0]["mqtt_client_id"]), ("publish", None))

    def test_plant_client_suppressed_camera_simulated(self):
        self.assertEqual(self.send("127.0.0.1", 47904, mqtt.publish_packet("t", "x")), [])
        event = self.send("127.0.0.1", 47903, mqtt.publish_packet("mars/x", "online", retain=True))[0]
        self.assertEqual((event["simulated"], event["actor"], event["mqtt_retain"]), (True, "camera", True))
        other = self.send("127.0.0.1", 40404, mqtt.publish_packet("mars/x", "y"))[0]
        self.assertEqual((other["simulated"], other["actor"]), (False, "external"))

    def test_fin_clears_the_flow_and_garbage_is_ignored(self):
        self.syn("10.8.8.6", 50004)
        self.send("10.8.8.6", 50004, mqtt.connect_packet("c", 30))
        self.sniffer.handle_tcp("10.8.8.6", 50004, 1883, 2000, FIN, b"")
        self.assertNotIn(("10.8.8.6", 50004), self.sniffer.flows)
        self.assertEqual(self.send("10.8.8.5", 50005, b"\xff\xff\xff\xff\xff\x00\x00"), [])

    def test_mqtt5_client_is_decoded(self):
        # what mosquitto_pub -V mqttv5 and MQTT Explorer send: properties after
        # the CONNECT keepalive, the PUBLISH topic and the SUBSCRIBE packet id
        self.syn("10.8.8.3", 50007)
        props = h("06 21 00 14 22 00 0A")        # receive maximum 20, topic alias maximum 10
        body = mqtt._string("MQTT") + bytes([5, 0x02, 0, 60]) + props + mqtt._string("explorer-5")
        self.send("10.8.8.3", 50007, mqtt.packet(mqtt.CONNECT, 0, body))
        sub = h("00 07") + h("02 0B 01") + mqtt._string("mars/#") + bytes([0x01])
        self.send("10.8.8.3", 50007, mqtt.packet(mqtt.SUBSCRIBE, 2, sub))
        user = h("26") + mqtt._string("src") + mqtt._string("lab")
        alias = h("23 00 01")
        pub = mqtt._string("mars/oly01/atm001/security/siren/set") + bytes([len(user) + len(alias)]) + user + alias + b"ON"
        self.send("10.8.8.3", 50007, mqtt.packet(mqtt.PUBLISH, 0, pub))
        again = mqtt._string("") + bytes([len(alias)]) + alias + b"OFF"    # the alias alone
        self.send("10.8.8.3", 50007, mqtt.packet(mqtt.PUBLISH, 0, again))
        ops = [(e["operation"], e["mqtt_client_id"], e.get("mqtt_topic"), e.get("value")) for e in self.cap.events]
        self.assertEqual(ops, [
            ("connect", "explorer-5", None, None),
            ("subscribe", "explorer-5", "mars/#", None),
            ("publish", "explorer-5", "mars/oly01/atm001/security/siren/set", "ON"),
            ("publish", "explorer-5", "mars/oly01/atm001/security/siren/set", "OFF"),
        ])

    def test_packets_in_the_fin_segment_are_logged(self):
        self.syn("10.8.8.2", 50008)
        self.send("10.8.8.2", 50008, mqtt.connect_packet("pub", 30))
        last = mqtt.publish_packet("mars/oly01/atm001/security/siren/set", "ON") + mqtt.DISCONNECT_PACKET
        events = self.send("10.8.8.2", 50008, last, flags=0x19)    # FIN, PSH, ACK
        self.assertEqual([e["operation"] for e in events], ["publish", "disconnect"])
        self.assertNotIn(("10.8.8.2", 50008), self.sniffer.flows)

    def test_disconnect_is_logged(self):
        self.syn("10.8.8.4", 50006)
        self.send("10.8.8.4", 50006, mqtt.connect_packet("bye", 30))
        events = self.send("10.8.8.4", 50006, mqtt.DISCONNECT_PACKET)
        self.assertEqual((events[0]["operation"], events[0]["mqtt_client_id"]), ("disconnect", "bye"))


class FakeBroker:
    def __init__(self):
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(5)
        self.port = self.server.getsockname()[1]
        self.published = {}
        self.subscribed = []
        self.conns = []
        self.connects = 0
        # connections to reset when their SUBSCRIBE arrives, after the CONNACK
        self.resets_after_connack = 0
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            self.conns.append(conn)
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        parser = mqtt.Parser()
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    return
                for kind, flags, body in parser.feed(data):
                    if kind == mqtt.CONNECT:
                        self.connects += 1
                        conn.sendall(h("20 02 00 00"))
                    elif kind == mqtt.PUBLISH:
                        msg = mqtt.decode_publish(flags, body)
                        self.published[msg["topic"]] = (msg["payload"].decode(), msg["retain"])
                    elif kind == mqtt.SUBSCRIBE:
                        if self.resets_after_connack > 0:
                            self.resets_after_connack -= 1
                            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                            conn.close()
                            return
                        self.subscribed += [t for t, _ in mqtt.decode_filters(body, True)]
                        conn.sendall(h("90 03") + body[:2] + b"\x00")
        except OSError:
            pass

    def inject(self, topic, payload):
        for conn in self.conns:
            try:
                conn.sendall(mqtt.publish_packet(topic, payload))
            except OSError:
                pass

    def close(self):
        self.server.close()
        for conn in self.conns:
            conn.close()


def wait_for(fn, seconds=5):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if fn():
            return True
        time.sleep(0.05)
    return False


class BridgeTests(unittest.TestCase):
    def setUp(self):
        cfg = fconfig.load(REPO_CONFIG)
        self.cfg = cfg
        self.plant = Plant(cfg["points"], cfg["timing"], cfg["physics"], rng=random.Random(3))
        self.broker = FakeBroker()
        self.log = PublishLog()
        timing = dict(cfg["timing"], mqtt_publish_seconds=1)
        self.bridge = MqttBridge(self.plant, cfg["points"], cfg["protocols"]["mqtt"], timing, self.log,
                                 port=self.broker.port, source_port=0)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.bridge.run, args=(self.stop,), daemon=True)
        self.thread.start()
        self.root = cfg["protocols"]["mqtt"]["root"]
        # the bridge's first pass is complete: every state topic is on the bus
        self.assertTrue(wait_for(lambda: set(self.bridge.state_topic.values()) <= set(self.broker.published)))

    def tearDown(self):
        self.stop.set()
        self.broker.close()
        self.thread.join(5)
        sock = self.bridge.client.sock          # closed, not left to the garbage collector
        self.assertTrue(sock is None or sock.fileno() == -1)

    def test_state_and_leaked_config_are_published_retained(self):
        pub = self.broker.published
        self.assertEqual(pub[self.root + "/security/alarm_armed"], ("ON", True))
        self.assertEqual(pub[self.root + "/env/temperature_setpoint"], ("22.00", True))
        self.assertEqual(pub[self.root + "/access/enclosure_door_closed"], ("ON", True))
        creds = json.loads(pub["mars/oly01/config/bms"][0])
        self.assertEqual(creds["bms_user"], "bms-svc")
        self.assertTrue(pub["mars/oly01/config/bms"][1])

    def test_every_writable_point_has_a_set_subscription(self):
        self.assertTrue(wait_for(lambda: self.root + "/security/alarm_armed/set" in self.broker.subscribed))
        # SIS-01's settings and commands are writable over S7 only: no topic
        writable = [p for p in self.cfg["points"] if p["kind"] in ("command", "setpoint") and p.get("mqtt")]
        self.assertFalse([p["name"] for p in self.cfg["points"]
                          if p.get("s7") and p["kind"] in ("command", "setpoint") and p.get("mqtt")])
        # every /set topic, plus ATM-001's status and the dispenser's command topic
        self.assertEqual(len(self.broker.subscribed), len(writable) + 2)
        self.assertIn(self.root + "/cdm/cmd", self.broker.subscribed)
        self.assertIn(self.root + "/atm/status", self.broker.subscribed)
        read_only = {self.root + "/" + p["mqtt"]["topic"] + "/set" for p in self.cfg["points"]
                     if p.get("mqtt") and p["kind"] not in ("command", "setpoint")}
        self.assertIn(self.root + "/access/enclosure_door_closed/set", read_only)
        self.assertFalse(read_only & set(self.broker.subscribed))

    def test_publishes_the_bridge_never_takes_are_not_kept(self):
        consumed = self.log.consumed
        self.assertIn(self.root + "/security/maintenance_mode/set", consumed)
        self.assertIn(self.root + "/atm/status", consumed)
        self.assertNotIn(self.root + "/security/alarm_armed", consumed)   # a state topic
        for i in range(50):
            self.log.record(self.root + "/fuzz/%d" % i, "198.51.100.9", "fuzzer")
            self.log.record(self.root + "/security/alarm_armed", "198.51.100.9", "fuzzer")
        self.assertFalse(set(self.log._topics) - consumed)
        self.log.record(self.root + "/atm/status", "198.51.100.9", "atm")
        self.assertEqual(self.log.take(self.root + "/atm/status", 0), ("198.51.100.9", "atm"))

    def test_command_changes_the_plant_and_is_attributed(self):
        changes = []
        self.plant.add_listener(changes.append)
        self.assertTrue(wait_for(lambda: self.broker.subscribed))
        topic = self.root + "/security/maintenance_mode/set"
        self.log.record(topic, "10.4.4.4", "attacker-1")
        self.broker.inject(topic, "ON")
        self.assertTrue(wait_for(lambda: self.plant.get("maintenance_mode") == 1))
        self.assertEqual((changes[0].protocol, changes[0].source_ip, changes[0].simulated),
                         ("mqtt", "10.4.4.4", False))
        self.broker.inject(self.root + "/env/temperature_setpoint/set", "27.5")
        self.assertTrue(wait_for(lambda: self.plant.get("temp_setpoint") == 27.5))

    def test_bad_payloads_and_read_only_topics_are_ignored(self):
        self.assertTrue(wait_for(lambda: self.broker.subscribed))
        self.broker.inject(self.root + "/security/alarm_armed/set", "maybe")
        self.broker.inject(self.root + "/access/enclosure_door_closed/set", "OFF")
        time.sleep(0.4)
        self.assertEqual(self.plant.get("alarm_armed"), 1)
        self.assertEqual(self.plant.get("door_closed"), 1)

    def test_a_change_over_another_protocol_is_published_immediately(self):
        self.plant.write("alarm_armed", 0, protocol="modbus")
        self.assertTrue(wait_for(lambda: self.broker.published.get(self.root + "/security/alarm_armed", ("",))[0] == "OFF", 3))

    def test_the_power_controls_work_over_mqtt(self):
        self.assertTrue(wait_for(lambda: self.root + "/power/mains_breaker/set" in self.broker.subscribed))
        for topic in ("power/mains_breaker", "power/ups_test", "power/ups_output_enable",
                      "power/ups_test_seconds", "power/ups_low_cutoff"):
            self.assertIn(self.root + "/" + topic + "/set", self.broker.subscribed)
        for topic in ("power/ups_runtime", "atm/thermal_shutdown"):
            self.assertNotIn(self.root + "/" + topic + "/set", self.broker.subscribed)
        # the bridge's first pass publishes every state topic (53 with SIS-01)
        # after it subscribes, so wait for the ones checked here
        for topic in ("power/ups_runtime", "atm/thermal_shutdown"):
            self.assertTrue(wait_for(lambda: self.root + "/" + topic in self.broker.published))
        self.assertEqual(self.broker.published[self.root + "/power/ups_runtime"], ("50", True))
        self.assertEqual(self.broker.published[self.root + "/atm/thermal_shutdown"], ("OFF", True))
        changes = []
        self.plant.add_listener(changes.append)
        topic = self.root + "/power/mains_breaker/set"
        self.log.record(topic, "198.51.100.30", "mallory")
        self.broker.inject(topic, "OPEN")                    # a state name: CB-101 OPEN is 0
        self.assertTrue(wait_for(lambda: self.plant.get("mains_ok") == 0))
        self.assertTrue(wait_for(lambda: self.broker.published[self.root + "/power/mains_breaker"][0] == "OFF", 3))
        self.assertTrue(wait_for(lambda: self.broker.published[self.root + "/power/mains_ok"][0] == "OFF", 3))
        self.assertEqual([(c.point, c.actor, c.source_ip) for c in changes[:2]],
                         [("mains_breaker", "external", "198.51.100.30"), ("mains_ok", "external", "198.51.100.30")])
        self.broker.inject(topic, "CLOSED")
        self.assertTrue(wait_for(lambda: self.plant.get("mains_ok") == 1))
        self.broker.inject(self.root + "/power/ups_low_cutoff/set", "60")
        self.assertTrue(wait_for(lambda: self.plant.get("ups_low_cutoff") == 60))
        self.broker.inject(self.root + "/power/ups_test/set", "ON")
        self.assertTrue(wait_for(lambda: self.plant.get("ups_on_battery") == 1))
        self.broker.inject(self.root + "/power/ups_output_enable/set", "OFF")
        self.assertTrue(wait_for(lambda: self.plant.get("load_powered") == 0))
        self.assertEqual(self.plant.get("ups_test"), 0)      # switching the output off ended the test
        self.assertTrue(wait_for(lambda: self.broker.published[self.root + "/power/load_powered"][0] == "OFF", 3))

    def test_reconnects_after_the_broker_drops_the_connection(self):
        before = self.broker.connects
        for conn in list(self.broker.conns):
            conn.close()
        self.assertTrue(wait_for(lambda: self.broker.connects > before, 8))


class BrokerDropTests(unittest.TestCase):
    """The broker drops the bridge between its CONNACK and the bridge's
    subscribe or first publish: the connection is closed at once, not left
    for the garbage collector, and the bridge connects again."""

    def setUp(self):
        cfg = fconfig.load(REPO_CONFIG)
        self.cfg = cfg
        self.plant = Plant(cfg["points"], cfg["timing"], cfg["physics"], rng=random.Random(3))
        self.broker = FakeBroker()
        self.addCleanup(self.broker.close)
        self.root = cfg["protocols"]["mqtt"]["root"]

    def bridge(self):
        return MqttBridge(self.plant, self.cfg["points"], self.cfg["protocols"]["mqtt"],
                          dict(self.cfg["timing"], mqtt_publish_seconds=1), PublishLog(),
                          port=self.broker.port, source_port=0)

    def test_a_failed_subscribe_or_publish_closes_the_connection(self):
        reset = ConnectionResetError(104, "Connection reset by peer")
        for method in ("subscribe", "publish"):
            with self.subTest(method):
                bridge = self.bridge()
                with mock.patch.object(mqtt.MqttClient, method, side_effect=reset):
                    with self.assertRaises(ConnectionResetError):
                        bridge.connect()
                self.assertEqual(bridge.client.sock.fileno(), -1)
                self.assertFalse(bridge.client.connected.is_set())
                self.assertTrue(bridge.client.closed.is_set())

    def test_the_bridge_reconnects_after_a_reset_that_follows_the_connack(self):
        clients = []

        class Recorded(mqtt.MqttClient):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                clients.append(self)

        self.broker.resets_after_connack = 1
        bridge = self.bridge()
        stop = threading.Event()
        thread = threading.Thread(target=bridge.run, args=(stop,), daemon=True)
        with mock.patch.object(mqtt, "MqttClient", Recorded):
            thread.start()
            try:
                topic = self.root + "/security/alarm_armed"
                self.assertTrue(wait_for(lambda: topic in self.broker.published, 8))
                self.assertEqual(self.broker.connects, 2)
                self.assertGreaterEqual(len(clients), 2)
                self.assertEqual(clients[0].sock.fileno(), -1)      # the dropped one, closed
                self.assertTrue(clients[-1].connected.is_set())
            finally:
                stop.set()
                thread.join(5)
        self.assertEqual(clients[-1].sock.fileno(), -1)


class SisBridgeTests(unittest.TestCase):
    """With SIS-01: its read-only state topics, UPS-101's charge mode with a
    /set, and no /set for anything SIS-01 owns."""

    def setUp(self):
        cfg = fconfig.load(REPO_CONFIG)
        self.cfg = cfg
        self.plant = Plant(cfg["points"], cfg["timing"], cfg["physics"], rng=random.Random(3), sis=cfg["sis"])
        self.broker = FakeBroker()
        self.log = PublishLog()
        self.bridge = MqttBridge(self.plant, cfg["points"], cfg["protocols"]["mqtt"],
                                 dict(cfg["timing"], mqtt_publish_seconds=1), self.log,
                                 port=self.broker.port, source_port=0)
        self.stop = threading.Event()
        thread = threading.Thread(target=self.bridge.run, args=(self.stop,), daemon=True)
        thread.start()
        self.root = cfg["protocols"]["mqtt"]["root"]
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.broker.close)
        self.addCleanup(self.stop.set)
        # the bridge's first pass is complete before a test reads the bus
        self.assertTrue(wait_for(lambda: self.state_topics() <= set(self.broker.published)))

    def state_topics(self):
        return {self.root + "/" + p["mqtt"]["topic"] for p in self.cfg["points"] if p.get("mqtt")}

    def test_66_state_topics_and_no_set_for_sis_01(self):
        topics = self.state_topics()
        # 59, UPS-101.IB, .CHST and .SOH (beta.2), and the honest station's
        # AS-100.XT, UPS-101.TRSN, CB-101.FTC and CB-101.TRP
        self.assertEqual(len(topics), 66)
        self.assertTrue(wait_for(lambda: topics <= set(self.broker.published)))
        self.assertTrue(all(self.broker.published[t][1] for t in topics))      # retained
        for topic in ("sis/healthy", "sis/key", "sis/mode", "sis/cpu_switch", "sis/force", "sis/bypass",
                      "sis/sif1/demand", "sis/sif1/tripped", "sis/sif2/fire", "sis/sif2/tripped",
                      "fire/suppression"):
            self.assertIn(self.root + "/" + topic, topics)
            self.assertNotIn(self.root + "/" + topic + "/set", self.broker.subscribed)
        self.assertEqual(self.broker.published[self.root + "/sis/healthy"][0], "ON")
        self.assertEqual(self.broker.published[self.root + "/sis/key"][0], "2")             # REMOTE
        self.assertEqual(self.broker.published[self.root + "/power/battery_isolator"][0], "ON")
        # the honest station's points at rest: no delay running, no refusal, CB-101 normal
        for topic, payload in (("security/exit_time_left", "0"), ("power/ups_test_refusal", "0"),
                               ("power/mains_breaker_failed", "OFF"), ("power/mains_breaker_tripped", "OFF")):
            self.assertEqual(self.broker.published[self.root + "/" + topic][0], payload, topic)
        self.assertFalse([t for t in self.broker.subscribed if t.startswith(self.root + "/sis/")
                          or t.startswith(self.root + "/fire/")])
        # a /set published by someone for a SIS-01 topic changes nothing
        self.broker.inject(self.root + "/sis/key/set", "0")
        self.broker.inject(self.root + "/sis/mode/set", "0")
        time.sleep(0.3)
        self.assertEqual((self.plant.get("sis_key"), self.plant.get("sis_mode")), (2, 2))

    def test_the_charge_mode_over_mqtt(self):
        topic = self.root + "/power/ups_charge_mode/set"
        self.assertTrue(wait_for(lambda: topic in self.broker.subscribed))
        self.log.record(topic, "198.51.100.31", "mallory")
        self.broker.inject(topic, "BOOST")                    # a state name: BOOST is 1
        self.assertTrue(wait_for(lambda: self.plant.get("ups_charge_mode") == 1))
        self.assertTrue(wait_for(lambda: self.broker.published[self.root + "/power/ups_charge_mode"][0] == "ON", 3))
        self.broker.inject(topic, "FLOAT")
        self.assertTrue(wait_for(lambda: self.plant.get("ups_charge_mode") == 0))

    def test_a_trip_is_on_the_bus_at_once(self):
        self.assertTrue(wait_for(lambda: self.root + "/sis/sif2/tripped" in self.broker.published))
        self.plant.sis_inject("sis_at401", 13.0)
        for _ in range(4):                          # SIF-2.DLY 3, an on-delay: the fourth scan
            self.plant.tick(1.0)
        self.assertTrue(wait_for(lambda: self.broker.published[self.root + "/sis/sif2/tripped"][0] == "ON", 3))
        self.assertTrue(wait_for(lambda: self.broker.published[self.root + "/sis/sif2/fire"][0] == "ON", 3))
        self.assertTrue(wait_for(lambda: self.broker.published[self.root + "/fire/suppression"][0] == "1", 3))
        self.assertTrue(wait_for(lambda: self.broker.published[self.root + "/power/mains_breaker"][0] == "OFF", 3))

    def published(self, topic):
        return self.broker.published.get(self.root + "/" + topic, (None, None))

    def test_the_flow_through_topics_at_rest(self):
        """The six new state topics, retained, at their rest values, and none
        of them takes a /set."""
        rest = {"atm/pc_state": "2", "power/ups_epo": "OFF", "power/ups_test_result": "0",
                "fire/predischarge": "OFF", "fire/released": "OFF", "sis/sif2/alert": "OFF"}
        for topic, payload in rest.items():
            self.assertTrue(wait_for(lambda: self.published(topic)[0] == payload), topic)
            self.assertTrue(self.published(topic)[1], topic)                     # retained
            self.assertNotIn(self.root + "/" + topic + "/set", self.broker.subscribed)

    def test_the_charger_and_health_topics(self):
        """UPS-101's charge stage, battery current (two decimals) and state
        of health, retained at their rest values, with no /set; the stage
        and the current follow the outage on the bus."""
        rest = {"power/ups_charge_stage": "3", "power/ups_battery_current": "0.02",
                "power/ups_battery_health": "100.00"}
        for topic, payload in rest.items():
            self.assertTrue(wait_for(lambda: self.published(topic)[0] == payload), topic)
            self.assertTrue(self.published(topic)[1], topic)                     # retained
            self.assertNotIn(self.root + "/" + topic + "/set", self.broker.subscribed)
        self.plant.set_grid(0)
        self.assertTrue(wait_for(lambda: self.published("power/ups_charge_stage")[0] == "5", 3))   # DISCHARGING
        self.assertTrue(wait_for(lambda: (self.published("power/ups_battery_current")[0] or "").startswith("-"),
                                 12))                                    # negative, on the periodic pass
        self.plant.set_grid(1)

    def test_a_false_fire_on_the_bus(self):
        """On BUS-01: the smoke alert, the EPO, the load and the
        PC dropping, the pre-discharge relay; all from SIS-01's trip."""
        self.plant.sis_write({"at401_force_value": 20.0, "at401_force": 1}, source_ip="192.0.2.66")
        for _ in range(4):
            self.plant.tick(1.0)
        for topic, payload in (("sis/sif2/alert", "ON"), ("sis/sif2/fire", "ON"), ("sis/sif2/tripped", "ON"),
                               ("power/ups_epo", "ON"), ("power/load_powered", "OFF"), ("atm/pc_state", "0"),
                               ("fire/predischarge", "ON"), ("fire/released", "OFF")):
            self.assertTrue(wait_for(lambda: self.published(topic)[0] == payload, 3), topic)

    def test_a_spoofed_pc_state_is_published_over_by_the_plant(self):
        """A retained atm/pc_state left by anyone stands only until the
        plant's next periodic pass; the plant subscribes to no such topic."""
        self.assertNotIn(self.root + "/atm/pc_state", self.broker.subscribed)
        self.broker.published[self.root + "/atm/pc_state"] = ("0", True)
        self.assertTrue(wait_for(lambda: self.published("atm/pc_state")[0] == "2", 3))
        self.assertEqual(self.plant.get("atm_pc_state"), 2)

    def test_a_report_from_a_pc_without_power_is_not_believed(self):
        self.assertTrue(wait_for(lambda: self.root + "/atm/status" in self.broker.subscribed))
        self.plant.write("ups_output_enable", 0, source_ip="192.0.2.66")
        self.assertTrue(wait_for(lambda: self.published("atm/pc_state")[0] == "0", 3))
        self.broker.inject(self.root + "/atm/status", json.dumps({"mode": "in_service", "screen": "pin"}))
        time.sleep(0.5)
        self.assertEqual(self.plant.get("atm_mode"), 3)                          # NOT REPORTING
        self.plant.write("ups_output_enable", 1, source_ip="192.0.2.66")
        self.assertTrue(wait_for(lambda: self.published("atm/pc_state")[0] == "1", 3))   # BOOTING
        self.broker.inject(self.root + "/atm/status", json.dumps({"mode": "in_service", "screen": "pin"}))
        time.sleep(0.5)
        self.assertEqual(self.plant.get("atm_mode"), 3)


class ClientCloseTests(unittest.TestCase):
    def test_socket_is_closed_even_when_the_disconnect_cannot_be_sent(self):
        broker = FakeBroker()
        try:
            client = mqtt.MqttClient("127.0.0.1", broker.port, "close-test")
            client.connect()
            client.sock.shutdown(socket.SHUT_WR)     # as if the broker had gone: the DISCONNECT fails
            client.close()
            self.assertEqual(client.sock.fileno(), -1)
            self.assertFalse(client.connected.is_set())
        finally:
            broker.close()

    def test_abort_closes_a_socket_that_is_not_connected(self):
        client = mqtt.MqttClient("127.0.0.1", 1, "abort-test")
        client.sock = socket.socket()
        client.close(abort=True)                      # shutdown() fails: not connected
        self.assertEqual(client.sock.fileno(), -1)


class StubClient:
    def __init__(self):
        self.published = []
        self.connected = threading.Event()
        self.connected.set()

    def publish(self, topic, payload, retain=False):
        self.published.append((topic, payload))


class DeadbandTests(unittest.TestCase):
    def setUp(self):
        self.cfg = fconfig.load(REPO_CONFIG)
        self.root = self.cfg["protocols"]["mqtt"]["root"]

    def test_deadbands_are_a_share_of_each_sensors_display_range(self):
        bands = sensor_deadbands(self.cfg["points"], self.cfg["protocols"]["mqtt"]["sensor_deadband_percent"])
        self.assertAlmostEqual(bands["mains_voltage"], 3.0)
        self.assertAlmostEqual(bands["enclosure_temp"], 0.5)
        self.assertAlmostEqual(bands["power_draw"], 8.0)
        self.assertEqual(bands["fan_speed"], 1.0)            # a whole-number point: at least 1
        # AS-100.XT's own deadband (mqtt.deadband): every change, not 1% of 600 s
        self.assertEqual(bands["alarm_delay_left"], 0.0)
        # every sensor on the bus (SIS-01's own are read over S7 only)
        sensors = {p["name"] for p in self.cfg["points"] if p["kind"] == "sensor" and p.get("mqtt")}
        self.assertEqual(set(bands), sensors)
        # with the percentage off, only a sensor's own deadband is left
        for off in (0, -1, "x", None, float("nan"), float("inf")):
            self.assertEqual(sensor_deadbands(self.cfg["points"], off), {"alarm_delay_left": 0.0}, off)

    def test_a_sensors_own_deadband_takes_the_place_of_the_percentage(self):
        def with_band(band):
            points = [dict(p, mqtt=dict(p["mqtt"], deadband=band)) if p["name"] == "mains_voltage" else p
                      for p in self.cfg["points"]]
            return sensor_deadbands(points, 1)["mains_voltage"]
        self.assertEqual(with_band(0), 0.0)
        self.assertEqual(with_band(12.5), 12.5)
        # not a number of 0 or more: logged, and the percentage's (1% of 0-300 V)
        for bad in (-1, "5", True, float("nan")):
            with self.assertLogs("facility.mqtt", "WARNING"):
                self.assertAlmostEqual(with_band(bad), 3.0, msg=bad)

    def test_the_delay_timer_is_published_on_every_whole_second(self):
        # G36: the bus counts the exit delay down a second at a time and
        # reads 0 as it ends; the plant still makes no event of it
        now = [1000.0]
        plant = Plant(self.cfg["points"], self.cfg["timing"], self.cfg["physics"], rng=random.Random(7),
                      clock=lambda: now[0])
        changes = []
        plant.add_listener(changes.append)
        bridge = MqttBridge(plant, self.cfg["points"], self.cfg["protocols"]["mqtt"], self.cfg["timing"],
                            source_port=0)
        bridge.client = StubClient()
        bridge.publish_all()
        plant.write("alarm_armed", 0)
        plant.write("alarm_armed", 1)
        delay = int(plant.get("alarm_exit_delay"))
        bridge.client.published = []
        for _ in range(delay):
            bridge.publish_moved()
            now[0] += 1
            plant.tick(1.0, now[0])
        bridge.publish_moved()
        topic = self.root + "/security/exit_time_left"
        self.assertEqual([payload for t, payload in bridge.client.published if t == topic],
                         ["%d" % left for left in range(delay, -1, -1)])
        self.assertEqual(plant.get("alarm_state"), 0)                   # NORMAL: the delay has ended
        self.assertEqual([c for c in changes if c.point == "alarm_delay_left"], [])

    def test_a_sensor_that_moves_is_published_before_the_periodic_pass(self):
        plant = Plant(self.cfg["points"], self.cfg["timing"], self.cfg["physics"], rng=random.Random(5))
        bridge = MqttBridge(plant, self.cfg["points"], self.cfg["protocols"]["mqtt"], self.cfg["timing"],
                            source_port=0)
        bridge.client = StubClient()
        bridge.publish_all()
        bridge.client.published = []
        plant.tick(dt=1.0)
        self.assertEqual(bridge.publish_moved(), [])       # noise is not a change
        plant.set_internal("mains_ok", 0, actor="utility")
        plant.tick(dt=1.0)
        self.assertIn("mains_voltage", bridge.publish_moved())
        self.assertIn((self.root + "/power/mains_voltage", "0.00"), bridge.client.published)
        self.assertEqual(bridge.publish_moved(), [])       # published once, not on every pass

    def test_the_run_loop_publishes_a_moved_sensor_at_once(self):
        plant = Plant(self.cfg["points"], self.cfg["timing"], self.cfg["physics"], rng=random.Random(6))
        broker = FakeBroker()
        timing = dict(self.cfg["timing"], mqtt_publish_seconds=60)
        bridge = MqttBridge(plant, self.cfg["points"], self.cfg["protocols"]["mqtt"], timing,
                            port=broker.port, source_port=0)
        stop = threading.Event()
        thread = threading.Thread(target=bridge.run, args=(stop,), daemon=True)
        thread.start()
        try:
            topic = self.root + "/power/mains_voltage"
            self.assertTrue(wait_for(lambda: topic in broker.published))
            plant.set_internal("mains_ok", 0, actor="utility")
            plant.tick(dt=1.0)
            self.assertTrue(wait_for(lambda: broker.published[topic][0] == "0.00", 2))
            self.assertEqual(broker.published[self.root + "/power/mains_ok"][0], "OFF")
        finally:
            stop.set()
            thread.join(5)
            broker.close()


class PublishLogTests(unittest.TestCase):
    def test_matches_publishers_in_arrival_order(self):
        log = PublishLog()
        log.record("t", "10.0.0.1", "a")
        log.record("t", "10.0.0.2", "b")
        self.assertEqual(log.take("t", 0), ("10.0.0.1", "a"))
        self.assertEqual(log.take("t", 0), ("10.0.0.2", "b"))
        self.assertEqual(log.take("t", 0), (None, None))

    def test_waits_for_a_sniffer_that_is_slightly_behind(self):
        log = PublishLog()
        threading.Timer(0.15, log.record, ("t", "10.0.0.9", "late")).start()
        started = time.monotonic()
        self.assertEqual(log.take("t", 1.0), ("10.0.0.9", "late"))
        self.assertLess(time.monotonic() - started, 0.8)

    def test_topics_are_independent_and_stale_entries_expire(self):
        log = PublishLog(max_age=0.05)
        log.record("a", "1.1.1.1", "x")
        time.sleep(0.1)
        self.assertEqual(log.take("a", 0), (None, None))
        log.record("b", "2.2.2.2", "y")
        self.assertEqual(log.take("a", 0), (None, None))
        self.assertEqual(log.take("b", 0), ("2.2.2.2", "y"))

    def test_stale_entries_are_dropped_as_new_ones_arrive(self):
        log = PublishLog(max_age=0.05)
        for _ in range(5):
            log.record("t", "1.1.1.1", "x")
        time.sleep(0.1)
        log.record("t", "2.2.2.2", "y")
        self.assertEqual(len(log._topics["t"]), 1)
        self.assertEqual(log.take("t", 0), ("2.2.2.2", "y"))


class FormatTests(unittest.TestCase):
    def test_format_and_parse(self):
        b, i, f = ({"type": "bool"}, {"type": "int"}, {"type": "float"})
        self.assertEqual((format_value(b, 1), format_value(b, 0), format_value(i, 30), format_value(f, 22.0)),
                         ("ON", "OFF", "30", "22.00"))
        self.assertEqual((parse_value(b, b" on "), parse_value(b, b"0"), parse_value(f, b"23.5")), (1, 0, 23.5))
        with self.assertRaises(ValueError):
            parse_value(b, b"maybe")
        with self.assertRaises(ValueError):
            parse_value(f, b"hot")

    def test_a_boolean_takes_the_points_own_state_names_first(self):
        breaker = {"type": "bool", "states": ["OPEN", "CLOSED"]}
        self.assertEqual([parse_value(breaker, w) for w in (b"OPEN", b"open", b"Closed", b"ON", b"off", b"1", b"0")],
                         [0, 0, 1, 1, 0, 1, 0])
        test = {"type": "bool", "states": ["IDLE", "TESTING"]}
        self.assertEqual((parse_value(test, b"testing"), parse_value(test, b"idle"), parse_value(test, b"on")),
                         (1, 0, 1))
        strike = {"type": "bool", "states": ["LOCKED", "RELEASED"]}
        self.assertEqual(parse_value(strike, b"open"), 1)     # not one of its states: the usual word
        with self.assertRaises(ValueError):
            parse_value(breaker, b"tripped")


if __name__ == "__main__":
    unittest.main()
