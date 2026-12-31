# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
import struct
import unittest

from facility import bacnet


def h(text):
    return bytes.fromhex(text.replace(" ", ""))


class EncodeTests(unittest.TestCase):
    def test_read_property_object_list_matches_spec_vector(self):
        self.assertEqual(bacnet.read_property_request(1, 8, 8, 76),
                         h("81 0A 00 11 01 04 00 05 01 0C 0C 02 00 00 08 19 4C"))

    def test_write_property_real_with_priority(self):
        self.assertEqual(
            bacnet.write_property_request(1, 2, 0, 85, bacnet.app_real(72.5), 16),
            h("81 0A 00 1A 01 04 00 05 01 0F 0C 00 80 00 00 19 55 3E 44 42 91 00 00 3F 49 10"))

    def test_write_property_enumerated_no_priority(self):
        frame = bacnet.write_property_request(7, 5, 3, 85, bacnet.app_enumerated(1))
        self.assertTrue(frame.endswith(h("3E 91 01 3F")))
        self.assertEqual(struct.unpack(">H", frame[2:4])[0], len(frame))

    def test_who_is_global_and_ranged(self):
        self.assertEqual(bacnet.who_is_request(broadcast=True), h("81 0B 00 08 01 00 10 08"))
        self.assertEqual(bacnet.who_is_request(1, 100), h("81 0A 00 0C 01 00 10 08 09 01 19 64"))

    def test_large_instance_and_property_ids(self):
        frame = bacnet.read_property_request(1, 2, 70000, 300)
        info = bacnet.parse_frame(frame)
        self.assertEqual((info["object"], info["property"]), ("analog-value,70000", "property-300"))


class DecodeRequestTests(unittest.TestCase):
    def test_well_formed_requests_are_never_flagged_malformed(self):
        frames = [
            bacnet.read_property_request(1, 2, 0, 85),
            bacnet.read_property_request(1, 8, 260001, 76),
            bacnet.write_property_request(1, 2, 1, 85, bacnet.app_real(30.0), 8),
            bacnet.write_property_request(1, 5, 0, 85, bacnet.app_enumerated(1)),
            bacnet.write_property_request(1, 5, 0, 85, bacnet.app_boolean(True), 16),
            bacnet.who_is_request(broadcast=True), bacnet.who_is_request(1, 100),
            h("81 0A 00 0F 01 04 00 05 01 05 0C 00 80 00 00"),  # subscribe-cov: an object id, nothing the sniffer decodes further
        ]
        for frame in frames:
            self.assertNotIn("malformed", bacnet.parse_frame(frame), frame.hex())

    def test_truncated_write_is_malformed(self):
        frame = bacnet.write_property_request(1, 2, 1, 85, bacnet.app_real(30.0), 8)
        self.assertTrue(bacnet.parse_frame(frame[:-6]).get("malformed"))

    def test_read_property(self):
        info = bacnet.parse_frame(bacnet.read_property_request(9, 2, 1, 85))
        self.assertEqual(info["bvlc_function"], "original-unicast-npdu")
        self.assertEqual((info["service"], info["object"], info["property"], info["invoke_id"]),
                         ("read-property", "analog-value,1", "present-value", 9))

    def test_write_property_values_and_priority(self):
        info = bacnet.parse_frame(bacnet.write_property_request(2, 2, 1, 85, bacnet.app_real(35.0), 8))
        self.assertEqual((info["service"], info["object"], info["value"], info["priority"]),
                         ("write-property", "analog-value,1", 35.0, 8))
        info = bacnet.parse_frame(bacnet.write_property_request(2, 5, 0, 85, bacnet.app_enumerated(0)))
        self.assertEqual((info["value"], info.get("priority")), (0, None))
        info = bacnet.parse_frame(bacnet.write_property_request(2, 5, 0, 85, bacnet.app_boolean(True), 16))
        self.assertEqual((info["value"], info["priority"]), (True, 16))

    def test_who_is_range_and_broadcast(self):
        info = bacnet.parse_frame(bacnet.who_is_request(1, 100, broadcast=True))
        self.assertEqual((info["bvlc_function"], info["service"], info["who_is_range"]),
                         ("original-broadcast-npdu", "who-is", (1, 100)))
        self.assertNotIn("who_is_range", bacnet.parse_frame(bacnet.who_is_request(broadcast=True)))

    def test_forwarded_npdu_is_decoded_past_origin_address(self):
        body = h("01 00 10 08")
        frame = struct.pack(">BBH", 0x81, 0x04, 10 + len(body)) + bytes(6) + body
        info = bacnet.parse_frame(frame)
        self.assertEqual((info["bvlc_function"], info["service"]), ("forwarded-npdu", "who-is"))

    def test_bvlc_management_functions(self):
        info = bacnet.parse_frame(h("81 05 00 06 00 3C"))
        self.assertEqual((info["bvlc_function"], info["value"]), ("register-foreign-device", 60))
        self.assertEqual(bacnet.parse_frame(h("81 02 00 04"))["bvlc_function"],
                         "read-broadcast-distribution-table")

    def test_routed_npdu_with_destination(self):
        # control 0x20: DNET=0xFFFF, DLEN=0 (global broadcast), hop count 255
        info = bacnet.parse_frame(h("81 0B 00 0C 01 20 FF FF 00 FF 10 08"))
        self.assertEqual(info["service"], "who-is")

    def test_other_services_get_names(self):
        for code, name in ((17, "device-communication-control"), (20, "reinitialize-device"),
                           (14, "read-property-multiple"), (5, "subscribe-cov")):
            frame = struct.pack(">BBH", 0x81, 0x0A, 11) + h("01 04 00 05 01") + bytes([code])
            self.assertEqual(bacnet.parse_frame(frame)["service"], name)

    def test_garbage_never_raises(self):
        import random
        rng = random.Random(7)
        good = bacnet.write_property_request(1, 2, 0, 85, bacnet.app_real(1.0), 16)
        for _ in range(3000):
            blob = bytearray(good)
            for _ in range(rng.randint(1, 4)):
                blob[rng.randrange(len(blob))] = rng.randrange(256)
            if rng.random() < 0.3:
                blob = blob[:rng.randrange(len(blob))]
            bacnet.parse_frame(bytes(blob))
            bacnet.parse_ack(bytes(blob))
        self.assertIsNone(bacnet.parse_frame(b"\x00\x01\x02\x03"))
        self.assertIsNone(bacnet.parse_frame(b""))


class WritePropertyMultipleTests(unittest.TestCase):
    def test_spec_layout_of_one_write(self):
        frame = bacnet.write_property_multiple_request(
            4, [(5, 0, [(85, bacnet.app_enumerated(0), 8)])])
        # object [0], opening [1], property [0], opening [2], ENUM 0,
        # closing [2], priority [3], closing [1]
        self.assertTrue(frame.endswith(h("0C 01 40 00 00 1E 09 55 2E 91 00 2F 39 08 1F")))
        self.assertEqual(struct.unpack(">H", frame[2:4])[0], len(frame))

    def test_a_disarm_sent_as_write_property_multiple_is_decoded(self):
        frame = bacnet.write_property_multiple_request(
            4, [(5, 0, [(85, bacnet.app_enumerated(0), 8)])])
        info = bacnet.parse_frame(frame)
        self.assertNotIn("malformed", info)
        self.assertEqual((info["service"], info["object"], info["property"], info["value"], info["priority"]),
                         ("write-property-multiple", "binary-value,0", "present-value", 0, 8))
        self.assertEqual(info["writes"], [{"object": "binary-value,0", "property": "present-value",
                                           "value": 0, "priority": 8}])

    def test_every_write_is_listed_and_the_first_present_value_is_chosen(self):
        frame = bacnet.write_property_multiple_request(9, [
            (8, 260001, [(58, b"\x75\x06\x00" + b"vault", None)]),          # device location
            (5, 1, [(85, bacnet.app_enumerated(1), None)]),               # maintenance mode
            (2, 1, [(85, bacnet.app_real(35.0), 16), (117, bacnet.app_enumerated(64), None)]),
        ])
        info = bacnet.parse_frame(frame)
        self.assertNotIn("malformed", info)
        self.assertEqual([(w["object"], w["property"], w["value"], w["priority"]) for w in info["writes"]], [
            ("device,260001", "location", "vault", None),
            ("binary-value,1", "present-value", 1, None),
            ("analog-value,1", "present-value", 35.0, 16),
            ("analog-value,1", "units", 64, None),
        ])
        self.assertEqual((info["object"], info["property"], info["value"]), ("binary-value,1", "present-value", 1))

    def test_array_index_and_constructed_values(self):
        # property [0] 85, array index [1] 3, a value that is a list (context
        # tags inside [2]), priority [3] 1
        apdu = (h("00 05 01 10") + bacnet.context_object_id(0, 5, 2) + h("1E 09 55 19 03 2E")
                + h("0E 91 01 0F") + bacnet.app_null() + h("2F 39 01 1F"))
        frame = struct.pack(">BBH", 0x81, 0x0A, 6 + len(apdu)) + h("01 04") + apdu
        info = bacnet.parse_frame(frame)
        self.assertNotIn("malformed", info)
        self.assertEqual(info["writes"], [{"object": "binary-value,2", "property": "present-value",
                                           "value": None, "priority": 1}])

    def test_a_truncated_request_keeps_the_writes_before_the_break(self):
        frame = bacnet.write_property_multiple_request(1, [
            (5, 0, [(85, bacnet.app_enumerated(0), 8)]),
            (5, 2, [(85, bacnet.app_enumerated(1), 8)]),
        ])
        info = bacnet.parse_frame(frame[:-5])
        self.assertTrue(info["malformed"])
        self.assertEqual([w["object"] for w in info["writes"]], ["binary-value,0"])
        self.assertEqual(info["object"], "binary-value,0")

    def test_garbage_never_raises(self):
        import random
        rng = random.Random(11)
        good = bacnet.write_property_multiple_request(1, [
            (5, 0, [(85, bacnet.app_enumerated(0), 8)]), (2, 1, [(85, bacnet.app_real(30.0), None)])])
        for _ in range(3000):
            blob = bytearray(good)
            for _ in range(rng.randint(1, 4)):
                blob[rng.randrange(len(blob))] = rng.randrange(256)
            if rng.random() < 0.3:
                blob = blob[:rng.randrange(len(blob))]
            bacnet.parse_frame(bytes(blob))


class PropertyNameTests(unittest.TestCase):
    def test_device_identity_properties_have_names(self):
        for prop, name in ((58, "location"), (70, "model-name"), (121, "vendor-name"),
                           (44, "firmware-revision"), (120, "vendor-identifier"),
                           (12, "application-software-version"), (98, "protocol-version"),
                           (139, "protocol-revision"), (112, "system-status"), (4, "active-text"),
                           (46, "inactive-text"), (84, "polarity"), (22, "cov-increment")):
            info = bacnet.parse_frame(bacnet.read_property_request(1, 8, 260001, prop))
            self.assertEqual(info["property"], name, prop)
        info = bacnet.parse_frame(bacnet.write_property_request(
            1, 8, 260001, 70, b"\x75\x05\x00" + b"MODL"))
        self.assertEqual((info["property"], info["value"]), ("model-name", "MODL"))

    def test_names_and_numbers_are_one_to_one(self):
        self.assertEqual(len(bacnet.PROPERTIES), len(bacnet.PROPERTY_NAMES))


class DecodeAckTests(unittest.TestCase):
    def test_complex_ack_real(self):
        self.assertEqual(bacnet.parse_ack(h("81 0A 00 14 01 00 30 01 0C 0C 00 80 00 00 19 55 3E 44 42 91 00 00 3F")),
                         ("complex-ack", 1, 72.5))

    def test_complex_ack_enumerated_and_boolean(self):
        self.assertEqual(bacnet.parse_ack(h("81 0A 00 11 01 00 30 02 0C 0C 01 40 00 00 19 55 3E 91 01 3F"))[2], 1)

    def test_simple_ack(self):
        self.assertEqual(bacnet.parse_ack(h("81 0A 00 09 01 00 20 05 0F")), ("simple-ack", 5, None))

    def test_error(self):
        self.assertEqual(bacnet.parse_ack(h("81 0A 00 0D 01 00 50 03 0F 91 02 91 28")), ("error", 3, (2, 40)))

    def test_requests_are_not_acks(self):
        self.assertIsNone(bacnet.parse_ack(bacnet.read_property_request(1, 2, 0, 85)))


if __name__ == "__main__":
    unittest.main()
