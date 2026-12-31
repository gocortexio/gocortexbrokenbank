# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""NaN and infinity: refused by the plant, corrected over BACnet, and never
written into an event as bare NaN, which is not JSON."""
import json
import os
import random
import unittest

from facility import config as fconfig
from facility.bacnet_bridge import BacnetBridge
from facility.events import Emitter
from facility.plant import Plant, PlantError

REPO_CONFIG = os.path.join(os.path.dirname(__file__), "..", "..", "config", "facility.yaml")
CFG = fconfig.load(REPO_CONFIG)


class NonFiniteTests(unittest.TestCase):
    def test_plant_refuses_nan_and_infinity(self):
        plant = Plant(CFG["points"], CFG["timing"], CFG["physics"], rng=random.Random(1))
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(PlantError):
                plant.write("temp_setpoint", value)
        self.assertEqual(plant.get("temp_setpoint"), 22.0)

    def test_bacnet_bridge_treats_nan_as_different(self):
        obj = {"binary": False, "writable": True}
        self.assertTrue(BacnetBridge._differs(None, obj, float("nan"), 22.0))
        self.assertFalse(BacnetBridge._differs(None, obj, 22.0, 22.0))

    def test_events_are_always_valid_json(self):
        emitter = Emitter(stdout=False)
        event = emitter.build("protocol_request", value=float("nan"),
                              new_value=float("inf"), point="x")
        json.dumps(event, allow_nan=False)
        self.assertEqual((event["value"], event["new_value"]), ("nan", "inf"))


class ResolutionTests(unittest.TestCase):
    """A writable float is stored at its Modbus register's resolution,
    rounded half up, so BACnet, MQTT and Modbus all hold the same value."""

    def test_setpoint_is_stored_at_its_register_resolution(self):
        plant = Plant(CFG["points"], CFG["timing"], CFG["physics"], rng=random.Random(1))
        for written, stored in ((22.25, 22.3), (22.75, 22.8), (22.35, 22.4), (23.33, 23.3),
                                (22.04999, 22.0), (25.5, 25.5), ("27.45", 27.5), (34.99, 35.0)):
            plant.write("temp_setpoint", written, protocol="bacnet")
            self.assertEqual(plant.get("temp_setpoint"), stored, written)
            register = int(round(plant.get("temp_setpoint") * 10))
            self.assertEqual(register / 10.0, plant.get("temp_setpoint"), written)

    def test_whole_numbers_round_half_up(self):
        plant = Plant(CFG["points"], CFG["timing"], CFG["physics"], rng=random.Random(1))
        for written, stored in ((30.5, 31), (31.5, 32), (12.4, 12)):
            plant.write("alarm_entry_delay", written, protocol="mqtt")
            self.assertEqual(plant.get("alarm_entry_delay"), stored, written)

    def test_sensors_keep_their_precision(self):
        plant = Plant(CFG["points"], CFG["timing"], CFG["physics"], rng=random.Random(1))
        plant.set_internal("enclosure_temp", 23.456)
        self.assertEqual(plant.get("enclosure_temp"), 23.456)


class HandlerTests(unittest.TestCase):
    def test_a_failing_message_handler_does_not_drop_the_connection(self):
        from facility import mqtt

        def broken(topic, payload):
            raise TypeError("bad payload")

        client = mqtt.MqttClient("127.0.0.1", 1, "x", on_message=broken)
        body = mqtt.publish_packet("a/b", "{}")[2:]
        client._dispatch(mqtt.PUBLISH, 0, body)      # logged, not raised


if __name__ == "__main__":
    unittest.main()
