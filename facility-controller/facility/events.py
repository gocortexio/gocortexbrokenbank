# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Event schema and emitter for the netbank_facility stream.

Every event carries every key, with null where a field does not apply, so a
parser sees one shape. event_type is one of:

  protocol_request  a Modbus, BACnet, MQTT or S7comm operation seen by the
                    controller, or an operator action on the plant monitoring
                    station (protocol http)
  state_change      a command, setpoint or status point changed value, or a
                    service in the container changed state, as the monitoring
                    station saw it (operation service_state or service_restart)
  alarm             the alarm state or over-temperature alarm changed, or an
                    alarm on the monitoring station was raised, cleared or
                    acknowledged (actor hmi)
  telemetry         a periodic snapshot of the plant; the first one after the
                    plant process starts has operation startup, because every
                    point is back at its configured default

simulated is true for traffic the container generates itself (the BMS poller,
the site historian and the service-visit baseline) and false for anything from
outside. Real source addresses are logged; the BMS poller and the historian
connect over loopback.
"""

import json
import math
import os
import sys
import threading
from datetime import datetime, timezone

FIELDS = (
    "timestamp", "vendor", "product", "event_type", "protocol", "site_id",
    "asset", "operation",
    # Modbus
    "function_code", "unit_id", "address", "quantity",
    # BACnet
    "bacnet_service", "bacnet_object", "bacnet_property", "bacnet_priority",
    "bvlc_function",
    # MQTT
    "mqtt_client_id", "mqtt_topic", "mqtt_qos", "mqtt_retain", "mqtt_wildcard",
    # S7comm (SIS-01): the called TSAP as four hex digits ("0102"), the memory
    # area ("DB", "I", "Q", "M", "C" or "T") and data block of a read or write,
    # the SZL id and index of a read SZL, the block ("DB100", "OB1")
    "s7_tsap", "s7_area", "s7_db", "s7_szl_id", "s7_szl_index", "s7_block",
    # what changed
    "point", "point_label", "value", "old_value", "new_value",
    # who and how it went
    "source_ip", "source_port", "destination_port", "outcome", "exception",
    "simulated", "actor",
)
EVENT_TYPES = ("protocol_request", "state_change", "alarm", "telemetry")
MAX_FILE_BYTES = 5 * 1024 * 1024


def timestamp(now=None):
    """UTC, ISO 8601, always with six fractional digits. isoformat() alone
    leaves the fraction out when the microseconds happen to be 0, which a
    parser with a fixed format would reject."""
    return (now or datetime.now(timezone.utc)).isoformat(timespec="microseconds")


def json_safe(value):
    """NaN and infinity are not JSON. A client can send them as a number (a
    BACnet REAL, for one), so they are logged as strings rather than breaking
    the line."""
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, dict):
        return {k: json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    return value


class Emitter:
    def __init__(self, shipper=None, site_id="", asset="", vendor="GoCortex",
                 product="Facility", jsonl_path=None, stdout=True):
        self.shipper = shipper
        self.site_id = site_id
        self.asset = asset
        self.vendor = vendor
        self.product = product
        self.jsonl_path = jsonl_path
        self.stdout = stdout
        self._lock = threading.Lock()
        self.count = 0

    def build(self, event_type, **fields):
        if event_type not in EVENT_TYPES:
            raise ValueError("unknown event_type %r" % event_type)
        unknown = set(fields) - set(FIELDS)
        if unknown:
            raise ValueError("unknown event fields: %s" % sorted(unknown))
        event = dict.fromkeys(FIELDS)
        event.update(
            timestamp=timestamp(),
            vendor=self.vendor, product=self.product, event_type=event_type,
            site_id=self.site_id, asset=self.asset, simulated=False)
        event.update({k: json_safe(v) for k, v in fields.items()})
        return event

    def emit(self, event_type, **fields):
        event = self.build(event_type, **fields)
        line = json.dumps(event, separators=(",", ":"))
        with self._lock:
            self.count += 1
            if self.stdout:
                sys.stdout.write(line + "\n")
                sys.stdout.flush()
            if self.jsonl_path:
                self._append(line)
        if self.shipper is not None:
            self.shipper.ship(event)
        return event

    def _append(self, line):
        try:
            if (os.path.exists(self.jsonl_path)
                    and os.path.getsize(self.jsonl_path) > MAX_FILE_BYTES):
                os.replace(self.jsonl_path, self.jsonl_path + ".1")
            with open(self.jsonl_path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass  # a full disk must not stop the plant
