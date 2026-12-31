# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
A small BACnet/IP codec (ANSI/ASHRAE 135, Annex J for BVLC).

Just enough for two jobs: the bridge that keeps bacserv's objects in step with
the plant (encode ReadProperty and WriteProperty requests, decode their
acknowledgements), and the sniffer that logs what other hosts send to port
47808 (decode requests: BVLC function, Who-Is, ReadProperty, WriteProperty,
WritePropertyMultiple and the service names of the rest). It is not a
general BACnet stack.
"""

import struct

OBJECT_TYPES = {
    "analog-input": 0, "analog-output": 1, "analog-value": 2,
    "binary-input": 3, "binary-output": 4, "binary-value": 5,
    "calendar": 6, "command": 7, "device": 8, "event-enrollment": 9,
    "file": 10, "group": 11, "loop": 12, "multi-state-input": 13,
    "multi-state-output": 14, "notification-class": 15, "program": 16,
    "schedule": 17, "averaging": 18, "multi-state-value": 19,
    "trend-log": 20, "life-safety-point": 21, "life-safety-zone": 22,
    "accumulator": 23, "pulse-converter": 24, "load-control": 28,
    "structured-view": 29, "octetstring-value": 33, "positive-integer-value": 48,
}
OBJECT_NAMES = {v: k for k, v in OBJECT_TYPES.items()}

# BACnetPropertyIdentifier: the properties of the objects bacserv serves, and
# the device properties that discovery and fingerprinting tools read (and an
# intruder may rewrite, such as location and model-name). Anything else is
# logged as property-<number>.
PROPERTIES = {
    "acked-transitions": 0, "active-text": 4, "all": 8, "apdu-timeout": 11,
    "application-software-version": 12, "notification-class": 17,
    "cov-increment": 22, "daylight-savings-status": 24, "deadband": 25,
    "description": 28, "device-address-binding": 30, "event-enable": 35,
    "event-state": 36, "firmware-revision": 44, "high-limit": 45,
    "inactive-text": 46, "limit-enable": 52, "local-date": 56, "local-time": 57,
    "location": 58, "low-limit": 59, "max-apdu-length-accepted": 62,
    "max-info-frames": 63, "max-master": 64, "model-name": 70,
    "number-of-apdu-retries": 73, "number-of-states": 74,
    "object-identifier": 75, "object-list": 76, "object-name": 77,
    "object-type": 79, "optional": 80, "out-of-service": 81, "polarity": 84,
    "present-value": 85, "priority-array": 87,
    "protocol-object-types-supported": 96, "protocol-services-supported": 97,
    "protocol-version": 98, "reliability": 103, "relinquish-default": 104,
    "required": 105, "segmentation-supported": 107, "state-text": 110,
    "status-flags": 111, "system-status": 112, "time-delay": 113, "units": 117,
    "utc-offset": 119, "vendor-identifier": 120, "vendor-name": 121,
    "event-time-stamps": 130, "protocol-revision": 139,
    "active-cov-subscriptions": 152, "database-revision": 155,
    "max-segments-accepted": 167, "structured-object-list": 209,
    "property-list": 371,
}
PROPERTY_NAMES = {v: k for k, v in PROPERTIES.items()}

CONFIRMED_SERVICES = {
    0: "acknowledge-alarm", 1: "confirmed-cov-notification",
    2: "confirmed-event-notification", 3: "get-alarm-summary",
    4: "get-enrollment-summary", 5: "subscribe-cov", 6: "atomic-read-file",
    7: "atomic-write-file", 8: "add-list-element", 9: "remove-list-element",
    10: "create-object", 11: "delete-object", 12: "read-property",
    13: "read-property-conditional", 14: "read-property-multiple",
    15: "write-property", 16: "write-property-multiple",
    17: "device-communication-control", 18: "confirmed-private-transfer",
    19: "confirmed-text-message", 20: "reinitialize-device", 26: "read-range",
    27: "life-safety-operation", 28: "subscribe-cov-property",
    29: "get-event-information",
}
UNCONFIRMED_SERVICES = {
    0: "i-am", 1: "i-have", 2: "unconfirmed-cov-notification",
    3: "unconfirmed-event-notification", 4: "unconfirmed-private-transfer",
    5: "unconfirmed-text-message", 6: "time-synchronization", 7: "who-has",
    8: "who-is", 9: "utc-time-synchronization", 10: "write-group",
}
BVLC_FUNCTIONS = {
    0x00: "bvlc-result", 0x01: "write-broadcast-distribution-table",
    0x02: "read-broadcast-distribution-table",
    0x03: "read-broadcast-distribution-table-ack", 0x04: "forwarded-npdu",
    0x05: "register-foreign-device", 0x06: "read-foreign-device-table",
    0x07: "read-foreign-device-table-ack", 0x08: "delete-foreign-device-table-entry",
    0x09: "distribute-broadcast-to-network", 0x0A: "original-unicast-npdu",
    0x0B: "original-broadcast-npdu",
}
PDU_TYPES = {0: "confirmed-request", 1: "unconfirmed-request", 2: "simple-ack",
             3: "complex-ack", 4: "segment-ack", 5: "error", 6: "reject",
             7: "abort"}

BVLC_UNICAST, BVLC_BROADCAST = 0x0A, 0x0B
SERVICE_READ_PROPERTY, SERVICE_WRITE_PROPERTY = 12, 15
SERVICE_WRITE_PROPERTY_MULTIPLE = 16
# The services whose request writes a property: each is a control action.
WRITE_SERVICES = ("write-property", "write-property-multiple")


class BacnetError(Exception):
    pass


# -- tags -------------------------------------------------------------------

def _tag_header(number, context, length):
    first = (number << 4) | (0x08 if context else 0)
    if length < 5:
        return bytes([first | length])
    if length < 254:
        return bytes([first | 5, length])
    return bytes([first | 5, 254]) + struct.pack(">H", length)


def _unsigned_bytes(value):
    if value < 0:
        raise BacnetError("negative unsigned")
    return value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")


def context_unsigned(number, value):
    body = _unsigned_bytes(value)
    return _tag_header(number, True, len(body)) + body


def context_object_id(number, object_type, instance):
    return _tag_header(number, True, 4) + struct.pack(
        ">I", (object_type << 22) | (instance & 0x3FFFFF))


def app_real(value):
    return _tag_header(4, False, 4) + struct.pack(">f", value)


def app_enumerated(value):
    body = _unsigned_bytes(value)
    return _tag_header(9, False, len(body)) + body


def app_unsigned(value):
    body = _unsigned_bytes(value)
    return _tag_header(2, False, len(body)) + body


def app_null():
    """Application-tagged NULL: written at a priority, it relinquishes that
    slot of a commandable object's priority array."""
    return bytes([0x00])


def app_boolean(value):
    return bytes([0x10 | (1 if value else 0)])


def _wrap(apdu, expecting_reply, broadcast=False):
    npdu = bytes([0x01, 0x04 if expecting_reply else 0x00])
    body = npdu + apdu
    return struct.pack(">BBH", 0x81, BVLC_BROADCAST if broadcast else BVLC_UNICAST,
                       len(body) + 4) + body


def read_property_request(invoke_id, object_type, instance, property_id):
    apdu = (bytes([0x00, 0x05, invoke_id & 0xFF, SERVICE_READ_PROPERTY])
            + context_object_id(0, object_type, instance)
            + context_unsigned(1, property_id))
    return _wrap(apdu, True)


def write_property_request(invoke_id, object_type, instance, property_id,
                           value_bytes, priority=None):
    apdu = (bytes([0x00, 0x05, invoke_id & 0xFF, SERVICE_WRITE_PROPERTY])
            + context_object_id(0, object_type, instance)
            + context_unsigned(1, property_id)
            + b"\x3E" + value_bytes + b"\x3F")
    if priority is not None:
        apdu += context_unsigned(4, priority)
    return _wrap(apdu, True)


def write_property_multiple_request(invoke_id, specs):
    """WritePropertyMultiple. specs is a list of (object_type, instance,
    values), each value a (property_id, value_bytes, priority) tuple with
    priority None to leave it out."""
    apdu = bytes([0x00, 0x05, invoke_id & 0xFF, SERVICE_WRITE_PROPERTY_MULTIPLE])
    for object_type, instance, values in specs:
        apdu += context_object_id(0, object_type, instance) + b"\x1E"
        for property_id, value_bytes, priority in values:
            apdu += context_unsigned(0, property_id) + b"\x2E" + value_bytes + b"\x2F"
            if priority is not None:
                apdu += context_unsigned(3, priority)
        apdu += b"\x1F"
    return _wrap(apdu, True)


def who_is_request(low=None, high=None, broadcast=False):
    apdu = bytes([0x10, 0x08])
    if low is not None and high is not None:
        apdu += context_unsigned(0, low) + context_unsigned(1, high)
    return _wrap(apdu, False, broadcast)


# -- decoding ---------------------------------------------------------------

def _read_tag(buf, pos):
    """Decode a tag header: (number, context, lvt, header_length, kind) where
    kind is 'open', 'close' or 'data'."""
    if pos >= len(buf):
        raise BacnetError("truncated tag")
    first = buf[pos]
    number, context, lvt = first >> 4, bool(first & 0x08), first & 0x07
    length = 1
    if number == 15:
        if pos + 1 >= len(buf):
            raise BacnetError("truncated tag number")
        number = buf[pos + 1]
        length = 2
    if context and lvt == 6:
        return number, True, 0, length, "open"
    if context and lvt == 7:
        return number, True, 0, length, "close"
    if not context and number == 1:  # boolean: the value rides in lvt
        return number, False, lvt, length, "data"
    if lvt == 5:
        if pos + length >= len(buf):
            raise BacnetError("truncated length")
        ext = buf[pos + length]
        length += 1
        if ext == 254:
            ext = struct.unpack(">H", buf[pos + length:pos + length + 2])[0]
            length += 2
        elif ext == 255:
            ext = struct.unpack(">I", buf[pos + length:pos + length + 4])[0]
            length += 4
        lvt = ext
    return number, context, lvt, length, "data"


def _unsigned(raw):
    return int.from_bytes(raw, "big")


def _content(buf, pos, header, length):
    """The content octets of a tag, or BacnetError if the frame ends first."""
    start = pos + header
    if start + length > len(buf):
        raise BacnetError("truncated tag content")
    return buf[start:start + length]


def _after_close(buf, pos, number):
    """The position after the closing tag that matches an opening tag
    [number], walking over whatever is nested inside it."""
    depth = 0
    while True:
        tag, context, lvt, hdr, kind = _read_tag(buf, pos)
        if kind == "open":
            depth += 1
            pos += hdr
        elif kind == "close":
            pos += hdr
            if depth == 0:
                if tag != number:
                    raise BacnetError("unbalanced closing tag")
                return pos
            depth -= 1
        elif not context and tag == 1:
            pos += hdr                      # an application boolean has no content
        else:
            _content(buf, pos, hdr, lvt)
            pos += hdr + lvt


def decode_object_id(raw):
    value = struct.unpack(">I", raw)[0]
    return value >> 22, value & 0x3FFFFF


def object_label(object_type, instance):
    return "%s,%d" % (OBJECT_NAMES.get(object_type, "type-%d" % object_type),
                      instance)


def decode_application_value(buf, pos):
    """Decode one application-tagged value. Returns (value, next_pos)."""
    number, context, lvt, hdr, kind = _read_tag(buf, pos)
    if context or kind != "data":
        raise BacnetError("expected an application tag")
    if number == 1:
        return bool(lvt), pos + hdr
    raw = buf[pos + hdr:pos + hdr + lvt]
    if len(raw) != lvt:
        raise BacnetError("truncated value")
    end = pos + hdr + lvt
    if number == 0:
        return None, end
    if number in (2, 9):
        return _unsigned(raw), end
    if number == 3:
        return int.from_bytes(raw, "big", signed=True), end
    if number == 4 and lvt == 4:
        return struct.unpack(">f", raw)[0], end
    if number == 5 and lvt == 8:
        return struct.unpack(">d", raw)[0], end
    if number == 7 and raw:
        return raw[1:].decode("latin-1"), end  # first byte is the encoding
    if number == 12 and lvt == 4:
        return object_label(*decode_object_id(raw)), end
    return raw.hex(), end


def parse_frame(data):
    """Decode a BACnet/IP datagram into a dict, or None if it is not one.

    Keys: bvlc_function (name), and when it carries an NPDU with an APDU:
    pdu (type name), service (name), invoke_id, object, property, value,
    priority, who_is_range. A WritePropertyMultiple also has writes: one
    dict (object, property, value, priority) per property it writes, in
    order, as far as the frame decodes; object, property, value and priority
    are then those of its first present-value write, or of its first write."""
    if len(data) < 4 or data[0] != 0x81:
        return None
    function, length = data[1], struct.unpack(">H", data[2:4])[0]
    result = {"bvlc_function": BVLC_FUNCTIONS.get(function, "bvlc-0x%02x" % function)}
    pos = 4
    if function == 0x04:  # forwarded NPDU: 6 bytes of original source first
        pos += 6
    elif function not in (BVLC_UNICAST, BVLC_BROADCAST, 0x09):
        if function == 0x05 and len(data) >= 6:
            result["value"] = struct.unpack(">H", data[4:6])[0]  # TTL
        return result
    try:
        _parse_npdu_apdu(data[:length] if length <= len(data) else data, pos, result)
    except (BacnetError, struct.error, IndexError):
        result["malformed"] = True
    return result


def _parse_npdu_apdu(buf, pos, result):
    if pos + 2 > len(buf) or buf[pos] != 0x01:
        raise BacnetError("not an NPDU")
    control = buf[pos + 1]
    pos += 2
    if control & 0x20:  # destination specifier
        dlen = buf[pos + 2]
        pos += 3 + dlen
    if control & 0x08:  # source specifier
        slen = buf[pos + 2]
        pos += 3 + slen
    if control & 0x20:
        pos += 1  # hop count
    if control & 0x80:
        result["pdu"] = "network-layer-message"
        return
    if pos >= len(buf):
        raise BacnetError("no APDU")
    pdu_type = buf[pos] >> 4
    result["pdu"] = PDU_TYPES.get(pdu_type, "pdu-%d" % pdu_type)
    if pdu_type == 0:
        segmented = bool(buf[pos] & 0x08)
        result["invoke_id"] = buf[pos + 2]
        index = pos + 3 + (2 if segmented else 0)
        service = buf[index]
        result["service"] = CONFIRMED_SERVICES.get(service, "service-%d" % service)
        _parse_confirmed_args(service, buf, index + 1, result)
    elif pdu_type == 1:
        service = buf[pos + 1]
        result["service"] = UNCONFIRMED_SERVICES.get(service, "service-%d" % service)
        if service == 8 and pos + 2 < len(buf):
            _parse_who_is(buf, pos + 2, result)
    elif pdu_type in (2, 3, 5):
        result["invoke_id"] = buf[pos + 1]
        result["service"] = CONFIRMED_SERVICES.get(buf[pos + 2], "service-%d" % buf[pos + 2])


def _parse_who_is(buf, pos, result):
    _, _, lvt, hdr, _ = _read_tag(buf, pos)
    low = _unsigned(buf[pos + hdr:pos + hdr + lvt])
    pos += hdr + lvt
    _, _, lvt, hdr, _ = _read_tag(buf, pos)
    high = _unsigned(buf[pos + hdr:pos + hdr + lvt])
    result["who_is_range"] = (low, high)


def _parse_confirmed_args(service, buf, pos, result):
    """ReadProperty, WriteProperty, ReadPropertyMultiple (first object) and
    SubscribeCOV all start with a context-tagged object identifier.
    WritePropertyMultiple is a list of them, each with the properties it
    writes."""
    if service == SERVICE_WRITE_PROPERTY_MULTIPLE:
        return _parse_write_multiple(buf, pos, result)
    if service not in (5, 12, 14, 15, 28):
        return
    number, context, lvt, hdr, kind = _read_tag(buf, pos)
    if not (context and number == 0 and lvt == 4):
        return
    result["object"] = object_label(*decode_object_id(buf[pos + hdr:pos + hdr + 4]))
    pos += hdr + 4
    if service not in (12, 15):
        return
    number, context, lvt, hdr, kind = _read_tag(buf, pos)
    if not (context and number == 1):
        return
    prop = _unsigned(buf[pos + hdr:pos + hdr + lvt])
    result["property"] = PROPERTY_NAMES.get(prop, "property-%d" % prop)
    pos += hdr + lvt
    if pos >= len(buf):  # a ReadProperty ends here
        return
    number, context, lvt, hdr, kind = _read_tag(buf, pos)
    if context and number == 2:  # array index
        pos += hdr + lvt
        if pos >= len(buf):
            return
        number, context, lvt, hdr, kind = _read_tag(buf, pos)
    if service != 15 or not (context and number == 3 and kind == "open"):
        return
    value, pos = decode_application_value(buf, pos + hdr)
    result["value"] = value
    if pos >= len(buf):
        raise BacnetError("unterminated value")
    number, context, lvt, hdr, kind = _read_tag(buf, pos)
    if kind == "close":
        pos += hdr
        if pos < len(buf):
            number, context, lvt, hdr, kind = _read_tag(buf, pos)
            if context and number == 4:
                result["priority"] = _unsigned(buf[pos + hdr:pos + hdr + lvt])


def _parse_write_multiple(buf, pos, result):
    """WritePropertyMultiple-Request (clause 15.10): a list of
      objectIdentifier [0], listOfProperties [1] (opening and closing tags)
    where each BACnetPropertyValue is
      propertyIdentifier [0], propertyArrayIndex [1] optional,
      value [2] (opening and closing tags), priority [3] optional.
    Each property written is added to result["writes"] as soon as it
    decodes, so a frame that breaks part way still shows what came before
    the break (bacserv applies the writes ahead of an error)."""
    writes = result["writes"] = []
    try:
        while pos < len(buf):
            tag, context, lvt, hdr, kind = _read_tag(buf, pos)
            if not (context and tag == 0 and kind == "data" and lvt == 4):
                raise BacnetError("expected an object identifier")
            label = object_label(*decode_object_id(_content(buf, pos, hdr, 4)))
            pos += hdr + 4
            tag, context, lvt, hdr, kind = _read_tag(buf, pos)
            if not (tag == 1 and kind == "open"):
                raise BacnetError("expected a list of properties")
            pos += hdr
            while True:
                tag, context, lvt, hdr, kind = _read_tag(buf, pos)
                if kind == "close" and tag == 1:
                    pos += hdr
                    break
                if not (context and tag == 0 and kind == "data"):
                    raise BacnetError("expected a property identifier")
                prop = _unsigned(_content(buf, pos, hdr, lvt))
                pos += hdr + lvt
                tag, context, lvt, hdr, kind = _read_tag(buf, pos)
                if context and tag == 1 and kind == "data":  # array index
                    _content(buf, pos, hdr, lvt)
                    pos += hdr + lvt
                    tag, context, lvt, hdr, kind = _read_tag(buf, pos)
                if not (tag == 2 and kind == "open"):
                    raise BacnetError("expected a property value")
                start = pos + hdr
                first = _read_tag(buf, start)
                # The first application-tagged value; a constructed value (a
                # list, a context-tagged structure) is logged as null.
                value = (decode_application_value(buf, start)[0]
                         if not first[1] and first[4] == "data" else None)
                pos = _after_close(buf, start, 2)
                priority = None
                if pos < len(buf):
                    tag, context, lvt, hdr, kind = _read_tag(buf, pos)
                    if context and tag == 3 and kind == "data":
                        priority = _unsigned(_content(buf, pos, hdr, lvt))
                        pos += hdr + lvt
                writes.append({"object": label,
                               "property": PROPERTY_NAMES.get(prop, "property-%d" % prop),
                               "value": value, "priority": priority})
    finally:
        chosen = next((w for w in writes if w["property"] == "present-value"),
                      writes[0] if writes else None)
        if chosen is not None:
            result.update(chosen)


def parse_ack(data):
    """Decode a reply to our own request, or None if it is not a well-formed
    reply. Returns (kind, invoke_id, value):
    kind is 'simple-ack', 'complex-ack', 'error', 'reject' or 'abort'; value
    is the decoded present value for a ReadProperty ack, or an (class, code)
    pair for an error."""
    try:
        return _parse_ack(data)
    except (BacnetError, struct.error, IndexError):
        return None


def _parse_ack(data):
    info = parse_frame(data)
    if info is None or "pdu" not in info:
        return None
    pdu = info["pdu"]
    if pdu not in ("simple-ack", "complex-ack", "error", "reject", "abort"):
        return None
    value = None
    if pdu == "complex-ack":
        # APDU: type, invoke id, service, then object id, property, [index], value
        apdu = data[6:]
        i = 3
        _, _, lvt, hdr, _ = _read_tag(apdu, i)   # object id
        i += hdr + lvt
        _, _, lvt, hdr, _ = _read_tag(apdu, i)   # property id
        i += hdr + lvt
        number, context, lvt, hdr, kind = _read_tag(apdu, i)
        if context and number == 2:
            i += hdr + lvt
            number, context, lvt, hdr, kind = _read_tag(apdu, i)
        if kind == "open":
            value, _ = decode_application_value(apdu, i + hdr)
    elif pdu == "error":
        apdu = data[6:]
        i = 3
        values = []
        for _ in range(2):
            _, _, lvt, hdr, _ = _read_tag(apdu, i)
            values.append(_unsigned(apdu[i + hdr:i + hdr + lvt]))
            i += hdr + lvt
        value = tuple(values)
    return pdu, info.get("invoke_id"), value
