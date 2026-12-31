# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Start bacserv with the device instance and name from config/facility.yaml,
so the BACnet identity is defined in one place.

The facility patch to bacserv (facility-controller/bacnet/) reads the rest
from the environment: the device's model, location and description, and for
each analog or binary value the plant uses, its name (the point's tag), its
description (the point's label) and, for analog values, its BACnet
engineering units. A client such as YABE or bacepics then shows TT-101,
"ATM enclosure temperature", degrees-Celsius, instead of ANALOG VALUE 0."""

import os
import sys

from . import config as fconfig

BACSERV = os.environ.get("BACSERV_PATH", "/usr/local/bin/bacserv")

# BACnet engineering units (ANSI/ASHRAE 135, BACnetEngineeringUnits).
UNITS = {"degC": 62, "%": 98, "%RH": 29, "V": 5, "W": 47, "s": 73, "": 95}
KINDS = {"analog-value": "AV", "binary-value": "BV"}


def environment(cfg):
    """The variables bacserv reads, from the loaded configuration."""
    bacnet = cfg["protocols"]["bacnet"]
    env = {"BACNET_IP_PORT": str(bacnet["port"]), "BACNET_IFACE": "eth0"}
    for key, var in (("model_name", "BACNET_DEVICE_MODEL"), ("location", "BACNET_DEVICE_LOCATION"),
                     ("description", "BACNET_DEVICE_DESCRIPTION")):
        if bacnet.get(key):
            env[var] = str(bacnet[key])
    for point in cfg["points"]:
        obj = point.get("bacnet")
        if not obj or obj.get("type") not in KINDS:
            continue
        prefix = "BACNET_%s%d_" % (KINDS[obj["type"]], obj["instance"])
        env[prefix + "NAME"] = str(point.get("tag", point["name"]))[:31]
        env[prefix + "DESC"] = str(point.get("label", point["name"]))
        if obj["type"] == "analog-value":
            env[prefix + "UNITS"] = str(obj.get("units", UNITS.get(point.get("unit", ""), 95)))
    return env


def main():
    cfg = fconfig.load()
    bacnet = cfg["protocols"]["bacnet"]
    for key, value in environment(cfg).items():
        os.environ.setdefault(key, value)
    os.execv(BACSERV, [BACSERV, str(bacnet["device_instance"]), bacnet["device_name"]])


if __name__ == "__main__":
    sys.exit(main())
