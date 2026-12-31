# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
The container's health check: python -m facility.healthcheck

Healthy (exit 0) when PLC-01 (Modbus/TCP), the plant monitoring station and,
with a sis section in config/facility.yaml, SIS-01 (S7comm) all accept a TCP
connection on the ports the config gives them. Without a sis section there is
no SIS-01 and no port 102, so it is not checked. Each connection is opened and
closed with nothing sent: SIS-01 does not log a connection that sends nothing
and closes (bytes that are not a COTP connection request it logs as malformed).

Only the YAML is read, not validated: a config the facility process refuses
leaves its ports closed, and the check fails on them.
"""

import os
import socket
import sys

import yaml

CONNECT_TIMEOUT = 3.0


def ports(cfg):
    """The listening ports the check opens, in order: Modbus, S7comm (only
    with a sis section), the station."""
    protocols = cfg.get("protocols") or {}
    found = [int((protocols.get("modbus") or {}).get("port", 502))]
    if cfg.get("sis") is not None:
        found.append(int((protocols.get("s7") or {}).get("port", 102)))
    found.append(int((cfg.get("hmi") or {}).get("port", 8084)))
    return found


def check(host="127.0.0.1", path=None):
    """0 if every port accepts a connection, 1 otherwise (the failure on
    stderr)."""
    path = path or os.path.join(os.environ.get("FACILITY_CONFIG_DIR", "/app/config"), "facility.yaml")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            cfg = yaml.load(handle, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        targets = ports(cfg if isinstance(cfg, dict) else {})
    except (OSError, yaml.YAMLError, TypeError, ValueError) as exc:
        print("health check: cannot read %s: %s" % (path, exc), file=sys.stderr)
        return 1
    for port in targets:
        try:
            socket.create_connection((host, port), CONNECT_TIMEOUT).close()
        except OSError as exc:
            print("health check: port %d: %s" % (port, exc), file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(check())
