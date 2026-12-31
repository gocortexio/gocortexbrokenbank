# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Plant monitoring station entry point: python -m facility.hmi

A supervisord program of its own, separate from the plant, so that stopping or
killing the plant process (or bacserv, or the broker) leaves the station up to
report the failure.
"""

import logging
import os
import signal
import sys
import threading

from .. import config as fconfig
from ..events import Emitter
from ..shipper import Shipper
from .collector import Collector
from .server import make_server

LOG = logging.getLogger("facility.hmi")


def main():
    logging.basicConfig(
        level=os.environ.get("FACILITY_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    cfg = fconfig.load()
    # Without an hmi section the station runs with its defaults, so the
    # container's health check (which includes port 8084) still passes.
    hmi = cfg.setdefault("hmi", {})
    hmi.setdefault("port", 8084)
    shipper = Shipper()
    log_dir = os.environ.get("FACILITY_LOG_DIR", "/var/log/facility")
    try:
        os.makedirs(log_dir, exist_ok=True)
        jsonl = os.path.join(log_dir, "hmi-events.jsonl")
    except OSError:
        jsonl = None
    emitter = Emitter(shipper, cfg["site"]["id"], cfg["site"]["asset"],
                      vendor=shipper.vendor, product=shipper.product, jsonl_path=jsonl)
    collector = Collector(cfg, emitter)
    stop = threading.Event()
    server = make_server("0.0.0.0", int(hmi["port"]), collector, emitter,
                         server_header="%s/%s" % (
                             hmi.get("product", "").replace(" HMI", "").replace(" ", "-") or "SiteView",
                             hmi.get("version", "")))

    def on_signal(*_):
        stop.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, on_signal)
    shipper.start()
    collector.start(stop)
    LOG.info("plant monitoring station on port %d; log shipping %s",
             hmi["port"], "on" if shipper.active() else "off")
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        stop.set()
        server.server_close()
        shipper.stop()
    LOG.info("plant monitoring station stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
