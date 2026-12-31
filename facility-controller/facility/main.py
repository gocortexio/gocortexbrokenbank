# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Facility controller entry point.

Runs the plant model and everything that exposes it: the Modbus/TCP server, the
bridges that keep bacserv (BACnet/IP) and the Mosquitto broker (MQTT) in step
with the plant, the passive capture that logs who talks to them, the baseline
traffic, and log shipping. bacserv and Mosquitto are separate supervisord
programs; the bridges wait for them to come up.

With a sis section in config/facility.yaml it also runs SIS-01, the safety
controller, inside the plant: its S7comm server on port 102, the cabinet's
panel socket the station's cabinet front uses, and the site historian that
reads SIS-01 on a schedule. Without one there is none of them.
"""

import asyncio
import logging
import os
import signal
import socket
import sys
import threading

from . import config as fconfig
from .bacnet_bridge import BacnetBridge, BacnetClient, WriteLog
from .bacnet_sniffer import BacnetSniffer
from .baseline import BacnetPoller, Camera, MainsOutage, ModbusPoller, ServiceVisit
from .capture import Capture
from .dispenser import Dispenser
from .events import Emitter
from .modbus_server import ModbusServer
from .mqtt_bridge import MqttBridge, PublishLog
from .mqtt_sniffer import MqttSniffer
from .observer import PlantObserver
from .plant import Plant
from .s7_client import S7Historian
from .s7_server import S7Server
from .shipper import Shipper
from .sis_panel import PanelServer

LOG = logging.getLogger("facility")


def local_addresses():
    try:
        return set(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        return set()


def start(target, *args, name=None):
    thread = threading.Thread(target=target, args=args, name=name, daemon=True)
    thread.start()
    return thread


def tick_loop(plant, observer, timing, stop):
    tick = float(timing.get("tick_seconds", 1))
    telemetry = float(timing.get("telemetry_seconds", 60))
    since = 0.0
    observer.telemetry(startup=True)
    while not stop.wait(tick):
        # A failure here must not end the thread: the ports would stay up
        # (so nothing restarts the process) while the physics, the siren and
        # strike timeouts, the entry delay and telemetry all froze
        try:
            plant.tick()
            since += tick
            if since >= telemetry:
                since = 0.0
                observer.telemetry()
        except Exception:
            LOG.exception("plant tick failed")


async def serve_tcp(servers, stop):
    """Run the TCP servers (Modbus, and S7comm with SIS-01) in one event loop
    until stop is set."""
    for server in servers:
        await server.start()
    while not stop.is_set():
        await asyncio.sleep(0.5)
    for server in servers:
        await server.stop()


def sis_components(cfg, plant, emitter):
    """SIS-01's front ends: the S7comm server, the cabinet's panel socket and
    the historian. None of them without a sis section."""
    sis_cfg = cfg.get("sis")
    if not sis_cfg:
        return {}
    s7_cfg, timing = cfg["protocols"]["s7"], cfg["timing"]
    status = next((b for b in sis_cfg.get("blocks") or []
                   if b.get("type") == "DB" and b.get("name") == "SIS_STAT"), {})
    return {
        "s7": S7Server(plant, s7_cfg, sis_cfg, cfg["points"], emitter),
        "sis_panel": PanelServer(plant, sis_cfg.get("panel_socket", "/var/run/sis-01-panel.sock")),
        "s7_historian": S7Historian(s7_cfg.get("port", 102),
                                    s7_cfg.get("historian_source_port", 47909),
                                    float(timing.get("sis_historian_seconds", 30)),
                                    status_db=int(status.get("number", 1)),
                                    status_length=int(status.get("length", 42))),
    }


def build(cfg=None):
    """Create every component. Returns a dict; nothing is started."""
    cfg = cfg or fconfig.load()
    protocols, timing = cfg["protocols"], cfg["timing"]
    shipper = Shipper()
    log_dir = os.environ.get("FACILITY_LOG_DIR", "/var/log/facility")
    try:
        os.makedirs(log_dir, exist_ok=True)
        jsonl = os.path.join(log_dir, "events.jsonl")
    except OSError:
        jsonl = None
    emitter = Emitter(shipper, cfg["site"]["id"], cfg["site"]["asset"],
                      vendor=shipper.vendor, product=shipper.product,
                      jsonl_path=jsonl)
    if cfg.get("sis"):
        plant = Plant(cfg["points"], timing, cfg.get("physics") or {}, sis=cfg["sis"])
    else:
        plant = Plant(cfg["points"], timing, cfg.get("physics") or {})
    observer = PlantObserver(plant, emitter, cfg["points"])
    plant.add_listener(observer.on_change)
    bacnet_cfg, mqtt_cfg = protocols["bacnet"], protocols["mqtt"]
    bacnet_log, mqtt_log = WriteLog(), PublishLog()
    # On loopback, like the BMS poller and the station: only bacserv on this
    # host may answer the bridge, which turns what it reads into plant writes
    bridge_client = BacnetClient(bacnet_cfg["bridge_source_port"], timeout=2.0,
                                 bind="127.0.0.1")
    dispenser = Dispenser(plant)
    return {
        **sis_components(cfg, plant, emitter),
        "dispenser": dispenser,
        "cfg": cfg, "shipper": shipper, "emitter": emitter, "plant": plant,
        "observer": observer,
        "modbus": ModbusServer(plant, protocols["modbus"], cfg["points"], emitter,
                               site_name=cfg["site"].get("name")),
        "bacnet_bridge": BacnetBridge(
            plant, cfg["points"], bridge_client,
            ("127.0.0.1", bacnet_cfg["port"]), bacnet_log,
            interval=float(timing.get("bacnet_sync_seconds", 5))),
        "mqtt_bridge": MqttBridge(plant, cfg["points"], mqtt_cfg, timing, mqtt_log,
                                  source_port=mqtt_cfg["plant_source_port"],
                                  dispenser=dispenser),
        "bacnet_sniffer": BacnetSniffer(emitter, bacnet_cfg, bacnet_log,
                                        local_ips=local_addresses()),
        "mqtt_sniffer": MqttSniffer(emitter, mqtt_cfg, mqtt_log,
                                    plant_port=mqtt_cfg["plant_source_port"],
                                    camera_port=mqtt_cfg["camera_source_port"]),
        "modbus_poller": ModbusPoller(protocols["modbus"]["port"],
                                      protocols["modbus"]["bms_source_port"],
                                      cfg["points"],
                                      protocols["modbus"].get("unit_id", 1),
                                      float(timing.get("bms_poll_seconds", 30))),
        "bacnet_poller": BacnetPoller(bacnet_cfg["bms_source_port"],
                                      float(timing.get("bms_poll_seconds", 30)),
                                      ("127.0.0.1", bacnet_cfg["port"])),
        "service_visit": ServiceVisit(plant, timing, dispenser),
        "mains_outage": MainsOutage(plant, timing),
        "camera": Camera(plant, mqtt_cfg, mqtt_cfg["camera_source_port"]),
    }


def main():
    logging.basicConfig(
        level=os.environ.get("FACILITY_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    c = build()
    cfg = c["cfg"]
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    c["shipper"].start()
    LOG.info("facility controller %s (%s) starting; log shipping %s",
             cfg["site"]["id"], cfg["site"]["asset"],
             "on" if c["shipper"].active() else "off")
    bacnet_port = cfg["protocols"]["bacnet"]["port"]
    capture = Capture(udp={bacnet_port: c["bacnet_sniffer"].handle},
                      tcp={cfg["protocols"]["mqtt"]["port"]: c["mqtt_sniffer"].handle_tcp})
    capture.start(stop)
    start(tick_loop, c["plant"], c["observer"], cfg["timing"], stop, name="tick")
    start(c["bacnet_bridge"].run, stop, name="bacnet-bridge")
    start(c["mqtt_bridge"].run, stop, name="mqtt-bridge")
    start(c["modbus_poller"].run, stop, name="modbus-poller")
    start(c["bacnet_poller"].run, stop, name="bacnet-poller")
    start(c["service_visit"].run, stop, name="service-visit")
    start(c["mains_outage"].run, stop, name="mains-outage")
    start(c["camera"].run, stop, name="camera")
    start(c["dispenser"].run, stop, name="dispenser")
    servers = [c["modbus"]]
    if "s7" in c:
        servers.append(c["s7"])
        start(c["sis_panel"].run, stop, name="sis-panel")
        start(c["s7_historian"].run, stop, name="s7-historian")
    try:
        asyncio.run(serve_tcp(servers, stop))
    finally:
        stop.set()
        c["shipper"].stop()
    LOG.info("facility controller stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
