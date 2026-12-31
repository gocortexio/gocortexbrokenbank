# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SIS-01's cabinet panel socket (facility/sis_panel.py), main's wiring of
SIS-01's front ends, and the container's health check (facility/healthcheck.py),
which opens port 102 only with a sis section."""

import asyncio
import copy
import json
import os
import shutil
import socket
import stat
import tempfile
import threading
import time
import unittest

from facility import main
from facility.s7_client import S7Historian
from facility.s7_server import S7Server
from facility.sis_panel import PanelServer, panel_request
from tests.s7_harness import CFG, Capture, FakePlant, free_port


class PanelCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="sis-panel-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "run", "sis-01-panel.sock")
        self.plant = FakePlant()
        self.panel = PanelServer(self.plant, self.path)
        self.stop = threading.Event()
        self.panel.bind()
        self.thread = threading.Thread(target=self.panel.run, args=(self.stop,), daemon=True)
        self.thread.start()
        self.addCleanup(self.finish)

    def finish(self):
        self.stop.set()
        self.thread.join(5)

    def ask(self, **request):
        return panel_request(self.path, request)


class SocketTests(PanelCase):
    def test_a_unix_socket_for_root_only(self):
        mode = os.stat(self.path).st_mode
        self.assertTrue(stat.S_ISSOCK(mode))
        self.assertEqual(stat.S_IMODE(mode), 0o700)

    def test_a_stale_socket_is_replaced_and_removed_at_the_end(self):
        self.finish()
        self.assertFalse(os.path.exists(self.path))
        with open(self.path, "w") as handle:
            handle.write("stale")
        panel = PanelServer(self.plant, self.path, mode=0o700)
        stop = threading.Event()
        thread = threading.Thread(target=panel.run, args=(stop,), daemon=True)
        thread.start()
        for _ in range(50):
            try:
                if stat.S_ISSOCK(os.stat(self.path).st_mode):
                    break
            except FileNotFoundError:     # between the stale file's removal and the bind
                pass
            time.sleep(0.02)
        for _ in range(50):
            try:
                answer = panel_request(self.path, {"control": "status"})
                break
            except ConnectionRefusedError:      # bound, not yet listening
                time.sleep(0.02)
        self.assertEqual(answer["result"], "done")
        stop.set()
        thread.join(5)
        self.assertFalse(thread.is_alive())

    def test_no_answer_is_an_oserror(self):
        with self.assertRaises(OSError):
            panel_request(os.path.join(self.dir, "none.sock"), {"control": "status"})

    def test_several_requests_on_one_connection(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(2)
        sock.connect(self.path)
        sock.sendall(b'{"control": "status"}\n{"control": "key", "position": "RUN"}\n')
        data = b""
        while data.count(b"\n") < 2:
            data += sock.recv(4096)
        sock.close()
        first, second = [json.loads(line) for line in data.splitlines()]
        self.assertEqual(first["key"], "REMOTE")
        self.assertEqual(second, {"ok": True, "result": "done", "reason": None})
        self.assertEqual(self.plant.key, "RUN")


class RequestTests(PanelCase):
    def test_status(self):
        self.assertEqual(self.ask(control="status"),
                         {"ok": True, "result": "done", "reason": None, "key": "REMOTE", "cpu_switch": "RUN"})

    def test_the_key_and_the_cpu_switch(self):
        self.assertEqual(self.ask(control="key", position="PROGRAM", source_ip="198.51.100.7")["result"], "done")
        self.assertEqual(self.plant.key, "PROGRAM")
        self.assertEqual(self.ask(control="cpu", position="stop")["result"], "done")
        self.assertEqual((self.plant.cpu_switch, self.plant.mode), ("STOP", "STOP"))
        self.assertEqual(self.ask(control="status")["cpu_switch"], "STOP")
        calls = [c for c in self.plant.calls if c[0] == "panel" and c[1] != "status"]
        self.assertEqual(calls[0], ("panel", "key", None, "PROGRAM", "198.51.100.7"))
        self.assertEqual(calls[1], ("panel", "cpu", None, "STOP", None))

    def test_reset_and_bypass(self):
        self.assertEqual(self.ask(control="reset", sif="SIF-1"), {"ok": True, "result": "done", "reason": None})
        self.assertEqual(self.ask(control="bypass", sif="SIF-2", on=1)["result"], "done")
        self.assertEqual(self.plant.calls[-1][:4], ("panel", "bypass", "SIF-2", True))
        self.ask(control="bypass", sif="sif-2", on="0")
        self.assertEqual(self.plant.calls[-1][:4], ("panel", "bypass", "SIF-2", False))

    def test_refusals(self):
        self.ask(control="key", position="RUN")
        self.assertEqual(self.ask(control="bypass", sif="SIF-1", on=1),
                         {"ok": False, "result": "refused", "reason": "key in RUN"})
        self.assertEqual(self.ask(control="key", position="SIDEWAYS"),
                         {"ok": False, "result": "rejected", "reason": "bad request"})

    def test_bad_requests(self):
        for request in ({"control": "open"}, {"control": "key"}, {"control": "reset"},
                        {"control": "bypass", "sif": "SIF-1"}, {"control": "key", "position": 3}, ["status"]):
            with self.subTest(request=request):
                self.assertEqual(panel_request(self.path, request),
                                 {"ok": False, "result": "rejected", "reason": "bad request"})
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(2)
        sock.connect(self.path)
        sock.sendall(b"not json\n")
        self.assertEqual(json.loads(sock.recv(4096)), {"ok": False, "result": "rejected", "reason": "bad request"})
        sock.sendall(b"x" * 5000)
        self.assertEqual(json.loads(sock.recv(4096))["result"], "rejected")
        sock.close()
        self.assertEqual(self.ask(control="status")["result"], "done")


class WiringTests(unittest.TestCase):
    def test_sis_components_with_and_without_a_sis_section(self):
        cfg = copy.deepcopy(CFG)
        parts = main.sis_components(cfg, FakePlant(), Capture())
        self.assertEqual(sorted(parts), ["s7", "s7_historian", "sis_panel"])
        self.assertIsInstance(parts["s7"], S7Server)
        self.assertEqual(parts["s7"].port, 102)
        self.assertIsInstance(parts["sis_panel"], PanelServer)
        self.assertEqual(parts["sis_panel"].path, "/var/run/sis-01-panel.sock")
        historian = parts["s7_historian"]
        self.assertIsInstance(historian, S7Historian)
        self.assertEqual((historian.port, historian.source_port, historian.interval), (102, 47909, 30.0))
        self.assertEqual(historian.items, [("DB", 1, 0, 42), ("Q", None, 0, 2)])
        del cfg["sis"]
        self.assertEqual(main.sis_components(cfg, FakePlant(), Capture()), {})

    def test_build(self):
        from facility import config as fconfig
        from facility.plant import Plant
        if not hasattr(Plant, "sis_state"):
            self.skipTest("the plant has no SIS-01")
        cfg = fconfig.load(os.path.join(os.path.dirname(__file__), "..", "..", "config", "facility.yaml"))
        os.environ["FACILITY_LOG_DIR"] = tempfile.mkdtemp(prefix="sis-log-")
        self.addCleanup(shutil.rmtree, os.environ["FACILITY_LOG_DIR"], True)
        self.addCleanup(os.environ.pop, "FACILITY_LOG_DIR")
        c = main.build(cfg)
        self.addCleanup(c["bacnet_bridge"].client.close)
        self.addCleanup(c["bacnet_poller"].client.close)
        self.assertIsInstance(c["s7"], S7Server)
        self.assertIs(c["s7"].plant, c["plant"])
        self.assertIsInstance(c["sis_panel"], PanelServer)
        self.assertIsInstance(c["s7_historian"], S7Historian)
        trimmed = copy.deepcopy(cfg)
        del trimmed["sis"]
        trimmed["protocols"].pop("s7", None)
        for point in trimmed["points"]:
            point.pop("s7", None)
        fconfig.validate(trimmed)
        c = main.build(trimmed)
        self.addCleanup(c["bacnet_bridge"].client.close)
        self.addCleanup(c["bacnet_poller"].client.close)
        self.assertFalse({"s7", "sis_panel", "s7_historian"} & set(c))

    def test_start_and_stop(self):
        cfg = copy.deepcopy(CFG)
        directory = tempfile.mkdtemp(prefix="sis-wiring-")
        self.addCleanup(shutil.rmtree, directory, True)
        cfg["sis"]["panel_socket"] = os.path.join(directory, "panel.sock")
        plant = FakePlant(cfg)
        parts = main.sis_components(cfg, plant, Capture())
        server = parts["s7"]
        server.port = 0
        server.historian_port = free_port()
        historian = S7Historian(0, server.historian_port, 0.2, first_delay=0.0)
        stop = threading.Event()
        loop = asyncio.new_event_loop()
        loop_thread = threading.Thread(target=loop.run_until_complete,
                                       args=(main.serve_tcp([server], stop),), daemon=True)
        loop_thread.start()
        for _ in range(100):
            if server._server is not None:
                break
            time.sleep(0.02)
        historian.port = historian.client.port = server.port
        threads = [threading.Thread(target=parts["sis_panel"].run, args=(stop,), daemon=True),
                   threading.Thread(target=historian.run, args=(stop,), daemon=True)]
        for thread in threads:
            thread.start()
        for _ in range(100):
            if historian.reads >= 2 and os.path.exists(cfg["sis"]["panel_socket"]):
                break
            time.sleep(0.05)
        self.assertGreaterEqual(historian.reads, 2)
        self.assertEqual(panel_request(cfg["sis"]["panel_socket"], {"control": "status"})["key"], "REMOTE")
        events = [e for e in server.emitter.events if e["protocol"] == "s7"]
        self.assertEqual([e["operation"] for e in events][:3], ["connect", "setup_communication", "read_var"])
        self.assertTrue(all(e["actor"] == "historian" and e["simulated"] for e in events))
        self.assertEqual(sum(1 for e in events if e["operation"] == "connect"), 1)   # one connection
        stop.set()
        for thread in threads + [loop_thread]:
            thread.join(10)
            self.assertFalse(thread.is_alive())
        loop.close()
        self.assertFalse(os.path.exists(cfg["sis"]["panel_socket"]))


class HealthCheckTests(unittest.TestCase):
    """The container's health check opens port 102 only with a sis section."""

    def test_ports_with_and_without_a_sis_section(self):
        from facility import healthcheck
        cfg = copy.deepcopy(CFG)
        self.assertEqual(healthcheck.ports(cfg), [502, 102, 8084])
        del cfg["sis"]
        cfg["protocols"].pop("s7", None)
        self.assertEqual(healthcheck.ports(cfg), [502, 8084])

    def test_check_against_listening_ports(self):
        import yaml
        from facility import healthcheck
        listeners = []
        for _ in range(3):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            sock.listen(4)
            self.addCleanup(sock.close)
            listeners.append(sock.getsockname()[1])
        directory = tempfile.mkdtemp(prefix="sis-health-")
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, "facility.yaml")

        def write(cfg):
            with open(path, "w", encoding="utf-8") as handle:
                yaml.safe_dump(cfg, handle)

        modbus, s7, station = listeners
        write({"protocols": {"modbus": {"port": modbus}, "s7": {"port": s7}}, "hmi": {"port": station},
               "sis": {"device": "SIS-01"}})
        self.assertEqual(healthcheck.check(path=path), 0)
        write({"protocols": {"modbus": {"port": modbus}, "s7": {"port": free_port()}}, "hmi": {"port": station},
               "sis": {"device": "SIS-01"}})
        self.assertEqual(healthcheck.check(path=path), 1)      # SIS-01 not answering
        write({"protocols": {"modbus": {"port": modbus}, "s7": {"port": free_port()}}, "hmi": {"port": station}})
        self.assertEqual(healthcheck.check(path=path), 0)      # no sis section: 102 not checked
        self.assertEqual(healthcheck.check(path=os.path.join(directory, "missing.yaml")), 1)


if __name__ == "__main__":
    unittest.main()
