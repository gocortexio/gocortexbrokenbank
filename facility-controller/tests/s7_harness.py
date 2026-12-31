# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What the S7 server's tests share: the shipped config, a fake plant with
SIS-01's interface, the server on loopback in its own event loop, raw sockets
and an event capture."""

import asyncio
import copy
import os
import socket
import struct
import threading
import time
import zlib

import yaml

from facility import config as fconfig
from facility import s7
from facility.events import Emitter
from facility.s7_client import S7Client
from facility.s7_server import S7Server

REPO_CONFIG = os.path.join(os.path.dirname(__file__), "..", "..", "config", "facility.yaml")
KEYS = ["RUN", "PROGRAM", "REMOTE"]


def raw_config():
    with open(REPO_CONFIG, "r", encoding="utf-8") as handle:
        cfg = yaml.safe_load(handle)
    fconfig.apply_defaults(cfg)
    return cfg


CFG = raw_config()


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class Capture(Emitter):
    """Every event as the emitter builds it (all of events.FIELDS), kept."""

    def __init__(self):
        super().__init__(stdout=False)
        self.events = []
        self._capture_lock = threading.Lock()

    def emit(self, event_type, **fields):
        event = self.build(event_type, **fields)
        with self._capture_lock:
            self.events.append(event)
        return event

    def of(self, operation=None, protocol="s7"):
        with self._capture_lock:
            return [e for e in self.events if e["protocol"] == protocol
                    and (operation is None or e["operation"] == operation)]

    def clear(self):
        with self._capture_lock:
            self.events.clear()


class FakePlant:
    """SIS-01 as Plant's interface shows it to the S7 server, kept small: the
    key, the CPU switch and mode, DB100 in work and load memory, the DB2
    commands, a scan count and a diagnostic buffer. The server's own rules are
    what the tests check; the plant's logic is tested in test_sis.py."""

    def __init__(self, cfg=None):
        cfg = cfg or CFG
        self.sis = cfg["sis"]
        self.map = s7.S7Map(cfg["points"], self.sis)
        self.lock = threading.RLock()
        self.values = {p["name"]: p["default"] for p in cfg["points"] if p.get("s7")}
        self.field = {name: self.values[name] for name in self.map.raw}
        self.db100 = [n for n, loc in self.map.points.items() if loc.area == "DB" and loc.db == 100]
        self.load = {n: self.values[n] for n in self.db100}
        self.key, self.mode, self.cpu_switch = "REMOTE", "RUN", "RUN"
        self.scan = 0
        self.diagnostic = []
        self.mode_event, self.mode_time = 0x4302, time.time()
        self.db100_time = s7.parse_program_date(self.sis["program_date"])
        self.calls = []

    def _diag(self, event, info1=0, info2=0):
        self.diagnostic.insert(0, {"id": event, "info1": info1, "info2": info2, "time": time.time()})

    def _mode(self, mode, event, info1=0):
        self.mode, self.mode_event, self.mode_time = mode, event, time.time()
        self._diag(event, info1)

    def signature(self):
        with self.lock:
            image = self.map.images(self.values)[("DB", 100)]
            return zlib.crc32(bytes(image[:28]))

    def sis_state(self):
        with self.lock:
            values = dict(self.values)
            values["sis_key"] = KEYS.index(self.key)
            values["sis_signature"] = self.signature()
            values["sis_heartbeat"] = self.scan & 0xFFFF
            if self.mode != "RUN":
                for name, loc in self.map.points.items():
                    if loc.area == "Q":
                        values[name] = 0
            forced = any(values[n] for n in ("tt301a_force", "tt301b_force", "tt301c_force",
                                             "tt401_force", "at401_force"))
            leds = {"SF": (0, 0), "BF1": (0, 0), "FRCE": (1 if forced else 0, 0),
                    "RUN": {"RUN": (1, 0), "STARTUP": (1, 1), "STOP": (0, 0)}[self.mode],
                    "STOP": (0, 0) if self.mode == "RUN" else (1, 0)}
            return {"mode": self.mode, "key": self.key, "cpu_switch": self.cpu_switch,
                    "scan": self.scan, "leds": leds, "mode_event": self.mode_event,
                    "mode_time": self.mode_time, "signature": values["sis_signature"],
                    "approved_signature": 0x0952ADB6, "diagnostic": [dict(e) for e in self.diagnostic],
                    "values": values, "field": dict(self.field),
                    "load_memory": dict(self.load), "db100_time": self.db100_time}

    def sis_write(self, values, actor="external", protocol="s7", source_ip=None, simulated=False):
        with self.lock:
            self.calls.append(("write", dict(values), actor, source_ip))
            results = {}
            for name, value in values.items():
                if self.key == "RUN":
                    results[name] = "key"
                elif name in self.db100:
                    self.values[name] = value
                    results[name] = "ok"
                elif name in ("sif1_reset", "sif2_reset"):
                    if not value:
                        results[name] = "same"
                    elif self.mode != "RUN":
                        results[name] = "refused"
                    else:
                        results[name] = "refused"
                        self.values["sis_command_result"] = 3       # not tripped
                elif name in ("sif1_bypass", "sif2_bypass"):
                    if value == self.values[name]:
                        results[name] = "same"
                    elif value and self.mode != "RUN":
                        results[name] = "refused"
                    else:
                        self.values[name] = value
                        results[name] = "ok"
                elif name == "sis_command_result":
                    results[name] = "readonly"
                else:
                    results[name] = "unknown"
            return results

    def sis_download(self, values, actor="external", protocol="s7", source_ip=None, simulated=False):
        with self.lock:
            self.calls.append(("download", values and dict(values), actor, source_ip))
            if values is None:
                self._diag(0xA244)
                return "bad"
            if self.key != "PROGRAM":
                self._diag(0xA244)
                return "key"
            self.values.update(values)
            self.load = dict(values)
            self.db100_time = time.time()
            self._diag(0xA243, 0, self.signature())
            return "ok"

    def sis_control(self, request, actor="external", protocol="s7", source_ip=None, simulated=False):
        with self.lock:
            self.calls.append(("control", request, actor, source_ip))
            if self.key != "PROGRAM":
                return "key"
            if request == "stop":
                if self.mode == "STOP":
                    return "already"
                self._mode("STOP", 0x4304)
                return "ok"
            if self.cpu_switch == "STOP":
                return "switch"
            if self.mode != "STOP":
                return "already"
            if request == "cold":
                self.values.update(self.load)
            self._mode("STARTUP", 0x4301, 3 if request == "cold" else 1)
            return "ok"

    def sis_panel(self, control, sif=None, value=None, actor="hmi", protocol="local",
                  source_ip=None, simulated=False):
        with self.lock:
            self.calls.append(("panel", control, sif, value, source_ip))
            if control == "status":
                return "done", {"key": self.key, "cpu_switch": self.cpu_switch}
            if control == "key" and value in KEYS:
                if value != self.key:
                    self.key = value
                    self._diag(0xA241, KEYS.index(value))
                return "done", None
            if control == "cpu" and value in ("RUN", "STOP"):
                self.cpu_switch = value
                if value == "STOP" and self.mode != "STOP":
                    self._mode("STOP", 0x4303)
                elif value == "RUN" and self.mode == "STOP":
                    self._mode("STARTUP", 0x4301, 1)
                return "done", None
            if control in ("reset", "bypass") and sif in ("SIF-1", "SIF-2"):
                if control == "bypass" and value and self.key == "RUN":
                    return "refused", "key in RUN"
                return "done", None
            return "rejected", "bad request"

    def tick(self):
        with self.lock:
            if self.mode == "STARTUP":
                self._mode("RUN", 0x4302)
            elif self.mode == "RUN":
                self.scan += 1


class Harness:
    """The S7 server on 127.0.0.1 in an event loop of its own."""

    def __init__(self, plant=None, cfg=None, server_class=S7Server, **attrs):
        self.cfg = copy.deepcopy(cfg or CFG)
        self.plant = plant if plant is not None else FakePlant(self.cfg)
        self.events = Capture()
        self.server = server_class(self.plant, self.cfg["protocols"]["s7"], self.cfg["sis"],
                                   self.cfg["points"], self.events, port=0)
        self.server.hmi_port = free_port()
        self.server.historian_port = free_port()
        for key, value in attrs.items():
            setattr(self.server, key, value)
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, name="s7-test-loop", daemon=True)
        self.thread.start()
        self.call(self.server.start("127.0.0.1"))
        self.port = self.server.port
        self._clients = []
        self._socks = []

    def call(self, coro, timeout=10):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout)

    def client(self, connect=True, **kwargs):
        kwargs.setdefault("timeout", 3.0)
        client = S7Client("127.0.0.1", self.port, **kwargs)
        self._clients.append(client)
        if connect:
            client.connect()
        return client

    def station(self, **kwargs):
        return self.client(source_port=self.server.hmi_port, **kwargs)

    def historian(self, **kwargs):
        return self.client(source_port=self.server.historian_port, connection_type=3, **kwargs)

    def raw(self, source_port=0):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(3.0)
        if source_port:
            sock.bind(("127.0.0.1", source_port))
        sock.connect(("127.0.0.1", self.port))
        self._socks.append(sock)
        return sock

    def close(self):
        for client in self._clients:
            client.close()
        for sock in self._socks:
            try:
                sock.close()
            except OSError:
                pass
        try:
            self.call(self.server.stop(), timeout=15)
            self.call(self._drain(), timeout=15)
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(5)
            self.loop.close()

    @staticmethod
    async def _drain():
        """Let every task the server left finish, so the loop stops clean."""
        current = asyncio.current_task()
        tasks = [t for t in asyncio.all_tasks() if t is not current]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)


# -- raw ISO-on-TCP --------------------------------------------------------------

def send_tpkt(sock, payload):
    sock.sendall(s7.tpkt(payload))


def recv_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def recv_tpkt(sock):
    """A TPKT's payload, or None at the end of the stream."""
    header = recv_exact(sock, 4)
    if header is None:
        return None
    length = struct.unpack(">H", header[2:4])[0]
    return recv_exact(sock, length - 4)


def closed_with_fin(sock, timeout=3.0):
    """True if the server's side ends with an end of file (FIN), False if it
    resets the connection; AssertionError if it stays open."""
    sock.settimeout(timeout)
    try:
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                return True
    except ConnectionResetError:
        return False
    except socket.timeout:
        raise AssertionError("the server did not close the connection")


def cotp_connect(sock, called=0x0102, calling=0x0100, tpdu=0x0A, src_ref=0x0001):
    """Send a CR; the CC's payload, or None if the server closed instead."""
    send_tpkt(sock, s7.cotp_cr(src_ref, calling, called, tpdu))
    return recv_tpkt(sock)


def send_pdu(sock, pdu, room=1021):
    for at in range(0, len(pdu), room):
        send_tpkt(sock, s7.cotp_dt(pdu[at:at + room], last=at + room >= len(pdu)))


def recv_pdu(sock):
    """(the PDU, [the EOT flag of each DT]) or (None, flags) at the end of the
    stream."""
    data, flags = b"", []
    while True:
        tpdu = recv_tpkt(sock)
        if tpdu is None:
            return None, flags
        flags.append(bool(tpdu[2] & s7.COTP_EOT))
        data += tpdu[3:]
        if flags[-1]:
            return data, flags


def setup(sock, pdu=480, jobs=1, ref=1):
    send_pdu(sock, s7.s7_pdu(s7.ROSCTR_JOB, ref, struct.pack(">BBHHH", 0xF0, 0, jobs, jobs, pdu)))
    answer, _ = recv_pdu(sock)
    return s7.parse_pdu(answer)


def connected(harness, called=0x0102, tpdu=0x0A, pdu=480, source_port=0):
    sock = harness.raw(source_port)
    cc = cotp_connect(sock, called=called, tpdu=tpdu)
    assert cc is not None and cc[1] == s7.COTP_CC, cc
    setup(sock, pdu)
    return sock


def exchange(sock, rosctr, param, data=b"", ref=7, room=1021):
    send_pdu(sock, s7.s7_pdu(rosctr, ref, param, data), room)
    answer, _ = recv_pdu(sock)
    return None if answer is None else s7.parse_pdu(answer)


def read_param(*items):
    """A read var parameter: items (transport size, count, db, area code, address)."""
    return bytes([0x04, len(items)]) + b"".join(s7.item_spec(*i) for i in items)


def write_request(*items):
    """(param, data) of a write var: items (transport size, count, db, area,
    address, data transport size, length, data)."""
    param = bytes([0x05, len(items)]) + b"".join(s7.item_spec(*i[:5]) for i in items)
    data = b""
    for n, item in enumerate(items):
        payload = item[7]
        data += struct.pack(">BBH", 0, item[5], item[6]) + payload
        if len(payload) % 2 and n < len(items) - 1:
            data += b"\x00"
    return param, data


def read_items(answer):
    """[(return code, transport size, length, data)] of a read var answer."""
    count, data, at, out = answer.param[1], answer.data, 0, []
    for n in range(count):
        code, ts, length = struct.unpack(">BBH", data[at:at + 4])
        size = s7.data_byte_count(ts, length) if ts else 0
        out.append((code, ts, length, data[at + 4:at + 4 + size]))
        at += 4 + size + (1 if size % 2 and n < count - 1 else 0)
    assert at == len(data), (at, len(data))
    return out


def ud_request(sock, group, sub, payload=b"", ref=9, sequence=0, follow_up=False):
    """A Userdata request; (parameter fields, data return code, transport
    size, payload) of its answer."""
    if follow_up:
        param = s7.userdata_param(group, sub, sequence, method=s7.UD_ANSWER_METHOD)
        data = b"\x0a\x00\x00\x00"
    else:
        param = s7.userdata_param(group, sub, sequence)
        data = (s7.data_item(0xFF, 0x09, payload, len(payload)) if payload else b"\x0a\x00\x00\x00")
    answer = exchange(sock, s7.ROSCTR_USERDATA, param, data, ref)
    fields = s7.parse_userdata_param(answer.param)
    code, ts, length = struct.unpack(">BBH", answer.data[:4])
    return fields, code, ts, answer.data[4:4 + length], answer


def szl(sock, szl_id, index=0, ref=9):
    return ud_request(sock, s7.UD_SZL, 0x01, struct.pack(">HH", szl_id, index), ref)


def pi_param(service, argument=b""):
    return (bytes([0x28, 0, 0, 0, 0, 0, 0, 0xFD]) + struct.pack(">H", len(argument)) + argument
            + bytes([len(service)]) + service)


STOP_PARAM = bytes.fromhex("29000000000009") + b"P_PROGRAM"
WARM_PARAM = pi_param(b"P_PROGRAM")
COLD_PARAM = pi_param(b"P_PROGRAM", b"C ")
GARB_PARAM = pi_param(b"_GARB")
MODU_PARAM = pi_param(b"_MODU", b"EP")
INSE_PARAM = pi_param(b"_INSE", b"0A00100P")
DELE_PARAM = pi_param(b"_DELE", b"0A00100P")
# python-snap7 3.9's delete, in its own layout
SNAP7_DELE_PARAM = bytes([0x28, 0, 0, 0, 0, 0, 8, 5, 0]) + b"4100100P" + b"_DELE"


def download_request_param(name=b"_0A00100P", load=126, mc7=54):
    sizes = b"1" + ("%06d%06d" % (load, mc7)).encode("ascii")
    return bytes([0x1A, 0, 1, 0, 0, 0, 0, 0, len(name)]) + name + bytes([len(sizes)]) + sizes


def db100_block(plant_values, **changes):
    values = dict(plant_values, **changes)
    m = s7.S7Map(CFG["points"], CFG["sis"])
    body = bytes(m.images(values)[("DB", 100)])
    return s7.build_block("DB", 100, body, "MIC", "SIS2000", "SAFE_PAR", 0)


def download(sock, block, number=100, pdu=480):
    """The client's side of the reversed exchange python-snap7 carries out:
    request download, answer SIS-01's download block jobs with parts, then
    its download ended. Returns (the request's answer, [SIS-01's jobs])."""
    name = b"_0A%05dP" % number
    answer = exchange(sock, s7.ROSCTR_JOB, download_request_param(name, len(block), len(block) - 72),
                      ref=3)
    jobs = []
    if answer.error:
        return answer, jobs
    offset, room = 0, pdu - 18
    while True:
        raw, _ = recv_pdu(sock)
        jobs.append(raw)
        job = s7.parse_pdu(raw)
        if job.param[0] == 0x1C:
            send_pdu(sock, s7.s7_pdu(s7.ROSCTR_ACK_DATA, job.ref, b"\x1c"))
            return answer, jobs
        part = block[offset:offset + room]
        offset += len(part)
        last = offset >= len(block)
        send_pdu(sock, s7.s7_pdu(s7.ROSCTR_ACK_DATA, job.ref, bytes([0x1B, 0 if last else 1]),
                                 struct.pack(">HH", len(part), 0x00FB) + part))
