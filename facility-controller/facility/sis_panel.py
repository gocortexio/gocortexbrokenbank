# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
SIS-01's cabinet front panel, wired to the facility process.

The key switch, the CPU's RUN/STOP switch and each function's RESET, BYPASS
and NORMAL pushbuttons are on the cabinet, not on the network: SIS-01 has no
network command for the key. The station's cabinet front reaches them through
this Unix socket (sis.panel_socket), readable by root only like supervisord's,
and the panel turns each request into Plant.sis_panel. The station also reads
the cabinet's own state here (the key's and the CPU switch's positions), which
is physical: a client over S7 cannot fake it.

One JSON object a line each way. A request:
  {"control": "status" | "key" | "cpu" | "reset" | "bypass",
   "position": "RUN" | "PROGRAM" | "REMOTE" (key) or "RUN" | "STOP" (cpu),
   "sif": "SIF-1" | "SIF-2" (reset, bypass), "on": 1 | 0 (bypass: BYPASS or NORMAL),
   "source_ip": the browser's address, "source_port": its port}
The answer: {"ok": bool, "result": "done" | "refused" | "rejected",
  "reason": str or None}, and for status "key" and "cpu_switch".

Nothing is logged here: the station logs hmi_panel, and the plant's changes are
state_change events (actor hmi, protocol local, the browser's address). A
status request changes nothing.
"""

import json
import logging
import os
import socket
import threading

LOG = logging.getLogger("facility.sis_panel")

CONTROLS = ("status", "key", "cpu", "reset", "bypass")
MAX_LINE = 4096
CLIENT_TIMEOUT = 2.0
MAX_CLIENTS = 8


def _truthy(value):
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "on", "yes")
    return bool(value)


class PanelServer:
    def __init__(self, plant, path, mode=0o700):
        self.plant = plant
        self.path = path
        self.mode = mode
        self.sock = None
        self._clients = threading.BoundedSemaphore(MAX_CLIENTS)

    # -- requests ----------------------------------------------------------------

    def handle(self, request):
        """The answer to one decoded request."""
        if not isinstance(request, dict) or request.get("control") not in CONTROLS:
            return {"ok": False, "result": "rejected", "reason": "bad request"}
        control = request["control"]
        source_ip = request.get("source_ip")
        if source_ip is not None and not isinstance(source_ip, str):
            source_ip = None
        sif, value = None, None
        if control in ("key", "cpu"):
            value = request.get("position")
            if not isinstance(value, str):
                return {"ok": False, "result": "rejected", "reason": "bad request"}
            value = value.upper()
        elif control in ("reset", "bypass"):
            sif = request.get("sif")
            if not isinstance(sif, str):
                return {"ok": False, "result": "rejected", "reason": "bad request"}
            sif = sif.upper()
            if control == "bypass":
                if "on" not in request:
                    return {"ok": False, "result": "rejected", "reason": "bad request"}
                value = _truthy(request["on"])
        result, reason = self.plant.sis_panel(control, sif=sif, value=value, actor="hmi",
                                              protocol="local", source_ip=source_ip,
                                              simulated=False)
        answer = {"ok": result == "done", "result": result, "reason": None}
        if control == "status" and isinstance(reason, dict):
            answer["key"] = reason.get("key")
            answer["cpu_switch"] = reason.get("cpu_switch")
        elif isinstance(reason, str):
            answer["reason"] = reason
        return answer

    def handle_line(self, line):
        try:
            request = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return {"ok": False, "result": "rejected", "reason": "bad request"}
        try:
            return self.handle(request)
        except Exception:  # the cabinet must not take the plant down
            LOG.exception("panel request failed")
            return {"ok": False, "result": "rejected", "reason": "bad request"}

    # -- the socket --------------------------------------------------------------

    def bind(self):
        """Create the socket, root only (mode 0700), in place of any stale one."""
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o077)
        try:
            sock.bind(self.path)
        finally:
            os.umask(old)
        os.chmod(self.path, self.mode)
        sock.listen(8)
        sock.settimeout(0.5)
        self.sock = sock
        return sock

    def _serve_client(self, conn):
        try:
            conn.settimeout(CLIENT_TIMEOUT)
            buffer = b""
            while True:
                try:
                    chunk = conn.recv(1024)
                except socket.timeout:
                    return
                if not chunk:
                    return
                buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    if line.strip():
                        answer = self.handle_line(line)
                        conn.sendall(json.dumps(answer).encode("utf-8") + b"\n")
                if len(buffer) > MAX_LINE:
                    answer = {"ok": False, "result": "rejected", "reason": "bad request"}
                    conn.sendall(json.dumps(answer).encode("utf-8") + b"\n")
                    return
        except OSError:
            pass
        finally:
            conn.close()
            self._clients.release()

    def run(self, stop):
        """Serve until stop, a threading.Event, is set."""
        sock = self.sock or self.bind()
        try:
            while not stop.is_set():
                try:
                    conn, _ = sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if stop.is_set():
                        break
                    raise
                if not self._clients.acquire(blocking=False):
                    conn.close()
                    continue
                threading.Thread(target=self._serve_client, args=(conn,), name="sis-panel-client",
                                 daemon=True).start()
        finally:
            sock.close()
            self.sock = None
            try:
                os.unlink(self.path)
            except OSError:
                pass


def panel_request(path, request, timeout=2.0):
    """Send one request to the cabinet panel and return its answer (a dict).
    OSError if the socket does not answer."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(path)
        sock.sendall(json.dumps(request).encode("utf-8") + b"\n")
        buffer = b""
        while b"\n" not in buffer:
            chunk = sock.recv(4096)
            if not chunk:
                raise OSError("the cabinet panel closed the connection")
            buffer += chunk
            if len(buffer) > MAX_LINE:
                raise OSError("the cabinet panel's answer is too long")
    finally:
        sock.close()
    try:
        answer = json.loads(buffer.split(b"\n", 1)[0].decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise OSError("the cabinet panel's answer is not JSON")
    if not isinstance(answer, dict):
        raise OSError("the cabinet panel's answer is not an object")
    return answer
