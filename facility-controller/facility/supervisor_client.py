# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Reads the state of the container's services from supervisord.

supervisord serves its XML-RPC interface on a Unix socket inside the container
only (see supervisord.conf); it is never exposed on the network. The plant
monitoring station calls getAllProcessInfo through it to show, on its
diagnostics panel, whether mosquitto, bacserv and the plant process are running,
stopped, restarting or have given up. Read-only: nothing here starts or stops a
process.
"""

import http.client
import socket
import xmlrpc.client

DEFAULT_SOCKET = "/var/run/supervisor.sock"


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._path)
        except OSError:
            sock.close()
            raise
        self.sock = sock


class _UnixTransport(xmlrpc.client.Transport):
    def __init__(self, path, timeout):
        super().__init__()
        self._path = path
        self._timeout = timeout

    def make_connection(self, host):
        return _UnixConnection(self._path, self._timeout)


def process_info(path=DEFAULT_SOCKET, timeout=2.0):
    """One dict per supervised program: name, state (RUNNING, STARTING,
    BACKOFF, STOPPED, EXITED, FATAL, ...), pid, description and uptime in
    seconds. Raises OSError or xmlrpc.client.Error when supervisord cannot be
    reached."""
    proxy = xmlrpc.client.ServerProxy("http://localhost", transport=_UnixTransport(path, timeout))
    result = []
    for info in proxy.supervisor.getAllProcessInfo():
        start, now = info.get("start") or 0, info.get("now") or 0
        result.append({
            "name": str(info.get("name", "")),
            "state": str(info.get("statename", "UNKNOWN")),
            "pid": int(info.get("pid") or 0),
            "description": str(info.get("description", "")),
            "uptime": max(0, now - start) if info.get("statename") == "RUNNING" and start else 0,
        })
    return sorted(result, key=lambda p: p["name"])
