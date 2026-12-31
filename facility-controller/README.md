# facility-controller

The Olympus Mons branch around ATM-001 (the SpaceATM terminal on the banking container), as a separate
container: the plant room behind the ATM, the cash dispenser in its safe, and the camera over its fascia.
One simulated plant is exposed over Modbus/TCP (502), BACnet/IP (47808/udp), MQTT (1883) and S7comm
(102, the safety controller SIS-01), a plant monitoring station (a web HMI) on 8084 shows it live, and
every operation is logged to the `netbank_facility` SIEM stream. It is a training lab: nothing here controls anything real, and every interface is
unauthenticated by design. The top-level README has the full description.

## Build and run

Build from the repository root, so `config/` is in the context:

```bash
docker build -f facility-controller/Dockerfile -t gocortex-facility .
```

docker-compose and the Kubernetes manifest start it alongside the banking container. To try it alone,
keep the OT ports off your LAN: run it on an isolated network and talk to it from other containers on
that network, rather than publishing the ports.

```bash
docker network create --internal facility-lab
docker run -d --name facility --network facility-lab -v "$PWD/config:/app/config:ro" gocortex-facility
```

An internal network cannot publish ports. To open the monitoring station in a browser on the same
machine, use an ordinary network and publish the station's port on loopback only:

```bash
docker network create facility-view
docker run -d --name facility --network facility-view -p 127.0.0.1:8084:8084 \
  -v "$PWD/config:/app/config:ro" gocortex-facility
```

The image shares `config/` with the banking container (`logging.yaml` for shipping, `facility.yaml`
for the point map) and takes the same `LOG_*` environment variables.

## Processes

supervisord runs four programs: `mosquitto` (MQTT), `bacserv` (BACnet/IP), `facility` (the plant, the
Modbus server, SIS-01 with its S7comm server, its site historian and its cabinet's panel socket, the
bridges, the capture and the baseline traffic) and `hmi` (the monitoring station). The station is a
client of the other three, so stopping one of them shows up on its screen as a communication failure;
stopping `facility` takes PLC-01 and SIS-01 down together, as one process:

```bash
docker exec facility supervisorctl status
docker exec facility supervisorctl stop bacserv
docker exec facility supervisorctl start bacserv
```

supervisord's control socket is a Unix socket inside the container, readable by root only. The
station reads the process table through it for its protocols table and never starts or stops
anything. Beside it, SIS-01's cabinet panel socket (`sis.panel_socket`, `/var/run/sis-01-panel.sock`,
mode 0700, root only, never on the network) carries the cabinet's key, CPU switch and pushbuttons from
the station's cabinet front to SIS-01; it is the only way to turn SIS-01's key.

The container's health check, `python -m facility.healthcheck`, opens and closes the Modbus port, the
station's port and, when `config/facility.yaml` has a `sis` section, port 102, on the ports the config
gives them, sending nothing (SIS-01 does not log a connection that sends nothing and closes). A config
without SIS-01 (no `sis` section and none of its points: see Layout) has no port 102, and the container is
still healthy.

## Layout

| Path | What it is |
|------|------------|
| `facility/main.py`, `config.py` | Startup and wiring, and loading and validating `config/facility.yaml` |
| `facility/launch_bacserv.py` | Starts `bacserv` with the BACnet identity from `facility.yaml`, and each plant object's tag, label and engineering units |
| `bacnet/bacserv-facility.patch` | Applied to bacnet-stack 0.8.5 at build time, in `demo/` only (the vulnerable `src/` is untouched and the build checks it): the device and the plant's objects take their names, descriptions and units from the launcher, bacserv serves eighteen binary values and five analog values (MAX_BINARY_VALUES 18 and MAX_ANALOG_VALUES 5, matching `config.BACNET_TYPES`), and a symbol clash that zeroed every analog value's units is fixed |
| `facility/plant.py` | The shared model: points, the physics (the grid, the incoming breaker and the UPS, power, temperature, humidity, ATM-001's thermal shutdown, the UPS battery's temperature, runaway and vent, the plant room's smoke), the alarm panel and its zone types, SIS-01 (from `sis.py`) and its final elements, change listeners. Every number it uses is in `physics` and `timing` in `config/facility.yaml` |
| `facility/modbus_server.py`, `modbus_client.py` | Modbus/TCP server, written from the specification, and the client the station uses |
| `facility/bacnet.py`, `bacnet_bridge.py`, `bacnet_sniffer.py` | BACnet codec, the bridge into `bacserv`, and the request logger |
| `facility/mqtt.py`, `mqtt_bridge.py`, `mqtt_sniffer.py` | MQTT codec and client, the bridge to the broker, and the request logger |
| `facility/capture.py` | One passive packet capture feeding both sniffers (needs `NET_RAW`) |
| `facility/dispenser.py` | CDM-101, the cash dispenser in ATM-001's safe, driven by commands on the bus; it refuses while the UPS output is off or ATM-001's PC is in thermal shutdown |
| `facility/sis.py` | SIS-01's logic: its two safety functions (SIF-1, UPS battery over-temperature, 2oo3; SIF-2, plant room fire, 1oo2, with the suppression), channels, votes, delays, latches, resets, bypasses, forces, deviation, the key and the CPU switch, STOP and restarts, the LEDs, the heartbeat, the diagnostic buffer and the settings' signature. The plant owns it and scans it every tick; the battery and smoke physics are in `plant.py` |
| `facility/s7.py` | The S7 types, SIS-01's address map (DB1, DB2, DB100, I, Q, M), MC7 blocks, SZL records, raw analog counts and S7 times |
| `facility/s7_server.py` | SIS-01's S7comm server (ISO-on-TCP, port 102), written from public protocol knowledge, beside the Modbus server in the facility process. No authentication: what a client may do depends on SIS-01's key |
| `facility/s7_client.py` | The S7 client the station, the site historian (from loopback port 47909) and the tests use |
| `facility/sis_panel.py` | The cabinet's panel socket: the station's cabinet front turns SIS-01's key and CPU switch and presses its pushbuttons through it |
| `facility/healthcheck.py` | The container's health check |
| `facility/baseline.py` | Simulated normal activity: a BMS, a technician visit (through the service door; the first two hours after start, then every four) with SIS-01's repairs and proof test, the Mars grid's outages (the UPS fails over to battery and back), the fascia camera and its presence analytics |
| `facility/observer.py`, `events.py`, `shipper.py` | Events, the schema and shipping |
| `facility/supervisor_client.py` | Reads the process table from supervisord, for the station |
| `facility/hmi/collector.py` | The station's polling (SIS-01 over S7comm included), alarms (the routine ones in `hmi.self_clearing_alarms` leave the list when they return to normal; the rest wait for an acknowledgement), cross-check, journal and commands |
| `facility/hmi/server.py`, `hmi/static/` | The station's web server and page, with its SITE and SIS-01 displays; `POST /api/sis/panel` is SIS-01's cabinet front, with no login, like every station control |
| `tests/` | Unit tests (standard library and PyYAML) |

The point map is `config/facility.yaml`. It is validated on load, so a duplicate Modbus address, a
BACnet instance bacserv does not have, an S7 address outside its block or area, or two components on the
same port is an error at startup, not a surprise later. SIS-01 is optional: the facility runs without it
when the `sis` section is removed together with every point that has an `s7` block (validation refuses an
`s7` block with no `sis` section, so removing the section alone stops the facility process from starting
and the container goes unhealthy).

The container's own clients use fixed loopback source ports, which is how the request loggers tell
them apart from everyone else: 47900 to 47904 for the BACnet bridge, the simulated BMS, the camera and
the plant's MQTT client, 47905 to 47908 for the station's Modbus, BACnet, MQTT and S7 clients, and 47909
for SIS-01's simulated site historian. Traffic
from the simulated clients is logged with `simulated: true`; the plant's and the station's own polling
is not logged at all; the station's Modbus writes are logged with `actor: hmi`, and so are its alarms
(raised, cleared and acknowledged) and the service state changes it sees in supervisord.

## Tests

```bash
cd facility-controller
python3 -m unittest discover -s tests
```

They run on plain Python 3.9 or later and need only PyYAML; the S7 tests use the project's own S7
client, not python-snap7. They do not need Docker, but the image has
everything they need, so they can also run in it, with no network, from the repository root:

```bash
docker run --rm --network none -v "$PWD:/repo:ro" -w /repo/facility-controller gocortex-facility \
  python -X dev -m unittest discover -s tests
```

The network tests use loopback only, but they cannot see everything: `bacserv` and Mosquitto are faked, and some
faults appear only in the real container. After a change to the BACnet, MQTT, S7 or station code, run the
container on an isolated network and exercise it with real clients (pymodbus, the bacnet-stack tools,
`mosquitto_pub` and `mosquitto_sub`, and for S7 python-snap7 3.9.0 with its `s7` command, nmap's
`s7-info` script and tshark), and stop and start each program to check the station reports it.

## Changing the bacnet-stack pin

`bacserv` is bacnet-stack 0.8.5, pinned by commit in the Dockerfile. NVD lists only 0.8.5 as vulnerable
to CVE-2018-10238, which is why that version is used. If you change `BACNET_STACK_VERSION` or
`BACNET_STACK_COMMIT`, regenerate the SBOM, which is what makes the component visible to scanners:

```bash
python3 scripts/generate-runtime-sbom.py
```

The build is deliberately serial: the demo makefiles run `make clean` on the shared library, so a
parallel build races and fails at random. The code needs `-fcommon` to compile with a current gcc.

## Changing the base images and Python packages

Both `FROM` lines in the Dockerfile carry the digest of the image's multi-architecture index after the
tag, so linux/amd64 and linux/arm64 builds both resolve to a known image. To move one, read the new
index digest (the `Digest:` line at the top of the output) and replace the digest after the tag:

```bash
docker buildx imagetools inspect python:3.11-slim-bookworm
docker buildx imagetools inspect debian:bookworm-slim
```

`requirements.txt` is installed with `--require-hashes`, so a version change also needs the SHA-256 of
every file pip may choose: for PyYAML the CPython 3.11 manylinux wheels for x86_64 and aarch64 and the
source archive, for supervisor its wheel and source archive. PyPI lists them for each release, or
`pip download` the files for linux/amd64 and linux/arm64 and run `sha256sum` on them:

```bash
curl -s https://pypi.org/pypi/PyYAML/6.0.2/json | jq -r '.urls[] | "\(.digests.sha256)  \(.filename)"' \
  | grep -E 'cp311-cp311-manylinux_2_17_(x86_64|aarch64)|tar.gz'
curl -s https://pypi.org/pypi/supervisor/4.2.5/json | jq -r '.urls[] | "\(.digests.sha256)  \(.filename)"'
```

The build also checks that Mosquitto, which comes from Debian bookworm, is upstream 2.0.11; Debian's
security revisions of that version are accepted.
