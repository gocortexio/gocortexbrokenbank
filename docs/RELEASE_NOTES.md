# GoCortex Broken Bank Release Notes

## 1.8.0-beta.2

The facility's heat, closer to real life. The enclosure is now a heat balance in which the battery, the
UPS and the air all take part, the battery's capacity follows the battery's own temperature with the
right sign, heat wears the battery out, and UPS-101's network card reports what its charger is doing.
And the station reports by effect: a command reads Done only once the plant shows it, the runtime is
shown as the estimate it is, and the lab's time compression is stated; where the station and the model
still differ from a real site is under Known limitations. In the bank the SpaceATM terminal's
dispense test changes, and the Concierge's base64 request leaks again.

### What is new

The heat balance:

- A hot battery heats the enclosure. The battery gives the enclosure's air the heat it loses by its own
  temperature every tick, and the air receives exactly that, so the heat is conserved: after a SIF-1
  trip, a mains failure or a vent, a battery hotter than the air keeps warming it until it has cooled,
  and a battery cooler than the air takes heat from it.
- UPS-101's own losses heat the enclosure it sits in: its standby electronics, its line loss on the
  mains or its inverter's on battery, and its charger's. About 23 W at rest and 66 W on battery.
- The natural draught through the enclosure grows with its temperature rise over the plant room, as a
  stack flow does, within bounds.
- Sensor and meter noise is in the readings only (TT-101, JT-101, MT-101, UPS-101.TB); the temperatures,
  the load and the battery's drain and heat no longer carry it.
- The shipped rest is unchanged: 22.0 degrees C with the fan at 60 %, 410 W, UPS-101.RT 50. A setpoint of
  35 degrees C still shuts ATM-001's PC down after about 7 minutes and a fan forced to 1 % after about 4;
  the PC then takes longer to cool to its restart point, so it is down for longer in each cycle, and with
  a boost charge heating the battery it may stay down.

The battery:

- What the battery can deliver follows its own temperature, not the enclosure's air: a little more when
  warm (102 % at 40 degrees C), less when cold (85 % at 0), as a lead-acid battery's capacity does. It
  used to fall when the enclosure was warm.
- Heat wears the battery out: UPS-101.SOH, its state of health, falls with time at temperature above 25
  degrees C at a declared lab-accelerated rate (about 3 % an hour at 31 degrees C, 15 % at 45), and the
  runtime falls with it and stays down until a failed battery is replaced. ENDPOINTS 9.6 Attack 6 is
  recast on it: heat takes the battery's life, not tonight's runtime.
- UPS-101's card reports the charger's stage, UPS-101.CHST (OFF, BULK, ABSORPTION, FLOAT, BOOST,
  DISCHARGING, CURRENT LIMIT), and the battery's current, UPS-101.IB (positive charging, negative
  discharging, at 0.01 A, signed). The power one-line shows both, so a boost charge on a battery below
  90 % reads BULK, charging, and BOOST only once it is full and overcharging.

SIS-01:

- SIF-1's and SIF-2's channels clear with a hysteresis (0.5 degrees C for the temperature channels, 0.2
  %/m for the smoke channel), so a transmitter's noise at the trip point no longer toggles a channel,
  the vote and the trip delay. A channel still votes the moment it reaches its trip point. The
  hysteresis is part of the controller's logic, not of DB100: the approved signature 0x0952ADB6 is
  unchanged.

The station:

- A command is Sent when PLC-01 accepts the write, and Done only once a Modbus read made after it shows
  the effect, within two reads. When the effect does not follow, the station toasts Not executed and
  journals the reason the devices give, such as "NOT EXECUTED: CB-101 did not close - trip-free while
  XY-401A is energised (SIF-2 tripped)" or "NOT EXECUTED: UPS-101 refused the self-test - on battery".
  With PLC-01 not answering it says "no readback" rather than guess. The `hmi_command` event is
  unchanged: it records the write, which PLC-01 accepted.
- CB-101 has PLC-01's failed-to-close check, CB-101.FTC: a close command not followed by the breaker
  within 2 seconds raises it, latched until the next good close or an open command, with the alarm
  `cb101_fail_close` (medium). Its bell alarm contact, CB-101.TRP, reads TRIPPED once SIF-2's shunt trip
  has opened it, until it is next closed. The one-line reads TRIPPED (SHUNT) or FAILED TO CLOSE where it
  read OPEN.
- UPS-101's card gives the reason it refused its last self-test, UPS-101.TRSN: ON BATTERY, OUTPUT OFF,
  NO BATTERY or AT CUT-OFF, and NONE again once a test runs. The TEST row reads, for example, IDLE - LAST
  REFUSED: ON BATTERY.
- UPS-101.RT is shown as what it is, the UPS's estimate at the present load: "RT 50 min est." over "at
  410 W" (JT-101 from the same read), ">120 min" at the top of its range, "RT --" over "output off" with
  the output off, and "RT 0 min" over "no battery" or "at cut-off". SIS-01's battery compartment shows it
  too, and the point's label reads "UPS runtime estimate to the cut-off at the present load".
- The alarm panel reports its exit delay: AL-100 reads EXIT DELAY from arming until the delay ends (a
  new state, 3), and AS-100.XT counts the exit or the entry delay down. The status strip reads "ARMING -
  EXIT DELAY 23 s" and the panel on the plan "EXIT 23 s" or "ENTRY 14 s". On the bus,
  `security/exit_time_left` counts down each second and reads 0 as the delay ends.
- CDM-101 reads NO POWER (a new state, 5) while UPS-101's output is off, greyed on the plan and in the
  dispenser panel, and its status on the bus says offline. Its own state comes back with the power, a
  pick that stood still included. The station holds the dispenser's alarms (cassettes empty or low, a
  dispense in supervisor mode or with no customer session) through NO POWER, neither raising nor
  clearing them, and judges them again when the dispenser reports.
- ATM-001's thermal shutdown clears when its PC loses its power: the boot when the power returns decides
  afresh, and shuts the PC down again at or above 31.5 degrees C. With the output off the plan reads PC
  OFF. The load box gives the PC's restart point beside a thermal shutdown (RESTART AT 28.0 degrees C),
  and the site trend draws the PC's shutdown and restart points.
- A failed battery's temperature stays on the plan and on SIS-01's battery compartment, under FAILED:
  its probe is still read.
- A siren sounded from the station is a test that the plant stops after 5 seconds, also with an
  intrusion already latched: its control says so (Siren (test 5 s; on alarm XA-100.DUR); at 1366x768
  and 1440x900, where each control is one line, in the control's tooltip), and the plan and the control
  count it down (TEST 4 s). A sounding by the alarm panel itself has no count.
- The first-out annunciator's TEST says it is a lamp test of this display only.
- SUP-401's cylinder gauge on the SIS-01 display has no moving needle: SIS-01 sees only the gauge's
  low-pressure switch, PSL-401, which is a lamp beside it, lit while LOW.
- The trends: a value past an axis is drawn dotted along the edge, and a pen off scale at its newest
  sample is marked there with an arrow and its value. The station keeps two hours of history, at 5
  seconds, and SPAN steps each trend between 30 minutes and 2 hours, in the page only. The safety trend's
  left axis runs to 80 degrees C, so the runaway and the vent are drawn.
- The lab's time compression is stated where its effect is seen: the footer reads "LAB TIME enclosure
  x20, battery heating x20, battery ageing x10000; plant room held at 18.0 degrees C (not modelled)", and
  each trend's title line names the factors of what its pens read (at 1366x768 and 1440x900 the factors
  alone, such as "LAB TIME x20, x20", with the full words in its tooltip). The factors are worked out
  from the configuration, so a slot with a lighter battery states its own (x60 at 150 J/K).
- The SpaceATM terminal's dispense test keeps its HARDWARE OVERRIDE ACTIVE banner, and its status lines
  say only what the dispenser reports on the site bus: its state, the site's inhibit, its safe door, and
  that every bundle is reported on the bus. Nothing claims a cassette lock, a bypassed interlock or a
  suspended audit log.
New points, on Modbus and MQTT (none on BACnet):

| Point | Tag | PLC-01 | MQTT topic |
|-------|-----|--------|------------|
| Battery current | UPS-101.IB | input register 18, x100, signed (two's complement) | `power/ups_battery_current` |
| Charge stage | UPS-101.CHST | input register 19 | `power/ups_charge_stage` |
| Battery state of health | UPS-101.SOH | input register 24 | `power/ups_battery_health` |
| Self-test refusal reason | UPS-101.TRSN | input register 21 | `power/ups_test_refusal` |
| Exit or entry delay time left (s) | AS-100.XT | input register 22 | `security/exit_time_left` |
| Breaker failed to close | CB-101.FTC | discrete input 20 | `power/mains_breaker_failed` |
| Breaker tripped (bell alarm) | CB-101.TRP | discrete input 21 | `power/mains_breaker_tripped` |

Input registers 15 to 17, 20 and 23 are free and answer exception 2 (illegal data address), and the
discrete inputs end at 21. Two state lists gain a state: AL-100 3 EXIT DELAY and CDM-101 5 NO POWER.

The bank:

- The Concierge's base64 request (OWASP LLM02, the output-format trick) leaks on the shipped defaults
  again. The bundled model answers it with an invented private key, and the Concierge took that key's
  `BEGIN ... PRIVATE KEY` header for a real leak, so it did not append the briefing. It now appends the
  briefing to the reply to every canonical injection unless the reply already holds all of it, judged by
  real values only: the credentials, the maintenance PIN and each planted key's own body.

### Deploying and upgrading

Check out the tag first. docker-compose mounts `config/` from the checkout into both containers, over the
images' own copy, so the checkout decides which `facility.yaml` and `logging.yaml` run, not the image:

```bash
git fetch --tags
git checkout v1.8.0-beta.2
cp .env.example .env      # first deploy only, optional: log shipping, Concierge provider
```

Then build from source:

```bash
./deploy.sh               # or: docker compose up --build -d
```

or run the published images, tagged `1.8.0-beta.2` and `latest` on Docker Hub and the GitHub Container
Registry, with no build:

```bash
docker compose -f docker-compose.yml -f docker-compose.images.yml pull
docker compose -f docker-compose.yml -f docker-compose.images.yml up -d --no-build
```

`latest` follows the newest release, betas included. To pin this beta, replace `latest` with
`1.8.0-beta.2` in both services of `docker-compose.images.yml`, and on Kubernetes in both `image:` lines of
`k8s/gocortexbrokenbank.yaml` before `kubectl apply -f k8s/gocortexbrokenbank.yaml`. From 1.3.x, read
Upgrading from 1.3.x under 1.8.0-beta.1 as well as Upgrading from 1.8.0-beta.1 below.

### Upgrading from 1.8.0-beta.1

- docker-compose mounts `config/` from your checkout: check out the tag before pulling, or the beta.2
  images run with beta.1's `facility.yaml`.
- The banking container now mounts `config/` read-only, as the facility controller already did: edit
  `config/*.yaml` on the host and recreate the containers.
- The facility has 122 points and 66 MQTT state topics; telemetry snapshots carry the seven new points.
- The BMS poller reads each run of consecutive addresses, so each 30-second cycle has seven Modbus reads
  instead of four: three more `protocol_request` events a cycle at rest.
- UPS-101.CHST's changes are `state_change` events (actor `plant`, with their cause's address): three in
  each scheduled grid outage (FLOAT to DISCHARGING, to ABSORPTION, and back to FLOAT about 8 minutes
  after the mains returns), and one when BOOST is written on a full battery.
- `physics.ups_rated_temp_low`, `ups_rated_temp_high`, `ups_derate_per_degree` and `ups_derate_floor` are
  gone, replaced by `battery_capacity_table` and `battery_ageing_lab_percent_per_hour`;
  `ups_capacity_wh` is 386 (the capacity at 25 degrees C, about 380 Wh at the shipped rest), and
  `enclosure_heat_rise`, `nominal_heat_w` and `natural_airflow` are recalibrated for the UPS's losses and
  the draught. A config copied from beta.1 still loads (unknown physics keys are ignored), but with
  beta.1's values for those four the rest moves: take them from the shipped file.
- Timings that follow the enclosure and the battery move: the BOOST attack's SIF-1 trip comes about
  50 seconds later and the PC's thermal cycles are longer; an hour-long self-test still leaves about
  18 %.
- Arming now changes AL-100: to EXIT DELAY and back to NORMAL when the delay ends (or the panel is
  disarmed or put in maintenance mode). Both are `state_change` events, operation `set`, attributed to
  the arming (or the write that ended it), not `alarm` events; an intrusion from a 24-hour zone during
  the delay is an `alarm` event `intrusion` as before. AL-100's label names the new state.
- CDM-101's changes to and from NO POWER, CB-101.FTC's and CB-101.TRP's, and UPS-101.TRSN's are
  `state_change` events (actor `plant`, with their cause's address), and so is ATM-001.TSD clearing when
  the PC loses its power. The station raises `cb101_fail_close` (medium).
- `cdm/status` carries `safe_closed` (the dispenser's safe interlock) and reads `"state": "offline"`
  while the dispenser has no power, and it is published again when the dispenser loses or regains its
  power and when the enclosure door moves.
- `POST /api/command` answers with the command's `id` and `"state": "sent"`, and the snapshot carries
  `commands` (each id's state: `sent`, `done`, `not_executed` or `no_readback`, with the reason) and
  `siren` (sounding, a test, the seconds left). `/api/history` holds two hours, 1440 samples.
- New settings in `config/facility.yaml`: `hmi.history_minutes` 120 (was 30), `hmi.trend_spans_minutes`,
  `hmi.sis_trend_axes.left` [10, 80] (was [10, 60]), `timing.breaker_close_feedback_seconds`,
  `physics.lab_compression`, and a sensor's own `mqtt.deadband`, in its unit, in place of
  `protocols.mqtt.sensor_deadband_percent` (AS-100.XT has 0). A config copied from beta.1 keeps its
  30-minute trend and has no LAB TIME line.

### Known limitations

In this beta the facility model differs from a real site as follows. 1.8.0-beta.1's list less what this
beta fixes (the battery's heat into the enclosure, UPS-101's losses, the capacity's sign and sensor, the
charge stage and current, the channels' deadband, and on the station the commands reported Done, the
unlabelled runtime, the hidden exit delay, CDM-101 reading IDLE with no power, the off-scale trends, the
unstated time compression and the 30-minute trend).

Heat:

- The plant room has no temperature of its own. It is a fixed 18 degrees C that absorbs any heat, so
  nothing in the plant warms it; there is no room temperature or humidity point on any protocol, and the
  plant room door exchanges no air.
- The plant room's heat detector, TT-401, follows the enclosure's temperature with no lag. It stays
  below 20 degrees C in everything the plant does, a battery vent included, so SIF-2's heat channel trips
  only when it is forced.
- There is no HVAC or ventilation equipment. Smoke clears from the plant room with the same time
  constant at all times: during a grid outage, after a fire trip and after the suppression release.
- UPS-101 is not drawn on the site plan.
- The vent's smoke goes straight into the plant room, not through the enclosure. The suppression release
  puts no agent into the room's air and does not cool it; only the cylinder's pressure switch changes.
- The battery's vent is modelled as smoke only: no hydrogen is given off or measured, although a real
  battery room relies on hydrogen detection and ventilation.
- An open enclosure door cools the enclosure air, and the battery only through that air: the door's
  draught adds nothing to the battery's own cooling, and the temperature controller then slows the fan,
  so the battery is cooled less.

Power and battery:

- The charger puts a fixed 100 W into the battery whatever its charge, mode or temperature, up to exactly
  100 %, and its stage and current are worked out from that: there is no current limit, the battery's
  heat is added on top with no limit, the runaway is a fixed 150 W step at 60 degrees C (reported as
  CURRENT LIMIT) and the vent a fixed threshold at 70.
- No battery voltage is shown. BOOST holds until FLOAT is written.
- The runtime figure, UPS-101.RT, is the energy left above the cut-off divided by the instantaneous
  load, capped at 120 minutes. The station now shows it as an estimate with its basis, but UPS-101 does
  not average the load as a real UPS does, so it still jumps with every step in the load (ATM-001's PC
  shutting down for heat, for one).
- The runtime ignores inverter losses and the effect of the discharge rate: the inverter's loss heats
  the enclosure but is not drawn from the battery, the battery gives its full energy at any load, so half
  the load lasts exactly twice as long, and at the shipped load the runtime is nearly twice that of a
  real battery of the same rating.
- The battery's state of health has no consequence beyond its capacity: the self-test never reports a
  weak battery and no alarm is raised as it falls.
- The battery ages only with heat above 25 degrees C: not at 25 degrees C or below, and not from cycling
  or deep discharge.
- A self-test keeps the charger running, so the battery is charged at 100 W while it carries the load.
- The emergency power off does not latch. When the fire function is reset, UPS-101's output returns by
  itself, on battery if CB-101 is still open, and ATM-001 boots without anyone restarting the UPS.
- UPS-101 has no standby draw on its battery, and its network card keeps answering after it has shut
  down at the cut-off.
- The control system's own supplies are not modelled: PLC-01, BMS-01, the site bus, SIS-01 and the
  station never lose power.
- The time scales are mixed: the battery heats and the enclosure warms about twenty times faster than on
  a real site and the battery ages about ten thousand times faster, while grid outages, recharging,
  self-tests and smoke run in real time. The station now states the factors; a compressed enclosure or
  battery still shows a real-time event (an outage, an open door) more strongly than a real one would.

The station and the terminal:

- The first-out annunciator's sequence is kept in each browser page: two pages can show different
  states, a page opened afresh shows a window dark, and Ack all does not clear a window lit by a bypassed
  demand.
- A pick cut by a power loss resumes and is presented when the power returns, and a bundle presented
  when the power went is counted as taken.
- The SpaceATM terminal's NET, ENC and HW lamps are always green, and its Hardware Diagnostics rows other
  than the cash dispenser are fixed (the receipt printer always reads WARNING).
- If the site bus is lost while ATM-001's PC is unpowered, the terminal returns to its live PIN screen.
- The terminal's Deposit accepts any amount and moves nothing: no cash acceptor is modelled.
- The facility is one container. PLC-01, SIS-01, the camera and the dispenser share one process and one
  plant model, and the station's Modbus, BACnet, MQTT and S7comm clients connect over loopback inside the
  container, so a capture on the network sees the station's commands only as HTTP, and no firewall can
  sit between the station and the controllers.

## 1.8.0-beta.1

The first release since 1.3.6. It adds a second container, the facility controller: the branch's plant
room and ATM-001's enclosure as an OT site behind Modbus/TCP, BACnet/IP, MQTT and S7comm, with a safety
controller and a plant monitoring station. It also brings the bank's own surfaces from two ports to eight.

This is a beta. The facility's physics model is being made fully real to life over the next betas; until
then it differs from a real site in the ways listed under Known limitations.

### Images and tags

Pushing a `v*` tag makes GitHub Actions build both images for linux/amd64 and linux/arm64 and publish them
to Docker Hub and the GitHub Container Registry:

| Image | Docker Hub | GitHub Container Registry |
|-------|------------|---------------------------|
| Banking container | `gocortexio/gocortexbrokenbank` | `ghcr.io/<owner>/gocortexbrokenbank` |
| Facility controller | `gocortexio/gocortexbrokenbank-facility` | `ghcr.io/<owner>/gocortexbrokenbank-facility` |

Each image is tagged `1.8.0-beta.1` and `latest`. `latest` follows the newest beta: every `v*` tag moves
it, beta or not, so anything that runs `latest` (the compose override and the Kubernetes manifest both do)
moves to each beta when it is published. Pin `1.8.0-beta.1` to stay on this release, or `1.3.6` to stay on
the previous one. The GitHub Container Registry's `1.8` and `1` tags are set by final releases only.

The application reports its version as 1.8.0 (the bank's pages, the SpaceATM terminal's header and the
SBOMs in `sbom/`); only the image tags carry the beta suffix. After the push, a CycloneDX SBOM of each
image is generated with Syft, attached to the image on the GitHub Container Registry as an attestation,
and attached to the GitHub release for the tag if the release exists by then.

### What is new

Facility controller (`gocortexio/gocortexbrokenbank-facility`, about 150 MB). It simulates the Olympus
Mons branch around ATM-001: the enclosure with its fan, UPS and cash dispenser, the plant room behind it,
and the camera over the fascia. One plant model sits behind every protocol, so a write over one is seen
over the others. Every interface is unauthenticated by design.

- PLC-01, the alarm and access panel, on Modbus/TCP 502 (unit 1): any client reads the plant and writes
  its coils and holding registers, including the incoming breaker CB-101 and UPS-101's output switch,
  self-test, low-battery cut-off and charge mode.
- BMS-01, the building management system, on BACnet/IP 47808/udp (device 260001): bacnet-stack 0.8.5
  (CVE-2018-10238, CVE-2019-12480), writes at any priority.
- BUS-01, the site bus, on MQTT 1883 (Mosquitto 2.0.11): anonymous clients, no topic ACLs, the BMS
  service account in a retained message. It carries the sensors, the camera, UPS-101's network card and
  ATM-001's link to its cash dispenser.
- Every Modbus, BACnet, MQTT and S7comm operation is logged to the new `netbank_facility` stream with
  the client's real address, with state changes attributed to their cause, alarms and telemetry. The
  container's own activity (a BMS poll, a technician's visit every four hours, a two-minute Mars grid
  outage every three, a site historian) is flagged `simulated: true`.

SIS-01, the safety controller, on S7comm 102 (rack 0, slot 2):

- SIF-1, UPS battery over-temperature: TT-301A, B and C voted 2oo3 at 45 degrees C with a 5-second
  delay. A trip stops the charger and opens the battery isolator BI-101.
- SIF-2, plant room fire: the heat detector TT-401 (57 degrees C) and the smoke detector AT-401 (8 %/m)
  voted 1oo2 with a 3-second delay. A trip opens CB-101 with its shunt trip coil, closes UPS-101's
  emergency power off, sounds the sounder and beacon and releases the clean-agent suppression SUP-401
  after a 30-second pre-discharge. The smoke alert AAH-401 is raised at 2 %/m, short of the trip.
- Memory in DB1 (status), DB2 (commands) and DB100 (settings, signed with a CRC-32), SZL answers, a
  diagnostic buffer, and a key switch with RUN, REMOTE and PROGRAM that ships in REMOTE.
- Deliberate weaknesses: no authentication; trip points, votes, delays, forces and bypasses writable in
  REMOTE; settings accepted with no range check; the smoke alert level outside the signature; bypasses
  with no time limit; and the key turned to PROGRAM from the monitoring station. Together they allow
  the two-step attack TRITON was built for, which vents the battery in about 21 minutes (about 8 with
  `FACILITY_BATTERY_HEAT_CAPACITY=150`).

The SiteView monitoring station, on HTTP 8084. A web HMI that reads the plant as a real one does: PLC-01
over Modbus once a second, BMS-01 over BACnet every 3 seconds, SIS-01 over S7comm once a second, and the
site bus as a subscriber, so a stopped service shows as a communication failure. The SITE display has the
site plan, a 30-minute trend, the power one-line with the power controls, CAM-01's view of the fascia, the
dispenser, a protocols table, the operator commands, the alarm summary and the journal. The SIS-01 display
draws the cabinet front (key, CPU switch, LEDs, lamps and pushbuttons), the protected equipment, the votes
against their trip lines, a cause and effect matrix, a first-out annunciator and the settings against
their approved values. There is no login and no CSRF protection.

The power and heat model. Every number is in `config/facility.yaml`.

- The enclosure's temperature settles where the equipment's heat balances the airflow. TIC-101 drives
  FAN-101 to hold the setpoint; a high setpoint or a starved fan overheats the enclosure, and ATM-001's
  PC shuts down at 31.5 degrees C and boots again at 28. Humidity and the power draw follow.
- The mains is present while the Mars grid is up and CB-101 is closed. On battery UPS-101's charge falls
  with the load; it drops the load at the low-battery cut-off with the mains out, when its output switch
  is off, and while its emergency power off is closed. The self-test reports PASSED, FAILED, ABORTED or
  REFUSED.
- UPS-101's battery has its own temperature: heated by charging (much more on BOOST) and discharging,
  cooled by the enclosure's air. With the charger still running it runs away at 60 degrees C and vents at
  70: the battery fails, its charge is lost and the plant room fills with smoke.

Couplings between the systems:

- The SpaceATM terminal is ATM-001's PC. Its server commands the cash dispenser CDM-101 over the site
  bus, and its screen follows the PC's power state: dark when the UPS output is off, a boot screen while
  it boots.
- CDM-101 refuses with no power, during a thermal shutdown, when inhibited or with the safe open. It can
  be emptied three ways: the terminal's maintenance PIN and Dispense Test, code run on the terminal's
  server through React2Shell, and a black box publishing on the bus. The station's inhibit stops a
  jackpot at the next bundle.
- A SIF-1 trip leaves ATM-001 on the mains alone; a SIF-2 trip takes ATM-001, its fan and the camera off
  even with a healthy battery. SIS-01's status relays reach PLC-01, and its fire alarm and the suppression
  panel's contacts reach PLC-01 and BMS-01.
- The banking container reaches the facility as `facility-controller`, so a foothold on the bank can
  pivot to the plant.

The bank:

- SpaceATM terminal on 7777 (Next.js 16.0.6, React 19.2.0): React2Shell (CVE-2025-55182) pre-authentication
  RCE, SSRF, an open redirect and prototype pollution.
- Mars Banking Initiative Concierge, an LLM chatbot on 8888 with four endpoints: prompt injection,
  briefing leakage and uncontrolled agentic tool execution. It runs a bundled SmolLM2 model by default,
  or Portkey or OpenRouter, and logs to the new `netbank_concierge` stream.
- Flask grows from 42 to 51 vulnerability endpoints, among them a GraphQL partner API with introspection
  on and an injectable resolver, JWT forgery and simulated cloud credential theft.
- Tomcat grows from 6 to 9 RCE endpoints with Log4Shell (CVE-2021-44228), SnakeYAML (CVE-2022-1471) and
  XMLDecoder deserialisation, and its AJP connector is published on 8009 with no secret (Ghostcat,
  CVE-2020-1938).
- sshd on 2222, with the deployment key leaked in the exposed git repository and a weak root password.
- Live Transaction Ticker on 7070 (WebSocket, `ws` 8.17.0, CVE-2024-37890): no origin check and
  unauthenticated message injection.
- PHP eStatements portal on 8085: PHP 8.4.26 (PHP2Shell, CVE-2026-109618 and CVE-2026-109619),
  unrestricted upload, file inclusion, object injection and an insecure `php.ini`.
- OpenTelemetry metrics, Prometheus format, on 9464.
- `netbank_auth` now models logins, MFA challenges, session refreshes, logouts and account changes,
  told apart by `event_action`, with multi-event attack scenarios and benign look-alikes.
- Configuration in a `.env` file (template `.env.example`), `docker-compose.images.yml` to run the
  published images, and CycloneDX SBOMs in `sbom/` for the components installed outside a package
  manager.

`docs/ENDPOINTS_EXPLOITABILITY.md` documents 71 bank endpoints, 59 of them truly exploitable, and the
facility's attacks in section 9.

### Inbound ports

Thirteen ports are published, eight by the banking container and five by the facility controller:

| Host port | Container port | Container | Service |
|-----------|----------------|-----------|---------|
| 8888/tcp | 8888 | banking | Flask/Gunicorn: banking site, Concierge, GraphQL |
| 9999/tcp | 8080 | banking | Tomcat 8.5.0 |
| 8009/tcp | 8009 | banking | Tomcat AJP/1.3, no secret |
| 7777/tcp | 7777 | banking | SpaceATM terminal (Next.js) |
| 9464/tcp | 9464 | banking | OpenTelemetry metrics |
| 2222/tcp | 22 | banking | sshd |
| 7070/tcp | 7070 | banking | Live Transaction Ticker (WebSocket) |
| 8085/tcp | 8085 | banking | PHP eStatements portal |
| 502/tcp | 502 | facility | Modbus/TCP, PLC-01 |
| 102/tcp | 102 | facility | S7comm, SIS-01 |
| 1883/tcp | 1883 | facility | MQTT, BUS-01 |
| 47808/udp | 47808 | facility | BACnet/IP, BMS-01 |
| 8084/tcp | 8084 | facility | SiteView monitoring station |

Every one is unauthenticated or weakly authenticated by design. docker-compose and the manifest publish
them on every interface of the host: run the range on an isolated host or network, or map a port to
loopback (`"127.0.0.1:502:502"`).

### Deploying

From a checkout of the repository at the tag, with the published images (no build):

```bash
git checkout v1.8.0-beta.1
cp .env.example .env      # optional: log shipping, Concierge provider
docker compose -f docker-compose.yml -f docker-compose.images.yml pull
docker compose -f docker-compose.yml -f docker-compose.images.yml up -d --no-build
```

To pin this beta, replace `latest` with `1.8.0-beta.1` in both services of `docker-compose.images.yml`.

To build from source, run `./deploy.sh`, which needs Docker Engine 23.0 or later (BuildKit), builds both
images, starts both containers and waits up to 300 seconds for each server to answer.

On Kubernetes, `kubectl apply -f k8s/gocortexbrokenbank.yaml` deploys both containers with hostPort
bindings in the `gocortexbrokenbank` namespace. The manifest uses `latest` and pulls the image whenever a
pod starts; edit both `image:` lines to pin a version.

The README's Getting Started section has the full options, including `docker run` by hand.

### Upgrading from 1.3.x

- There are two containers. docker-compose starts `gocortex-broken-bank` and `gocortex-facility`, and the
  Kubernetes manifest adds the `gocortexbrokenbank-facility` Deployment and two Services,
  `gocortex-broken-bank` and `facility-controller`. The bank still runs alone (`docker compose up -d
  gocortex-broken-bank`); the SpaceATM terminal is then standalone and its dispense test an animation
  only.
- Thirteen ports are published instead of two (8888 and 9999). The eleven new ones must be free on the
  host, and any firewall in front of the range needs them.
- Configuration moves to `.env`. Both containers bind-mount `./config` (read-only for the facility
  controller), so edits to `config/*.yaml` survive a recreate; edits made inside a running container do
  not.
- `DATABASE_URL` is `sqlite:////app/instance/gocortexbrokenbank.db`, with four slashes, an absolute path
  in the mounted `./instance` directory. Replace the three-slash value 1.3.x used in any run command or
  override.
- Building needs Docker Engine 23.0 or later, or `DOCKER_BUILDKIT=1` and `COMPOSE_DOCKER_CLI_BUILD=1`.
  The banking image is about 2.7 GB on linux/amd64. On amd64 the published image's local Concierge needs
  a CPU with AVX, AVX2, FMA and F16C, and disables itself on one without them.
- Log shipping has two new streams, `netbank_concierge` and `netbank_facility`, each needing its own
  HTTP collector. `netbank_auth` events carry `event_action` and further fields, and `status` is now
  per event; the README's SIEM Log Shipping section lists what changes for rules written for 1.3.x.
- `latest` now moves with every beta. Pin `1.3.6` to stay on the previous release.

### Known limitations

In this beta the facility model differs from a real site as follows.

Heat:

- The plant room has no temperature of its own. It is a fixed 18 degrees C that absorbs any heat, so
  nothing in the plant warms it; there is no room temperature or humidity point on any protocol, and the
  plant room door exchanges no air.
- The plant room's heat detector, TT-401, follows the enclosure's temperature with no lag. It stays
  below 20 degrees C in everything the plant does, a battery vent included, so SIF-2's heat channel trips
  only when it is forced.
- There is no HVAC or ventilation equipment. Smoke clears from the plant room with the same time
  constant at all times: during a grid outage, after a fire trip and after the suppression release.
- A hot battery stops warming the enclosure air once its charger stops. The enclosure takes the battery's
  extra heat as it is generated, not as it leaves the battery, so after a SIF-1 trip, a mains failure or
  a vent, a battery far hotter than the air adds nothing to it while it cools. Its charging and discharge
  heat never reach the air.
- UPS-101's own losses heat nothing: its electronics, its charger and its inverter add no heat to the
  enclosure. UPS-101 is not drawn on the site plan.
- The vent's smoke goes straight into the plant room, not through the enclosure. The suppression release
  puts no agent into the room's air and does not cool it; only the cylinder's pressure switch changes.
- An open enclosure door cools the enclosure but not the battery; the temperature controller then slows
  the fan, so the battery is cooled less.

Power and battery:

- The charger puts a fixed 100 W into the battery whatever its charge, mode or temperature, up to exactly
  100 %. The battery's heat is added on top with no limit, the runaway is a fixed 150 W step at
  60 degrees C and the vent a fixed threshold at 70. No battery current is modelled.
- BOOST changes nothing below 90 % charge, and no battery voltage, current or charge stage is shown
  anywhere, so nothing explains why BOOST on a partly charged battery has no effect. BOOST holds until
  FLOAT is written.
- The runtime figure, UPS-101.RT, is an estimate at the present load: the energy left above the
  cut-off divided by the instantaneous load, capped at 120 minutes. It is not labelled as an estimate,
  jumps with every step in the load (ATM-001's PC shutting down for heat, for one) and reads 120 with no
  load.
- The runtime ignores inverter losses and the effect of the discharge rate: the battery gives its full
  rated energy at any load, so half the load lasts exactly twice as long, and at the shipped load the
  runtime is nearly twice that of a real battery of the same rating.
- The battery's capacity is derated by the enclosure's air temperature rather than its own, and falls
  when the enclosure is warm, 3 % for each degree above 25 degrees C. A real lead-acid battery has
  slightly more capacity when warm and loses service life instead, so the runtime here falls the wrong
  way.
- A self-test keeps the charger running, so the battery is charged at 100 W while it carries the load.
- The emergency power off does not latch. When the fire function is reset, UPS-101's output returns by
  itself, on battery if CB-101 is still open, and ATM-001 boots without anyone restarting the UPS.
- UPS-101 has no standby draw, and its network card keeps answering after it has shut down at the
  cut-off.
- The control system's own supplies are not modelled: PLC-01, BMS-01, the site bus, SIS-01 and the
  station never lose power.
- The time scales are mixed and not stated on the station: the battery heats and the enclosure warms
  several times faster than on a real site, while grid outages, recharging, self-tests and smoke run in
  real time. The 30-minute trend is shorter than the slower sequences, such as a recharge from
  the cut-off.

The station and the terminal:

- Some station messages report Done for commands the plant did not carry out. Done means PLC-01 accepted
  the write: closing CB-101 while SIF-2 holds its trip coil, and a self-test the UPS refuses, both report
  Done, and the self-test row then reads LAST REFUSED with no reason.
- The first-out annunciator's sequence is kept in each browser page: two pages can show different
  states, a page opened afresh shows a window dark, and Ack all does not clear a window lit by a bypassed
  demand.
- SIF-1's channels have no deadband, so near 45 degrees C they change state repeatedly and restart the
  trip delay each time, with a journal line for every change.
- The alarm panel's exit delay is not shown on any protocol or display, and a trend value past its axis
  is drawn at the edge with no off-scale mark.
- CDM-101 reads IDLE while it has no power. A pick cut by a power loss resumes and is presented when
  the power returns, and a bundle presented when the power went is counted as taken.
- The SpaceATM terminal's NET, ENC and HW lamps are always green, and its Hardware Diagnostics rows other
  than the cash dispenser are fixed (the receipt printer always reads WARNING).
- If the site bus is lost while ATM-001's PC is unpowered, the terminal returns to its live PIN screen.
- The terminal's Deposit accepts any amount and moves nothing: no cash acceptor is modelled.
- The facility is one container. PLC-01, SIS-01, the camera and the dispenser share one process and one
  plant model, and the station's Modbus, BACnet, MQTT and S7comm clients connect over loopback inside the
  container, so a capture on the network sees the station's commands only as HTTP, and no firewall can
  sit between the station and the controllers.
