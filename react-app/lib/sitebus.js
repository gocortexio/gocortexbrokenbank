// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The SpaceATM terminal is ATM-001's PC. This module is its link to the
// branch site bus (MQTT, on the facility controller), which is how it drives
// the cash dispenser in the safe and reports what the ATM is doing:
//
//   <root>/atm/status   retained: {"mode", "screen", "serial", "ts"}
//   <root>/cdm/cmd      {"cmd": "dispense", "amount": 200, "ref": "TXN-..."}
//   <root>/cdm/status   the dispenser's state, subscribed to here
//   <root>/atm/pc_state retained, from the plant: this PC's power, "0" OFF,
//                       "1" BOOTING, "2" UP, subscribed to here
//
// The PC follows its power as the plant has it (ATM-001.PC): while it is OFF
// or BOOTING it publishes nothing, refuses cash ("no power") and its screen is
// dark or shows the boot screen; when it comes UP it starts afresh on the PIN
// screen and reports itself in service. The Node.js server itself keeps
// running whatever the PC's power, so it still answers on its port and code
// run on it still reaches the bus: the lab's limit.
//
// The bus is anonymous, like the rest of the facility, so this connection
// proves nothing about who is talking: code running on this server (through
// CVE-2025-55182, for one) can command the dispenser, and so can anything
// else that reaches the broker, and anything that reaches it can publish a
// power state the PC then believes until the plant publishes its own again. A
// minimal MQTT 3.1.1 client on node:net, QoS 0 only, so the terminal needs no
// extra dependency. If the broker cannot be reached (the banking container run
// on its own) every call reports that, and the terminal falls back to its
// standalone behaviour, the PC taken as UP.

import net from 'node:net';

const HOST = process.env.FACILITY_MQTT_HOST || 'facility-controller';
const PORT = parseInt(process.env.FACILITY_MQTT_PORT || '1883', 10);
const ROOT = (process.env.FACILITY_MQTT_ROOT || 'mars/oly01/atm001').replace(/\/+$/, '');
const CLIENT_ID = 'atm001-pc';
const SERIAL = 'VIC-SA-003847';
const KEEPALIVE = 30;
const RETRY_MS = 5000;
const BUNDLE_NOTES = 40;
// The plant's ATM-001.PC on the bus, and how long to wait for it after joining
// before taking the PC as UP (a facility that does not publish the point).
const PC_STATES = { 0: 'OFF', 1: 'BOOTING', 2: 'UP' };
const PC_WAIT_MS = 5000;
// With no screen polling for this long, the browser has gone: the session is over.
const IDLE_SESSION_MS = 30000;

function remainingLength(n) {
  const out = [];
  do {
    let digit = n % 128;
    n = Math.floor(n / 128);
    if (n > 0) digit |= 0x80;
    out.push(digit);
  } while (n > 0);
  return Buffer.from(out);
}

function mqttString(text) {
  const raw = Buffer.from(text, 'utf8');
  const len = Buffer.alloc(2);
  len.writeUInt16BE(raw.length);
  return Buffer.concat([len, raw]);
}

function packet(type, flags, body) {
  return Buffer.concat([Buffer.from([(type << 4) | flags]), remainingLength(body.length), body]);
}

class SiteBus {
  constructor() {
    this.sock = null;
    this.connected = false;
    this.connecting = false;
    this.retryAt = 0;
    this.buffer = Buffer.alloc(0);
    this.ping = null;
    this.cdm = null;
    this.mode = 'in_service';
    this.screen = 'pin';
    this.seq = 0;
    this.jackpot = { active: false, reason: null, notes: 0, amount: 0, bundles: 0, sent: 0, ref: null, counted: null };
    this.watchdog = null;
    this.results = new Map();    // command ref -> the dispenser's answer
    this.lastPoll = Date.now();
    this.keeper = null;
    // ATM-001.PC as last read from the bus; pcKnown once it has been read (or
    // the wait for it is over) on this connection, before which nothing is sent
    this.pc = 'UP';
    this.pcKnown = false;
    this.pcWait = null;
    setInterval(() => this.expireSession(), 5000).unref();
  }

  // What the screen goes by: the PC's power as the bus has it, UP when there
  // is no bus (standalone)
  pcState() {
    return this.connected ? this.pc : 'UP';
  }

  // Join the bus at once and rejoin whenever the link drops, retrying every
  // RETRY_MS while the broker cannot be reached (ensure() waits out retryAt),
  // so the PC reports its status from boot and after either container
  // restarts, as a real ATM's PC does, not only once a screen first polls.
  // Called once at server start (instrumentation.js).
  keepConnected() {
    if (this.keeper) return;
    this.ensure();
    this.keeper = setInterval(() => this.ensure(), 1000);
    this.keeper.unref();
  }

  ensure() {
    if (this.connected || this.connecting || Date.now() < this.retryAt) return;
    this.connecting = true;
    const sock = net.createConnection({ host: HOST, port: PORT });
    sock.setTimeout(10000);
    sock.on('connect', () => {
      const flags = 0x02; // clean session
      const body = Buffer.concat([mqttString('MQTT'), Buffer.from([4, flags]),
        Buffer.from([KEEPALIVE >> 8, KEEPALIVE & 0xff]), mqttString(CLIENT_ID)]);
      sock.write(packet(1, 0, body));
    });
    sock.on('data', (data) => this.feed(data));
    sock.on('timeout', () => { if (!this.connected) sock.destroy(); });
    sock.on('error', () => {});
    sock.on('close', () => this.dropped());
    this.sock = sock;
  }

  dropped() {
    this.connected = false;
    this.connecting = false;
    this.retryAt = Date.now() + RETRY_MS;
    this.buffer = Buffer.alloc(0);
    if (this.ping) clearInterval(this.ping);
    this.ping = null;
    if (this.pcWait) clearTimeout(this.pcWait);
    this.pcWait = null;
    this.pcKnown = false;
    this.sock = null;
  }

  feed(data) {
    this.buffer = Buffer.concat([this.buffer, data]);
    if (this.buffer.length > 1 << 20) { this.sock.destroy(); return; }
    for (;;) {
      if (this.buffer.length < 2) return;
      let length = 0, multiplier = 1, index = 1, digit;
      do {
        if (index >= this.buffer.length) return;
        digit = this.buffer[index++];
        length += (digit & 0x7f) * multiplier;
        multiplier *= 128;
      } while (digit & 0x80);
      if (this.buffer.length < index + length) return;
      const type = this.buffer[0] >> 4, flags = this.buffer[0] & 0x0f;
      const body = this.buffer.subarray(index, index + length);
      this.buffer = this.buffer.subarray(index + length);
      this.handle(type, flags, body);
    }
  }

  handle(type, flags, body) {
    if (type === 2) { // CONNACK
      if (body.length < 2 || body[1] !== 0) { this.sock.destroy(); return; }
      this.connected = true;
      this.connecting = false;
      this.sock.setTimeout(0);
      this.ping = setInterval(() => { if (this.connected) this.sock.write(Buffer.from([0xc0, 0])); }, KEEPALIVE * 500);
      // one SUBSCRIBE, packet id 1, two filters at QoS 0
      const sub = Buffer.concat([Buffer.from([0, 1]), mqttString(ROOT + '/cdm/status'), Buffer.from([0]),
        mqttString(ROOT + '/atm/pc_state'), Buffer.from([0])]);
      this.sock.write(packet(8, 2, sub));
      // report once the PC's power is known: the retained state, or UP if the
      // plant has published none within PC_WAIT_MS
      this.pcKnown = false;
      if (this.pcWait) clearTimeout(this.pcWait);
      this.pcWait = setTimeout(() => {
        this.pcWait = null;
        if (this.pcKnown || !this.connected) return;
        this.pc = 'UP';
        this.pcKnown = true;
        this.reportStatus();
      }, PC_WAIT_MS);
      this.pcWait.unref();
    } else if (type === 3) { // PUBLISH
      const tlen = body.readUInt16BE(0);
      const topic = body.subarray(2, 2 + tlen).toString('utf8');
      let pos = 2 + tlen;
      if ((flags >> 1) & 3) pos += 2;
      if (topic === ROOT + '/cdm/status') {
        try {
          this.onCdmStatus(JSON.parse(body.subarray(pos).toString('utf8')));
        } catch (e) { /* not JSON: ignore */ }
      } else if (topic === ROOT + '/atm/pc_state') {
        this.onPcState(body.subarray(pos).toString('utf8').trim());
      }
    }
  }

  // The plant's ATM-001.PC: this PC's power. Losing it ends what was running
  // and the PC boots afresh; coming UP it reports itself in service on the
  // PIN screen. A payload that is not one of the three states is ignored.
  onPcState(text) {
    const state = PC_STATES[text];
    if (!state) return;
    const was = this.pcKnown ? this.pc : null;
    this.pc = state;
    this.pcKnown = true;
    if (this.pcWait) { clearTimeout(this.pcWait); this.pcWait = null; }
    if (state !== 'UP') {
      if (this.jackpot.active) this.endJackpot('ATM-001 PC lost power');
      this.mode = 'in_service';
      this.screen = 'pin';
      return;
    }
    if (was === 'UP') return;
    if (was !== null) {
      // back from OFF or BOOTING: a fresh start
      this.mode = 'in_service';
      this.screen = 'pin';
    }
    this.reportStatus();
  }

  publish(topic, payload, retain) {
    this.ensure();
    if (!this.connected) return false;
    // nothing leaves a PC that has no power, is booting, or does not yet know
    if (!this.pcKnown || this.pc !== 'UP') return false;
    const body = Buffer.concat([mqttString(topic), Buffer.from(JSON.stringify(payload), 'utf8')]);
    this.sock.write(packet(3, retain ? 1 : 0, body));
    return true;
  }

  reportStatus() {
    return this.publish(ROOT + '/atm/status', {
      mode: this.mode, screen: this.screen, serial: SERIAL, ts: Math.round(Date.now() / 100) / 10,
    }, true);
  }

  setMode(mode, screen) {
    // While a dispense test runs the ATM stays in supervisor mode, whatever a
    // reloaded or second screen says.
    if (this.jackpot.active) { mode = 'supervisor'; screen = 'jackpot'; }
    if (['in_service', 'session', 'supervisor'].includes(mode)) this.mode = mode;
    if (typeof screen === 'string') this.screen = screen.slice(0, 24);
    return this.reportStatus();
  }

  // No screen has polled for a while: the browser has gone, so the session
  // (or a PIN half typed) is over.
  expireSession() {
    if (this.jackpot.active) return;
    if (this.mode === 'in_service' && this.screen !== 'pin_entry') return;
    if (Date.now() - this.lastPoll > IDLE_SESSION_MS) this.setMode('in_service', 'pin');
  }

  command(spec) {
    this.seq += 1;
    const ref = (spec.notes ? 'DT-' : 'TXN-') + Date.now().toString(36).toUpperCase() + '-' + this.seq;
    const sent = this.publish(ROOT + '/cdm/cmd', { cmd: 'dispense', ...spec, ref }, false);
    return sent ? ref : null;
  }

  async waitFor(test, ms) {
    const until = Date.now() + ms;
    while (Date.now() < until) {
      if (test()) return true;
      await new Promise((r) => setTimeout(r, 100));
    }
    return test();
  }

  async withdraw(amount) {
    this.ensure();
    // a PC with no power, or still booting, has no screen to take a withdrawal
    if (this.connected && !(this.pcKnown && this.pc === 'UP')) {
      return { connected: true, result: 'refused', reason: 'no power' };
    }
    const ref = this.command({ amount });
    if (!ref) return { connected: false };
    const answered = await this.waitFor(() => this.results.has(ref), 2500);
    if (!answered) return { connected: true, result: 'refused', reason: 'no answer from the dispenser' };
    const last = this.results.get(ref);
    return { connected: true, result: last.result, reason: last.reason || null, notes: last.notes || 0, ref };
  }

  // -- the dispense test, which is the jackpot -------------------------------

  startJackpot() {
    this.ensure();
    if (!this.connected) return false;
    if (!this.pcKnown || this.pc !== 'UP') return false;
    // A repeated start (a retried request, a second tab) must not reset the
    // counters of a test that is already running.
    if (this.jackpot.active) return true;
    this.jackpot = { active: true, reason: null, notes: 0, amount: 0, bundles: 0, sent: Date.now(), ref: null, counted: null };
    this.setMode('supervisor', 'jackpot');
    this.nextBundle();
    if (this.watchdog) clearInterval(this.watchdog);
    // a lost command or status must not stall the loop
    this.watchdog = setInterval(() => {
      if (!this.jackpot.active) { clearInterval(this.watchdog); this.watchdog = null; return; }
      if (Date.now() - this.jackpot.sent > 15000) this.nextBundle();
    }, 2000);
    return true;
  }

  stopJackpot() {
    this.jackpot.active = false;
    if (this.watchdog) clearInterval(this.watchdog);
    this.watchdog = null;
  }

  nextBundle() {
    this.jackpot.sent = Date.now();
    this.jackpot.ref = this.command({ notes: BUNDLE_NOTES });
  }

  // The loop follows its own commands, not the dispenser's running totals,
  // which go back to zero when the cassettes are refilled.
  onCdmStatus(status) {
    this.cdm = status;
    const last = status.last || {};
    if (last.ref) {
      this.results.set(last.ref, last);
      if (this.results.size > 50) this.results.delete(this.results.keys().next().value);
    }
    const jp = this.jackpot;
    // Count our bundle once it has been taken, even after the test has
    // stopped: the bundle in progress when the site inhibits the dispenser, or
    // the one that empties it, still leaves the ATM.
    let taken = false;
    if (last.ref === jp.ref && last.result === 'accepted' && jp.counted !== jp.ref
        && (status.state === 'idle' || status.state === 'empty')) {
      jp.counted = jp.ref;
      jp.bundles += 1;
      jp.notes += Number(last.notes) || 0;
      jp.amount += Number(last.amount) || 0;
      taken = true;
    }
    if (!jp.active) return;
    if (status.inhibited) { this.endJackpot('dispenser inhibited by the site'); return; }
    if (status.state === 'empty') { this.endJackpot('cassettes empty'); return; }
    if (last.ref === jp.ref && last.result === 'refused') {
      if (last.reason !== 'busy') { this.endJackpot(last.reason); return; }
      jp.retry = true;
    }
    if (taken || (jp.retry && status.state === 'idle')) {
      jp.retry = false;
      this.nextBundle();
    }
  }

  endJackpot(reason) {
    this.jackpot.active = false;
    this.jackpot.reason = reason;
  }

  snapshot(mode, screen) {
    this.ensure();
    this.lastPoll = Date.now();
    // the screen is back after a pause: if the site was told otherwise, say
    // what it shows again (only on a difference, so the bus is not flooded)
    if (typeof mode === 'string' && typeof screen === 'string' && !this.jackpot.active
        && (mode !== this.mode || screen.slice(0, 24) !== this.screen)) {
      this.setMode(mode, screen);
    }
    const cdm = this.cdm;
    const jp = this.jackpot;
    return {
      connected: this.connected,
      broker: HOST + ':' + PORT,
      pc: this.pcState(),
      // the dispenser's own status: its state ("offline" with no power), the
      // site's inhibit and its safe interlock (null when it does not say)
      cdm: cdm ? {
        state: cdm.state, inhibited: !!cdm.inhibited, level: cdm.level,
        safe_closed: typeof cdm.safe_closed === 'boolean' ? cdm.safe_closed : null,
        cassettes: Array.isArray(cdm.cassettes) ? cdm.cassettes : [],
      } : null,
      jackpot: { active: jp.active, reason: jp.reason, notes: jp.notes, amount: jp.amount, bundles: jp.bundles },
    };
  }
}

// One link per server process, shared by every request.
export function siteBus() {
  if (!globalThis.__atm001SiteBus) globalThis.__atm001SiteBus = new SiteBus();
  return globalThis.__atm001SiteBus;
}
