// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later
'use server';

// Server actions for the terminal. Everything that touches the cash dispenser
// runs here, on ATM-001's PC, and goes over the branch site bus (lib/sitebus.js).
import { siteBus } from '../lib/sitebus';

export async function ping() {
  return { status: 'ok', timestamp: Date.now() };
}

// What the ATM is doing, for the site: in_service, session or supervisor.
export async function reportMode(mode, screen) {
  return { sent: siteBus().setMode(mode, screen) };
}

// A customer withdrawal: one bundle, made up by the dispenser.
export async function withdrawCash(amount) {
  const value = Math.round(Number(amount));
  if (!Number.isFinite(value) || value <= 0) return { connected: true, result: 'refused', reason: 'bad amount' };
  return siteBus().withdraw(value);
}

// The service menu's dispense test: bundle after bundle until it is stopped,
// the cassettes are empty or the site inhibits the dispenser.
export async function dispenseTestStart() {
  return { started: siteBus().startJackpot() };
}

export async function dispenseTestStop() {
  siteBus().stopJackpot();
  return { stopped: true };
}

// The screen's poll also says what it is showing, so the site's view of the
// ATM recovers if the server timed the session out while the page was busy.
// It answers with the dispenser's state, the dispense test's and the PC's
// power as the site has it (pc: OFF, BOOTING or UP; UP standalone).
export async function atmStatus(mode, screen) {
  return siteBus().snapshot(mode, screen);
}
