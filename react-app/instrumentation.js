// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Runs once when the Next.js server starts. ATM-001's PC joins the branch
// site bus at boot and reports itself in service, so PLC-01 and the plant
// monitoring station see the ATM from the start, not only once a browser has
// opened the terminal. The link uses node:net, so it is opened in the Node.js
// runtime only (middleware runs on the edge runtime), and not while
// `next build` is collecting pages.
export async function register() {
  if (process.env.NEXT_RUNTIME !== 'nodejs') return;
  if (process.env.NEXT_PHASE === 'phase-production-build') return;
  const { siteBus } = await import('./lib/sitebus.js');
  siteBus().keepConnected();
}
