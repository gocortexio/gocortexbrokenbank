// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

// Intentionally vulnerable: Server-Side Request Forgery (SSRF)
// Nearest branch/ATM locator - fetches partner network status server-side.

// What the locator shows when no partner endpoint is named.
const BRANCHES = [
  { branch: 'MARS-OLY-01', name: 'Olympus Mons Branch', atms: ['ATM-001'], status: 'open', hours: '08:00-18:00 local sol time' },
  { branch: 'GW-01', name: 'Gateway Terminal', atms: [], status: 'open', hours: '24 hours' },
  { branch: 'LDN-01', name: 'London partner office', atms: [], status: 'open', hours: '09:00-17:00 GMT' },
  { branch: 'SIN-01', name: 'Singapore partner office', atms: [], status: 'open', hours: '09:00-17:00 SGT' },
  { branch: 'SAO-01', name: 'Sao Paulo partner office', atms: [], status: 'open', hours: '09:00-17:00 BRT' },
];

export async function GET(request) {
  const { searchParams } = new URL(request.url);
  const target = searchParams.get('endpoint');
  if (!target) {
    return Response.json({ source: 'branch directory', branches: BRANCHES });
  }

  // Vulnerable: fully attacker-controlled URL, no allow-list or scheme/host validation
  let res;
  try {
    res = await fetch(target);
  } catch (err) {
    // An unreachable partner endpoint is a bad gateway, with the reason, not a
    // server error with a stack trace in the container log
    const reason = (err && err.cause && (err.cause.code || err.cause.message)) || (err && err.message) || String(err);
    return Response.json({ error: 'partner endpoint unreachable', endpoint: target, reason }, { status: 502 });
  }
  const body = await res.text();
  // 204, 205 and 304 answers may not carry a body
  const nullBody = [204, 205, 304].includes(res.status);
  return new Response(nullBody ? null : body, { status: res.status });
}
