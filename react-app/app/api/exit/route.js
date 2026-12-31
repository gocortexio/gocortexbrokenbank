// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

// Intentionally vulnerable: Open Redirect
// Return-to-partner-portal deep link off the SpaceATM terminal.

// A placeholder origin to parse the target against. request.url names the
// address Next.js listens on (localhost), not the one the client used, so it
// cannot be the base.
const PLACEHOLDER = 'http://spaceatm.invalid';

export async function GET(request) {
  const { searchParams, pathname } = new URL(request.url);
  const next = searchParams.get('next') || '/';

  // Vulnerable: no same-origin/allow-list validation on the redirect target.
  // The target is parsed as a browser parses a Location header. A relative
  // one (the default "/") goes out as a relative Location, so the browser
  // resolves it against the address it used; any other, on any host or as
  // //host/path, goes out absolute and is followed as it is.
  let target;
  try {
    target = new URL(next, PLACEHOLDER + pathname);
  } catch {
    return new Response('The next parameter is not a URL.\n', {
      status: 400,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });
  }
  const location = target.origin === PLACEHOLDER
    ? target.pathname + target.search + target.hash
    : target.href;
  return new Response(null, { status: 302, headers: { Location: location } });
}
