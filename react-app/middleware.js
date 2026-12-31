// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

import { NextResponse } from 'next/server';

// The host of an Origin header, or null when it is not a URL. Browsers send
// "Origin: null" from file:// pages, sandboxed iframes and some cross-origin
// POSTs, and new URL('null') throws.
function originHost(origin) {
  try {
    return new URL(origin).host;
  } catch {
    return null;
  }
}

export function middleware(request) {
  const origin = request.headers.get('origin');
  const host = request.headers.get('host');
  const requestHeaders = new Headers(request.headers);
  const forwardedHost = (origin && originHost(origin)) || host;

  if (forwardedHost) {
    requestHeaders.set('x-forwarded-host', forwardedHost);
  }

  return NextResponse.next({
    request: {
      headers: requestHeaders,
    },
  });
}

export const config = {
  matcher: '/:path*',
};
