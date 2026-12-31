#!/usr/bin/env node
// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Build check for the prototype-pollution confirmation oracle in
// app/api/config/merge/route.js. After `npm run build`, the compiled route
// must still read Object.prototype at run time. If the minifier has folded
// the read to a constant (`_prototype_pollution_probe:void 0`), the response
// can never carry "_prototype_pollution_probe":"confirmed", so the build
// fails here instead of shipping a broken exercise.
//
//   node scripts/check-pollution-probe.js [build-dir]   (default: .next)

const fs = require('fs');
const path = require('path');

const PROBE_FIELD = '_prototype_pollution_probe';
// The field's whole value is a constant: it ends at the next , or }
const FOLDED = /_prototype_pollution_probe["']?\s*:\s*(?:void 0|undefined)\s*[,}]/;
const RUNTIME_READ = /Reflect\.get\(\s*Object\.prototype\s*,/;

const buildDir = path.resolve(process.argv[2] || path.join(__dirname, '..', '.next'));
const serverDir = path.join(buildDir, 'server');

function jsFiles(dir) {
  let out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out = out.concat(jsFiles(full));
    } else if (entry.isFile() && entry.name.endsWith('.js')) {
      out.push(full);
    }
  }
  return out;
}

if (!fs.existsSync(serverDir)) {
  console.error('[FAIL] no server build at ' + serverDir + ' - run `npm run build` first');
  process.exit(1);
}

const withProbe = jsFiles(serverDir).filter(
  (file) => fs.readFileSync(file, 'utf-8').includes(PROBE_FIELD)
);

if (withProbe.length === 0) {
  console.error('[FAIL] no compiled server file contains ' + PROBE_FIELD);
  process.exit(1);
}

let failed = false;
for (const file of withProbe) {
  const source = fs.readFileSync(file, 'utf-8');
  const rel = path.relative(buildDir, file);
  if (FOLDED.test(source)) {
    console.error('[FAIL] ' + rel + ': ' + PROBE_FIELD + ' was compiled to a constant');
    failed = true;
  } else if (!RUNTIME_READ.test(source)) {
    console.error('[FAIL] ' + rel + ': ' + PROBE_FIELD + ' no longer reads Object.prototype at run time');
    failed = true;
  } else {
    console.log('[OK] ' + rel + ': ' + PROBE_FIELD + ' reads Object.prototype at run time');
  }
}
process.exit(failed ? 1 : 0);
