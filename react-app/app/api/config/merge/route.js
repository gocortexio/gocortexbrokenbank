// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

// Intentionally vulnerable: Prototype Pollution (CWE-1321)
// Merges user-supplied terminal preference overrides into the defaults.
function deepMerge(target, source) {
  for (const key in source) {
    if (source[key] && typeof source[key] === 'object' && !Array.isArray(source[key])) {
      if (!target[key]) target[key] = {};
      // Vulnerable: no guard against __proto__/constructor/prototype keys, so a
      // crafted payload (e.g. {"__proto__":{"polluted":"yes"}}) walks the
      // prototype chain and pollutes Object.prototype for the whole process
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

const DEFAULT_PREFERENCES = {
  theme: 'green-on-black',
  soundEnabled: true,
  displayCurrency: 'AUD',
};

// Built-ins the probe below relies on, taken before any request runs: a
// "constructor" key in a payload reaches the Object constructor itself, so
// Object.keys could be overwritten by the time the probe needs it.
const ownKeys = Object.keys;
const ownDescriptor = Object.getOwnPropertyDescriptor;

function isObject(value) {
  return value !== null && typeof value === 'object';
}

// The keys a payload plants on Object.prototype, through "__proto__" or
// "constructor": {"prototype": ...}. JSON.parse keeps "__proto__" as an own
// data property of the parsed body, so it is read here as one.
function plantedKeys(overrides) {
  const keys = [];
  if (!isObject(overrides)) return keys;
  const proto = ownDescriptor(overrides, '__proto__');
  if (proto && isObject(proto.value)) keys.push(...ownKeys(proto.value));
  const ctor = ownDescriptor(overrides, 'constructor');
  const prototype = ctor && isObject(ctor.value) ? ownDescriptor(ctor.value, 'prototype') : undefined;
  if (prototype && isObject(prototype.value)) keys.push(...ownKeys(prototype.value));
  return keys;
}

// The key the probe reads back: the first one the current request plants or,
// when it plants none, the one the last polluting request planted, since the
// pollution itself outlives that request.
let probeKey;

export async function POST(request) {
  const overrides = await request.json();
  const merged = deepMerge({ ...DEFAULT_PREFERENCES }, overrides);
  const planted = plantedKeys(overrides);
  if (planted.length) probeKey = planted[0];
  // Response.json/JSON.stringify only serialise own properties, so a polluted
  // Object.prototype key never appears on `merged` itself even when the
  // pollution succeeded. Reading it back off Object.prototype makes the
  // pollution directly observable in this same response (a real confirmation
  // oracle, not a claim that can't be checked over HTTP). It is read with
  // Reflect.get, not as a property read off a fresh object literal: the
  // production minifier assumes such a literal has no extra properties and
  // folds that expression to undefined. scripts/check-pollution-probe.js
  // fails the build if the probe is compiled away.
  const prototypePollutionProbe =
    probeKey === undefined ? undefined : Reflect.get(Object.prototype, probeKey);
  return Response.json({ ...merged, _prototype_pollution_probe: prototypePollutionProbe });
}
