/* SPDX-FileCopyrightText: GoCortexIO */
/* SPDX-License-Identifier: AGPL-3.0-or-later */
/*
 * MIC SiteView HMI - plant monitoring station.
 *
 * Reads /api/meta once, then follows /api/stream (server-sent events, one
 * snapshot a second) and redraws. Every value shown comes from the station's
 * own protocol clients; nothing is computed in the browser except the views.
 * Untrusted text is always set with textContent.
 */
(function () {
  "use strict";

  var DEG = "\u00b0";
  var DOT = " \u00b7 ";
  var NBSP = "\u00a0";   // keeps a value and its unit on one line
  var FEED_TIMEOUT = 5000;

  var meta = null;
  var points = {};
  var snap = null;
  var lastData = 0;
  var feedOpen = false;
  var configFailed = false;
  var built = false;
  var trend = { step: 5, minutes: 120, fields: [], rows: [] };
  var pending = null;

  // -- small helpers -------------------------------------------------------

  function $(id) { return document.getElementById(id); }

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) { e.className = cls; }
    if (text !== undefined && text !== null) { e.textContent = text; }
    return e;
  }

  function svg(tag, attrs) {
    var e = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    return e;
  }

  function setText(id, text) {
    var e = typeof id === "string" ? $(id) : id;
    if (e && e.textContent !== text) { e.textContent = text; }
  }

  function setCls(id, base, extra) {
    var e = typeof id === "string" ? $(id) : id;
    var name = extra ? base + " " + extra : base;
    if (e && e.getAttribute("class") !== name) { e.setAttribute("class", name); }
  }

  // A line of text that is kept to one line is never cut: of its forms,
  // fullest first, the first that fits its box is shown, and the shortest
  // is meant to fit the smallest one-screen window (1366x768). Off screen
  // (the other display) it shows its fullest form until it is drawn.
  function textWidth(e) {
    var r = document.createRange();
    r.selectNodeContents(e);
    return r.getBoundingClientRect().width;
  }

  function boxWidth(e) {
    var cs = getComputedStyle(e);
    return e.getBoundingClientRect().width - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight) -
      parseFloat(cs.borderLeftWidth) - parseFloat(cs.borderRightWidth);
  }

  function fitLine(id, forms) {
    var e = typeof id === "string" ? $(id) : id;
    if (!e) { return; }
    if (!e.getClientRects().length) { setText(e, forms[0]); return; }
    for (var i = 0; i < forms.length; i++) {
      setText(e, forms[i]);
      if (textWidth(e) <= boxWidth(e) + 0.05) { return; }
    }
  }

  // A panel's title line: the title is never cut and the aside beside it is
  // shortened to fit; titleForms, when given, are the forms of a part of the
  // title (the settings block's name), tried only when even the shortest
  // aside does not fit beside the fuller title.
  function fitHead(id, forms, title, titleForms) {
    var aside = $(id);
    var parts = titleForms || [null];
    for (var i = 0; i < parts.length; i++) {
      if (parts[i] !== null) { setText(title, parts[i]); }
      fitLine(aside, forms);
      if (!aside.getClientRects().length || textWidth(aside) <= boxWidth(aside) + 0.05) { return; }
    }
  }

  function pad(n) { return n < 10 ? "0" + n : String(n); }

  function hms(ts) {
    if (!ts) { return "--:--:--"; }
    var d = new Date(ts * 1000);
    return pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes()) + ":" + pad(d.getUTCSeconds());
  }

  function ymd(ts) {
    var d = new Date(ts * 1000);
    return d.getUTCFullYear() + "-" + pad(d.getUTCMonth() + 1) + "-" + pad(d.getUTCDate());
  }

  function duration(seconds) {
    if (seconds === null || seconds === undefined) { return "--"; }
    seconds = Math.max(0, Math.round(seconds));
    if (seconds < 60) { return seconds + "s"; }
    if (seconds < 3600) { return Math.floor(seconds / 60) + "m " + pad(seconds % 60) + "s"; }
    if (seconds < 86400) { return Math.floor(seconds / 3600) + "h " + pad(Math.floor(seconds % 3600 / 60)) + "m"; }
    return Math.floor(seconds / 86400) + "d " + Math.floor(seconds % 86400 / 3600) + "h";
  }

  function unit(u) { return u === "degC" ? DEG + "C" : (u || ""); }

  // A REAL the station could not put in JSON arrives as "NaN", "inf" or "-inf"
  function num(v) { return v === "NaN" ? NaN : v === "inf" ? Infinity : v === "-inf" ? -Infinity : v; }

  // a value as the station shows it, with its unit unless bare
  function fmt(name, value, bare) {
    var p = points[name];
    value = num(value);
    if (value === null || value === undefined || !p) { return "--"; }
    if (typeof value === "number" && !isFinite(value)) {
      return isNaN(value) ? "NaN" : value > 0 ? "+inf" : "-inf";
    }
    if (p.states && value >= 0 && value < p.states.length) { return p.states[Math.round(value)]; }
    if (p.type === "bool") { return value ? "ON" : "OFF"; }
    var u = unit(p.unit);
    // as many decimals as the station actually reads: a register scaled by 10
    // carries tenths, one with scale 1 whole numbers
    var places = p.type === "int" ? 0 : p.modbus_scale ? Math.max(0, Math.round(Math.log(p.modbus_scale) / Math.LN10)) : 1;
    var text = Number(value).toFixed(places);
    return u && !bare ? text + (u === "%" ? "" : " ") + u : text;
  }

  function sameData(container, data) {
    var sig = JSON.stringify(data);
    if (container._sig === sig) { return true; }
    container._sig = sig;
    return false;
  }

  function toast(text, isError) {
    var box = $("toast");
    var item = el("div", isError ? "err" : "", text);
    box.appendChild(item);
    setTimeout(function () { if (item.parentNode) { item.parentNode.removeChild(item); } }, 6000);
  }

  function post(path, body) {
    return fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    }).then(function (r) {
      return r.json().catch(function () { return { ok: false, message: "HTTP " + r.status }; });
    });
  }

  // -- data access -----------------------------------------------------------

  function plcFresh() { return !!(snap && snap.plc && snap.plc.fresh); }
  function pv(name) { return snap && snap.plc && snap.plc.values ? snap.plc.values[name] : undefined; }
  function link(key) { return snap && snap.links ? snap.links[key] : null; }
  function alarm(id) {
    if (!snap) { return null; }
    for (var i = 0; i < snap.alarms.length; i++) { if (snap.alarms[i].id === id) { return snap.alarms[i]; } }
    return null;
  }

  // -- names, states and thresholds from config ----------------------------
  // Nothing the page shows is typed in here: tags, device ids, the asset, the
  // words for each state and every threshold come from config/facility.yaml,
  // through /api/meta and the snapshot.

  function tagOf(name) { return points[name] ? points[name].tag : "--"; }
  function devId(key) { var l = link(key); return l ? l.label : "--"; }
  function stationId() { return snap && snap.hmi && snap.hmi.id ? snap.hmi.id : "--"; }
  function limit(key) { return meta && meta.thresholds ? meta.thresholds[key] : undefined; }

  // the value of a point's named state, as config lists the states
  function stateValue(name, word, fallback) {
    var p = points[name];
    var i = p && p.states ? p.states.indexOf(word) : -1;
    return i >= 0 ? i : fallback;
  }

  var ST = {};
  function resolveStates() {
    ST = {
      entryDelay: stateValue("alarm_state", "ENTRY DELAY", 1), intrusion: stateValue("alarm_state", "INTRUSION", 2),
      inService: stateValue("atm_mode", "IN SERVICE", 0), session: stateValue("atm_mode", "CUSTOMER SESSION", 1),
      supervisor: stateValue("atm_mode", "SUPERVISOR", 2), notReporting: stateValue("atm_mode", "NOT REPORTING", 3),
      idle: stateValue("cdm_state", "IDLE", 0), dispensing: stateValue("cdm_state", "DISPENSING", 1),
      presented: stateValue("cdm_state", "PRESENTED", 2), purging: stateValue("cdm_state", "PURGING", 3),
      empty: stateValue("cdm_state", "EMPTY", 4),
      pcOff: stateValue("atm_pc_state", "OFF", 0), pcBooting: stateValue("atm_pc_state", "BOOTING", 1),
      testNone: stateValue("ups_test_result", "NONE", 0), testPassed: stateValue("ups_test_result", "PASSED", 1),
      testFailed: stateValue("ups_test_result", "FAILED", 2), epoActive: stateValue("ups_epo", "ACTIVE", 1),
      // the states a site without these points never reads (-1)
      exitDelay: stateValue("alarm_state", "EXIT DELAY", -1), noPower: stateValue("cdm_state", "NO POWER", -1),
      testRefused: stateValue("ups_test_result", "REFUSED", -1), refusalNone: stateValue("ups_test_refusal", "NONE", 0)
    };
  }

  // a dotted tag's last part, as a device's own plate shows it: "PC" for
  // ATM-001.PC, "EPO" for UPS-101.EPO
  function suffixOf(name) { return tagOf(name).split(".").pop(); }

  // ATM-001's PC as PLC-01 reports it (input register 13): "off", "booting"
  // or "" while it is up (or the site has no such point)
  function pcState() {
    if (!points.atm_pc_state) { return ""; }
    var pc = pv("atm_pc_state");
    return pc === ST.pcBooting ? "booting" : pc === ST.pcOff ? "off" : "";
  }

  // a level against the configured low-alarm threshold and warning band
  function levelCls(v, lowKey) {
    if (v === undefined || v === null) { return ""; }
    return v < limit(lowKey) ? "alarm" : v < limit("warning_percent") ? "warn" : "";
  }

  // Captions that name a point: data-tag="point" shows its tag, "point:0" and
  // "point:1" the two halves of an instrument bubble, "point:base" the tag
  // without its suffix (UPS-101 for UPS-101.SOC). Each caption on the plan and
  // the one-line carries its point in the page too (data-point), so pointing
  // at it shows where the point lives, as its value does. A caption with
  // data-fit is narrowed to that many units when it is wider (UPS-101.TB
  // between the battery and CDM-101's box).
  function applyTags() {
    var els = document.querySelectorAll("[data-tag]");
    for (var i = 0; i < els.length; i++) {
      var spec = els[i].getAttribute("data-tag").split(":");
      var tag = tagOf(spec[0]), cut = tag.indexOf("-");
      if (spec[1] === "0") { tag = cut < 0 ? tag : tag.slice(0, cut); }
      else if (spec[1] === "1") { tag = cut < 0 ? "" : tag.slice(cut + 1); }
      else if (spec[1] === "base") { tag = tag.split(".")[0]; }
      setText(els[i], tag);
      if (spec[1] === "0" || spec[1] === "1") { fitBubble(els[i]); }
      var room = parseFloat(els[i].getAttribute("data-fit"));
      if (room > 0) { fitText(els[i], room, parseFloat(getComputedStyle(els[i]).fontSize) || 8.5); }
    }
  }

  // A half of an instrument bubble's tag, kept inside the circle: narrowed to
  // the chord at the middle of its letters when it is wider (TIC-101.SP's
  // "101.SP"), as a bubble's lettering is
  function fitBubble(t) {
    var c = t.previousElementSibling;
    while (c && !(c.tagName.toLowerCase() === "circle" && /m-bubble/.test(c.getAttribute("class") || ""))) {
      c = c.previousElementSibling;
    }
    if (!c) { return; }
    var size = parseFloat(getComputedStyle(t).fontSize) || 9.5;
    var r = parseFloat(c.getAttribute("r")), dy = parseFloat(t.getAttribute("y")) - 0.36 * size - parseFloat(c.getAttribute("cy"));
    var chord = 2 * Math.sqrt(Math.max(0, r * r - dy * dy)) - 3;
    if (t.textContent.length * 0.6 * size > chord) {
      t.setAttribute("textLength", chord.toFixed(1));
      t.setAttribute("lengthAdjust", "spacingAndGlyphs");
    } else {
      t.removeAttribute("textLength");
    }
  }

  // data-fill="asset|cam|plc|bus|bms|sis" shows the site's asset or a device id
  function applyNames() {
    var names = { asset: snap.site.asset, cam: devId("cam"), plc: devId("plc"), bus: devId("bus"), bms: devId("bms"),
                  sis: meta && meta.sis ? meta.sis.device : "--" };
    var els = document.querySelectorAll("[data-fill]");
    for (var i = 0; i < els.length; i++) { setText(els[i], names[els[i].getAttribute("data-fill")] || "--"); }
  }

  // The seconds left of the delay that is running, as the panel reports them
  // with AL-100 (AS-100.XT, PLC-01 IR 22): " 23 s", or "" without the point
  function delayLeft() {
    var left = points.alarm_delay_left ? pv("alarm_delay_left") : undefined;
    return typeof left === "number" ? " " + fmt("alarm_delay_left", left) : "";
  }

  // The intrusion system's state, in config's words: maintenance first, then
  // an alarm state other than normal (a delay with its time left), then armed
  // or disarmed. The status strip reads "ARMING - EXIT DELAY 23 s" while the
  // exit delay runs; the plan's zone line, shorter, "EXIT DELAY 23 s".
  function intrusionState() {
    var state = pv("alarm_state"), armed = pv("alarm_armed") === 1;
    if (pv("maintenance_mode") === 1) { return { text: fmt("maintenance_mode", 1), zone: "", sec: "" }; }
    if (state === ST.intrusion) { return { text: fmt("alarm_state", state), zone: "alarm", sec: "intrusion" }; }
    if (state === ST.entryDelay) {
      return { text: fmt("alarm_state", state) + delayLeft(), zone: "alarm", sec: "delay" };
    }
    if (state === ST.exitDelay) {
      var exit = fmt("alarm_state", state) + delayLeft();
      return { text: "ARMING - " + exit, short: exit, zone: "", sec: "delay" };
    }
    return { text: fmt("alarm_armed", armed ? 1 : 0), zone: armed ? "armed" : "", sec: armed ? "armed" : "" };
  }

  // -- header and banner -----------------------------------------------------

  // labels from the snapshot; SIS-01's link joins after PLC-01's when config
  // has a safety controller
  var LINKS = [["plc", "--"], ["bms", "--"], ["bus", "--"], ["cam", "--"]];

  function makePill(key) {
    var pill = el("div", "pill init");
    pill.id = "pill-" + key;
    pill.appendChild(el("span", "dot"));
    pill.appendChild(el("span", "", "--"));
    pill.appendChild(el("span", "pill-state", "INIT"));
    return pill;
  }

  function buildHeader() {
    var box = $("h-links");
    LINKS.concat([["feed", "--"]]).forEach(function (pair) { box.appendChild(makePill(pair[0])); });
  }

  function addSisLink() {
    if (LINKS.some(function (pair) { return pair[0] === "sis"; })) { return; }
    LINKS.splice(1, 0, ["sis", "--"]);
    var box = $("h-links");
    box.insertBefore(makePill("sis"), $("pill-bms"));
  }

  function renderHeader() {
    var site = snap.site || {};
    setText("h-product", (snap.hmi.product || "--") + " " + (snap.hmi.version || ""));
    setText("h-site", (site.id || "") + DOT + (site.name || "") + DOT + (site.asset || "") + " " + (site.asset_model || ""));
    setText("h-op", snap.hmi.operator || "--");
    setText("h-level", snap.hmi.access_level || "--");
    setText("m-model", site.asset_model || "");
    LINKS.forEach(function (pair) {
      var l = link(pair[0]);
      var status = l ? l.status : "init";
      var pill = $("pill-" + pair[0]);
      setCls(pill, "pill", status);
      setText(pill.children[1], l ? l.label : "--");
      setText(pill.lastChild, status === "ok" ? "OK" : status === "fail" ? "COMM FAIL" : "INIT");
      pill.title = l ? l.protocol + DOT + l.endpoint + (l.error ? DOT + l.error : "") : "";
    });
    setText($("pill-feed").children[1], stationId());
    // the pills' state words go when they would not all fit (several links
    // failing on a narrower window): the state stays in each pill's dot,
    // border and tooltip
    var box = $("h-links");
    box.classList.remove("tight");
    if (box.scrollWidth > box.clientWidth) { box.classList.add("tight"); }
    applyNames();
    document.title = (snap.hmi.product || "") + " - " + (site.id || "") + (snap.alarm_counts.unacked ? " (" + snap.alarm_counts.unacked + ")" : "");
  }

  function renderFeedPill() {
    var pill = $("pill-feed");
    if (configFailed) {
      setCls(pill, "pill", "fail");
      setText(pill.lastChild, "LOST");
      document.body.classList.add("feed-lost");
      setText("lost-t", "Cannot load the station configuration from the server. Retrying...");
      return;
    }
    var ok = feedOpen && Date.now() - lastData < FEED_TIMEOUT;
    setCls(pill, "pill", ok ? "ok" : (lastData ? "fail" : "init"));
    setText(pill.lastChild, ok ? "LIVE" : (lastData ? "LOST" : "INIT"));
    document.body.classList.toggle("feed-lost", !!lastData && !ok);
    if (!ok) {
      // Nothing current to act on: lock the controls until the next snapshot,
      // and drop a confirmation that was opened against data now out of date.
      document.body.classList.add("plc-down");
      var buttons = document.querySelectorAll(".ctl button, #b-ack, #alarms button");
      for (var i = 0; i < buttons.length; i++) { buttons[i].disabled = true; }
      if (pending) { closeDialog(); }
    }
    var own = $("hmi-row-state");
    if (own) {
      setText(own, ok ? "OK" : lastData ? "LOST" : "INIT");
      setCls(own, ok ? "st-ok" : "st-fail");
    }
    if (!ok && lastData) {
      setText("lost-t", "No data from the station server for " + duration((Date.now() - lastData) / 1000) + ". Reconnecting...");
    }
  }

  function renderBanner() {
    var top = null;
    snap.alarms.forEach(function (a) { if (!top && !a.acked) { top = a; } });
    if (!top) { snap.alarms.forEach(function (a) { if (!top && a.active) { top = a; } }); }
    var banner = $("banner");
    var counts = snap.alarm_counts;
    setText("b-count", "UNACK " + counts.unacked + DOT + "ACTIVE " + counts.active);
    $("b-ack").disabled = counts.unacked === 0;
    if (!top) {
      setCls(banner, "banner");
      setCls("b-sev", "sev");
      setText("b-sev", "--");
      setText("b-text", "No active alarms");
      return;
    }
    setCls(banner, "banner", "sev-" + top.severity + (top.acked ? "" : " unacked"));
    setCls("b-sev", "sev", top.severity);
    setText("b-sev", top.severity.toUpperCase());
    setText("b-text", hms(top.raised) + "  " + top.tag + "  " + top.message + (top.active ? "" : "  (RTN)"));
  }

  // A siren sounded by hand (a test, whether or not an intrusion is latched; the station decides, snapshot siren): the whole seconds
  // left of the configured test time, as the station counts them (the
  // snapshot's siren), or null
  function sirenTest() {
    var s = snap && snap.siren;
    return s && s.sounding && s.test && typeof s.left === "number" ? s.left : null;
  }

  // -- mimic -------------------------------------------------------------------

  // UPS-101's charge bar on the one-line, in the drawing's units
  var SOC_BAR = 50;

  // UPS-101.RT as a UPS's card means it: the minutes to UPS-101.LBCO at the
  // present load and battery temperature, an estimate, so its basis goes with
  // it. [first line, second line, class, the point the second line shows]:
  // "RT 50 min est." over "at 410 W" (JT-101 from the same read), ">120 min"
  // at the top of its register's range, "RT --" over "output off" while
  // UPS-101.OUT is OFF (no load to estimate at), "RT 0 min" over "no battery"
  // with BI-101 open or the battery failed, or over "at cut-off" with no
  // charge left above the cut-off.
  function runtimeText() {
    var rt = pv("ups_runtime"), p = points.ups_runtime || {}, tag = suffixOf("ups_runtime");
    var high = p.display ? p.display[1] : null;
    var noBattery = pv("battery_isolator") === st("battery_isolator", "OPEN", 0) ||
      pv("ups_battery_fault") === st("ups_battery_fault", "FAILED", 1);
    if (typeof rt !== "number") { return [tag + " --", "", "", "ups_runtime"]; }
    if (noBattery) { return [tag + " " + fmt("ups_runtime", 0), "no battery", "alarm", "battery_isolator"]; }
    if (pv("load_powered") === 0) { return [tag + " --", "output off", "alarm", "load_powered"]; }
    if (rt <= 0) { return [tag + " " + fmt("ups_runtime", 0), "at cut-off", "alarm", "ups_low_cutoff"]; }
    var shown = high !== null && rt >= high ? ">" + fmt("ups_runtime", high) : fmt("ups_runtime", rt);
    return [tag + " " + shown + " est.", "at " + fmt("power_draw", pv("power_draw")), "", "power_draw"];
  }

  function mval(id, name, cls) {
    var fresh = plcFresh();
    var e = $(id);
    if (!e.hasAttribute("data-point")) { e.setAttribute("data-point", name); }
    setText(e, fresh ? fmt(name, pv(name)) : "COMM");
    setCls(e, e.getAttribute("class").split(" ")[0], fresh ? (cls || "") : "bad");
  }

  // Where a learner finds a point with their own tools: its S7 address on the
  // safety controller (and an analog input's word), the Modbus register (and
  // its scale), the BACnet object and the MQTT topic.
  function where(name) {
    var p = points[name];
    if (!p) { return ""; }
    var parts = [p.tag + " " + p.label];
    if (p.s7) { parts.push("S7 " + p.s7 + (p.s7_raw ? ", raw " + p.s7_raw.split(" ")[0] : "")); }
    if (p.modbus) {
      parts.push("Modbus " + p.modbus + (p.modbus_scale && p.modbus_scale !== 1 ? " (x" + p.modbus_scale +
        (p.modbus_signed ? ", signed" : "") + ")" : p.modbus_signed ? " (signed)" : ""));
    }
    if (p.bacnet) { parts.push("BACnet " + p.bacnet); }
    if (p.mqtt) { parts.push("MQTT " + p.mqtt); }
    return parts.join(DOT);
  }

  // An analog input's field signal first: its input word, then the channel
  // value the program uses
  function whereRaw(name) {
    var p = points[name];
    if (!p || !p.s7_raw) { return where(name); }
    return p.tag + " " + p.label + DOT + "S7 " + p.s7_raw + ", the field signal" +
      (p.s7 ? DOT + "channel value S7 " + p.s7 : "");
  }

  var WHERE_LINE = { mimic: "mimic-where", power: "power-where", "power-controls": "power-where", "sis-display": "sis-where" };

  // The line under a drawing, kept to one line: the whole text, else without
  // the label (the tag and its addresses), else with fewer of the addresses
  function whereForms(text) {
    var parts = text.split(DOT), forms = [text], tag = parts[0].split(" ")[0];
    for (var n = parts.length - 1; n >= 1; n--) { forms.push([tag].concat(parts.slice(1, n + 1)).join(DOT)); }
    return forms;
  }

  // the lines' first words, until something is pointed at
  var WHERE_HINT = {
    "mimic-where": ["Point at a value to see where it lives: its Modbus register, BACnet object and MQTT topic.",
                    "Point at a value to see where it lives: Modbus, BACnet and MQTT.",
                    "Point at a value to see where it lives."],
    "sis-where": ["Point at a value to see where it lives: its S7 address on the safety controller, its Modbus register and MQTT topic.",
                  "Point at a value to see where it lives: its S7 address, Modbus register and MQTT topic.",
                  "Point at a value to see where it lives."]
  };
  WHERE_HINT["power-where"] = WHERE_HINT["mimic-where"];

  function fitHints() {
    Object.keys(WHERE_HINT).forEach(function (id) {
      if (!$(id).hasAttribute("data-used")) { fitLine(id, WHERE_HINT[id]); }
    });
  }

  // an element with data-where says where it lives itself (a CPU LED, an
  // analog input's channel LED); one with data-point is a point's
  function showWhere(ev) {
    var t = ev.target && ev.target.closest ? ev.target.closest("[data-point],[data-where]") : null;
    if (t) {
      var line = WHERE_LINE[ev.currentTarget.id] || "power-where";
      $(line).setAttribute("data-used", "1");
      fitLine(line,
              whereForms(t.hasAttribute("data-where") ? t.getAttribute("data-where") : where(t.getAttribute("data-point"))));
    }
  }

  function renderMimic() {
    var fresh = plcFresh();
    // TT-101 is red while PLC-01 reports TAH-101 (which clears a little
    // below the threshold, not at it), amber in the warning band below it
    var over = meta.thresholds.over_temperature;
    var temp = pv("enclosure_temp");
    mval("m-tt", "enclosure_temp", pv("temp_alarm") === 1 ? "alarm" : temp >= over - limit("over_temperature_warning_margin") ? "warn" : "");
    mval("m-sp", "temp_setpoint");
    mval("m-mt", "humidity");
    mval("m-xs", "tamper", pv("tamper") ? "alarm" : "");
    setCls("m-xs-b", "m-bubble", fresh && pv("tamper") ? "alarm" : "");
    // FAN-101 turns at the speed PLC-01 reports (input register 10): AUTO while
    // TIC-101 drives it (FAN-101.OVR at 0), MAN while the override sets it
    var speed = pv("fan_speed"), manual = pv("fan_override") > 0;
    var fanBlades = $("m-fan");
    var turning = fresh && speed > 0;
    setCls(fanBlades, "m-fan-blades", turning ? "spin" : "");
    // one turn in 2 s at 30 %: the running animation's rate follows the speed
    var spin = fanBlades.getAnimations ? fanBlades.getAnimations() : [];
    for (var a = 0; a < spin.length; a++) { spin[a].playbackRate = turning ? speed / 30 : 0; }
    var fanText = $("m-fan-t");
    if (!fanText.hasAttribute("data-point")) { fanText.setAttribute("data-point", "fan_speed"); }
    setText(fanText, fresh ? (manual ? "MAN " : "AUTO ") + fmt("fan_speed", speed) : "COMM");
    setCls(fanText, "m-label", !fresh ? "bad" : manual ? "warn" : "");
    setCls("m-fan-c", "m-dev", fresh ? (turning ? (manual ? "warn" : "ok") : "warn") : "bad");

    var armed = pv("alarm_armed") === 1;
    var doorOpen = pv("door_closed") === 0;
    var door2Open = pv("service_door_closed") === 0;
    var door = $("m-door");
    door.setAttribute("transform", fresh && doorOpen ? "rotate(70 90 146)" : "");
    setCls(door, "m-door", fresh && doorOpen ? (armed && !pv("maintenance_mode") ? "alarm" : "open") : "");
    mval("m-zs1", "door_closed", doorOpen ? "warn" : "");
    var door2 = $("m-door2");
    door2.setAttribute("transform", fresh && door2Open ? "rotate(-70 586 200)" : "");
    setCls(door2, "m-door", fresh && door2Open ? (armed && !pv("maintenance_mode") ? "alarm" : "open") : "");
    mval("m-zs2", "service_door_closed", door2Open ? "warn" : "");

    var released = pv("strike_release") === 1;
    setCls("m-strike", "m-dev", fresh ? (released ? "warn" : "ok") : "bad");
    $("m-shackle").setAttribute("d", released && fresh ? "M570 206 V198 A4 4 0 0 1 578 198 V200" : "M570 206 V202 A4 4 0 0 1 578 202 V206");
    mval("m-strike-t", "strike_release", released ? "warn" : "");

    var motion = pv("motion") === 1;
    setCls("m-pir", "m-pir", fresh && motion ? "on" : "");
    setCls("m-md", "m-dev", fresh ? (motion ? "warn" : "ok") : "bad");
    mval("m-md-t", "motion", motion ? "warn" : "");

    var siren = pv("siren") === 1;
    setCls("m-siren", "m-dev m-siren", fresh ? (siren ? "alarm on" : "ok") : "bad");
    mval("m-siren-t", "siren", siren ? "alarm" : "");
    // a siren sounded by hand is a test: the plant stops it after the
    // configured test time, so the plan counts it down ("TEST 4 s")
    var test = sirenTest();
    if (fresh && test !== null) { setText("m-siren-t", "TEST " + test + " s"); }

    // AS-100: armed or disarmed, and the delay that is running with its time
    // left (AS-100.XT), "EXIT 23 s" or "ENTRY 14 s"
    var state = pv("alarm_state");
    var delaying = state === ST.exitDelay || state === ST.entryDelay;
    setCls("m-as", "m-dev", fresh ? (state === ST.intrusion ? "alarm" : delaying ? "warn" : armed ? "ok" : "") : "bad");
    mval("m-as-t", "alarm_armed", armed ? "" : "warn");
    $("m-as-t").setAttribute("data-point", delaying && points.alarm_delay_left ? "alarm_delay_left" : "alarm_armed");
    if (fresh && delaying && points.alarm_delay_left) {
      setText("m-as-t", (state === ST.exitDelay ? "EXIT" : "ENTRY") + delayLeft());
      setCls("m-as-t", "m-value", "warn");
    }

    var zone = $("m-zone"), is = intrusionState();
    // the fire function's relays to PLC-01 as SIS-01 reports them take the
    // zone line: "FIRE - SIF-2 TRIPPED" while its trip relay (Q0.7) is
    // energised, else "FIRE - SIF-2 BYPASSED" or "FIRE - SIF-2 DEMAND" while
    // its fire relay (Q1.1) is, bypassed or within its trip delay
    var fire = fireZone();
    zone.setAttribute("data-point", fire ? (fire.tripped ? "sif2_tripped" : "sif2_demand") : "alarm_state");
    setText(zone, fire ? fire.text : fresh ? is.short || is.text : "STATE UNKNOWN");
    setCls(zone, "m-zone", fire ? "fire" : fresh ? is.zone : "");
    setText("m-comm", fresh ? "" : "COMM FAIL - VALUES NOT CURRENT");

    var camOnline = snap.camera.online;
    var mode = pv("atm_mode"), cdmState = pv("cdm_state"), level = pv("cassette_level");
    var inhibited = pv("dispenser_inhibit") === 1;
    var cashOut = ["cdm_cash_out", "cdm_no_session", "cdm_supervisor"].some(function (k) {
      var a = alarm(k); return a && a.active;
    });
    // ATM-001's mode is NOT REPORTING while its PC is not up, so the line
    // says why: the PC booting (ATM-001.PC, after a power loss or once the
    // enclosure has cooled), shut down for heat (ATM-001.TSD), or off. With
    // UPS-101.OUT off the PC has no supply at all: PC OFF, whatever a thermal
    // shutdown reported before (PLC-01 clears it with the power)
    var tsd = pv("atm_thermal_shutdown") === 1, pc = pcState(), unpowered = pv("load_powered") === 0;
    var pcShown = pc === "booting" || (pc === "off" && (!tsd || unpowered));
    $("m-atm-mode").setAttribute("data-point", pcShown ? "atm_pc_state" : tsd ? "atm_thermal_shutdown" : "atm_mode");
    setText("m-atm-mode", fresh ? "MODE " + fmt("atm_mode", mode) +
      (pcShown ? DOT + suffixOf("atm_pc_state") + " " + fmt("atm_pc_state", pv("atm_pc_state"))
        : tsd ? DOT + "THERMAL " + fmt("atm_thermal_shutdown", 1) : "") : "MODE COMM");
    setCls("m-atm-mode", "m-label", !fresh ? "" : pc === "booting" ? "warn" : tsd || pc === "off" ? "alarm"
      : mode === ST.supervisor ? "warn" : "");
    // CDM-101 with no power reads NO POWER (PLC-01 IR 7): the box and its
    // cassette bar greyed, nothing claimed of it
    var noPower = cdmState === ST.noPower;
    setCls("m-cdm", "m-box", !fresh ? "" : noPower ? "off" : cashOut || cdmState === ST.empty ? "alarm"
      : cdmState !== ST.idle || inhibited ? "warn" : "ok");
    $("m-cdm-t").setAttribute("data-point", inhibited && cdmState === ST.idle ? "dispenser_inhibit" : "cdm_state");
    setText("m-cdm-t", !fresh ? "COMM" : inhibited && cdmState === ST.idle ? fmt("dispenser_inhibit", 1) : fmt("cdm_state", cdmState));
    setCls("m-cdm-t", "m-value", !fresh ? "bad" : noPower ? "off" : cashOut || cdmState === ST.empty ? "alarm"
      : cdmState !== ST.idle ? "warn" : "");
    var cbar = $("m-cdm-bar"), lvl = points.cassette_level && points.cassette_level.display;
    var lvlFrac = lvl ? (level - lvl[0]) / (lvl[1] - lvl[0]) : 0;
    cbar.setAttribute("width", fresh && level !== undefined ? (60 * Math.max(0, Math.min(1, lvlFrac))).toFixed(1) : "0");
    setCls(cbar, "m-soc", noPower ? "off" : levelCls(level, "cassette_low_percent"));

    setCls("m-fov", "m-fov", camOnline ? "" : "off");
    setCls("m-cam", "m-dev", camOnline ? "ok" : "alarm");
    var rec = snap.camera.reported_recording;
    $("m-cam-t").setAttribute("data-point", "camera_record");
    setText("m-cam-t", !camOnline ? "NO SIGNAL" : rec === null ? "ONLINE" : fmt("camera_record", rec ? 1 : 0));
    setCls("m-cam-t", "m-value", camOnline ? "" : "alarm");

    // power, as PLC-01 reports it: the incoming breaker (CB-101), the mains
    // at the UPS input (EA-101, ET-101), the UPS's mode (UPS-101.BATT: MAINS
    // or BATTERY, also during a self-test), its runtime (UPS-101.RT) and
    // cut-off (UPS-101.LBCO), its output switch (UPS-101.ENA) and its output
    // (UPS-101.OUT: OFF with the switch off, or once the battery is down to
    // the cut-off with the mains still out)
    var mainsOk = pv("mains_ok") === 1;
    var breakerOpen = pv("mains_breaker") === 0;
    var onBatt = pv("ups_on_battery") === 1;
    var loadOff = pv("load_powered") === 0;
    var enaOff = pv("ups_output_enable") === 0;
    var soc = pv("ups_battery"), cut = pv("ups_low_cutoff");
    // With CB-101 open the grid side cannot be seen from here: neither live
    // nor dead. Closed, a dead mains is the grid.
    setCls("m-src", "m-dev", fresh ? (mainsOk ? "ok" : breakerOpen ? "" : "alarm") : "bad");
    setCls("m-flow0", "m-flow", fresh ? (mainsOk ? "live" : breakerOpen ? "" : "dead") : "bad");
    var blade = $("m-cb");
    if (!blade.hasAttribute("data-point")) { blade.setAttribute("data-point", "mains_breaker"); }
    blade.setAttribute("transform", fresh && breakerOpen ? "rotate(-30 84 302)" : "");
    setCls(blade, "m-cb", fresh ? (breakerOpen ? "alarm" : "ok") : "bad");
    // CB-101's state as PLC-01 has it: its auxiliary contact (coil 6),
    // FAILED TO CLOSE from the discrepancy check (CB-101.FTC, DI 20) and
    // TRIPPED (SHUNT) from its bell alarm (CB-101.TRP, DI 21) against OPEN
    var ftc = pv("mains_breaker_failed") === 1, trp = breakerOpen && pv("mains_breaker_tripped") === 1;
    var cbv = $("m-cb-v");
    cbv.setAttribute("data-point", ftc ? "mains_breaker_failed" : trp ? "mains_breaker_tripped" : "mains_breaker");
    setText(cbv, !fresh ? "COMM" : ftc ? fmt("mains_breaker_failed", 1)
      : trp ? fmt("mains_breaker_tripped", 1) + " (SHUNT)" : fmt("mains_breaker", pv("mains_breaker")));
    setCls(cbv, "m-value", !fresh ? "bad" : breakerOpen ? (ftc || trp ? "alarm s" : "alarm") : "");
    setCls("m-flow1", "m-flow", fresh ? (mainsOk ? "live" : "dead") : "bad");
    setCls("m-flow2", "m-flow", fresh ? (loadOff ? "dead" : onBatt ? "batt" : "live") : "bad");
    mval("m-et", "mains_voltage", mainsOk ? "" : "alarm");
    mval("m-ea", "mains_ok", mainsOk ? "" : "alarm");
    mval("m-soc", "ups_battery", levelCls(soc, "ups_low_percent"));
    $("m-mode").setAttribute("data-point", loadOff ? "load_powered" : "ups_on_battery");
    setText("m-mode", fresh ? "SUPPLY " + (loadOff ? fmt("load_powered", 0) : fmt("ups_on_battery", onBatt ? 1 : 0)) : "COMM");
    setCls("m-mode", "m-label", fresh && loadOff ? "alarm" : "");
    // UPS-101.RT is an estimate, so its basis is shown with it: "RT 50 min
    // est." over "at 410 W" (JT-101 from the same read), ">120" at the top
    // of its register, "--" with the output off, 0 with no battery
    var rt = runtimeText();
    setText("m-rt", fresh ? rt[0] : "COMM");
    setText("m-rt-b", fresh ? rt[1] : "");
    setCls("m-rt", "m-rt", !fresh ? "bad" : rt[2]);
    setCls("m-rt-b", "m-rt", !fresh ? "bad" : rt[2]);
    $("m-rt-b").setAttribute("data-point", rt[3]);
    setCls("m-ups", "m-box", fresh ? (loadOff ? "alarm" : onBatt ? "warn" : "ok") : "");
    // UPS-101's emergency power off input (PLC-01 DI 19), closed by SIS-01's
    // power shutdown relay XY-401A: a normally open contact, closed and red
    // while it reads ACTIVE (the output off whatever the mains and battery)
    if (points.ups_epo) {
      var epo = pv("ups_epo") === ST.epoActive;
      var epoBlade = $("m-epo");
      epoBlade.setAttribute("transform", fresh && epo ? "" : "rotate(-35 379 301)");
      setCls(epoBlade, "m-contact", !fresh ? "bad" : epo ? "alarm" : "");
      setText("m-epo-t", suffixOf("ups_epo") + (fresh && epo ? " " + fmt("ups_epo", 1) : ""));
      setCls("m-epo-t", "m-epo-t", !fresh ? "bad" : epo ? "alarm" : "");
    }
    // the charge bar, SOC_BAR units long, with the cut-off marked on it
    var bar = $("m-soc-bar");
    bar.setAttribute("width", fresh && soc !== undefined ? (SOC_BAR * Math.max(0, Math.min(100, soc)) / 100).toFixed(1) : "0");
    setCls(bar, "m-soc", levelCls(soc, "ups_low_percent"));
    var cutLine = $("m-cut");
    if (!cutLine.hasAttribute("data-point")) { cutLine.setAttribute("data-point", "ups_low_cutoff"); }
    var showCut = fresh && typeof cut === "number";
    var cutX = (250 + SOC_BAR * Math.max(0, Math.min(100, showCut ? cut : 0)) / 100).toFixed(1);
    cutLine.setAttribute("x1", cutX);
    cutLine.setAttribute("x2", cutX);
    cutLine.setAttribute("visibility", showCut ? "visible" : "hidden");
    setCls(cutLine, "m-cut", showCut && cut > limit("ups_cutoff_warning_percent") ? "warn" : "");
    mval("m-jt", "power_draw");
    mval("m-ena", "ups_output_enable", enaOff ? "alarm" : "");
    // the load box, coloured by its supply: with UPS-101.OUT off ATM-001 has
    // no supply, and a one-line marks a load with none DE-ENERGISED; while it
    // is supplied, its PC booting (ATM-001.PC), or up or shut down for heat
    // (ATM-001.TSD)
    setCls("m-load", "m-box", fresh ? (loadOff ? "alarm" : onBatt ? "warn" : "ok") : "");
    var loadText = $("m-load-t");
    var bootingShown = fresh && !loadOff && pc === "booting";
    loadText.setAttribute("data-point", fresh && loadOff ? "load_powered" : bootingShown ? "atm_pc_state"
      : "atm_thermal_shutdown");
    setText(loadText, !fresh ? "COMM" : loadOff ? "DE-ENERGISED"
      : bootingShown ? suffixOf("atm_pc_state") + " " + fmt("atm_pc_state", pv("atm_pc_state"))
      : "THERMAL " + fmt("atm_thermal_shutdown", pv("atm_thermal_shutdown")));
    setCls(loadText, "m-label", !fresh ? "bad" : loadOff ? "alarm" : bootingShown ? "warn" : tsd ? "alarm" : "");
    // beside a thermal shutdown, the PC's own restart point (from config):
    // it boots once the enclosure has cooled to it
    var restart = limit("atm_restart_temp");
    var restartShown = fresh && !loadOff && tsd && typeof restart === "number";
    setText("m-load-r", restartShown ? "RESTART AT " + fmt("enclosure_temp", restart) : "");
    setCls("m-load-r", "m-label", restartShown ? "warn" : "");
    var l = link("plc");
    setText("mimic-aside", l && l.status === "ok" ? devId("plc") + " scan " + (l.latency_ms !== null ? l.latency_ms + " ms" : "--")
      : devId("plc") + " COMM FAIL");
    fitHead("power-aside", l && l.status === "ok" ? ["read from and written to " + devId("plc") + " over Modbus/TCP",
      devId("plc") + DOT + "Modbus/TCP"] : [devId("plc") + " COMM FAIL"]);
  }

  // -- security and controls ---------------------------------------------------

  // Which values each command offers, and how the button is coloured. The
  // button's caption is the point's state name from config.
  var COMMANDS = {
    alarm_armed: [[1, ""], [0, "danger"]],
    maintenance_mode: [[1, "warn"], [0, ""]],
    strike_release: [[1, "warn"]],
    siren: [[1, "warn"], [0, ""]],
    camera_record: [[1, ""], [0, "danger"]],
    dispenser_inhibit: [[1, "danger"], [0, ""]],
    mains_breaker: [[1, ""], [0, "danger"]],
    ups_output_enable: [[1, ""], [0, "danger"]],
    ups_test: [[1, "warn"]],                // momentary: it returns to IDLE by itself
    ups_charge_mode: [[0, ""], [1, "warn"]]
  };

  // The power controls sit under the one-line, in this order: the breaker,
  // the UPS output, the self-test next to its duration, the cut-off, the
  // charge mode.
  var POWER = ["mains_breaker", "ups_output_enable", "ups_test", "ups_test_seconds", "ups_low_cutoff", "ups_charge_mode"];

  // A station control is a point PLC-01 serves: SIS-01's commands and
  // settings have no Modbus address, and change only at its cabinet or over S7.
  function isControl(p) { return !!(p && p.writable && p.modbus); }

  function buildControls() {
    var box = $("controls"), sbox = $("setpoints"), pbox = $("power-controls");
    meta.points.forEach(function (p) {
      if (isControl(p) && POWER.indexOf(p.name) < 0) {
        (p.kind === "command" ? box : sbox).appendChild(controlRow(p));
      }
    });
    POWER.forEach(function (name) {
      if (isControl(points[name])) { pbox.appendChild(controlRow(points[name])); }
    });
  }

  // One control: the tag, the state, the label and address, and either the
  // command's buttons or the setpoint's input.
  function controlRow(p) {
    var row = el("div", "ctl");
    row.setAttribute("data-point", p.name);   // for the line that says where it lives
    // where its label line is not shown (one line a control up to 1000 px
    // high, so at 1366x768 and 1440x900) the tooltip carries the label, the
    // siren's test time with it
    row.title = controlLabel(p) + DOT + (p.modbus || "--");
    row.appendChild(el("div", "c-tag", p.tag));
    var state = el("div", "c-state", "--");
    state.id = "c-" + p.name;
    row.appendChild(el("div", "", ""));
    row.appendChild(state);
    // the label and where it is written, the label alone where both do not fit
    var cname = el("div", "c-name", controlLabel(p));
    cname.id = "cn-" + p.name;
    row.appendChild(cname);
    var actions = el("div", "c-actions");
    if (p.kind === "command") {
      (COMMANDS[p.name] || [[1, ""], [0, ""]]).forEach(function (a) {
        var b = el("button", "btn small " + a[1], fmt(p.name, a[0]));
        b.type = "button";
        b.disabled = true;
        b.dataset.point = p.name;
        b.dataset.value = String(a[0]);
        b.addEventListener("click", function () { confirmCommand(p, a[0]); });
        actions.appendChild(b);
      });
      row.appendChild(actions);
    } else {
      actions.appendChild(el("span", "c-range", rangeText(p)));
      var input = el("input");
      input.type = "number";
      input.step = p.type === "int" ? "1" : String(1 / (p.modbus_scale || 1));
      if (p.min !== null) { input.min = String(p.min); }
      if (p.max !== null) { input.max = String(p.max); }
      input.id = "in-" + p.name;
      input.setAttribute("aria-label", p.tag + " new value");
      var set = el("button", "btn small", "Set");
      set.type = "button";
      set.disabled = true;
      set.dataset.point = p.name;
      set.addEventListener("click", function () {
        var parsed = parseSetpoint(p, input);
        if (parsed.error) { toast(p.tag + ": " + parsed.error, true); return; }
        confirmCommand(p, parsed.value);
      });
      input.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter") {
          // Without preventDefault the same key press would reach Execute,
          // which has focus by then, and skip the confirmation.
          ev.preventDefault();
          set.click();
        }
      });
      actions.appendChild(input);
      actions.appendChild(set);
      row.appendChild(actions);
    }
    return row;
  }

  // A control's label. The siren's says how long it sounds: sounded from here
  // it is a test, which the plant stops after the configured test time; on
  // an alarm it sounds for XA-100.DUR ("Siren (test 5 s; on alarm
  // XA-100.DUR)")
  function controlLabel(p) {
    if (p.name === "siren" && meta && typeof meta.siren_test_seconds === "number") {
      return p.label + " (test " + meta.siren_test_seconds + " s; on alarm " + tagOf("siren_duration") + ")";
    }
    return p.label;
  }

  // UPS-101's last self-test result (UPS-101.TRES, input register 14) beside
  // the TEST control while it is idle: "IDLE", the station's separator and
  // "LAST REFUSED", with the card's reason for a refusal (UPS-101.TRSN, IR
  // 21) after it, "LAST REFUSED: ON BATTERY"; nothing before the first test
  function lastTest() {
    var r = pv("ups_test_result"), why = points.ups_test_refusal ? pv("ups_test_refusal") : undefined;
    var reason = r === ST.testRefused && typeof why === "number" && why !== ST.refusalNone
      ? ": " + fmt("ups_test_refusal", why) : "";
    return points.ups_test_result && typeof r === "number" && r !== ST.testNone ? DOT + "LAST " + fmt("ups_test_result", r) +
      reason : "";
  }

  function testCls() {
    var r = points.ups_test_result ? pv("ups_test_result") : undefined;
    return typeof r !== "number" || r === ST.testNone ? "" : r === ST.testFailed ? "alarm" : r === ST.testPassed ? "on" : "warn";
  }

  function renderControls() {
    var fresh = plcFresh();
    document.body.classList.toggle("plc-down", !fresh);
    meta.points.forEach(function (p) {
      if (!isControl(p)) { return; }
      var v = pv(p.name);
      var cls = "";
      if (!fresh) { cls = "bad"; }
      else if (p.name === "alarm_armed") { cls = v ? "on" : "warn"; }
      else if (p.name === "camera_record") { cls = v ? "on" : "warn"; }
      else if (p.name === "siren") { cls = v ? "alarm" : ""; }
      else if (p.name === "maintenance_mode" || p.name === "strike_release") { cls = v ? "warn" : ""; }
      else if (p.name === "dispenser_inhibit") { cls = v ? "warn" : "on"; }
      else if (p.name === "mains_breaker" || p.name === "ups_output_enable") { cls = v ? "on" : "alarm"; }
      else if (p.name === "ups_test") { cls = v ? "warn" : testCls(); }
      else if (p.name === "ups_charge_mode") { cls = v ? "warn" : ""; }   // BOOST heats the battery
      // a cut-off above the configured warning drops the load early in an outage
      else if (p.name === "ups_low_cutoff") { cls = v > limit("ups_cutoff_warning_percent") ? "warn" : ""; }
      var test = p.name === "siren" && v ? sirenTest() : null;
      setText("c-" + p.name, !fresh ? "COMM" : p.name === "ups_test" && !v ? fmt(p.name, v) + lastTest()
        : test !== null ? fmt(p.name, v) + DOT + "TEST " + test + " s" : fmt(p.name, v));
      fitLine("cn-" + p.name, [controlLabel(p) + DOT + devId("plc") + " " + (p.modbus || "--"), controlLabel(p), p.label]);
      setCls("c-" + p.name, "c-state", cls);
      var input = $("in-" + p.name);
      if (input && document.activeElement !== input && input.value === "") {
        input.placeholder = fresh && v !== undefined ? String(v) : "";
      }
    });
    var plc = devId("plc");
    fitHead("ctl-aside", ["written to " + plc + " over Modbus/TCP", plc + " over Modbus/TCP", plc + DOT + "Modbus/TCP", "Modbus/TCP"]);
    var buttons = document.querySelectorAll(".ctl button");
    for (var i = 0; i < buttons.length; i++) {
      var b = buttons[i];
      b.disabled = !fresh;
      if (b.dataset.value !== undefined) {
        b.classList.toggle("active", fresh && String(pv(b.dataset.point)) === b.dataset.value);
      }
    }
    var sec = $("sec");
    if (!fresh) {
      setCls(sec, "sec-state", "bad");
      setText("sec-v", "COMM FAIL");
      fitLine("sec-s", [devId("plc") + " not answering; state unknown", devId("plc") + " not answering"]);
      return;
    }
    var is = intrusionState();
    setCls(sec, "sec-state", is.sec);
    setText("sec-v", is.text);
    // the delays by their labels, or by their tags where the labels do not fit
    var first = tagOf("alarm_armed") + " " + fmt("alarm_armed", pv("alarm_armed"));
    var named = [first], tagged = [first];
    ["alarm_exit_delay", "alarm_entry_delay", "siren_duration"].forEach(function (name) {
      if (points[name]) {
        named.push(points[name].label + " " + fmt(name, pv(name)));
        tagged.push(tagOf(name) + " " + fmt(name, pv(name)));
      }
    });
    fitLine("sec-s", [named.join(DOT), tagged.join(DOT)]);
  }

  function rangeText(p) {
    var u = unit(p.unit) ? " " + unit(p.unit) : "";
    if (p.min !== null && p.max !== null) { return p.min + " to " + p.max + u; }
    if (p.min !== null) { return "at least " + p.min + u; }
    if (p.max !== null) { return "at most " + p.max + u; }
    return "";
  }

  function parseSetpoint(p, input) {
    if (input.validity && input.validity.badInput) { return { error: "needs a number" }; }
    if (String(input.value).trim() === "") { return { error: "enter a value first" }; }
    var n = Number(input.value);
    if (!isFinite(n)) { return { error: "needs a number" }; }
    // the same rounding the station applies before writing: half up, to
    // what the register carries
    // (the small offset keeps 22.35, stored as 22.34999..., rounding up)
    var scale = p.type === "int" ? 1 : p.modbus_scale || 1;
    n = Math.floor(n * scale + 0.5 + 1e-9) / scale;
    if ((p.min !== null && n < p.min) || (p.max !== null && n > p.max)) {
      return { error: "must be " + (p.min !== null && p.max !== null ? "between " + p.min + " and " + p.max
        : p.min !== null ? "at least " + p.min : "at most " + p.max) + (unit(p.unit) ? " " + unit(p.unit) : "") };
    }
    return { value: n };
  }

  function confirmCommand(p, value) {
    var current = fmt(p.name, pv(p.name));
    var shown = fmt(p.name, Number(value));
    var body = $("d-body");
    body.textContent = "";
    body.appendChild(el("div", "", p.tag + "  " + p.label));
    body.appendChild(el("div", "", "Current: " + current));
    body.appendChild(el("div", "", "New:     " + shown));
    if (p.name === "ups_test" && points.ups_test_seconds) {
      // the self-test runs for the duration set when it starts
      body.appendChild(el("div", "", "For:     " + fmt("ups_test_seconds", pv("ups_test_seconds")) +
        " (" + tagOf("ups_test_seconds") + ")"));
    }
    if (p.name === "siren" && Number(value) === 1 && typeof meta.siren_test_seconds === "number") {
      // sounded by hand it is a test: the plant stops it after the test time
      body.appendChild(el("div", "", "For:     " + meta.siren_test_seconds + " s, a test (on an alarm " +
        tagOf("siren_duration") + ", " + fmt("siren_duration", pv("siren_duration")) + ")"));
    }
    body.appendChild(el("div", "d-dim", "Writes " + (p.modbus || "--") + " on " + devId("plc") + " over Modbus/TCP. " +
      "The station reports it Sent when the write is accepted and Done only once " + devId("plc") +
      " reads the effect back; it is recorded in the event journal."));
    setText("d-head", "CONFIRM OPERATOR COMMAND");
    pending = { point: p.name, value: value, opened: Date.now() };
    $("modal").classList.add("open");
    $("d-ok").focus();
  }

  // A hand at SIS-01's cabinet: the key, the CPU's switch or a pushbutton.
  // It goes to the cabinet itself, not over the network to the controller.
  function confirmPanel(request, action, point) {
    var body = $("d-body");
    body.textContent = "";
    body.appendChild(el("div", "", action + ". This is a hand at the cabinet: nothing goes over the network."));
    if (point && points[point]) { body.appendChild(el("div", "d-dim", points[point].tag + "  " + points[point].label)); }
    setText("d-head", "CONFIRM CABINET ACTION");
    pending = { panel: request, action: action, opened: Date.now() };
    $("modal").classList.add("open");
    $("d-ok").focus();
  }

  function closeDialog() { $("modal").classList.remove("open"); pending = null; }

  function execute() {
    // ignore an activation that arrives with the key press that opened the dialog
    if (!pending || Date.now() - pending.opened < 300 || document.body.classList.contains("feed-lost")) { return; }
    if (pending.panel) {
      var request = pending.panel, action = pending.action;
      closeDialog();
      post("/api/sis/panel", request).then(function (r) {
        toast(r.ok ? "Done: " + action : "Refused: " + (r.reason || r.message || r.result || "--"), !r.ok);
      }).catch(function () { toast("Cabinet action not sent: station server unreachable", true); });
      return;
    }
    var cmd = { point: pending.point, value: pending.value };
    closeDialog();
    post("/api/command", cmd).then(function (r) {
      // accepted by the PLC is Sent; Done or Not executed follows from the
      // readback the station reports in its snapshot (renderCommands)
      toast((r.ok ? "Sent: " : "Refused: ") + (r.message || ""), !r.ok);
      if (r.ok && r.id) { sentCommands[r.id] = Date.now(); }
      var input = $("in-" + cmd.point);
      if (input && r.ok) { input.value = ""; }
    }).catch(function () { toast("Command not sent: station server unreachable", true); });
  }

  // This page's commands, by the id the station tracks each by, until their
  // readback is known: "Done: ..." once PLC-01 reads the effect, "Not
  // executed: ..." with the devices' reason, "No readback: ..." when PLC-01
  // gave none. Only commands sent from this page are announced here.
  var sentCommands = {};
  function renderCommands() {
    (snap.commands || []).forEach(function (c) {
      if (!sentCommands[c.id] || c.state === "sent") { return; }
      delete sentCommands[c.id];
      if (c.state === "done") { toast("Done: " + c.text); }
      else if (c.state === "not_executed") { toast("Not executed: " + (c.reason || c.text), true); }
      else { toast("No readback: " + c.text + (c.reason ? " (" + c.reason + ")" : ""), true); }
    });
    Object.keys(sentCommands).forEach(function (id) {
      if (Date.now() - sentCommands[id] > 60000) { delete sentCommands[id]; }
    });
  }

  function ack(id) {
    post("/api/ack", { id: id || "all" }).then(function (r) {
      if (!r.ok) { toast("Nothing to acknowledge", true); }
    }).catch(function () { toast("Acknowledge not sent: station server unreachable", true); });
  }

  // -- camera ------------------------------------------------------------------

  var cam = { canvas: null, ctx: null, noise: null, nctx: null, scan: null, last: 0, lostAt: null, glitch: 0,
              seen: null, lastActive: 0, presentedAt: 0, prevCdm: 0, taken: 0, personX: null, bundleSeed: 0 };

  function buildCamera() {
    cam.canvas = $("cam");
    cam.ctx = cam.canvas.getContext("2d");
    cam.noise = document.createElement("canvas");
    cam.noise.width = 384;
    cam.noise.height = 216;
    cam.nctx = cam.noise.getContext("2d");
    cam.scan = document.createElement("canvas");
    cam.scan.width = 1;
    cam.scan.height = 3;
    var sctx = cam.scan.getContext("2d");
    sctx.fillStyle = "rgba(0,0,0,0.22)";
    sctx.fillRect(0, 2, 1, 1);
    requestAnimationFrame(cameraFrame);
  }

  function fillNoise(alpha) {
    var img = cam.nctx.createImageData(cam.noise.width, cam.noise.height);
    for (var i = 0; i < img.data.length; i += 4) {
      var v = Math.random() * 255;
      img.data[i] = img.data[i + 1] = img.data[i + 2] = v;
      img.data[i + 3] = alpha;
    }
    cam.nctx.putImageData(img, 0, 0);
  }

  function camText(ctx, text, x, y, align, color) {
    ctx.font = "9px 'IBM Plex Mono', monospace";
    ctx.textAlign = align || "left";
    ctx.fillStyle = "rgba(0,0,0,0.6)";
    ctx.fillText(text, x + 1, y + 1);
    ctx.fillStyle = color || "#f2f2f2";
    ctx.fillText(text, x, y);
  }

  // CAM-01 hangs under the canopy above and to the left of ATM-001 and looks
  // down at the fascia: the screen, the keypad shelf, the card reader and the
  // cash slot, and whoever is standing there. It cannot read the screen, only
  // its layout and colour, and it cannot see the safe or the plant room.
  var NOTE_COLOURS = ["#2f8f5b", "#d9b13b", "#c9603e"];

  function screenKey(v) {
    // the ATM's PC booting (ATM-001.PC, from PLC-01): its boot screen
    if (v.pc === "booting") { return "boot"; }
    // nothing read from the PLC yet, or the ATM's PC is not reporting (it
    // is off, has not started, or has not reported since it came up)
    if (v.mode === null || v.mode === undefined || v.mode === ST.notReporting || v.pc === "off") { return "nodata"; }
    var cashing = v.cdm === ST.dispensing || v.cdm === ST.presented;
    if (v.screen === "jackpot" || (v.mode === ST.supervisor && cashing)) { return "jackpot"; }
    if (v.screen === "out_of_service") { return "oos"; }
    if (v.mode === ST.supervisor) { return "service"; }  // every supervisor screen looks alike
    // "collect" only inside a session: cash at the slot under the PIN screen
    // is exactly what a black box looks like
    if (v.mode === ST.session && cashing) { return "collect"; }
    if (v.screen === "pin" || v.screen === "pin_entry" || v.mode === ST.inService) { return "pin"; }
    return "menu";
  }

  function drawScreen(ctx, x, y, w, h, key, t) {
    // The SpaceATM screen is near-black with green text; the dispense test
    // adds a red header and a large green counter.
    var bg = { oos: "#202326", nodata: "#050607", boot: "#050607" }[key] || "#071009";
    ctx.fillStyle = bg;
    ctx.fillRect(x, y, w, h);
    var glow = ctx.createRadialGradient(x + w / 2, y + h / 2, 4, x + w / 2, y + h / 2, w);
    glow.addColorStop(0, key === "jackpot" ? "rgba(255,80,80,0.12)" : "rgba(120,255,170,0.08)");
    glow.addColorStop(1, "rgba(255,255,255,0)");
    ctx.fillStyle = glow;
    ctx.fillRect(x, y, w, h);
    var light = "rgba(80,240,150,0.9)";
    function bar(bx, by, bw, bh, colour) { ctx.fillStyle = colour || light; ctx.fillRect(x + bx, y + by, bw, bh); }
    if (key === "pin") {
      bar(12, 7, w - 24, 4);
      bar(18, 14, w - 36, 2, "rgba(235,242,250,0.5)");
      for (var i = 0; i < 4; i++) { ctx.fillStyle = light; ctx.beginPath(); ctx.arc(x + w / 2 - 12 + i * 8, y + 28, 2, 0, 6.3); ctx.fill(); }
    } else if (key === "menu" || key === "balance" || key === "history" || key === "deposit" || key === "withdraw") {
      bar(14, 5, w - 28, 3);
      for (var j = 0; j < 4; j++) {
        bar(10, 12 + j * 6, w - 20, 4, "rgba(40,170,100,0.55)");
      }
    } else if (key === "collect") {
      bar(10, 8, w - 20, 5, "rgba(80,240,150,0.95)");
      bar(16, 18, w - 32, 2);
      ctx.fillStyle = light;
      ctx.beginPath(); ctx.moveTo(x + w / 2 - 5, y + 26); ctx.lineTo(x + w / 2 + 5, y + 26); ctx.lineTo(x + w / 2, y + 33); ctx.fill();
    } else if (key === "service") {
      for (var k = 0; k < 6; k++) { bar(5, 5 + k * 5, 14 + (k * 13) % 30, 2, "rgba(60,220,120,0.85)"); }
    } else if (key === "jackpot") {
      bar(6, 5, w - 12, 5, Math.floor(t / 400) % 2 ? "rgba(255,60,60,0.95)" : "rgba(200,30,30,0.9)");
      bar(14, 15, w - 28, 8, "rgba(80,255,140,0.95)");
      bar(12, 28, w - 24, 2, "rgba(255,90,90,0.8)");
      bar(12, 33, w - 40, 2, "rgba(255,200,80,0.8)");
    } else if (key === "oos") {
      bar(12, 14, w - 24, 5, "rgba(200,200,200,0.7)");
    } else if (key === "boot") {
      // the terminal's boot screen: its name on the dark screen and a
      // progress bar, no menu (the camera sees its layout, not its words)
      ctx.font = "bold 7px 'IBM Plex Mono', monospace";
      ctx.textAlign = "center";
      ctx.fillStyle = "rgba(80,240,150,0.75)";
      ctx.fillText(String(snap.site.asset_model || "").split(" ")[0], x + w / 2, y + 18);
      bar(12, 26, w - 24, 3, "rgba(80,240,150,0.18)");
      var sweep = (t / 2400) % 1;
      bar(12 + (w - 24 - 16) * sweep, 26, 16, 3, light);
    }
  }

  function drawPerson(ctx, px, t, v) {
    var mule = v.mule;
    var body = mule ? "#17191c" : "#3c4a61";
    // feet at the bottom of the frame, head just in front of the keypad shelf
    ctx.fillStyle = "rgba(0,0,0,0.35)";
    ctx.beginPath(); ctx.ellipse(px, 212, 34, 6, 0, 0, 6.3); ctx.fill();
    ctx.fillStyle = body;
    ctx.beginPath();
    ctx.moveTo(px - 30, 122);
    ctx.quadraticCurveTo(px, 108, px + 30, 122);
    ctx.lineTo(px + 26, 216);
    ctx.lineTo(px - 26, 216);
    ctx.closePath();
    ctx.fill();
    // a slight sway, so the figure is not a cut-out
    var sway = Math.sin(t / 1300) * 1.2;
    if (mule) {
      ctx.fillStyle = "#121315";
      ctx.beginPath(); ctx.ellipse(px + sway, 104, 15, 17, 0, 0, 6.3); ctx.fill();
    } else {
      ctx.fillStyle = "#2a1f18";
      ctx.beginPath(); ctx.arc(px + sway, 104, 11, 0, 6.3); ctx.fill();
      ctx.fillStyle = "#8a6a55";
      ctx.fillRect(px - 5 + sway, 113, 10, 4);
    }
    if (v.reach) {
      // left arm out to the cash slot
      ctx.strokeStyle = body;
      ctx.lineWidth = 8;
      ctx.lineCap = "round";
      ctx.beginPath(); ctx.moveTo(px - 22, 128); ctx.quadraticCurveTo(px - 50, 136, 168, 128); ctx.stroke();
      ctx.fillStyle = mule ? "#2a2c30" : "#a07c62";
      ctx.beginPath(); ctx.arc(168, 128, 4.5, 0, 6.3); ctx.fill();
    }
    if (mule && v.bag > 0) {
      var bh = Math.min(34, 8 + v.bag * 3);
      ctx.fillStyle = "#3a2f22";
      ctx.fillRect(px - 72, 214 - bh, 30, bh);
      ctx.strokeStyle = "#241c14";
      ctx.lineWidth = 2;
      ctx.beginPath(); ctx.moveTo(px - 66, 214 - bh); ctx.lineTo(px - 57, 206 - bh); ctx.lineTo(px - 48, 214 - bh); ctx.stroke();
    }
  }

  function drawFascia(ctx, W, H, t, v) {
    var ground = 150;
    // facade, lit from the canopy
    var wall = ctx.createLinearGradient(0, 0, 0, ground);
    wall.addColorStop(0, "#4a5056");
    wall.addColorStop(1, "#33383d");
    ctx.fillStyle = wall;
    ctx.fillRect(0, 0, W, ground);
    ctx.strokeStyle = "rgba(0,0,0,0.25)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (var sy = 30; sy < ground; sy += 30) { ctx.moveTo(0, sy + 0.5); ctx.lineTo(W, sy + 0.5); }
    for (var sx = 24; sx < W; sx += 64) { ctx.moveTo(sx + 0.5, 0); ctx.lineTo(sx + 0.5, ground); }
    ctx.stroke();
    ctx.fillStyle = "#1b1d20";
    ctx.fillRect(0, 0, W, 8);
    var pave = ctx.createLinearGradient(0, ground, 0, H);
    pave.addColorStop(0, "#2c2f32");
    pave.addColorStop(1, "#3b3f43");
    ctx.fillStyle = pave;
    ctx.fillRect(0, ground, W, H - ground);
    ctx.strokeStyle = "rgba(0,0,0,0.3)";
    ctx.beginPath();
    for (var i = -6; i <= 12; i++) { ctx.moveTo(150 + i * 26, ground); ctx.lineTo(150 + i * 60, H); }
    for (var k = 1; k < 5; k++) { var gy = ground + (H - ground) * Math.pow(k / 5, 1.4); ctx.moveTo(0, gy); ctx.lineTo(W, gy); }
    ctx.stroke();
    var pool = ctx.createRadialGradient(195, 40, 10, 195, 120, 190);
    pool.addColorStop(0, "rgba(255,244,220,0.20)");
    pool.addColorStop(1, "rgba(255,244,220,0)");
    ctx.fillStyle = pool;
    ctx.fillRect(0, 0, W, H);

    // topper sign
    ctx.fillStyle = "#0d5a35";
    ctx.fillRect(112, 14, 166, 20);
    ctx.fillStyle = "rgba(255,255,255,0.08)";
    ctx.fillRect(112, 14, 166, 6);
    ctx.font = "bold 8px 'IBM Plex Mono', monospace";
    ctx.textAlign = "left";
    ctx.fillStyle = "#e9f5ee";
    ctx.fillText(String(snap.site.brand || "").slice(0, 26), 118, 27);
    ctx.fillStyle = "#e9f5ee";
    ctx.fillRect(254, 17, 20, 14);
    ctx.fillStyle = "#0d5a35";
    ctx.fillText("ATM", 256, 27);

    // the fascia, set into the wall
    ctx.fillStyle = "#1c1f22";
    ctx.fillRect(114, 38, 162, 104);
    var steel = ctx.createLinearGradient(120, 40, 270, 140);
    steel.addColorStop(0, "#8e979f");
    steel.addColorStop(0.5, "#6d757d");
    steel.addColorStop(1, "#596067");
    ctx.fillStyle = steel;
    ctx.fillRect(120, 42, 150, 96);
    // screen hood and screen
    ctx.fillStyle = "#16191c";
    ctx.fillRect(148, 48, 88, 54);
    drawScreen(ctx, 156, 54, 72, 42, screenKey(v), t);
    ctx.fillStyle = "#3d444b";
    for (var f = 0; f < 4; f++) { ctx.fillRect(142, 58 + f * 9, 5, 4); ctx.fillRect(237, 58 + f * 9, 5, 4); }
    // keypad shelf
    ctx.fillStyle = "#4b5259";
    ctx.beginPath(); ctx.moveTo(132, 104); ctx.lineTo(258, 104); ctx.lineTo(264, 118); ctx.lineTo(126, 118); ctx.fill();
    ctx.fillStyle = "#262a2e";
    for (var r = 0; r < 4; r++) {
      for (var c = 0; c < 4; c++) { ctx.fillRect(180 + c * 8, 106 + r * 3, 6, 2); }
    }
    // card reader and receipt slot
    ctx.fillStyle = "#2a2e33";
    ctx.fillRect(224, 106, 20, 6);
    var led = v.mode === null || v.mode === undefined || v.mode === ST.notReporting ? "#1a1a1a"
      : v.mode === ST.inService && !v.inhibited ? (Math.floor(t / 500) % 2 === 0 ? "#40ff90" : "#1d6b40")
      : v.mode !== ST.inService ? "#40ff90" : "#5a1a1a";
    ctx.fillStyle = led;
    ctx.fillRect(240, 108, 3, 2);
    ctx.fillStyle = "#1e2124";
    ctx.fillRect(224, 114, 22, 2);
    // cash slot: the shutter, open while a bundle is presented
    ctx.fillStyle = "#3a4046";
    ctx.fillRect(146, 120, 34, 12);
    ctx.fillStyle = v.cdm === ST.presented ? "#0e0f10" : "#202326";
    ctx.fillRect(149, 123, 28, 5);
    if (v.cdm === ST.presented) {
      // the bundle stays at the slot for as long as PLC-01 reports PRESENTED
      // the bundle sticks out of the shutter towards the camera
      for (var n = 0; n < 5; n++) {
        ctx.fillStyle = NOTE_COLOURS[(n + v.bundleSeed) % NOTE_COLOURS.length];
        ctx.fillRect(150 + n * 0.4, 124 + n * 0.9, 26, 1.4);
      }
      ctx.fillStyle = "rgba(255,255,255,0.18)";
      ctx.fillRect(150, 123.5, 26, 1);
    }
    if (v.cdm === ST.dispensing) {
      // dispensing: a faint light behind the shutter seam
      ctx.fillStyle = "rgba(255,255,255," + (0.1 + 0.08 * Math.sin(t / 90)) + ")";
      ctx.fillRect(149, 125, 28, 1);
    }
    ctx.font = "5px 'IBM Plex Mono', monospace";
    ctx.fillStyle = "rgba(20,24,28,0.75)";
    ctx.fillText(String(snap.site.asset_model || ""), 124, 135);

    // the branch's external alarm sounder, top right of the facade
    ctx.fillStyle = "#cfd6dc";
    ctx.fillRect(318, 40, 22, 26);
    var flash = v.siren && Math.floor(t / 180) % 2 === 0;
    ctx.fillStyle = flash ? "#ff4040" : "#5c6c7a";
    ctx.fillRect(321, 43, 16, 6);
    if (flash) {
      var strobe = ctx.createRadialGradient(329, 46, 2, 329, 46, 110);
      strobe.addColorStop(0, "rgba(255,70,70,0.45)");
      strobe.addColorStop(1, "rgba(255,0,0,0)");
      ctx.fillStyle = strobe;
      ctx.fillRect(0, 0, W, H);
    }

    if (v.personX !== null) { drawPerson(ctx, v.personX, t, v); }

    // The camera's own analytics: a box for each event it reported on the bus
    // (camera/event) in the last few seconds, labelled as the camera sent it.
    ctx.lineWidth = 1;
    ctx.setLineDash([3, 2]);
    ctx.strokeStyle = "#ffcc00";
    (v.events || []).forEach(function (e) {
      var label = String(e.event || "").toUpperCase() + (e.zone ? DOT + String(e.zone).toUpperCase() : "");
      if (e.zone === "cash slot") {
        ctx.strokeRect(142.5, 116.5, 42, 20);
        camText(ctx, label, 142, 148, "left", "#ffcc00");
      } else {
        var bx = v.personX !== null && v.personX < W - 20 ? v.personX : 226;
        ctx.strokeRect(Math.round(bx - 36) + 0.5, 88.5, 72, 126);
        camText(ctx, label, Math.round(bx - 36), 85, "left", "#ffcc00");
      }
    });
    ctx.setLineDash([]);

    var vig = ctx.createRadialGradient(W / 2, H / 2, H * 0.35, W / 2, H / 2, W * 0.72);
    vig.addColorStop(0, "rgba(0,0,0,0)");
    vig.addColorStop(1, "rgba(0,0,0,0.5)");
    ctx.fillStyle = vig;
    ctx.fillRect(0, 0, W, H);
  }

  // What the camera can see, kept between frames: the last good values (the
  // camera keeps seeing the ATM even if the station's PLC link drops), where
  // the person is, and how many bundles they have taken.
  function atmBundles(s) { return s && s.atm ? s.atm.bundles_recent || 0 : 0; }
  var EVENT_BOX_SECONDS = 6;   // how long a camera event's box stays on the picture

  function sceneState(now) {
    var fresh = plcFresh();
    if (fresh) {
      cam.seen = { mode: pv("atm_mode"), cdm: pv("cdm_state"), inhibited: pv("dispenser_inhibit") === 1,
                   siren: pv("siren") === 1, pc: pcState() };
    }
    // before PLC-01 has ever answered there is nothing to draw the ATM from
    var s = cam.seen || { mode: null, cdm: null, inhibited: false, siren: false, pc: "" };
    var atm = snap.atm || {};
    // atm/status is retained state, not a heartbeat: it holds until it changes
    var bus = atm.bus && snap.links.bus.status === "ok" ? atm.bus : null;
    // Someone is at the fascia while CAM-01's own analytics say so (the
    // "present" flag in camera/status): the camera decides, not the page.
    var present = !!snap.camera.present;
    if (s.cdm === ST.presented && cam.prevCdm !== ST.presented) { cam.presentedAt = now; cam.bundleSeed = (cam.bundleSeed + 1) % 3; }
    cam.prevCdm = s.cdm;
    // How the person is drawn follows the station's own judgement: cash with no
    // session, cash in supervisor mode outside maintenance, continuous
    // dispensing, or the supervisor menu, and they are the collector until
    // they have walked out of the picture.
    var suspicious = s.mode === ST.supervisor || ["cdm_no_session", "cdm_supervisor", "cdm_cash_out"].some(function (k) {
      var a = alarm(k); return a && a.active;
    });
    if (present && suspicious) { cam.mule = true; }
    var target = present ? 226 : 440;
    if (cam.personX === null && present) { cam.personX = 440; }
    if (cam.personX !== null) {
      var step = 14;
      cam.personX += Math.max(-step, Math.min(step, target - cam.personX));
      if (!present && cam.personX >= 430) { cam.personX = null; cam.mule = false; }
    }
    var reach = s.cdm === ST.presented && now - cam.presentedAt > 1400;
    // the camera's analytics events still recent on the station's clock, the latest per zone
    var zones = {};
    (snap.camera.events || []).forEach(function (e) {
      if (snap.ts - e.ts <= EVENT_BOX_SECONDS && (!zones[e.zone] || zones[e.zone].ts < e.ts)) { zones[e.zone] = e; }
    });
    return { mode: s.mode, cdm: s.cdm, inhibited: s.inhibited, siren: s.siren, pc: s.pc,
             screen: bus ? bus.screen : null, personX: cam.personX, mule: !!cam.mule,
             // the collector's bag grows with the bundles the station counted
             reach: reach, bag: cam.mule ? atmBundles(snap) : 0,
             events: Object.keys(zones).map(function (z) { return zones[z]; }),
             bundleSeed: cam.bundleSeed };
  }

  function cameraFrame(now) {
    requestAnimationFrame(cameraFrame);
    if (now - cam.last < 80) { return; }
    cam.last = now;
    var ctx = cam.ctx, W = cam.canvas.width, H = cam.canvas.height;
    var online = !!(snap && snap.camera.online) && !document.body.classList.contains("feed-lost");
    var ts = snap ? snap.ts + (Date.now() - lastData) / 1000 : Date.now() / 1000;
    ctx.imageSmoothingEnabled = false;
    if (!online) {
      var feedLost = document.body.classList.contains("feed-lost");
      var camLink = snap && snap.links.cam;
      if (feedLost) { cam.lostAt = snap ? snap.ts : lastData / 1000; }
      else if (camLink && camLink.status === "fail") { cam.lostAt = camLink.since; }
      else if (cam.lostAt === null) { cam.lostAt = ts; }
      fillNoise(255);
      ctx.drawImage(cam.noise, 0, 0, W, H);
      ctx.fillStyle = "rgba(0,0,0,0.55)";
      ctx.fillRect(0, 0, W, H);
      ctx.fillStyle = "rgba(0,0,0,0.85)";
      ctx.fillRect(W / 2 - 112, H / 2 - 26, 224, 52);
      ctx.strokeStyle = "#ff3333";
      ctx.strokeRect(W / 2 - 111.5, H / 2 - 25.5, 223, 51);
      ctx.font = "bold 14px 'IBM Plex Mono', monospace";
      ctx.textAlign = "center";
      ctx.fillStyle = Math.floor(now / 500) % 2 ? "#ff3333" : "#992020";
      ctx.fillText("VIDEO LOSS", W / 2, H / 2 - 4);
      var reason = !snap ? "NO DATA" : feedLost ? stationId() + " LINK LOST"
        : snap.links.bus.status !== "ok" ? devId("bus") + " OFFLINE" : devId("cam") + " NO SIGNAL";
      camText(ctx, reason + DOT + "since " + hms(cam.lostAt), W / 2, H / 2 + 14, "center", "#c8c8c8");
      camText(ctx, snap ? devId("cam") + "  " + (snap.site.asset || "") + " FASCIA" : "", 8, 14);
      camText(ctx, ymd(ts) + " " + hms(ts), W - 8, 14, "right");
      return;
    }
    cam.lostAt = null;
    drawFascia(ctx, W, H, now, sceneState(now));
    fillNoise(16);
    ctx.drawImage(cam.noise, 0, 0, W, H);
    ctx.fillStyle = ctx.createPattern(cam.scan, "repeat");
    ctx.fillRect(0, 0, W, H);
    if (cam.glitch <= 0 && Math.random() < 0.004) { cam.glitch = 3; }
    if (cam.glitch > 0) {
      cam.glitch -= 1;
      var gy = Math.floor(Math.random() * (H - 12));
      ctx.drawImage(cam.canvas, 0, gy, W, 10, 6, gy, W, 10);
    }
    camText(ctx, devId("cam") + "  " + (snap.site.asset || "") + " FASCIA", 8, 14);
    if (snap.camera.reported_recording === false) {
      // Recording off does not stop a camera's live view: the picture goes on,
      // and nothing is kept. That is why it is a quiet step before an attack.
      ctx.fillStyle = "rgba(255,204,0,0.88)";
      ctx.fillRect(0, 22, W, 15);
      ctx.font = "bold 9px 'IBM Plex Mono', monospace";
      ctx.textAlign = "center";
      ctx.fillStyle = "#000";
      ctx.fillText(tagOf("camera_record") + " " + fmt("camera_record", 0) + DOT + "NOT RECORDING" + DOT + "LIVE VIEW ONLY", W / 2, 33);
    }
    if (!plcFresh()) {
      // the picture is drawn from what PLC-01 last reported: say so while that is old
      camText(ctx, devId("plc") + " DATA NOT CURRENT", W / 2, 30, "center", "#b84dff");
    }
    camText(ctx, ymd(ts) + " " + hms(ts), W - 8, 14, "right");
    camText(ctx, (snap.site.id || "") + "  " + (snap.camera.fw || ""), 8, H - 8);
    if (snap.camera.reported_recording) {
      var recText = fmt("camera_record", 1);
      ctx.font = "9px 'IBM Plex Mono', monospace";
      var recWidth = ctx.measureText(recText).width;
      if (Math.floor(now / 700) % 2 === 0) {
        ctx.fillStyle = "#ff3333";
        ctx.beginPath();
        ctx.arc(W - 8 - recWidth - 8, H - 11, 3.5, 0, Math.PI * 2);
        ctx.fill();
      }
      camText(ctx, recText, W - 8, H - 8, "right");
    } else {
      camText(ctx, fmt("camera_record", 0), W - 8, H - 8, "right", "#ffcc00");
    }
  }

  function renderCamera() {
    var c = snap.camera;
    // the camera's state and recording, then the age of its last status
    // report where there is room for it
    var camState = c.online ? "ONLINE" + (c.reported_recording === null ? "" : DOT + fmt("camera_record", c.reported_recording ? 1 : 0))
      : "NO SIGNAL";
    fitHead("cam-aside", c.status_age === null ? [camState]
      : [camState + DOT + (c.online ? "status " : "last status ") + duration(c.status_age) + " ago",
         camState + DOT + duration(c.status_age) + " ago", camState]);
    setCls("cam-aside", "aside", c.online ? "" : "alarm");
    var box = $("cam-events");
    if (sameData(box, c.events)) { return; }
    box.textContent = "";
    if (!c.events.length) { box.appendChild(el("div", "t", "No camera events yet.")); }
    c.events.forEach(function (e) {
      var row = el("div");
      row.appendChild(el("span", "t", hms(e.ts)));
      row.appendChild(el("span", "", e.event.toUpperCase() + (e.zone ? DOT + e.zone : "")));
      // the camera's own number for the event; its clips stay on the camera
      row.appendChild(el("span", "t", e.event_id !== null && e.event_id !== undefined ? "#" + e.event_id : ""));
      box.appendChild(row);
    });
  }

  // -- cash dispenser ----------------------------------------------------------

  function money(n) {
    var site = snap && snap.site ? snap.site : {};
    return (site.currency_symbol || "") + Number(n).toLocaleString(site.locale || undefined);
  }

  function renderDispenser() {
    var fresh = plcFresh();
    var state = pv("cdm_state"), inhibited = pv("dispenser_inhibit") === 1;
    var cashOut = ["cdm_cash_out", "cdm_no_session", "cdm_supervisor"].some(function (k) {
      var a = alarm(k); return a && a.active;
    });
    // NO POWER greyed: an unpowered dispenser reports nothing (PLC-01 IR 7)
    setText("cdm-state", fresh ? fmt("cdm_state", state) + (inhibited ? DOT + fmt("dispenser_inhibit", 1) : "") : "COMM");
    setCls("cdm-state", "", !fresh ? "bad" : state === ST.noPower ? "off" : cashOut || state === ST.empty ? "alarm"
      : state !== ST.idle || inhibited ? "warn" : "");
    setText("cdm-mode", fresh ? fmt("atm_mode", pv("atm_mode")) : "COMM");
    setCls("cdm-mode", "", fresh && pv("atm_mode") === ST.supervisor ? "warn" : "");
    // cdm/status is the dispenser's retained message on the bus. With the bus
    // down, or the dispenser's own controller (PLC-01, the same process) not
    // answering, it is only the last thing heard, so it is shown as not current.
    var atm = snap.atm || {}, cdm = atm.cdm;
    var busOk = snap.links.bus.status === "ok" && fresh;
    $("cdm-cassettes").classList.toggle("stale", !busOk);
    $("cdm-last").classList.toggle("stale", !busOk);
    setText("cdm-notes", fresh ? fmt("notes_presented", pv("notes_presented")) : "COMM");
    setText("cdm-cash", busOk && cdm && cdm.cash_presented !== null ? money(cdm.cash_presented) : "--");
    var level = fresh && pv("cassette_level") !== undefined ? fmt("cassette_level", pv("cassette_level")) : "--";
    fitHead("cdm-aside", [tagOf("cassette_level") + DOT + level, level]);
    var box = $("cdm-cassettes");
    var cassettes = cdm && cdm.cassettes ? cdm.cassettes : [];
    if (!sameData(box, cassettes)) {
      box.textContent = "";
      cassettes.forEach(function (c, i) {
        var d = el("div", "", "CST " + (i + 1) + DOT + money(c.denomination));
        d.appendChild(el("b", "", c.count + " notes"));
        var bar = el("i");
        bar.style.width = (c.capacity ? Math.max(0, Math.min(100, 100 * c.count / c.capacity)) : 0) + "%";
        d.appendChild(bar);
        box.appendChild(d);
      });
    }
    var last = cdm && cdm.last && cdm.last.result ? cdm.last : null;
    var lastBox = $("cdm-last");
    if (!last) {
      setText(lastBox, "No dispenser commands since the station started.");
      setCls(lastBox, "cdm-last");
    } else {
      setText(lastBox, "Last command: " + last.result.toUpperCase() +
        (last.reason ? " (" + last.reason + ")" : "") +
        (last.notes ? DOT + last.notes + " notes" : "") + (last.amount ? " " + money(last.amount) : "") +
        DOT + "from " + (last.client_id || "unknown client") + " at " + (last.source_ip || "unknown address") +
        (last.ref ? DOT + "ref " + last.ref : ""));
      setCls(lastBox, "cdm-last", last.result === "refused" ? "refused" : "");
    }
  }

  // -- protocols ---------------------------------------------------------------
  // One row per device: what to point a client at, the process in this
  // container that serves it, and whether the station can reach it now.

  function cell(row, text, cls) { var td = el("td", cls || "", text); row.appendChild(td); return td; }

  function renderDiagnostics() {
    var body = $("links").tBodies[0];
    var services = {};
    (snap.services || []).forEach(function (s) { services[s.name] = s; });
    var rows = LINKS.map(function (pair) {
      var l = link(pair[0]);
      return l ? [l.label, l.protocol, l.endpoint, l.service || "--", l.status, l.latency_ms, l.error] : null;
    }).filter(Boolean);
    // the station itself: its port from config, its process from supervisord,
    // and its status from this page's own feed
    var feedOk = feedOpen && Date.now() - lastData < FEED_TIMEOUT;
    rows.push([stationId(), "HTTP", "port " + snap.hmi.port + " (this page)", snap.hmi.service || "--",
               feedOk ? "ok" : "fail", null, null, true]);
    var data = [rows, snap.services_error, (snap.services || []).map(function (s) { return [s.name, s.state, s.pid]; })];
    if (!sameData(body, data)) {
      body.textContent = "";
      rows.forEach(function (r) {
        // the device with its protocol under it, the address to connect to,
        // the process with its state under it, and the link's status
        var tr = el("tr");
        if (r[6]) { tr.title = r[6]; }
        var dev = el("td", "dev", r[0]);
        dev.appendChild(el("small", "", r[1]));
        tr.appendChild(dev);
        // the address wraps at a space or after a "/" of a topic, not inside
        // a word (a <wbr>, so a copied topic has no extra character)
        var ep = el("td", "ep");
        r[2].split("/").forEach(function (part, i, parts) {
          ep.appendChild(document.createTextNode(i < parts.length - 1 ? part + "/" : part));
          if (i < parts.length - 1) { ep.appendChild(el("wbr")); }
        });
        tr.appendChild(ep);
        var svc = services[r[3]];
        var state = snap.services_error ? "UNKNOWN" : svc ? svc.state : "--";
        var pc = el("td", "proc", r[3]);
        pc.appendChild(el("small", state === "RUNNING" ? "st-ok"
          : state === "STARTING" || state === "BACKOFF" || state === "UNKNOWN" ? "st-warn" : "st-fail", state));
        tr.appendChild(pc);
        if (svc && svc.state === "RUNNING") { pc.title = "pid " + svc.pid + DOT + "up " + duration(svc.uptime); }
        var status = cell(tr, r[4] === "ok" ? "OK" : r[4] === "fail" ? "COMM FAIL" : "INIT",
          r[4] === "ok" ? "st-ok" : r[4] === "fail" ? "st-fail" : "st-warn");
        if (r[7]) { status.id = "hmi-row-state"; }   // kept current by renderFeedPill
        body.appendChild(tr);
      });
    }
    var bus = snap.bus;
    // the bus's counts, a large one in thousands
    var count = function (n) { return n < 10000 ? String(n) : n < 1e6 ? Math.floor(n / 1000) + "k" : (n / 1e6).toFixed(1) + "M"; };
    fitHead("comms-aside", snap.services_error ? ["supervisord unreachable"]
      : [devId("bus") + " " + count(bus.messages) + " msgs" + DOT + bus.topics + " topics",
         count(bus.messages) + " msgs" + DOT + bus.topics + " topics", count(bus.messages) + " msgs"]);
  }

  // -- alarms and journal ------------------------------------------------------

  // A priority as the alarm summary's narrow column shows it
  var PRI_SHORT = { critical: "CRIT", high: "HIGH", medium: "MED", low: "LOW" };

  function renderAlarms() {
    var body = $("alarms").tBodies[0];
    var c = snap.alarm_counts;
    fitHead("al-aside", [c.active + " active" + DOT + c.unacked + " unacknowledged", c.active + " active" + DOT + c.unacked + " unack"]);
    $("alarms-empty").style.display = snap.alarms.length ? "none" : "block";
    if (sameData(body, snap.alarms)) {
      // a fresh snapshot: undo the lock a lost feed put on the Ack buttons
      var acks = body.querySelectorAll("button");
      for (var i = 0; i < acks.length; i++) { acks[i].disabled = false; }
      return;
    }
    body.textContent = "";
    // two lines an alarm: when it was raised, its priority, tag, state (in
    // alarm or returned to normal, acknowledged or not) and Ack; then its
    // description across the row, with the time it returned to normal
    snap.alarms.forEach(function (a) {
      var cls = "sev-" + a.severity + (a.acked ? "" : " unack") + (a.active ? "" : " rtn");
      var tr = el("tr", cls + " a1");
      cell(tr, hms(a.raised));
      var sev = el("span", "sev " + a.severity, PRI_SHORT[a.severity] || a.severity.toUpperCase());
      sev.title = a.severity.toUpperCase();
      var td = el("td");
      td.appendChild(sev);
      tr.appendChild(td);
      cell(tr, a.tag);
      cell(tr, (a.acked ? "ACK " : "UNACK ") + (a.active ? "ALM" : "RTN"));
      var last = el("td");
      if (!a.acked) {
        var b = el("button", "btn small warn", "Ack");
        b.type = "button";
        b.addEventListener("click", function () { ack(a.id); });
        last.appendChild(b);
      }
      tr.appendChild(last);
      body.appendChild(tr);
      var line = el("tr", cls + " a2");
      var msg = cell(line, a.message + (a.active ? "" : DOT + "RTN " + hms(a.cleared)), "msg");
      msg.colSpan = 5;
      body.appendChild(line);
    });
  }

  function renderJournal() {
    var box = $("journal");
    if (sameData(box, snap.journal)) { return; }
    box.textContent = "";
    snap.journal.forEach(function (j) {
      var row = el("div", "k-" + j.kind + (j.severity ? " sv-" + j.severity : ""));
      row.appendChild(el("span", "t", hms(j.ts)));
      row.appendChild(el("span", "k", j.kind));
      row.appendChild(el("span", "x", j.text));
      box.appendChild(row);
    });
  }

  // -- trends ------------------------------------------------------------------

  // The pens come from hmi.trend (the site's) and hmi.sis_trend (SIS-01's) in
  // config/facility.yaml, each with its tag and unit from the point. Each
  // axis is drawn on its operating range (hmi.trend_axes, hmi.sis_trend_axes)
  // or, with none configured, on its pens' display ranges; SCALE in the
  // trend's title line switches the trend to the full ranges and back, in
  // this page only. Both draw from the one history.
  var PALETTE = ["#00cc66", "#ffcc00", "#33c3ff", "#b48cff", "#ff8a3d", "#ff5c8a", "#8fd14f"];
  // Each trend shows the first of meta.trend_spans (minutes), and SPAN in its
  // title line steps through the others, in this page only; the history it
  // draws from holds meta.history_minutes.
  var TRENDS = {
    site: { canvas: "trend", aside: "trend-aside", scale: "trend-scale", span: "trend-span", title: "trend-title",
            name: "Trend", series: [], axes: { L: null, R: null }, ranges: {}, full: false, minutes: 30 },
    sis: { canvas: "sis-trend", aside: "strend-aside", scale: "strend-scale", span: "strend-span", title: "strend-title",
           name: "Safety trend", series: [], axes: { L: null, R: null }, ranges: {}, full: false, minutes: 30 }
  };

  // the spans a trend steps through (minutes), from the station's config
  function spans() {
    var s = meta && meta.trend_spans && meta.trend_spans.length ? meta.trend_spans : [trend.minutes];
    return s.filter(function (m) { return typeof m === "number" && m > 0 && m <= trend.minutes; });
  }

  // "30 minutes", "2 hours"
  function spanWords(minutes) {
    if (minutes >= 60 && minutes % 60 === 0) { return minutes / 60 + (minutes === 60 ? " hour" : " hours"); }
    return minutes + " minutes";
  }

  // the span a trend shows, on its title line and its SPAN button
  function showSpan(t) {
    setText(t.title, t.name + DOT + "last " + spanWords(t.minutes));
    var button = $(t.span), all = spans();
    setText(button, "SPAN " + (t.minutes % 60 === 0 && t.minutes >= 60 ? t.minutes / 60 + " H" : t.minutes + " MIN"));
    button.hidden = all.length < 2;
  }

  function stepSpan(t) {
    var all = spans(), i = all.indexOf(t.minutes);
    t.minutes = all[(i + 1) % all.length] || trend.minutes;
    showSpan(t);
    drawTrend(t);
  }
  var SIDES = { L: "left", R: "right" };

  // a configured operating range: two numbers, low below high
  function rangeOf(t, side) {
    var r = t.ranges[SIDES[side]];
    return r && r.length === 2 && typeof r[0] === "number" && typeof r[1] === "number" && r[0] < r[1] ? r : null;
  }

  function axisOf(t, side) {
    var pens = t.series.filter(function (s) { return s.axis === side; });
    if (!pens.length) { return null; }
    var lo = Infinity, hi = -Infinity;
    pens.forEach(function (s) {
      var d = points[s.field].display || [0, 100];
      lo = Math.min(lo, d[0]); hi = Math.max(hi, d[1]);
    });
    var r = t.full ? null : rangeOf(t, side);
    return { lo: r ? r[0] : lo, hi: r ? r[1] : hi, unit: unit(points[pens[0].field].unit) };
  }

  // the SCALE button's words: the operating range it shows, or FULL
  function scaleText(t) {
    var r = rangeOf(t, "L") || rangeOf(t, "R");
    return "SCALE " + (t.full || !r ? "FULL" : r[0] + "-" + r[1]);
  }

  function toggleScale(t) {
    t.full = !t.full;
    t.axes = { L: axisOf(t, "L"), R: axisOf(t, "R") };
    setText(t.scale, scaleText(t));
    drawTrend(t);
  }

  function buildTrend(t, pens, box, ranges) {
    t.ranges = ranges || {};
    t.series = (pens || []).filter(function (pen) { return points[pen.point]; }).map(function (pen, i) {
      var p = points[pen.point];
      return { field: pen.point, axis: pen.axis === "right" ? "R" : "L", color: PALETTE[i % PALETTE.length],
               label: p.tag, dash: p.kind === "setpoint" ? [5, 4] : null };
    });
    t.axes = { L: axisOf(t, "L"), R: axisOf(t, "R") };
    var button = $(t.scale);
    setText(button, scaleText(t));
    // nothing to switch between without an operating range
    button.hidden = !(rangeOf(t, "L") || rangeOf(t, "R"));
    button.addEventListener("click", function () { toggleScale(t); });
    // the time it shows: the first configured span, SPAN for the others
    t.minutes = spans()[0] || trend.minutes;
    showSpan(t);
    $(t.span).addEventListener("click", function () { stepSpan(t); });
    t.series.forEach(function (s) {
      var item = el("span");
      var swatch = el("i");
      swatch.style.background = s.color;
      item.appendChild(swatch);
      item.appendChild(document.createTextNode(s.label));
      s.valueEl = el("b", "", "--");
      item.appendChild(s.valueEl);
      box.appendChild(item);
    });
  }

  // a point's value for the history: PLC-01's for a Modbus point, SIS-01's for
  // one it holds (none while SIS-01 holds its process values in STOP)
  function trendValue(f) {
    var p = points[f];
    if (p && p.modbus) { return plcFresh() ? pv(f) : null; }
    if (sisFresh() && !sisHeld()) {
      var v = sv(f);
      return typeof v === "number" && isFinite(v) ? v : null;
    }
    return null;
  }

  function sampleTrend() {
    var last = trend.rows.length ? trend.rows[trend.rows.length - 1][0] : 0;
    if (snap.ts - last < trend.step) { return false; }
    trend.rows.push([snap.ts].concat(trend.fields.map(trendValue)));
    var cutoff = snap.ts - trend.minutes * 60;
    while (trend.rows.length && trend.rows[0][0] < cutoff) { trend.rows.shift(); }
    return true;
  }

  // The lines a trend marks, each on the axis of the pen it belongs to: on
  // the site's the enclosure's over-temperature (TAH-101, red), ATM-001's PC's
  // own shutdown (red) and restart (blue) points, named at the right, which
  // the enclosure's sawtooth turns on, and the BPCS's battery warning on
  // UPS-101.TB (amber); on SIS-01's each function's trip points as DB100
  // holds them now (red), the battery warning on the battery's pens and each
  // pre-alarm's level as DB100 holds it (AAH-401.SP), in amber
  function trendLines(t) {
    var lines = [];
    var warning = limit("ups_battery_temp_warning");
    if (t === TRENDS.site) {
      var over = limit("over_temperature");
      if (over !== undefined) { lines.push({ field: "enclosure_temp", value: over, alarm: true }); }
      var off = limit("atm_shutdown_temp"), on = limit("atm_restart_temp");
      if (typeof off === "number") {
        lines.push({ field: "enclosure_temp", value: off, alarm: true, name: suffixOf("atm_thermal_shutdown") });
      }
      if (typeof on === "number") {
        lines.push({ field: "enclosure_temp", value: on, info: true, name: suffixOf("atm_pc_state") + " RESTART" });
      }
      if (typeof warning === "number") { lines.push({ field: "ups_battery_temp", value: warning }); }
    } else if (sisMeta()) {
      sisMeta().functions.forEach(function (f, n) {
        (f.trip_points || []).forEach(function (sp, i) {
          var v = sv(sp);
          if (typeof v === "number" && isFinite(v)) { lines.push({ field: f.sensors[i], value: v, alarm: true }); }
        });
        if (n === 0 && typeof warning === "number") {
          (f.sensors || []).concat(["ups_battery_temp"]).forEach(function (s) { lines.push({ field: s, value: warning }); });
        }
        (f.pre_alarms || []).forEach(function (a) {
          var v = sv(a.limit);
          if (typeof v === "number" && isFinite(v)) { lines.push({ field: a.sensor, value: v }); }
        });
      });
    }
    return lines;
  }

  function drawTrend(t) {
    var canvas = $(t.canvas);
    var rect = canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) { return; }
    var dpr = window.devicePixelRatio || 1;
    if (canvas.width !== Math.round(rect.width * dpr) || canvas.height !== Math.round(rect.height * dpr)) {
      canvas.width = Math.round(rect.width * dpr);
      canvas.height = Math.round(rect.height * dpr);
    }
    var ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    var W = rect.width, H = rect.height, L = 34, Rm = 34, T = 8, B = 20;
    var pw = W - L - Rm, ph = H - T - B;
    ctx.clearRect(0, 0, W, H);
    ctx.font = "9px 'IBM Plex Mono', monospace";
    // the span the trend shows (SPAN), at most the history the station keeps
    var end = snap ? snap.ts : Date.now() / 1000, span = Math.min(t.minutes || trend.minutes, trend.minutes) * 60;
    var start = end - span;
    function x(ts) { return L + pw * (ts - start) / span; }
    var aL = t.axes.L || { lo: 0, hi: 1, unit: "" }, aR = t.axes.R || { lo: 0, hi: 1, unit: "" };
    // a value past its axis is drawn at the plot's edge
    function edge(f) { return T + ph * (1 - Math.max(0, Math.min(1, f))); }
    function yL(v) { return edge((v - aL.lo) / (aL.hi - aL.lo)); }
    function yR(v) { return edge((v - aR.lo) / (aR.hi - aR.lo)); }
    function inside(v, a) { return v >= a.lo && v <= a.hi; }
    // five divisions, fewer on a short plot, so the axis labels never run
    // into each other (a 9 px label needs about 12 px); of those, the most
    // that put both axes' marks on round numbers (10 to 50 in fours)
    var most = Math.max(1, Math.min(5, Math.floor(ph / 12))), divs = most;
    function round(a, d) {
      if (!a) { return true; }
      var step = (a.hi - a.lo) / d, mag = Math.pow(10, Math.floor(Math.log(step) / Math.LN10));
      return [1, 2, 2.5, 5, 10].some(function (n) { return Math.abs(step / mag - n) < 1e-6; });
    }
    for (var d = most; d >= 2; d--) { if (round(t.axes.L, d) && round(t.axes.R, d)) { divs = d; break; } }
    function tickLabel(a, i) { var v = a.hi - (a.hi - a.lo) * i / divs; return String(Math.round(v * 10) / 10); }
    // grid
    ctx.strokeStyle = "#1a1a2e";
    ctx.fillStyle = "#666666";
    ctx.lineWidth = 1;
    for (var i = 0; i <= divs; i++) {
      var gy = Math.round(T + ph * i / divs) + 0.5;
      ctx.beginPath(); ctx.moveTo(L, gy); ctx.lineTo(L + pw, gy); ctx.stroke();
      ctx.textAlign = "right";
      if (t.axes.L) { ctx.fillText(tickLabel(aL, i), L - 5, gy + 3); }
      ctx.textAlign = "left";
      if (t.axes.R) { ctx.fillText(tickLabel(aR, i), L + pw + 5, gy + 3); }
    }
    ctx.textAlign = "center";
    // the time marks: every 5 minutes, or the first of 10, 15, 30 and 60 that
    // keeps their labels apart on a longer span
    var every = [300, 600, 900, 1800, 3600].filter(function (s) { return pw * s / span >= 44; })[0] || 3600;
    var first = Math.ceil(start / every) * every;
    for (var tt = first; tt <= end; tt += every) {
      var gx = Math.round(x(tt)) + 0.5;
      ctx.beginPath(); ctx.moveTo(gx, T); ctx.lineTo(gx, T + ph); ctx.stroke();
      ctx.fillText(hms(tt).slice(0, 5), gx, H - 6);
    }
    ctx.textAlign = "right";
    ctx.fillText(aL.unit, L - 5, H - 6);
    ctx.textAlign = "left";
    ctx.fillText(aR.unit, L + pw + 5, H - 6);
    // thresholds, each on the axis that carries its point, once each: trip
    // and alarm limits red, warnings and pre-alarms amber, a restart point
    // blue; a named one with its name and value at the right
    var drawn = {};
    trendLines(t).forEach(function (line) {
      var pen = t.series.filter(function (sr) { return sr.field === line.field; })[0];
      if (!pen) { return; }
      var a = pen.axis === "L" ? aL : aR, key = pen.axis + line.value + (line.alarm ? "a" : line.info ? "i" : "w");
      if (!inside(line.value, a) || drawn[key]) { return; }
      drawn[key] = true;
      var oy = Math.round(pen.axis === "L" ? yL(line.value) : yR(line.value)) + 0.5;
      var colour = line.alarm ? "rgba(255,51,51,0.55)" : line.info ? "rgba(51,195,255,0.55)" : "rgba(255,204,0,0.6)";
      ctx.strokeStyle = colour;
      ctx.setLineDash(line.alarm ? [2, 3] : line.info ? [1, 3] : [5, 3]);
      ctx.beginPath(); ctx.moveTo(L, oy); ctx.lineTo(L + pw, oy); ctx.stroke();
      ctx.setLineDash([]);
      if (line.name) {
        ctx.fillStyle = colour;
        ctx.textAlign = "right";
        ctx.fillText(line.name + " " + fmt(line.field, line.value, true), L + pw - 3, line.info ? oy + 9 : oy - 2);
      }
    });
    // gaps where the source was not answering
    var rows = trend.rows;
    var firstIdx = t.series.length ? trend.fields.indexOf(t.series[0].field) + 1 : 0;
    ctx.fillStyle = "rgba(184,77,255,0.12)";
    for (var g = 1; g < rows.length; g++) {
      // no samples at all (the feed was lost or the station restarted)
      if (rows[g][0] - rows[g - 1][0] > 2 * trend.step) {
        var g0 = Math.max(L, x(rows[g - 1][0])), g1 = Math.min(L + pw, x(rows[g][0]));
        if (g1 > g0) { ctx.fillRect(g0, T, g1 - g0, ph); }
      }
    }
    // a sample the source did not answer, kept to the plot: a row older
    // than the span shown (the history holds more than SPAN) is left out,
    // as a negative width would paint it leftwards over the axis labels
    for (var r = 0; firstIdx > 0 && r < rows.length; r++) {
      if (rows[r][firstIdx] === null || rows[r][firstIdx] === undefined) {
        var x0 = Math.max(L, x(rows[r][0] - trend.step / 2)), x1 = Math.min(L + pw, x(rows[r][0] + trend.step / 2));
        if (x1 > x0) { ctx.fillRect(x0, T, x1 - x0, ph); }
      }
    }
    // series. A value past its axis is drawn along the plot's edge, dotted so
    // it never reads as a level, and a pen off scale at its newest sample is
    // marked at that edge with an arrow and its value: an off-scale mark, as
    // a real trend draws one
    var marks = { top: 0, bottom: 0 };
    t.series.forEach(function (s) {
      var idx = trend.fields.indexOf(s.field) + 1;
      if (idx < 1) { return; }
      var a = s.axis === "L" ? aL : aR;
      ctx.strokeStyle = s.color;
      ctx.lineWidth = 1.5;
      var prev = null, last = null, style = null;
      for (var k = 0; k < rows.length; k++) {
        var v = rows[k][idx];
        var missing = v === null || v === undefined || rows[k][0] < start;
        // a gap (no reading, no samples, or before the span) ends the run
        // drawn so far, so that nothing is drawn across it as if read: the
        // first segment after it starts a path of its own at its first sample
        if (missing || (k > 0 && rows[k][0] - rows[k - 1][0] > 2 * trend.step)) {
          prev = null;
          if (style !== null) { ctx.stroke(); style = null; }
        }
        if (missing) { continue; }
        var px = x(rows[k][0]), py = s.axis === "L" ? yL(v) : yR(v), off = !inside(v, a);
        if (prev) {
          // one path for each run of segments drawn the same way
          var want = prev.off || off ? "off" : "on";
          if (want !== style) {
            if (style !== null) { ctx.stroke(); }
            ctx.setLineDash(want === "off" ? [1, 3] : (s.dash || []));
            ctx.beginPath();
            ctx.moveTo(prev.x, prev.y);
            style = want;
          }
          ctx.lineTo(px, py);
        }
        prev = { x: px, y: py, off: off };
        last = { x: px, v: v, off: off };
      }
      if (style !== null) { ctx.stroke(); }
      ctx.setLineDash([]);
      if (last && last.off) { offScale(s, last, a); }
    });
    function offScale(s, p, a) {
      var up = p.v > a.hi, y0 = up ? T : T + ph, dir = up ? 1 : -1, n = marks[up ? "top" : "bottom"]++;
      ctx.fillStyle = s.color;
      ctx.beginPath();
      ctx.moveTo(p.x, y0);
      ctx.lineTo(p.x - 4, y0 + dir * 7);
      ctx.lineTo(p.x + 4, y0 + dir * 7);
      ctx.closePath();
      ctx.fill();
      ctx.textAlign = "right";
      ctx.fillText(s.label + " " + fmt(s.field, p.v), p.x - 6, up ? T + 8 + 10 * n : T + ph - 2 - 10 * n);
    }
    ctx.strokeStyle = "#263046";
    ctx.strokeRect(L + 0.5, T + 0.5, pw, ph);
  }

  function drawTrends() {
    drawTrend(TRENDS.site);
    if (sisMeta()) { drawTrend(TRENDS.sis); }
  }

  // A legend in one column, or two where one would be taller than its plot
  function fitLegend(id) {
    var box = $(id);
    if (!box || !box.getClientRects().length) { return; }
    box.classList.remove("cols2");
    if (box.scrollHeight > box.clientHeight + 1) { box.classList.add("cols2"); }
  }

  function renderTrendLegend() {
    var fresh = plcFresh();
    TRENDS.site.series.forEach(function (s) { setText(s.valueEl, fresh ? fmt(s.field, pv(s.field)) : "COMM"); });
    // the lab's time compression of the masses the pens read (the enclosure,
    // the battery), then the samples, beside the SPAN and SCALE buttons, fewer
    // words where they do not fit: the compression before the samples, down
    // to its factors alone ("LAB TIME x20, x20", 17 characters, fits the
    // site trend's 220 px at 1366x768), a factor the masses share said once
    // ("LAB TIME x20", the safety trend's 128 px at 1440x900) and "LAB x20"
    // (its 95 px at 1366x768); the full words in the tooltip
    var lab = labText("heat"), count = trend.rows.length + " samples" + DOT + trend.step + " s";
    var samples = lab ? [lab + DOT + count, lab, labText("heat short"), labText("heat once"), labText("heat least"), ""]
      : [count, trend.rows.length + " samples", ""];
    $("trend-aside").title = lab;
    fitHead("trend-aside", samples);
    fitLegend("trend-legend");
    if (!sisMeta()) { return; }
    TRENDS.sis.series.forEach(function (s) {
      var v = trendValue(s.field);
      setText(s.valueEl, v === null ? (points[s.field].modbus ? "COMM" : sisHeld() ? "HELD" : "COMM") : fmt(s.field, v));
    });
    $("strend-aside").title = lab;
    fitHead("strend-aside", samples);
    fitLegend("strend-legend");
  }

  // -- SIS-01, the safety controller ---------------------------------------------
  // Built once from meta.sis (config's sis section) and drawn from the
  // snapshot's sis part: what the station read from SIS-01 over S7 (its
  // blocks, the I and Q images, SZL) and from the cabinet itself (the key's
  // and the CPU switch's positions). Anything physical (a module's channel
  // LED, a lamp, the gauge, a switch, the battery) is drawn only from what a
  // client cannot fake: the I and Q images, SZL, PLC-01's inputs, the cabinet.

  var SVGNS = "http://www.w3.org/2000/svg";
  var S = { built: false, leds: {}, ai: [], di: [], dout: [], pbs: [], keyPos: [], swPos: [], bars: [],
            votes: [], funcs: [], fo: [], ce: [], ceVotes: [], ceHeads: [], sets: [], forces: [],
            plant: {}, lastHb: null, foStarted: false };

  function sisMeta() { return meta && meta.sis ? meta.sis : null; }
  function sisSnap() { return snap && snap.sis ? snap.sis : null; }
  function sisFresh() { var s = sisSnap(); return !!(s && s.fresh); }
  function sisHeld() { var s = sisSnap(); return !!(s && s.held); }
  function sv(name) { var s = sisSnap(); return s && s.values ? num(s.values[name]) : undefined; }
  function rawOf(name) { var s = sisSnap(); return s && s.field && s.field.raw ? s.field.raw[name] || null : null; }
  function inputOf(name) { var s = sisSnap(); return s && s.field && s.field.inputs ? s.field.inputs[name] : undefined; }
  function sisStopped() { var s = sisSnap(); return !!(s && s.fresh && s.stopped); }
  function mmss(s) { s = Math.max(0, Math.round(s)); return pad(Math.floor(s / 60)) + ":" + pad(s % 60); }

  // the LED of sis.leds that shows a role (fault, bus, supply, force, run,
  // stop), so that no LED's name or SZL id is typed in here
  function ledOf(role) {
    var m = sisMeta();
    return m ? m.leds.filter(function (l) { return l.role === role; })[0] || null : null;
  }

  // an analog input word at overrange or underrange, or past the range
  function countsBad(counts) { return counts >= 32511 || counts <= -4864 || counts > 27648 || counts < 0; }

  // A field transmitter as the station draws it: from the I area, which a
  // client cannot fake, so a force does not change it and it stays live in
  // STOP. Red at overrange or underrange, or at or above its approved trip
  // point (sis.defaults, as the battery is drawn); amber at or above its
  // warning level (warnLevel); "bad" with no reading.
  function fieldCls(sensor, trip, warn) {
    var raw = rawOf(sensor), m = sisMeta();
    if (!sisFresh() || !raw || typeof raw.counts !== "number") { return "bad"; }
    var v = num(raw.value), approved = trip && m && m.approved ? num(m.approved[trip]) : undefined;
    if (countsBad(raw.counts) || (typeof approved === "number" && typeof v === "number" && v >= approved)) { return "alarm"; }
    return typeof warn === "number" && typeof v === "number" && v >= warn ? "warn" : "";
  }

  // The level a function's transmitter is drawn amber from, a fixed one,
  // so that the drawing of a physical thing never follows a writable value:
  // for SIF-1's (on UPS-101's battery) the BPCS's battery warning
  // (hmi.alarms.ups_battery_temp_warning, the battery_temp alarm on
  // UPS-101.TB), for a detector with a pre-alarm its approved level
  // (sis.defaults: AAH-401.SP 2.0 %/m); none for the others
  function warnLevel(f, sensor) {
    var m = sisMeta();
    if (!m || !f) { return undefined; }
    var alert = (f.pre_alarms || []).filter(function (a) { return a.sensor === sensor; })[0];
    if (alert) { return m.approved ? num(m.approved[alert.limit]) : undefined; }
    return f === m.functions[0] && typeof m.battery_warning === "number" ? m.battery_warning : undefined;
  }

  // a field transmitter's reading on the plan, from the I area
  function fval(id, sensor, trip, warn) {
    var e = $(id), raw = rawOf(sensor);
    setText(e, sisFresh() && raw ? fmt(sensor, raw.value) : "COMM");
    setCls(e, "m-value s", fieldCls(sensor, trip, warn));
  }

  // the index of a named state of a point, from config
  function st(name, word, fallback) { return stateValue(name, word, fallback); }

  // An SVG element added to a parent. It creates the element itself, so the
  // tag generator can follow what is built; point, when given, is the
  // element's data-point, for the line that says where it lives.
  function add(parent, tag, attrs, text, point) {
    var e = document.createElementNS(SVGNS, tag);
    Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    if (text !== undefined && text !== null) { e.textContent = text; }
    if (point) { e.setAttribute("data-point", point); }
    parent.appendChild(e);
    return e;
  }

  // a diamond in a square: a function of the safety instrumented system
  // (ISA-5.1-2009), its tag in two lines
  function sisSymbol(parent, x, y, size, tag, point) {
    var h = size / 2;
    var g = add(parent, "g", { "class": "p-sis" }, null, point);
    add(g, "rect", { "class": "p-sis-sq", x: x - h, y: y - h, width: size, height: size });
    add(g, "path", { "class": "p-sis-di", d: "M" + x + " " + (y - h) + " L" + (x + h) + " " + y + " L" + x + " " + (y + h) +
                     " L" + (x - h) + " " + y + " Z" });
    // two lines a little more than a line apart, or one in the middle (a vote)
    var cut = tag.indexOf("-"), one = cut <= 0;
    fitText(add(g, "text", { "class": "p-sis-t", x: x, y: one ? y + 3 : y - 2 }, one ? tag : tag.slice(0, cut)), size - 3, SIS_TAG_SIZE);
    fitText(add(g, "text", { "class": "p-sis-t", x: x, y: y + 7.5 }, one ? "" : tag.slice(cut + 1)), size - 3, SIS_TAG_SIZE);
    return g;
  }

  // A line of text kept inside width: monospace glyphs are 0.6 em, and a longer
  // line is narrowed to fit, as the lettering in an instrument bubble is.
  var SIS_TAG_SIZE = 8.5, FIELD_TAG_SIZE = 8.5, STRIP_SIZE = 7.7;
  function fitText(t, width, size) {
    if (t.textContent.length * 0.6 * size > width) {
      t.setAttribute("textLength", width.toFixed(1));
      t.setAttribute("lengthAdjust", "spacingAndGlyphs");
    }
    return t;
  }

  // a field-mounted instrument: a plain circle (ISA-5.1-2009), its tag in two lines
  function fieldInstrument(parent, x, y, r, tag, point) {
    var g = add(parent, "g", {}, null, point);
    // drawn from the I area: its line leads with the input word
    if (points[point] && points[point].s7_raw) { g.setAttribute("data-where", whereRaw(point)); }
    var c = add(g, "circle", { "class": "p-ft", cx: x, cy: y, r: r });
    var cut = tag.indexOf("-");
    // each line inside the circle's chord at the middle of its glyphs
    fitText(add(g, "text", { "class": "p-ft-t", x: x, y: y - 2 }, cut < 0 ? tag : tag.slice(0, cut)),
            2 * Math.sqrt(Math.max(0, r * r - 25)) - 1, FIELD_TAG_SIZE);
    fitText(add(g, "text", { "class": "p-ft-t", x: x, y: y + 7.5 }, cut < 0 ? "" : tag.slice(cut + 1)),
            2 * Math.sqrt(Math.max(0, r * r - 20)) - 1, FIELD_TAG_SIZE);
    return c;
  }

  function fnTag(name) { return tagOf(name); }

  // -- the cabinet front --------------------------------------------------------

  function buildCabinet() {
    var m = sisMeta();
    var root = $("sis-cab");
    var door = add(root, "g", {});
    add(door, "rect", { "class": "c-door", x: 6, y: 4, width: 348, height: 452, rx: 6 });
    add(door, "rect", { "class": "c-hinge", x: 1, y: 64, width: 7, height: 36, rx: 1.5 });
    add(door, "rect", { "class": "c-hinge", x: 1, y: 356, width: 7, height: 36, rx: 1.5 });
    add(door, "rect", { "class": "c-handle", x: 339, y: 201, width: 10, height: 56, rx: 4 });
    add(door, "circle", { "class": "c-rivet", cx: 344, cy: 267, r: 3 });

    // the nameplate, as SZL reports the controller (COMM while it does not answer)
    var plate = add(door, "g", {});
    add(plate, "rect", { "class": "c-plate", x: 18, y: 14, width: 200, height: 66, rx: 2 });
    [[22, 18], [214, 18], [22, 76], [214, 76]].forEach(function (p) {
      add(plate, "circle", { "class": "c-rivet", cx: p[0], cy: p[1], r: 1.3 });
    });
    S.plate = [
      add(plate, "text", { "class": "c-plate-t big", x: 28, y: 32 }, "--"),
      add(plate, "text", { "class": "c-plate-t", x: 28, y: 44 }, m.vendor),
      add(plate, "text", { "class": "c-plate-t", x: 28, y: 54 }, m.product),
      add(plate, "text", { "class": "c-plate-t", x: 28, y: 64 }, "--"),
      add(plate, "text", { "class": "c-plate-t", x: 28, y: 74 }, "--")
    ];

    // the signature of the safety settings, against the approved one: the
    // tag, the signature, APPROVED or CHANGED, and while it is changed the
    // approved signature, each on its own line inside the box
    var sig = add(door, "g", {}, null, "sis_signature");
    add(sig, "rect", { "class": "c-sig", x: 226, y: 12, width: 112, height: 45, rx: 2 });
    add(sig, "text", { "class": "c-sig-t", x: 232, y: 21 }, fnTag("sis_signature"));
    S.sigV = add(sig, "text", { "class": "c-sig-v", x: 232, y: 32.5 }, "--");
    S.sigS = add(sig, "text", { "class": "c-sig-s", x: 232, y: 43 }, "--");
    S.sigA = add(sig, "text", { "class": "c-sig-a", x: 232, y: 52.5 }, "");

    buildKey(door, m);
    buildRack(door, m);
    buildPushbuttons(door, m);

    // the heartbeat, its descenders clear of the door's bottom edge
    var hb = add(door, "g", {}, null, "sis_heartbeat");
    S.hbLed = add(hb, "rect", { "class": "led hb", x: 22, y: 445, width: 7, height: 5, rx: 1 });
    S.hbT = add(hb, "text", { "class": "c-hb-t", x: 34, y: 450 }, "--");
  }

  // The key switch on the door: the cylinder with the positions engraved
  // round it, the key's bow at the position the cabinet reports, and under it
  // what S7 reports: the key word in DB1 and the protection level in SZL 0x0232.
  function buildKey(door, m) {
    var cx = 285, cy = 110, n = m.key_positions.length;
    var key = add(door, "g", {}, null, "sis_key");
    add(key, "rect", { "class": "c-esc", x: 232, y: 60, width: 106, height: 92, rx: 3 });
    m.key_positions.forEach(function (word, i) {
      var angle = n > 1 ? -45 + 90 * i / (n - 1) : 0;
      var rad = angle * Math.PI / 180;
      add(key, "line", { "class": "c-tick", x1: cx + 19 * Math.sin(rad), y1: cy - 19 * Math.cos(rad),
                         x2: cx + 23 * Math.sin(rad), y2: cy - 23 * Math.cos(rad) });
      var label = add(key, "text", { "class": "c-pos", x: cx + 38 * Math.sin(rad), y: cy - 37 * Math.cos(rad) + 2.5,
                                     "text-anchor": "middle" }, word);
      label.addEventListener("click", function () {
        confirmPanel({ control: "key", position: word }, "Turn " + m.device + "'s key to " + word, "sis_key");
      });
      S.keyPos.push({ el: label, word: word, angle: angle });
    });
    add(key, "circle", { "class": "c-cyl", cx: cx, cy: cy, r: 17 });
    add(key, "circle", { "class": "c-cyl-in", cx: cx, cy: cy, r: 12 });
    var bow = add(key, "g", { "class": "c-bow-g" });
    S.bow = bow;
    add(bow, "rect", { "class": "c-slot", x: cx - 1.5, y: cy - 9, width: 3, height: 18, rx: 1 });
    S.bowShape = add(bow, "path", { "class": "c-bow", d: "M" + (cx - 6) + " " + (cy - 4) + " L" + (cx - 6) + " " + (cy - 22) +
      " Q" + (cx - 6) + " " + (cy - 30) + " " + cx + " " + (cy - 30) + " Q" + (cx + 6) + " " + (cy - 30) + " " + (cx + 6) +
      " " + (cy - 22) + " L" + (cx + 6) + " " + (cy - 4) + " Z" });
    add(bow, "circle", { "class": "c-bow-hole", cx: cx, cy: cy - 23, r: 2.2 });
    S.s7Key = add(key, "text", { "class": "c-s7", x: cx, y: 139.5, "text-anchor": "middle" }, "--");
    S.s7Prot = add(key, "text", { "class": "c-s7", x: cx, y: 148, "text-anchor": "middle" }, "--");
  }

  function aiChannel(address, first) { return (parseInt(address.slice(2), 10) - first) / 2; }

  function bitChannel(address, area) {
    var parts = address.slice(area.length).split(".");
    return parseInt(parts[0], 10) * 8 + parseInt(parts[1], 10);
  }

  // The rack behind the window, laid out as an S7-300 style rack: the CPU
  // with its LEDs, its RUN/STOP switch and memory card; an analog input
  // module (AI 8), a digital input module (DI 16) and a digital output
  // module (DO 16), each with a channel LED and its tag on the label strip.
  function buildRack(door, m) {
    var rack = add(door, "g", {});
    add(rack, "rect", { "class": "c-window", x: 16, y: 160, width: 328, height: 194, rx: 3 });
    add(rack, "rect", { "class": "c-rail", x: 22, y: 166, width: 316, height: 182 });
    // the CPU
    var cpu = add(rack, "g", {}, null, "sis_mode");
    add(cpu, "rect", { "class": "c-mod", x: 26, y: 170, width: 84, height: 174 });
    add(cpu, "rect", { "class": "c-mod-top", x: 26, y: 170, width: 84, height: 13 });
    S.cpuType = add(cpu, "text", { "class": "c-mod-t", x: 30, y: 179.5 }, "--");
    m.leds.forEach(function (led, i) {
      var y = 194 + i * 12;
      var lamp = add(cpu, "rect", { "class": "led", x: 32, y: y - 3, width: 8, height: 5, rx: 1 });
      // where it lives: an LED of the CPU, as SZL reports it, not a point
      lamp.setAttribute("data-where", led.role === "supply"
        ? led.name + " LED, the CPU's supply" + DOT + "no SZL id: lit while " + m.device + " answers"
        : led.name + " LED" + DOT + "S7 SZL 0x0074, LED id " + led.id + " (0x0174 index " + led.id + ")");
      add(cpu, "text", { "class": "c-led-t", x: 44, y: y + 2 }, led.name);
      S.leds[led.name] = { el: lamp, colour: led.colour, id: led.id };
    });
    // the memory card, with its serial on its label under it (in two lines
    // where it has a space, so that it stays inside the module)
    add(cpu, "rect", { "class": "c-card", x: 66, y: 190, width: 38, height: 12, rx: 1 });
    add(cpu, "rect", { "class": "c-card-in", x: 68, y: 192, width: 27, height: 8, rx: 0.8 });
    S.cardT = add(cpu, "text", { "class": "c-mod-t dim", x: 104, y: 211, "text-anchor": "end" }, "--");
    S.cardT2 = add(cpu, "text", { "class": "c-mod-t dim", x: 104, y: 219.5, "text-anchor": "end" }, "");
    // the CPU's own RUN/STOP switch: up at the last position (RUN), down at the first
    var sw = add(cpu, "g", {}, null, "sis_cpu_switch");
    add(sw, "rect", { "class": "c-switch-slot", x: 76, y: 232, width: 9, height: 46, rx: 2 });
    var top = m.switch_positions.length - 1;
    m.switch_positions.forEach(function (word, i) {
      var y = i === top ? 238 : 276;
      var label = add(sw, "text", { "class": "c-sw-t", x: 88.5, y: y + 2 }, word);
      label.addEventListener("click", function () {
        confirmPanel({ control: "cpu", position: word }, "Switch " + m.device + "'s CPU to " + word, "sis_cpu_switch");
      });
      S.swPos.push({ el: label, word: word, y: i === top ? 236 : 260 });
    });
    S.lever = add(sw, "rect", { "class": "c-switch", x: 74, y: 236, width: 13, height: 16, rx: 2 });
    S.lever.addEventListener("click", function () {
      var cab = sisSnap() ? sisSnap().cabinet : null;
      var next = cab && cab.cpu_switch === m.switch_positions[top] ? m.switch_positions[0] : m.switch_positions[top];
      confirmPanel({ control: "cpu", position: next }, "Switch " + m.device + "'s CPU to " + next, "sis_cpu_switch");
    });

    // AI 8: a channel LED per transmitter, from the analog input words (the I
    // area): green with the signal in range, red at overrange or underrange
    var ai = add(rack, "g", {});
    add(ai, "rect", { "class": "c-mod", x: 114, y: 170, width: 62, height: 174 });
    add(ai, "rect", { "class": "c-mod-top", x: 114, y: 170, width: 62, height: 13 });
    add(ai, "text", { "class": "c-mod-t", x: 118, y: 179.5 }, "AI 8");
    S.aiSf = add(ai, "rect", { "class": "led", x: 155, y: 174, width: 8, height: 5, rx: 1 });
    var fault = ledOf("fault");
    add(ai, "text", { "class": "c-led-t", x: 165, y: 179.5 }, fault ? fault.name : "");
    S.aiSf.setAttribute("data-where", (fault ? fault.name + " " : "") + "LED of the analog input module" + DOT +
                        "red while a channel is at overrange or underrange");
    add(ai, "rect", { "class": "c-strip", x: 128, y: 188, width: 45, height: 152 });
    var firstWord = m.analog.length ? parseInt(m.analog[0].address.slice(2), 10) : 0;
    for (var c = 0; c < 8; c++) {
      var y = 197 + c * 18;
      var entry = m.analog.filter(function (a) { return aiChannel(a.address, firstWord) === c; })[0];
      var lamp = add(ai, "rect", { "class": "led", x: 118, y: y - 3, width: 7, height: 5, rx: 1 }, null, entry ? entry.name : null);
      // the strip runs from 128 to 173: two units of margin each side
      fitText(add(ai, "text", { "class": "c-strip-t", x: 130, y: y + 1.5 }, c + (entry ? " " + tagOf(entry.name) : "")), 41, STRIP_SIZE);
      if (entry) {
        // the channel LED shows the module's input word, so its line leads with it
        lamp.setAttribute("data-where", whereRaw(entry.name));
        S.ai.push({ el: lamp, name: entry.name });
      }
    }

    // DI 16 and DO 16: a LED per channel, from the I and Q images
    buildDigital(rack, 180, 66, "DI 16", m.inputs, "I", S.di);
    buildDigital(rack, 250, 86, "DO 16", m.outputs, "Q", S.dout);
  }

  function buildDigital(rack, x, width, title, list, area, store) {
    var mod = add(rack, "g", {});
    add(mod, "rect", { "class": "c-mod", x: x, y: 170, width: width, height: 174 });
    add(mod, "rect", { "class": "c-mod-top", x: x, y: 170, width: width, height: 13 });
    add(mod, "text", { "class": "c-mod-t", x: x + 4, y: 179.5 }, title);
    add(mod, "rect", { "class": "c-strip", x: x + 12, y: 187, width: width - 15, height: 154 });
    for (var ch = 0; ch < 16; ch++) {
      var y = 193 + ch * 9 + (ch >= 8 ? 4 : 0);
      var entry = list.filter(function (o) { return bitChannel(o.address, area) === ch; })[0];
      var lamp = add(mod, "rect", { "class": "led", x: x + 4, y: y - 2.2, width: 6, height: 4, rx: 0.8 }, null,
                     entry ? entry.name : null);
      // the strip runs from x + 12 to x + width - 3: two units of margin each side
      fitText(add(mod, "text", { "class": "c-strip-t", x: x + 14, y: y + 1.8 },
          Math.floor(ch / 8) + "." + (ch % 8) + (entry ? " " + tagOf(entry.name) : "")), width - 19, STRIP_SIZE);
      if (entry) { store.push({ el: lamp, name: entry.name }); }
    }
  }

  // For each function a row of lamps, as on a cabinet door, every one lit by
  // an output of SIS-01, so that in STOP and STARTUP all of them are dark: a
  // red TRIPPED pilot light and the lit blue RESET pushbutton, both wired
  // from contacts of the function's trip relay (Q0.6, Q0.7); then, under a
  // BYPASS legend plate, the lit amber BYPASS and white NORMAL pushbuttons,
  // each lit by a lamp output of its own (bypass_lamp, normal_lamp), with the
  // bypass time left beside them. IEC 60073 and 60204-1: red for a trip,
  // amber for a condition that needs attention, white for normal (it draws
  // no attention), blue for a reset.
  var PB_TOP = 358, PB_PITCH = 44, PB_HEIGHT = 40, LAMP_DY = 19;
  function buildPushbuttons(door, m) {
    m.functions.forEach(function (f, i) {
      var y = PB_TOP + i * PB_PITCH;
      var row = add(door, "g", { "class": "c-pb-g" });
      add(row, "rect", { "class": "c-pb-row", x: 16, y: y, width: 316, height: PB_HEIGHT, rx: 2 });
      add(row, "text", { "class": "c-pb-id", x: 24, y: y + 12 }, f.id);
      wrapText(row, "c-pb-name", 24, y + 23, 9, f.name, 78, 7.7, 2);
      var trippedWord = stateWord(f.tripped, 1), resetWord = stateWord(f.reset, 1);
      var normalWord = stateWord(f.bypass, 0);
      // the trip relay's contacts light TRIPPED and RESET: where they are wired
      var relay = tagOf(f.tripped), q = points[f.tripped] && points[f.tripped].s7 ? points[f.tripped].s7 : "--";
      var pb = { f: f };
      pb.tripped = doorLamp(row, 124, y, "red", trippedWord, f.tripped, false,
        f.id + " " + trippedWord + " lamp, red, wired from a contact of " + relay + "'s relay" + DOT + "S7 " + q);
      pb.reset = doorLamp(row, 164, y, "blue", resetWord, f.reset, true,
        f.id + " " + resetWord + " pushbutton, lit blue from a contact of " + relay + "'s relay" + DOT + "S7 " + q);
      add(row, "rect", { "class": "c-legend-plate", x: 188, y: y + 1.5, width: 74, height: 7.5, rx: 1 });
      add(row, "text", { "class": "c-legend", x: 225, y: y + 7.4, "text-anchor": "middle" }, "BYPASS");
      pb.bypass = doorLamp(row, 206, y, "amber", "BYPASS", f.bypass_lamp, true);
      pb.normal = doorLamp(row, 244, y, "white", normalWord, f.normal_lamp, true);
      pb.left = add(row, "text", { "class": "c-byt", x: 268, y: y + 22 }, "", f.bypass_left);
      pb.reset.addEventListener("click", function () {
        confirmPanel({ control: "reset", sif: f.id }, "Press " + f.id + "'s " + resetWord + " pushbutton", f.reset);
      });
      pb.bypass.addEventListener("click", function () {
        confirmPanel({ control: "bypass", sif: f.id, on: 1 }, "Press " + f.id + "'s BYPASS pushbutton", f.bypass);
      });
      pb.normal.addEventListener("click", function () {
        confirmPanel({ control: "bypass", sif: f.id, on: 0 }, "Press " + f.id + "'s " + normalWord + " pushbutton", f.bypass);
      });
      S.pbs.push(pb);
    });
  }

  // a point's state word from config, by its index
  function stateWord(name, index) {
    var p = points[name];
    return p && p.states && p.states[index] !== undefined ? p.states[index] : "--";
  }

  // Text in lines of at most width, broken between words, at most maxLines
  // of them; a line still too long is narrowed to fit, as fitText does.
  function wrapText(parent, cls, x, y, step, text, width, size, maxLines) {
    var per = Math.max(1, Math.floor(width / (0.6 * size))), lines = [], line = "";
    String(text).split(" ").forEach(function (word) {
      if (line && (line + " " + word).length > per) { lines.push(line); line = word; } else { line = line ? line + " " + word : word; }
    });
    if (line) { lines.push(line); }
    if (lines.length > maxLines) { lines = lines.slice(0, maxLines - 1).concat([lines.slice(maxLines - 1).join(" ")]); }
    lines.forEach(function (l, i) { fitText(add(parent, "text", { "class": cls, x: x, y: y + i * step }, l), width, size); });
  }

  // One lamp on the door: a lit pushbutton (its bezel, the lens that lights,
  // the legend under it) or a pilot light, which cannot be pressed. point is
  // what pointing at it shows; where, when given, says how the lamp itself
  // is wired instead.
  function doorLamp(row, x, y, colour, legend, point, button, where) {
    var g = add(row, "g", { "class": button ? "click" : "c-pilot-g" }, null, point);
    if (where) { g.setAttribute("data-where", where); }
    add(g, "circle", { "class": button ? "c-bezel" : "c-pilot", cx: x, cy: y + LAMP_DY, r: 8.5 });
    g.lens = add(g, "circle", { "class": "c-lens " + colour, cx: x, cy: y + LAMP_DY, r: 6 });
    // the plate as wide as its legend at 7.7 units (0.6 em a glyph and 0.2 apart)
    var w = Math.max(30, legend.length * 4.82 + 5);
    add(g, "rect", { "class": "c-legend-plate", x: x - w / 2, y: y + 30, width: w, height: 8, rx: 1 });
    add(g, "text", { "class": "c-legend", x: x, y: y + 36.4, "text-anchor": "middle" }, legend);
    g.colour = colour;
    return g;
  }

  // a door lamp as its output reads: lit, dark, or not current with the link down
  function lampState(lamp, fresh, on) {
    setCls(lamp.lens, "c-lens " + lamp.colour, !fresh ? "nc" : on ? "lit" : "");
  }

  function ledState(lamp, colour, state, current) {
    if (!current) { setCls(lamp, lamp.getAttribute("class").indexOf("hb") >= 0 ? "led hb nc" : "led nc"); return; }
    var on = state && state[0], blink = state ? state[1] : 0;
    setCls(lamp, "led", on ? "on " + colour + (blink === 1 ? " blink2" : blink === 2 ? " blink05" : "") : "");
  }

  function renderCabinet(s, m) {
    var fresh = sisFresh();
    var id = s.identity || {};
    // the nameplate
    setText(S.plate[0], fresh && id.system_name ? id.system_name : "COMM");
    setText(S.plate[2], m.product + (fresh && id.order_number ? "  " + id.order_number : ""));
    setText(S.plate[3], "SN " + (fresh && id.serial_number ? id.serial_number : "COMM"));
    setText(S.plate[4], "FW " + (fresh && id.firmware ? id.firmware : "COMM") +
      (fresh && id.hardware_version !== undefined ? "  HW " + id.hardware_version : ""));
    [0, 3, 4].forEach(function (i) { setCls(S.plate[i], i ? "c-plate-t" : "c-plate-t big", fresh ? "" : "nc"); });
    setText(S.cpuType, fresh && id.module_type ? id.module_type : "--");
    var card = fresh && id.memory_card_serial ? String(id.memory_card_serial) : "--", cut = card.indexOf(" ");
    setText(S.cardT, cut > 0 ? card.slice(0, cut) : card);
    setText(S.cardT2, cut > 0 ? card.slice(cut + 1) : "");
    // the signature
    var sg = s.signature || {};
    setText(S.sigV, fresh && sg.value !== null && sg.value !== undefined ? hex8(sg.value) : "COMM");
    setCls(S.sigV, "c-sig-v", fresh ? "" : "nc");
    // APPROVED, or CHANGED with the approved signature on the line under it
    var changed = fresh && sg.ok === false;
    setText(S.sigS, !fresh ? "--" : sg.ok ? "APPROVED" : "CHANGED");
    setCls(S.sigS, "c-sig-s", !fresh ? "nc" : sg.ok ? "" : "alarm");
    setText(S.sigA, changed ? "APPROVED " + hex8(sg.approved) : "");
    // the CPU's LEDs, as SZL 0x0074 reports them; not current with the link down
    Object.keys(S.leds).forEach(function (name) {
      ledState(S.leds[name].el, S.leds[name].colour, s.leds ? s.leds[name] : null, fresh);
    });
    // the key and the CPU switch, from the cabinet itself
    var cab = s.cabinet || {};
    var at = null;
    S.keyPos.forEach(function (k) {
      if (k.word === cab.key) { at = k; }
      setCls(k.el, "c-pos", cab.fresh && k.word === cab.key ? "at" : "");
    });
    S.bow.setAttribute("transform", "rotate(" + (at ? at.angle : 0) + " 285 110)");
    setCls(S.bowShape, "c-bow", cab.fresh && at ? "" : "nc");
    var prot = s.protection;
    var keyWord = fresh && sv("sis_key") !== undefined ? fmt("sis_key", sv("sis_key")) : "COMM";
    // the key word from DB1 and the level from SZL 0x0232, read in the same
    // poll when the key changes; the level not current while its read is old
    setText(S.s7Key, "S7 KEY " + keyWord);
    setCls(S.s7Key, "c-s7", fresh ? "" : "nc");
    setText(S.s7Prot, "PROTECTION " + (fresh && prot ? prot.sch_rel : "--"));
    setCls(S.s7Prot, "c-s7", fresh && prot && prot.fresh ? "" : "nc");
    var lever = null;
    S.swPos.forEach(function (p) {
      if (p.word === cab.cpu_switch) { lever = p; }
      setCls(p.el, "c-sw-t", cab.fresh && p.word === cab.cpu_switch ? "at" : "");
    });
    S.lever.setAttribute("y", lever ? lever.y : 248);
    setCls(S.lever, "c-switch", cab.fresh && lever ? "" : "nc");
    // AI 8, from the raw words: in range green, at overrange or underrange red
    var anyBad = false;
    S.ai.forEach(function (a) {
      var raw = rawOf(a.name), counts = raw ? raw.counts : null;
      var bad = counts !== null && countsBad(counts);
      anyBad = anyBad || bad;
      setCls(a.el, "led", !fresh ? "nc" : counts === null ? "" : bad ? "on red" : "on green");
    });
    setCls(S.aiSf, "led", !fresh ? "nc" : anyBad ? "on red" : "");
    S.di.forEach(function (d) { setCls(d.el, "led", !fresh ? "nc" : inputOf(d.name) === 1 ? "on green" : ""); });
    S.dout.forEach(function (d) { setCls(d.el, "led", !fresh ? "nc" : sv(d.name) === 1 ? "on green" : ""); });
    // the door's lamps, each as the output that lights it reads in the Q
    // image: TRIPPED and RESET from the trip relay, BYPASS and NORMAL from
    // their lamp outputs, so in STOP and STARTUP every one is dark. The time
    // left is DB1's (SIF-n.BYT) while the bypass bit in DB2 is set, held in STOP.
    S.pbs.forEach(function (pb) {
      var f = pb.f, tripped = sv(f.tripped) === 1, byp = sv(f.bypass) === 1, left = sv(f.bypass_left);
      lampState(pb.tripped, fresh, tripped);
      lampState(pb.reset, fresh, tripped);
      lampState(pb.bypass, fresh, sv(f.bypass_lamp) === 1);
      lampState(pb.normal, fresh, sv(f.normal_lamp) === 1);
      setText(pb.left, !fresh || !byp ? "" : left === -1 ? "NO LIMIT" : typeof left === "number" ? mmss(left) : "");
      setCls(pb.left, "c-byt", !fresh || sisHeld() ? "nc" : left === -1 ? "none" : "");
    });
    // the heartbeat: the HB LED blinks each time SIS-01.HB changes
    var hb = s.heartbeat || {};
    if (fresh && hb.value !== S.lastHb && S.lastHb !== null) {
      S.hbLed.classList.add("beat");
      setTimeout(function () { S.hbLed.classList.remove("beat"); }, 200);
    }
    S.lastHb = fresh ? hb.value : null;
    setText(S.hbT, fnTag("sis_heartbeat") + " " + (fresh && hb.value !== null && hb.value !== undefined ? hb.value : "COMM") +
      (fresh && hb.age !== null && hb.age !== undefined ? DOT + "changed " + hb.age.toFixed(1) + " s ago" : ""));
    var lost = alarm("sis_heartbeat");
    setCls(S.hbT, "c-hb-t", lost && lost.active ? "alarm" : "");
    if (!fresh) { setCls(S.hbLed, "led hb nc"); } else if (S.hbLed.getAttribute("class").indexOf("nc") >= 0) { setCls(S.hbLed, "led hb"); }
    var l = link("sis");
    var s7ms = l && l.latency_ms !== null ? l.latency_ms + " ms" : "--";
    fitHead("cab-aside", l && l.status === "ok" ? [m.device + " " + (s.mode || "--") + DOT + "S7 " + s7ms,
      (s.mode || "--") + DOT + "S7 " + s7ms, s.mode || "--"] : [m.device + " COMM FAIL", "COMM FAIL"]);
    setCls("cab-aside", "aside", l && l.status === "fail" ? "alarm" : "");
  }

  function hex8(v) { return typeof v === "number" ? "0x" + ("00000000" + v.toString(16).toUpperCase()).slice(-8) : "--"; }

  // -- the protected equipment ---------------------------------------------------

  function buildPlant() {
    var m = sisMeta();
    var root = $("sis-plant");
    var f1 = m.functions[0], f2 = m.functions[1];
    if (f1) { buildBattery(root, m, f1); buildBars(root, f1, 6, 272); }
    if (f2) { buildFireZone(root, m, f2); buildBars(root, f2, 290, 264); }
  }

  // UPS-101's battery compartment: the battery bank with SIF-1's transmitters
  // on it, their channels and deviation alarms, the vote, the charger with
  // its trip contact XY-301A, and BI-101 with its coil XY-301B.
  function buildBattery(root, m, f) {
    var P = S.plant;
    var g = add(root, "g", {});
    add(g, "rect", { "class": "p-zone", x: 4, y: 4, width: 274, height: 232, rx: 2 });
    var ups = tagOf("ups_battery").split(".")[0];
    add(g, "text", { "class": "p-zone-t", x: 10, y: 229 }, ups + " BATTERY COMPARTMENT" + DOT + f.id);
    P.f1 = f;
    P.tt = [];
    P.tahh = [];
    P.tda = [];
    // the vent plume, drawn behind the instruments
    P.plume = add(g, "path", { "class": "p-plume", d: "M22 121 C 12 110, 30 100, 44 105 C 50 94, 78 94, 82 104 " +
                               "C 96 96, 122 102, 114 114 C 124 118, 112 124, 100 121 Z" });
    // the battery bank, front view, coloured from PLC-01's UPS-101.TB and UPS-101.BFLT
    var batt = add(g, "g", { "class": "p-batt" }, null, "ups_battery_temp");
    P.batt = batt;
    for (var b = 0; b < 4; b++) {
      var bx = 14 + b * 31;
      add(batt, "rect", { "class": "p-term pos", x: bx + 4, y: 121, width: 5, height: 5, rx: 0.8 });
      add(batt, "rect", { "class": "p-term", x: bx + 17, y: 121, width: 5, height: 5, rx: 0.8 });
      add(batt, "rect", { "class": "p-cell", x: bx, y: 126, width: 26, height: 44, rx: 2 });
    }
    P.battT = add(g, "text", { "class": "p-lab", x: 73, y: 152, "text-anchor": "middle" }, "", "ups_battery_fault");
    // UPS-101's runtime estimate under the bank, with its basis
    P.rt = add(g, "text", { "class": "p-lab", x: 14, y: 190 }, "--", "ups_runtime");
    // SIF-1's transmitters on the battery; each loop's deviation alarm and
    // trip channel, touching as functions of one loop are drawn
    (f.sensors || []).forEach(function (sensor, i) {
      var x = 28 + 32 * i;
      add(g, "line", { "class": "p-line", x1: x, y1: 99, x2: x, y2: 121 });
      add(g, "line", { "class": "p-sig", x1: x, y1: 77, x2: x, y2: 66 });
      add(g, "line", { "class": "p-sig", x1: x, y1: 18, x2: x, y2: 12 });
      P.tt.push(fieldInstrument(g, x, 88, 11, tagOf(sensor), sensor));
      if (f.deviation) { P.tda.push(sisSymbol(g, x, 54, 24, tagOf(f.deviation[i]), f.deviation[i])); }
      P.tahh.push(sisSymbol(g, x, 30, 24, tagOf(f.channels[i]), f.channels[i]));
    });
    // the BPCS's own sensor, UPS-101.TB, to PLC-01
    add(g, "line", { "class": "p-line", x1: 128, y1: 100, x2: 128, y2: 121 });
    P.tb = fieldInstrument(g, 128, 88, 12, tagOf("ups_battery_temp"), "ups_battery_temp");
    P.tbV = add(g, "text", { "class": "p-val", x: 144, y: 86 }, "--", "ups_battery_temp");
    P.tbDev = add(g, "text", { "class": "p-dim", x: 144, y: 96 }, "");
    // the vote
    add(g, "path", { "class": "p-sig", d: "M28 12 H200 V20" });
    P.vote1 = sisSymbol(g, 200, 34, 28, "--", f.votes);
    // BI-101 between the battery and UPS-101's DC bus, its coil XY-301B
    add(g, "line", { "class": "p-line", x1: 133, y1: 140, x2: 144, y2: 140 });
    add(g, "circle", { "class": "p-term-c", cx: 144, cy: 140, r: 1.8 });
    add(g, "circle", { "class": "p-term-c", cx: 160, cy: 140, r: 1.8 });
    P.bi = add(g, "line", { "class": "p-blade", x1: 144, y1: 140, x2: 160, y2: 140 }, null, "battery_isolator");
    P.dcbus = add(g, "line", { "class": "p-line", x1: 160, y1: 140, x2: 272, y2: 140 });
    add(g, "text", { "class": "p-dim", x: 244, y: 137, "text-anchor": "end" }, ups);
    P.xy301b = add(g, "rect", { "class": "p-coil", x: 145, y: 124, width: 14, height: 7, rx: 1 }, null, f.effects[1].point);
    add(g, "line", { "class": "p-sig", x1: 152, y1: 131, x2: 152, y2: 138 });
    add(g, "path", { "class": "p-sig", d: "M200 48 V116 H152 V124" });
    add(g, "text", { "class": "p-lab", x: 164, y: 130 }, tagOf(f.effects[1].point));
    add(g, "text", { "class": "p-lab", x: 152, y: 155, "text-anchor": "middle" }, tagOf("battery_isolator"));
    P.biT = add(g, "text", { "class": "p-val", x: 152, y: 166, "text-anchor": "middle" }, "--", "battery_isolator");
    // the charger on the DC bus, fed from the UPS input through SIF-1's trip
    // contact XY-301A
    add(g, "line", { "class": "p-line", x1: 247, y1: 140, x2: 247, y2: 154 });
    var chgr = add(g, "g", {}, null, "ups_charger");
    P.chgr = chgr;
    P.chgrBox = add(chgr, "rect", { "class": "p-box", x: 232, y: 154, width: 30, height: 26, rx: 2 });
    add(chgr, "line", { "class": "p-mark", x1: 232, y1: 180, x2: 262, y2: 154 });
    add(chgr, "line", { "class": "p-mark", x1: 236, y1: 160, x2: 243, y2: 160 });
    add(chgr, "path", { "class": "p-mark", d: "M251 174 q2 -3 4 0 t4 0" });
    add(g, "text", { "class": "p-lab", x: 228, y: 176, "text-anchor": "end" }, tagOf("ups_charger"));
    P.chgrT = add(g, "text", { "class": "p-val", x: 228, y: 187, "text-anchor": "end" }, "--", "ups_charge_mode");
    add(g, "line", { "class": "p-line", x1: 247, y1: 180, x2: 247, y2: 186 });
    add(g, "circle", { "class": "p-term-c", cx: 247, cy: 186, r: 1.8 });
    add(g, "circle", { "class": "p-term-c", cx: 247, cy: 200, r: 1.8 });
    P.xy301a = add(g, "line", { "class": "p-blade", x1: 247, y1: 200, x2: 247, y2: 186 }, null, f.effects[0].point);
    add(g, "path", { "class": "p-line", d: "M247 200 V210 H276" });
    add(g, "text", { "class": "p-dim", x: 272, y: 219, "text-anchor": "end" }, "FROM " + tagOf("mains_breaker"));
    add(g, "path", { "class": "p-sig", d: "M214 34 H268 V193 H251" });
    add(g, "text", { "class": "p-lab", x: 243, y: 197, "text-anchor": "end" }, tagOf(f.effects[0].point));
  }

  // The plant room's fire zone: the ceiling with TT-401 and AT-401, their
  // channels and the vote; SUP-401's cylinder with its gauge and PSL-401's lamp, the
  // pipe and the nozzle; XA-401 at the door with its sign; CB-101 with its
  // shunt trip coil XY-401A.
  function buildFireZone(root, m, f) {
    var P = S.plant;
    var g = add(root, "g", {});
    P.f2 = f;
    add(g, "rect", { "class": "p-zone", x: 284, y: 4, width: 272, height: 232, rx: 2 });
    add(g, "text", { "class": "p-zone-t", x: 290, y: 228 }, "PLANT ROOM" + DOT + f.id);
    add(g, "line", { "class": "p-line", x1: 288, y1: 22, x2: 552, y2: 22 });
    P.f2tt = [];
    P.f2ch = [];
    (f.sensors || []).forEach(function (sensor, i) {
      var x = 318 + 36 * i;
      add(g, "line", { "class": "p-line", x1: x, y1: 22, x2: x, y2: 36 });
      add(g, "line", { "class": "p-sig", x1: x, y1: 56, x2: x, y2: 68 });
      add(g, "path", { "class": "p-sig", d: "M" + x + " 92 V98 H336 V105" });
      P.f2tt.push(fieldInstrument(g, x, 46, 10, tagOf(sensor), sensor));
      P.f2ch.push(sisSymbol(g, x, 80, 24, tagOf(f.channels[i]), f.channels[i]));
    });
    P.vote2 = sisSymbol(g, 336, 118, 26, "--", f.votes);
    // the effects: CB-101's coil, XA-401, the release solenoid
    var cb = (f.effects || [])[0], sounder = (f.effects || [])[1], release = (f.effects || [])[2];
    add(g, "line", { "class": "p-sig", x1: 340, y1: 131, x2: 340, y2: 158 });
    add(g, "line", { "class": "p-line", x1: 316, y1: 140, x2: 316, y2: 150 });
    add(g, "circle", { "class": "p-term-c", cx: 316, cy: 150, r: 1.8 });
    add(g, "circle", { "class": "p-term-c", cx: 316, cy: 176, r: 1.8 });
    P.cb = add(g, "line", { "class": "p-blade", x1: 316, y1: 150, x2: 316, y2: 176 }, null, "mains_breaker");
    add(g, "line", { "class": "p-line", x1: 316, y1: 176, x2: 316, y2: 190 });
    add(g, "line", { "class": "p-sig", x1: 320, y1: 163, x2: 334, y2: 163 });
    if (cb) { P.cbCoil = add(g, "rect", { "class": "p-coil", x: 334, y: 158, width: 13, height: 9, rx: 1 }, null, cb.point); }
    // XY-401A is SIF-2's power shutdown relay: its contacts trip CB-101's
    // shunt coil and close UPS-101's emergency power off input (UPS-101.EPO),
    // so its label names both, in lines beside the coil
    if (cb) {
      var effectsOf = tagOf(cb.point) + " to " + tagOf("mains_breaker") +
        (points.ups_epo ? " and " + tagOf("ups_epo").replace(".", " ") : "");
      var cbLab = add(g, "g", {}, null, cb.point);
      wrapText(cbLab, "p-lab", 350, 156, 10, effectsOf, 82, 8.5, 3);
    }
    add(g, "text", { "class": "p-lab", x: 294, y: 202 }, tagOf("mains_breaker"));
    var cbT = add(g, "text", { "class": "p-val", x: 294, y: 213 }, "--", "mains_breaker");
    P.cbT = cbT;
    // the point CB-101's value shows (coil 6, or DI 20 or 21 with their
    // words), set by renderPlant on the element as built here, a form the
    // tag table's generator follows
    P.cbPoint = function (name) { cbT.setAttribute("data-point", name); };
    add(g, "path", { "class": "p-sig", d: "M349 118 H512 V112" });
    if (release && release.delay) { P.relDly = add(g, "text", { "class": "p-dim", x: 470, y: 114 }, "--", release.delay); }
    // XA-401 and its sign by the door
    add(g, "line", { "class": "p-sig", x1: 438, y1: 118, x2: 438, y2: 170 });
    add(g, "line", { "class": "p-door", x1: 412, y1: 236, x2: 412, y2: 236 });
    add(g, "path", { "class": "p-mark", d: "M420 236 A26 26 0 0 1 446 210" });
    add(g, "line", { "class": "p-door", x1: 446, y1: 236, x2: 446, y2: 210 });
    if (sounder) {
      P.beacon = add(g, "path", { "class": "p-beacon", d: "M431 178 A7 7 0 0 1 445 178 Z" }, null, sounder.point);
      add(g, "rect", { "class": "p-box", x: 430, y: 178, width: 16, height: 3 }, null, sounder.point);
      add(g, "text", { "class": "p-lab", x: 450, y: 176 }, tagOf(sounder.point));
    }
    // the sign: two lines, as a lit evacuation sign has
    P.sign = add(g, "rect", { "class": "p-sign", x: 382, y: 184, width: 112, height: 23, rx: 1 }, null, "suppression");
    P.signT = add(g, "text", { "class": "p-sign-t", x: 438, y: 194 }, "", "suppression");
    P.signT2 = add(g, "text", { "class": "p-sign-t", x: 438, y: 203 }, "", "suppression");
    // SUP-401: the cylinder on the wall, its valve with the release solenoid,
    // its gauge and the gauge's switch PSL-401, the pipe to the nozzle on the ceiling
    add(g, "path", { "class": "p-line", d: "M531 108 V26 H470 V30" });
    P.nozzle = add(g, "rect", { "class": "p-nozzle", x: 465, y: 30, width: 10, height: 5, rx: 1 }, null, release ? release.point : null);
    P.spray = add(g, "path", { "class": "p-spray", d: "M470 36 L438 82 Q470 92 502 82 Z" }, null, release ? release.point : null);
    P.cyl = add(g, "rect", { "class": "p-cyl", x: 520, y: 118, width: 22, height: 82, rx: 9 }, null, "suppression");
    add(g, "rect", { "class": "p-box", x: 524, y: 108, width: 14, height: 10, rx: 1 });
    if (release) { P.sol = add(g, "rect", { "class": "p-coil", x: 506, y: 106, width: 12, height: 8, rx: 1 }, null, release.point); }
    if (release) { add(g, "text", { "class": "p-lab", x: 504, y: 104, "text-anchor": "end" }, tagOf(release.point)); }
    add(g, "line", { "class": "p-line", x1: 512, y1: 146, x2: 520, y2: 146 });
    // the cylinder's contact gauge: its face only. Its needle is read at the
    // cylinder, not by SIS-01, which sees only the gauge's low-pressure
    // switch PSL-401 (I0.0): that is a lamp beside it, lit while LOW
    var gauge = add(g, "g", {}, null, "suppression_pressure");
    add(gauge, "circle", { "class": "p-gauge", cx: 504, cy: 146, r: 9 });
    add(gauge, "path", { "class": "p-gauge-red", d: "M497.6 152.4 A9 9 0 0 1 495.3 143.6" });
    add(gauge, "path", { "class": "p-gauge-arc", d: "M495.3 143.6 A9 9 0 0 1 510.4 139.6" });
    P.pslLamp = add(g, "circle", { "class": "p-psl", cx: 504, cy: 163, r: 3.5 }, null, "suppression_pressure");
    add(g, "text", { "class": "p-dim", x: 498, y: 166, "text-anchor": "end" },
        stateWord("suppression_pressure", 1), "suppression_pressure");
    add(g, "text", { "class": "p-lab", x: 492, y: 132, "text-anchor": "end" }, tagOf("suppression_pressure"));
    P.pslT = add(g, "text", { "class": "p-val", x: 492, y: 150, "text-anchor": "end" }, "--", "suppression_pressure");
    add(g, "text", { "class": "p-lab", x: 548, y: 212, "text-anchor": "end" }, tagOf("suppression"));
    P.supT = add(g, "text", { "class": "p-val", x: 548, y: 223, "text-anchor": "end" }, "--", "suppression");
  }

  // The votes as bargraph instruments: a bar per channel over its
  // transmitter's range, its trip line and (for SIF-1) the reset line, its
  // H mark (the BPCS's battery warning on SIF-1's, AAH-401.SP as DB100 holds
  // it on AT-401's), the field signal as a tick where it differs from the
  // channel's value (a force), and a flag for a deviation, a force or a bad
  // signal. Under the title, the vote and the function's state, in two
  // lines. The flags have a line of their own between the title and the
  // tops of the scales, each kept to its bar's column (BAR_PITCH less a
  // gap wider than a space in a narrowed flag), so a flag never runs into a
  // scale or a neighbour's flag, and each bar's flags read as a group.
  var BAR_PITCH = 38, FLAG_ROOM = BAR_PITCH - 6;
  function buildBars(root, f, x0, width) {
    var g = add(root, "g", {});
    var fb = { f: f, bars: [] };
    add(g, "text", { "class": "p-lab", x: x0 + 6, y: 252 }, f.id + DOT + f.name);
    var top = 270, bottom = 370, h = bottom - top;
    (f.sensors || []).forEach(function (sensor, i) {
      var x = x0 + 30 + BAR_PITCH * i, w = 16;
      var d = points[sensor] && points[sensor].display ? points[sensor].display : [0, 100];
      var bar = { sensor: sensor, channel: f.channels[i], trip: f.trip_points[i], lo: d[0], hi: d[1], x: x, w: w,
                  top: top, h: h, force: f.forces ? f.forces[i] : null, dev: f.deviation ? f.deviation[i] : null };
      // the H mark: a pre-alarm's level as DB100 holds it, its flag in DB1
      // lighting the bar; else, for SIF-1's, the BPCS's warning on the
      // battery's own sensor, which the channel's value is compared with
      var alert = (f.pre_alarms || []).filter(function (a) { return a.sensor === sensor; })[0];
      var warn = alert ? null : warnLevel(f, sensor);
      if (alert || typeof warn === "number") {
        var hg = add(g, "g", {}, null, alert ? alert.limit : null);
        if (!alert) {
          var tb = points.ups_battery_temp;
          hg.setAttribute("data-where", "H " + fmt(sensor, warn) + ": the BPCS warning battery_temp on " +
            (tb ? tb.tag + " (" + devId("plc") + " " + (tb.modbus || "--") + ")" : "--"));
        }
        bar.hMark = add(hg, "line", { "class": "p-hmark", x1: x - 2, y1: bottom, x2: x + w + 2, y2: bottom });
        bar.hText = add(hg, "text", { "class": "p-hmark-t", x: x + w + 4, y: bottom }, "H");
        bar.hLimit = alert ? alert.limit : null;
        bar.hFlag = alert ? alert.flag : null;
        bar.hLevel = warn;
      }
      var bg = add(g, "g", {}, null, sensor);
      add(bg, "rect", { "class": "p-bar-bg", x: x, y: top, width: w, height: h });
      bar.fill = add(bg, "rect", { "class": "p-bar", x: x + 2, y: bottom, width: w - 4, height: 0 });
      add(g, "text", { "class": "p-scale", x: x - 2, y: top + 3, "text-anchor": "end" }, String(d[1]));
      // the unit once, on the scale: the value under the bar has none, so the
      // values of neighbouring bars do not run together
      add(g, "text", { "class": "p-scale", x: x - 2, y: top + 13.5, "text-anchor": "end" },
          points[sensor] ? unit(points[sensor].unit) : "");
      add(g, "text", { "class": "p-scale", x: x - 2, y: bottom + 1, "text-anchor": "end" }, String(d[0]));
      bar.tripL = add(g, "line", { "class": "p-trip", x1: x - 3, y1: bottom, x2: x + w + 3, y2: bottom }, null, bar.trip);
      bar.resetL = add(g, "line", { "class": "p-reset", x1: x - 1, y1: bottom, x2: x + w + 1, y2: bottom }, null, bar.trip);
      bar.raw = add(g, "line", { "class": "p-raw", x1: x - 4, y1: bottom, x2: x + 2, y2: bottom }, null, sensor);
      bar.flag = add(g, "text", { "class": "p-flag", x: x + w / 2, y: top - 8, "text-anchor": "middle" }, "", bar.channel);
      add(g, "text", { "class": "p-ft-t", x: x + w / 2, y: bottom + 11 }, tagOf(sensor));
      bar.val = add(g, "text", { "class": "p-val s", x: x + w / 2, y: bottom + 22, "text-anchor": "middle" }, "--", sensor);
      fb.bars.push(bar);
    });
    var tx = x0 + 30 + BAR_PITCH * (f.sensors || []).length + 2;
    // "2oo3 - 2 voting - TRIPPED: TT-301A" in two lines, the vote over the
    // state: one text, so it reads whole, the separator kept at the end of
    // the first line without showing
    var vote = add(g, "text", { "class": "p-vote", x: tx, y: 278 }, null, f.demand);
    fb.vote = vote;
    fb.voteA = add(vote, "tspan", {}, "--");
    add(vote, "tspan", { "class": "p-vote-sep" }, " - ");
    fb.voteB = add(vote, "tspan", { x: tx, dy: 10 }, "");
    // the room for the vote and the settings: to the next column's title (16 units
    // past this one's), or the drawing's edge
    fb.room = Math.min(x0 + width + 16, 556) - tx;
    // the settings that decide the vote, each red when it is not the approved one
    fb.lines = [];
    var names = [];
    (f.trip_points || []).forEach(function (sp) { if (names.indexOf(sp) < 0) { names.push(sp); } });
    names.push(f.votes, f.delay);
    if (f.deviation_limit) { names.push(f.deviation_limit); }
    (f.effects || []).forEach(function (e) { if (e.delay) { names.push(e.delay); } });
    names.forEach(function (name, i) {
      var y = 304 + i * 21;
      fb.lines.push({ name: name, a: add(g, "text", { "class": "p-set", x: tx, y: y }, "--", name),
                      b: add(g, "text", { "class": "p-set changed", x: tx, y: y + 9 }, "", name) });
    });
    S.bars.push(fb);
  }

  function fnSetting(name) {
    var s = sisSnap();
    var list = s && s.settings ? s.settings : [];
    for (var i = 0; i < list.length; i++) { if (list[i].name === name) { return list[i]; } }
    return null;
  }

  function settingRole(name) {
    var list = sisMeta() ? sisMeta().settings : [];
    for (var i = 0; i < list.length; i++) { if (list[i].name === name) { return list[i]; } }
    return {};
  }

  // A setting's value alone: "45.0 degC", "2oo3", "NONE" for no bypass limit
  function settingValue(name, value) {
    var role = settingRole(name), v = num(value);
    if (role.role === "votes") { return (typeof v === "number" ? Math.round(v) : "--") + "oo" + role.of; }
    if (role.role === "bypass_limit" && typeof v === "number" && v <= 0) { return "NONE"; }
    return fmt(name, v);
  }

  // A setting as the station writes it: "TRIP 45.0 degC", "2oo3", "DELAY 5 s",
  // "BYPASS LIMIT NONE"; approved shows the approved value in the same form.
  function settingText(name, value) {
    var role = settingRole(name), v = num(value);
    if (role.role === "votes") { return (typeof v === "number" ? Math.round(v) : "--") + "oo" + role.of; }
    var shown = fmt(name, v);
    if (role.role === "bypass_limit" && typeof v === "number" && v <= 0) { shown = "NONE"; }
    var word = { trip: "TRIP", delay: "DELAY", deviation: "DEVIATION", release_delay: "DELAY", bypass_limit: "BYPASS LIMIT" }[role.role];
    if (role.role === "trip" && role.sensors && role.sensors.length && role.sensors.length < role.of) {
      word = "TRIP " + tagOf(role.sensors[0]);
    }
    if (role.role === "release_delay" && role.effect) { word = tagOf(role.effect) + " DELAY"; }
    return (word ? word + " " : "") + shown;
  }

  // What tripped a function, as the station latched it with its trip alarm
  // (the snapshot's sis.trips): ": RESTART", ": TT-301A", ": NO CHANNEL",
  // ": AT-401 FORCED", ": TT-301A BAD"
  function tripCause(f, trip) {
    if (!trip) { return ""; }
    var states = points[f.first_out] ? points[f.first_out].states || [] : [];
    var word = trip.cause === "restart" ? states[states.length - 1] || ""
      : trip.cause === "no channel" ? String(trip.cause).toUpperCase()
      : (trip.channel || "") + (trip.channel && trip.cause === "bad" ? " BAD" : trip.channel && trip.cause === "forced" ? " FORCED" : "");
    return word ? ": " + word : "";
  }

  // a line of SVG text kept to width: narrowed as fitText does, or set
  // back to its own width when it fits again
  function fitSpan(t, width, size) {
    if (t.textContent.length * 0.6 * size > width) {
      t.setAttribute("textLength", width.toFixed(1));
      t.setAttribute("lengthAdjust", "spacingAndGlyphs");
    } else if (t.hasAttribute("textLength")) {
      t.removeAttribute("textLength");
      t.removeAttribute("lengthAdjust");
    }
  }

  function renderBars(m) {
    var fresh = sisFresh(), held = sisHeld();
    var band = m.reset_band;
    S.bars.forEach(function (fb) {
      var f = fb.f;
      var voting = 0;
      fb.bars.forEach(function (bar) {
        var v = sv(bar.sensor), raw = rawOf(bar.sensor);
        var frac = function (x) { return Math.max(0, Math.min(1, (x - bar.lo) / (bar.hi - bar.lo))); };
        var bottom = bar.top + bar.h;
        var ok = fresh && typeof v === "number" && isFinite(v);
        var height = ok ? bar.h * frac(v) : 0;
        bar.fill.setAttribute("y", (bottom - height).toFixed(1));
        bar.fill.setAttribute("height", height.toFixed(1));
        var votes = sv(bar.channel) === 1;
        if (votes) { voting += 1; }
        var trip = sv(bar.trip);
        var tripOk = fresh && typeof trip === "number" && isFinite(trip) && trip >= bar.lo && trip <= bar.hi;
        var inBand = ok && tripOk && band !== null && band !== undefined && f === m.functions[0] && v >= trip - band && v < trip;
        // the H mark, and the bar amber in its pre-alarm: a pre-alarm's flag
        // as SIS-01 sets it (AAH-401, DB1), or the channel's value at or
        // above the BPCS's battery warning
        var warn = inBand;
        if (bar.hMark) {
          var hv = bar.hLimit ? sv(bar.hLimit) : bar.hLevel;
          var hOk = fresh && typeof hv === "number" && isFinite(hv) && hv >= bar.lo && hv <= bar.hi;
          var hy = hOk ? bottom - bar.h * frac(hv) : bottom;
          bar.hMark.setAttribute("y1", hy.toFixed(1));
          bar.hMark.setAttribute("y2", hy.toFixed(1));
          bar.hText.setAttribute("y", (hy + 3).toFixed(1));
          bar.hMark.setAttribute("visibility", hOk ? "visible" : "hidden");
          bar.hText.setAttribute("visibility", hOk ? "visible" : "hidden");
          var hSet = bar.hLimit ? fnSetting(bar.hLimit) : null;
          setCls(bar.hMark, "p-hmark", hSet && hSet.changed ? "changed" : "");
          setCls(bar.hText, "p-hmark-t", hSet && hSet.changed ? "changed" : "");
          warn = warn || (bar.hFlag ? sv(bar.hFlag) === 1 : ok && v >= bar.hLevel);
        }
        setCls(bar.fill, "p-bar", !fresh ? "bad" : held ? "bad" : votes ? "alarm" : warn ? "warn" : "");
        var ty = tripOk ? bottom - bar.h * frac(trip) : bottom;
        bar.tripL.setAttribute("y1", ty.toFixed(1));
        bar.tripL.setAttribute("y2", ty.toFixed(1));
        var setting = fnSetting(bar.trip);
        setCls(bar.tripL, "p-trip", !tripOk ? "off" : setting && setting.changed ? "changed" : "");
        var showReset = tripOk && band !== null && band !== undefined && f === m.functions[0] && trip - band >= bar.lo;
        var ry = showReset ? bottom - bar.h * frac(trip - band) : bottom;
        bar.resetL.setAttribute("y1", ry.toFixed(1));
        bar.resetL.setAttribute("y2", ry.toFixed(1));
        setCls(bar.resetL, "p-reset", showReset ? "" : "off");
        if (!showReset) { bar.resetL.setAttribute("visibility", "hidden"); } else { bar.resetL.removeAttribute("visibility"); }
        // the field signal, where it differs from the channel's value: a force
        var field = raw ? num(raw.value) : null;
        var differs = fresh && typeof field === "number" && isFinite(field) && ok && Math.abs(field - v) > 0.05;
        var fy = differs ? bottom - bar.h * frac(field) : bottom;
        bar.raw.setAttribute("y1", fy.toFixed(1));
        bar.raw.setAttribute("y2", fy.toFixed(1));
        bar.raw.setAttribute("visibility", differs ? "visible" : "hidden");
        var flags = [];
        var bad = fresh && (!ok || v < bar.lo || v > bar.hi);
        if (bad) { flags.push("BAD"); }
        if (bar.force && sv(bar.force) === 1) { flags.push("F"); }
        if (bar.dev && sv(bar.dev) === 1) { flags.push("DEV"); }
        setText(bar.flag, fresh ? flags.join(" ") : "");
        fitSpan(bar.flag, FLAG_ROOM, SIS_TAG_SIZE);
        setCls(bar.flag, "p-flag", bad || flags.indexOf("F") >= 0 ? "alarm" : "");
        setText(bar.val, fresh ? fmt(bar.sensor, v, true) : "COMM");
        setCls(bar.val, "p-val s", !fresh || held ? "nc" : votes ? "alarm" : warn ? "warn" : "");
      });
      // "2oo3 - 0 voting - NORMAL", DEMAND, a pre-alarm's ALERT in amber, or
      // TRIPPED and what tripped it in red ("TRIPPED: RESTART")
      var tripped = sv(f.tripped) === 1, demand = sv(f.demand) === 1;
      var alerts = (f.pre_alarms || []).filter(function (a) { return sv(a.flag) === 1; });
      var state = tripped ? fmt(f.tripped, 1) + tripCause(f, ((sisSnap() || {}).trips || {})[f.id])
        : demand ? fmt(f.demand, 1) : alerts.length ? fmt(alerts[0].flag, 1) : fmt(f.demand, 0);
      setText(fb.voteA, fresh ? settingText(f.votes, sv(f.votes)) + " - " + voting + " voting" : "COMM");
      setText(fb.voteB, fresh ? state : "");
      fitSpan(fb.voteA, fb.room, SIS_TAG_SIZE);
      fitSpan(fb.voteB, fb.room, SIS_TAG_SIZE);
      setCls(fb.vote, "p-vote", !fresh ? "bad" : held ? "bad" : tripped || demand ? "alarm" : voting || alerts.length ? "warn" : "");
      fb.lines.forEach(function (line) {
        var setting = fnSetting(line.name);
        var v = sv(line.name);
        setText(line.a, fresh ? settingText(line.name, v) : "COMM");
        var changed = !!(setting && setting.changed);
        setCls(line.a, "p-set", !fresh ? "nc" : changed ? "changed" : "");
        setText(line.b, fresh && changed ? "(APPROVED " + settingValue(line.name, setting.approved) +
          ")" + (setting.effect ? " - " + setting.effect : "") : "");
        // kept to the function's own column, as the vote is
        fitSpan(line.a, fb.room, SIS_TAG_SIZE);
        fitSpan(line.b, fb.room, SIS_TAG_SIZE);
      });
    });
  }

  function renderPlant(m) {
    var P = S.plant, fresh = sisFresh(), held = sisHeld(), plc = plcFresh();
    var stop = held;
    var heldBox = $("sis-held");
    setText(heldBox, "CPU " + ((sisSnap() || {}).mode || "--") + " - PROCESS VALUES HELD");
    heldBox.classList.toggle("on", fresh && stop);
    // the battery, from PLC-01's UPS-101.TB and UPS-101.BFLT
    var tb = pv("ups_battery_temp"), failed = pv("ups_battery_fault") === st("ups_battery_fault", "FAILED", 1);
    var approvedTrip = m.approved && m.functions[0] ? num(m.approved[m.functions[0].trip_points[0]]) : undefined;
    var battCls = !plc ? "bad" : failed || (typeof approvedTrip === "number" && tb >= approvedTrip) ? "alarm"
      : tb >= m.battery_warning ? "warn" : "";
    if (P.batt) {
      setCls(P.batt, "p-batt", battCls);
      // a failed battery with its temperature, which is still read
      setText(P.battT, plc && failed ? fmt("ups_battery_fault", 1) + " " + fmt("ups_battery_temp", tb) : "");
      setCls(P.battT, "p-lab", failed ? "alarm" : "");
      // UPS-101's runtime estimate and its basis, as on the one-line
      var rt = runtimeText();
      setText(P.rt, plc ? (rt[0] + " " + rt[1]).trim() : "COMM");
      setCls(P.rt, "p-lab", !plc ? "bad" : rt[2]);
      setText(P.tbV, plc ? fmt("ups_battery_temp", tb) : "COMM");
      setText(P.tbDev, devId("plc"));
      setCls(P.tbV, "p-val", !plc ? "bad" : battCls);
      setCls(P.tb, "p-ft", !plc ? "bad" : battCls);
      var smoke = rawOf(m.functions[1] ? m.functions[1].sensors[1] : "");
      var plume = plc && failed && smoke && num(smoke.value) > 1;
      setCls(P.plume, "p-plume", plume ? "on" : "");
      // SIF-1's transmitters from the I area (physical: live in STOP, and a
      // force does not change them); its channels, deviation alarms and the
      // vote from DB1 (held in STOP)
      var f1 = P.f1;
      f1.sensors.forEach(function (sensor, i) {
        var votes = sv(f1.channels[i]) === 1;
        setCls(P.tt[i], "p-ft", fieldCls(sensor, f1.trip_points[i], warnLevel(f1, sensor)));
        setCls(P.tahh[i], "p-sis", !fresh || held ? "bad" : votes ? "alarm" : "");
        if (P.tda[i]) { setCls(P.tda[i], "p-sis", !fresh || held ? "bad" : sv(f1.deviation[i]) === 1 ? "warn" : ""); }
      });
      voteSymbol(P.vote1, f1, fresh, held);
      // the charger, XY-301A's contact (from Q), BI-101 (from PLC-01) and XY-301B (from Q)
      var permit = sv(f1.effects[0].point) === 1, hold = sv(f1.effects[1].point) === 1;
      P.xy301a.setAttribute("transform", fresh && !permit ? "rotate(-30 247 200)" : "");
      setCls(P.xy301a, "p-blade", !fresh ? "bad" : permit ? "ok" : "alarm");
      var mainsOk = pv("mains_ok") === 1;
      var chgOn = pv("ups_charger") === st("ups_charger", "ON", 1);
      var boost = pv("ups_charge_mode") === st("ups_charge_mode", "BOOST", 1);
      setCls(P.chgrBox, "p-box", !plc ? "bad" : !chgOn && mainsOk ? "warn" : chgOn ? "ok" : "");
      setText(P.chgrT, !plc ? "COMM" : !chgOn ? fmt("ups_charger", 0) : fmt("ups_charge_mode", pv("ups_charge_mode")));
      setCls(P.chgrT, "p-val", !plc ? "bad" : !chgOn && mainsOk ? "warn" : boost ? "warn" : "");
      var open = pv("battery_isolator") === st("battery_isolator", "OPEN", 0);
      P.bi.setAttribute("transform", plc && open ? "rotate(-30 144 140)" : "");
      setCls(P.bi, "p-blade", !plc ? "bad" : open ? "alarm" : "ok");
      setText(P.biT, plc ? fmt("battery_isolator", pv("battery_isolator")) : "COMM");
      setCls(P.biT, "p-val", !plc ? "bad" : open ? "alarm" : "");
      setCls(P.xy301b, "p-coil", !fresh ? "bad" : hold ? "on" : "");
      setCls(P.dcbus, "p-line", plc && chgOn ? "live" : "");
    }
    if (P.f2) {
      var f2 = P.f2;
      f2.sensors.forEach(function (sensor, i) {
        var votes = sv(f2.channels[i]) === 1;
        setCls(P.f2tt[i], "p-ft", fieldCls(sensor, f2.trip_points[i], warnLevel(f2, sensor)));
        setCls(P.f2ch[i], "p-sis", !fresh || held ? "bad" : votes ? "alarm" : "");
      });
      voteSymbol(P.vote2, f2, fresh, held);
      var effects = f2.effects || [];
      var trip = effects[0] ? sv(effects[0].point) === 1 : false;
      var sounding = effects[1] ? sv(effects[1].point) === 1 : false;
      var releasing = effects[2] ? sv(effects[2].point) === 1 : false;
      var low = inputOf("suppression_pressure") === st("suppression_pressure", "LOW", 1);
      var sup = sv("suppression"), pre = sup === st("suppression", "PRE-DISCHARGE", 1);
      // CB-101 as PLC-01 reports it; its coil XY-401A from Q
      var cbOpen = pv("mains_breaker") === st("mains_breaker", "OPEN", 0);
      P.cb.setAttribute("transform", plc && cbOpen ? "rotate(-30 316 150)" : "");
      setCls(P.cb, "p-blade", !plc ? "bad" : cbOpen ? "alarm" : "ok");
      // TRIPPED (SHUNT) from its bell alarm (CB-101.TRP, DI 21), FAILED TO
      // CLOSE from PLC-01's check (CB-101.FTC, DI 20), each naming the point
      // it shows as the one-line's does. Those two are 15 characters, so they
      // are lettered at 8.5 units (.p-val.s: from x 294 to about 371), clear
      // of the evacuation sign's frame at 382, which 10 units would reach
      var cbFtc = pv("mains_breaker_failed") === 1, cbTrp = cbOpen && pv("mains_breaker_tripped") === 1;
      P.cbPoint(cbFtc ? "mains_breaker_failed" : cbTrp ? "mains_breaker_tripped" : "mains_breaker");
      setText(P.cbT, !plc ? "COMM" : cbFtc ? fmt("mains_breaker_failed", 1)
        : cbTrp ? fmt("mains_breaker_tripped", 1) + " (SHUNT)" : fmt("mains_breaker", pv("mains_breaker")));
      setCls(P.cbT, plc && (cbFtc || cbTrp) ? "p-val s" : "p-val", !plc ? "bad" : cbOpen ? "alarm" : "");
      if (P.cbCoil) { setCls(P.cbCoil, "p-coil", !fresh ? "bad" : trip ? "alarm" : ""); }
      if (P.relDly) {
        var dly = fnSetting(effects[2].delay);
        setText(P.relDly, fresh ? "T " + fmt(effects[2].delay, sv(effects[2].delay)) : "");
        setCls(P.relDly, "p-dim", dly && dly.changed ? "alarm" : "");
      }
      // XA-401's beacon and the sign by the door: PRE-DISCHARGE and the seconds
      // left flashing amber; GAS DISCHARGING in red while the release solenoid
      // XY-401B is energised (the gas going in, whatever SUP-401's word says);
      // GAS DISCHARGED - DO NOT ENTER in red once PSL-401 reads the cylinder empty
      var beacon = !fresh ? "bad" : !sounding && !releasing ? "" : low || releasing ? "red" : pre ? "amber" : "steady";
      if (P.beacon) { setCls(P.beacon, "p-beacon", beacon); }
      var signText = "", signText2 = "", signCls = "";
      if (fresh && releasing) { signText = "GAS DISCHARGING"; signText2 = "DO NOT ENTER"; signCls = "red"; }
      else if (fresh && sounding && low) { signText = "GAS DISCHARGED"; signText2 = "DO NOT ENTER"; signCls = "red"; }
      else if (fresh && sounding && pre) {
        signText = fmt("suppression", sup); signText2 = fmt("suppression_countdown", sv("suppression_countdown")); signCls = "amber";
      }
      setText(P.signT, signText);
      setText(P.signT2, signText2);
      setCls(P.signT, "p-sign-t", signCls);
      setCls(P.signT2, "p-sign-t", signCls);
      setCls(P.sign, "p-sign", signCls);
      // SUP-401: PSL-401 (the I area) on its lamp and its value, the
      // cylinder, the nozzle from XY-401B (Q). PSL-401 is a switch: nothing
      // on the gauge moves with it
      setCls(P.pslLamp, "p-psl", !fresh ? "bad" : low ? "alarm" : "");
      setText(P.pslT, fresh ? fmt("suppression_pressure", inputOf("suppression_pressure")) : "COMM");
      setCls(P.pslT, "p-val", !fresh ? "bad" : low ? "alarm" : "");
      setCls(P.cyl, "p-cyl", !fresh ? "bad" : low ? "empty" : "");
      if (P.sol) { setCls(P.sol, "p-coil", !fresh ? "bad" : releasing ? "alarm" : ""); }
      setCls(P.spray, "p-spray", fresh && releasing ? "on" : "");
      var supText = !fresh ? "COMM" : releasing ? "DISCHARGING" : fmt("suppression", sup) +
        (pre ? " " + fmt("suppression_countdown", sv("suppression_countdown")) : "");
      setText(P.supT, supText);
      setCls(P.supT, "p-val", !fresh ? "bad" : releasing ? "alarm" : held ? "bad" : pre ? "warn"
        : sup === st("suppression", "DISCHARGED", 2) ? "alarm" : "");
    }
    var l = link("sis");
    var heldWord = held ? DOT + "HELD" : "";
    fitHead("plant-aside", l && l.status === "ok" ? ["read from " + m.device + " over S7comm" + heldWord,
      m.device + " over S7comm" + heldWord, "S7comm" + heldWord] : [m.device + " COMM FAIL"]);
    setCls("plant-aside", "aside", l && l.status === "fail" ? "alarm" : "");
  }

  function voteSymbol(sym, f, fresh, held) {
    var tripped = sv(f.tripped) === 1, demand = sv(f.demand) === 1, setting = fnSetting(f.votes);
    var texts = sym.getElementsByTagName("text");
    setText(texts[0], fresh ? settingText(f.votes, sv(f.votes)) : "--");
    setText(texts[1], "");
    setCls(sym, "p-sis", !fresh || held ? "bad" : tripped || demand ? "alarm" : setting && setting.changed ? "warn" : "");
  }

  // -- cause and effect, first out, settings, diagnostic buffer -------------------

  // The cause and effect matrix, all of it from sis.functions: a row per
  // initiator (each function's channels, bracketed by its vote) and one for
  // CPU STOP; a column per effect.
  function buildCauseEffect() {
    var m = sisMeta();
    var head = $("sis-ce").tHead, body = $("sis-ce").tBodies[0];
    var effects = [];
    m.functions.forEach(function (f) { (f.effects || []).forEach(function (e) { effects.push({ f: f, e: e }); }); });
    S.ceEffects = effects;
    var tr = el("tr");
    tr.appendChild(el("th", "cause", "Cause"));
    tr.appendChild(el("th", "", ""));
    effects.forEach(function (x) {
      var th = el("th", "", tagOf(x.e.point));
      th.setAttribute("data-point", x.e.point);
      if (x.e.delay) {
        var small = el("small", "", "--");
        th.appendChild(small);
        S.ceHeads.push({ el: small, name: x.e.delay });
      }
      tr.appendChild(th);
    });
    head.appendChild(tr);
    m.functions.forEach(function (f) {
      (f.channels || []).forEach(function (channel, i) {
        var row = el("tr");
        var c = el("td", "cause", tagOf(channel));
        c.setAttribute("data-point", channel);
        row.appendChild(c);
        if (i === 0) {
          var vote = el("td", "vote", "--");
          vote.rowSpan = f.channels.length;
          vote.setAttribute("data-point", f.votes);
          row.appendChild(vote);
          S.ceVotes.push({ el: vote, f: f });
        }
        var cells = [];
        effects.forEach(function (x) {
          var td = el("td", x.f === f ? "x" : "dash", x.f === f ? (x.e.delay ? "T" : "X") : "");
          row.appendChild(td);
          cells.push({ el: td, x: x });
        });
        body.appendChild(row);
        S.ce.push({ row: row, f: f, channel: channel, cells: cells });
      });
    });
    // CPU STOP: X under the effects of a function that de-energises to trip,
    // "--" under one that energises to trip and cannot act
    var stopRow = el("tr");
    var stopCause = el("td", "cause", "CPU " + m.mode_words.stop);
    stopCause.setAttribute("data-point", "sis_mode");
    stopRow.appendChild(stopCause);
    stopRow.appendChild(el("td", "vote", ""));
    var stopCells = [];
    effects.forEach(function (x) {
      var td = el("td", x.f.trip_on_stop ? "x" : "dash", x.f.trip_on_stop ? "X" : "--");
      stopRow.appendChild(td);
      stopCells.push({ el: td, x: x });
    });
    body.appendChild(stopRow);
    S.ce.push({ row: stopRow, stop: true, cells: stopCells });
    // a restart: X under the effects of a function that comes up tripped
    m.functions.forEach(function (f) {
      if (!f.trip_on_restart) { return; }
      var states = points[f.first_out] ? points[f.first_out].states : [];
      var row = el("tr");
      var cause = el("td", "cause", f.id + " " + states[states.length - 1]);
      cause.setAttribute("data-point", f.first_out);
      row.appendChild(cause);
      row.appendChild(el("td", "vote", ""));
      var cells = [];
      effects.forEach(function (x) {
        var td = el("td", x.f === f ? "x" : "dash", x.f === f ? "X" : "");
        row.appendChild(td);
        cells.push({ el: td, x: x });
      });
      body.appendChild(row);
      S.ce.push({ row: row, f: f, restart: states.length - 1, cells: cells });
    });
  }

  // an effect has acted: a de-energise-to-trip output de-energised, an
  // energise-to-trip one energised (a release once made: PSL-401 low)
  function acted(x) {
    var q = sv(x.e.point);
    if (x.f.trip_on_stop) { return q === 0; }
    if (x.e.once) { return q === 1 || inputOf("suppression_pressure") === st("suppression_pressure", "LOW", 1); }
    return q === 1;
  }

  // A function's trip relay (Q0.6, Q0.7) energised: the trip latched, whether
  // or not its cause is still there
  function fnTripped(f) { return sv(f.tripped) === 1; }

  function renderCauseEffect() {
    var fresh = sisFresh(), held = sisHeld(), stopped = sisStopped();
    S.ce.forEach(function (r) {
      // a cause is active while it is in alarm; the one that tripped a
      // latched function (its first out, or the restart) stays marked until
      // the reset, with the effects that acted
      var tripped = !r.stop && fnTripped(r.f) && !held;
      var first = tripped && (r.restart !== undefined ? sv(r.f.first_out) === r.restart
        : sv(r.f.first_out) === r.f.channels.indexOf(r.channel) + 1);
      var active = r.stop ? stopped : r.restart !== undefined ? first : sv(r.channel) === 1;
      var rowHeld = !r.stop && r.restart === undefined && held;
      setCls(r.row, "", !fresh ? "" : rowHeld ? "held" : first ? "active tripped" : active ? "active" : "");
      r.cells.forEach(function (c) {
        var acts = r.stop ? c.x.f.trip_on_stop : c.x.f === r.f;
        if (!acts) { setCls(c.el, "dash", r.stop && fresh && active ? "on" : ""); return; }
        var cls = "";
        if (!fresh) { cls = "nc"; }
        else if ((active || first) && !rowHeld) {
          var f = c.x.f;
          cls = acted(c.x) ? "on" : sv(f.bypass) === 1 ? "byp" : "wait";
        }
        setCls(c.el, "x", cls);
      });
    });
    S.ceVotes.forEach(function (v) {
      var setting = fnSetting(v.f.votes);
      setText(v.el, fresh ? settingText(v.f.votes, sv(v.f.votes)) : "--");
      setCls(v.el, "vote", (setting && setting.changed ? "changed" : "") + (fresh && fnTripped(v.f) ? " tripped" : ""));
    });
    S.ceHeads.forEach(function (h) {
      var setting = fnSetting(h.name);
      // a narrow column wraps "T 30 s" after the T, never between 30 and s
      setText(h.el, fresh ? "T " + fmt(h.name, sv(h.name)).replace(" ", NBSP) : "T --");
      setCls(h.el, setting && setting.changed ? "changed" : "");
    });
    setText("ce-aside", fresh ? (held ? "values held" : "live") : "COMM");
  }

  // The first-out annunciator, as ISA-18.1 draws one: a window per initiator
  // (each channel, CPU STOP, and a restart for a function that comes up
  // tripped). A window lights when its initiator comes into alarm and
  // flashes until it is acknowledged: fast for the first initiator of a trip
  // (the function's first out, SIF-n.FO, or CPU STOP when it starts the
  // event), slowly for those that follow. Acknowledged, it burns steady while
  // its initiator is in alarm and goes dark once it is normal. The first-out
  // mark stays while the trip is latched, and the fast flash until the trip
  // is acknowledged, whatever its cause or a reset did meanwhile. A page
  // opened after the vote has cleared lights the latched first out (and a
  // CPU STOP still unacknowledged) from the snapshot, as one that saw it.
  function buildFirstOut() {
    var m = sisMeta();
    var box = $("sis-fo");
    m.functions.forEach(function (f) {
      (f.channels || []).forEach(function (channel, i) {
        S.fo.push(foWindow(box, tagOf(channel), tagOf(f.sensors[i]), channel, { f: f, index: i, alarm: f.key + "_trip" }));
      });
    });
    var stopWord = m.mode_words.stop;
    S.fo.push(foWindow(box, "CPU " + stopWord, m.device, "sis_mode", { stop: true, alarm: "sis_stop", red: true }));
    m.functions.forEach(function (f) {
      if (!f.trip_on_restart) { return; }
      var states = points[f.first_out] ? points[f.first_out].states : [];
      S.fo.push(foWindow(box, f.id + " " + states[states.length - 1], tagOf(f.first_out), f.first_out,
                         { f: f, restart: states.length - 1, alarm: f.key + "_trip" }));
    });
  }

  function foWindow(box, title, sub, point, spec) {
    var w = el("div", "fo-win");
    w.setAttribute("data-point", point);
    w.appendChild(el("b", "", title));
    w.appendChild(el("small", "", sub));
    w.appendChild(el("span", "fo-first", "FIRST OUT"));
    box.appendChild(w);
    spec.el = w;
    // the window's own sequence, kept in the page: in alarm, unacknowledged,
    // the first initiator (and the trip alarm it was raised with)
    spec.seq = { active: false, unacked: false, first: false, raised: null, handled: null };
    return spec;
  }

  function renderFirstOut() {
    var fresh = sisFresh(), held = sisHeld(), stopped = sisStopped();
    var started = S.foStarted;
    // the windows' initiators now
    S.fo.forEach(function (w) {
      w.now = false;
      w.isFirst = false;
      if (w.stop) { w.now = stopped; }
      else if (w.restart !== undefined) { w.now = sv(w.f.first_out) === w.restart; w.isFirst = w.now; }
      else {
        w.now = !held && sv(w.f.channels[w.index]) === 1;
        w.isFirst = sv(w.f.first_out) === w.index + 1;
      }
    });
    // CPU STOP is the first initiator of its event unless an earlier trip's
    // first out is still unacknowledged
    var earlier = S.fo.some(function (w) { return !w.stop && w.seq.unacked && w.seq.first; });
    S.fo.forEach(function (w) {
      var seq = w.seq, a = alarm(w.alarm);
      if (!fresh) { return; }
      if (w.now && !seq.active) {
        // a new alarm: it flashes until acknowledged. On the page's first
        // read the trip alarm says whether it is acknowledged.
        seq.unacked = started ? true : !!(a && !a.acked);
        seq.first = w.stop ? !earlier : w.isFirst;
        seq.raised = a && !a.acked ? a.raised : null;
        if (a) { seq.handled = a.raised; }
      }
      // what this page did not see itself (it was opened, or refreshed, after
      // the vote had cleared): a latched function's first out (SIF-n.FO) and
      // a CPU STOP whose alarm still stands unacknowledged light from what
      // SIS-01 and the station hold, flashing as the first out until the trip
      // alarm (or sis_stop) is acknowledged, as on a page that saw them
      var derived = w.stop ? !!(a && !a.acked && !w.now)
        : w.restart === undefined && fnTripped(w.f) && w.isFirst && !!(a && !a.acked);
      if (derived && !seq.unacked && !w.now && a.raised !== seq.handled) {
        seq.unacked = true;
        seq.first = w.stop ? !earlier : true;
        seq.raised = a.raised;
        seq.handled = a.raised;
      }
      if (w.isFirst && seq.unacked) { seq.first = true; }
      // the trip alarm acknowledged (here or at the alarm summary) acknowledges
      // the windows lit with it; acknowledged after it returned to normal it
      // has left the alarm list, which acknowledges them too (ISA-18.1:
      // acknowledged and normal is dark)
      if (seq.unacked && a && a.acked && seq.raised !== null && a.raised === seq.raised) { seq.unacked = false; }
      if (seq.unacked && !a && seq.raised !== null) { seq.unacked = false; }
      // raised again before it was acknowledged: the window waits for the new one
      if (seq.unacked && a && !a.acked && seq.raised !== null && a.raised > seq.raised) { seq.raised = a.raised; }
      if (seq.unacked && seq.raised === null && a && !a.acked) { seq.raised = a.raised; }
      if (!seq.unacked) { seq.first = false; }
      seq.active = w.now;
    });
    S.foStarted = S.foStarted || fresh;
    S.fo.forEach(function (w) {
      var seq = w.seq;
      var lit = fresh && (w.now || seq.unacked);
      var cls = lit ? "lit" + (w.red ? " red" : "") + (seq.unacked ? (seq.first ? " fast" : " slow") : "") : "";
      if (!fresh || (held && !w.stop && w.restart === undefined)) { cls += " nc"; }
      // the first-out mark: while the trip it started is latched, or its
      // fast flash lasts
      var latched = w.f ? fnTripped(w.f) && w.isFirst : false;
      if (fresh && lit && (latched || (seq.unacked && seq.first))) { cls += " first"; }
      setCls(w.el, "fo-win", cls.trim());
    });
  }

  // ACK: the windows themselves, and the trip alarms behind the lit ones
  // (sif1_trip, sif2_trip, sis_stop) through /api/ack, as the alarm summary's
  // Ack does
  function foAck() {
    var ids = {}, any = false;
    S.fo.forEach(function (w) {
      var a = alarm(w.alarm);
      if (w.seq.unacked) { any = true; }
      w.seq.unacked = false;
      w.seq.first = false;
      // acknowledged here: not lit again from the alarm before the station
      // has the acknowledgement
      if (a) { w.seq.handled = a.raised; }
      if (a && !a.acked && w.el.className.indexOf("lit") >= 0) { ids[w.alarm] = true; }
    });
    Object.keys(ids).forEach(function (id) { ack(id); });
    renderFirstOut();
    if (!any && !Object.keys(ids).length) { toast("Nothing to acknowledge on the annunciator", true); }
  }

  // DB100: every setting with its approved value, red when it is not the
  // approved one, with its effect; then the channel forces
  function buildSettings() {
    var m = sisMeta();
    var body = $("sis-set").tBodies[0];
    var block = m.blocks.filter(function (b) { return b.download; })[0];
    // the block by its number and name, or by its number alone where the
    // title would not leave room for the aside
    S.setBlock = block ? [block.type + block.number + " " + block.name, block.type + block.number] : ["--"];
    setText("set-block", S.setBlock[0]);
    // the signed settings first, then the alarm-only limits outside the
    // signature (AAH-401.SP), set apart, as a printed settings sheet is
    var unsigned = false;
    m.settings.forEach(function (s) {
      var base = s.signed === false && !unsigned ? "sub" : "";
      if (s.signed === false) { unsigned = true; }
      var tr = el("tr", base);
      tr.setAttribute("data-point", s.name);
      var cells = { tag: el("td", "", tagOf(s.name)), v: el("td", "v", "--"), a: el("td", "a", "--"), e: el("td", "e", "") };
      tr.appendChild(cells.tag);
      tr.appendChild(cells.v);
      tr.appendChild(cells.a);
      tr.appendChild(cells.e);
      body.appendChild(tr);
      S.sets.push({ row: tr, name: s.name, cells: cells, base: base, signed: s.signed !== false });
    });
    m.functions.forEach(function (f) {
      (f.forces || []).forEach(function (force, i) {
        var tr = el("tr", i === 0 && f === m.functions[0] ? "sub" : "");
        tr.setAttribute("data-point", force);
        var cells = { tag: el("td", "", tagOf(force)), v: el("td", "v", "--"), a: el("td", "a", "--"), e: el("td", "e", "") };
        tr.appendChild(cells.tag);
        tr.appendChild(cells.v);
        tr.appendChild(cells.a);
        tr.appendChild(cells.e);
        body.appendChild(tr);
        S.forces.push({ row: tr, force: force, value: f.force_values ? f.force_values[i] : null, cells: cells });
      });
    });
  }

  function renderSettings() {
    var fresh = sisFresh();
    var changed = 0;
    S.sets.forEach(function (s) {
      var setting = fnSetting(s.name);
      var isChanged = !!(setting && setting.changed);
      setText(s.cells.v, fresh ? settingValue(s.name, sv(s.name)) : "COMM");
      setText(s.cells.a, setting ? settingValue(s.name, setting.approved) : "--");
      // a limit outside the signature says so: its change raises no
      // settings alarm and leaves the signature APPROVED
      var effect = isChanged ? setting.effect || "CHANGED" : "";
      setText(s.cells.e, s.signed ? effect : (effect ? effect + DOT : "") + "NOT SIGNED");
      if (isChanged) { changed += 1; }
      setCls(s.row, s.base, !fresh ? "nc" : isChanged ? "changed" : s.signed ? "" : "unsigned");
    });
    var forced = 0;
    S.forces.forEach(function (x) {
      var on = fresh && sv(x.force) === 1;
      if (on) { forced += 1; }
      // forced: the value it is forced to, FORCED beside it; else OFF
      setText(x.cells.v, !fresh ? "COMM" : on && x.value ? fmt(x.value, sv(x.value)) : fmt(x.force, sv(x.force)));
      setText(x.cells.a, fmt(x.force, 0));
      setText(x.cells.e, on ? fmt(x.force, 1) : "");
      setCls(x.row, x.row.className.indexOf("sub") >= 0 ? "sub" : "", !fresh ? "nc" : on ? "forced" : "");
    });
    var state = changed ? changed + " changed" : "as approved";
    fitHead("set-aside", !fresh ? ["COMM"] : forced ? [state + DOT + forced + " forced", changed ? state : forced + " forced"] : [state],
            $("set-block"), S.setBlock);
    setCls("set-aside", "aside", fresh && (changed || forced) ? "alarm" : "");
  }

  function renderDiagnostic() {
    var s = sisSnap(), box = $("sis-diag");
    var entries = s && s.diagnostic ? s.diagnostic : [];
    box.classList.toggle("nc", !sisFresh());
    if (sameData(box, entries)) { return; }
    box.textContent = "";
    if (!entries.length) { box.appendChild(el("div", "", "No entries read yet.")); }
    entries.forEach(function (e) {
      var row = el("div", "c" + e.hex.slice(2, 4));
      row.appendChild(el("span", "t", e.time ? hms(e.time) : "--:--:--"));
      row.appendChild(el("span", "i", e.hex));
      // the entry's text, then what its info words say, as the station
      // decodes them ("SIF-1 trip: first out RESTART")
      row.appendChild(el("span", "x", (e.text || "--") + (e.detail ? ": " + e.detail : "")));
      box.appendChild(row);
    });
  }

  // -- SIS-01 on the Site overview and the one-line ------------------------------

  // The fire function on the plan's zone line, from its relays to PLC-01 in
  // SIS-01's Q image: "FIRE - SIF-2 TRIPPED" while its trip relay is
  // energised (whether the fire still stands or not), "FIRE - SIF-2
  // BYPASSED" while its fire relay is with the function bypassed, "FIRE -
  // SIF-2 DEMAND" while it is within the trip delay; null otherwise
  function fireZone() {
    var m = sisMeta();
    if (!m || !sisFresh()) { return null; }
    var f = m.functions.filter(function (x) { return x.fire; })[0];
    if (!f) { return null; }
    var head = fmt(f.demand, 1) + " - " + f.id + " ";
    if (sv(f.tripped) === 1) { return { text: head + fmt(f.tripped, 1), tripped: true }; }
    if (sv(f.demand) !== 1) { return null; }
    return { text: head + (sv(f.bypass) === 1 ? fmt(f.bypass, 1) : "DEMAND"), tripped: false };
  }

  // UPS-101's battery, its charger and BI-101 on the plan and the one-line, as
  // PLC-01 reports them: drawn with or without SIS-01 (the battery model runs
  // whenever its points are configured). With SIS-01 the battery is also red at
  // or above the approved trip point of SIF-1.
  function renderBattery() {
    if (!points.ups_battery_temp) { return; }
    var m = sisMeta(), plc = plcFresh();
    var tb = pv("ups_battery_temp"), failed = pv("ups_battery_fault") === st("ups_battery_fault", "FAILED", 1);
    var f1 = m && m.functions[0] ? m.functions[0] : {};
    var trip = m && f1.trip_points ? num(m.approved[f1.trip_points[0]]) : undefined;
    var warning = limit("ups_battery_temp_warning");
    var battCls = !plc ? "bad" : failed || (typeof trip === "number" && tb >= trip) ? "alarm"
      : typeof warning === "number" && tb >= warning ? "warn" : "";
    setCls("m-batt", "m-batt-bank", battCls);
    setText("m-tb", plc ? (failed ? fmt("ups_battery_fault", 1) : fmt("ups_battery_temp", tb)) : "COMM");
    setCls("m-tb", "m-value s", !plc ? "bad" : battCls);
    // a failed battery's temperature still matters (a hot one is not to be
    // touched) and its probe is still read: FAILED over the reading
    setText("m-tb2", plc && failed ? fmt("ups_battery_temp", tb) : "");
    setCls("m-tb2", "m-value s", !plc ? "bad" : battCls);
    var open = pv("battery_isolator") === st("battery_isolator", "OPEN", 0);
    $("m-bi101").setAttribute("transform", plc && open ? "rotate(-35 296 332)" : "");
    setCls("m-bi101", "m-contact", !plc ? "bad" : open ? "alarm" : "ok");
    var chgOn = pv("ups_charger") === st("ups_charger", "ON", 1), mainsOk = pv("mains_ok") === 1;
    var boost = pv("ups_charge_mode") === st("ups_charge_mode", "BOOST", 1);
    setCls("m-chgr", "m-chgr", !plc ? "bad" : !chgOn && mainsOk ? "warn" : chgOn ? "ok" : "");
    setCls("m-dcbus", "m-dc", plc && chgOn ? "live" : "");
    setCls("m-cells", "m-cells", !plc ? "bad" : failed ? "alarm" : open ? "warn" : "");
    // the charger's stage (UPS-101.CHST, PLC-01 IR 19) over the battery's
    // current (UPS-101.IB, IR 18), as UPS-101's card reports them: "BULK"
    // over "BOOST 2.17 A" while the battery is still filling, so BOOST below
    // its gassing charge reads as charging, not as heating; "BOOST" over
    // "0.17 A" once full; "DISCHARGING" over "-8.02 A" on battery; the
    // charger itself while the stage is OFF
    var stage = points.ups_charge_stage ? pv("ups_charge_stage") : undefined;
    var off = typeof stage !== "number" || stage === st("ups_charge_stage", "OFF", 0);
    var limited = stage === st("ups_charge_stage", "CURRENT LIMIT", 6);
    var filling = limited || stage === st("ups_charge_stage", "BULK", 1) || stage === st("ups_charge_stage", "ABSORPTION", 2);
    var chg = $("m-chg-t");
    chg.setAttribute("data-point", failed ? "ups_battery_fault" : !off ? "ups_charge_stage"
      : !chgOn ? "ups_charger" : "ups_charge_mode");
    setText(chg, !plc ? "COMM" : failed ? fmt("ups_battery_fault", 1) : !off ? fmt("ups_charge_stage", stage)
      : !chgOn ? tagOf("ups_charger").split(".").pop() + " " + fmt("ups_charger", 0) : fmt("ups_charge_mode", pv("ups_charge_mode")));
    setCls(chg, "m-label", !plc ? "bad" : failed || limited ? "alarm" : (!chgOn && mainsOk) || boost ? "warn" : "");
    var cur = $("m-chg-i");
    cur.setAttribute("data-point", "ups_battery_current");
    setText(cur, !plc || failed || !points.ups_battery_current ? "" : (filling ? fmt("ups_charge_mode", pv("ups_charge_mode")) + " " : "") +
      fmt("ups_battery_current", pv("ups_battery_current")));
    setCls(cur, "m-label", !plc ? "bad" : boost ? "warn" : "");
    // the battery's state of health (UPS-101.SOH, IR 24) beside its tag
    setText("m-soh", plc && points.ups_battery_health ? suffixOf("ups_battery_health") + " " +
      fmt("ups_battery_health", pv("ups_battery_health")) : "");
    setCls("m-soh", "m-label", !plc ? "bad" : "");
  }

  // SIS-01's parts of the plan and the one-line, from what the station reads
  // over S7 and from the cabinet
  function renderSisSite() {
    var m = sisMeta();
    if (!m) { return; }
    var fresh = sisFresh(), held = sisHeld();
    var f1 = m.functions[0] || {}, f2 = m.functions[1] || {};
    // SIS-01's transmitters on the battery and the detectors on the ceiling
    // are physical: drawn from the I area, so a force does not change them
    ["m-tt301a", "m-tt301b", "m-tt301c"].forEach(function (id, i) {
      var sensor = f1.sensors ? f1.sensors[i] : null;
      setCls(id, "m-ft", sensor ? fieldCls(sensor, f1.trip_points[i], warnLevel(f1, sensor)) : "bad");
    });
    var s2 = f2.sensors || [], t2 = f2.trip_points || [];
    fval("m-tt401", s2[0], t2[0], warnLevel(f2, s2[0]));
    fval("m-at401", s2[1], t2[1], warnLevel(f2, s2[1]));
    setCls("m-tt401-b", "m-bubble", s2[0] ? fieldCls(s2[0], t2[0], warnLevel(f2, s2[0])) : "bad");
    setCls("m-at401-b", "m-bubble", s2[1] ? fieldCls(s2[1], t2[1], warnLevel(f2, s2[1])) : "bad");
    // SUP-401, its pressure switch, the nozzle; while the release solenoid
    // is energised the gas is going in, whatever SUP-401's word says
    var low = inputOf("suppression_pressure") === st("suppression_pressure", "LOW", 1);
    var sup = sv("suppression"), pre = sup === st("suppression", "PRE-DISCHARGE", 1);
    var effects = f2.effects || [];
    var releasing = effects[2] ? sv(effects[2].point) === 1 : false;
    var sounding = effects[1] ? sv(effects[1].point) === 1 : false;
    setCls("m-cyl", "m-cyl", !fresh ? "bad" : low ? "alarm" : "");
    setCls("m-pipe", "m-pipe", fresh && low ? "empty" : "");
    setCls("m-spray", "m-spray", fresh && releasing ? "on" : "");
    setCls("m-nozzle", "m-nozzle", fresh && releasing ? "on" : "");
    setText("m-sup-t", !fresh ? "COMM" : releasing ? "DISCHARGING" : fmt("suppression", sup) +
      (pre ? " " + fmt("suppression_countdown", sv("suppression_countdown")) : ""));
    setCls("m-sup-t", "m-label", !fresh ? "bad" : releasing ? "alarm" : held ? "bad" : pre ? "warn" : low ? "alarm" : "");
    setCls("m-beacon", "m-beacon", !fresh ? "bad" : !sounding && !releasing ? "" : low || releasing ? "red" : pre ? "amber" : "steady");
    // the cabinet: RUN, STOP and SF as the CPU's LEDs show them, the key's position
    var s = sisSnap() || {};
    [["m-sis-run", "run"], ["m-sis-stop", "stop"], ["m-sis-sf", "fault"]].forEach(function (pair) {
      var led = ledOf(pair[1]);
      var state = led && s.leds ? s.leds[led.name] : null;
      var on = state && state[0], blink = state ? state[1] : 0;
      setCls(pair[0], "m-sis-led", !fresh ? "nc" : on ? led.colour + (blink === 1 ? " blink2" : blink === 2 ? " blink05" : "") : "");
    });
    // the door's lamps in miniature, as the cabinet front draws them: each
    // from the output that lights it, so all are dark in STOP
    [f1, f2].forEach(function (f, i) {
      var tripped = f.tripped ? sv(f.tripped) === 1 : false;
      [["t", "red", tripped], ["r", "blue", tripped], ["b", "amber", f.bypass_lamp ? sv(f.bypass_lamp) === 1 : false],
       ["n", "white", f.normal_lamp ? sv(f.normal_lamp) === 1 : false]].forEach(function (lamp) {
        setCls("m-sis-l" + (i + 1) + lamp[0], "m-sis-lamp", !fresh ? "nc" : lamp[2] ? lamp[1] : "");
      });
    });
    var cab = s.cabinet || {};
    var angle = 0;
    S.keyPos.forEach(function (k) { if (k.word === cab.key) { angle = k.angle; } });
    $("m-sis-key").setAttribute("transform", "rotate(" + angle + " 362 207)");
    setCls("m-sis-key", "m-sis-bow", cab.fresh ? "" : "nc");
    setText("m-sis-t", fresh ? (s.mode || "--") : "COMM");
    setCls("m-sis-t", "m-label", !fresh ? "bad" : s.held ? "alarm" : "");
    setText("m-sis-k", cab.fresh ? "KEY " + cab.key : "KEY --");
    setCls("m-sis-k", "m-label", !cab.fresh ? "bad" : cab.key === m.key_positions[m.key_program] ? "warn" : "");
    // the one-line: CB-101's coil, the charger's contact and BI-101's coil, from Q
    var cbTrip = effects[0] ? sv(effects[0].point) === 1 : false;
    setCls("m-xy401a", "m-coil", !fresh ? "bad" : cbTrip ? "alarm" : "");
    var e1 = f1.effects || [];
    var permit = e1[0] ? sv(e1[0].point) === 1 : true, hold = e1[1] ? sv(e1[1].point) === 1 : true;
    $("m-xy301a").setAttribute("transform", fresh && !permit ? "rotate(-35 248 332)" : "");
    setCls("m-xy301a", "m-contact", !fresh ? "bad" : permit ? "ok" : "alarm");
    setCls("m-xy301b", "m-coil", !fresh ? "bad" : hold ? "on" : "");
  }

  // -- the displays ----------------------------------------------------------------

  var SEVERITIES = ["critical", "high", "medium", "low"];

  function showDisplay(which) {
    var sis = which === "sis" && !!sisMeta();
    document.body.classList.toggle("disp-sis", sis);
    $("disp-site").classList.toggle("active", !sis);
    $("disp-sis").classList.toggle("active", sis);
    if (window.history && window.history.replaceState) {
      window.history.replaceState(null, "", sis ? "#sis" : "#site");
    }
    setTimeout(relayout, 0);
  }

  // the safety controller's button takes the colour of the worst
  // unacknowledged alarm of what its display shows: SIS-01's own, and the
  // BPCS's alarms of the battery SIF-1 protects (meta sis.display_alarms);
  // never the enclosure's or the ATM's, which SIS-01 does not hear
  function renderDisplayButton() {
    var m = sisMeta();
    if (!m) { return; }
    var shown = m.display_alarms || m.alarms, worst = null;
    snap.alarms.forEach(function (a) {
      if (!a.acked && shown.indexOf(a.id) >= 0 &&
          (worst === null || SEVERITIES.indexOf(a.severity) < SEVERITIES.indexOf(worst))) { worst = a.severity; }
    });
    setCls("disp-sis", "disp" + (document.body.classList.contains("disp-sis") ? " active" : ""), worst ? "sev-" + worst : "");
    $("disp-sis").title = worst ? "Unacknowledged alarms on the " + m.device + " display (" + worst + ")" : m.device;
  }

  function buildSis() {
    if (S.built || !sisMeta()) { return; }
    S.built = true;
    addSisLink();
    buildCabinet();
    buildPlant();
    buildCauseEffect();
    buildFirstOut();
    buildSettings();
    buildTrend(TRENDS.sis, sisMeta().trend, $("strend-legend"), sisMeta().trend_axes);
    // the plan's transmitters and detectors are drawn from the I area too
    var f1 = sisMeta().functions[0] || {}, f2 = sisMeta().functions[1] || {};
    ["m-tt301a", "m-tt301b", "m-tt301c"].forEach(function (id, i) {
      if (f1.sensors && f1.sensors[i]) { $(id).setAttribute("data-where", whereRaw(f1.sensors[i])); }
    });
    [["m-tt401-b", "m-tt401"], ["m-at401-b", "m-at401"]].forEach(function (pair, i) {
      if (f2.sensors && f2.sensors[i]) {
        $(pair[0]).setAttribute("data-where", whereRaw(f2.sensors[i]));
        $(pair[1]).setAttribute("data-where", whereRaw(f2.sensors[i]));
      }
    });
  }

  function renderSis() {
    var m = sisMeta();
    if (!m || !S.built) { return; }
    var s = sisSnap() || {};
    renderSisSite();
    renderDisplayButton();
    renderCabinet(s, m);
    renderPlant(m);
    renderBars(m);
    renderCauseEffect();
    renderFirstOut();
    renderSettings();
    renderDiagnostic();
  }

  // -- clock, footer, feed ---------------------------------------------------

  // The lab's time compression, from config (meta.lab_compression), each
  // factor where its effect is seen: "LAB TIME enclosure x20, battery heating
  // x20, battery ageing x10000; plant room held at 18.0 degC (not modelled)"
  // with scope "room", without the plant room with "all", the factors alone
  // with "short" ("LAB TIME x20, x20, x10000"), and the heat capacities alone
  // (what a trend's pens show) otherwise: "LAB TIME enclosure x20, battery
  // heating x20", their factors alone with "heat short" ("LAB TIME x20,
  // x20"), and with "heat once" and "heat least" each factor once, so that
  // masses that share one say it once ("LAB TIME x20", "LAB x20"). "" without
  // any.
  function labText(scope) {
    var entries = (meta && meta.lab_compression) || [];
    if (scope !== "room" && scope !== "all" && scope !== "short") {
      entries = entries.filter(function (e) { return e.kind !== "rate"; });
    }
    if (!entries.length) { return ""; }
    if (scope === "short" || scope === "heat short") {
      return "LAB TIME " + entries.map(function (e) { return "x" + e.factor; }).join(", ");
    }
    if (scope === "heat once" || scope === "heat least") {
      var factors = [];
      entries.forEach(function (e) { if (factors.indexOf("x" + e.factor) < 0) { factors.push("x" + e.factor); } });
      return (scope === "heat once" ? "LAB TIME " : "LAB ") + factors.join(", ");
    }
    var text = "LAB TIME " + entries.map(function (e) { return e.label + " x" + e.factor; }).join(", ");
    if (scope === "room" && typeof meta.plant_room_temp === "number") {
      text += "; plant room held at " + meta.plant_room_temp.toFixed(1) + " " + unit("degC") + " (not modelled)";
    }
    return text;
  }

  function tick() {
    renderFeedPill();
    if (!snap) { return; }
    // the station's clock: its last snapshot's time, advanced by the time since
    var now = snap.ts + (Date.now() - lastData) / 1000;
    setText("h-clock", hms(now));
    setText("h-date", ymd(now));
    if (snap) {
      setText("f-left", (snap.hmi.product || "") + " " + (snap.hmi.version || "") + DOT + "station up " + duration(now - snap.hmi.started) +
        DOT + devId("plc") + " last scan " + (snap.plc.ts ? hms(snap.plc.ts) : "never"));
      setText("f-right", "snapshot " + snap.seq + DOT + "updated " + duration((Date.now() - lastData) / 1000) + " ago");
      // the lab's time compression, stated where every display shows it
      var lab = [labText("room"), labText("all"), labText("short")].filter(function (text) { return text; });
      fitLine("f-lab", lab.length ? lab : [""]);
    }
  }

  function render(data) {
    snap = data;
    lastData = Date.now();
    redraw();
    renderCommands();
    if (sampleTrend()) { drawTrends(); }
    renderFeedPill();
  }

  // Every view from the latest snapshot; again when the window or the display
  // changes, so that each title line is fitted to the room it has then
  function redraw() {
    renderHeader();
    renderBanner();
    renderMimic();
    renderControls();
    renderCamera();
    renderDispenser();
    renderDiagnostics();
    renderAlarms();
    renderJournal();
    renderBattery();
    renderSis();
    renderTrendLegend();
    fitHints();
  }

  function relayout() {
    if (snap) { redraw(); }
    drawTrends();
  }

  function connect() {
    var es = new EventSource("/api/stream");
    es.addEventListener("open", function () {
      // After a reconnect, take the samples the server kept while we were away.
      if (lastData) { loadHistory(); }
      feedOpen = true;
    });
    es.addEventListener("snapshot", function (ev) {
      feedOpen = true;
      try { render(JSON.parse(ev.data)); } catch (e) { if (window.console) { console.error(e); } }
    });
    es.addEventListener("error", function () {
      feedOpen = false;
      renderFeedPill();
      // The browser retries a dropped stream by itself, but gives up for good
      // after an error response (for example 503 when the station is full).
      if (es.readyState === EventSource.CLOSED) {
        es.close();
        setTimeout(connect, 5000);
      }
    });
  }

  function getJSON(path) {
    return fetch(path, { cache: "no-store" }).then(function (r) {
      if (!r.ok) { throw new Error(path + ": HTTP " + r.status); }
      return r.json();
    });
  }

  function loadHistory() {
    return getJSON("/api/history").then(function (h) {
      if (h && h.rows) {
        trend.fields = h.fields;
        // Keep the page's own older samples: the server's history starts
        // again when the station restarts.
        var first = h.rows.length ? h.rows[0][0] : Infinity;
        var older = trend.rows.filter(function (r) { return r[0] < first && r.length === h.fields.length + 1; });
        trend.rows = older.concat(h.rows);
        drawTrends();
      }
    }).catch(function () { /* the trend fills from the live feed instead */ });
  }

  function loadConfig(attempt) {
    getJSON("/api/meta").then(function (m) {
      configFailed = false;
      meta = m;
      m.points.forEach(function (p) { points[p.name] = p; });
      resolveStates();
      applyTags();
      trend.step = m.history_step || 5;
      trend.minutes = m.history_minutes || 120;
      trend.fields = m.history_fields || [];
      document.body.classList.toggle("no-sis", !m.sis);
      if (!built) {
        built = true;
        buildControls();
        buildTrend(TRENDS.site, meta.trend, $("trend-legend"), meta.trend_axes);
        buildCamera();
        buildSis();
        // a trend is redrawn whenever its box changes size: a window resize,
        // or its legend wrapping onto another line as its values fill in
        window.addEventListener("resize", relayout);
        if (window.ResizeObserver) {
          var sized = new ResizeObserver(drawTrends);
          Array.prototype.forEach.call(document.querySelectorAll(".trend-wrap"), function (w) { sized.observe(w); });
        }
        if (m.sis && window.location.hash === "#sis") { showDisplay("sis"); }
      }
      drawTrends();
      return loadHistory();
    }).then(function () {
      if (meta) { connect(); }
    }).catch(function (e) {
      if (window.console && meta) { console.error(e); }
      configFailed = true;
      renderFeedPill();
      setTimeout(function () { loadConfig(attempt + 1); }, Math.min(30000, 2000 * (attempt + 1)));
    });
  }

  function start() {
    buildHeader();
    $("b-ack").addEventListener("click", function () { ack(null); });
    // the power controls' buttons carry their point too
    ["mimic", "power", "power-controls", "sis-display"].forEach(function (id) {
      $(id).addEventListener("mouseover", showWhere);
      $(id).addEventListener("click", showWhere);
    });
    $("disp-site").addEventListener("click", function () { showDisplay("site"); });
    $("disp-sis").addEventListener("click", function () { showDisplay("sis"); });
    // SIS-01's cabinet on the plan opens its display
    $("m-sis").addEventListener("click", function () { showDisplay("sis"); });
    $("m-sis").addEventListener("keydown", function (ev) { if (ev.key === "Enter") { showDisplay("sis"); } });
    $("fo-ack").addEventListener("click", foAck);
    // TEST lights every window while it is held: in the page only
    var test = $("fo-test"), grid = $("sis-fo");
    ["mousedown", "touchstart"].forEach(function (name) {
      test.addEventListener(name, function () { grid.classList.add("test"); });
    });
    ["mouseup", "mouseleave", "touchend", "blur"].forEach(function (name) {
      test.addEventListener(name, function () { grid.classList.remove("test"); });
    });
    $("d-cancel").addEventListener("click", closeDialog);
    $("d-ok").addEventListener("click", execute);
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") { closeDialog(); }
      // a held key repeats; only a fresh press may confirm a command
      if (ev.repeat && $("modal").classList.contains("open")) { ev.preventDefault(); }
    });
    setInterval(tick, 1000);
    tick();
    loadConfig(0);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
}());
