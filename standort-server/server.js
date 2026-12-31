"use strict";
/* Standort-Abfrage: Das Handy schickt eine Liste von WLAN-Routern, dieser Server fragt die Google Geolocation API.
 * Der API-Schlüssel steht nur in der Umgebung des Servers (Railway: Variables) und verlässt ihn nur Richtung Google.
 *
 *   GOOGLE_API_KEY  Schlüssel, in der Google Cloud Console auf die Geolocation API beschränkt
 *   PASSWORT        Zugang zur Seite, mindestens 12 Zeichen
 *   GRENZE_TAG      höchstens so viele Abfragen am Tag (ab Werk 50)
 *   GRENZE_MONAT    … und im Monat (ab Werk 1000; Google: 10.000 gratis, das Modul zählt extra)
 *
 * Gespeichert oder protokolliert wird kein Standort und kein Router. */
const http = require("node:http"), fs = require("node:fs"), path = require("node:path"), crypto = require("node:crypto");

const env = process.env;
const num = (v, d) => (/^\d{1,6}$/.test(v || "") ? Number(v) : d);
const KEY = (env.GOOGLE_API_KEY || "").trim();
const PW = (env.PASSWORT || "").trim();
const LIMIT = {day: num(env.GRENZE_TAG, 50), month: num(env.GRENZE_MONAT, 1000)};
const GOOGLE = env.GOOGLE_URL || "https://www.googleapis.com/geolocation/v1/geolocate"; // andere Adresse nur für den Test
const PW_MIN = 12, AP_MAX = 20, COOKIE_DAYS = 180;

const missing = [];
if (!KEY) missing.push("GOOGLE_API_KEY fehlt");
if (!PW) missing.push("PASSWORT fehlt");
else if (PW.length < PW_MIN) missing.push("PASSWORT ist zu kurz (mindestens " + PW_MIN + " Zeichen)");

/* ---- Anmeldung ---- */
const secret = crypto.scryptSync(PW || crypto.randomBytes(32), "standort-server", 32);
const mac = t => crypto.createHmac("sha256", secret).update(t).digest("hex");
const same = (a, b) => crypto.timingSafeEqual(crypto.createHash("sha256").update(a).digest(), crypto.createHash("sha256").update(b).digest());
function loggedIn(req) {
  const m = /(?:^|;\s*)sitzung=(\d{10})\.([0-9a-f]{64})(?:;|$)/.exec(req.headers.cookie || "");
  return !missing.length && !!m && Number(m[1]) > Date.now() / 1000 && same(m[2], mac(m[1]));
}
/* Falsche Passwörter: je Adresse 5, insgesamt 60 in 15 Minuten */
const WINDOW = 15 * 60e3, fails = new Map();
let failsAll = [];
const recent = l => l.filter(t => Date.now() - t < WINDOW);
const who = req => String(req.headers["x-real-ip"] || req.socket.remoteAddress || "?").slice(0, 64);
function blocked(ip) { failsAll = recent(failsAll); return failsAll.length >= 60 || recent(fails.get(ip) || []).length >= 5; }
function failed(ip) {
  failsAll.push(Date.now());
  for (const [k, v] of fails) if (!recent(v).length) fails.delete(k);
  fails.set(ip, recent(fails.get(ip) || []).concat(Date.now()));
}

/* ---- Zähler (wie Google nach US-Westküstenzeit; beginnt bei jedem Serverstart neu) ---- */
const since = Date.now(), used = {d: "", m: "", day: 0, month: 0};
const pt = new Intl.DateTimeFormat("en-CA", {timeZone: "America/Los_Angeles", year: "numeric", month: "2-digit", day: "2-digit"});
function usage() {
  const d = pt.format(new Date()), m = d.slice(0, 7);
  if (used.d !== d) { used.d = d; used.day = 0; }
  if (used.m !== m) { used.m = m; used.month = 0; }
  return {day: used.day, month: used.month, dayMax: LIMIT.day, monthMax: LIMIT.month, since};
}

/* ---- Router prüfen: Google braucht mindestens zwei feste mit weltweit eindeutiger Adresse ---- */
function clean(list) {
  const best = new Map();
  let bad = 0;
  for (const a of Array.isArray(list) ? list.slice(0, 2000) : []) {
    const id = String((a && a.mac) || "").toLowerCase();
    if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(id)) { bad++; continue; }
    // ff:… = Rundruf, 00:00:5e = reserviert, Bit 1/2 im ersten Byte = Gruppen- oder selbst vergebene Adresse
    if ((parseInt(id.slice(0, 2), 16) & 3) || id.startsWith("00:00:5e") || id === "00:00:00:00:00:00") { bad++; continue; }
    const r = Number.isInteger(a.rssi) && a.rssi <= -1 && a.rssi >= -128 ? a.rssi : null;
    if (!best.has(id) || (r !== null && (best.get(id) === null || r > best.get(id)))) best.set(id, r);
  }
  const aps = [...best].sort((x, y) => (y[1] ?? -200) - (x[1] ?? -200)).slice(0, AP_MAX);
  return {bad, aps: aps.map(([macAddress, s]) => (s === null ? {macAddress} : {macAddress, signalStrength: s}))};
}

const REASON = {
  API_KEY_INVALID: "Der API-Schlüssel ist ungültig. Prüfe GOOGLE_API_KEY in Railway.",
  keyInvalid: "Der API-Schlüssel ist ungültig. Prüfe GOOGLE_API_KEY in Railway.",
  API_KEY_SERVICE_BLOCKED: "Der Schlüssel darf die Geolocation API nicht nutzen. Prüfe die API-Einschränkung.",
  API_KEY_HTTP_REFERRER_BLOCKED: "Der Schlüssel ist auf Websites eingeschränkt. Nimm nur die API-Einschränkung.",
  API_KEY_IP_ADDRESS_BLOCKED: "Der Schlüssel ist auf IP-Adressen eingeschränkt. Nimm nur die API-Einschränkung.",
  SERVICE_DISABLED: "Die Geolocation API ist in deinem Google-Projekt nicht aktiviert.",
  accessNotConfigured: "Die Geolocation API ist in deinem Google-Projekt nicht aktiviert.",
  BILLING_DISABLED: "In deinem Google-Projekt ist kein Abrechnungskonto aktiv.",
  RATE_LIMIT_EXCEEDED: "Google hat das Limit erreicht. Versuch es später noch einmal.",
  dailyLimitExceeded: "Google hat das Tageslimit erreicht.",
  userRateLimitExceeded: "Zu viele Abfragen auf einmal. Warte kurz.",
};
function why(status, e) {
  const all = [].concat((e.details || []).map(d => d && d.reason), (e.errors || []).map(d => d && d.reason)).filter(Boolean);
  for (const r of all) if (REASON[r]) return REASON[r];
  if (status === 404) return "Google kennt die Router an diesem Ort nicht.";
  if (status === 429) return REASON.RATE_LIMIT_EXCEEDED;
  if (status === 401 || status === 403) return "Google verweigert den Zugriff. Prüfe den Schlüssel und das Google-Projekt.";
  if (status === 400) return "Google hat die Anfrage abgelehnt.";
  return status >= 500 ? "Google ist gerade gestört." : "Unerwartete Antwort von Google.";
}
async function ask(list) {
  const {aps, bad} = clean(list);
  if (aps.length < 2) return [400, {ok: false, err: "Google braucht mindestens 2 brauchbare Router, gefunden: " + aps.length + ".", bad}];
  const u = usage();
  if (u.day >= LIMIT.day) return [429, {ok: false, err: "Tagesgrenze erreicht (" + LIMIT.day + "). Sie steht in Railway unter GRENZE_TAG."}];
  if (u.month >= LIMIT.month) return [429, {ok: false, err: "Monatsgrenze erreicht (" + LIMIT.month + "). Sie steht in Railway unter GRENZE_MONAT."}];
  used.day++; used.month++; // vor der Abfrage: gleichzeitige Anfragen kommen nicht über die Grenze
  /* considerIp immer false: sonst käme der Standort dieses Servers heraus, nicht der des Handys */
  const request = {considerIp: false, wifiAccessPoints: aps};
  let status = 0, body;
  try {
    const r = await fetch(GOOGLE + "?key=" + encodeURIComponent(KEY), {
      method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(request), signal: AbortSignal.timeout(12000), redirect: "error"});
    status = r.status;
    body = JSON.parse((await r.text()).slice(0, 20000));
  } catch (e) {
    console.error("Google nicht erreichbar oder unlesbar:", status, e.name);
    return [502, {ok: false, err: "Google hat nicht richtig geantwortet. Versuch es noch einmal.", request, bad}];
  }
  if (status === 200 && body.location && Number.isFinite(body.location.lat) && Number.isFinite(body.location.lng))
    return [200, {ok: true, lat: body.location.lat, lng: body.location.lng, acc: Math.round(body.accuracy) || null, request, response: body, bad}];
  const e = (body && body.error) || {}, response = {error: {code: e.code || status, message: String(e.message || "").split(KEY).join("…").slice(0, 300), status: e.status}};
  console.error("Google-Fehler:", status, e.status || "");
  return [status === 404 ? 404 : 502, {ok: false, err: why(status, e), request, response, bad}];
}

/* ---- Webserver ---- */
const PAGE = fs.readFileSync(path.join(__dirname, "seite.html"), "utf8");
const hash = t => "'sha256-" + crypto.createHash("sha256").update(t).digest("base64") + "'";
const inner = tag => PAGE.split("<" + tag + ">")[1].split("</" + tag + ">")[0];
const HEAD = {
  "Content-Security-Policy": "default-src 'none'; script-src " + hash(inner("script")) + "; style-src " + hash(inner("style")) +
    "; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store", "X-Robots-Tag": "noindex",
  "Permissions-Policy": "geolocation=(self), clipboard-read=(self)", "Strict-Transport-Security": "max-age=31536000",
};
function json(res, code, o, extra) { res.writeHead(code, {...HEAD, "Content-Type": "application/json; charset=utf-8", ...extra}); res.end(JSON.stringify(o)); }
function read(req) {
  return new Promise((ok, no) => {
    let n = 0; const c = [];
    req.on("data", d => { n += d.length; if (n > 200000) { no(new Error("zu groß")); req.destroy(); } else c.push(d); });
    req.on("end", () => { try { ok(JSON.parse(Buffer.concat(c).toString("utf8"))); } catch (e) { no(e); } });
    req.on("error", no);
  });
}
async function handle(req, res) {
  const p = new URL(req.url, "http://x").pathname;
  if (req.method === "GET" && p === "/") { res.writeHead(200, {...HEAD, "Content-Type": "text/html; charset=utf-8"}); return res.end(PAGE); }
  if (req.method === "GET" && p === "/api/status") { const l = loggedIn(req); return json(res, 200, {setup: missing, login: l, usage: l ? usage() : null}); }
  if (req.method !== "POST" || !["/api/login", "/api/logout", "/api/ort"].includes(p)) return json(res, 404, {ok: false, err: "Gibt es hier nicht."});
  /* application/json kann keine fremde Website ohne Rückfrage schicken; dazu SameSite=Strict am Cookie */
  if (!/^application\/json\b/.test(req.headers["content-type"] || "")) return json(res, 415, {ok: false, err: "Nur JSON."});
  if (missing.length) return json(res, 503, {ok: false, err: "Server noch nicht eingerichtet."});
  const secure = req.headers["x-forwarded-proto"] === "http" || env.OHNE_HTTPS === "1" ? "" : "; Secure"; // OHNE_HTTPS nur für den Test
  if (p === "/api/logout") return json(res, 200, {ok: true}, {"Set-Cookie": "sitzung=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" + secure});
  if (p === "/api/ort" && !loggedIn(req)) return json(res, 401, {ok: false, err: "Bitte neu anmelden."});
  let b;
  try { b = await read(req); } catch (e) { return json(res, 400, {ok: false, err: "Anfrage nicht lesbar."}); }
  if (p === "/api/login") {
    const ip = who(req);
    if (blocked(ip)) return json(res, 429, {ok: false, err: "Zu viele falsche Versuche. Warte 15 Minuten."});
    if (!b || typeof b.pw !== "string" || !same(b.pw.trim(), PW)) { failed(ip); return json(res, 403, {ok: false, err: "Das Passwort stimmt nicht."}); }
    const t = String(Math.floor(Date.now() / 1000) + COOKIE_DAYS * 86400);
    return json(res, 200, {ok: true, usage: usage()}, {"Set-Cookie": "sitzung=" + t + "." + mac(t) + "; Path=/; Max-Age=" + COOKIE_DAYS * 86400 + "; HttpOnly; SameSite=Strict" + secure});
  }
  const [code, out] = await ask(b && b.aps);
  json(res, code, {...out, usage: usage()});
}
const srv = http.createServer((req, res) => handle(req, res).catch(e => {
  console.error("Fehler:", e.message);
  if (!res.headersSent) json(res, 500, {ok: false, err: "Fehler im Server."}); else res.end();
}));
srv.requestTimeout = 20000;
srv.listen(num(env.PORT, 3000), "0.0.0.0", () => console.log("Standort-Server läuft auf Port " + srv.address().port + (missing.length ? " – EINRICHTUNG FEHLT: " + missing.join(", ") : " – fertig eingerichtet")));
process.on("SIGTERM", () => srv.close(() => process.exit(0)));
