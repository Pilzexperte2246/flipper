"use strict";
/* Standort-Abfrage: Das Handy schickt eine Liste von WLAN-Routern, dieser Server fragt die Google Geolocation API.
 * Der API-Schlüssel steht nur in der Umgebung des Servers (Railway: Variables) und verlässt ihn nur Richtung Google.
 *
 *   GOOGLE_API_KEY  nur für die Suche nach Router-Adressen: Schlüssel, in der Google Cloud Console auf die Geolocation API beschränkt
 *   PASSWORT        Zugang zur Seite, mindestens 12 Zeichen
 *   GRENZE_TAG      höchstens so viele Abfragen am Tag (ab Werk 50)
 *   GRENZE_MONAT    … und im Monat (ab Werk 1000; Google: 10.000 gratis, das Modul zählt extra)
 *   WIGLE_TOKEN     nur für die Suche nach WLAN-Namen: „API-Name:API-Token“ aus dem eigenen WiGLE-Konto
 *   GRENZE_WIGLE    höchstens so viele WiGLE-Abfragen am Tag (ab Werk 20; WiGLE selbst erlaubt neuen Konten oft weniger)
 *
 * Protokolliert wird kein Standort, kein Router und kein WLAN-Name. Nur die Antworten von WiGLE bleiben bis zum nächsten
 * Neustart im Arbeitsspeicher, weil neue Konten dort nur etwa 5 Abfragen am Tag haben. */
const http = require("node:http"), fs = require("node:fs"), path = require("node:path"), crypto = require("node:crypto");

const env = process.env;
const num = (v, d) => (/^\d{1,6}$/.test(v || "") ? Number(v) : d);
const KEY = (env.GOOGLE_API_KEY || "").trim();
const PW = (env.PASSWORT || "").trim();
const LIMIT = {day: num(env.GRENZE_TAG, 50), month: num(env.GRENZE_MONAT, 1000), wigle: num(env.GRENZE_WIGLE, 20)};
/* Das Token darf in jeder Form drinstehen, die WiGLE anzeigt: „Encoded for use“, die Header- oder curl-Zeile, API-Name:API-Token */
const TOKEN = (raw => {
  const t = raw.trim().replace(/^["'„“]+|["'“”]+$/g, "").trim();
  if (!t) return {use: "", bad: ""};
  const plain = /(AID[0-9A-Za-z]+)\s*[:\s]\s*([0-9A-Za-z]{8,})/.exec(t);
  if (plain) return {use: Buffer.from(plain[1] + ":" + plain[2]).toString("base64"), bad: ""};
  const code = ((/Basic\s+([0-9A-Za-z+/=_-]+)/i.exec(t) || [])[1] || t).replace(/\s+/g, ""), open = Buffer.from(code, "base64").toString("latin1");
  if (/^[\x21-\x7e]+:[\x21-\x7e]+$/.test(open)) return {use: Buffer.from(open, "latin1").toString("base64"), bad: open.startsWith("AID") ? "" : "Darin steckt kein API-Name (der beginnt mit AID)."};
  return {use: code, bad: /^AID[0-9A-Za-z]+$/.test(t) ? "Das ist nur der API-Name. Nimm den Wert neben „Encoded for use“." : /^[0-9a-f]{20,}$/i.test(t) ? "Das ist nur das API-Token. Nimm den Wert neben „Encoded for use“." : "Das ist nicht der ganze Wert neben „Encoded for use“."};
})(env.WIGLE_TOKEN || "");
const WIGLE = TOKEN.use;
let wigleBad = TOKEN.bad;
const WIGLE_URL = env.WIGLE_URL || "https://api.wigle.net/api/v2/network/search"; // andere Adresse nur für den Test
const GOOGLE = env.GOOGLE_URL || "https://www.googleapis.com/geolocation/v1/geolocate"; // andere Adresse nur für den Test
const PW_MIN = 12, AP_MAX = 20, COOKIE_DAYS = 180;

const missing = [];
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
const since = Date.now(), used = {d: "", m: "", day: 0, month: 0, wigle: 0};
const pt = new Intl.DateTimeFormat("en-CA", {timeZone: "America/Los_Angeles", year: "numeric", month: "2-digit", day: "2-digit"});
function usage() {
  const d = pt.format(new Date()), m = d.slice(0, 7);
  if (used.d !== d) { used.d = d; used.day = used.wigle = 0; }
  if (used.m !== m) { used.m = m; used.month = 0; }
  return {day: used.day, month: used.month, dayMax: LIMIT.day, monthMax: LIMIT.month, wigle: used.wigle, wigleMax: LIMIT.wigle, since};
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
  if (!KEY) return [503, {ok: false, err: "Dafür fehlt noch GOOGLE_API_KEY in Railway."}];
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

/* ---- Suche nach WLAN-Namen (WiGLE) ----
 * Ein Name allein beweist nichts: Viele gibt es oft, und mit einem einzelnen ließe sich die Wohnung eines anderen suchen.
 * Deshalb gibt es einen Ort nur, wenn mindestens NAMES_MIN verschiedene Namen dort dicht beieinander liegen. */
const NAMES_MIN = 3, NEAR = 400, ASK_MAX = 6;
const AREA = {dach: [45.8, 55.1, 5.8, 17.2], welt: null};
const dist = (a, b) => {
  const R = Math.PI / 180, h = Math.sin((b.lat - a.lat) * R / 2) ** 2 + Math.cos(a.lat * R) * Math.cos(b.lat * R) * Math.sin((b.lng - a.lng) * R / 2) ** 2;
  return 12742000 * Math.asin(Math.sqrt(h));
};
/* Fährt herum, gibt es überall oder will nicht gefunden werden (_nomap) */
const USELESS = /_nomap$|iphone|ipad|androidap|galaxy|wifionice|wifi@db|flix|^(telekom(_fon|_icc)?|vodafone (hot|home)spot|vodafone wifi|unitymedia.*spot|eduroam|bayernwlan|guest|gast|wlan|wifi|default|linksys|netgear|tp-link|free.?wi-?fi|o2-wlan|freifunk.*)$/i;
function rare(n) { // je höher, desto seltener dürfte der Name sein
  if (/^fritz!?box \d{4}( \w+)?$/i.test(n)) return 1;
  if (/^(fritz!?box|speedport|vodafone|easybox|magentawlan|o2-wlan|connect ?box|homebox)\b/i.test(n)) return 5;
  if (/^wlan-\d{6}$/i.test(n)) return 12;
  return 8 + Math.min(n.length, 20) / 2 + (/\d/.test(n) ? 1 : 0);
}
function cleanNames(l) {
  const m = new Map(); let bad = 0;
  for (const x of Array.isArray(l) ? l.slice(0, 200) : []) {
    const n = typeof x === "string" ? x.trim().replace(/[\u2010-\u2015\u2212]/g, "-").replace(/[\u2018\u2019]/g, "'") : ""; // iPhone macht aus - und ' gern Schmuckzeichen
    if (n.length < 2 || Buffer.byteLength(n) > 32 || /[\u0000-\u001f%]/.test(n) || USELESS.test(n)) bad++; else m.set(n.toLowerCase(), n);
  }
  return {bad, names: [...m.values()].sort((a, b) => rare(b) - rare(a)).slice(0, 15)};
}
const WIGLE_HEAD = {Authorization: "Basic " + WIGLE, Accept: "application/json", "User-Agent": "standort-server (privat)"};
const denied = st => "WiGLE lehnt die Anmeldung ab (" + st + "). " + (wigleBad || "Kopiere in Railway bei WIGLE_TOKEN noch einmal den ganzen Wert neben „Encoded for use“.");
/* Beim Start einmal fragen, ob das Token gilt: das eigene Profil, keine Suche */
async function checkWigle() {
  if (!WIGLE || !/network\/search$/.test(WIGLE_URL)) return;
  try {
    const r = await fetch(WIGLE_URL.replace(/network\/search$/, "profile/user"), {headers: WIGLE_HEAD, signal: AbortSignal.timeout(15000), redirect: "error"});
    const j = await r.json().catch(() => ({}));
    console.log("WiGLE-Token: " + (r.ok && j.success !== false ? "gilt" : "abgelehnt (" + r.status + (j.message ? ", " + String(j.message).slice(0, 80) : "") + ")") + (TOKEN.bad ? " – " + TOKEN.bad : ", Form in Ordnung"));
    if (r.ok) wigleBad = ""; else if (r.status === 401 || r.status === 403) wigleBad ||= "WiGLE kennt dieses Token nicht. Kopiere den Wert neben „Encoded for use“ noch einmal.";
  } catch (e) { console.error("WiGLE-Token: nicht prüfbar,", e.name); }
}
/* Schon beantwortete Fragen nicht noch einmal stellen: So geht eine Suche, die am Tageslimit hängen blieb, am nächsten Tag dort weiter */
const answers = new Map(), KEEP = 30 * 86400e3;
const askKey = (name, box) => name.toLowerCase() + "|" + (box ? box.map(x => x.toFixed(4)).join() : "");
function answered(name, box) { const a = answers.get(askKey(name, box)); return a && Date.now() - a.t < KEEP ? a.w : null; }
async function wigle(name, box) {
  const w = await askWigle(name, box);
  if (answers.size >= 500) answers.delete(answers.keys().next().value);
  answers.set(askKey(name, box), {t: Date.now(), w});
  return w;
}
async function askWigle(name, box) {
  const q = new URLSearchParams({ssid: name, onlymine: "false", freenet: "false", paynet: "false"});
  if (box) ["latrange1", "latrange2", "longrange1", "longrange2"].forEach((k, i) => q.set(k, box[i].toFixed(6)));
  used.wigle++;
  const r = await fetch(WIGLE_URL + "?" + q, {headers: WIGLE_HEAD, signal: AbortSignal.timeout(15000), redirect: "error"});
  const j = await r.json().catch(() => ({}));
  if (r.status === 429 || /too many/i.test(j.message || "")) throw {say: "WiGLE erlaubt heute keine weiteren Abfragen. Neue Konten dürfen nur wenige am Tag. Such morgen mit denselben Namen noch einmal, dann geht es hier weiter."};
  if (r.status === 401 || r.status === 403) { console.error("WiGLE lehnt ab:", r.status, String(j.message || "").slice(0, 80)); throw {say: denied(r.status)}; }
  if (!r.ok || j.success === false || !Array.isArray(j.results)) { console.error("WiGLE-Fehler:", r.status); throw {say: "WiGLE hat nicht richtig geantwortet. Versuch es später noch einmal."}; }
  const hits = j.results.filter(h => String(h.ssid || "").toLowerCase() === name.toLowerCase() && Number.isFinite(h.trilat) && Number.isFinite(h.trilong) && (h.trilat || h.trilong))
    .map(h => ({name, lat: h.trilat, lng: h.trilong}));
  return {hits, all: (Number(j.totalResults) || 0) <= j.results.length};
}
/* Stellen, an denen die meisten verschiedenen Namen dicht beieinander liegen; beste zuerst, jede nur einmal */
function places(hits) {
  const l = hits.map(c => { const near = hits.filter(h => dist(c, h) <= NEAR); return {c, near, n: new Set(near.map(h => h.name)).size}; }).sort((a, b) => b.n - a.n), out = [];
  for (const x of l) if (!out.some(o => dist(o.c, x.c) <= 2 * NEAR)) out.push(x);
  return out;
}
let searching = false;
async function find(list, area) {
  if (!WIGLE) return [503, {ok: false, err: "Dafür fehlt noch WIGLE_TOKEN in Railway."}];
  const {names, bad} = cleanNames(list);
  if (names.length < NAMES_MIN) return [400, {ok: false, bad, err: "Es braucht mindestens " + NAMES_MIN + " brauchbare Namen, gefunden: " + names.length + "."}];
  if (searching) return [429, {ok: false, err: "Es läuft schon eine Suche. Warte kurz."}];
  searching = true;
  const base = AREA[area === "welt" ? "welt" : "dach"], hits = [], asked = new Map(), dead = [], local = new Set();
  let n = 0, round = 0;
  const unknown = () => names.filter(x => asked.get(x) === true && !hits.some(h => h.name === x)).length; // im ganzen Gebiet nicht bei WiGLE
  try {
    for (;; round++) {
      const pl = places(hits), top = pl[0];
      if (top && top.n >= NAMES_MIN && !(pl[1] && pl[1].n === top.n)) {
        const k = top.near, lat = k.reduce((s, h) => s + h.lat, 0) / k.length, lng = k.reduce((s, h) => s + h.lng, 0) / k.length;
        return [200, {ok: true, lat, lng, acc: Math.max(50, Math.round(Math.max(...k.map(h => dist({lat, lng}, h))))), match: top.n, names: names.length, asked: n, bad}];
      }
      if (n >= ASK_MAX || round > 60) break;
      if (names.length - unknown() < NAMES_MIN) return [404, {ok: false, bad, asked: n, err: "WiGLE kennt " + unknown() + " von " + names.length + " Namen nicht. Damit können keine " + NAMES_MIN + " mehr zusammenpassen. Nimm mehr Namen oder die Router-Adressen."}];
      usage();
      const full = used.wigle >= LIMIT.wigle;
      /* Seltene Namen zuerst im ganzen Gebiet: Das zeigt mit einer Abfrage, wo es sie gibt, und auch, ob es sie gar nicht gibt.
         Häufige Namen danach nur dort, wo schon zwei beieinander liegen oder ein Name höchstens zwei Stellen hat. */
      const first = names.find(x => !asked.has(x) && rare(x) >= 8);
      let step = null;
      if (!first) for (const c of pl.filter(x => x.n > 1 || pl.length <= 2)) {
        const key = c.c.lat.toFixed(3) + c.c.lng.toFixed(3);
        if (dead.filter(d => d === key).length >= 3) continue;
        const nm = names.find(x => !local.has(key + x) && !(asked.get(x) === true) && !c.near.some(h => h.name === x));
        if (nm) { step = {nm, key, box: [c.c.lat - .006, c.c.lat + .006, c.c.lng - .009, c.c.lng + .009]}; break; }
      }
      const next = first || (step ? step.nm : names.find(x => !asked.has(x)));
      if (!next) break;
      const box = step ? step.box : base; let w = answered(next, box);
      if (!w) {
        if (full) return [429, {ok: false, err: "Tagesgrenze für WiGLE erreicht (" + LIMIT.wigle + "). Sie steht in Railway unter GRENZE_WIGLE."}];
        n++; w = await wigle(next, box);
      }
      if (step) { local.add(step.key + next); if (!w.hits.length) dead.push(step.key); hits.push(...w.hits); }
      else { asked.set(next, w.all); if (w.all) hits.push(...w.hits); } // zu häufig: erst in der Nähe eines Kandidaten brauchbar
    }
    const m = (places(hits)[0] || {n: 0}).n;
    return [404, {ok: false, bad, asked: n, err: m < 2 ? "WiGLE kennt an keiner Stelle mehrere dieser Namen." : "Nur " + m + " Namen passen zusammen. Das ist zu unsicher für einen Ort. Mit mehr Namen klappt es eher."}];
  } catch (e) {
    if (e && e.say) return [502, {ok: false, err: e.say, asked: n}];
    console.error("WiGLE nicht erreichbar:", e.name);
    return [502, {ok: false, err: "WiGLE ist gerade nicht erreichbar. Versuch es später noch einmal."}];
  } finally { searching = false; }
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
  if (req.method === "GET" && p === "/api/status") { const l = loggedIn(req); return json(res, 200, {setup: missing, login: l, google: l && !!KEY, wigle: l && !!WIGLE, wigleBad: l ? wigleBad : "", usage: l ? usage() : null}); }
  if (req.method !== "POST" || !["/api/login", "/api/logout", "/api/ort", "/api/namen"].includes(p)) return json(res, 404, {ok: false, err: "Gibt es hier nicht."});
  /* application/json kann keine fremde Website ohne Rückfrage schicken; dazu SameSite=Strict am Cookie */
  if (!/^application\/json\b/.test(req.headers["content-type"] || "")) return json(res, 415, {ok: false, err: "Nur JSON."});
  if (missing.length) return json(res, 503, {ok: false, err: "Server noch nicht eingerichtet."});
  const secure = req.headers["x-forwarded-proto"] === "http" || env.OHNE_HTTPS === "1" ? "" : "; Secure"; // OHNE_HTTPS nur für den Test
  if (p === "/api/logout") return json(res, 200, {ok: true}, {"Set-Cookie": "sitzung=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" + secure});
  if ((p === "/api/ort" || p === "/api/namen") && !loggedIn(req)) return json(res, 401, {ok: false, err: "Bitte neu anmelden."});
  let b;
  try { b = await read(req); } catch (e) { return json(res, 400, {ok: false, err: "Anfrage nicht lesbar."}); }
  if (p === "/api/login") {
    const ip = who(req);
    if (blocked(ip)) return json(res, 429, {ok: false, err: "Zu viele falsche Versuche. Warte 15 Minuten."});
    if (!b || typeof b.pw !== "string" || !same(b.pw.trim(), PW)) { failed(ip); return json(res, 403, {ok: false, err: "Das Passwort stimmt nicht."}); }
    const t = String(Math.floor(Date.now() / 1000) + COOKIE_DAYS * 86400);
    return json(res, 200, {ok: true, google: !!KEY, wigle: !!WIGLE, wigleBad, usage: usage()}, {"Set-Cookie": "sitzung=" + t + "." + mac(t) + "; Path=/; Max-Age=" + COOKIE_DAYS * 86400 + "; HttpOnly; SameSite=Strict" + secure});
  }
  const [code, out] = p === "/api/namen" ? await find(b && b.names, b && b.area) : await ask(b && b.aps);
  json(res, code, {...out, usage: usage()});
}
const srv = http.createServer((req, res) => handle(req, res).catch(e => {
  console.error("Fehler:", e.message);
  if (!res.headersSent) json(res, 500, {ok: false, err: "Fehler im Server."}); else res.end();
}));
srv.requestTimeout = 20000;
srv.listen(num(env.PORT, 3000), "0.0.0.0", () => console.log("Standort-Server läuft auf Port " + srv.address().port + (missing.length ? " – EINRICHTUNG FEHLT: " + missing.join(", ") : " – fertig, Google " + (KEY ? "an" : "aus") + ", WiGLE " + (WIGLE ? "an" : "aus"))));
checkWigle();
process.on("SIGTERM", () => srv.close(() => process.exit(0)));
