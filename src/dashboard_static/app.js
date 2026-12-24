// OASIS dashboard. Polls /api/state and listens to /api/live. The only thing it sends is an
// unblock request (POST /api/unblock) when the user clicks "Engeli kaldır" and confirms;
// the responder does the unblock. Every database string is written with textContent
// (no HTML parsing), so it stays plain text.
"use strict";

const REFRESH_MS = 5000;
const MAX_ATTACKERS = 10;
const SVG_NS = "http://www.w3.org/2000/svg";

// Live traffic animation. Every dot comes from a measured packet count:
// for each measured second, a source gets as many dots as packets (log scale above 10).
const DOT_POOL = 120;         // hard cap on dots on screen
const DOT_SPEED = 240;        // px per second along the path
const LINEAR_UP_TO = 10;      // pkt/s shown 1:1, above that log scale
const MAX_DOTS_PER_SEC = 30;  // per source
const LIVE_MAX_AGE = 2.5;     // s: a bucket older than this is not animated

const ACTION_TR = {
  block: "engellendi",
  skip_already_blocked: "zaten engelli",
  skip_whitelist: "beyaz liste",
  log_only: "sadece kayıt",
  block_failed: "engelleme başarısız",
  unblock: "engel kaldırıldı",
  unblock_failed: "kaldırma başarısız",
};
const RISK_TR = { low: "düşük", medium: "orta", high: "yüksek" };
const STATUS_TR = { normal: "normal", alarm: "alarm", blocked: "engelli" };

// Diagram geometry (viewBox 0 0 940 380)
const GW = { x: 350, y: 150, w: 250, h: 136 };
const VIC = { x: 720, y: 180, w: 210, h: 70 };
const VOL = { x: 375, y: 240, w: 200, h: 52 };
const LANE_Y = GW.y + 68;     // packets cross the gateway on this line

let state = null;
let live = { ok: false, stale: true, seconds: [] };
let clockOffset = 0;          // server time - browser time, in ms
let selectedId = null;
let countdowns = [];          // [cell, expiresEpoch]
let lastOk = 0;

// ---------- helpers ----------
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}
function sv(tag, attrs, text) {
  const e = document.createElementNS(SVG_NS, tag);
  for (const k of Object.keys(attrs || {})) e.setAttribute(k, String(attrs[k]));
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}
function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
function nowEpoch() { return (Date.now() + clockOffset) / 1000; }
function fmtTime(epoch) {
  if (epoch === null || epoch === undefined) return "—";
  return new Date(epoch * 1000).toLocaleString("tr-TR", {
    day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}
function fmtDur(s) {
  if (s === null || s === undefined) return "manuel kaldırılana kadar";
  if (s < 3600) return `${Math.round(s / 60)} dk`;
  return `${+(s / 3600).toFixed(1)} sa`;
}
function fmtRemaining(secs) {
  if (secs <= 0) return "süresi doldu";
  secs = Math.floor(secs);
  const h = Math.floor(secs / 3600), m = Math.floor((secs % 3600) / 60), s = secs % 60;
  const mm = String(m).padStart(2, "0"), ss = String(s).padStart(2, "0");
  return h ? `${h}:${mm}:${ss}` : `${m}:${ss}`;
}
function badge(kind, label) {
  // kind comes from the DB: only used as a class when it is a known value
  const known = kind && (kind in ACTION_TR || kind in RISK_TR);
  return el("span", "badge" + (known ? " " + kind : ""), label);
}
// Attack type as a neutral tag: colour is kept for status and risk, so the table stays calm.
function typeBadge(type) {
  if (!type) return el("span", "muted", "—");
  return el("span", "tbadge", type);
}
function blockLabel(ev) {
  return ev.action === "block" ? fmtDur(ev.duration_s) : "—";
}
function ipKey(ip) {
  const p = String(ip).split(".").map(Number);
  return p.length === 4 && p.every((n) => n >= 0) ? ((p[0] * 256 + p[1]) * 256 + p[2]) * 256 + p[3] : Infinity;
}

// ---------- live data ----------
function latestBucket() {
  if (!live.ok || live.stale || !live.seconds.length) return null;
  const b = live.seconds[live.seconds.length - 1];
  return live.now - b.t <= LIVE_MAX_AGE ? b : null;
}
function liveRate(ip) {
  const b = latestBucket();
  const s = b && b.sources[ip];
  return s ? s : { pkts: 0, syn: 0, ports: 0, fwd: 0 };
}
function liveArp(ip) {
  const b = latestBucket();
  return (b && b.arp && b.arp[ip]) || 0;
}
function relayPairs() {
  // victim of a man in the middle -> the host its packets came through (kept seconds)
  const out = new Map();
  if (live.ok && !live.stale) {
    for (const sec of live.seconds) {
      for (const [ip, s] of Object.entries(sec.sources)) if (s.relayed && s.via) out.set(ip, s.via);
    }
  }
  return out;
}
function liveTotals() {
  const b = latestBucket();
  let pkts = 0, fwd = 0;
  if (b) for (const s of Object.values(b.sources)) { pkts += s.pkts; fwd += s.fwd; }
  return { pkts, fwd };
}
function liveSources() {
  // sources seen in the kept seconds (about 10 s), so a short burst keeps its box a while
  const out = new Set();
  if (live.ok && !live.stale) {
    for (const sec of live.seconds) {
      for (const ip of Object.keys(sec.sources)) out.add(ip);
      for (const ip of Object.keys(sec.arp || {})) out.add(ip);   // forged ARP, maybe no IP traffic
    }
  }
  return out;
}

// ---------- diagram ----------
let staticLayer = null, dotLayer = null;
let paths = new Map();        // ip -> polyline for its dots
let relayPaths = new Map();   // ip -> polyline through the host that relays its packets
let liveText = new Map();     // ip -> pkt/s text node
let tagText = new Map();      // ip -> MITM tag text node
let gwLiveText = null, vicLiveText = null;
let diagramKey = "";

function diagramAttackers() {
  const map = new Map();
  for (const a of state.hosts.attackers) if (a.status !== "normal") map.set(a.ip, a);
  for (const ip of liveSources()) if (!map.has(ip)) map.set(ip, { ip, status: "normal", last_epoch: null });
  const order = { blocked: 0, alarm: 1, normal: 2 };
  return [...map.values()].sort((a, b) => (order[a.status] - order[b.status]) || (ipKey(a.ip) - ipKey(b.ip)));
}

const serviceIcons = {
  "svc-data": "M2 5a10 4 0 1 0 20 0a10 4 0 1 0-20 0v14a10 4 0 0 0 20 0V5M2 12a10 4 0 0 0 20 0",
  "svc-detector": "M18 10a8 8 0 1 1-16 0a8 8 0 1 1 16 0M16 16l6 6M5 10h3l2-4 2 8 2-4h2",
  "svc-coordinator": "M9 5a3 3 0 1 0 6 0a3 3 0 1 0-6 0M12 8v4M5 16v-4h14v4M2 16h6v6H2zM16 16h6v6h-6z",
  "svc-dashboard": "M2 3h20v14H2zM12 17v4M7 21h10M7 13v-3m5 3V7m5 6V9",
};
function node(layer, x, y, w, h, status, title, lines) {
  const g = sv("g");
  g.appendChild(sv("rect", { x, y, width: w, height: h, rx: 10, class: "box" + (status ? " " + status : "") }));
  if (serviceIcons[status]) {
    g.appendChild(sv("path", { d: serviceIcons[status], transform: `translate(${x + 14} ${y + h/2 - 12})`,
      stroke: "var(--accent)", fill: "none", "stroke-width": 1.7, "stroke-linejoin": "round" }));
    x += 36;
  }
  if (title) g.appendChild(sv("text", { x: x + 14, y: y + 23, class: "title" }, title));
  let ty = title ? y + 43 : y + 27;   // no title: the column heading names the box
  for (const [text, cls] of lines) {
    if (cls && cls.startsWith("st-")) {
      // status line: a coloured dot, then the word (colour is never the only cue)
      g.appendChild(sv("circle", { cx: x + 19, cy: ty - 5, r: 5, class: "sdot " + cls.slice(3) }));
      g.appendChild(sv("text", { x: x + 31, y: ty, class: cls }, text));
    } else {
      g.appendChild(sv("text", { x: x + 14, y: ty, class: cls || "small" }, text));
    }
    ty += 19;
  }
  layer.appendChild(g);
  return g;
}
function curve(x1, y1, x2, y2) {
  const mx = (x1 + x2) / 2;
  return `M${x1} ${y1} C${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
}
function wire(layer, x1, y1, x2, y2, cut) {
  layer.appendChild(sv("path", { d: curve(x1, y1, x2, y2), class: "wire" + (cut ? " cut" : "") }));
}
function vwire(layer, x1, y1, x2, y2) {
  layer.appendChild(sv("path", { d: `M${x1} ${y1} C${x1} ${(y1 + y2) / 2}, ${x2} ${(y1 + y2) / 2}, ${x2} ${y2}`, class: "wire" }));
}
function bezierPoints(x1, y1, x2, y2, n) {
  const mx = (x1 + x2) / 2, pts = [];
  for (let i = 0; i <= n; i++) {
    const t = i / n, u = 1 - t;
    pts.push([u * u * u * x1 + 3 * u * u * t * mx + 3 * u * t * t * mx + t * t * t * x2,
              u * u * u * y1 + 3 * u * u * t * y1 + 3 * u * t * t * y2 + t * t * t * y2]);
  }
  return pts;
}
function finishPath(pts, entrance) {
  // entrance: index of the gateway entrance point (dots of dropped packets stop there)
  pts.push([GW.x + GW.w, LANE_Y], [VIC.x, LANE_Y]);
  const cum = [0];
  for (let i = 1; i < pts.length; i++) cum.push(cum[i - 1] + Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]));
  return { pts, cum, stop: cum[entrance] + 6, total: cum[cum.length - 1] };
}
function makePath(ax, ay) {
  // attacker -> gateway entrance -> across -> victim
  return finishPath(bezierPoints(ax, ay, GW.x, LANE_Y, 24), 24);
}
const LOOP_X = 300;           // how far the relay loop between two boxes bulges out
function loopD(x, y1, y2) {
  return `M${x} ${y1} C${LOOP_X} ${y1}, ${LOOP_X} ${y2}, ${x} ${y2}`;
}
function makeRelayPath(x, uy, ay) {
  // victim of the MITM -> the relaying host -> gateway entrance -> across -> victim server
  const pts = [];
  for (let i = 0; i <= 16; i++) {
    const t = i / 16, u = 1 - t;
    pts.push([u * u * u * x + 3 * u * u * t * LOOP_X + 3 * u * t * t * LOOP_X + t * t * t * x,
              u * u * u * uy + 3 * u * u * t * uy + 3 * u * t * t * ay + t * t * t * ay]);
  }
  const rest = bezierPoints(x, ay, GW.x, LANE_Y, 24).slice(1);
  return finishPath(pts.concat(rest), pts.length + 23);
}
function pointAt(p, d) {
  let i = 1;
  while (i < p.cum.length - 1 && p.cum[i] < d) i++;
  const seg = p.cum[i] - p.cum[i - 1] || 1, f = Math.min(1, Math.max(0, (d - p.cum[i - 1]) / seg));
  return [p.pts[i - 1][0] + (p.pts[i][0] - p.pts[i - 1][0]) * f, p.pts[i - 1][1] + (p.pts[i][1] - p.pts[i - 1][1]) * f];
}

function renderDiagram() {
  if (!state) return;
  const svg = document.getElementById("diagram");
  if (!staticLayer) {
    staticLayer = sv("g");
    dotLayer = sv("g");
    svg.appendChild(staticLayer);
    svg.appendChild(dotLayer);   // dots are drawn above the boxes
    initDots();
  }
  const layer = staticLayer;
  clear(layer);
  paths = new Map();
  relayPaths = new Map();
  liveText = new Map();
  tagText = new Map();
  const boxY = new Map();     // ip -> y of the middle of its box
  const hosts = state.hosts;

  // coloured zones behind the columns (drawn first, sized below once the layout is known)
  const ZONE_H = GW.y + GW.h + 10;          // shared height of the attacker, gateway, victim zones
  const zone = (cls, x, w) => {
    const r = sv("rect", { x, y: 2, width: w, height: ZONE_H, rx: 14, class: "zone " + cls });
    layer.appendChild(r);
    return r;
  };
  const zoneAtk = zone("zone-attacker", 1, 236);
  zone("zone-gateway", GW.x - 14, GW.w + 28);
  zone("zone-victim", VIC.x - 14, VIC.w + 22);
  const zoneSvc = sv("rect", { x: 1, y: 0, width: 938, height: 10, rx: 14, class: "zone zone-services" });
  layer.appendChild(zoneSvc);

  // column headings: the name is written once above its column, not in every box
  const heading = (x, device, name, address) => {
    layer.appendChild(sv("ellipse", { cx: x, cy: 88, rx: 55, ry: 5, class: "device-shadow" }));
    layer.appendChild(sv("use", { transform: `translate(${x - 55} 14) scale(1.1)`, href: "#device-" + device, class: "device" }));
    layer.appendChild(sv("text", { x, y: 112, "text-anchor": "middle", class: "col-title" }, name));
    layer.appendChild(sv("text", { x, y: 132, "text-anchor": "middle", class: "small address" }, address));
  };
  heading(118, "client", "Attacker (Saldırgan)", "attacker-net · 10.10.1.0/24");
  heading(GW.x + GW.w / 2, "router", "Gateway (Ağ Geçidi)", "10.10.1.254 · 10.10.2.254");
  heading(VIC.x + VIC.w / 2, "server", "Victim (Kurban)", "victim-net · 10.10.2.0/24");

  // attackers: recent events or live traffic
  let list = diagramAttackers();
  const relays = relayPairs();
  diagramKey = diagramKeyOf(list, relays);
  let extra = 0;
  if (list.length > MAX_ATTACKERS) { extra = list.length - (MAX_ATTACKERS - 1); list = list.slice(0, MAX_ATTACKERS - 1); }
  let ay = GW.y;
  if (!list.length) {
    ay = LANE_Y - 22;
    node(layer, 10, ay, 210, 44, "", "", [["Son 1 saatte etkinlik yok", "small"]])
      .lastChild.setAttribute("x", "37");
    wire(layer, 220, ay + 22, GW.x, LANE_Y, false);
  }
  for (const a of list) {
    const st = a.status;
    const ip = a.ip.length > 22 ? a.ip.slice(0, 21) + "…" : a.ip;   // keep it inside the box
    const g = node(layer, 10, ay, 210, 52, st, ip, [[STATUS_TR[st] || st, "st-" + st]]);
    g.childNodes[1].setAttribute("class", "title mono");   // the IP title
    const t = sv("text", { x: 208, y: ay + 43, "text-anchor": "end", class: "pps" }, "");
    g.appendChild(t);
    liveText.set(a.ip, t);
    const tag = sv("text", { x: 208, y: ay + 23, "text-anchor": "end", class: "mitm-tag" }, "");
    g.appendChild(tag);
    tagText.set(a.ip, tag);
    wire(layer, 220, ay + 26, GW.x, LANE_Y, st === "blocked");
    paths.set(a.ip, makePath(220, ay + 26));
    boxY.set(a.ip, ay + 26);
    ay += 62;
  }
  // man in the middle: the victim's packets loop through the relaying host's box
  for (const [ip, via] of relays) {
    if (!boxY.has(ip) || !boxY.has(via) || ip === via) continue;
    layer.appendChild(sv("path", { d: loopD(220, boxY.get(ip), boxY.get(via)), class: "wire mitm" }));
    relayPaths.set(ip, makeRelayPath(220, boxY.get(ip), boxY.get(via)));
  }
  if (extra) {
    node(layer, 10, ay, 210, 36, null, `+${extra} saldırgan daha`, []);
    wire(layer, 220, ay + 18, GW.x, LANE_Y, false);
    ay += 44;
  }
  // the lower section (oasis-data, services) sits below the attacker column so it
  // never overlaps when there are many attackers
  zoneAtk.setAttribute("height", String(Math.max(ZONE_H, ay - 2)));
  VOL.y = Math.max(ZONE_H + 48, ay + 36);

  // gateway with the services that share its network namespace
  const active = state.summary.active_blocks;
  node(layer, GW.x, GW.y, GW.w, GW.h, hosts.gateway, "", [
    [STATUS_TR[hosts.gateway], "st-" + hosts.gateway],
  ]);
  layer.appendChild(sv("text", { x: GW.x + GW.w - 14, y: GW.y + 27, "text-anchor": "end",
                                 class: "blocks" + (active ? " hot" : "") }, `Engel: ${active}`));
  gwLiveText = sv("text", { x: GW.x + 14, y: GW.y + 50, class: "pps" }, "");
  layer.appendChild(gwLiveText);
  layer.appendChild(sv("path", { d: `M${GW.x} ${LANE_Y} H${GW.x + GW.w}`, class: "wire lane" }));
  const chips = [["Sensor", "(Algılayıcı)", "chip-sensor"], ["Responder", "(Engelleyici)", "chip-responder"]];
  chips.forEach(([name, tr, role], i) => {
    const cx = GW.x + 14 + i * 116, cy = GW.y + 82;
    layer.appendChild(sv("rect", { x: cx, y: cy, width: 108, height: 40, rx: 7, class: "chip " + role }));
    layer.appendChild(sv("text", { x: cx + 9, y: cy + 17, class: "chip-name" }, name));
    layer.appendChild(sv("text", { x: cx + 9, y: cy + 32, class: "small" }, tr));
  });

  // victim
  node(layer, VIC.x, VIC.y, VIC.w, VIC.h, hosts.victim, "", [
    [STATUS_TR[hosts.victim], "st-" + hosts.victim],
  ]);
  vicLiveText = sv("text", { x: VIC.x + 14, y: VIC.y + 51, class: "pps" }, "");
  layer.appendChild(vicLiveText);
  // what the victim is (kept out of the box, in the zone below it)
  layer.appendChild(sv("text", { x: VIC.x + VIC.w/2, y: VIC.y + VIC.h + 26,
    "text-anchor": "middle", class: "zone-note mono" }, "10.10.2.10 : 80"));
  layer.appendChild(sv("path", { d: `M${GW.x + GW.w} ${LANE_Y} H${VIC.x}`, class: "wire" }));
  for (const x of [GW.x, GW.x + GW.w, VIC.x]) {
    layer.appendChild(sv("circle", { cx: x, cy: LANE_Y, r: 4, class: "jack" }));
  }

  // shared volume and the services that read it
  vwire(layer, GW.x + GW.w / 2, GW.y + GW.h, VOL.x + VOL.w / 2, VOL.y);
  node(layer, VOL.x, VOL.y, VOL.w, VOL.h, "svc-data", "oasis-data", [["Data Store (Veri Deposu)", "small"]]);
  const bottom = [
    ["Detector (Tespit Edici)", "Olay tespiti", "svc-detector"],
    ["Coordinator (Koordinatör)", "Çoklu ajan analizi", "svc-coordinator"],
    ["Dashboard (Panel)", "İzleme paneli", "svc-dashboard"],
  ];
  const rowY = VOL.y + VOL.h + 44;
  bottom.forEach(([name, tr, role], i) => {
    const bx = 24 + i * 326;
    vwire(layer, VOL.x + VOL.w / 2, VOL.y + VOL.h, bx + 125, rowY);
    node(layer, bx, rowY, 250, 56, role, name, [[tr, "small"]]);
  });
  // Shared volume and active services
  const zTop = VOL.y - 22, zBottom = rowY + 56 + 16;
  zoneSvc.setAttribute("y", String(zTop));
  zoneSvc.setAttribute("height", String(zBottom - zTop));
  layer.appendChild(sv("text", { x: 24, y: zTop + 32, class: "col-title" }, "Services (Servisler)"));
  layer.appendChild(sv("text", { x: 24, y: zTop + 52, class: "small" }, "Paylaşılan veri deposuna bağlı bileşenler"));
  svg.setAttribute("viewBox", "0 0 940 " + Math.max(400, zBottom + 6));
  updateLiveTexts();
}

function updateLiveTexts() {
  const fresh = latestBucket() !== null;
  for (const [ip, t] of liveText) {
    const r = liveRate(ip);
    t.textContent = fresh ? `${r.pkts} pkt/s` : "";
  }
  for (const [ip, t] of tagText) {
    const r = liveRate(ip), forged = liveArp(ip);
    t.textContent = !fresh ? "" : forged ? `sahte ARP ${forged}/s` : r.relayed ? "MITM kurbanı" : "";
  }
  const tot = liveTotals();
  const cardLive = document.getElementById("c-live");
  if (cardLive) cardLive.textContent = fresh ? `${tot.pkts} pkt/s` : "—";
  if (gwLiveText) {
    gwLiveText.textContent = fresh ? `gelen ${tot.pkts} · iletilen ${tot.fwd} pkt/s` : "";
    gwLiveText.removeAttribute("textLength");
    if (gwLiveText.getComputedTextLength() > GW.w - 28) {
      gwLiveText.setAttribute("lengthAdjust", "spacingAndGlyphs");
      gwLiveText.setAttribute("textLength", GW.w - 28);
    }
  }
  if (vicLiveText) vicLiveText.textContent = fresh ? `gelen ${tot.fwd} pkt/s` : "";
}

// ---------- dots ----------
const dots = [];               // fixed pool, reused
let queues = new Map();        // ip -> {left, interval, next, fwdRatio, i}
let lastBucketT = null;
let animClock = 0, lastFrame = 0;

function initDots() {
  for (let i = 0; i < DOT_POOL; i++) {
    const c = sv("circle", { r: 3.5, cx: -10, cy: -10, class: "pkt", visibility: "hidden" });
    dotLayer.appendChild(c);
    dots.push({ el: c, on: false, path: null, d: 0, fwd: true, fade: 0, arp: false });
  }
}
function diagramKeyOf(list, relays) {
  return list.map((a) => a.ip + ":" + a.status).join(",") + "|" +
    [...relays].map(([ip, via]) => ip + ">" + via).sort().join(",");
}
function dotsFor(pkts) {
  if (pkts <= LINEAR_UP_TO) return pkts;
  return Math.min(MAX_DOTS_PER_SEC, Math.round(LINEAR_UP_TO + 8 * Math.log10(pkts / LINEAR_UP_TO)));
}
function onNewBucket(b) {
  // one measured second -> that many dots, spread over the next second
  queues = new Map();
  for (const [ip, s] of Object.entries(b.sources)) {
    const n = dotsFor(s.pkts);
    if (!n) continue;
    const ratio = s.pkts ? Math.min(1, s.fwd / s.pkts) : 0;
    const relay = s.pkts && s.relayed ? Math.min(1, s.relayed / s.pkts) : 0;
    queues.set(ip, { ip, left: n, interval: 1 / n, next: animClock + 0.5 / n, ratio, relay, i: 0 });
  }
  // forged ARP claims: purple dots from the sender to the gateway (ARP is never forwarded)
  for (const [ip, count] of Object.entries(b.arp || {})) {
    const n = dotsFor(count);
    if (n) queues.set("arp:" + ip, { ip, arp: true, left: n, interval: 1 / n, next: animClock + 0.25 / n, ratio: 0, relay: 0, i: 0 });
  }
}
function spawn(path, fwd, arp) {
  const d = dots.find((x) => !x.on);
  if (!d) return;                // pool full: cap reached, skip
  d.on = true; d.path = path; d.d = 0; d.fwd = fwd; d.fade = 0; d.arp = !!arp;
  d.el.setAttribute("class", arp ? "pkt arp" : "pkt");
  d.el.setAttribute("opacity", "1");
  d.el.setAttribute("visibility", "visible");
}
function frame(ts) {
  const dt = lastFrame ? Math.min(0.1, (ts - lastFrame) / 1000) : 0;
  lastFrame = ts;
  animClock += dt;
  for (const q of queues.values()) {
    const path = paths.get(q.ip), viaPath = relayPaths.get(q.ip);
    while (q.left > 0 && q.next <= animClock) {
      // spread forwarded (and relayed) dots evenly by the measured shares
      const fwd = Math.floor((q.i + 1) * q.ratio) > Math.floor(q.i * q.ratio);
      const relayed = viaPath && Math.floor((q.i + 1) * q.relay) > Math.floor(q.i * q.relay);
      if (path) spawn(relayed ? viaPath : path, fwd, q.arp);
      q.left--; q.i++; q.next += q.interval;
    }
  }
  for (const d of dots) {
    if (!d.on) continue;
    if (d.fade > 0) {
      d.fade -= dt;
      d.el.setAttribute("opacity", Math.max(0, d.fade / 0.5).toFixed(2));
      if (d.fade <= 0) { d.on = false; d.el.setAttribute("visibility", "hidden"); }
      continue;
    }
    d.d += DOT_SPEED * dt;
    if (!d.fwd && d.d >= d.path.stop) {
      d.d = d.path.stop; d.fade = 0.5;           // not forwarded: stops at the gateway
      if (!d.arp) d.el.setAttribute("class", "pkt drop");   // ARP ends there anyway
    } else if (d.d >= d.path.total) {
      d.on = false; d.el.setAttribute("visibility", "hidden");
      continue;
    }
    const [x, y] = pointAt(d.path, d.d);
    d.el.setAttribute("cx", x.toFixed(1));
    d.el.setAttribute("cy", y.toFixed(1));
  }
  requestAnimationFrame(frame);
}

function onLive(msg) {
  live = msg;
  const st = document.getElementById("live-status");
  if (!live.ok || live.stale) {
    st.className = "status stale";
    st.textContent = "Canlı akış: algılayıcı verisi yok";
  } else {
    st.className = "status";
    st.textContent = "Canlı akış: bağlı";
  }
  if (!state) return;
  const key = diagramKeyOf(diagramAttackers(), relayPairs());
  if (key !== diagramKey) renderDiagram();
  else updateLiveTexts();
  const b = latestBucket();
  if (b && b.t !== lastBucketT) { lastBucketT = b.t; onNewBucket(b); }
  if (!b) queues = new Map();
}

function startLive() {
  const es = new EventSource("/api/live");
  es.onmessage = (e) => {
    try { onLive(JSON.parse(e.data)); } catch (err) { /* ignore a bad message */ }
  };
  es.onerror = () => {
    const st = document.getElementById("live-status");
    st.className = "status stale";
    st.textContent = "Canlı akış: bağlantı yok, yeniden deneniyor";
    live = { ok: false, stale: true, seconds: [] };
    queues = new Map();
    updateLiveTexts();
  };
}

// ---------- unblock ----------
const pending = new Set();    // IPs with a request on its way
const armed = new Map();      // ip -> time the first click expires (two-step confirm in the page)
const CONFIRM_MS = 5000;
function showMessage(text, bad) {
  const m = document.getElementById("action-msg");
  m.hidden = false;
  m.className = bad ? "status stale" : "status";
  m.textContent = text;
}
function onUnblockClick(ip) {
  // First click arms the button for a few seconds, the second click sends the request.
  if ((armed.get(ip) || 0) < Date.now()) {
    armed.set(ip, Date.now() + CONFIRM_MS);
    showMessage(ip + ": engeli kaldırmak için " + CONFIRM_MS / 1000 + " sn içinde tekrar tıklayın.", false);
    render();
    setTimeout(() => { if ((armed.get(ip) || 0) <= Date.now()) { armed.delete(ip); render(); } }, CONFIRM_MS + 50);
    return;
  }
  armed.delete(ip);
  requestUnblock(ip);
}
async function requestUnblock(ip) {
  pending.add(ip);
  render();
  try {
    const r = await fetch("/api/unblock", {
      method: "POST", cache: "no-store", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-OASIS-Action": "unblock" },
      body: JSON.stringify({ ip: ip }),
    });
    const reply = await r.json().catch(() => ({}));
    if (r.status === 202) showMessage(ip + ": engel kaldırma isteği gönderildi, engelleyici işliyor…", false);
    else showMessage(ip + ": istek reddedildi (" + (reply.error || "HTTP " + r.status) + ")", true);
  } catch (e) {
    showMessage(ip + ": sunucuya ulaşılamadı", true);
  }
  setTimeout(() => { pending.delete(ip); refresh(); }, 2000);
}
function unblockCell(ip) {
  const td = el("td");
  if (!state.can_unblock) return td;
  const busy = pending.has(ip);
  const sure = (armed.get(ip) || 0) > Date.now();
  const b = el("button", sure ? "btn-unblock armed" : "btn-unblock",
               busy ? "gönderiliyor…" : sure ? "Onayla: kaldır" : "Engeli kaldır");
  b.type = "button";
  b.disabled = busy;
  b.addEventListener("click", (e) => { e.stopPropagation(); onUnblockClick(ip); });
  b.addEventListener("keydown", (e) => e.stopPropagation());
  td.appendChild(b);
  return td;
}

// ---------- blocked list ----------
function renderBlocked() {
  const tb = document.getElementById("blocked");
  clear(tb);
  countdowns = [];
  if (!state.blocked.length) {
    const tr = el("tr");
    const td = el("td", "empty ok", "✓ Şu an engelli IP yok. Sistem normal çalışıyor.");
    td.colSpan = 6;
    tr.appendChild(td);
    tb.appendChild(tr);
    return;
  }
  for (const b of state.blocked) {
    const tr = el("tr");
    tr.appendChild(el("td", "mono", b.ip));
    const bt = el("td");
    bt.appendChild(typeBadge(b.attack_type));
    tr.appendChild(bt);
    tr.appendChild(el("td", "mono", fmtTime(b.since)));
    tr.appendChild(el("td", null, fmtDur(b.duration_s)));
    const rem = el("td", "mono");
    if (b.expires === null) rem.textContent = "manuel kaldırılana kadar";
    else countdowns.push([rem, b.expires]);
    tr.appendChild(rem);
    tr.appendChild(unblockCell(b.ip));
    tb.appendChild(tr);
  }
  tick();
}
function tick() {
  const now = nowEpoch();
  for (const [cell, exp] of countdowns) cell.textContent = fmtRemaining(exp - now);
}

// ---------- events ----------
// Rows that only repeat or undo something are shown quietly; "engellendi" stays the loud one.
const QUIET_ACTIONS = new Set(["skip_already_blocked", "skip_whitelist", "unblock"]);
function renderEvents() {
  const tb = document.getElementById("events");
  clear(tb);
  if (!state.events.length) {
    const tr = el("tr");
    const td = el("td", "empty", "Henüz olay yok.");
    td.colSpan = 5;
    tr.appendChild(td);
    tb.appendChild(tr);
    return;
  }
  // The button goes only on the event that caused a block still in force.
  const activeIds = new Set(state.blocked.map((b) => b.event_id));
  for (const ev of state.events) {
    const tr = el("tr");
    tr.tabIndex = 0;
    const cls = [];
    if (ev.id === selectedId) cls.push("sel");
    if (QUIET_ACTIONS.has(ev.action)) cls.push("quiet");   // repeats and unblocks fade out
    if (cls.length) tr.className = cls.join(" ");
    tr.appendChild(el("td", "mono", fmtTime(ev.epoch)));
    tr.appendChild(el("td", "mono", ev.source_ip));
    const et = el("td");
    et.appendChild(typeBadge(ev.attack_type));
    if (ev.triage) et.appendChild(el("small", "risk-note", ev.triage === "priority"
      ? "Öncelikli · 60 sn içinde tekrar" : "Tek gözlem · incele"));
    tr.appendChild(et);
    // one result cell: what was done, with the risk next to it as plain text
    const res = el("td", "result");
    res.appendChild(badge(ev.action, actionText(ev)));
    if (ev.risk && ev.action !== "unblock") res.appendChild(el("span", "risk-note", (RISK_TR[ev.risk] || ev.risk) + " risk"));
    if (ev.mode && ev.mode !== "enforce") res.appendChild(el("span", "risk-note", "(" + ev.mode + ")"));
    tr.appendChild(res);
    tr.appendChild(activeIds.has(ev.id) ? unblockCell(ev.source_ip) : el("td"));
    const pick = () => { selectedId = ev.id; renderEvents(); renderDetail(); };
    tr.addEventListener("click", pick);
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
    tb.appendChild(tr);
  }
}

function addFact(dl, key, value) {
  dl.appendChild(el("dt", null, key));
  dl.appendChild(el("dd", null, value === null || value === undefined || value === "" ? "—" : value));
}

function renderTeam() {
  const box = document.getElementById("team");
  clear(box);
  const event = state.events.find(e => e.id === selectedId) || state.events.find(e => e.review);
  if (!event?.review) {
    box.appendChild(el("p", "muted", event ? "Bu olay için ajan kaydı yok." :
      "Yeni engel bekleniyor · Hafıza → Uzman ve Analist → Eleştirmen → Açıklayıcı"));
    return;
  }
  const {stage, status, messages, updated} = event.review;
  const names = {agree: "Görüş birliği", review: "İnceleme önerisi", conflict: "Görüş ayrılığı"};
  const title = status === "running" ? (state.now - updated > 120 ? "Gecikme: " : "Çalışıyor: ") + stage
    : names[stage] || stage;
  const sum = key => messages.reduce((total, m) => total + m[key], 0);
  const elapsed = messages.at(-1)?.elapsed_ms ?? sum("ms");
  box.appendChild(el("p", "team-summary", `#${event.id} · ${event.attack_type} · ${title} · ${elapsed} ms · ${sum("calls")} API çağrısı`));
  for (const m of messages) {
    const line = el("div", "team-line");
    line.appendChild(el("strong", null, m.sender + " → " + m.target));
    line.appendChild(el("span", null, m.text));
    line.appendChild(el("small", "muted", `${m.model} · ${m.ms} ms · API: ${m.calls}`));
    box.appendChild(line);
  }
}

function renderDetail() {
  renderTeam();
  const box = document.getElementById("detail");
  clear(box);
  const ev = state && state.events.find((e) => e.id === selectedId);
  if (!ev) { box.appendChild(el("p", "muted", "Bir olay seçin.")); return; }

  box.appendChild(el("h3", null, `#${ev.id} · ${ev.source_ip} · ${ev.attack_type || ACTION_TR[ev.action] || ev.action}`));
  box.appendChild(summaryOf(ev));
  const dl = el("dl");
  addFact(dl, "Zaman", fmtTime(ev.epoch));
  addFact(dl, "Risk", ev.risk ? (RISK_TR[ev.risk] || ev.risk) : null);
  addFact(dl, "Aksiyon", actionText(ev));
  addFact(dl, "Engel süresi", blockLabel(ev));
  addFact(dl, "Mod", ev.mode);
  addFact(dl, "Kural gerekçesi", ev.reason);
  box.appendChild(dl);

  // explainer: the text stays visible, the model line goes to the technical fold
  const h = el("h4", null, "Explainer açıklaması");
  if (ev.explanation && /\(verified\)/.test(ev.explanation.model || "")) {
    h.appendChild(el("span", "ok-tag", "✓ sayılar doğrulandı"));
  }
  box.appendChild(h);
  if (ev.explanation) {
    box.appendChild(el("p", "text", ev.explanation.text));
  } else {
    box.appendChild(el("p", "muted", ev.action === "block"
      ? "Açıklama henüz üretilmedi." : "Explainer sadece engelleme olaylarını açıklar."));
  }

  // specialist opinion: folded
  const an = ev.analysis;
  if (an) {
    fold(box, "specialist", "Specialist görüşü", (d) => {
      const d2 = el("dl");
      addFact(d2, "Ajan", an.agent);
      addFact(d2, "Görüş", an.verdict);
      addFact(d2, "Güven", an.confidence);
      addFact(d2, "Risk önerisi", an.risk_opinion);
      d.appendChild(d2);
      if (an.reasons.length) {
        const ul = el("ul");
        for (const r of an.reasons) ul.appendChild(el("li", null, r));
        d.appendChild(ul);
      }
    });
  } else {
    box.appendChild(el("h4", null, "Specialist görüşü"));
    box.appendChild(el("p", "muted", ev.action === "block"
      ? "Görüş henüz üretilmedi." : "Specialist sadece engelleme olaylarını değerlendirir."));
  }

  // model names and the raw sensor window: folded, for whoever wants to check
  const hasEvidence = ev.evidence && typeof ev.evidence === "object";
  if (ev.explanation || an || hasEvidence) {
    fold(box, "tech", "Teknik ayrıntılar (model ve kanıt)", (d) => {
      if (ev.explanation) d.appendChild(el("p", "model", "Explainer: " + ev.explanation.model));
      if (an) d.appendChild(el("p", "model", "Specialist: " + an.model));
      if (hasEvidence) {
        d.appendChild(el("h4", null, "Kanıt (algılayıcı penceresi)"));
        const lines = Object.entries(ev.evidence).map(([k, v]) =>
          `${k}: ${v !== null && typeof v === "object" ? JSON.stringify(v) : String(v)}`);
        d.appendChild(el("pre", null, lines.join("\n")));
      }
    });
  }
}

// Which folds the reader has open. The page redraws every 5 s, so this keeps them open.
const openFolds = new Set();
function fold(parent, key, title, fill) {
  const d = el("details", "fold");
  d.appendChild(el("summary", null, title));
  fill(d);
  d.open = openFolds.has(key);
  d.addEventListener("toggle", () => { if (d.open) openFolds.add(key); else openFolds.delete(key); });
  parent.appendChild(d);
}

// Two plain sentences at the top of the detail: what happened, what was done.
const ATTACK_TR = {
  ssh_bruteforce: "tekrarlanan başarısız SSH parola denemeleri",
  port_scan: "port taraması", syn_flood: "SYN flood saldırısı", tripwire: "tuzak port erişimi",
  distributed_scan: "dağıtık tarama", arp_spoof: "ARP sahteciliği (MITM)", stealth_scan: "gizli tarama",
  icmp_flood: "ICMP flood saldırısı", udp_scan: "UDP taraması", udp_flood: "UDP flood saldırısı",
  slow_scan: "yavaş tarama", ack_scan: "ACK taraması", horizontal_scan: "yatay tarama",
};
function actionText(ev) {
  if (ev.mode === "dry-run" && ev.action === "block") return "engelleme önerisi";
  return ACTION_TR[ev.action] || ev.action;
}
function doneSentence(ev) {
  if (ev.mode === "dry-run") return "Simülasyon: güvenlik duvarı değiştirilmedi.";
  switch (ev.action) {
    case "block":
      return ev.duration_s === null || ev.duration_s === undefined
        ? "Saldırgan elle kaldırılana kadar engellendi."
        : `Saldırgan ${fmtDur(ev.duration_s)} süreyle engellendi.`;
    case "skip_already_blocked": return "Zaten engelli olduğu için yeni bir işlem yapılmadı.";
    case "skip_whitelist": return "Beyaz listede olduğu için engellenmedi.";
    case "log_only": return "Yalnızca kayıt alındı, engellenmedi.";
    case "unblock": return "Engel kaldırıldı.";
    case "block_failed": return "Engelleme başarısız oldu.";
    case "unblock_failed": return "Engel kaldırma başarısız oldu.";
    default: return ACTION_TR[ev.action] || ev.action;
  }
}
function summaryOf(ev) {
  const box = el("div", "summary");
  const line = (label, text) => {
    const p = el("p");
    p.appendChild(el("strong", null, label + " "));
    p.appendChild(document.createTextNode(text));
    box.appendChild(p);
  };
  if (ev.attack_type) {
    const risk = ev.risk ? ` (risk: ${RISK_TR[ev.risk] || ev.risk})` : "";
    line("Ne oldu:", `${ev.source_ip} adresinden ${ATTACK_TR[ev.attack_type] || ev.attack_type} tespit edildi${risk}.`);
  }
  line("Ne yapıldı:", doneSentence(ev));
  return box;
}

// ---------- main loop ----------
function render() {
  document.getElementById("c-active").textContent = state.summary.active_blocks;
  document.getElementById("c-active").closest(".card").classList.toggle("hot", state.summary.active_blocks > 0);
  document.getElementById("c-hour").textContent = state.summary.blocks_last_hour;
  document.getElementById("c-total").textContent = state.summary.total_events;
  document.getElementById("alarm-min").textContent = Math.round(state.limits.alarm_window_s / 60);
  const err = document.getElementById("error");
  err.hidden = state.ok;
  err.textContent = state.ok ? "" : state.error;
  renderDiagram();
  renderBlocked();
  renderEvents();
  renderDetail();
}

async function refresh() {
  const status = document.getElementById("status");
  try {
    const r = await fetch("/api/state", { cache: "no-store", credentials: "same-origin" });
    if (!r.ok) throw new Error("HTTP " + r.status);
    state = await r.json();
    const advice = document.getElementById("advice");
    advice.hidden = !state.advice;
    advice.textContent = state.advice
      ? `Analist önerisi · ${state.advice.ip} son dakika içinde üç ayrı pencerede en az ${state.advice.ports} farklı porta yöneldi. Trafiği inceleyin. Bu öneri engel uygulamaz.`
      : "";
    if (state.advice?.assessment) {
      advice.textContent += ` · LLM: ${state.advice.assessment} (${state.advice.ms} ms)`;
    }
    clockOffset = state.now * 1000 - Date.now();
    lastOk = Date.now();
    render();
    status.className = "status";
    status.textContent = "Son güncelleme: " + new Date().toLocaleTimeString("tr-TR") + " · her 5 sn";
  } catch (e) {
    status.className = "status stale";
    status.textContent = "Sunucuya ulaşılamadı" + (lastOk ? " · son veri " + new Date(lastOk).toLocaleTimeString("tr-TR") : "");
  }
}

refresh();
setInterval(refresh, REFRESH_MS);
setInterval(tick, 1000);
startLive();
requestAnimationFrame(frame);
