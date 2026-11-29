// Browser backend: reproduces the manual playback route.
// A headless Chromium (1) asks a resolver site for the direct stream URL of a
// YouTube video, then (2) plays that stream in a plain video document, seeks to
// each timestamp, and captures the frame with a canvas.
//
// The capture machinery (step 2) works from anywhere and is unit-tested against
// direct video URLs. The resolver step (step 1, y2mate.is) fails closed: the
// resolver page must name the requested video (matched against YouTube's own
// oEmbed title, fetched server-side) and the stream must cover the requested
// timestamps, or the request errors out instead of returning unverified frames.

import { chromium } from "playwright";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { AsyncLocalStorage } from "node:async_hooks";

// Capture slot (0..N-1) of the running capture; each slot gets its own engine CDP port.
const slotStore = new AsyncLocalStorage();
export const runInSlot = (slot, fn) => slotStore.run(slot, fn);

import dns from "node:dns/promises";
import dnsCb from "node:dns";
import http from "node:http";
import https from "node:https";
import zlib from "node:zlib";

// Request guard: every browser request (resolver page, ads, redirects, the
// resolved stream itself) is checked before it leaves the server. Private,
// loopback and non-http(s) targets are aborted, matching the server-side
// SSRF policy for direct URLs.
const PRIVATE_HOST_RE = /^(localhost|0\.0\.0\.0|::1|\[::1\]|.*\.(local|internal|lan))$|^(127|10|169\.254|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\./i;

// The first two octets decide every denied v4 range we track.
function isPrivateV4Parts(a, b) {
  return a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19));
}

// Expand an IPv6 literal (any compressed/dotted-tail spelling, optional zone
// id) to its eight 16-bit groups, or null when unparseable.
function expandV6Groups(ip) {
  ip = ip.split("%")[0];
  const groups = ip.split(":");
  const last = groups[groups.length - 1];
  if (last.includes(".")) {
    const p = last.split(".").map(Number);
    if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    groups[groups.length - 1] = ((p[0] << 8) | p[1]).toString(16);
    groups.push(((p[2] << 8) | p[3]).toString(16));
  }
  const zi = groups.indexOf("");
  let full;
  if (zi === -1) {
    if (groups.length !== 8) return null;
    full = groups;
  } else {
    const head = groups.slice(0, zi);
    const tail = groups.slice(zi + 1).filter((x) => x !== "");
    const missing = 8 - head.length - tail.length;
    if (missing < 1) return null;
    full = head.concat(Array(missing).fill("0"), tail);
  }
  const nums = full.map((x) => parseInt(x, 16));
  if (nums.some((n) => isNaN(n) || n < 0 || n > 0xffff)) return null;
  return nums;
}

function isPrivateIp(ip) {
  // WHATWG URL keeps the brackets on IPv6 hostnames; strip them so every
  // textual form of a special address is checked against the same rules.
  ip = ip.replace(/^\[|\]$/g, "");
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) return isPrivateV4Parts(Number(m[1]), Number(m[2]));
  if (!ip.includes(":")) return false; // plain hostname: DNS-checked elsewhere
  const g = expandV6Groups(ip.toLowerCase());
  if (!g) return true; // unparseable v6 literal: fail closed
  const [a, b, c, d, e, f, g6, h] = g;
  if (g.every((n) => n === 0)) return true;                                   // ::
  if (a === 0 && b === 0 && c === 0 && d === 0 && e === 0 && f === 0 && g6 === 0 && h === 1) return true; // ::1
  if (a === 0 && b === 0 && c === 0 && d === 0 && e === 0 && f === 0xffff)
    return isPrivateV4Parts((g6 >> 8) & 255, g6 & 255);                       // v4-mapped ::ffff:w.x.y.z (any spelling)
  if (a === 0 && b === 0 && c === 0 && d === 0 && e === 0 && f === 0) return true; // deprecated v4-compatible
  if (a === 0x2002) return true;                                              // 6to4 tunnels v4: deny outright
  if (a === 0x2001 && b === 0) return true;                                   // Teredo 2001:0::/32
  if (a === 0x2001 && b === 0x0db8) return true;                              // documentation range
  if (a === 0x64 && b === 0xff9b && c === 0 && d === 0 && e === 0 && f === 0)
    return isPrivateV4Parts((g6 >> 8) & 255, g6 & 255);                       // NAT64 64:ff9b::/96 embeds v4
  if (a === 0x64 && b === 0xff9b && c === 1) return true;                     // 64:ff9b:1::/48 local-use
  if ((a & 0xfe00) === 0xfc00) return true;                                   // ULA fc00::/7
  if ((a & 0xffc0) === 0xfe80) return true;                                   // link-local fe80::/10
  if ((a & 0xff00) === 0xff00) return true;                                   // multicast ff00::/8
  return false;
}

const dnsCache = new Map();
async function isBlockedHost(host) {
  host = host.toLowerCase();
  if (PRIVATE_HOST_RE.test(host) || isPrivateIp(host)) return true;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) return isPrivateIp(host);
  let addrs = dnsCache.get(host);
  if (addrs === undefined) {
    try {
      addrs = await dns.lookup(host, { all: true });
    } catch {
      addrs = [];
    }
    dnsCache.set(host, addrs);
  }
  return !addrs.length || addrs.some((a) => isPrivateIp(a.address));
}

// Per-response buffer caps for guardedRequest (bytes on the wire, and a
// decompression ceiling). Reels/short clips fit well under these; anything
// larger is refused instead of risking the single-flight process.
// Aggregate bound (all in-flight responses together, Node side): NET_BUF_MB (default 12; the 512 MiB full-server sweep survived 8, 12 and 16, and a 32 MB budget was OOM-killed) of buffered body bytes (wire bytes while
// downloading, decoded bytes after decompression) is held from first byte until the browser has taken the reply.
// A response that would pass the budget is paused (TCP backpressure, nothing dropped) and resumes when another finishes;
// it fails as buffer_budget after BUF_WAIT_MS, or at once if it alone is larger than the budget. A single response may be
// at most NET_BUF_MB (was 64 MB each, unbounded in sum). Decompression output is capped at the same size.
let NET_BUF_BYTES = Number(process.env.NET_BUF_MB || 12) * 1024 * 1024, BUF_WAIT_MS = 10_000, netBuf = 0, netBufPeak = 0, netBufPaused = 0, netBufRefused = 0, netBufPausedNow = 0, netBufPreempted = 0;
const bufWaiters = [];
// Unknown-length bodies grow as they arrive. To rule out circular hold-and-wait, growth waiters are served oldest first, and the
// oldest receiving stream (the leader) may preempt the youngest other unknown-length streams (they fail, named, memory freed at once)
// instead of waiting on them. The leader therefore always finishes; known-length streams hold full reservations and never wait on anyone.
const unkSet = new Set(); let unkSeq = 0; const growWaiters = [];
function bufDrain() {
  growWaiters.sort((a, b) => a.st.seq - b.st.seq);
  while (growWaiters.length && netBuf + growWaiters[0].g <= NET_BUF_BYTES) { const w = growWaiters.shift(); clearTimeout(w.t); w.go(); }
  while (!growWaiters.length && bufWaiters.length && netBuf + bufWaiters[0].need <= NET_BUF_BYTES) { const w = bufWaiters.shift(); clearTimeout(w.t); w.go(); }
}
const MAX_RESPONSE_BYTES = () => NET_BUF_BYTES;
const MAX_DECODED_BYTES = () => NET_BUF_BYTES;

// Connect-time validated HTTP transport. Every intercepted browser request is
// served through Node: the lookup hook validates the EXACT addresses Node is
// about to dial (fresh DNS per connection, no cache, fail closed on lookup
// error), so a redirect hop or a rebound hostname cannot reach a private
// address: validation happens on the dialed address itself. Redirects are
// followed manually so every hop is validated the same way.
// Limit how many sub-requests this server sends at once. On a small CPU share a burst of dozens of
// simultaneous TLS connections starves the event loop, so connections time out before they finish.
// Requests over the limit wait their turn (counted in the diagnostics); none is dropped or reordered away.
let NET_CAP = Number(process.env.NET_CAP || 8), CONNECT_ATTEMPT_MS = Number(process.env.CONNECT_ATTEMPT_MS ?? 3000), netInUse = 0; let QUEUE_MAX_MS = 25_000; const netWaiters = [];
// A request waits at most QUEUE_MAX_MS for a slot (under the 30 s request limit), and every request still waiting when its
// browser context closes (page done, deadline hit, browser killed) is released at once, so nothing piles up after a capture.
function netSlot(policy) {
  if (policy.closed) return Promise.resolve(false);
  if (netInUse < NET_CAP) { netInUse++; return Promise.resolve(true); }
  return new Promise((res) => {
    const w = { res, policy, t: setTimeout(() => { const k = netWaiters.indexOf(w); if (k >= 0) netWaiters.splice(k, 1); res(false); }, QUEUE_MAX_MS) };
    netWaiters.push(w);
  });
}
function netRelease() { const w = netWaiters.shift(); if (w) { clearTimeout(w.t); w.res(true); } else netInUse--; }
function netFlush(policy) { for (let k = netWaiters.length - 1; k >= 0; k--) if (netWaiters[k].policy === policy) { const [w] = netWaiters.splice(k, 1); clearTimeout(w.t); w.res(false); } }
function guardedRequest(url, { method = "GET", headers = {}, body = null, hops = 0, followRedirects = true, timing = null, ctl = null } = {}) {
  return new Promise((resolve, reject) => {
    const tStart = Date.now();
    let parsed;
    try { parsed = new URL(url); } catch { return reject(new Error("invalid URL")); }
    if (!/^https?:$/.test(parsed.protocol)) return reject(new Error("blocked scheme"));
    const host = parsed.hostname.toLowerCase();
    if (PRIVATE_HOST_RE.test(host) || isPrivateIp(host)) {
      return reject(new Error("private/loopback address"));
    }
    const lookup = (hostname, opts, cb) => {
      dnsCb.lookup(hostname, { all: true }, (err, addrs) => {
        if (err || !addrs || !addrs.length) return cb(err || new Error("dns lookup failed"));
        for (const a of addrs) {
          if (isPrivateIp(a.address)) return cb(new Error("resolves to a private address"));
        }
        // Node calls a custom lookup with opts.all=true and expects an array.
        if (opts && opts.all) return cb(null, addrs);
        cb(null, addrs[0].address, addrs[0].family);
      });
    };
    const mod = parsed.protocol === "https:" ? https : http;
    const reqHeaders = { ...headers };
    delete reqHeaders["accept-encoding"]; // ask for identity; decompress below if sent anyway
    const req = mod.request(parsed, { method, headers: reqHeaders, lookup, timeout: 30000, ...(CONNECT_ATTEMPT_MS ? { autoSelectFamilyAttemptTimeout: CONNECT_ATTEMPT_MS } : {}) }, (res) => {
      const status = res.statusCode || 0;
      if (timing) timing.firstByteMs = (timing.firstByteMs || 0) + (Date.now() - tStart - (timing._phaseMs || 0)); // wait for the first response byte, after connect (no URLs or hosts are kept)
      if (followRedirects && status >= 300 && status < 400 && res.headers.location) {
        res.resume();
        if (hops >= 5) return reject(new Error("too many redirects"));
        const next = new URL(res.headers.location, parsed).href;
        const m = status === 303 || ((status === 301 || status === 302) && method !== "GET" && method !== "HEAD") ? "GET" : method;
        const nextU = new URL(next);
        let h2 = headers;
        if (nextU.origin !== parsed.origin) { // never replay credentials to another origin
          h2 = { ...headers };
          for (const k of Object.keys(h2)) if (/^(cookie|authorization|proxy-authorization)$/i.test(k)) delete h2[k];
        }
        return resolve(guardedRequest(next, { method: m, headers: h2, body: m === "GET" ? null : body, hops: hops + 1, followRedirects, timing, ctl }));
      }
      const peer = res.socket && res.socket.remoteAddress;
      if (peer && isPrivateIp(peer)) {
        res.destroy();
        return reject(new Error("connected peer is a private address"));
      }
      res.on("error", reject);
      let total = 0, held = 0, ended = false, pw = null, gw = null, fixed = null, off = 0, known = false;
      const chunks = [];
      // Memory policy, all of it before a byte is buffered, so no stream ever holds memory while waiting for another:
      //  - known length (no content-encoding): reserve the whole length first (all-or-nothing, first come first served), read
      //    straight into one preallocated buffer (no concat copy). Waits paused, holding nothing; fails as buffer_budget_wait after BUF_WAIT_MS.
      //  - unknown length or compressed: reserve a 2 MB start (2x covers the concat copy), then grow as bytes arrive, charging 2x.
      //    Growth never waits: if the budget is not there the stream fails at once as buffer_budget_growth (named, never a stall).
      //  - decompression output must fit in what is free; held memory is released after the browser has taken the reply.
      const release = () => { if (held) { netBuf -= held; held = 0; bufDrain(); } };
      const cl = /^\d+$/.test(String(res.headers["content-length"] || "")) ? Number(res.headers["content-length"]) : 0, enc0 = String(res.headers["content-encoding"] || "").toLowerCase();
      known = cl > 0 && !enc0;
      const need = known ? cl : 2 * 1048576;
      if (need > NET_BUF_BYTES) { netBufRefused++; res.destroy(new Error("response too large (over the buffer budget)")); return; }
      res.pause();
      const st = { seq: 0, abort: null };
      const take = () => { netBuf += need; held = need; if (known) fixed = Buffer.allocUnsafe(cl); else { st.seq = ++unkSeq; st.abort = () => { netBufPreempted++; netBufRefused++; release(); res.destroy(new Error("memory budget preempted: an older unknown-length body needed the room")); }; unkSet.add(st); } if (netBuf > netBufPeak) netBufPeak = netBuf; };
      if (!bufWaiters.length && netBuf + need <= NET_BUF_BYTES) { take(); res.resume(); }
      else {
        netBufPaused++; netBufPausedNow++;
        const w = { need, t: setTimeout(() => { const k = bufWaiters.indexOf(w); if (k >= 0) { bufWaiters.splice(k, 1); netBufPausedNow--; } pw = null; netBufRefused++; res.destroy(new Error("memory budget wait limit")); }, BUF_WAIT_MS), go: () => { netBufPausedNow--; pw = null; take(); if (!res.destroyed) res.resume(); } };
        pw = w; bufWaiters.push(w);
      }
      res.on("close", () => { unkSet.delete(st); if (gw) { const k = growWaiters.indexOf(gw); if (k >= 0) { growWaiters.splice(k, 1); netBufPausedNow--; } clearTimeout(gw.t); gw = null; } if (pw) { const k = bufWaiters.indexOf(pw); if (k >= 0) { bufWaiters.splice(k, 1); netBufPausedNow--; } clearTimeout(pw.t); pw = null; } if (!ended) release(); });
      res.on("data", (c) => {
        total += c.length;
        if (fixed) {
          if (total <= cl) { c.copy(fixed, off); off += c.length; return; }
          chunks.push(fixed.subarray(0, off)); fixed = null; known = false; // longer than announced: carry on as an unknown-length body
          netBuf -= need; held = 0; const g = 2 * (total - c.length); if (netBuf + g > NET_BUF_BYTES) { netBufRefused++; res.destroy(new Error("memory budget exhausted while receiving an unknown-length body")); return; } netBuf += g; held = g;
        }
        if (total > MAX_RESPONSE_BYTES()) { netBufRefused++; res.destroy(new Error("response too large (over the buffer budget)")); return; }
        chunks.push(c);
        const want = 2 * total;
        if (want > held) {
          const g = want - held;
          const grant = () => { netBuf += g; held += g; if (netBuf > netBufPeak) netBufPeak = netBuf; };
          if (!growWaiters.length && netBuf + g <= NET_BUF_BYTES) grant();
          else {
            const leader = ![...unkSet].some((o) => o.seq < st.seq);
            if (leader) { while (netBuf + g > NET_BUF_BYTES) { let y = null; for (const o of unkSet) if (o !== st && o.abort && (!y || o.seq > y.seq)) y = o; if (!y) break; unkSet.delete(y); y.abort(); } }
            if ((leader || !growWaiters.length) && netBuf + g <= NET_BUF_BYTES) grant();
            else {
              netBufPaused++; netBufPausedNow++; res.pause();
              const w = { st, g, t: setTimeout(() => { const k = growWaiters.indexOf(w); if (k >= 0) { growWaiters.splice(k, 1); netBufPausedNow--; } gw = null; netBufRefused++; res.destroy(new Error("memory budget wait limit")); }, BUF_WAIT_MS), go: () => { netBufPausedNow--; gw = null; grant(); if (!res.destroyed) res.resume(); } };
              gw = w; growWaiters.push(w);
            }
          }
        }
      });
      res.on("end", () => {
        ended = true; unkSet.delete(st);
        let buf = fixed ? (off === cl ? fixed : fixed.subarray(0, off)) : Buffer.concat(chunks); chunks.length = 0; fixed = null;
        const enc = String(res.headers["content-encoding"] || "").toLowerCase();
        const tDec = Date.now(); if (timing) timing.wireBytes = (timing.wireBytes || 0) + buf.length;
        try {
          const mo = Math.max(1, NET_BUF_BYTES - netBuf); // the decoded copy must fit in what is free right now
          if (enc === "gzip") buf = zlib.gunzipSync(buf, { maxOutputLength: mo });
          else if (enc === "deflate") buf = zlib.inflateSync(buf, { maxOutputLength: mo });
          else if (enc === "br") buf = zlib.brotliDecompressSync(buf, { maxOutputLength: mo });
        } catch (de) { if (de && de.code === "ERR_BUFFER_TOO_LARGE") { release(); netBufRefused++; return reject(new Error("response too large (decoded, over the buffer budget)")); } /* otherwise pass through undecoded */ }
        { const d = buf.length - held; netBuf += d; held += d; if (netBuf > netBufPeak) netBufPeak = netBuf; bufDrain(); } // after decoding, hold the decoded size only
        if (timing) { timing.decodeMs = (timing.decodeMs || 0) + (Date.now() - tDec); timing.decodedBytes = (timing.decodedBytes || 0) + buf.length; }
        const headersOut = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (!/^(content-encoding|content-length|transfer-encoding|connection)$/i.test(k)) headersOut[k] = Array.isArray(v) ? v.join("\n") : v; // set-cookie: Playwright fulfill wants one newline-joined value
        }
        resolve({ status, headers: headersOut, body: buf, finalUrl: parsed.href, release });
      });
    });
    if (timing) {
      req.on("socket", (sock) => {
        if (!sock.connecting) { timing.reused = (timing.reused || 0) + 1; return; } // a kept-alive connection: nothing to time (and no listeners to leave behind)
        const tS = Date.now(); let tL = null, tC = null;
        sock.once("lookup", () => { tL = Date.now(); timing.dnsMs = (timing.dnsMs || 0) + (tL - tS); });
        sock.once("connect", () => { tC = Date.now(); timing.connectMs = (timing.connectMs || 0) + (tC - (tL || tS)); });
        sock.once("secureConnect", () => { const tT = Date.now(); timing.tlsMs = (timing.tlsMs || 0) + (tT - (tC || tS)); timing._phaseMs = (timing._phaseMs || 0) + (tT - tS); });
        timing.sockets = (timing.sockets || 0) + 1;
      });
    }
    if (ctl) { if (ctl.dead) { process.nextTick(() => req.destroy(new Error("page closed"))); } ctl.destroy = () => req.destroy(new Error("page closed")); }
    req.on("timeout", () => req.destroy(new Error("request timeout")));
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

// Network egress guard for every browsing context this server uses. All page
// requests (document, subresources, media, XHR/fetch, beacons, prefetch) are
// intercepted and served through guardedRequest above; anything the guard
// rejects is aborted fail-closed. Escape paths that bypass HTTP interception
// are disabled: service workers (registration stubbed), WebSocket, WebTransport
// and RTCPeerConnection (constructors stubbed) - none are needed to render a
// page for capture, and their targets cannot be validated from here.
// Effect policy (enforced here, below every click/type/submit/script): a browsing session sends only
// GET/HEAD. POST/PUT/PATCH/DELETE (forms, fetch, XHR, beacons) are aborted and counted. The only exception is the
// login POST of a saved-login submit (credential surface, off by default), opened per submit by doSubmit.
// GET requests whose path names an account/state-changing action are aborted as defense in depth (heuristic).
// GET is not guaranteed side-effect free on every site; this removes the structural write channel, not every risk.
export const effectPolicies = new WeakMap();
const GET_EFFECT_SRC = /(log-?out|sign-?out)|(^|[\/_.-])(unsubscribe|delete|remove|checkout|add-?to-?cart|place-?order|confirm|approve|authorize|follow|unfollow|like|vote|subscribe|donate|purchase|buy)([\/_.?=&-]|$)/i;
// Engine path (Obscura): the engine does SSRF in-process; this route only decides allow/abort and then lets the
// engine continue the request itself (no fulfill, so nothing is re-served).
// Site = registrable-domain approximation (last two labels, three for common two-level suffixes such as co.uk).
// Pinning limits where a state-changing GET could land (the site the caller named); it does NOT make GET safe on that site.
export function siteOf(host) {
  const h = String(host || "").toLowerCase().replace(/\.$/, ""); const p = h.split(".");
  if (p.length <= 2) return h;
  const sl = /^(co|com|org|net|gov|ac|edu)$/.test(p[p.length - 2]) && p[p.length - 1].length === 2;
  return p.slice(sl ? -3 : -2).join(".");
}
export function siteAllowed(host, list) {
  const h = String(host || "").toLowerCase();
  return (list || []).some((x) => { const s = String(x).toLowerCase().replace(/^\*?\./, ""); return h === s || h.endsWith("." + s); });
}
export async function installEffectPolicy(ctx, { pinUrl = null, allowedSites = null } = {}) {
  let pinSite = null; try { if (pinUrl) pinSite = siteOf(new URL(pinUrl).hostname); } catch {}
  const policy = { allowPost: false, blocked: 0, blockedGet: 0, blockedNav: 0, samples: [], pinSite, allowedSites };
  effectPolicies.set(ctx, policy);
  await ctx.route("**/*", async (route) => {
    try {
      const req = route.request();
      const method = req.method();
      let pu; try { pu = new URL(req.url()); } catch {}
      if (method !== "GET" && method !== "HEAD" && !(method === "POST" && policy.allowPost)) { policy.blocked++; if (policy.samples.length < 3 && pu) policy.samples.push(method + " " + pu.hostname); return await route.abort(); }
      let isNav = false, isTopNav = false; try { isNav = req.isNavigationRequest(); isTopNav = isNav && !req.frame().parentFrame(); } catch {}
      // The address keyword check applies to page navigations only (what the user or a click opens), not to the hundreds of subresource URLs a page loads.
      if (isNav && method !== "POST" && pu && GET_EFFECT_SRC.test(pu.pathname + pu.search)) { policy.blockedGet++; if (policy.samples.length < 3) policy.samples.push("GET " + pu.hostname + pu.pathname.slice(0, 40)); return await route.abort(); }
      if (isTopNav && pu) {
        if (pinSite && siteOf(pu.hostname) !== pinSite) { policy.blockedNav++; if (policy.samples.length < 3) policy.samples.push("NAV " + pu.hostname); return await route.abort(); }
        if (allowedSites && !siteAllowed(pu.hostname, allowedSites)) { policy.blockedNav++; if (policy.samples.length < 3) policy.samples.push("NAV(allowlist) " + pu.hostname); return await route.abort(); }
      }
      await route.continue();
    } catch { await route.abort().catch(() => {}); }
  });
}
const TRACKER_RE = /^https?:\/\/([^/]*\.)?(google-analytics\.com|googletagmanager\.com|doubleclick\.net|googlesyndication\.com|googleadservices\.com|adservice\.google\.[a-z.]+|facebook\.net|connect\.facebook\.com|hotjar\.(com|io)|segment\.(io|com)|fullstory\.com|clarity\.ms|sentry\.io|datadoghq\.com|newrelic\.com|nr-data\.net|bat\.bing\.com|ads-twitter\.com|analytics\.tiktok\.com|snap\.licdn\.com|px\.ads\.linkedin\.com|criteo\.(com|net)|taboola\.com|outbrain\.com|adnxs\.com|scorecardresearch\.com|quantserve\.com|amplitude\.com|mixpanel\.com|intercom\.io|onetrust\.com|cookielaw\.org|trustarc\.com|optimizely\.com|braze\.com|tiktokw\.us)\//i;
// Network timing summary for one browser context (no URLs or host names are kept, only counts and milliseconds).
function newNetStats() { return { n: 0, ok: 0, fail: 0, cats: {}, dnsMs: 0, connectMs: 0, tlsMs: 0, firstByteMs: 0, decodeMs: 0, totalMs: 0, totalMax: 0, slow10s: 0, wireBytes: 0, decodedBytes: 0, sockets: 0, prepMs: 0, prepMax: 0, fulfillMs: 0, fulfillMax: 0, status: {}, reused: 0, queued: 0, queuedMs: 0, queuedMax: 0, fulfillFail: 0, inflight: 0, inflightMax: 0 }; }
const ERR_TOKEN = /^[A-Z][A-Z0-9_]{2,40}$/;
// Category for a failed sub-request. Only fixed words or an error CODE token (like ECONNRESET) are
// ever kept: never a URL, host name or message text.
export function netErrCat(e) {
  const code = e && typeof e.code === "string" && ERR_TOKEN.test(e.code) ? e.code : null;
  const innerAll = e && Array.isArray(e.errors) ? e.errors.map((x) => (x && typeof x.code === "string" && ERR_TOKEN.test(x.code) ? x.code : null)).filter(Boolean) : [];
  const inner = innerAll.includes("ETIMEDOUT") ? "ETIMEDOUT" : innerAll[0] || null;
  const msg = String((e && e.message) || "");
  if (/request timeout/i.test(msg)) return "idle_timeout_30s"; // no data for 30 s on an open connection
  if (/queue wait limit/i.test(msg)) return "queue_wait_limit";
  if (/page closed while waiting/i.test(msg)) return "page_closed_in_queue";
  if (/page closed/i.test(msg)) return "page_closed_in_flight";
  if (/private|loopback/i.test(msg)) return "blocked_private";
  if (/memory budget wait limit/i.test(msg)) return "buffer_budget_wait";
  if (/memory budget preempted/i.test(msg)) return "buffer_budget_preempted";
  if (/memory budget exhausted/i.test(msg)) return "buffer_budget_growth";
  if (/too large/i.test(msg)) return "too_large";
  if (/too many redirects/i.test(msg)) return "redirects";
  if (/blocked scheme|invalid URL/i.test(msg)) return "bad_url";
  if (/dns lookup failed/i.test(msg)) return "dns";
  const c = code || inner;
  if (c) {
    if (/^(ENOTFOUND|EAI_\w+)$/.test(c)) return "dns";
    if (/^(ECONNRESET|EPIPE|ECONNABORTED)$/.test(c)) return "reset";
    if (c === "ETIMEDOUT") return "connect_timeout"; // a connection attempt (per address) ran out of time
    if (c === "ESOCKETTIMEDOUT") return "idle_timeout_30s";
    if (/^(ECONNREFUSED|EHOSTUNREACH|ENETUNREACH|ENETDOWN)$/.test(c)) return "unreachable";
    if (/CERT|SSL|TLS|SELF_SIGNED|ALTNAME/.test(c)) return "tls";
    if (/^HPE_/.test(c)) return "http_parse";
    if (/^ERR_(INVALID_|UNESCAPED)/.test(c)) return "bad_request";
    return "code " + c + (code ? "" : " (inside a multi-address failure)");
  }
  if (/socket hang up|aborted/i.test(msg)) return "reset";
  return "no code";
}
function recordNet(st, tm, totalMs, err, status) {
  st.n++; st.totalMs += totalMs; st.totalMax = Math.max(st.totalMax, totalMs); if (totalMs > 10000) st.slow10s++;
  for (const k of ["dnsMs", "connectMs", "tlsMs", "firstByteMs", "decodeMs", "wireBytes", "decodedBytes", "sockets", "reused"]) st[k] += tm[k] || 0;
  if (err) { st.fail++; const c = netErrCat(err); st.cats[c] = (st.cats[c] || 0) + 1; if (c === "connect_timeout") { st.ctMin = Math.min(st.ctMin == null ? Infinity : st.ctMin, totalMs); st.ctMax = Math.max(st.ctMax || 0, totalMs); } } else { st.ok++; const sc = status >= 200 && status < 600 ? Math.floor(status / 100) + "xx" : "other"; st.status[sc] = (st.status[sc] || 0) + 1; if (status === 403 || status === 429) st.status[status] = (st.status[status] || 0) + 1; }
}
export function bufStats() { return { budgetMB: Math.round(NET_BUF_BYTES / 1048576), peakMB: +(netBufPeak / 1048576).toFixed(1), nowMB: +(netBuf / 1048576).toFixed(1), paused: netBufPaused, pausedNow: netBufPausedNow, refused: netBufRefused, preempted: netBufPreempted }; }
export function netStatsLine(st) {
  if (!st || !st.n) return null;
  const avg = (v) => Math.round(v / Math.max(1, st.n));
  const cats = Object.entries(st.cats).map(([k, v]) => `${k} ${v}`).join(", ");
  return `network (through this server): ${st.n} requests, ${st.ok} ok, ${st.fail} failed${cats ? " (" + cats + ")" : ""}${st.ctMax != null ? " [connection timeouts ended after " + st.ctMin + " to " + st.ctMax + " ms]" : ""}; replies by status: ${Object.entries(st.status || {}).map(([k, v]) => `${k} ${v}`).join(", ") || "none"}; ${st.fulfillFail || 0} hand-offs to the browser failed (it had already dropped the request); ${st.reused || 0} of ${st.n} reused a kept-alive connection; most requests in flight at once ${st.inflightMax || 0}; ${st.queued || 0} waited for a free slot (avg ${Math.round(st.queuedMs / Math.max(1, st.n))} ms per request, max ${st.queuedMax || 0}); avg ms per request: dns ${avg(st.dnsMs)}, connect ${avg(st.connectMs)}, tls ${avg(st.tlsMs)}, first byte ${avg(st.firstByteMs)}, decompress ${avg(st.decodeMs)}, total ${avg(st.totalMs)} (slowest ${st.totalMax}, over 10 s: ${st.slow10s}); hand-off to browser avg ${avg(st.fulfillMs)} (max ${st.fulfillMax}), wait before send avg ${avg(st.prepMs)} (max ${st.prepMax}); ${Math.round(st.wireBytes / 1024)} KB on the wire, ${Math.round(st.decodedBytes / 1024)} KB decoded; buffer budget ${bufStats().budgetMB} MB, peak held ${bufStats().peakMB} MB, ${bufStats().paused} streams paused, ${bufStats().refused} refused (${bufStats().preempted} preempted)`;
}

export async function guardContext(ctx) {
  const policy = { allowPost: false, blocked: 0, blockedGet: 0, blockedNav: 0, samples: [], pinSite: null, allowedSites: null, active: new Set() };
  effectPolicies.set(ctx, policy);
  try { ctx.once("close", () => { policy.closed = true; netFlush(policy); for (const c of policy.active) { c.dead = true; try { c.destroy && c.destroy(); } catch { /* already gone */ } } }); } catch { /* context without events */ }
  await ctx.addInitScript(() => {
    // Fail closed WITHOUT crashing the page: sockets never connect (they report an
    // error and close, like an unreachable server), so apps that probe them keep
    // rendering. Their targets still cannot be validated, so no data flows.
    const deny = () => { throw new Error("disabled by network policy"); };
    try {
      const mkSock = (name) => {
        const C = function (url) {
          const t = new EventTarget();
          const self = Object.create(C.prototype);
          const fire = (type) => { const e = new Event(type); try { self["on" + type] && self["on" + type](e); } catch {} t.dispatchEvent(e); };
          self.addEventListener = (...a) => t.addEventListener(...a);
          self.removeEventListener = (...a) => t.removeEventListener(...a);
          self.dispatchEvent = (e) => t.dispatchEvent(e);
          self.url = String(url); self.readyState = 0; self.bufferedAmount = 0; self.protocol = ""; self.extensions = ""; self.binaryType = "blob";
          self.send = () => { throw new Error("InvalidStateError: socket is not open"); };
          self.close = () => {};
          setTimeout(() => { self.readyState = 3; fire("error"); fire("close"); }, 0);
          return self;
        };
        C.CONNECTING = 0; C.OPEN = 1; C.CLOSING = 2; C.CLOSED = 3;
        Object.defineProperty(C, "name", { value: name });
        return C;
      };
      window.WebSocket = mkSock("WebSocket");
      window.WebTransport = function () { deny(); };
      window.RTCPeerConnection = function () { deny(); };
      if (navigator.serviceWorker) {
        // Present but inert: registration is refused, nothing is ever controlled.
        const sw = {
          controller: null,
          ready: new Promise(() => {}),
          register: () => Promise.reject(new DOMException("disabled by network policy", "SecurityError")),
          getRegistration: () => Promise.resolve(undefined),
          getRegistrations: () => Promise.resolve([]),
          addEventListener() {}, removeEventListener() {}, startMessages() {},
        };
        Object.defineProperty(navigator, "serviceWorker", { get: () => sw });
      }
    } catch {}
  });
  await ctx.route("**/*", async (route) => {
    try {
      const tRoute0 = Date.now();
      const req = route.request();
      const method = req.method();
      if (!["GET", "POST", "HEAD"].includes(method)) { policy.blocked++; return route.abort(); }
      if (method === "POST" && !policy.allowPost) { policy.blocked++; if (policy.samples.length < 3) { try { policy.samples.push("POST " + new URL(req.url()).hostname); } catch {} } return route.abort(); }
      let isNav = false, isTopNav = false; try { isNav = req.isNavigationRequest(); isTopNav = isNav && !req.frame().parentFrame(); } catch {}
      // Same rules as installEffectPolicy (the Obscura path): address keywords on navigations only; same-site pin and per-key allowlist on top-level navigations.
      if (isNav && method !== "POST") { let pu; try { pu = new URL(req.url()); } catch {} if (pu && GET_EFFECT_SRC.test(pu.pathname + pu.search)) { policy.blockedGet++; if (policy.samples.length < 3) policy.samples.push("GET " + pu.hostname + pu.pathname.slice(0, 40)); return route.abort(); } }
      const navBlocked = (hostname) => {
        if (policy.pinSite && siteOf(hostname) !== policy.pinSite) return "NAV " + hostname;
        if (policy.allowedSites && !siteAllowed(hostname, policy.allowedSites)) return "NAV(allowlist) " + hostname;
        return null;
      };
      if (isTopNav) { let pu; try { pu = new URL(req.url()); } catch {} const nb = pu && navBlocked(pu.hostname); if (nb) { policy.blockedNav++; if (policy.samples.length < 3) policy.samples.push(nb); return route.abort(); } }
      const headers = {};
      for (const [k, v] of Object.entries(await req.allHeaders())) { // allHeaders includes cookie/origin-security headers that headers() omits
        if (!/^(host|connection|content-length|accept-encoding|te|trailer|upgrade)$/i.test(k)) headers[k] = v;
      }
      const url0 = req.url();
      // Page-shot memory diet: skip ad/analytics/tracking beacons (never part of what a
      // user wants to see) so a heavy page does not spend the small RAM budget on them.
      if (ctx.__skipTrackers && TRACKER_RE.test(url0)) return route.abort();
      const netStat = policy.net || (policy.net = newNetStats());
      const tq0 = Date.now(); const gotSlot = await netSlot(policy);
      if (!gotSlot) { recordNet(netStat, {}, Date.now() - tq0, Object.assign(new Error(policy.closed ? "page closed while waiting" : "queue wait limit"), {})); return route.abort(); }
      let slotHeld = true; const ctl = { dead: false }; policy.active.add(ctl); const t0 = Date.now(); netStat.queuedMs += t0 - tq0; netStat.queuedMax = Math.max(netStat.queuedMax, t0 - tq0); if (t0 > tq0) netStat.queued++;
      const tm = {}; netStat.prepMs += tq0 - tRoute0; netStat.prepMax = Math.max(netStat.prepMax, tq0 - tRoute0);
      let r;
      netStat.inflight++; netStat.inflightMax = Math.max(netStat.inflightMax, netStat.inflight);
      try { r = await guardedRequest(url0, {
        method,
        headers,
        body: req.postDataBuffer() || undefined,
        timing: tm, ctl,
        // Redirects are followed inside guardedRequest: Playwright does NOT route a hop that
        // follows a fulfilled 3xx (verified: a public redirector pointing at 127.0.0.1 reached
        // the loopback service), so only connect-time-validated manual hops are safe.
        // Cookie/Authorization are dropped when a hop changes origin.
        followRedirects: true,
      }); } catch (e) { recordNet(netStat, tm, Date.now() - t0, e); throw e; } finally { policy.active.delete(ctl); netStat.inflight--; if (slotHeld) { slotHeld = false; netRelease(); } }
      recordNet(netStat, tm, Date.now() - t0, null, r.status);
      if (isTopNav && r.finalUrl) { let fu; try { fu = new URL(r.finalUrl); } catch {} const nb = fu && navBlocked(fu.hostname); if (nb) { r.release && r.release(); policy.blockedNav++; if (policy.samples.length < 3) policy.samples.push(nb + " (redirect)"); return route.abort(); } } // redirects are followed inside guardedRequest, so check where the chain ended
      if (process.env.GUARD_LOG) console.error(`[guard] ${method} ${url0.slice(0, 90)} -> ${r.status} ${r.body.length}b ${Date.now() - t0}ms`);
      { const tf = Date.now(); try { await route.fulfill({ status: r.status, headers: r.headers, body: r.body }); } catch (fe) { netStat.fulfillFail++; throw fe; } finally { r.release && r.release(); } netStat.fulfillMs += Date.now() - tf; netStat.fulfillMax = Math.max(netStat.fulfillMax, Date.now() - tf); }
    } catch (err) {
      if (process.env.GUARD_LOG) console.error(`[guard] ABORT ${route.request().url().slice(0, 90)}: ${String((err && err.message) || err).slice(0, 120)}`);
      await route.abort().catch(() => {});
    }
  });
}


const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";


// Process tree under rootPid from /proc (Linux): the pids (root first, then descendants) and their total resident memory (kB).
// Returns { pids: [], rssKb: 0 } if the root is gone.
export async function procTree(rootPid) {
  const fs = await import("node:fs/promises");
  let names;
  try { names = (await fs.readdir("/proc")).filter((n) => /^\d+$/.test(n)); } catch { return { pids: [], rssKb: 0 }; }
  const kids = new Map(); const rss = new Map();
  await Promise.all(names.map(async (n) => {
    try {
      const st = await fs.readFile(`/proc/${n}/status`, "utf8");
      const pp = /PPid:\s+(\d+)/.exec(st); const r = /VmRSS:\s+(\d+) kB/.exec(st);
      const ppid = pp ? Number(pp[1]) : 0;
      if (!kids.has(ppid)) kids.set(ppid, []);
      kids.get(ppid).push(Number(n));
      rss.set(Number(n), r ? Number(r[1]) : 0);
    } catch {}
  }));
  if (!rss.has(rootPid)) return { pids: [], rssKb: 0 };
  let total = 0; const pids = []; const stack = [rootPid]; const seen = new Set();
  while (stack.length) { const p = stack.pop(); if (seen.has(p)) continue; seen.add(p); pids.push(p); total += rss.get(p) || 0; for (const c of kids.get(p) || []) stack.push(c); }
  return { pids, rssKb: total };
}
export async function treeRssKb(rootPid) { return (await procTree(rootPid)).rssKb; }
// SIGKILL a process and everything under it (descendants first, so none is re-parented and missed). Returns how many pids were signalled.
export async function killTree(rootPid) {
  const { pids } = await procTree(rootPid);
  for (const p of pids.slice().reverse()) { try { process.kill(p, "SIGKILL"); } catch {} }
  return pids.length;
}

// A page that answers with an HTTP error is still screenshot-able; say so plainly so an error page is never mistaken
// for the requested content.
export function httpStatusWarning(status) {
  if (status == null || status < 400) return null;
  return `WARNING: the main page answered HTTP ${status} (an error). The screenshot shows the site's error page, not the content you asked for.`;
}

// Optional resolver-only backend: Obscura engine (https://github.com/h4ckf0r0day/obscura),
// used ONLY to run the resolver page flow (no media playback needed - the frame
// decode still happens in ffmpeg from the resolved stream URL). Enabled with
// OBSCURA=1. Its --stealth mode works at the TLS/HTTP layer instead of JS spoofing.
async function withObscura(fn, { maxMs = 240_000 } = {}) {
  const { spawn } = await import("node:child_process");
  const port = 9222 + (slotStore.getStore() ?? 0);
  const proc = spawn("obscura", ["serve", "--port", String(port), "--stealth"], {
    stdio: ["ignore", "ignore", "pipe"],
  });
  proc.stderr.on("data", (d) =>
    console.error("[obscura]", String(d).slice(0, 300))
  );
  // Wait for the CDP endpoint (loopback only, so no CDP token is required).
  const startDeadline = Date.now() + 20_000;
  let ready = false;
  while (Date.now() < startDeadline) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/json/version`);
      if (r.ok) { ready = true; break; }
    } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  if (!ready) {
    proc.kill("SIGKILL");
    throw new Error("obscura CDP endpoint did not come up in 20s");
  }
  // Memory guard. On a 512 MB instance one image-heavy page can push the engine past ~450 MB; the kernel OOM killer
  // then takes the whole Node server down (measured in CI). Stop only the engine, early, and report it truthfully.
  const memLimitMb = Number(process.env.EYE_MEM_GUARD_MB || 470);
  let memTripped = 0;
  let watchBusy = false; let watchStopped = false;
  const memWatch = setInterval(async () => {
    if (watchBusy || watchStopped) return; // never overlap ticks, never act after cleanup began
    watchBusy = true;
    try {
      const engineKb = await treeRssKb(proc.pid);
      if (!engineKb || watchStopped) return;
      const totalMb = Math.round(engineKb / 1024 + process.memoryUsage().rss / 1048576);
      if (totalMb >= memLimitMb && !memTripped) {
        memTripped = totalMb;
        console.error(`[vfmcp] memory guard: engine+server ${totalMb} MB >= ${memLimitMb} MB, stopping the engine and its child processes`);
        await killTree(proc.pid);
      }
    } catch {} finally { watchBusy = false; }
  }, 250);
  memWatch.unref?.();
  const browser = await chromium.connectOverCDP(`ws://127.0.0.1:${port}`).catch(async (e) => { watchStopped = true; clearInterval(memWatch); await killTree(proc.pid); proc.kill("SIGKILL"); throw e; });
  const killer = setTimeout(() => {
    console.error("[vfmcp] hard deadline hit, force-closing obscura session");
    browser.close().catch(() => {});
  }, maxMs);
  killer.unref?.();
  try {
    const ctx = browser.contexts()[0] || (await browser.newContext());
    // SSRF enforcement for the engine path lives IN the engine: obscura-net
    // routes every request (documents, subresources, media, each redirect hop)
    // through clients built with SsrfGuardResolver (connect-time DNS
    // validation) and validate_url, sharing the obscura-ssrf deny-set; it is
    // ON by default (we never pass --allow-private-network). Verified
    // empirically 2026-11-25: navigation and media-decode fetches to loopback
    // score zero hits, while reel playback advances (6.6s -> 9.2s).
    // Playwright route interception is NOT installed here: fulfilled responses
    // stall the engine's media pipeline (readyState 1, verified), and
    // route.fetch times out over this CDP link. No init-script stubs here either:
    // they break Instagram's player boot (verified 2026-11-25 - the <video>
    // never mounts when WebSocket is stubbed), and the engine showed zero
    // network egress on the WebSocket path (matrix8: onopen fired with no
    // connection reaching the listener), so stubs buy nothing on this backend.
    // Stock-Chromium contexts get them via guardContext, where real WS/RTC
    // stacks exist.
    return await fn(ctx);
  } catch (e) {
    if (memTripped) {
      throw new Error(
        `page too heavy for this server's memory limit: the page engine was stopped at about ${memTripped} MB (engine + server) to keep the service alive, so nothing was captured. ` +
        "Any requested actions were NOT replayed and may have partly run; page state is unknown. Try a lighter page, fewer images, or a server with more memory."
      );
    }
    throw e;
  } finally {
    watchStopped = true;
    clearInterval(memWatch);
    clearTimeout(killer);
    await browser.close().catch(() => {});
    await killTree(proc.pid); // children too, so nothing outlives the call
    proc.kill("SIGKILL");
    // Wait for the engine to actually exit and release its CDP port, or the next
    // single-flight call fails with "address already in use" / CDP timeout.
    await new Promise((res) => {
      if (proc.exitCode !== null || proc.signalCode !== null) return res(); // already gone (e.g. stopped by the memory guard)
      const t = setTimeout(res, 5000);
      proc.once("exit", () => { clearTimeout(t); res(); });
    });
    const portDeadline = Date.now() + 5000;
    while (Date.now() < portDeadline) {
      try {
        await fetch(`http://127.0.0.1:${port}/json/version`);
        await new Promise((r) => setTimeout(r, 300));
      } catch {
        break; // connection refused: port is free
      }
    }
  }
}


// ---- Chromium page-shot memory guard (Render free tier is 512 MB) ----
// One Chromium page-shot at a time (a second would double the footprint), and a watchdog
// that reads the real browser process tree from /proc: past SOFT it stops scrolling and
// captures what is loaded (reported as partial), past HARD (off by default) it force-closes the browser; the container memory limit is the real bound.
const PAGESHOT_SOFT_MB = Number(process.env.PAGESHOT_SOFT_MB || 330);
const PAGESHOT_HARD_MB = Number(process.env.PAGESHOT_HARD_MB || 0); // 0 = off: CI showed the 512 MiB cgroup itself is the real bound (OOM kills the Chromium renderer, server survives)
let heavyTail = Promise.resolve();
function withHeavyLock(fn) {
  const run = heavyTail.then(fn, fn);
  heavyTail = run.then(() => {}, () => {});
  return run;
}
// Whole-container accounting (cgroup v2, then v1): charged memory minus inactive file cache, against the cgroup limit.
// Returns null when there is no readable cgroup limit (then only the browser-private measure applies).
const CONTAINER_SOFT_FRAC = Number(process.env.PAGESHOT_CONTAINER_SOFT_FRAC || 0.78);
function containerMem() {
  const rd = (f) => { try { return fs.readFileSync(f, "utf8"); } catch { return null; } };
  let cur = rd("/sys/fs/cgroup/memory.current"), lim = rd("/sys/fs/cgroup/memory.max"), st = rd("/sys/fs/cgroup/memory.stat"), src = "cgroup v2", key = "inactive_file";
  if (cur === null) { cur = rd("/sys/fs/cgroup/memory/memory.usage_in_bytes"); lim = rd("/sys/fs/cgroup/memory/memory.limit_in_bytes"); st = rd("/sys/fs/cgroup/memory/memory.stat"); src = "cgroup v1"; key = "total_inactive_file"; }
  if (cur === null) return null;
  const limB = Number(String(lim || "").trim()); // "max" -> NaN
  if (!Number.isFinite(limB) || limB <= 0 || limB > 64 * 1024 ** 3) return null;
  const m = st ? new RegExp("^" + key + "\\s+(\\d+)", "m").exec(st) : null;
  const ws = Math.max(0, Number(String(cur).trim()) - (m ? Number(m[1]) : 0));
  return { workingSetMB: Math.round(ws / 1048576), limitMB: Math.round(limB / 1048576), src };
}

// CPU capability and throttling of the container (cgroup v2 cpu.max / cpu.stat, v1 cfs files) for the resource diagnostic line.
function cpuCg() {
  const rd = (f) => { try { return fs.readFileSync(f, "utf8"); } catch { return null; } };
  let max = rd("/sys/fs/cgroup/cpu.max"), st = rd("/sys/fs/cgroup/cpu.stat"), ver = "v2";
  let quota = null, period = null, thr = null, thrUs = null;
  if (max !== null) { const [q, pd] = max.trim().split(/\s+/); period = Number(pd); quota = q === "max" ? null : Number(q); const a = st && /^nr_throttled\s+(\d+)/m.exec(st), b = st && /^throttled_usec\s+(\d+)/m.exec(st); thr = a ? Number(a[1]) : null; thrUs = b ? Number(b[1]) : null; }
  else {
    ver = "v1"; const q = rd("/sys/fs/cgroup/cpu/cpu.cfs_quota_us"), pd = rd("/sys/fs/cgroup/cpu/cpu.cfs_period_us"); st = rd("/sys/fs/cgroup/cpu/cpu.stat");
    if (q === null) return null;
    quota = Number(q) > 0 ? Number(q) : null; period = Number(pd);
    const a = st && /^nr_throttled\s+(\d+)/m.exec(st), b = st && /^throttled_time\s+(\d+)/m.exec(st); thr = a ? Number(a[1]) : null; thrUs = b ? Math.round(Number(b[1]) / 1000) : null;
  }
  return { ver, quota, period, thr, thrUs };
}
export function sysLine(ctrl) {
  const parts = [];
  const cm = ctrl.container || containerMem();
  parts.push(cm ? `${cm.src}: memory limit ${cm.limitMB} MB, working set ${ctrl.peakContainerMB || cm.workingSetMB} MB at peak` : "memory cgroup limit not readable");
  const c1 = cpuCg();
  if (!c1) parts.push("cpu cgroup not readable");
  else {
    const cpus = c1.quota && c1.period ? (c1.quota / c1.period).toFixed(2) : "unlimited";
    const d = ctrl.cpuCg0 && c1.thr !== null && ctrl.cpuCg0.thr !== null ? ` throttled ${c1.thr - ctrl.cpuCg0.thr} periods / ${Math.round(((c1.thrUs || 0) - (ctrl.cpuCg0.thrUs || 0)) / 1000)} ms during this capture` : "";
    parts.push(`cpu quota ${cpus} CPU (${c1.ver})${d ? ";" + d : ""}`);
  }
  if (ctrl.cpu0) { const u = process.cpuUsage(ctrl.cpu0); const wall = Date.now() - ctrl.wall0; parts.push(`server process cpu ${Math.round((u.user + u.system) / 1000)} ms over ${wall} ms wall; event-loop delay max ${ctrl.maxLagMs || 0} ms`); }
  return "server resources: " + parts.join("; ");
}

function chromiumMemMB() {
  try {
    let kb = 0;
    for (const d of fs.readdirSync("/proc")) {
      if (!/^\d+$/.test(d)) continue;
      let comm = "";
      try { comm = fs.readFileSync(`/proc/${d}/comm`, "utf8"); } catch { continue; }
      if (!/chrom|headless/i.test(comm)) continue;
      try {
        // Count private memory only (anonymous + shmem, proportional share). Plain Pss also counts file-backed pages
        // (the Chromium binary and libraries, ~100+ MB, shared and reclaimable): a small page then tripped the cap.
        const sm = fs.readFileSync(`/proc/${d}/smaps_rollup`, "utf8");
        const an = /^Pss_Anon:\s+(\d+)/m.exec(sm);
        if (an) { const sh = /^Pss_Shmem:\s+(\d+)/m.exec(sm); kb += Number(an[1]) + (sh ? Number(sh[1]) : 0); }
        else { const m = /^Pss:\s+(\d+)/m.exec(sm); if (m) kb += Number(m[1]); }
      } catch {}
    }
    return Math.round(kb / 1024);
  } catch { return 0; }
}

// Make the kernel OOM killer pick Chromium (and its children, which inherit the
// value) before the Node server when the container cgroup runs out of memory.
// Raising our own oom_score_adj needs no privileges. Falls back to the stock
// binary if the wrapper cannot be written.
let _oomWrapper;
function oomFirstChromium() {
  if (_oomWrapper !== undefined) return _oomWrapper || undefined;
  try {
    const real = chromium.executablePath();
    const w = path.join(os.tmpdir(), "vfmcp-chromium-oom.sh");
    fs.writeFileSync(w, `#!/bin/sh\necho 1000 > /proc/self/oom_score_adj 2>/dev/null\nexec "${real}" "$@"\n`, { mode: 0o755 });
    _oomWrapper = w;
  } catch { _oomWrapper = null; }
  return _oomWrapper || undefined;
}

async function withBrowser(fn, { maxMs = 240_000, engine = "default" } = {}) {
  // engine "chromium" forces real Chromium (full rendering) even when OBSCURA=1.
  if (process.env.OBSCURA === "1" && engine !== "chromium") return withObscura(fn, { maxMs });
  const browser = await chromium.launch({
    headless: true,
    executablePath: oomFirstChromium(),
    args: [
      "--no-sandbox",
      "--disable-dev-shm-usage",
      "--disable-gpu",
      "--disable-features=site-per-process,IsolateOrigins,Translate,BackForwardCache,AudioServiceOutOfProcess",
      "--renderer-process-limit=2",
      "--js-flags=--max-old-space-size=160",
      "--disk-cache-size=1",
      "--disable-extensions",
      "--mute-audio",
      ...(process.env.PAGESHOT_SINGLE === "1" ? ["--single-process", "--no-zygote"] : []),
      "--enable-low-end-device-mode",
      "--num-raster-threads=1",
      "--autoplay-policy=no-user-gesture-required",
      "--disable-blink-features=AutomationControlled",
    ],
  });
  // Hard server-side deadline: force-close the browser (and its child processes)
  // so no request can hang beyond maxMs regardless of what a page does.
  const killer = setTimeout(() => {
    console.error("[vfmcp] hard deadline hit, force-closing browser");
    browser.close().catch(() => {});
  }, maxMs);
  killer.unref?.();
  const ctrl = { memSoft: false, memHard: false, peakMB: 0, cpu0: process.cpuUsage(), wall0: Date.now(), cpuCg0: cpuCg(), maxLagMs: 0 };
  let lastTick = Date.now();
  const memWatch = setInterval(() => {
    const nowT = Date.now(); ctrl.maxLagMs = Math.max(ctrl.maxLagMs, nowT - lastTick - 400); lastTick = nowT; // how late this timer fired: event-loop starvation
    const mb = chromiumMemMB();
    if (mb > ctrl.peakMB) ctrl.peakMB = mb;
    const cm = containerMem();
    if (cm) { ctrl.container = cm; if (cm.workingSetMB > (ctrl.peakContainerMB || 0)) ctrl.peakContainerMB = cm.workingSetMB; }
    // Soft cap: stop scrolling (the main trigger of growth) when EITHER the browser's private memory is high OR the whole container
    // (server + browser + anything else, cache excluded) is near its limit, so there is headroom left for the server.
    if (mb > PAGESHOT_SOFT_MB) { ctrl.memSoft = true; ctrl.memWhy = ctrl.memWhy || "browser"; }
    if (cm && cm.workingSetMB > cm.limitMB * CONTAINER_SOFT_FRAC) { ctrl.memSoft = true; ctrl.memWhy = ctrl.memWhy || "container"; }
    if (PAGESHOT_HARD_MB > 0 && mb > PAGESHOT_HARD_MB && !ctrl.memHard) {
      ctrl.memHard = true;
      console.error(`[vfmcp] browser memory ${mb}MB over hard cap, force-closing`);
      browser.close().catch(() => {});
    }
  }, 400);
  memWatch.unref?.();
  try {
    const ctx = await browser.newContext({
      userAgent: UA,
      viewport: { width: 1366, height: 768 },
      locale: "en-US",
    });
    // Standard stealth measures (no plugin): hide the automation signals a
    // stock headless Chromium exposes. Does not change the network/egress IP.
    await ctx.addInitScript(() => {
      Object.defineProperty(navigator, "webdriver", { get: () => false });
      Object.defineProperty(navigator, "languages", { get: () => ["en-US", "en"] });
      Object.defineProperty(navigator, "plugins", { get: () => [1, 2, 3, 4, 5] });
      window.chrome = window.chrome || { runtime: {} };
      const origQuery = window.navigator.permissions?.query?.bind(window.navigator.permissions);
      if (origQuery)
        window.navigator.permissions.query = (p) =>
          p && p.name === "notifications"
            ? Promise.resolve({ state: Notification.permission })
            : origQuery(p);
    });
    if (engine === "chromium") ctx.__skipTrackers = true;
    await guardContext(ctx);
    return await fn(ctx, ctrl);
  } finally {
    clearTimeout(killer);
    clearInterval(memWatch);
    await browser.close().catch(() => {});
  }
}

// Step 1: resolve a YouTube watch URL to a direct stream URL via y2mate.is.
// Flow (verified manually 2026-11-25): paste link -> Start -> Convert MP4 ->
// "Download MP4" link to a dl.y2mate.is interstitial -> data-video-url holds the
// real stream URL. The stream URL only works from the session that generated it,
// so resolution and capture share this browser context.
const Y2MATE_URL = process.env.Y2MATE_URL || "https://app.y2mate.is/en12/";

function normTitle(t) {
  return String(t || "").toLowerCase().replace(/[^a-z0-9]+/g, "");
}

export async function resolveViaY2Mate(ctx, youtubeUrl, { timeoutMs = 90_000 } = {}) {
  const page = await ctx.newPage();
  // Keep the 512MB instance alive: y2mate pages pull heavy third-party ads,
  // trackers and media. Only y2mate.is documents/scripts/XHR are needed to
  // resolve; abort everything else. Scoped to this resolver page only, so
  // capture playback on other pages is unaffected.
  await page.route("**/*", (route) => {
    const req = route.request();
    const onY2Mate = /^https:\/\/([a-z0-9-]+\.)?y2mate\.is\//i.test(req.url());
    if (!onY2Mate) return route.abort();
    const type = req.resourceType();
    if (type === "image" || type === "media" || type === "font") return route.abort();
    return route.continue();
  });
  // y2mate spawns ad tabs on most clicks; close anything it opens.
  const killPopup = (p) => { if (p !== page) p.close().catch(() => {}); };
  ctx.on("page", killPopup);
  await page.goto(Y2MATE_URL, { waitUntil: "domcontentloaded", timeout: 45_000 });
  const input = page.locator("input[type='text'], input[name*='url'], input[type='url']").first();
  try {
    await input.fill(youtubeUrl, { timeout: 15_000 });
  } catch {
    const notice = (await page.evaluate(() => document.body?.innerText || "")).replace(/\s+/g, " ").slice(0, 200);
    throw new Error(`y2mate page has no input here (page says: ${notice.trim() || "nothing"})`);
  }
  // The first Start clicks can be eaten by ad popups; retry until the result
  // panel (with the Convert MP4 control) actually renders.
  for (let i = 0; i < 4; i++) {
    try { await page.locator("button:has-text('Start')").first().click({ timeout: 5000 }); } catch {}
    try {
      await page
        .locator("a:has-text('Convert MP4'), button:has-text('Convert MP4')")
        .first()
        .waitFor({ timeout: 12_000 });
      break;
    } catch {}
  }

  // The result panel needs one or more "Convert MP4" clicks before the real
  // download link appears (first click can just select the quality).
  const deadline = Date.now() + timeoutMs;
  let dlHref = null;
  let pageTitle = "";
  while (Date.now() < deadline && !dlHref) {
    dlHref = await page.evaluate(() => {
      const a = document.querySelector("a[href^='https://dl.y2mate.is/']");
      return a ? a.href : null;
    });
    if (dlHref) break;
    const conv = page.locator("a:has-text('Convert MP4'), button:has-text('Convert MP4')").first();
    try { await conv.click({ timeout: 3000 }); } catch {}
    await page.waitForTimeout(4000);
  }
  if (!dlHref) {
    const notice = (await page.evaluate(() => document.body?.innerText || "")).slice(0, 200);
    // Distinguish a visible, solvable challenge from server-side verification
    // failure: look for actual captcha widgets/iframes on the page.
    const challenge = await page.evaluate(() => {
      const ifr = [...document.querySelectorAll("iframe")]
        .map((f) => f.src || "")
        .filter((s) => /recaptcha|hcaptcha|turnstile|challenge|captcha/i.test(s));
      const els = [...document.querySelectorAll("[class*=captcha], [id*=captcha], [class*=challenge], [id*=challenge]")]
        .filter((e) => e.offsetWidth > 0 && e.offsetHeight > 0)
        .map((e) => (e.id || e.className || e.tagName).toString().slice(0, 60));
      return { iframes: ifr.slice(0, 3), visibleEls: els.slice(0, 3) };
    }).catch(() => ({ iframes: [], visibleEls: [] }));
    const hasChallenge = challenge.iframes.length > 0 || challenge.visibleEls.length > 0;
    throw new Error(
      `y2mate gave no download link (page says: ${notice.replace(/\s+/g, " ").trim() || "nothing"}) ` +
      (hasChallenge
        ? `[visible challenge present: iframes=${challenge.iframes.join(",") || "-"} els=${challenge.visibleEls.join(",") || "-"}]`
        : "[no visible captcha challenge on page - server-side verification, nothing to solve]")
    );
  }
  // What the resolver thinks the video is (title text next to the thumbnail).
  pageTitle = await page.evaluate(() => {
    const ps = [...document.querySelectorAll("p, h1, h2, h3, div")]
      .map((el) => (el.childElementCount === 0 ? el.textContent.trim() : ""))
      .filter((t) => t.length > 10 && t.length < 200);
    return ps.join(" | ").slice(0, 600);
  });

  // The interstitial page carries the real stream URL in data-video-url.
  await page.goto(dlHref, { waitUntil: "domcontentloaded", timeout: 45_000 });
  const streamUrl = await page.evaluate(() => {
    const el = document.querySelector("[data-video-url]");
    return el ? el.getAttribute("data-video-url") : null;
  });
  const userAgent = await page.evaluate(() => navigator.userAgent).catch(() => null);
  ctx.off("page", killPopup);
  await page.close().catch(() => {});
  if (!streamUrl || !/^https:\/\//.test(streamUrl))
    throw new Error("y2mate interstitial had no stream URL");
  return { streamUrl, pageTitle, userAgent };
}


// Alternative resolver (one bounded experiment, user-ordered 2026-11-25):
// ytmp3.nu convert flow. Selected with RESOLVER=ytmp3. Same fail-closed rules:
// no resolved media URL or an identity mismatch throws with page evidence.
const YTMP3_URL = process.env.YTMP3_URL || "https://ytmp3.nu/";

export async function resolveViaYtmp3(ctx, youtubeUrl, { timeoutMs = 75_000 } = {}) {
  const page = await ctx.newPage();
  const killPopup = (p) => { if (p !== page) p.close().catch(() => {}); };
  ctx.on("page", killPopup);
  await page.goto(YTMP3_URL, { waitUntil: "domcontentloaded", timeout: 45_000 });
  const input = page.locator("input[type='text'], input[name*='url' i], #url").first();
  await input.fill(youtubeUrl, { timeout: 15_000 });
  const start = page.locator("button[type='submit'], input[type='submit'], button:has-text('Convert'), #submit").first();
  await start.click({ timeout: 10_000 });
  const deadline = Date.now() + timeoutMs;
  let mediaUrl = null;
  while (Date.now() < deadline && !mediaUrl) {
    mediaUrl = await page.evaluate(() => {
      const a = [...document.querySelectorAll("a[href]")].find((x) =>
        /\.mp4(\?|$)|\/download\/|get\?|dl\?/i.test(x.href) && /^https?:/.test(x.href));
      return a ? a.href : null;
    });
    if (mediaUrl) break;
    // Some flows need a second convert/download click.
    try { await page.locator("a:has-text('Convert'), button:has-text('Convert'), a:has-text('Download')").first().click({ timeout: 2500 }); } catch {}
    await page.waitForTimeout(3500);
  }
  if (!mediaUrl) {
    const notice = (await page.evaluate(() => document.body?.innerText || "")).slice(0, 200);
    throw new Error(`ytmp3 gave no media link (page says: ${notice.replace(/\s+/g, " ").trim() || "nothing"})`);
  }
  const pageTitle = await page.evaluate(() => {
    const ps = [...document.querySelectorAll("p, h1, h2, h3, div, span")]
      .map((el) => (el.childElementCount === 0 ? el.textContent.trim() : ""))
      .filter((t) => t.length > 10 && t.length < 200);
    return ps.join(" | ").slice(0, 600);
  });
  const userAgent = await page.evaluate(() => navigator.userAgent).catch(() => null);
  ctx.off("page", killPopup);
  return { streamUrl: mediaUrl, pageTitle, userAgent };
}

// Public web page -> screenshot. Opens the URL in the guarded browser
// context (same per-request SSRF guard as the resolver route), waits, then
// returns the screenshot plus the observed page state (final URL, title, HTTP
// status, visible text snippet) so callers can report a truthful result -
// including when a site serves a login wall or a block page instead of content.

// ---- Page interactions (stateless, single session per call) ----------------------------
// scroll / click / wait / screenshot actions and automatic cookie-banner dismissal. The
// session lives only for one tool call, so there is no stored browser state between calls.
// Clicks use the page's own controls (locator click); they never type text, never submit
// forms, and refuse labels that look like purchases, sign-in, posting or deleting.
const CLICK_DENY_SRC = "\\b(buy|purchase|pay|checkout|check out|place order|order now|subscribe|donate|send|post|publish|submit|delete|remove|sign ?in|log ?in|sign ?up|register|confirm|transfer|book now|reserve|add to cart|download|install)\\b";
export const MAX_ACTIONS = 8;
export const MAX_EXTRA_SHOTS = 3;

async function dismissConsent(page, depth = 0) {
  let last = { dismissed: false };
  const main = page.mainFrame();
  for (const fr of [main, ...page.frames().filter((x) => x !== main)]) {
    const r = await dismissConsentIn(page, fr, depth, fr !== main);
    if (r.dismissed || r.settingsOpened) return r;
    if (r.unresolved || r.error) last = r;
  }
  return last;
}

async function dismissConsentIn(page, frame, depth, isFrame) {
  try {
    const found = await frame.evaluate((isFrame) => {
      const vis = (e) => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e); return r.width > 4 && r.height > 4 && s.visibility !== "hidden" && s.display !== "none"; };
      // Privacy-preserving only: reject optional cookies, or close the banner without choosing.
      // Never click an accept/allow/agree control. If neither exists, report the banner as unresolved.
      const known = ["#onetrust-reject-all-handler", "button#truste-consent-required", "#CybotCookiebotDialogBodyButtonDecline", "button[data-testid='uc-deny-all-button']", ".fc-cta-do-not-consent", "#didomi-notice-disagree-button"];
      for (const s of known) { const e = document.querySelector(s); if (e && vis(e)) { e.setAttribute("data-eye-click", "1"); return { how: "known reject button", choice: "reject" }; } }
      const looksBanner = (r) => { const cs = getComputedStyle(r); const pos = cs.position === "fixed" || cs.position === "sticky" || r.getAttribute("role") === "dialog" || r.getAttribute("role") === "alertdialog" || r.getAttribute("aria-modal") === "true"; const txt = r.innerText || ""; return pos && txt.length > 20 && txt.length < 3000 && /cookie|consent|gdpr|traceur|cookies|datenschutz|privacy choices/i.test(txt); };
      // An embedded frame (many consent managers render the whole dialog in an iframe) counts as a banner when it is big enough to be a dialog and its text is about cookies or consent.
      const frameBanner = () => { const b = document.body; const txt = (b && b.innerText) || ""; return b && window.innerWidth > 250 && window.innerHeight > 150 && txt.length > 20 && txt.length < 5000 && /cookie|consent|gdpr|advertising|partners|personal data|privacy/i.test(txt) ? [b] : []; };
      const roots = isFrame ? frameBanner() : [...document.querySelectorAll("div,section,aside,dialog,form,[role=dialog],[role=alertdialog]")].filter(vis).filter(looksBanner);
      const reject = /^(reject( all)?( cookies)?|decline( all)?( cookies)?|deny( all)?|refuse( all)?|i do not agree|i disagree|do not agree|no,? thanks|only (essential|necessary)( cookies)?|necessary( cookies)? only|use necessary cookies only|continue without accepting|reject non-essential|reject optional|tout refuser|refuser( tout)?|continuer sans accepter|alle ablehnen|ablehnen|nur notwendige( cookies)?|rechazar( todo| todas)?|rifiuta( tutto| tutti)?|recusar( tudo| todos)?|weiter ohne zustimmung|weiter ohne akzeptieren)$/i;
      const close = /^(close|dismiss|x|\u00d7|\u2715)$/i;
      for (const [re, choice] of (isFrame ? [[reject, "reject"]] : [[reject, "reject"], [close, "close"]])) { // embedded frames: reject only (a bare Close in a frame is usually an ad)
        for (const root of roots) {
          for (const b of root.querySelectorAll(isFrame ? 'button,[role="button"],input[type="button"]' : 'button,[role="button"],a,input[type="button"]')) { // frames: no links
            if (!vis(b)) continue;
            const t = (b.innerText || b.value || b.getAttribute("aria-label") || "").trim();
            if (t.length > 0 && t.length < 40 && re.test(t)) { b.setAttribute("data-eye-click", "1"); return { how: "banner button '" + t + "'", choice }; }
          }
        }
      }
      if (roots.length && depth === 0) {
        // No reject/close control: a "settings" style button only opens preferences (it does not change consent), and may expose a reject/necessary-only control.
        const settings = /^(cookie settings|cookies settings|settings|manage( cookies| preferences| options| settings)?|preferences|customi[sz]e( settings)?|more options|options|param[eè]tres( des cookies)?|param[eé]trer( les cookies)?|personnaliser|g[eé]rer( mes choix)?|einstellungen|mehr optionen|configurar|configurazione)$/i;
        for (const root of roots) {
          for (const b of root.querySelectorAll(isFrame ? 'button,[role="button"],input[type="button"]' : 'button,[role="button"],a,input[type="button"]')) {
            if (!vis(b)) continue;
            const t = (b.innerText || b.value || b.getAttribute("aria-label") || "").trim();
            if (t.length > 0 && t.length < 40 && settings.test(t)) { b.setAttribute("data-eye-click", "1"); return { opensSettings: true, how: t }; }
          }
        }
      }
      if (roots.length) return { unresolved: true };
      return null;
    }, isFrame);
    if (!found) return { dismissed: false };
    if (found.unresolved) return { dismissed: false, unresolved: true };
    if (found.opensSettings) {
      try { await frame.locator('[data-eye-click="1"]').first().click({ timeout: 2500 }); } catch (e) { await frame.evaluate(() => { const e = document.querySelector('[data-eye-click="1"]'); if (e) e.click(); }).catch(() => {}); }
      await frame.evaluate(() => document.querySelectorAll("[data-eye-click]").forEach((e) => e.removeAttribute("data-eye-click"))).catch(() => {});
      await page.waitForTimeout(1000);
      const r2 = await dismissConsent(page, 1);
      if (r2.dismissed) return { ...r2, how: "opened '" + found.how + "' then " + r2.how };
      return { dismissed: false, unresolved: true, settingsOpened: true };
    }
    try {
      await frame.locator('[data-eye-click="1"]').first().click({ timeout: 2500 });
    } catch (e) {
      await frame.evaluate(() => { const e = document.querySelector('[data-eye-click="1"]'); if (e) e.click(); }).catch(() => {});
    }
    await frame.evaluate(() => document.querySelectorAll("[data-eye-click]").forEach((e) => e.removeAttribute("data-eye-click"))).catch(() => {});
    await page.waitForTimeout(800);
    return { dismissed: true, how: found.how + (isFrame ? " (in an embedded frame)" : ""), choice: found.choice };
  } catch (e) {
    return { dismissed: false, error: String((e && e.message) || e).slice(0, 120) };
  }
}


// ---- Typing, form submit, login (Assignment D) -------------------------------------------------
// type: fills one visible text-like field (label / placeholder / name / selector). A password or
// username can only come from a saved login ("secret") that the user stored on the credentials page;
// the value never appears in tool arguments, results or logs, and it is only typed on the website it
// was saved for. Literal text into a password field is refused. Card/payment/identity-number fields are refused.
// submit: submits one form (Enter in the field, or its submit button) only when it is a login/search style
// form: same-site action, no purchase/post/send/sign-up wording, no payment fields.
export const MAX_SUBMITS = 2;
const SUBMIT_DENY_SRC = "\\b(buy|purchase|pay|payment|checkout|check out|place order|order now|subscribe|donate|send|post|publish|delete|remove|sign ?up|register|create account|confirm|transfer|book now|reserve|add to cart|install|download|comment|reply|tweet|share|apply|upgrade|withdraw|submit order)\\b";
const SENSITIVE_FIELD_SRC = "(card|cc-?num|cvv|cvc|cvn|iban|routing|account.?number|ssn|social.?security|passport|pin\\b|otp|one.?time|security.?code)";

function hostMatches(pageUrl, host) {
  try { const h = new URL(pageUrl).hostname.toLowerCase(); const want = String(host).toLowerCase().replace(/^www\./, ""); return h === want || h === "www." + want || h.endsWith("." + want); } catch { return false; }
}

async function findField(page, { selector, text }) {
  return page.evaluate(({ selector, text, sensSrc }) => {
    const vis = (e) => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e); return r.width > 2 && r.height > 2 && s.visibility !== "hidden" && s.display !== "none"; };
    const okType = /^(text|search|email|tel|url|number|password|)$/;
    const fields = [...document.querySelectorAll("input,textarea")].filter((e) => vis(e) && !e.disabled && !e.readOnly && (e.tagName === "TEXTAREA" || okType.test((e.getAttribute("type") || "").toLowerCase())));
    let el = null;
    if (selector) { try { el = fields.find((e) => e.matches(selector)) || null; } catch { return { ok: false, reason: "invalid selector" }; } }
    if (!el && text) {
      const want = String(text).trim().toLowerCase();
      const labelOf = (e) => {
        const parts = [e.getAttribute("aria-label"), e.getAttribute("placeholder"), e.getAttribute("name"), e.id, e.getAttribute("title")];
        if (e.labels) for (const l of e.labels) parts.push(l.innerText);
        const lb = e.id && document.querySelector('label[for="' + CSS.escape(e.id) + '"]'); if (lb) parts.push(lb.innerText);
        return parts.filter(Boolean).map((x) => String(x).trim().toLowerCase());
      };
      el = fields.find((e) => labelOf(e).some((l) => l === want)) || fields.find((e) => labelOf(e).some((l) => l.includes(want))) || null;
    }
    if (!el) return { ok: false, reason: "no visible text field matched" };
    const sig = [el.name, el.id, el.getAttribute("autocomplete"), el.getAttribute("aria-label"), el.getAttribute("placeholder")].filter(Boolean).join(" ");
    if (new RegExp(sensSrc, "i").test(sig) || /^cc-/i.test(el.getAttribute("autocomplete") || "")) return { ok: false, reason: "refused: payment, card or identity-number field" };
    const label = (el.getAttribute("aria-label") || el.getAttribute("placeholder") || el.name || el.id || el.tagName).slice(0, 40);
    el.setAttribute("data-eye-field", "1");
    return { ok: true, label, isPassword: (el.getAttribute("type") || "").toLowerCase() === "password" };
  }, { selector, text, sensSrc: SENSITIVE_FIELD_SRC });
}

async function doType(page, a, ctxInfo, entry) {
  if (!a.selector && !a.text) throw new Error("type needs text (the field's label or placeholder) or a selector");
  let value;
  let usedSecret = null;
  if (a.secret) {
    const rec = ctxInfo.secrets ? ctxInfo.secrets(String(a.secret)) : null;
    if (!rec) { entry.ok = false; entry.note = `no saved login named '${String(a.secret).slice(0, 40)}'; the user can add one on the credentials page of this server`; return; }
    if (!hostMatches(page.url(), rec.host)) { entry.ok = false; entry.note = `refused: saved login '${String(a.secret).slice(0, 40)}' is only for ${rec.host}, this page is ${new URL(page.url()).hostname}`; return; }
    const f = a.field === "password" ? "password" : "username";
    value = f === "password" ? rec.password : rec.username;
    usedSecret = f;
    if (!value) { entry.ok = false; entry.note = "saved login has no " + f; return; }
  } else {
    value = String(a.value ?? "");
    if (!value.length || value.length > 200) { entry.ok = false; entry.note = "type needs a value of 1 to 200 characters"; return; }
  }
  const f = await findField(page, { selector: a.selector, text: a.text });
  if (!f.ok) { entry.ok = false; entry.note = f.reason; return; }
  try {
    if (f.isPassword && !usedSecret) { entry.ok = false; entry.note = "refused: passwords are only typed from a saved login (pass secret and field), never as plain text in the request"; return; }
    if (usedSecret) {
      const safe = await page.evaluate(() => { const e = document.querySelector('[data-eye-field="1"]'); const fm = e && e.closest("form"); if (!fm) return true; try { return new URL(fm.getAttribute("action") || location.href, location.href).origin === location.origin; } catch { return false; } });
      if (!safe) { entry.ok = false; entry.note = "refused: this field belongs to a form that sends data to a different website"; return; }
    }
    if (usedSecret === "password" && !f.isPassword) { entry.ok = false; entry.note = "refused: a saved password is only typed into a password field"; return; }
    await page.locator('[data-eye-field="1"]').first().fill(value, { timeout: 4000 });
    await page.evaluate(() => { document.querySelectorAll('[data-eye-last]').forEach((e) => e.removeAttribute('data-eye-last')); const e = document.querySelector('[data-eye-field="1"]'); if (e) e.setAttribute('data-eye-last', '1'); }).catch(() => {});
    // Pages that hydrate late (Vue/React typeahead) can replace the input after we typed: confirm the value survived, else type again once.
    await page.waitForTimeout(500);
    const kept = await page.evaluate((v) => { const e = document.querySelector('[data-eye-last="1"]'); return !!(e && e.isConnected && e.value === v); }, value).catch(() => false);
    if (!kept) {
      const f2 = await findField(page, { selector: a.selector, text: a.text });
      if (f2.ok) {
        await page.locator('[data-eye-field="1"]').first().fill(value, { timeout: 4000 });
        await page.evaluate(() => { document.querySelectorAll('[data-eye-last]').forEach((e) => e.removeAttribute('data-eye-last')); const e = document.querySelector('[data-eye-field="1"]'); if (e) e.setAttribute('data-eye-last', '1'); }).catch(() => {});
        entry.retyped = true;
      }
    }
    ctxInfo.lastTyped = true;
    if (usedSecret === "password") ctxInfo.passwordFromSecret = true;
    entry.ok = true;
    entry.note = usedSecret ? `typed the saved ${usedSecret} of '${String(a.secret).slice(0, 40)}' into '${f.label}' (value not shown)` : `typed ${value.length} characters into '${f.label}'`;
    if (a.submit) { const e2 = { type: "submit" }; await doSubmit(page, { }, ctxInfo, e2, true); entry.note += "; then submit: " + (e2.ok ? "ok - " : "FAILED - ") + e2.note; if (!e2.ok) entry.ok = false; }
  } finally {
    await page.evaluate(() => document.querySelectorAll("[data-eye-field]").forEach((e) => e.removeAttribute("data-eye-field"))).catch(() => {});
  }
}

async function doSubmit(page, a, ctxInfo, entry, afterType = false) {
  if (ctxInfo.submits >= MAX_SUBMITS) { entry.ok = false; entry.note = `at most ${MAX_SUBMITS} form submits per request`; return; }
  const chk = await page.evaluate(({ selector, denySrc, sensSrc, pwFromSecret }) => {
    const vis = (e) => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e); return r.width > 2 && r.height > 2 && s.visibility !== "hidden" && s.display !== "none"; };
    let form = null;
    if (selector) { try { const e = document.querySelector(selector); form = e ? (e.tagName === "FORM" ? e : e.closest("form")) : null; } catch { return { ok: false, reason: "invalid selector" }; } }
    if (!form) { const m = document.querySelector('[data-eye-last="1"]'); if (m) form = m.closest("form"); }
    if (!form) { const f = document.activeElement; if (f) form = f.closest && f.closest("form"); }
    if (!form) return { ok: false, reason: "no form found: type into a field first, or pass a selector inside the form" };
    const deny = new RegExp(denySrc, "i");
    const btns = [...form.querySelectorAll('button,input[type="submit"],input[type="image"]')].filter(vis);
    const btnLabels = btns.map((b) => (b.innerText || b.value || b.getAttribute("aria-label") || "").trim()).filter(Boolean);
    const action = form.getAttribute("action") || "";
    let actUrl; try { actUrl = new URL(action || location.href, location.href); } catch { return { ok: false, reason: "refused: invalid form action" }; }
    if (actUrl.origin !== location.origin) return { ok: false, reason: "refused: the form sends data to a different website (" + actUrl.hostname + ")" };
    for (const bt of btns) { const fa = bt.getAttribute("formaction"); if (fa) { let u2; try { u2 = new URL(fa, location.href); } catch { return { ok: false, reason: "refused: invalid form action" }; } if (u2.origin !== location.origin) return { ok: false, reason: "refused: a button sends data to a different website (" + u2.hostname + ")" }; } }
    const sig = [action, form.id, form.getAttribute("name"), form.className, ...btnLabels].join(" ");
    if (deny.test(sig)) return { ok: false, reason: "refused: this form looks like a purchase, post, send, sign-up or delete action" };
    const inputs = [...form.querySelectorAll("input,textarea,select")];
    for (const i of inputs) {
      const t = [i.name, i.id, i.getAttribute("autocomplete"), i.getAttribute("placeholder")].filter(Boolean).join(" ");
      if (new RegExp(sensSrc, "i").test(t) || /^cc-/i.test(i.getAttribute("autocomplete") || "")) return { ok: false, reason: "refused: the form has payment, card or identity-number fields" };
      if ((i.getAttribute("type") || "").toLowerCase() === "file") return { ok: false, reason: "refused: the form uploads a file" };
    }
    const pw = inputs.filter((i) => (i.getAttribute("type") || "").toLowerCase() === "password" && i.value);
    if (pw.length && !pwFromSecret) return { ok: false, reason: "refused: password fields are only submitted from a saved login" };
    if (inputs.filter((i) => (i.getAttribute("type") || "").toLowerCase() === "password").length > 1) return { ok: false, reason: "refused: looks like a sign-up or password-change form" };
    const textLen = inputs.reduce((n, i) => n + ((i.tagName === "TEXTAREA") ? (i.value || "").length : 0), 0);
    if (form.querySelector("textarea") && textLen > 0) return { ok: false, reason: "refused: the form has a free-text message box (looks like a post or message)" };
    form.setAttribute("data-eye-form", "1");
    const sb = btns.find((b) => (b.getAttribute("type") || "submit").toLowerCase() === "submit");
    if (sb) sb.setAttribute("data-eye-submit", "1");
    return { ok: true, label: (btnLabels[0] || "form").slice(0, 40), hasBtn: !!sb };
  }, { selector: a.selector, denySrc: SUBMIT_DENY_SRC, sensSrc: SENSITIVE_FIELD_SRC, pwFromSecret: !!ctxInfo.passwordFromSecret });
  if (!chk.ok) { entry.ok = false; entry.note = chk.reason; return; }
  const urlBefore = page.url();
  await page.evaluate(() => { window.__eyeMark = 1; }).catch(() => {});
  ctxInfo.submits++;
  const polCtx = effectPolicies.get(page.context());
  if (polCtx) polCtx.allowPost = !!ctxInfo.passwordFromSecret && process.env.EYE_CREDENTIALS === "1";
  let inputTimedOut = false;
  let clickError = null;
  try {
    // The click/Enter can start a navigation that detaches the element mid-call, so Playwright reports a timeout even though the form went through. Do not treat that as failure: the postcondition below checks what the page really did.
    // No second click from a fallback: after a timeout or error the first click may already have gone through, and sending it again could submit twice. The postcondition below decides what to report.
    if (chk.hasBtn) { try { await page.locator('[data-eye-submit="1"]').first().click({ timeout: 3000 }); } catch (e1) { if (/timeout/i.test(String((e1 && e1.message) || e1))) inputTimedOut = true; else clickError = String((e1 && e1.message) || e1).split("\n")[0].slice(0, 120); } }
    else { try { await page.locator('[data-eye-form="1"] input').first().press("Enter", { timeout: 3000 }); } catch (e2) { if (/timeout/i.test(String((e2 && e2.message) || e2))) inputTimedOut = true; else throw e2; } }
  } finally {
    await page.evaluate(() => document.querySelectorAll("[data-eye-form],[data-eye-submit],[data-eye-field],[data-eye-last]").forEach((e) => { e.removeAttribute("data-eye-form"); e.removeAttribute("data-eye-submit"); e.removeAttribute("data-eye-field"); e.removeAttribute("data-eye-last"); })).catch(() => {});
  }
  // Bounded postcondition: wait for the page to actually react (new document or new address), then let it load.
  // Never longer than ~17 s; if nothing changes within 8 s the result says so instead of pretending.
  let reacted = false;
  const tStart = Date.now();
  while (Date.now() - tStart < 8000) {
    await page.waitForTimeout(250);
    let gone = false;
    try { gone = await page.evaluate(() => !window.__eyeMark); } catch { gone = true; }
    if (gone || page.url() !== urlBefore) { reacted = true; break; }
  }
  if (reacted) {
    await page.waitForLoadState("load", { timeout: 8000 }).catch(() => {});
    await page.waitForTimeout(800);
  }
  if (polCtx) polCtx.allowPost = false;
  ctxInfo.lastTyped = false;
  entry.reacted = reacted;
  const why = inputTimedOut ? "the browser's click/Enter call timed out" : (clickError ? `the click reported an error (${clickError})` : null);
  if (!reacted) {
    // Uncertain: the form may or may not have been sent, so say so and never send it a second time.
    entry.ok = false;
    entry.note = `no page change observed within 8 s after submitting '${chk.label}'` + (why ? ` (${why})` : "") + ": it is unknown whether the form was submitted (or the site updates in place). It was NOT submitted again, to avoid a duplicate action";
    return;
  }
  entry.ok = true;
  entry.note = `submitted '${chk.label}'` + (why ? ` (${why}, but the page changed afterwards, so the submit is counted as done)` : "") + (page.url() !== urlBefore ? `; page is now ${page.url()}` : "; page reloaded at the same address");
}

export const __test = { setNetTuning(cap, attemptMs, queueMs, bufMB, bufWaitMs) { NET_CAP = cap; CONNECT_ATTEMPT_MS = attemptMs; if (queueMs) QUEUE_MAX_MS = queueMs; if (bufMB) NET_BUF_BYTES = bufMB * 1048576; if (bufWaitMs) BUF_WAIT_MS = bufWaitMs; }, bufStats, resetBufPeak() { netBufPeak = netBuf; netBufPaused = 0; netBufRefused = 0; netBufPreempted = 0; }, netSlot, netRelease, netQueue() { return { waiting: netWaiters.length, inUse: netInUse }; }, netErrCat, newNetStats, recordNet, netStatsLine, sysLine, cpuCg, guardedRequest, dismissConsent, chromiumMemMB, containerMem, withBrowser, guardContext, effectPolicies, renderDiagLines, newRenderDiag, attachRenderDiag, waitForStylesheets, finishRenderDiag, get doType() { return doType; }, get doSubmit() { return doSubmit; }, get runActions() { return runActions; }, get withTransientRetry() { return withTransientRetry; }, treeRssKb, procTree, killTree, httpStatusWarning };

function policySnap(page) { try { const p = effectPolicies.get(page.context()); return p ? { b: p.blocked, g: p.blockedGet, n: p.blockedNav || 0 } : { b: 0, g: 0, n: 0 }; } catch { return { b: 0, g: 0, n: 0 }; } }
function policyNote(page, before, entry) {
  try { const pc = effectPolicies.get(page.context()); if (pc) pc.allowPost = false; } catch {}
  const now = policySnap(page); const nb = now.b - before.b, ng = now.g - before.g;
  const nn = (now.n || 0) - (before.n || 0);
  if (nn > 0) { if (entry.type === 'submit' || entry.type === 'click') entry.ok = false; entry.blockedNav = nn; entry.note = (entry.note || "") + "; refused a move to another website (this key may only open its own site or allowed sites). Open the other site in a new call"; }
  if (nb > 0 || ng > 0) { if (nb > 0 && (entry.type === 'submit' || entry.type === 'click')) entry.ok = false; entry.blocked = nb + ng; entry.note = (entry.note || "") + `; blocked ${nb + ng} request(s) this server does not send (${nb ? nb + " write request(s) such as POST" : ""}${nb && ng ? ", " : ""}${ng ? ng + " address(es) that look like an account or state-changing action" : ""}): this server only sends read (GET) requests, so the page may not have done what the control normally does`; }
}
async function runActions(page, actions, { shot, secrets }) {
  const ctxInfo = { secrets, submits: 0, lastTyped: false, passwordFromSecret: false };
  const log = [];
  const extra = [];
  for (const a of actions.slice(0, MAX_ACTIONS)) {
    const entry = { type: a.type };
    const polBefore = policySnap(page);
    try {
      const pol = effectPolicies.get(page.context());
      if (pol && pol.pinSite && a.type !== "wait" && a.type !== "screenshot" && a.type !== "scroll" && a.type !== "dismiss_cookies") {
        let cur = ""; try { cur = siteOf(new URL(page.url()).hostname); } catch {}
        if (cur && cur !== pol.pinSite) { entry.ok = false; entry.note = `refused: this page is on ${cur} (reached by a redirect), not ${pol.pinSite}; actions stop after a redirect to another website. Open the other site in a new call`; log.push(entry); continue; }
      }
      if (a.type === "wait") {
        const ms = Math.min(Math.max(Number(a.ms) || 1000, 0), 5000);
        await page.waitForTimeout(ms);
        entry.ok = true; entry.note = `waited ${ms} ms`;
      } else if (a.type === "dismiss_cookies") {
        const r = await dismissConsent(page);
        entry.ok = !!r.dismissed; entry.note = r.dismissed ? `${r.choice === "reject" ? "rejected optional cookies" : "closed the banner without choosing"} via ${r.how}` : (r.unresolved ? "cookie banner found but it has no reject or close control; left untouched (nothing accepted)" : "no cookie banner found");
      } else if (a.type === "scroll") {
        const r = await page.evaluate(({ direction, amount, selector, text }) => {
          const before = window.scrollY; let dbg = "";
          const vis = (e) => { const r = e.getBoundingClientRect(); return r.width > 2 && r.height > 2; };
          if (selector || text) {
            let el = null;
            if (selector) { try { el = document.querySelector(selector); } catch {} }
            if (!el && text) {
              const want = String(text).trim().toLowerCase();
              const pick = (list) => list.find((e) => (e.innerText || "").trim().toLowerCase().replace(/\[edit\]$/, "").trim() === want) || list.find((e) => (e.innerText || "").toLowerCase().includes(want));
              const heads = [...document.querySelectorAll("h1,h2,h3,h4,h5,h6")].filter(vis);
              const others = [...document.querySelectorAll("a,button,p,li,span,div")].filter((e) => e.children.length < 4 && vis(e) && getComputedStyle(e).position !== "fixed" && getComputedStyle(e).position !== "sticky");
              el = pick(heads) || pick(others);
            }
            if (!el) return { found: false, before, after: before };
            { const rc = el.getBoundingClientRect(); let off = 0; for (let n = el; n; n = n.offsetParent) off += n.offsetTop || 0; const y1 = rc.top + window.scrollY - window.innerHeight / 2 + rc.height / 2; const y2 = off - window.innerHeight / 2; const y = Math.max(0, Math.max(y1, y2)); window.scrollTo(0, y); if (window.scrollY === before && y > 0) { try { el.scrollIntoView(); } catch {} } if (window.scrollY === before && y > 0) { document.documentElement.scrollTop = y; document.body.scrollTop = y; } dbg = "target y=" + Math.round(y) + " (rect " + Math.round(y1) + ", offset " + Math.round(y2) + ")";  const all = document.getElementsByTagName("*"); let idx = 0; for (let k = 0; k < all.length; k++) { if (all[k] === el) { idx = k; break; } } if (window.scrollY === before && y <= 1 && idx / Math.max(1, all.length) > 0.1) { return { found: false, before, after: before, noPos: true }; } }
            return { found: true, before, after: window.scrollY, height: document.documentElement.scrollHeight, vh: window.innerHeight, dbg };
          }
          const step = amount ? Math.min(Math.max(amount, 1), 5000) : Math.round(window.innerHeight * 0.8);
          if (direction === "top") window.scrollTo(0, 0);
          else if (direction === "bottom") window.scrollTo(0, document.documentElement.scrollHeight);
          else if (direction === "up") window.scrollBy(0, -step);
          else window.scrollBy(0, step);
          return { found: true, before, after: window.scrollY, height: document.documentElement.scrollHeight, vh: window.innerHeight };
        }, { direction: a.direction || "down", amount: a.amount, selector: a.selector, text: a.text });
        await page.waitForTimeout(700);
        entry.ok = !!r.found;
        entry.note = r.found ? `scrollY ${Math.round(r.before)} -> ${Math.round(r.after)} (page height ${r.height ?? "?"}, viewport ${r.vh ?? "?"})${r.dbg ? "; " + r.dbg : ""}` : (r.noPos ? "found the text but this browser engine cannot tell where it is on the page; use scroll down with an amount instead" : "target not found on the page");
        if (r.found && r.after === r.before && (a.direction || "down") !== "top" && !(r.height && r.vh && r.height <= r.vh + 2)) entry.note += "; the position did not change (already at the end, or this page does not scroll)";
      } else if (a.type === "click") {
        if (!a.selector && !a.text) throw new Error("click needs text or selector");
        const clickFind = ({ selector, text, denySrc }) => {
          const vis = (e) => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e); return r.width > 2 && r.height > 2 && s.visibility !== "hidden" && s.display !== "none"; };
          let el = null;
          if (selector) { try { el = [...document.querySelectorAll(selector)].find(vis) || null; } catch { return { ok: false, reason: "invalid selector" }; } }
          if (!el && text) {
            const want = String(text).trim().toLowerCase();
            const all = [...document.querySelectorAll('a,button,summary,[role="button"],[role="tab"],[role="link"],[role="menuitem"],input[type="button"]')].filter(vis);
            const label = (e) => (e.innerText || e.value || e.getAttribute("aria-label") || "").trim().toLowerCase();
            el = all.find((e) => label(e) === want) || all.find((e) => label(e).includes(want)) || null;
          }
          if (!el) return { ok: false, reason: "no visible element matched" };
          const label = (el.innerText || el.value || el.getAttribute("aria-label") || el.tagName).trim().slice(0, 60);
          const deny = new RegExp(denySrc, "i");
          if (deny.test(label) || deny.test(el.getAttribute("aria-label") || "")) return { ok: false, reason: `refused: '${label}' looks like a purchase, sign-in, posting or delete control` };
          const tag = el.tagName.toLowerCase();
          const type = (el.getAttribute("type") || "").toLowerCase();
          if (type === "submit" || type === "image" || type === "password") return { ok: false, reason: "refused: submit control" };
          const form = el.closest("form");
          if (form && tag !== "a") return { ok: false, reason: "refused: controls inside forms are not clicked (no form submission)" };
          el.scrollIntoView({ block: "center" });
          el.setAttribute("data-eye-click", "1");
          const an = el.closest("a[href]"); let href = ""; try { href = an ? new URL(an.getAttribute("href"), location.href).href : ""; } catch {}
          return { ok: true, label, href };
        };
        const clickArg = { selector: a.selector, text: a.text, denySrc: CLICK_DENY_SRC };
        let cframe = page; // the frame that holds the matched control (main page first, then embedded frames such as consent dialogs)
        let found = await page.evaluate(clickFind, clickArg);
        if (!found.ok && found.reason === "no visible element matched") {
          for (const fr of page.frames()) {
            if (fr === page.mainFrame()) continue;
            let r2 = null; try { r2 = await fr.evaluate(clickFind, clickArg); } catch {}
            if (r2 && (r2.ok || r2.reason !== "no visible element matched")) { found = r2; cframe = fr; break; } // a refusal inside a frame is reported as such
          }
        }
        let hopRefusal = null;
        if (found.ok && found.href) {
          const pol = effectPolicies.get(page.context()); let hu = null; try { hu = new URL(found.href); } catch {}
          if (pol && hu && /^https?:$/.test(hu.protocol)) {
            if (pol.pinSite && siteOf(hu.hostname) !== pol.pinSite) hopRefusal = `refused: '${found.label}' leads to another website (${hu.hostname}); direct links to another website are refused. Open the other site in a new call`;
            else if (pol.allowedSites && !siteAllowed(hu.hostname, pol.allowedSites)) hopRefusal = `refused: '${found.label}' leads to ${hu.hostname}, which this key may not open`;
          }
          if (hopRefusal) await cframe.evaluate(() => document.querySelectorAll("[data-eye-click]").forEach((e) => e.removeAttribute("data-eye-click"))).catch(() => {});
        }
        if (hopRefusal) { entry.ok = false; entry.note = hopRefusal; entry.blockedNav = 1; }
        else if (!found.ok) { entry.ok = false; entry.note = found.reason; }
        else {
          const urlBefore = page.url();
          try { await cframe.locator('[data-eye-click="1"]').first().click({ timeout: 3000 }); }
          catch (e) {
            try { await cframe.evaluate(() => { const e = document.querySelector('[data-eye-click="1"]'); if (e) e.click(); }); }
            catch (e2) { if (!/context was destroyed|navigat/i.test(String((e2 && e2.message) || e2))) throw e2; /* the click already navigated the page */ }
          }
          await page.waitForLoadState("domcontentloaded", { timeout: 8000 }).catch(() => {});
          await cframe.evaluate(() => document.querySelectorAll("[data-eye-click]").forEach((e) => e.removeAttribute("data-eye-click"))).catch(() => {});
          await page.waitForTimeout(1500);
          entry.ok = true; entry.note = `clicked '${found.label}'` + (page.url() !== urlBefore ? `; page is now ${page.url()}` : "; page address unchanged");
        }
      } else if (a.type === "type") {
        await doType(page, a, ctxInfo, entry);
      } else if (a.type === "submit") {
        await doSubmit(page, a, ctxInfo, entry);
      } else if (a.type === "screenshot") {
        if (extra.length >= MAX_EXTRA_SHOTS) { entry.ok = false; entry.note = `at most ${MAX_EXTRA_SHOTS} intermediate screenshots`; }
        else { extra.push(await shot()); entry.ok = true; entry.note = `intermediate screenshot ${extra.length}`; }
      } else { entry.ok = false; entry.note = "unknown action"; }
    } catch (e) {
      entry.ok = false; entry.note = String((e && e.message) || e).slice(0, 160);
    }
    policyNote(page, polBefore, entry);
    log.push(entry);
  }
  return { log, extra };
}

// A browser that dies or a screenshot that times out mid-call is an infrastructure fault, not an answer about the page. The retry is disclosed in the result.
const TRANSIENT_BROWSER_RE = /target page, context or browser has been closed|browser has been closed|target closed|page\.screenshot: timeout|screenshot.*timeout|connection closed|websocket error|cdp endpoint did not come up|browserType\.connectOverCDP/i;
// Only a capture with NO actions is rerun: opening and photographing a page is the one stage proven safe to repeat. A call with actions is never replayed, because a click or submit can already have had an effect (a GET can change state too); it fails with a truthful message instead.
async function withTransientRetry(run, hasActions = false) {
  try { return await run(); }
  catch (e) {
    if (!TRANSIENT_BROWSER_RE.test(String((e && e.message) || e))) throw e;
    if (hasActions) throw new Error("the browser failed during the capture (" + String((e && e.message) || e).split("\n")[0].slice(0, 120) + "). The requested actions were NOT replayed because they may already have run, so the page state is unknown; start a new call to continue.");
    console.error("[vfmcp] transient browser failure, retrying once:", String((e && e.message) || e).slice(0, 160));
    await new Promise((r) => setTimeout(r, 1500));
    const r = await run();
    r.retriedAfterBrowserFault = true;
    return r;
  }
}
export function capturePageShot(url, opts = {}) {
  const e = opts.engine ?? "auto";
  const chromiumRoute = e === "chromium" || process.env.OBSCURA !== "1"; // "auto" = the configured engine (Obscura in prod); Chromium only when asked
  const t0 = Date.now();
  if (!chromiumRoute) return withTransientRetry(() => capturePageShotImpl(url, opts), !!(opts.actions && opts.actions.length));
  return withHeavyLock(async () => {
    const r = await withTransientRetry(() => capturePageShotImpl(url, opts), !!(opts.actions && opts.actions.length));
    r.heavyWaitMs = Date.now() - t0 - (r.ms || 0);
    return r;
  });
}
// ---- render diagnostics (what the page's CSS/images/fonts actually did during a capture) ----
// Recorded from the browser's own request events and a DOM probe that never reads cssRules (cross-origin
// sheets throw a SecurityError there; we only ask whether a <link> has an attached sheet). A page with no
// stylesheets at all is NOT flagged: only requested-but-failed or requested-but-not-applied ones are.
export function newRenderDiag(t0 = Date.now()) {
  return { t0, events: 0, css: { req: 0, ok: 0, fail: 0, cancel: 0, samples: [], lastMs: null }, img: { req: 0, ok: 0, fail: 0, cancel: 0, samples: [] }, font: { req: 0, ok: 0, fail: 0, cancel: 0, samples: [] }, wait: null, done: new WeakSet() };
}
function shortRes(u) { try { const x = new URL(u); return x.hostname + x.pathname.slice(0, 40) + (x.pathname.length > 40 ? "..." : ""); } catch { return String(u).slice(0, 50); } }
export function attachRenderDiag(page, d) {
  const bucket = (t) => (t === "stylesheet" ? d.css : t === "image" ? d.img : t === "font" ? d.font : null);
  const settle = (rq, okFlag, why) => {
    const t = rq.resourceType(); const b = bucket(t); if (!b || d.done.has(rq)) return;
    d.done.add(rq); // one outcome per request (a failed response can also raise requestfailed)
    if (okFlag) { b.ok++; if (t === "stylesheet") b.lastMs = Date.now() - d.t0; }
    else if (/ERR_ABORTED/i.test(why)) b.cancel++; // cancelled (page moved on, or an engine that reports every finished request this way): not evidence of a failed load
    else { b.fail++; if (b.samples.length < 3) b.samples.push(`${shortRes(rq.url())} ${why}`); }
  };
  try {
    page.on("request", (rq) => { try { const b = bucket(rq.resourceType()); if (b) { b.req++; d.events++; } } catch {} });
    page.on("response", (r) => { try { const st = r.status(); settle(r.request(), st < 400, "HTTP " + st); } catch {} });
    page.on("requestfailed", (rq) => { try { settle(rq, false, String((rq.failure() && rq.failure().errorText) || "failed").slice(0, 40)); } catch {} });
  } catch {}
}
const CSS_PROBE = () => {
  const links = [...document.querySelectorAll('link[rel~="stylesheet" i]')]; let total = 0, applied = 0; const missing = [];
  for (const l of links) {
    const m = (l.media || "").trim();
    let relevant = true; try { relevant = !l.disabled && (!m || matchMedia(m).matches); } catch {}
    if (!relevant) continue;
    total++; if (l.sheet) applied++; else if (missing.length < 3) missing.push(l.href);
  }
  return { links: total, applied, sheets: document.styleSheets ? document.styleSheets.length : 0, missing };
};
const IMG_PROBE = () => {
  const vis = [...document.images].filter((i) => { const r = i.getBoundingClientRect(); return (i.currentSrc || i.src) && r.width > 0 && r.height > 0 && r.top < innerHeight && r.bottom > 0; });
  return { visible: vis.length, broken: vis.filter((i) => i.complete && i.naturalWidth === 0).length, pending: vis.filter((i) => !i.complete).length };
};
export async function waitForStylesheets(page, d, { maxMs = 10_000 } = {}) {
  try {
    const p0 = await page.evaluate(CSS_PROBE);
    if (!(p0.links > p0.applied)) { d.wait = { needed: false }; return; }
    const t = Date.now();
    const ok = await page.waitForFunction(() => { const f = [...document.querySelectorAll('link[rel~="stylesheet" i]')].filter((l) => { const m = (l.media || "").trim(); try { return !l.disabled && (!m || matchMedia(m).matches); } catch { return true; } }); return f.every((l) => l.sheet); }, null, { timeout: maxMs }).then(() => true).catch(() => false);
    d.wait = { needed: true, ms: Date.now() - t, resolved: ok, pendingBefore: p0.links - p0.applied };
  } catch { d.wait = null; }
}
export async function finishRenderDiag(page, d) {
  let css = null, img = null;
  try { css = await page.evaluate(CSS_PROBE); } catch {}
  try { img = await page.evaluate(IMG_PROBE); } catch {}
  const pick = (b) => ({ req: b.req, ok: b.ok, fail: b.fail, cancel: b.cancel || 0, samples: b.samples, lastMs: b.lastMs == null ? null : b.lastMs });
  return { events: d.events, reqCss: pick(d.css), reqImg: pick(d.img), reqFont: pick(d.font), dom: css, img, wait: d.wait };
}
// Text lines for the tool result. Warnings only for evidence of a real problem; unknowns are stated, not flagged.
export function renderDiagLines(r) {
  if (!r) return [];
  const out = [];
  const bits = [];
  const part = (n, x) => `${n} ${x.req} requested: ${x.ok} ok, ${x.fail} failed, ${x.cancel ? x.cancel + " cancelled (not counted as failures), " : ""}${Math.max(0, x.req - x.ok - x.fail - (x.cancel || 0))} unfinished`;
  if (r.events > 0) bits.push(`requests seen: ${part("stylesheets", r.reqCss)}${r.reqCss.lastMs != null ? ` (last finished at ${(r.reqCss.lastMs / 1000).toFixed(1)}s)` : ""}; ${part("images", r.reqImg)}; ${part("fonts", r.reqFont)}`);
  else bits.push("no stylesheet/image/font request events were reported by this browser engine (counts unavailable)");
  if (r.dom) bits.push(`page stylesheets: ${r.dom.applied} of ${r.dom.links} linked sheets applied (${r.dom.sheets} in document)`);
  if (r.img && r.img.visible) bits.push(`visible images: ${r.img.visible - r.img.broken - r.img.pending} loaded, ${r.img.broken} broken, ${r.img.pending} still loading`);
  if (r.wait && r.wait.needed) bits.push(`waited ${(r.wait.ms / 1000).toFixed(1)}s extra for ${r.wait.pendingBefore} pending stylesheet(s): ${r.wait.resolved ? "applied" : "still not applied"}`);
  out.push("render check: " + bits.join("; "));
  const cssFail = r.reqCss.fail > 0;
  // "not applied" counts only with evidence that this engine reports it correctly: some sheet applied, a request failed, or a stylesheet request is still unfinished.
  const cssNotApplied = r.dom && r.dom.links > r.dom.applied && (r.dom.applied > 0 || r.dom.sheets > 0 || cssFail || r.reqCss.req > r.reqCss.ok + r.reqCss.fail + (r.reqCss.cancel || 0));
  if (cssFail || cssNotApplied) out.push(`WARNING: ${cssFail ? r.reqCss.fail + " stylesheet request(s) failed" : ""}${cssFail && cssNotApplied ? " and " : ""}${cssNotApplied ? (r.dom.links - r.dom.applied) + " linked stylesheet(s) were not applied" : ""}${r.reqCss.samples.length ? " (e.g. " + r.reqCss.samples.join("; ") + ")" : ""}. The screenshot may look unstyled; it is a real capture of what loaded, not a verified full-fidelity render.`);
  if (r.reqImg.fail > 0 || (r.img && r.img.broken > 0)) out.push(`WARNING: ${r.reqImg.fail} image request(s) failed and ${r.img ? r.img.broken : 0} visible image(s) are broken${r.reqImg.samples.length ? " (e.g. " + r.reqImg.samples.join("; ") + ")" : ""}. Those images are missing or show alt text in the screenshot.`);
  return out;
}

async function capturePageShotImpl(url, { waitMs = 8000, format = "jpeg", maxMs = 90_000, focusVideo = false, actions = [], autoConsent = true, cookies = null, keepSession = false, secrets = null, allowedSites = null, scroll = true, engine = "auto", fullPage = false } = {}) {
  const eng = engine === "chromium" ? "chromium" : "default";
  const tStart = Date.now();
  return withBrowser(async (ctx, ctrl = {}) => {
    let cookieNote = null;
    if (cookies && cookies.length) {
      try { await ctx.addCookies(cookies); cookieNote = `restored ${cookies.length} saved cookies for this user`; } catch (e) { cookieNote = "could not restore the saved session: " + String((e && e.message) || e).slice(0, 80); }
    }
    if (!effectPolicies.has(ctx)) await installEffectPolicy(ctx, { pinUrl: url, allowedSites });
    else { const pol0 = effectPolicies.get(ctx); try { pol0.pinSite = siteOf(new URL(url).hostname); } catch {} pol0.allowedSites = allowedSites || null; } // guardContext (Chromium) policy: same pin and allowlist
    const page = await ctx.newPage();
    const rdiag = newRenderDiag(tStart);
    attachRenderDiag(page, rdiag);
    let status = null;
    let navError = null;
    try {
      const resp = await page.goto(url, { waitUntil: "domcontentloaded", timeout: 45_000 });
      status = resp ? resp.status() : null;
    } catch (e) {
      navError = String((e && e.message) || e).slice(0, 200);
    }
    await page.waitForTimeout(Math.min(Math.max(waitMs, 0), 30_000));
    // Let the network settle (bounded; many app pages never go fully idle).
    await page.waitForLoadState("networkidle", { timeout: 6000 }).catch(() => {});
    // Stylesheet readiness: if page stylesheets were requested but are not applied yet, wait a bounded extra time
    // (observed: a capture taken while the main CSS was still pending looks unstyled). No reload, no replay.
    await waitForStylesheets(page, rdiag);
    // Lazy-loaded images: scroll down in viewport steps (bounded), then back to the
    // top, so grids of images/cards are really loaded when the screenshot is taken.
    let scrolled = false;
    if (scroll && !focusVideo && !ctrl.memSoft && !(actions && actions.length)) {
      try {
        const dims = await page.evaluate(() => ({ step: Math.max(400, Math.floor(window.innerHeight * 0.8)), h: document.documentElement.scrollHeight }));
        for (let y = dims.step, n = 0; y <= Math.min(dims.h, dims.step * 8) && n < 8 && !ctrl.memSoft; y += dims.step, n++) {
          await page.evaluate((yy) => window.scrollTo(0, yy), y);
          await page.waitForTimeout(350);
        }
        await page.evaluate(() => window.scrollTo(0, 0));
        await page.waitForTimeout(600);
        await page.waitForFunction(
          () => [...document.images].filter((i) => { const r = i.getBoundingClientRect(); return r.top < innerHeight && r.bottom > 0; }).every((i) => i.complete),
          null, { timeout: 4000 }
        ).catch(() => {});
        scrolled = true;
      } catch {}
    }
    // (scroll and dialog handling are skipped when the caller passes actions: those control the page themselves)
    // A login/signup modal that appeared while scrolling: close it with the page's own
    // Escape handling (a normal key press, no DOM removal). Disclosed in the state.
    let escaped = false;
    try {
      if (await page.locator('[role="dialog"]:visible, [aria-modal="true"]:visible').first().isVisible({ timeout: 800 })) {
        await page.keyboard.press("Escape");
        await page.waitForTimeout(700);
        escaped = !(await page.locator('[role="dialog"]:visible, [aria-modal="true"]:visible').first().isVisible({ timeout: 500 }).catch(() => false));
      }
    } catch {}
    const consent = autoConsent ? await dismissConsent(page) : { dismissed: false, skipped: true };
    // Dismiss one obstructing overlay through the page's OWN close control
    // (normal UI click, never DOM removal). Disclosed in the returned state.
    let dismissedOverlay = false;
    const closeCandidates = [
      'div[role="dialog"] button[aria-label="Close"]',
      'div[role="dialog"] div[role="button"][aria-label="Close"]',
      'div[role="dialog"] [aria-label="close" i]',
      'button[aria-label="Close"]',
    ];
    for (const sel of closeCandidates) {
      try {
        const el = page.locator(sel).first();
        if (await el.isVisible({ timeout: 1200 })) {
          await el.click({ timeout: 2500 });
          dismissedOverlay = true;
          await page.waitForTimeout(1000);
          break;
        }
      } catch {}
    }
    const state = await page
      .evaluate(() => ({
        url: location.href,
        title: document.title,
        anchors: document.querySelectorAll("a").length,
        imagesLoaded: [...document.querySelectorAll("img")].filter((i) => i.complete && i.naturalWidth > 0).length,
        text: document.body ? document.body.innerText.trim().replace(/\s+/g, " ").slice(0, 600) : "",
      }))
      .catch(() => null);
    if (state) state.dismissedOverlay = dismissedOverlay;
    if (state) state.render = await finishRenderDiag(page, rdiag);
    if (state) state.consent = consent;
    if (state) { state.scrolled = scrolled; state.escapedDialog = escaped; }
    // Optional video targeting: scroll the first <video> into view, start it if
    // paused (the element's own play()), and measure whether it actually advances.
    if (focusVideo) {
      try {
        let hasVideo = await page.evaluate(() => !!document.querySelector("video"));
        if (!hasVideo) {
          // Some players (e.g. Instagram reels) mount the <video> late; retry once.
          await page.waitForTimeout(3000);
          hasVideo = await page.evaluate(() => !!document.querySelector("video"));
        }
        if (hasVideo) {
          await page.evaluate(() => {
            const v = document.querySelector("video");
            v.scrollIntoView({ block: "center" });
          });
          await page.waitForTimeout(1200);
          await page.evaluate(() => {
            const v = document.querySelector("video");
            if (v && v.paused) return v.play().catch(() => {});
          });
          const t1 = await page.evaluate(() => { const v = document.querySelector("video"); return v ? v.currentTime : null; });
          await page.waitForTimeout(2000);
          const t2 = await page.evaluate(() => { const v = document.querySelector("video"); return v ? v.currentTime : null; });
          // Scrolling can re-trigger a signup/consent popup; dismiss once more
          // through the page's own close control before the screenshot.
          for (const sel of closeCandidates) {
            try {
              const el = page.locator(sel).first();
              if (await el.isVisible({ timeout: 1000 })) {
                await el.click({ timeout: 2000 });
                dismissedOverlay = true;
                if (state) state.dismissedOverlay = true;
                await page.waitForTimeout(800);
                break;
              }
            } catch {}
          }
          // Aspect ratio: with no viewport set, a portrait video can be laid out
          // in a landscape (1280x720) box and drawn stretched (observed 2026-11-27:
          // 720x1280 video in a 1280x721 element). For a portrait video use a
          // portrait viewport so the page lays it out at its own ratio, then
          // measure and report the intrinsic size vs the drawn box.
          const dims = await page.evaluate(() => { const v = document.querySelector("video"); return v ? { vw: v.videoWidth, vh: v.videoHeight } : null; }).catch(() => null);
          let viewportChanged = false;
          if (dims && dims.vw > 0 && dims.vh > dims.vw * 1.1) {
            try {
              await page.setViewportSize({ width: 540, height: 960 });
              await page.waitForTimeout(2500);
              viewportChanged = true;
            } catch {}
          }
          const geo = await page.evaluate(() => {
            const v = document.querySelector("video");
            if (!v) return null;
            const b = v.getBoundingClientRect();
            return { vw: v.videoWidth, vh: v.videoHeight, bw: Math.round(b.width), bh: Math.round(b.height) };
          }).catch(() => null);
          let aspect = null;
          if (geo && geo.vw > 0 && geo.vh > 0 && geo.bw > 0 && geo.bh > 0) {
            const distortionPct = Math.round(Math.abs((geo.bw / geo.bh) / (geo.vw / geo.vh) - 1) * 1000) / 10;
            aspect = { intrinsic: [geo.vw, geo.vh], box: [geo.bw, geo.bh], distortionPct, viewportChanged };
          }
          if (state) state.video = {
            found: true,
            currentTimeStart: t1,
            currentTimeAfter2s: t2,
            advancing: t1 != null && t2 != null && t2 > t1 + 0.3,
            aspect,
          };
        } else if (state) state.video = { found: false };
      } catch {
        if (state) state.video = { found: null };
      }
    }
    const shotOpts = { type: format === "png" ? "png" : "jpeg", ...(format === "png" ? {} : { quality: 80 }), timeout: 15_000 };
    let actionLog = null; let extraShots = [];
    if (actions && actions.length) {
      const r = await runActions(page, actions, { shot: () => page.screenshot(shotOpts), secrets });
      actionLog = r.log; extraShots = r.extra;
      const st2 = await page.evaluate(() => ({ url: location.href, title: document.title, text: document.body ? document.body.innerText.trim().replace(/\s+/g, " ").slice(0, 600) : "", scrollY: Math.round(window.scrollY), pageHeight: document.documentElement.scrollHeight })).catch(() => null);
      if (st2 && state) Object.assign(state, st2);
      if (state) { await waitForStylesheets(page, rdiag, { maxMs: 4000 }); state.render = await finishRenderDiag(page, rdiag); }
    }
    const buf = await page.screenshot({
      type: format === "png" ? "png" : "jpeg",
      ...(fullPage && !focusVideo ? { fullPage: true, clip: { x: 0, y: 0, width: 1366, height: Math.min(2400, Math.max(768, await page.evaluate(() => document.documentElement.scrollHeight).catch(() => 768))) } } : {}),
      ...(format === "png" ? {} : { quality: 80 }),
      timeout: 15_000,
    });
    let cookiesOut = null;
    if (keepSession) { try { cookiesOut = await ctx.cookies(); } catch {} }
    await page.close().catch(() => {});
    if (state) { state.peakMemMB = ctrl.peakMB || null; state.memCapped = !!ctrl.memSoft; state.net = (effectPolicies.get(page.context()) || {}).net || null; state.sys = sysLine(ctrl); state.memWhy = ctrl.memWhy || null; state.peakContainerMB = ctrl.peakContainerMB || null; state.containerLimitMB = ctrl.container ? ctrl.container.limitMB : null; }
    return { buf, status, navError, state, actionLog, extraShots, cookiesOut, cookieNote, ms: Date.now() - tStart };
  }, { maxMs, engine: eng });
}

// Instagram reel -> several screenshots at real MEDIA times, from the public embed
// page. plan(duration) returns the target media times (seconds). Each frame is the
// page screenshot taken when video.currentTime was read next to the target, and
// reports the observed media time. Seek is tried first; if the engine ignores it we
// wait for real-time playback to reach the target. Never returns a poster or an
// unmounted player as a frame: with no playing video it throws.
export async function captureReelFrames(embedUrl, plan, { format = "jpeg", maxMs = 120_000 } = {}) {
  return withBrowser(async (ctx) => {
    const started = Date.now();
    const page = await ctx.newPage();
    let status = null;
    let navError = null;
    try {
      const resp = await page.goto(embedUrl, { waitUntil: "domcontentloaded", timeout: 45_000 });
      status = resp ? resp.status() : null;
    } catch (e) {
      navError = String((e && e.message) || e).slice(0, 200);
    }
    let has = false;
    for (let i = 0; i < 10 && !has; i++) {
      await page.waitForTimeout(i === 0 ? 3000 : 1500);
      has = await page.evaluate(() => !!document.querySelector("video")).catch(() => false);
    }
    if (!has) throw new Error(`no video mounted on the Instagram embed page (HTTP ${status}${navError ? ", " + navError : ""}); only a poster or login page was available, so no frames were captured`);
    await page.evaluate(() => { const v = document.querySelector("video"); v.muted = true; v.scrollIntoView({ block: "center" }); return v.play().catch(() => {}); });
    await page.waitForTimeout(1500);
    const dims = await page.evaluate(() => { const v = document.querySelector("video"); return { vw: v.videoWidth, vh: v.videoHeight, dur: Number.isFinite(v.duration) ? v.duration : null }; });
    if (!dims.vw || !dims.vh) throw new Error("the video never loaded (no intrinsic size); no frames were captured");
    if (dims.vh > dims.vw * 1.1) {
      try { await page.setViewportSize({ width: 540, height: 960 }); await page.waitForTimeout(2500); } catch {}
    }
    const targets = plan(dims.dur);
    if (!targets.length) throw new Error("no timestamps to capture");
    const readT = () => page.evaluate(() => { const v = document.querySelector("video"); return v ? { t: v.currentTime, paused: v.paused, rs: v.readyState, seeking: v.seeking } : null; });
    const frames = [];
    const missed = [];
    let prev = null;
    const crypto = await import("node:crypto");
    for (const target of targets) {
      if (Date.now() - started > maxMs - 12_000) { missed.push({ t: target, reason: "time budget reached" }); continue; }
      if (dims.dur != null && target > dims.dur + 0.05) { missed.push({ t: target, reason: `beyond the video's duration (${dims.dur.toFixed(2)}s)` }); continue; }
      let r = await readT();
      let how = "playback";
      if (r && Math.abs(r.t - target) > 0.3) {
        // Pause so playback cannot drift, then seek and wait for the engine to honour it.
        await page.evaluate((tt) => new Promise((res) => { const v = document.querySelector("video"); v.pause(); let done = false; const fin = () => { if (!done) { done = true; res(); } }; v.addEventListener("seeked", fin, { once: true }); v.currentTime = tt; setTimeout(fin, 5000); }), target).catch(() => {});
        for (let i = 0; i < 20; i++) {
          await page.waitForTimeout(250);
          r = await readT();
          if (r && Math.abs(r.t - target) <= 0.15 && !r.seeking && r.rs >= 2) { how = "seek"; break; }
        }
      } else if (r) how = "already-there";
      if (how === "playback") {
        // Seek not honoured: let real-time playback reach the target (bounded).
        await page.evaluate(() => { const v = document.querySelector("video"); if (v.paused) return v.play().catch(() => {}); }).catch(() => {});
        const waitUntil = Date.now() + Math.min(20_000, Math.max(3000, (target - (r ? r.t : 0)) * 1000 + 3000));
        while (r && r.t < target - 0.05 && Date.now() < waitUntil && Date.now() - started < maxMs - 12_000) {
          await page.waitForTimeout(150);
          r = await readT();
        }
        if (!r || r.t < target - 0.05) { missed.push({ t: target, reason: `playback did not reach ${target}s (stopped at ${r ? r.t.toFixed(2) : "?"}s)` }); continue; }
        if (r.t > target + 1.5) { missed.push({ t: target, reason: `could not seek back; playback is already at ${r.t.toFixed(2)}s` }); continue; }
      }
      if (!r || (r.paused && how !== "seek") || r.rs < 2) { missed.push({ t: target, reason: "video was paused or had no decoded frame" }); continue; }
      const before = r.t;
      const buf = await page.screenshot({ type: format === "png" ? "png" : "jpeg", ...(format === "png" ? {} : { quality: 80 }), timeout: 15_000 });
      const after = (await readT())?.t ?? before;
      const hash = crypto.createHash("sha1").update(buf).digest("hex");
      const note = [];
      if (prev && prev.hash === hash && Math.abs(before - prev.t) > 0.3) note.push("image is byte-identical to the previous frame although media time advanced");
      if (Math.abs(after - before) > 0.5) note.push(`playback moved ${(after - before).toFixed(2)}s while the screenshot was taken`);
      prev = { hash, t: before };
      frames.push({ t: Math.round(before * 100) / 100, targetT: target, how, buf, note: note.join("; ") || null });
    }
    await page.close().catch(() => {});
    if (!frames.length) throw new Error("no frame could be captured at a real media time: " + missed.map((m) => `${m.t}s: ${m.reason}`).join("; "));
    return { frames, missed, dims, status, navError };
  }, { maxMs });
}

// Full YouTube route in one browser session (the stream URL is session/IP-bound,
// so resolve + capture must share the session).
export async function browserEndToEnd(youtubeUrl, timestamps, opts = {}) {
  return withBrowser(async (ctx) => {
   try {
    console.log("[vfmcp] resolver scan start");
    const resolver = process.env.RESOLVER === "ytmp3" ? resolveViaYtmp3 : resolveViaY2Mate;
    console.log("[vfmcp] resolver:", process.env.RESOLVER === "ytmp3" ? "ytmp3" : "y2mate");
    const { streamUrl, pageTitle, userAgent } = await resolver(ctx, youtubeUrl, opts);
    console.log("[vfmcp] resolver scan done");

    // Identity check, fail closed: the title the resolver resolved must contain
    // the video's own title (YouTube oEmbed, fetched server-side). A duration
    // match alone is never accepted as identity.
    if (opts.expectedTitle) {
      const want = normTitle(opts.expectedTitle);
      const got = normTitle(pageTitle);
      if (!want || !got || !got.includes(want.slice(0, Math.min(want.length, 24)))) {
        throw new Error(
          "resolver identity check failed: the resolver's page does not name the requested video; failing closed"
        );
      }
      console.log("[vfmcp] identity check passed");
    }

    // Capture runs on ffmpeg (playback-capable decoder), never on the resolver
    // engine - Obscura has no media playback by design. The resolver session's
    // UA/cookies go with the request because resolver stream URLs are
    // session-bound. opts.captureFrame is injected by server.js (ffmpeg seek).
    if (typeof opts.captureFrame !== "function")
      throw new Error("no ffmpeg capture callback configured; failing closed");
    const ua = userAgent || null;
    const cookies = await ctx.cookies().catch(() => []);
    const cookieHeader = cookies.map((c) => `${c.name}=${c.value}`).join("; ");
    const frames = [];
    for (const t of timestamps) {
      // ffmpeg fails honestly past the end of the stream ("no frame at t").
      const buf = await opts.captureFrame(streamUrl, t, { userAgent: ua, cookieHeader });
      frames.push({ t, buf });
    }
    return { streamUrl, frames };
   } catch (err) {
    // Best-effort real page evidence at the moment of failure (before cleanup).
    for (const p of ctx.pages()) {
      if (p.isClosed()) continue;
      try {
        const buf = await p.screenshot({ type: "jpeg", quality: 45, timeout: 8000 });
        err.shotB64 = buf.toString("base64");
      } catch {}
      break;
    }
    throw err;
   }
  });
}
