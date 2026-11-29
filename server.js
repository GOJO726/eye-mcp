// video-frames-mcp: MCP server + HTTP API that returns real frames from a video
// at requested timestamps, as image content the model can see.
//
// Frame source strategies:
//   - direct media URL (mp4/webm/...)  -> ffmpeg seeks on the URL, no full download
//   - YouTube (and other yt-dlp sites) -> yt-dlp resolves a playable stream URL,
//     then ffmpeg seeks on that stream (no full download)
//
// Transports:
//   - MCP Streamable HTTP at POST /mcp   (Claude custom connector, any MCP client)
//   - REST  POST /api/frames             (plain JSON, for other integrations)
//   - GET  /health

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import express from "express";
import { z } from "zod";
import { randomUUID } from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import dns from "node:dns/promises";
import { browserEndToEnd, capturePageShot, captureReelFrames, httpStatusWarning, netStatsLine, renderDiagLines, runInSlot, siteAllowed } from "./browser-backend.js";
import { run } from "./proc.js";
import { mountOAuth, DEFAULT_REDIRECT_ALLOW } from "./oauth.js";

const PORT = process.env.PORT || 8080;
const MAX_FRAMES_HARD = 20;
const FFMPEG_TIMEOUT_MS = 60_000;
const YTDLP_TIMEOUT_MS = 60_000;

const YOUTUBE_RE = /(^|\.)youtube\.com$|(^|\.)youtu\.be$/;
const COOKIES_FILE = process.env.COOKIES_FILE || null; // optional Netscape cookies.txt for YouTube bot-check
const BROWSER_FALLBACK = process.env.BROWSER_FALLBACK !== "0"; // resolver+playback browser route for YouTube
const MCP_TOKEN = process.env.MCP_TOKEN || null; // if set, require Bearer auth on /mcp and /api/frames
const POT_PROVIDER = process.env.POTPROVIDER === "1"; // loopback PO-token provider for yt-dlp (bgutil), one bounded attempt

// SSRF guard for direct media URLs: http(s) only, no private/loopback targets,
// checked both as literals and after DNS resolution. Remaining limit: ffmpeg and
// yt-dlp follow redirects and re-resolve on their own, so a host that re-resolves
// to a private address mid-request is not pinned. Set ALLOWED_HOSTS to bind direct
// URLs to known hosts, and always keep MCP_TOKEN set on a reachable server.
const PRIVATE_HOST_RE = /^(localhost|0\.0\.0\.0|::1|\[::1\]|.*\.(local|internal|lan))$|^(127|10|169\.254|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\./i;
const ALLOWED_HOSTS = (process.env.ALLOWED_HOSTS || "")
  .split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
// PUBLIC=1 means the server is internet-reachable: direct-URL fetches are then
// restricted to ALLOWED_HOSTS (startup fails if it is empty). This closes the
// redirect/DNS re-resolution gap for public deployments instead of leaving the
// allowlist as advice. YouTube URLs are exempt: they go through yt-dlp, whose
// targets are YouTube's own hosts.
const PUBLIC_MODE = process.env.PUBLIC === "1";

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

async function assertFetchableUrl(u) {
  let parsed;
  try {
    parsed = new URL(u);
  } catch {
    throw new Error("invalid URL");
  }
  if (!/^https?:$/.test(parsed.protocol)) throw new Error("only http(s) URLs are supported");
  const host = parsed.hostname.toLowerCase();
  if (PRIVATE_HOST_RE.test(host) || isPrivateIp(host)) {
    throw new Error("private/loopback addresses are not allowed");
  }
  if ((ALLOWED_HOSTS.length || PUBLIC_MODE) && !YOUTUBE_RE.test(host) && !ALLOWED_HOSTS.includes(host)) {
    throw new Error("host is not in ALLOWED_HOSTS");
  }
  // DNS check: refuse if the hostname resolves to any private address.
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(host) && !host.includes(":")) {
    let addrs;
    try {
      addrs = await dns.lookup(host, { all: true });
    } catch {
      throw new Error("hostname does not resolve");
    }
    if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) {
      throw new Error("hostname resolves to a private address");
    }
  }
  return parsed;
}


function isYouTubeUrl(u) {
  try {
    return YOUTUBE_RE.test(new URL(u).hostname);
  } catch {
    return false;
  }
}


async function resolveSource(url) {
  if (!isYouTubeUrl(url)) {
    return { streamUrl: url, title: null, duration: null, resolver: "direct" };
  }
  // yt-dlp: resolve metadata + a playable progressive stream URL, no download.
  let stdout;
  try {
    ({ stdout } = await run(
    "yt-dlp",
    [
      ...(COOKIES_FILE ? ["--cookies", COOKIES_FILE] : []),
      "--no-playlist",
      "-f", "best[ext=mp4][height<=720]/best[height<=720]/best",
      "--print", "%(title)s\t%(duration)s\t%(url)s",
      url,
    ],
    { timeout: YTDLP_TIMEOUT_MS, maxBuffer: 16 * 1024 * 1024 }
    ));
  } catch (err) {
    const stderr = String(err.stderr || "");
    const errLine = (stderr.split("\n").find((l) => l.startsWith("ERROR:")) || "").replace(/^ERROR: \[youtube\] \w+: /, "").trim();
    if (/not a bot|Sign in/i.test(stderr)) {
      throw new Error(COOKIES_FILE
        ? "YouTube still refused with the configured cookies file - the cookies may be expired or the IP flagged. Direct video URLs keep working."
        : "YouTube blocked this server's IP with a bot check (\"Sign in to confirm you're not a bot\"). Set COOKIES_FILE to a cookies.txt exported from a signed-in browser, or use direct video URLs.");
    }
    throw new Error(errLine || err.message);
  }
  const line = stdout.trim().split("\n")[0];
  const [title, duration, streamUrl] = line.split("\t");
  if (!streamUrl) throw new Error("yt-dlp returned no playable stream URL");
  return {
    streamUrl,
    title: title || null,
    duration: duration ? Number(duration) : null,
    resolver: "yt-dlp",
  };
}

function computeTimestamps({ timestamps, interval, start, end, duration }) {
  if (Array.isArray(timestamps) && timestamps.length) {
    return timestamps.map((t) => Number(t)).filter((t) => Number.isFinite(t) && t >= 0);
  }
  const s = Number.isFinite(start) ? start : 0;
  const e = Number.isFinite(end) ? end : duration;
  if (!Number.isFinite(e)) throw new Error("need timestamps, or end/interval with a known duration");
  const step = Number.isFinite(interval) && interval > 0 ? interval : 1;
  const out = [];
  for (let t = s; t <= e && out.length < MAX_FRAMES_HARD * 4; t += step) out.push(t);
  return out;
}

async function extractFrame(streamUrl, t, { width, format, session, timeoutMs }, tmpDir) {
  const out = path.join(tmpDir, `f_${t}.${format === "png" ? "png" : "jpg"}`);
  const args = [
    "-hide_banner", "-loglevel", "error",
    "-ss", String(t),          // seek before input: fast, keyframe-accurate enough for research
  ];
  if (session && (session.userAgent || session.cookieHeader)) {
    let h = "";
    if (session.userAgent) h += `User-Agent: ${session.userAgent}\r\n`;
    if (session.cookieHeader) h += `Cookie: ${session.cookieHeader}\r\n`;
    args.push("-headers", h);
  }
  args.push(
    "-i", streamUrl,
    "-frames:v", "1",
    "-q:v", "3"
  );
  if (width) args.push("-vf", `scale=${width}:-2`);
  args.push("-y", out);
  await run("ffmpeg", args, { timeout: Math.min(FFMPEG_TIMEOUT_MS, timeoutMs ?? FFMPEG_TIMEOUT_MS) });
  const buf = await fs.readFile(out);
  if (!buf.length) throw new Error(`no frame at ${t}s (past end of video?)`);
  return buf;
}


// YouTube's own oEmbed endpoint: title of the requested video, no API key.
// Used to verify that a resolver actually resolved the requested video.
async function fetchYouTubeTitle(url) {
  try {
    const ctrl = new AbortController();
    const to = setTimeout(() => ctrl.abort(), 15_000);
    const res = await fetch(
      "https://www.youtube.com/oembed?format=json&url=" + encodeURIComponent(url),
      { signal: ctrl.signal }
    );
    clearTimeout(to);
    if (!res.ok) return null;
    const data = await res.json();
    return typeof data.title === "string" && data.title.trim() ? data.title.trim() : null;
  } catch {
    return null;
  }
}

// Capture scheduler. Each capture runs its own engine process, so concurrency is
// bounded by CAPTURE_CONCURRENCY (default 1: the measured-safe value for the 512MB
// free instance, see qualification evidence). Extra requests wait in a FIFO queue
// (CAPTURE_QUEUE_MAX waiting, CAPTURE_QUEUE_WAIT_MS each) and the result says how
// long it was queued: queued is NOT parallel. Each user may hold CAPTURE_PER_USER
// active+queued captures so one user cannot fill the queue.
const CAPTURE_CONCURRENCY = Math.max(1, Math.min(4, parseInt(process.env.CAPTURE_CONCURRENCY || "1", 10) || 1));
const CAPTURE_QUEUE_MAX = Math.max(0, parseInt(process.env.CAPTURE_QUEUE_MAX || "6", 10) || 0);
const CAPTURE_QUEUE_WAIT_MS = Math.max(1000, parseInt(process.env.CAPTURE_QUEUE_WAIT_MS || "150000", 10) || 150000);
const CAPTURE_PER_USER = Math.max(1, parseInt(process.env.CAPTURE_PER_USER || "2", 10) || 2);
const slotBusy = new Array(CAPTURE_CONCURRENCY).fill(false);
const captureQueue = [];
const userLoad = new Map();
function takeSlot() {
  const i = slotBusy.indexOf(false);
  if (i >= 0) slotBusy[i] = true;
  return i;
}
function releaseSlot(i) {
  slotBusy[i] = false;
  while (captureQueue.length) {
    const j = takeSlot();
    if (j < 0) return;
    const w = captureQueue.shift();
    clearTimeout(w.timer);
    w.resolve(j);
  }
}
async function withCaptureSlot(user, fn, { media = false } = {}) {
  const u = user || "anon";
  if ((userLoad.get(u) || 0) >= CAPTURE_PER_USER)
    throw new Error(`you already have ${CAPTURE_PER_USER} captures running or waiting; wait for one to finish`);
  const t0 = Date.now();
  let slot = takeSlot();
  if (slot < 0) {
    if (captureQueue.length >= CAPTURE_QUEUE_MAX)
      throw new Error("server busy: all capture slots are in use and the wait queue is full; retry shortly");
    userLoad.set(u, (userLoad.get(u) || 0) + 1);
    try {
      slot = await new Promise((resolve, reject) => {
        const w = { resolve };
        w.timer = setTimeout(() => {
          const k = captureQueue.indexOf(w);
          if (k >= 0) captureQueue.splice(k, 1);
          reject(new Error(`server busy: waited ${Math.round(CAPTURE_QUEUE_WAIT_MS / 1000)}s in the queue without a free capture slot; retry shortly`));
        }, CAPTURE_QUEUE_WAIT_MS);
        captureQueue.push(w);
      });
    } catch (e) {
      userLoad.set(u, userLoad.get(u) - 1);
      throw e;
    }
  } else {
    userLoad.set(u, (userLoad.get(u) || 0) + 1);
  }
  const queuedMs = Date.now() - t0;
  console.log(`[vfmcp] ${media ? "media" : "capture"} start user=${u} slot=${slot} queued_ms=${queuedMs} active=${slotBusy.filter(Boolean).length} waiting=${captureQueue.length}`);
  try {
    const value = media ? await fn(mediaBudget()) : await runInSlot(slot, fn);
    return { value, queuedMs };
  } finally {
    userLoad.set(u, userLoad.get(u) - 1);
    if (userLoad.get(u) <= 0) userLoad.delete(u);
    releaseSlot(slot);
  }
}

// Non-browser media extraction (ffmpeg direct URLs, yt-dlp route) shares the SAME worker slots as
// browser captures (withCaptureSlot, media:true), so total simultaneous workers, browsers plus
// ffmpegs, never exceeds CAPTURE_CONCURRENCY, and the per-user cap and FIFO queue are shared.
// MEDIA_TOTAL_MS bounds one request's slot hold: each subprocess timeout is clamped to the time
// left, and a timed-out child is SIGTERMed then SIGKILLed (process group) after KILL_GRACE_MS.
const MEDIA_TOTAL_MS = Math.max(10_000, parseInt(process.env.MEDIA_TOTAL_MS || "180000", 10) || 180000);
function mediaBudget() {
  const deadline = Date.now() + MEDIA_TOTAL_MS;
  return () => {
    const left = deadline - Date.now();
    if (left <= 1000) throw new Error(`media extraction exceeded the ${Math.round(MEDIA_TOTAL_MS / 1000)}s total budget; ask for fewer frames`);
    return left;
  };
}

async function getFrames(params, user) {
  const { url, width } = params;
  const format = params.format ?? "jpeg";
  const maxFrames = Math.min(params.max_frames ?? MAX_FRAMES_HARD, MAX_FRAMES_HARD);
  const reelEmbed = instagramReelFramesUrl(url);
  if (reelEmbed) {
    // Instagram reels are not direct video files and not in ALLOWED_HOSTS (which only
    // guards ffmpeg/yt-dlp fetches). They are captured by playing the public embed in
    // the guarded browser, same SSRF checks as page-shot. ALLOWED_HOSTS is not widened.
    await assertPublicPageUrl(reelEmbed);
    let plannedTotal = null;
    const { value: reel, queuedMs: reelQueuedMs } = await withCaptureSlot(user, () =>
      captureReelFrames(reelEmbed, (dur) => { const all = computeTimestamps({ ...params, duration: dur }); plannedTotal = all.length; return all.slice(0, maxFrames); }, { format, maxMs: 120_000 }));
    return {
      src: { title: `Instagram reel (embed ${reelEmbed})`, duration: reel.dims.dur, resolver: "instagram-embed-browser" },
      frames: reel.frames,
      missed: reel.missed,
      requestedUrl: url,
      effectiveUrl: reelEmbed,
      dims: reel.dims,
      plannedTotal,
      maxFrames,
      format,
      queuedMs: reelQueuedMs,
    };
  }
  await assertFetchableUrl(url);

  if (isYouTubeUrl(url)) {
    // Server-side yt-dlp is bot-walled from datacenter IPs (verified live): without
    // a cookies file there is no changed condition, so do not retry it - go straight
    // to the resolver+playback browser route. With cookies, yt-dlp gets one attempt.
    if (COOKIES_FILE || POT_PROVIDER) {
      try {
        console.log("[vfmcp] yt-dlp resolve start");
        const { value: yt, queuedMs: ytQueuedMs } = await withCaptureSlot(user, async (checkBudget) => {
          checkBudget();
          const src = await resolveSource(url);
          const ts = computeTimestamps({ ...params, duration: src.duration }).slice(0, maxFrames);
          if (!ts.length) throw new Error("no timestamps to capture");
          const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "vfmcp-"));
          try {
            const frames = [];
            for (const t of ts) {
              const left = checkBudget();
              frames.push({ t, buf: await extractFrame(src.streamUrl, t, { width, format, timeoutMs: left }, tmpDir) });
            }
            return { src, frames, format };
          } finally {
            await fs.rm(tmpDir, { recursive: true, force: true });
          }
        }, { media: true });
        return { ...yt, queuedMs: ytQueuedMs };
      } catch (err) {
        if (!BROWSER_FALLBACK) throw err;
        console.log("[vfmcp] yt-dlp failed, using browser route:", String(err.message || err).slice(0, 120));
        if (POT_PROVIDER) console.log("[vfmcp] yt-dlp stderr tail:", String(err.stderr || "").slice(-500).replace(/\n/g, " | "));
      }
    }
    if (!BROWSER_FALLBACK) throw new Error("YouTube URLs need the browser route but BROWSER_FALLBACK=0");
    // Fail closed on identity: the resolver route only runs when the video's own
    // metadata (YouTube oEmbed title) can be fetched and matched against what the
    // resolver resolved. No title, no match -> clear error, never unverified frames.
    const expectedTitle = await fetchYouTubeTitle(url);
    if (!expectedTitle)
      throw new Error("could not fetch the video's own metadata to verify resolver identity; failing closed. Direct video file URLs (mp4/webm/...) keep working.");
    const ts = computeTimestamps({ ...params, duration: null }).slice(0, maxFrames);
    if (!ts.length) throw new Error("no timestamps to capture");
    const { value: frames, queuedMs } = await withCaptureSlot(user, async () => {
      console.log("[vfmcp] browser route start");
      const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "vfmcp-"));
      try {
        const r = await browserEndToEnd(url, ts, {
          width, format, expectedTitle,
          captureFrame: (su, t, session) => extractFrame(su, t, { width, format, session }, tmpDir),
        });
        return r.frames;
      } finally {
        await fs.rm(tmpDir, { recursive: true, force: true });
      }
    });
    console.log("[vfmcp] browser route done");
    return {
      src: { streamUrl: null, title: expectedTitle, duration: frames[0]?.duration ?? null, resolver: "browser-playback" },
      frames,
      format,
      queuedMs,
    };
  }

  const { value: direct, queuedMs: mediaQueuedMs } = await withCaptureSlot(user, async (checkBudget) => {
    checkBudget();
    const src = await resolveSource(url);
    const ts = computeTimestamps({ ...params, duration: src.duration }).slice(0, maxFrames);
    if (!ts.length) throw new Error("no timestamps to capture");
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "vfmcp-"));
    try {
      const frames = [];
      for (const t of ts) {
        const left = checkBudget();
        frames.push({ t, buf: await extractFrame(src.streamUrl, t, { width, format, timeoutMs: left }, tmpDir) });
      }
      return { src, frames, format };
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  }, { media: true });
  return { ...direct, queuedMs: mediaQueuedMs };
}

// Public web page check for the screenshot route: same http(s)+private-IP+DNS
// guards as assertFetchableUrl, but NOT pinned to ALLOWED_HOSTS. Justification:
// page-shot fetches run inside guardContext, which re-checks every request
// (including each redirect hop) against the private-address rules, so the
// redirect/DNS-re-resolution gap that the allowlist closes for ffmpeg/yt-dlp
// does not exist on the browser route.
async function assertPublicPageUrl(u) {
  let parsed;
  try {
    parsed = new URL(u);
  } catch {
    throw new Error("invalid URL");
  }
  if (!/^https?:$/.test(parsed.protocol)) throw new Error("only http(s) URLs are supported");
  const host = parsed.hostname.toLowerCase();
  if (PRIVATE_HOST_RE.test(host) || isPrivateIp(host)) {
    throw new Error("private/loopback addresses are not allowed");
  }
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(host) && !host.includes(":")) {
    let addrs;
    try {
      addrs = await dns.lookup(host, { all: true });
    } catch {
      throw new Error("hostname does not resolve");
    }
    if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) {
      throw new Error("hostname resolves to a private address");
    }
  }
  return parsed;
}

// Instagram reel links open a login wall for a logged-out browser (observed 2026-11-27),
// so the video never loads. The public embed form of the SAME reel does play. Rewrite only
// that exact shape: https://(www.)instagram.com/reel/<id>/ with no credentials or port.
// Anything else (other paths, other hosts, /p/, /tv/, /reels/) is left untouched.
export function instagramReelEmbedUrl(u) {
  let p;
  try {
    p = new URL(u);
  } catch {
    return null;
  }
  if (p.protocol !== "https:" || p.username || p.password || p.port) return null;
  if (p.hostname !== "www.instagram.com" && p.hostname !== "instagram.com") return null;
  const m = /^\/reel\/([A-Za-z0-9_-]{5,64})\/?$/.exec(p.pathname);
  if (!m) return null;
  return `https://www.instagram.com/reel/${m[1]}/embed/`;
}

// Frames: accepts the normal reel link or the embed link of the same public reel.
export function instagramReelFramesUrl(u) {
  let p;
  try { p = new URL(u); } catch { return null; }
  if (p.protocol !== "https:" || p.username || p.password || p.port) return null;
  if (p.hostname !== "www.instagram.com" && p.hostname !== "instagram.com") return null;
  const m = /^\/reel\/([A-Za-z0-9_-]{5,64})\/?(?:embed\/?)?$/.exec(p.pathname);
  return m ? `https://www.instagram.com/reel/${m[1]}/embed/` : null;
}


// ---- Per-user browser session and saved logins (memory only) ---------------------------------
// Cookies (including HttpOnly session cookies) from a call that typed or submitted something, or that
// asked keep_session, are kept in server memory under the authenticated user name and restored into the
// next call's fresh browser. Nothing is written to disk; a restart or Render sleep clears everything.
// Saved logins are entered by the user on /credentials (never in chat), are bound to one website, stay in
// memory only, and are never returned by any endpoint or tool result.
const CREDENTIALS_ENABLED = process.env.EYE_CREDENTIALS === "1"; // off by default: experimental, dummy/test logins only
const SESSION_IDLE_MS = Number(process.env.VF_SESSION_IDLE_MS) || 30 * 60 * 1000;
const SESSION_MAX_MS = 2 * 60 * 60 * 1000;
const LOGIN_TTL_MS = Number(process.env.VF_LOGIN_TTL_MS) || 2 * 60 * 60 * 1000;
const MAX_SESSION_USERS = 20;
const MAX_COOKIES = 120;
const MAX_LOGINS_PER_USER = 5;
const sessions = new Map(); // user -> { cookies, created, last }
const logins = new Map(); // user -> Map(name -> { host, username, password, exp })

function sweepStores() {
  const now = Date.now();
  for (const [u, v] of sessions) if (now - v.last > SESSION_IDLE_MS || now - v.created > SESSION_MAX_MS) sessions.delete(u);
  for (const [u, m] of logins) { for (const [n, r] of m) if (now > r.exp) m.delete(n); if (!m.size) logins.delete(u); }
}
// Optional owner-set allowlist per key: EYE_USER_SITES='{"alice":["wikipedia.org"],"*":["example.org"]}'. Unset = off (any public site).
function userSites(user) {
  const raw = process.env.EYE_USER_SITES; if (!raw) return null;
  try { const m = JSON.parse(raw); const l = (m[user] !== undefined ? m[user] : m["*"]); return Array.isArray(l) ? l.map(String) : null; } catch { return null; }
}
function realUser(user) { return user && user !== "anon" ? user : null; }
function getSession(user) {
  if (!realUser(user)) return null;
  sweepStores();
  return sessions.get(user) || null;
}
function putSession(user, cookies) {
  if (!realUser(user) || !Array.isArray(cookies)) return 0;
  const now = Date.now() / 1000;
  const clean = cookies
    .filter((c) => c && c.name && c.domain && (c.expires === -1 || c.expires > now))
    .slice(0, MAX_COOKIES)
    .map((c) => ({ name: String(c.name).slice(0, 200), value: String(c.value ?? "").slice(0, 4000), domain: c.domain, path: c.path || "/", expires: c.expires, httpOnly: !!c.httpOnly, secure: !!c.secure, sameSite: ["Strict", "Lax", "None"].includes(c.sameSite) ? c.sameSite : "Lax" }));
  if (!clean.length) { sessions.delete(user); return 0; }
  const prev = sessions.get(user);
  if (!prev && sessions.size >= MAX_SESSION_USERS) { const oldest = [...sessions.entries()].sort((a, b) => a[1].last - b[1].last)[0]; if (oldest) sessions.delete(oldest[0]); }
  sessions.set(user, { cookies: clean, created: prev ? prev.created : Date.now(), last: Date.now() });
  return clean.length;
}
function getLogin(user, name) {
  if (!realUser(user)) return null;
  sweepStores();
  const r = logins.get(user)?.get(name);
  return r && Date.now() <= r.exp ? r : null;
}
function normalizeHost(w) {
  let h = String(w || "").trim().toLowerCase();
  h = h.replace(/^[a-z]+:\/\//, "").split(/[/?#]/)[0].replace(/:\d+$/, "").replace(/^www\./, "");
  return /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?\.[a-z]{2,}$/.test(h) ? h : null;
}

// Public page -> screenshot, single-flight with the YouTube browser route (small instance).
async function getPageShot(params, user) {
  const { url } = params;
  const format = params.format ?? "jpeg";
  const waitMs = params.wait_ms ?? 8000;
  await assertPublicPageUrl(url);
  const allowedSites = userSites(user);
  if (allowedSites) { let hh = ""; try { hh = new URL(url).hostname; } catch {} if (!siteAllowed(hh, allowedSites)) throw new Error("This key may only open these websites: " + allowedSites.join(", ") + ". Ask the server owner to add " + (hh || "this site") + " if it should be allowed."); }
  const embed = instagramReelEmbedUrl(url);
  if (embed) await assertPublicPageUrl(embed);
  const effectiveUrl = embed || url;
  // Instagram reel links: start the video by default so the shot shows a playing frame, not the
  // poster. An explicit focus_video (true or false) from the caller is always respected.
  const focusVideoEffective = params.focus_video !== undefined ? !!params.focus_video : !!embed;
  const actions = Array.isArray(params.actions) ? params.actions.slice(0, 8) : [];
  if (params.clear_session && realUser(user)) sessions.delete(user);
  let keepNow = false;
  let keptCount = 0;
  const usesFormsFlag = actions.some((x) => x && (x.type === "type" || x.type === "submit"));
  let priorUsed = false;
  const { value, queuedMs } = await withCaptureSlot(user, async () => {
    const prior = params.clear_session ? null : getSession(user); // read inside the slot so a queued call never restores stale cookies
    priorUsed = !!prior;
    const keepSession = !!realUser(user) && params.keep_session !== false && (params.keep_session === true || usesFormsFlag || !!prior);
    keepNow = keepSession;
    const v = await capturePageShot(effectiveUrl, { waitMs, format, focusVideo: focusVideoEffective, actions, scroll: params.scroll !== false, engine: params.engine ?? "auto", fullPage: !!params.full_page, autoConsent: params.auto_dismiss_cookies !== false, cookies: prior ? prior.cookies : null, keepSession, allowedSites, secrets: (CREDENTIALS_ENABLED && realUser(user)) ? (name) => getLogin(user, name) : null });
    if (keepSession && v.cookiesOut) keptCount = putSession(user, v.cookiesOut); // written inside the slot: same-user calls cannot interleave
    return v;
  });
  const keepSession = keepNow;
  let sessionNote = value.cookieNote || null;
  if (keepSession && value.cookiesOut) { const n = keptCount; sessionNote = (sessionNote ? sessionNote + "; " : "") + `kept ${n} cookies for this user for up to 30 minutes of inactivity (memory only; cleared on server restart)`; }
  else if (params.clear_session) sessionNote = "saved session cleared";
  if (value.retriedAfterBrowserFault) sessionNote = (sessionNote ? sessionNote + "; " : "") + "the browser failed once mid-capture (closed or screenshot timeout) and the whole capture was run again on a fresh browser; the result below is from the second run";
  delete value.cookiesOut; delete value.cookieNote;
  if (realUser(user) && logins.get(user)) {
    const secretsList = [...logins.get(user).values()].flatMap((r) => [r.password, r.username]).filter((x) => x && x.length >= 4);
    const red = (x) => { if (typeof x !== "string") return x; let o = x; for (const sv of secretsList) o = o.split(sv).join("[hidden]"); return o; };
    if (value.state) { value.state.text = red(value.state.text); value.state.title = red(value.state.title); value.state.url = red(value.state.url); }
    if (Array.isArray(value.actionLog)) for (const e of value.actionLog) if (e && e.note) e.note = red(e.note);
    if (value.navError) value.navError = red(value.navError);
  }
  return { ...value, sessionNote, queuedMs, requestedUrl: url, effectiveUrl, rewritten: !!embed, focusVideoEffective, focusVideoAuto: !!embed && params.focus_video === undefined };
}

// ---------------- MCP surface ----------------

function createMcpServer(user) {
const mcp = new McpServer({
  name: "video-frames",
  version: "1.0.0",
});

const inputSchema = {
  url: z.string().url().describe("Video URL: a YouTube link or a direct video file URL (mp4/webm/...)"),
  timestamps: z.array(z.number()).optional().describe("Exact times in seconds to capture, e.g. [5, 60, 180]"),
  interval: z.number().positive().optional().describe("Capture one frame every N seconds (used when timestamps is omitted)"),
  start: z.number().nonnegative().optional().describe("Range start in seconds for interval mode"),
  end: z.number().positive().optional().describe("Range end in seconds for interval mode"),
  max_frames: z.number().int().positive().optional().describe(`Cap on frames returned (hard max ${MAX_FRAMES_HARD})`),
  width: z.number().int().positive().optional().describe("Scale frames to this width in pixels (keeps aspect ratio)"),
  format: z.enum(["jpeg", "png"]).optional().describe("Image format, default jpeg"),
};

mcp.registerTool(
  "get_video_frames",
  {
    title: "Get video frames",
    description:
      "Returns real screenshot frames from a video at the timestamps you choose, " +
      "as images you can see. Give a YouTube link or a direct video URL, plus either " +
      "exact timestamps (seconds) or an interval. Use it to inspect what is on screen " +
      "in a video: slides, dashboards, code, demos. Public Instagram reel links work too " +
      "(opened through the reel's embed page; each frame reports the media time actually observed). " +
      "For a reel, prefer this tool over get_page_screenshot when the video itself must be inspected. " +
      "A request is bounded to about 120 seconds and at most " + MAX_FRAMES_HARD + " frames; the result states if the range was cut short.",
    inputSchema,
  },
  async (params) => {
    try {
      const { src, frames, format, queuedMs, missed, requestedUrl, effectiveUrl, dims, plannedTotal, maxFrames } = await getFrames(params, user);
      const mime = format === "png" ? "image/png" : "image/jpeg";
      const kb = (frames.reduce((a, f) => a + f.buf.length, 0) / 1024).toFixed(0);
      const content = [
        {
          type: "text",
          text:
            (effectiveUrl ? `Video mounted and playing: yes (Instagram reel embed, ${dims.vw}x${dims.vh}${src.duration ? `, duration ${Number(src.duration).toFixed(1)}s` : ""}). ` : "") +
            (effectiveUrl && plannedTotal != null && plannedTotal > frames.length + (missed ? missed.length : 0) ? `NOTE: ${plannedTotal} frames were requested by the interval/range but at most ${maxFrames} are returned per call (hard cap ${MAX_FRAMES_HARD}); call again with start set past the last returned time to continue. ` : "") +
            `${frames.length} frame(s) from ${src.title ?? params.url}` +
            (src.duration ? ` (duration ${src.duration}s)` : "") +
            ` at ${frames.map((f) => f.t + "s").join(", ")} — ${kb} KB total. ` +
            `Resolver: ${src.resolver}.` + (queuedMs > 500 ? ` Waited ${(queuedMs / 1000).toFixed(1)}s in the capture queue (queued, not parallel).` : "") +
            (effectiveUrl ? ` Requested ${requestedUrl}; opened ${effectiveUrl}. Video ${dims.vw}x${dims.vh}. Times are the media times observed when each frame was taken (${frames.map((f) => `${f.targetT}->${f.t}${f.how ? " " + f.how : ""}`).join(", ")}).` : "") +
            (frames.some((f) => f.note) ? ` Notes: ${frames.filter((f) => f.note).map((f) => `${f.t}s: ${f.note}`).join("; ")}.` : "") +
            (missed && missed.length ? ` NOT captured: ${missed.map((m) => `${m.t}s (${m.reason})`).join("; ")}.` : ""),
        },
        ...frames.map((f) => ({
          type: "image",
          data: f.buf.toString("base64"),
          mimeType: mime,
        })),
      ];
      return { content };
    } catch (err) {
      const content = [{ type: "text", text: `frame capture failed: ${err.message}` }];
      // Real resolver-page screenshot captured at failure time, when available.
      if (err.shotB64)
        content.push({ type: "image", data: err.shotB64, mimeType: "image/jpeg" });
      return { isError: true, content };
    }
  }
);

mcp.registerTool(
  "get_page_screenshot",
  {
    title: "Get page screenshot",
    description:
      "Opens a public web page and returns a real screenshot of what rendered, " +
      "as an image you can see, plus the observed page state (final URL, title, HTTP status, " +
      "text snippet). Use it to look at any public page: a profile, a post, a listing, an article. " +
      "For an Instagram reel link the video is started automatically (unless focus_video is false) and the result says whether it advanced; to inspect several moments of a reel use get_video_frames. " +
      "Optional actions run in order in one session before the final screenshot: scroll, click a link/button/tab by its text, wait, extra screenshots, type into a text field, and submit a login or search form. A cookie banner is rejected or closed (never accepted) automatically. Typing and form submits are limited: no payment or card fields, no purchase/post/send/sign-up/delete forms, no file uploads. This server sends read (GET) requests only: any write request (POST/PUT/PATCH/DELETE, including from a button, script or form) is blocked and reported in the action notes, so search forms and links work but forms that need a POST do not. Passwords are never typed from the request. Only if this server has saved logins enabled (test accounts only, check browser_session list_logins): the user saves a login for one website on this server's /credentials page (not in chat), then use {type:'type', text:'password', secret:'<saved name>', field:'password'}. After a login the session cookies are kept for this user for 30 minutes of inactivity, so later calls open pages already signed in; keep_session / clear_session control that. " +
      "If a site shows a login wall or a block page instead of content, the screenshot and state " +
      "show exactly that - report it honestly rather than claiming the content was reached.",
    inputSchema: {
      url: z.string().url().describe("Public web page URL to open (http/https)"),
      wait_ms: z.number().int().min(0).max(30000).optional().describe("Extra wait after load before capturing, ms (default 8000, max 30000)"),
      format: z.enum(["jpeg", "png"]).optional().describe("Image format, default jpeg"),
      engine: z.enum(["auto", "chromium", "obscura"]).optional().describe("Browser engine: auto (default: the server's configured engine, Obscura on the free instance), obscura, or chromium (opt-in: renders more pages fully but can run out of memory on heavy pages and then fails with a clear error)"),
      full_page: z.boolean().optional().describe("Capture the whole scrollable page (tall image) instead of only the first screen; chromium engine, not with focus_video"),
      scroll: z.boolean().optional().describe("Scroll through the page before capturing so lazy-loaded images load (default true; ignored with focus_video)"),
      auto_dismiss_cookies: z.boolean().optional().describe("Reject optional cookies or close a cookie/consent banner before capturing (default true). Never accepts cookies; if a banner has no reject or close control it is left in place and reported."),
      actions: z.array(z.object({
        type: z.enum(["scroll", "click", "wait", "dismiss_cookies", "screenshot", "type", "submit"]).describe("scroll: move the page; click: click a visible link/button/tab by its text or a CSS selector; wait: pause; dismiss_cookies: close a cookie banner; screenshot: also return an image at this point; type: fill a text field found by its label/placeholder (text) or selector, with value or a saved login (secret + field); submit: submit the login/search form of the last typed field (or the form containing selector)"),
        direction: z.enum(["down", "up", "top", "bottom"]).optional().describe("scroll direction (default down, about 80% of the viewport)"),
        amount: z.number().int().min(1).max(5000).optional().describe("scroll distance in pixels"),
        text: z.string().max(100).optional().describe("visible text of the element to click, or to scroll to"),
        selector: z.string().max(200).optional().describe("CSS selector of the element to click, or to scroll to"),
        ms: z.number().int().min(0).max(5000).optional().describe("wait time in ms"),
        value: z.string().max(200).optional().describe("type: the text to enter (never for password fields)"),
        secret: z.string().max(32).optional().describe("type: name of a login the user saved on the credentials page; only typed on the website it was saved for"),
        field: z.enum(["username", "password"]).optional().describe("type with secret: which part of the saved login to type"),
        submit: z.boolean().optional().describe("type: press submit on the field's form right after typing"),
      })).max(8).optional().describe("Up to 8 steps run in order in one browser session before the final screenshot, e.g. [{type:\"scroll\",direction:\"down\"},{type:\"click\",text:\"Pricing\"}]. Clicks refuse buy/pay/sign-in/post/delete controls and controls inside forms; every write request is blocked and reported in the action notes."),
      keep_session: z.boolean().optional().describe("Keep this call's cookies for the same user's next calls (default: kept automatically when the call types or submits, or a session already exists). false = do not keep."),
      clear_session: z.boolean().optional().describe("Forget this user's saved cookies before this call (start signed out)."),
      focus_video: z.boolean().optional().describe("Scroll the page's first video into view, start it if paused, and report whether it actually advances"),
    },
  },
  async (params) => {
    try {
      const { buf, status, navError, state, queuedMs, requestedUrl, effectiveUrl, rewritten, focusVideoEffective, focusVideoAuto, actionLog, extraShots, sessionNote, heavyWaitMs = 0 } = await getPageShot(params, user);
      const mime = params.format === "png" ? "image/png" : "image/jpeg";
      const lines = [
        `Opened ${rewritten ? effectiveUrl : params.url}`,
        rewritten ? `requested ${requestedUrl}; Instagram shows a login page for the normal reel link, so the same reel was opened through its public embed form` : null,
        rewritten ? (focusVideoAuto ? "this is an Instagram reel, so the video was started automatically (focus_video was not set; pass focus_video=false to skip)" : (focusVideoEffective ? "focus_video=true was requested: the video was started" : "focus_video=false was requested: the video was NOT started, so the shot may show only the poster")) : null,
        queuedMs > 500 ? `waited ${(queuedMs / 1000).toFixed(1)}s in the capture queue before starting (queued, not parallel)` : null,
        status != null ? `HTTP ${status}` : null,
        httpStatusWarning(status),
        navError ? `navigation error: ${navError}` : null,
        state ? `final URL: ${state.url}` : null,
        state && state.title ? `title: ${state.title}` : null,
        state ? `links: ${state.anchors}, images loaded: ${state.imagesLoaded}` : null,
        ...(state && state.render ? renderDiagLines(state.render) : []),
        state && state.net ? netStatsLine(state.net) : null,
        state && state.sys ? state.sys : null,
        state && state.consent && state.consent.dismissed ? `cookie banner: ${state.consent.choice === "reject" ? "optional cookies rejected" : "closed without choosing"} (${state.consent.how})` : (state && state.consent && state.consent.unresolved ? "cookie banner: present but has no reject or close control, left untouched (nothing was accepted)" : null),
        sessionNote ? `session: ${sessionNote}` : null,
        actionLog ? "actions: " + actionLog.map((x, i) => `${i + 1}. ${x.type} ${x.ok ? "ok" : "FAILED"} - ${x.note}`).join(" | ") : null,
        actionLog && state && state.pageHeight ? `after actions: scrollY ${state.scrollY} of page height ${state.pageHeight}` : null,
        state && state.scrolled ? "scrolled the page to trigger lazy-loaded images, then returned to the top before capturing" : null,
        state && state.escapedDialog ? "closed a modal dialog with the Escape key before capturing" : null,
        state && state.memCapped ? `memory cap reached (${state.memWhy === "container" ? "whole container" : "browser"} limit; browser private memory peaked at ${state.peakMemMB || "?"} MB` + (state.peakContainerMB ? `, container working set ${state.peakContainerMB} of ${state.containerLimitMB} MB` : ", container limit not readable") + `): stopped scrolling early, so lower parts of the page may not have loaded` : null,
        heavyWaitMs > 500 ? `waited ${(heavyWaitMs / 1000).toFixed(1)}s for another full-browser capture to finish (one at a time)` : null,
        state && state.dismissedOverlay ? "dismissed one overlay using the page's own close button before capturing" : null,
        state && state.video && state.video.found === true ? `video: currentTime ${String(state.video.currentTimeStart)}s -> ${String(state.video.currentTimeAfter2s)}s over 2s (${state.video.advancing ? "ADVANCING" : "NOT advancing"})` : null,
        state && state.video && state.video.aspect ? `video size ${state.video.aspect.intrinsic.join("x")}, drawn at ${state.video.aspect.box.join("x")} (aspect distortion ${state.video.aspect.distortionPct}%${state.video.aspect.viewportChanged ? "; used a portrait viewport so it is not stretched" : ""})` : null,
        state && state.video && state.video.found === false ? "video: none on page" : null,
        state && state.text ? `visible text starts: ${state.text.slice(0, 300)}` : null,
      ].filter(Boolean);
      return {
        content: [
          { type: "text", text: lines.join("\n") },
          ...(extraShots || []).map((b) => ({ type: "image", data: b.toString("base64"), mimeType: mime })),
          { type: "image", data: buf.toString("base64"), mimeType: mime },
        ],
      };
    } catch (err) {
      return { isError: true, content: [{ type: "text", text: `page screenshot failed: ${err.message}` }] };
    }
  }
);

mcp.registerTool(
  "browser_session",
  {
    title: "Browser session",
    description: "Shows or clears this user's kept browser session (cookies from earlier get_page_screenshot calls) and lists the names and websites of logins the user saved on the credentials page. Never returns cookie values or passwords. To save a login the user opens " + (process.env.PUBLIC_BASE_URL || process.env.RENDER_EXTERNAL_URL || `http://localhost:${PORT}`) + "/credentials themselves; never ask the user to type a password into the chat.",
    inputSchema: { action: z.enum(["status", "clear", "list_logins"]).describe("status: is a session kept; clear: forget the kept cookies; list_logins: saved login names and websites") },
  },
  async ({ action }) => {
    if (!realUser(user)) return { isError: true, content: [{ type: "text", text: "sessions and saved logins need a per-user key" }] };
    if (action === "clear") { sessions.delete(user); return { content: [{ type: "text", text: "kept browser session cleared" }] }; }
    if (action === "list_logins") {
      sweepStores();
      const m = logins.get(user);
      const rows = m ? [...m.entries()].map(([n, r]) => `${n}: ${r.host} (expires in ${Math.max(1, Math.round((r.exp - Date.now()) / 60000))} min)`) : [];
      return { content: [{ type: "text", text: rows.length ? "saved logins (names only):\n" + rows.join("\n") : "no saved logins. The user can add one on the credentials page." }] };
    }
    const ss = getSession(user);
    return { content: [{ type: "text", text: ss ? `session kept: ${ss.cookies.length} cookies, idle ${Math.round((Date.now() - ss.last) / 60000)} min of 30` : "no session kept" }] };
  }
);

return mcp;
}

// ---------------- HTTP server ----------------

const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "1mb" }));
// Auth: the exact shared/per-user bearer keys keep working (Claude), and an OAuth 2.1
// flow (ChatGPT) is served from this same service. See oauth.js.
const PUBLIC_BASE_URL = process.env.PUBLIC_BASE_URL || process.env.RENDER_EXTERNAL_URL || `http://localhost:${PORT}`;
const requireAuth = MCP_TOKEN
  ? mountOAuth(app, {
      env: process.env,
      baseUrl: PUBLIC_BASE_URL,
      redirectAllow: { ...DEFAULT_REDIRECT_ALLOW, loopback: process.env.OAUTH_ALLOW_LOOPBACK === "1" }, // CI only
    }).authMiddleware
  : (_req, _res, next) => next();

app.get("/health", (_req, res) => res.json({ ok: true }));

app.post("/mcp", requireAuth, async (req, res) => {
  // Stateless pattern from the SDK docs: a fresh McpServer + transport per
  // request, both closed when the connection closes. A shared instance breaks
  // after any aborted request ("Already connected to a transport").
  const mcp = createMcpServer(req.vfUser);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on("close", () => {
    transport.close();
    mcp.close();
  });
  await mcp.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

// Plain REST twin of the tool, for non-MCP integrations.
app.post("/api/frames", requireAuth, async (req, res) => {
  try {
    const { src, frames, format, queuedMs } = await getFrames(req.body ?? {}, req.vfUser);
    res.json({
      queued_ms: queuedMs,
      title: src.title,
      duration: src.duration,
      resolver: src.resolver,
      format,
      frames: frames.map((f) => ({
        t: f.t,
        mime: format === "png" ? "image/png" : "image/jpeg",
        data_base64: f.buf.toString("base64"),
      })),
    });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Plain REST twin of the page-screenshot tool, for non-MCP integrations.
// Saved logins. The user types a password only on this page (never in chat). The key field is the same
// bearer key they use for Eye. Values are kept in memory for 2 hours, bound to one website, never logged,
// never returned.
const CREDENTIALS_HTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>Save a login for Eye</title>
<style>body{font:16px system-ui,sans-serif;max-width:30rem;margin:2rem auto;padding:0 1rem;color:#111}label{display:block;margin:.8rem 0 .2rem;font-weight:600}input{width:100%;box-sizing:border-box;padding:.6rem;font-size:1rem;border:1px solid #888;border-radius:6px}button{margin-top:1rem;padding:.7rem 1rem;font-size:1rem;border:0;border-radius:6px;background:#111;color:#fff}p.s{color:#444;font-size:.9rem}#m{margin-top:1rem;font-weight:600}</style></head><body>
<h1>Save a login for Eye</h1>
<p class="s">Use this only for a site you want Eye to sign in to for you. The password is kept in the server's memory for 2 hours, only typed on the website you enter, never shown back, and lost when the server restarts. Use a test or low-risk account.</p>
<form id="f" autocomplete="off">
<label for="k">Your Eye key</label><input id="k" type="password" autocomplete="off" required>
<label for="n">Name for this login (letters, numbers, - _)</label><input id="n" pattern="[a-z0-9_-]{1,32}" required>
<label for="w">Website (for example example.com)</label><input id="w" required>
<label for="u">Username or email</label><input id="u" autocomplete="off" required>
<label for="p">Password</label><input id="p" type="password" autocomplete="new-password" required>
<button type="submit">Save for 2 hours</button></form><div id="m" role="status"></div>
<script>
document.getElementById("f").addEventListener("submit", async (e) => {
  e.preventDefault();
  const g = (i) => document.getElementById(i).value;
  const m = document.getElementById("m"); m.textContent = "Saving...";
  try {
    const r = await fetch("/api/credentials", { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + g("k") }, body: JSON.stringify({ name: g("n"), website: g("w"), username: g("u"), password: g("p") }) });
    const j = await r.json().catch(() => ({}));
    m.textContent = r.ok ? "Saved. Eye can now use '" + g("n") + "' on " + j.website + " for " + j.expires_in_min + " minutes." : "Not saved: " + (j.error || r.status);
    if (r.ok) { document.getElementById("p").value = ""; document.getElementById("u").value = ""; }
  } catch (err) { m.textContent = "Not saved: network error"; }
});
</script></body></html>`;
app.get("/credentials", (_req, res) => {
  if (!CREDENTIALS_ENABLED) return res.status(404).type("text").send("not found");
  res.set({ "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" });
  res.type("html").send(CREDENTIALS_HTML);
});
const credTries = new Map();
app.post("/api/credentials", requireAuth, (req, res) => {
  if (!CREDENTIALS_ENABLED) return res.status(404).json({ error: "not found" });
  res.set("Cache-Control", "no-store");
  const user = req.vfUser;
  if (!realUser(user)) return res.status(403).json({ error: "needs a per-user key" });
  const t = (credTries.get(user) || []).filter((x) => Date.now() - x < 60_000);
  if (t.length >= 10) return res.status(429).json({ error: "too many attempts, wait a minute" });
  t.push(Date.now()); credTries.set(user, t);
  const b = req.body || {};
  const name = String(b.name || "");
  const host = normalizeHost(b.website);
  if (!/^[a-z0-9_-]{1,32}$/.test(name)) return res.status(400).json({ error: "name must be 1-32 of a-z 0-9 _ -" });
  if (!host) return res.status(400).json({ error: "website must be a domain like example.com" });
  const username = String(b.username || ""); const password = String(b.password || "");
  if (!username || username.length > 200 || !password || password.length > 200) return res.status(400).json({ error: "username and password are required (max 200 characters)" });
  sweepStores();
  const m = logins.get(user) || new Map();
  if (!m.has(name) && m.size >= MAX_LOGINS_PER_USER) return res.status(400).json({ error: `at most ${MAX_LOGINS_PER_USER} saved logins` });
  m.set(name, { host, username, password, exp: Date.now() + LOGIN_TTL_MS });
  logins.set(user, m);
  res.json({ ok: true, name, website: host, expires_in_min: Math.round(LOGIN_TTL_MS / 60000) });
});
app.get("/api/credentials", requireAuth, (req, res) => {
  if (!CREDENTIALS_ENABLED) return res.status(404).json({ error: "not found" });
  res.set("Cache-Control", "no-store");
  if (!realUser(req.vfUser)) return res.status(403).json({ error: "needs a per-user key" });
  sweepStores();
  const m = logins.get(req.vfUser);
  res.json({ logins: m ? [...m.entries()].map(([name, r]) => ({ name, website: r.host, expires_in_min: Math.max(1, Math.round((r.exp - Date.now()) / 60000)) })) : [] });
});
app.delete("/api/credentials/:name", requireAuth, (req, res) => {
  if (!realUser(req.vfUser)) return res.status(403).json({ error: "needs a per-user key" });
  const m = logins.get(req.vfUser); const had = !!(m && m.delete(req.params.name));
  res.json({ ok: true, deleted: had });
});
app.delete("/api/session", requireAuth, (req, res) => {
  if (!realUser(req.vfUser)) return res.status(403).json({ error: "needs a per-user key" });
  res.json({ ok: true, cleared: sessions.delete(req.vfUser) });
});

app.post("/api/page-shot", requireAuth, async (req, res) => {
  try {
    const { buf, status, navError, state, queuedMs, requestedUrl, effectiveUrl, rewritten, actionLog, extraShots, sessionNote } = await getPageShot(req.body ?? {}, req.vfUser);
    res.json({
      requested_url: requestedUrl,
      effective_url: effectiveUrl,
      url_rewritten: rewritten,
      queued_ms: queuedMs,
      http_status: status,
      nav_error: navError,
      final_url: state ? state.url : null,
      title: state ? state.title : null,
      text_snippet: state ? state.text : null,
      dismissed_overlay: state ? !!state.dismissedOverlay : false,
      cookie_banner: state ? state.consent || null : null,
      actions: actionLog || null,
      extra_shots_base64: (extraShots || []).map((b) => b.toString("base64")),
      session: sessionNote || null,
      video: state && state.video ? state.video : null,
      mime: (req.body && req.body.format) === "png" ? "image/png" : "image/jpeg",
      data_base64: buf.toString("base64"),
    });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Bind address. With no MCP_TOKEN (the default for a personal self-host) the server
// listens on loopback only, so nothing outside this machine can reach it. To expose a
// token-less server on a network you must set HOST to a non-loopback address AND set
// ALLOW_ANONYMOUS_REMOTE=1; anyone who can reach it can then spend your CPU and bandwidth.
// With MCP_TOKEN set the default is all interfaces, as before.
const HOST = process.env.HOST || (MCP_TOKEN ? "0.0.0.0" : "127.0.0.1");
const IS_LOOPBACK_HOST = /^(127\.\d+\.\d+\.\d+|localhost|::1|\[::1\])$/i.test(HOST);
if (!MCP_TOKEN && !IS_LOOPBACK_HOST && process.env.ALLOW_ANONYMOUS_REMOTE !== "1") {
  console.error(
    "Refusing to start: no MCP_TOKEN is set and HOST=" + HOST + " is reachable from the network. " +
      "Set MCP_TOKEN, or keep the default loopback HOST, or set ALLOW_ANONYMOUS_REMOTE=1 to accept open access."
  );
  process.exit(1);
}
if (PUBLIC_MODE && !ALLOWED_HOSTS.length) {
  console.error(
    "Refusing to start: PUBLIC=1 requires ALLOWED_HOSTS (comma-separated hostnames) so direct-URL " +
      "fetches are pinned to known hosts."
  );
  process.exit(1);
}

app.listen(PORT, HOST, async () => {
  if (POT_PROVIDER) {
    try {
      const r = await fetch("http://127.0.0.1:4416/ping");
      console.log("[vfmcp] POT provider ping:", r.status, await r.text());
    } catch (e) {
      console.log("[vfmcp] POT provider ping FAILED:", String(e.message || e).slice(0, 120));
    }
  }
  console.log(`video-frames-mcp listening on ${HOST}:${PORT} (mcp: POST /mcp, rest: POST /api/frames, auth: ${MCP_TOKEN ? "on" : IS_LOOPBACK_HOST ? "OFF - loopback only" : "OFF - OPEN TO THE NETWORK"})`);
});
