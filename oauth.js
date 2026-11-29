// OAuth 2.1 authorization server for the MCP endpoint, built on the official
// @modelcontextprotocol/sdk auth router (metadata, /register, /authorize
// validation, PKCE S256 check, /token, rate limits) with a small stateless provider.
//
// Design (free tier: ephemeral disk, restarts, one instance):
//  - No storage. Client ids, consent transactions, auth codes, access and refresh
//    tokens are HMAC-SHA256 signed blobs. Signing key = HKDF(MCP_TOKEN), so rotating
//    MCP_TOKEN revokes everything.
//  - Users: "owner" (MCP_TOKEN) plus optional MCP_TOKENS="name:key,name2:key2".
//    Every OAuth token carries the user name and a fingerprint of that user's key;
//    removing a user or changing their key revokes their tokens at the next request.
//  - Consent page: the person must type that user's access key. No key, no code.
//  - Auth codes: 60s, bound to client_id, redirect_uri, PKCE challenge, resource;
//    single use per process (in-memory jti set).
import crypto from "node:crypto";
import { InvalidGrantError, InvalidTargetError, InvalidTokenError, InvalidRequestError } from "@modelcontextprotocol/sdk/server/auth/errors.js";
import express from "express";
import { mcpAuthRouter, createOAuthMetadata, getOAuthProtectedResourceMetadataUrl } from "@modelcontextprotocol/sdk/server/auth/router.js";

const b64u = (b) => Buffer.from(b).toString("base64url");
const MAX_TOKEN_LEN = 4096;
const ACCESS_TTL_S = 4 * 3600; // revocable per user at any time (key change/removal)

export function parseUsers(env) {
  const users = new Map();
  if (env.MCP_TOKEN) users.set("owner", env.MCP_TOKEN);
  for (const part of String(env.MCP_TOKENS || "").split(",")) {
    const p = part.trim();
    if (!p) continue;
    const i = p.indexOf(":");
    const name = p.slice(0, i), key = p.slice(i + 1);
    if (i < 1 || !/^[a-z0-9_-]{1,32}$/.test(name) || name === "owner" || key.length < 24) {
      console.error("[auth] ignoring malformed MCP_TOKENS entry (name must match [a-z0-9_-]{1,32}, key >= 24 chars, name not 'owner')");
      continue;
    }
    // Identity can never be overridden or shared: a repeated name or a key already
    // used by another user (including the owner key) is ignored, first entry wins.
    if (users.has(name) || [...users.values()].includes(key)) {
      console.error("[auth] ignoring MCP_TOKENS entry with duplicate name or duplicate key");
      continue;
    }
    users.set(name, key);
  }
  return users;
}

export function createAuth({ users, baseUrl, redirectAllow }) {
  const rootKey = users.get("owner");
  if (!rootKey) throw new Error("owner key (MCP_TOKEN) is required for OAuth signing");
  const signKey = Buffer.from(crypto.hkdfSync("sha256", rootKey, "vfmcp-oauth-salt", "vfmcp-oauth-sign-v1", 32));
  const hmac = (s) => crypto.createHmac("sha256", signKey).update(s).digest();
  const sign = (obj) => {
    const p = b64u(JSON.stringify(obj));
    return p + "." + b64u(hmac(p));
  };
  const open = (tok, typ) => {
    if (typeof tok !== "string" || tok.length > MAX_TOKEN_LEN) return null;
    const i = tok.indexOf(".");
    if (i < 1) return null;
    const p = tok.slice(0, i);
    const sig = Buffer.from(tok.slice(i + 1), "base64url");
    const want = hmac(p);
    if (sig.length !== want.length || !crypto.timingSafeEqual(sig, want)) return null;
    let o;
    try { o = JSON.parse(Buffer.from(p, "base64url").toString("utf8")); } catch { return null; }
    if (!o || o.typ !== typ) return null;
    if (o.exp && Date.now() / 1000 > o.exp) return null;
    return o;
  };
  const fp = (key) => b64u(hmac("key:" + key)).slice(0, 12);
  const now = () => Math.floor(Date.now() / 1000);
  const sameKey = (a, b) => {
    const ha = crypto.createHash("sha256").update(String(a)).digest();
    const hb = crypto.createHash("sha256").update(String(b)).digest();
    return crypto.timingSafeEqual(ha, hb);
  };
  // Which user does this exact key belong to? (constant work across all users)
  const userForKey = (key) => {
    let found = null;
    for (const [name, k] of users) if (sameKey(key, k) && !found) found = name;
    return found;
  };
  const resourceStr = new URL("/mcp", baseUrl).href;
  // Single-use enforcement. Codes are stateless signed blobs, so single use is enforced
// by (a) this in-memory jti set, checked and set synchronously in
// exchangeAuthorizationCode with no await between (Node is single threaded, so two
// concurrent exchanges of one code cannot both pass), and (b) a per-process boot id
// inside every code: a code minted before a restart, or by another instance, is
// rejected, so a restart can never reopen a spent code. Constraint: exactly one
// instance (Render free tier). With several instances a code would simply fail
// closed instead of being replayable. PKCE (verifier never leaves the client) is the
// second factor that a stolen code alone cannot satisfy.
const bootId = crypto.randomUUID();
const usedCodes = new Map(); // jti -> exp
  const sweep = () => { const t = now(); for (const [j, e] of usedCodes) if (e < t) usedCodes.delete(j); };
  setInterval(sweep, 60_000).unref?.();

  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function redirectOk(u) {
    let x;
    try { x = new URL(u); } catch { return false; }
    if (x.username || x.password || x.hash) return false;
    if (x.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(x.hostname)) return redirectAllow.loopback;
    if (x.protocol !== "https:") return false;
    return redirectAllow.rules.some((r) => x.hostname === r.host && x.pathname.startsWith(r.pathPrefix) && (!r.exact || x.pathname === r.pathPrefix));
  }

  const clientsStore = {
    getClient(id) {
      const c = open(id, "client");
      if (!c) return undefined;
      return {
        client_id: id,
        redirect_uris: c.ru,
        client_name: c.nm,
        token_endpoint_auth_method: "none",
        grant_types: ["authorization_code"],
        response_types: ["code"],
      };
    },
    registerClient(meta) {
      const ru = Array.isArray(meta.redirect_uris) ? meta.redirect_uris.map(String) : [];
      if (!ru.length || ru.length > 5 || !ru.every((u) => u.length < 300 && redirectOk(u))) {
        const e = new Error("redirect_uris not allowed");
        e.code = "invalid_redirect_uri";
        throw e;
      }
      const nm = String(meta.client_name || "MCP client").slice(0, 60);
      const client_id = sign({ typ: "client", ru, nm, iat: now() });
      return {
        ...meta,
        client_id,
        client_id_issued_at: now(),
        redirect_uris: ru,
        client_name: nm,
        token_endpoint_auth_method: "none",
        grant_types: ["authorization_code"],
        response_types: ["code"],
      };
    },
  };

  function issueTokens(sub, clientId, resource, scopes) {
    const key = users.get(sub);
    const f = fp(key);
    const t = now();
    const access = sign({ typ: "access", sub, cid: clientId, res: resource, f, exp: t + ACCESS_TTL_S, jti: crypto.randomUUID() });
    // No refresh tokens (MCP spec: the AS keeps discretion, clients must not assume them).
    // RFC 9700 s2.2.2 requires public-client refresh tokens to be sender-constrained or
    // rotated with replay detection; a no-storage server cannot do either durably, so none
    // are issued. When the access token expires the client re-runs the authorization step.
    return { access_token: access, token_type: "Bearer", expires_in: ACCESS_TTL_S, scope: (scopes || []).join(" ") };
  }

  const resourceOf = (r) => (r ? new URL(r.href).href : resourceStr);
  const checkResource = (r) => {
    const got = resourceOf(r);
    // Accept the exact /mcp resource or the bare origin ChatGPT may send.
    return got === resourceStr || got === new URL(baseUrl).href || got === new URL(baseUrl).origin;
  };

  const provider = {
    clientsStore,
    // The SDK renders nothing itself: we show the consent form.
    async authorize(client, params, res) {
      if (params.resource && !checkResource(params.resource)) {
        res.status(400).type("text/plain").send("invalid_target: unknown resource");
        return;
      }
      const txn = sign({
        typ: "txn", cid: client.client_id, ru: params.redirectUri, cc: params.codeChallenge,
        st: params.state ?? null, res: resourceOf(params.resource), sc: params.scopes || [], exp: now() + 600,
      });
      let host = "";
      try { host = new URL(params.redirectUri).host; } catch {}
      res.set({
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http://localhost:*; frame-ancestors 'none'; base-uri 'none'",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
      });
      res.type("html").send(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Authorize access</title>
<style>body{font:16px system-ui;max-width:28rem;margin:3rem auto;padding:0 1rem}input,button{font:inherit;padding:.6rem;width:100%;box-sizing:border-box;margin:.4rem 0}</style>
<h2>Authorize "${esc(client.client_name || "MCP client")}"</h2>
<p>This app (returns to <b>${esc(host)}</b>) wants to use the page-screenshot / video-frames tools on this server.</p>
<form method="post" action="/oauth/consent" autocomplete="off">
<input type="hidden" name="txn" value="${esc(txn)}">
<label>Access key<input type="password" name="key" required autofocus autocomplete="off"></label>
<button type="submit" name="decision" value="allow">Allow</button>
<button type="submit" name="decision" value="deny" formnovalidate>Deny</button>
</form><p>Only continue if you started this connection yourself.</p>`);
    },
    async challengeForAuthorizationCode(client, code) {
      const c = open(code, "code");
      if (!c || c.cid !== client.client_id) throw new InvalidGrantError("invalid or expired grant");
      return c.cc;
    },
    async exchangeAuthorizationCode(client, code, _verifier, redirectUri, resource) {
      const c = open(code, "code");
      if (!c || c.cid !== client.client_id) throw new InvalidGrantError("invalid or expired grant");
      if (c.bt !== bootId) throw new InvalidGrantError("invalid or expired grant");
      if (redirectUri !== c.ru) throw new InvalidGrantError("invalid or expired grant");
      if (resource && resourceOf(resource) !== c.res) throw new InvalidTargetError("resource not allowed");
      if (!users.has(c.sub) || fp(users.get(c.sub)) !== c.f) throw new InvalidGrantError("invalid or expired grant");
      if (usedCodes.has(c.jti)) throw new InvalidGrantError("invalid or expired grant");
      usedCodes.set(c.jti, c.exp);
      return issueTokens(c.sub, c.cid, c.res, c.sc);
    },
    async exchangeRefreshToken() {
      throw new InvalidGrantError("refresh tokens are not issued; re-authorize");
    },
    async verifyAccessToken(token) {
      const a = open(token, "access");
      if (!a || !users.has(a.sub) || fp(users.get(a.sub)) !== a.f) throw new InvalidTokenError("invalid token");
      if (a.res !== resourceStr && a.res !== new URL(baseUrl).href && a.res !== new URL(baseUrl).origin) throw new InvalidTokenError("invalid token");
      return { token, clientId: a.cid, scopes: [], expiresAt: a.exp, extra: { user: a.sub } };
    },
  };

  // Consent submit: validates the signed transaction + the typed key, then redirects with a code.
  const failures = new Map(); // ip -> {n, reset}
  const tooMany = (ip) => {
    const t = Date.now(), e = failures.get(ip);
    if (e && e.reset > t && e.n >= 8) return true;
    return false;
  };
  const noteFail = (ip) => {
    const t = Date.now(), e = failures.get(ip);
    if (!e || e.reset <= t) failures.set(ip, { n: 1, reset: t + 15 * 60_000 });
    else e.n++;
    if (failures.size > 5000) failures.clear();
  };

  async function consent(req, res) {
    res.set({ "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY" });
    const b = req.body || {};
    const txn = open(b.txn, "txn");
    if (!txn) return res.status(400).type("text/plain").send("This authorization request expired or is invalid. Start the connection again.");
    const target = new URL(txn.ru);
    const back = (params) => {
      for (const [k, v] of Object.entries(params)) target.searchParams.set(k, v);
      if (txn.st != null) target.searchParams.set("state", txn.st);
      target.searchParams.set("iss", new URL(baseUrl).href);
      return res.redirect(302, target.href);
    };
    if (b.decision === "deny") return back({ error: "access_denied" });
    const ip = req.ip || "?";
    if (tooMany(ip)) return res.status(429).type("text/plain").send("Too many attempts. Try again in 15 minutes.");
    const who = typeof b.key === "string" && b.key.length < 512 ? userForKey(b.key) : null;
    if (!who) {
      noteFail(ip);
      return res.status(401).type("text/plain").send("Wrong access key.");
    }
    const code = sign({
      typ: "code", sub: who, f: fp(users.get(who)), cid: txn.cid, ru: txn.ru, cc: txn.cc,
      res: txn.res, sc: txn.sc, exp: now() + 60, jti: crypto.randomUUID(), bt: bootId,
    });
    console.log(`[oauth] consent granted user=${who}`);
    return back({ code });
  }

  // For the /mcp and /api routes: legacy exact bearer key OR a valid OAuth access token.
  async function authenticate(header) {
    const m = /^Bearer (.+)$/.exec(header || "");
    if (!m) return null;
    const tok = m[1];
    const legacy = userForKey(tok);
    if (legacy) return { user: legacy, via: "key" };
    try {
      const info = await provider.verifyAccessToken(tok);
      return { user: info.extra.user, via: "oauth" };
    } catch {
      return null;
    }
  }

  return { provider, consent, authenticate, resourceStr, users, _test: { sign, open } };
}

export const DEFAULT_REDIRECT_ALLOW = {
  loopback: false,
  rules: [
    { host: "chatgpt.com", pathPrefix: "/connector_platform_oauth_redirect", exact: true },
    { host: "chatgpt.com", pathPrefix: "/connector/oauth/" },
    { host: "claude.ai", pathPrefix: "/api/mcp/auth_callback", exact: true },
    { host: "claude.com", pathPrefix: "/api/mcp/auth_callback", exact: true },
  ],
};

// Mounts discovery, /register, /authorize, /token, /oauth/consent on the app and
// returns { authMiddleware } that accepts legacy exact keys or OAuth access tokens.
export function mountOAuth(app, { env, baseUrl, redirectAllow = DEFAULT_REDIRECT_ALLOW, testNoRateLimit = false }) {
  const users = parseUsers(env);
  const auth = createAuth({ users, baseUrl, redirectAllow });
  const resUrl = new URL(auth.resourceStr);
  const metaUrl = getOAuthProtectedResourceMetadataUrl(resUrl);
  // Advertise only what we support: authorization_code (no refresh grant).
  const asMeta = createOAuthMetadata({ provider: auth.provider, issuerUrl: new URL(baseUrl), baseUrl: new URL(baseUrl), scopesSupported: [] });
  asMeta.grant_types_supported = ["authorization_code"];
  app.get("/.well-known/oauth-authorization-server", (_req, res) => res.json(asMeta));
  app.use(mcpAuthRouter({
    provider: auth.provider,
    issuerUrl: new URL(baseUrl),
    baseUrl: new URL(baseUrl),
    resourceServerUrl: resUrl,
    resourceName: "video-frames-mcp",
    scopesSupported: [],
    ...(testNoRateLimit ? { clientRegistrationOptions: { rateLimit: false }, authorizationOptions: { rateLimit: false }, tokenOptions: { rateLimit: false } } : {}),
  }));
  // Root-path alias of the protected resource metadata (some clients probe it first).
  app.get("/.well-known/oauth-protected-resource", (_req, res) =>
    res.json({ resource: auth.resourceStr, authorization_servers: [new URL(baseUrl).href], scopes_supported: [], resource_name: "video-frames-mcp" }));
  app.post("/oauth/consent", express.urlencoded({ extended: false, limit: "16kb" }), auth.consent);
  const authMiddleware = async (req, res, next) => {
    const a = await auth.authenticate(req.headers.authorization);
    if (a) { req.vfUser = a.user; return next(); }
    res.set("WWW-Authenticate", `Bearer resource_metadata="${metaUrl}"`);
    res.status(401).json({ error: "unauthorized" });
  };
  return { authMiddleware, auth, users };
        }
