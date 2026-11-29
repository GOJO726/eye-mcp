import express from "express";
import crypto from "node:crypto";
import assert from "node:assert/strict";
import { mountOAuth } from "./oauth.js";
const OWNER = "ownerkey_0123456789abcdef0123456789", ALICE = "alicekey_0123456789abcdef012345", BOB="bobkey_0123456789abcdef01234567";
function start(env, port) {
  const base = `http://localhost:${port}`;
  const app = express(); app.set("trust proxy", 1);
  const { authMiddleware } = mountOAuth(app, { env, baseUrl: base, testNoRateLimit: true, redirectAllow: { loopback: true, rules: [{host:"chatgpt.com",pathPrefix:"/connector/oauth/"},{host:"chatgpt.com",pathPrefix:"/connector_platform_oauth_redirect",exact:true}] } });
  app.post("/mcp", express.json(), authMiddleware, (req, res) => res.json({ ok: true, user: req.vfUser }));
  return new Promise((r) => { const s = app.listen(port, () => r({ base, close: () => s.close() })); });
}
const b64u = (b) => Buffer.from(b).toString("base64url");
const results = [];
const t = async (name, fn) => { try { await fn(); results.push("PASS " + name); } catch (e) { results.push("FAIL " + name + " :: " + e.message); } };
const form = (o) => new URLSearchParams(o).toString();
async function flow(base, key, { redirect = "http://localhost:3999/cb", resource } = {}) {
  const reg = await (await fetch(base + "/register", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: [redirect], client_name: "T", token_endpoint_auth_method: "none", grant_types: ["authorization_code","refresh_token"], response_types:["code"] }) })).json();
  if (!reg.client_id) return { reg };
  const ver = b64u(crypto.randomBytes(32)), ch = b64u(crypto.createHash("sha256").update(ver).digest());
  const q = new URLSearchParams({ response_type: "code", client_id: reg.client_id, redirect_uri: redirect, code_challenge: ch, code_challenge_method: "S256", state: "xyz", resource: resource ?? base + "/mcp" });
  const page = await (await fetch(base + "/authorize?" + q)).text();
  const txn = /name="txn" value="([^"]+)"/.exec(page)?.[1];
  const c = await fetch(base + "/oauth/consent", { method: "POST", redirect: "manual", headers: { "content-type": "application/x-www-form-urlencoded" }, body: form({ txn, key, decision: "allow" }) });
  return { reg, ver, ch, page, txn, c, loc: c.headers.get("location"), redirect };
}
async function token(base, f, extra = {}) {
  const code = new URL(f.loc).searchParams.get("code");
  const r = await fetch(base + "/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: form({ grant_type: "authorization_code", client_id: f.reg.client_id, code, code_verifier: f.ver, redirect_uri: f.redirect, resource: f.base + "/mcp", ...extra }) });
  return { status: r.status, body: await r.json(), code };
}
const S = await start({ MCP_TOKEN: OWNER, MCP_TOKENS: `alice:${ALICE},bob:${BOB}` }, 8101);
const base = S.base;
const call = async (bearer, b = base) => { const r = await fetch(b + "/mcp", { method: "POST", headers: { "content-type": "application/json", ...(bearer ? { authorization: "Bearer " + bearer } : {}) }, body: "{}" }); return { s: r.status, j: await r.json().catch(() => ({})), h: r.headers.get("www-authenticate") }; };
let aliceTok;
await t("no token -> 401 with resource_metadata challenge", async () => { const r = await call(null); assert.equal(r.s, 401); assert.match(r.h, /resource_metadata=/); });
await t("legacy bearer owner key still works (Claude path)", async () => { const r = await call(OWNER); assert.equal(r.s, 200); assert.equal(r.j.user, "owner"); });
await t("legacy bearer per-user key works and identifies user", async () => { assert.equal((await call(ALICE)).j.user, "alice"); });
await t("wrong bearer -> 401", async () => { assert.equal((await call("nope")).s, 401); assert.equal((await call(OWNER + "x")).s, 401); });
await t("metadata: S256, registration, token endpoints advertised", async () => { const m = await (await fetch(base + "/.well-known/oauth-authorization-server")).json(); assert.deepEqual(m.code_challenge_methods_supported, ["S256"]); assert.ok(m.registration_endpoint && m.token_endpoint && m.authorization_endpoint); const p = await (await fetch(base + "/.well-known/oauth-protected-resource/mcp")).json(); assert.equal(p.resource, base + "/mcp"); assert.equal(p.authorization_servers[0], m.issuer); const p2 = await (await fetch(base + "/.well-known/oauth-protected-resource")).json(); assert.equal(p2.resource, base + "/mcp"); });
await t("full flow alice: consent -> code(iss,state) -> token -> /mcp as alice", async () => {
  const f = await flow(base, ALICE); f.base = base;
  assert.equal(f.c.status, 302); const u = new URL(f.loc); assert.equal(u.searchParams.get("state"), "xyz"); assert.equal(u.searchParams.get("iss"), new URL(base).href);
  const tk = await token(base, f); assert.equal(tk.status, 200, JSON.stringify(tk.body)); aliceTok = tk.body.access_token;
  const r = await call(aliceTok); assert.equal(r.s, 200); assert.equal(r.j.user, "alice");
  // replay of the same code
  const again = await fetch(base + "/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: form({ grant_type: "authorization_code", client_id: f.reg.client_id, code: tk.code, code_verifier: f.ver, redirect_uri: f.redirect }) });
  assert.equal(again.status, 400);
});
await t("no refresh token issued; refresh grant rejected; metadata advertises only authorization_code", async () => {
  const f = await flow(base, ALICE); f.base = base; const tk = await token(base, f);
  assert.equal(tk.status, 200); assert.equal(tk.body.refresh_token, undefined); assert.ok(tk.body.expires_in <= 4 * 3600);
  const r = await fetch(base + "/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: form({ grant_type: "refresh_token", client_id: f.reg.client_id, refresh_token: aliceTok || "x" }) });
  assert.equal(r.status, 400);
  const m = await (await fetch(base + "/.well-known/oauth-authorization-server")).json();
  assert.deepEqual(m.grant_types_supported, ["authorization_code"]);
});
await t("user isolation: bob and owner flows yield their own identity", async () => {
  for (const [k, n] of [[BOB, "bob"], [OWNER, "owner"]]) { const f = await flow(base, k); f.base = base; const tk = await token(base, f); assert.equal((await call(tk.body.access_token)).j.user, n); }
});
await t("wrong consent key -> 401, no code", async () => { const f = await flow(base, "wrongwrongwrongwrongwrong"); assert.equal(f.c.status, 401); assert.ok(!f.loc); });
await t("deny -> error=access_denied redirect with iss", async () => { const f = await flow(base, ALICE); /* new txn for deny */ const reg = f.reg; const q = new URLSearchParams({ response_type: "code", client_id: reg.client_id, redirect_uri: f.redirect, code_challenge: f.ch, code_challenge_method: "S256", state: "s" }); const page = await (await fetch(base + "/authorize?" + q)).text(); const txn = /name="txn" value="([^"]+)"/.exec(page)[1]; const c = await fetch(base + "/oauth/consent", { method: "POST", redirect: "manual", headers: { "content-type": "application/x-www-form-urlencoded" }, body: form({ txn, key: "", decision: "deny" }) }); const u = new URL(c.headers.get("location")); assert.equal(u.searchParams.get("error"), "access_denied"); assert.ok(u.searchParams.get("iss")); });
await t("PKCE: wrong verifier rejected", async () => { const f = await flow(base, BOB); f.base = base; f.ver = b64u(crypto.randomBytes(32)); const tk = await token(base, f); assert.equal(tk.status, 400); });
await t("redirect_uri bound: different redirect_uri at /token rejected", async () => { const f = await flow(base, BOB); f.base = base; f.redirect = "http://localhost:3999/other"; const tk = await token(base, f); assert.equal(tk.status, 400); });
await t("code bound to client: other client cannot redeem", async () => { const f = await flow(base, BOB); const g = await flow(base, BOB, {redirect:"http://localhost:3998/cb"}); f.base = base; f.reg = g.reg; const tk = await token(base, f); assert.equal(tk.status, 400); });
await t("registration rejects non-allowlisted redirect (evil host, http, userinfo)", async () => { for (const r of ["https://evil.example/cb", "http://chatgpt.com/connector/oauth/x", "https://chatgpt.com.evil.example/connector/oauth/x", "https://chatgpt.com/other", "javascript:alert(1)"]) { const reg = await (await fetch(base + "/register", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: [r], token_endpoint_auth_method: "none" }) })).json(); assert.ok(!reg.client_id, r + " was accepted"); } });
await t("registration accepts the documented ChatGPT redirect URIs", async () => { for (const r of ["https://chatgpt.com/connector_platform_oauth_redirect", "https://chatgpt.com/connector/oauth/abc123"]) { const reg = await (await fetch(base + "/register", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: [r], token_endpoint_auth_method: "none" }) })).json(); assert.ok(reg.client_id, r + " rejected: " + JSON.stringify(reg)); } });
await t("resource must be ours (wrong resource rejected at /authorize)", async () => { const f = await flow(base, ALICE, { resource: "https://evil.example/mcp" }); assert.ok(!f.loc && f.page && !/name="txn"/.test(f.page)); });
await t("tampered token signature rejected", async () => { const bad = aliceTok.slice(0, -3) + (aliceTok.endsWith("AAA") ? "BBB" : "AAA"); assert.equal((await call(bad)).s, 401); });
// Revocation: same signing root (owner key) but alice removed / alice key changed.
S.close();
const S2 = await start({ MCP_TOKEN: OWNER, MCP_TOKENS: `bob:${BOB}` }, 8102);
await t("revocation: removing alice invalidates her OAuth token and legacy key; bob unaffected", async () => { assert.equal((await call(aliceTok, S2.base)).s, 401); assert.equal((await call(ALICE, S2.base)).s, 401); assert.equal((await call(BOB, S2.base)).s, 200); });
S2.close();
const S3 = await start({ MCP_TOKEN: OWNER, MCP_TOKENS: `alice:newalicekey_0123456789abcdef0123456` }, 8103);
await t("revocation: changing alice's key invalidates tokens issued under the old key", async () => { assert.equal((await call(aliceTok, S3.base)).s, 401); });
S3.close();
const S4 = await start({ MCP_TOKEN: OWNER + "-rotated", MCP_TOKENS: `alice:${ALICE}` }, 8104);
await t("rotating MCP_TOKEN (signing root) invalidates all OAuth tokens", async () => { assert.equal((await call(aliceTok, S4.base)).s, 401); });
S4.close();

// ---- single use, restart, concurrency, identity collisions (added after review) ----
{
  const R = await start({ MCP_TOKEN: OWNER, MCP_TOKENS: `alice:${ALICE}` }, 8110);
  await t("concurrent exchanges of ONE code: exactly one succeeds", async () => {
    const f = await flow(R.base, ALICE); f.base = R.base;
    const code = new URL(f.loc).searchParams.get("code");
    const body = () => form({ grant_type: "authorization_code", client_id: f.reg.client_id, code, code_verifier: f.ver, redirect_uri: f.redirect });
    const rs = await Promise.all(Array.from({ length: 8 }, () => fetch(R.base + "/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: body() }).then((r) => r.status)));
    assert.equal(rs.filter((s) => s === 200).length, 1, JSON.stringify(rs));
  });
  await t("redirect_uri omitted at /token is rejected", async () => {
    const f = await flow(R.base, ALICE); f.base = R.base;
    const code = new URL(f.loc).searchParams.get("code");
    const r = await fetch(R.base + "/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: form({ grant_type: "authorization_code", client_id: f.reg.client_id, code, code_verifier: f.ver }) });
    assert.equal(r.status, 400);
  });
  // Restart: code minted by this process must not be redeemable by a fresh process (new boot id).
  const f = await flow(R.base, ALICE); f.base = R.base;
  const lateCode = new URL(f.loc).searchParams.get("code");
  R.close();
  const R2 = await start({ MCP_TOKEN: OWNER, MCP_TOKENS: `alice:${ALICE}` }, 8111);
  await t("code minted before a restart is rejected after restart (boot-bound)", async () => {
    // same client id is valid across restarts (stateless), the code is not
    const r = await fetch(R2.base + "/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: form({ grant_type: "authorization_code", client_id: f.reg.client_id, code: lateCode, code_verifier: f.ver, redirect_uri: f.redirect }) });
    assert.equal(r.status, 400);
  });
  await t("access token from before a restart still works after restart (stateless)", async () => {
    const g = await flow(R2.base, ALICE); g.base = R2.base; const tk = await token(R2.base, g);
    assert.equal(tk.status, 200);
  });
  R2.close();
}
import { parseUsers } from "./oauth.js";
await t("identity: 'owner' name, duplicate name, duplicate key cannot override or share identity", async () => {
  const u = parseUsers({ MCP_TOKEN: OWNER, MCP_TOKENS: `owner:${ALICE},alice:${ALICE},alice2:${ALICE},bob:${BOB},bob:otherotherotherotherother1234,eve:${OWNER}` });
  assert.equal(u.get("owner"), OWNER);
  assert.deepEqual([...u.keys()].sort(), ["alice", "bob", "owner"]);
  assert.equal(u.get("alice"), ALICE); assert.equal(u.get("bob"), BOB);
});
await t("same user via legacy key and via OAuth maps to the same identity name (shared limits)", async () => {
  const R3 = await start({ MCP_TOKEN: OWNER, MCP_TOKENS: `alice:${ALICE}` }, 8112);
  const g1 = await flow(R3.base, ALICE); g1.base = R3.base; const k1 = await token(R3.base, g1);
  const g2 = await flow(R3.base, ALICE, { redirect: "http://localhost:3777/cb" }); g2.base = R3.base; const k2 = await token(R3.base, g2);
  const who = async (b) => (await (await fetch(R3.base + "/mcp", { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + b }, body: "{}" })).json()).user;
  assert.deepEqual([await who(ALICE), await who(k1.body.access_token), await who(k2.body.access_token)], ["alice", "alice", "alice"]);
  R3.close();
});
await t("(last) brute force limit: 429 after repeated wrong keys", async () => { const S5 = await start({ MCP_TOKEN: OWNER }, 8105); let last; for (let i = 0; i < 12; i++) { const f = await flow(S5.base, "badbadbadbadbadbadbadbad" + i); last = f.c.status; } assert.equal(last, 429); S5.close(); });
console.log(results.join("\n"));
process.exit(results.some((r) => r.startsWith("FAIL")) ? 1 : 0);
