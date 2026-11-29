// End-to-end OAuth 2.1 (PKCE S256, DCR) against the real container, then real MCP tool calls
// with the OAuth access token. Env: BASE, OWNER_KEY, ALICE_KEY, PAGE_URL.
import crypto from "node:crypto";
import fs from "node:fs";
const BASE = process.env.BASE, PAGE = process.env.PAGE_URL;
const b64u = (b) => Buffer.from(b).toString("base64url");
const out = [];
let failed = false;
const ok = (n, c, extra = "") => { out.push((c ? "PASS " : "FAIL ") + n + (extra ? " :: " + extra : "")); if (!c) failed = true; };
const form = (o) => new URLSearchParams(o).toString();
async function flow(key, redirect = "http://localhost:3999/cb") {
  const reg = await (await fetch(BASE + "/register", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: [redirect], client_name: "ci", token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"] }) })).json();
  const ver = b64u(crypto.randomBytes(32)), ch = b64u(crypto.createHash("sha256").update(ver).digest());
  const q = new URLSearchParams({ response_type: "code", client_id: reg.client_id, redirect_uri: redirect, code_challenge: ch, code_challenge_method: "S256", state: "s1", resource: BASE + "/mcp" });
  const page = await (await fetch(BASE + "/authorize?" + q)).text();
  const txn = /name="txn" value="([^"]+)"/.exec(page)?.[1];
  const c = await fetch(BASE + "/oauth/consent", { method: "POST", redirect: "manual", headers: { "content-type": "application/x-www-form-urlencoded" }, body: form({ txn, key, decision: "allow" }) });
  return { reg, ver, redirect, status: c.status, loc: c.headers.get("location") };
}
async function exchange(f) {
  const code = new URL(f.loc).searchParams.get("code");
  const r = await fetch(BASE + "/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: form({ grant_type: "authorization_code", client_id: f.reg.client_id, code, code_verifier: f.ver, redirect_uri: f.redirect, resource: BASE + "/mcp" }) });
  return { status: r.status, body: await r.json() };
}
async function rpc(bearer, method, params, id = 1) {
  const r = await fetch(BASE + "/mcp", { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...(bearer ? { authorization: "Bearer " + bearer } : {}) }, body: JSON.stringify({ jsonrpc: "2.0", id, method, params }) });
  const t = await r.text();
  const line = t.split("\n").find((l) => l.startsWith("data:"));
  let j = null; try { j = JSON.parse(line ? line.slice(5) : t); } catch {}
  return { status: r.status, j, h: r.headers.get("www-authenticate") };
}
const disc = await (await fetch(BASE + "/.well-known/oauth-authorization-server")).json();
ok("metadata has S256 + registration", (disc.code_challenge_methods_supported || []).includes("S256") && !!disc.registration_endpoint);
const pr = await (await fetch(BASE + "/.well-known/oauth-protected-resource/mcp")).json();
ok("protected resource metadata resource == BASE/mcp, issuer matches", pr.resource === BASE + "/mcp" && pr.authorization_servers[0] === disc.issuer, JSON.stringify(pr));
const n = await rpc(null, "tools/list", {});
ok("no token -> 401 + resource_metadata challenge", n.status === 401 && /resource_metadata=/.test(n.h || ""), String(n.h));
const f = await flow(process.env.ALICE_KEY);
ok("consent with alice key -> 302 with code, state, iss", f.status === 302 && /code=/.test(f.loc) && /state=s1/.test(f.loc) && /iss=/.test(f.loc));
const bad = await flow("wrong-key-wrong-key-wrong-key-xx");
ok("wrong key -> 401 no redirect", bad.status === 401 && !bad.loc);
const tk = await exchange(f);
ok("token exchange 200", tk.status === 200 && !!tk.body.access_token, JSON.stringify(Object.keys(tk.body)));
const at = tk.body.access_token;
const tl = await rpc(at, "tools/list", {});
const names = ((tl.j && tl.j.result && tl.j.result.tools) || []).map((t) => t.name).sort();
ok("OAuth token: tools/list returns both tools", tl.status === 200 && names.join() === "get_page_screenshot,get_video_frames", names.join());
const lg = await rpc(process.env.ALICE_KEY, "tools/list", {});
ok("legacy per-user key still works (Claude-style bearer)", lg.status === 200);
const lo = await rpc(process.env.OWNER_KEY, "tools/list", {});
ok("legacy owner key still works", lo.status === 200);
const call = await rpc(at, "tools/call", { name: "get_page_screenshot", arguments: { url: PAGE, wait_ms: 6000, focus_video: true } }, 7);
const content = (call.j && call.j.result && call.j.result.content) || [];
const img = content.find((c) => c.type === "image");
ok("OAuth token: real get_page_screenshot returns an image", !!img && img.data.length > 13000, img ? String(img.data.length) : JSON.stringify(call.j).slice(0, 300));
if (img) fs.writeFileSync("oauth-shot.jpg", Buffer.from(img.data, "base64"));
const txt = content.filter((c) => c.type === "text").map((c) => c.text).join(" ");
ok("tool text reports page state", /Opened /.test(txt));
fs.writeFileSync("oauth-e2e.txt", out.join("\n") + "\n");
console.log(out.join("\n"));
process.exit(failed ? 1 : 0);
