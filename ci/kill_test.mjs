// Proves run() terminates children that ignore SIGTERM, including grandchildren in the group.
import { run } from "../proc.js";
import fs from "node:fs";
// Scan /proc directly (no pgrep dependency): true if any process cmdline contains the text.
const alive = (text) => fs.readdirSync("/proc").filter((d) => /^\d+$/.test(d)).some((d) => {
  if (Number(d) === process.pid) return false;
  try { return fs.readFileSync(`/proc/${d}/cmdline`, "utf8").replace(/\0/g, " ").includes(text); } catch { return false; }
});
let fails = 0;
const check = (name, ok, extra = "") => { console.log((ok ? "PASS " : "FAIL ") + name + (extra ? " :: " + extra : "")); if (!ok) fails++; };

// 1. child that ignores SIGTERM and has a grandchild
const probe = run("sh", ["-c", "sleep 77"], { timeout: 4000 }).catch(() => {});
await new Promise((r) => setTimeout(r, 400));
check("detector sees a live 'sleep 77'", alive("sleep 77"));
await probe;
const t0 = Date.now();
let err;
try { await run("sh", ["-c", "trap '' TERM; sleep 61 & sleep 62; wait"], { timeout: 700 }); } catch (e) { err = e; }
const ms = Date.now() - t0;
check("timeout rejects with killed=true", !!err && err.killed === true, err && err.message);
check("SIGTERM-ignoring child killed within timeout + grace (<= 5s)", ms < 5000, ms + "ms");
await new Promise((r) => setTimeout(r, 300));
check("no leftover sleep 61/62 processes", !alive("sleep 61") && !alive("sleep 62"));

// 2. normal success and normal failure still work
const ok = await run("sh", ["-c", "echo hi"], { timeout: 5000 });
check("normal run returns stdout", ok.stdout.trim() === "hi");
let e2; try { await run("sh", ["-c", "echo bad >&2; exit 3"], { timeout: 5000 }); } catch (e) { e2 = e; }
check("non-zero exit rejects with stderr", !!e2 && e2.code === 3 && /bad/.test(e2.stderr) && !e2.killed);
if (fails) { console.log("KILL TEST FAIL"); process.exit(1); }
console.log("KILL TEST PASS");
