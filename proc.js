import { spawn } from "node:child_process";

// Subprocess runner with guaranteed termination: own process group, SIGTERM at the timeout,
// SIGKILL of the whole group KILL_GRACE_MS later if it has not exited. Never leaves a child
// running after the promise settles.
export const KILL_GRACE_MS = 3000;
export function run(cmd, args, { timeout = 60_000, maxBuffer = 1024 * 1024 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { detached: true, stdio: ["ignore", "pipe", "pipe"] });
    let out = "", err = "", timedOut = false, settled = false, grace = null;
    const killGroup = (sig) => { try { process.kill(-child.pid, sig); } catch { try { child.kill(sig); } catch {} } };
    const timer = setTimeout(() => {
      timedOut = true;
      killGroup("SIGTERM");
      grace = setTimeout(() => killGroup("SIGKILL"), KILL_GRACE_MS);
    }, timeout);
    const take = (buf, d) => (buf.length < maxBuffer ? buf + String(d).slice(0, maxBuffer - buf.length) : buf);
    child.stdout.on("data", (d) => { out = take(out, d); });
    child.stderr.on("data", (d) => { err = take(err, d); });
    child.on("error", (e) => { if (settled) return; settled = true; clearTimeout(timer); clearTimeout(grace); e.stderr = err; reject(e); });
    child.on("close", (code, sig) => {
      clearTimeout(timer); clearTimeout(grace);
      killGroup("SIGKILL"); // reap any stragglers in the group
      if (settled) return; settled = true;
      if (code === 0 && !timedOut) return resolve({ stdout: out, stderr: err });
      const e = new Error(timedOut ? `${cmd} timed out after ${Math.round(timeout / 1000)}s and was killed` : `${cmd} exited with code ${code}${sig ? " signal " + sig : ""}`);
      e.stderr = err; e.stdout = out; e.code = code; e.killed = timedOut;
      reject(e);
    });
  });
}
