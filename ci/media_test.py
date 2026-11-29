import json, os, sys, threading, time, urllib.request

BASE = os.environ["BASE"]
KEYS = {"alice": os.environ["ALICE_KEY"], "bob": os.environ["BOB_KEY"]}
MP4 = os.environ.get("MP4_URL", "https://www.w3schools.com/html/mov_bbb.mp4")
RES = {}

def frames(tag, user):
    t0 = time.time()
    body = json.dumps({"url": MP4, "timestamps": [0.5, 1, 2, 3, 4, 5], "max_frames": 6}).encode()
    req = urllib.request.Request(BASE + "/api/frames", data=body, method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + KEYS[user]})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            d = json.loads(r.read().decode()); code = r.status
    except urllib.error.HTTPError as e:
        code = e.code; d = json.loads(e.read().decode())
    fr = d.get("frames") or []
    RES[tag] = {"user": user, "code": code, "secs": round(time.time() - t0, 1), "queued_ms": d.get("queued_ms"),
                "error": d.get("error"), "frames": len(fr)}

# Server runs with MEDIA_CONCURRENCY=1 and MEDIA_PER_USER=1 for this test.
ths = []
for tag, u in [("a1", "alice"), ("a2", "alice"), ("b1", "bob")]:
    th = threading.Thread(target=frames, args=(tag, u)); th.start(); ths.append(th); time.sleep(0.3)
for th in ths: th.join()
json.dump(RES, open("media-A.json", "w"), indent=1)
for k, v in sorted(RES.items()): print(k, v)
fails = []
if RES["a1"]["code"] != 200 or RES["a1"]["frames"] < 1: fails.append("a1 must succeed")
if not (RES["a2"]["code"] != 200 and "media extractions" in (RES["a2"]["error"] or "")): fails.append("a2 must be rejected by the per-user media cap")
if RES["b1"]["code"] != 200 or RES["b1"]["frames"] < 1: fails.append("b1 must succeed after waiting")
elif (RES["b1"]["queued_ms"] or 0) < 500: fails.append("b1 should have waited for the single media slot, queued_ms=%s" % RES["b1"]["queued_ms"])
if fails:
    print("MEDIA FAIL:"); [print(" -", f) for f in fails]; sys.exit(1)
print("MEDIA PASS (admission: one active, per-user cap, other user queued)")
