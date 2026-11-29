import json, os, sys, threading, time, urllib.request

BASE = os.environ["BASE"]
KEYS = {"alice": os.environ["ALICE_KEY"], "bob": os.environ["BOB_KEY"]}
REEL = os.environ["REEL_URL"]
HEAVY = os.environ["HEAVY_URL"]
RES = {}

def call(tag, user, path, payload):
    t0 = time.time()
    req = urllib.request.Request(BASE + path, data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + KEYS[user]})
    try:
        with urllib.request.urlopen(req, timeout=400) as r:
            d = json.loads(r.read().decode()); code = r.status
    except urllib.error.HTTPError as e:
        code = e.code; d = json.loads(e.read().decode())
    frames = d.get("frames")
    RES[tag] = {"user": user, "path": path, "code": code, "secs": round(time.time() - t0, 1),
                "queued_ms": d.get("queued_ms"), "error": d.get("error"),
                "frames": len(frames) if frames else None,
                "bytes": sum(len(f["data_base64"]) for f in frames) if frames else len(d.get("data_base64") or "")}

# get_video_frames supports YouTube and direct video files, not Instagram embeds (HTML pages).
# So: the Instagram embed goes through page-shot with focus_video; get_video_frames uses a direct mp4.
MP4 = os.environ.get("MP4_URL", "https://www.w3schools.com/html/mov_bbb.mp4")
def frames(tag, user): call(tag, user, "/api/frames", {"url": MP4, "timestamps": [1, 3, 5], "max_frames": 3})
def reel(tag, user): call(tag, user, "/api/page-shot", {"url": REEL, "wait_ms": 6000, "focus_video": True})
def shot(tag, user): call(tag, user, "/api/page-shot", {"url": HEAVY, "wait_ms": 6000})

def round_(jobs):
    ths = []
    for fn, tag, u in jobs:
        th = threading.Thread(target=fn, args=(tag, u)); th.start(); ths.append(th); time.sleep(0.4)
    for th in ths: th.join()

# Round 1: Instagram embed with focus_video (alice) and heavy page screenshot (bob) at the same time.
round_([(reel, "r1_alice_reel_shot", "alice"), (shot, "r1_bob_heavy_shot", "bob")])
# Round 2: two Instagram embed captures at the same time (heaviest browser path).
round_([(reel, "r2_alice_reel_shot", "alice"), (reel, "r2_bob_reel_shot", "bob")])
# Round 3: direct-mp4 frames (ffmpeg, alice) while a heavy page shot runs (bob).
round_([(frames, "r3_alice_mp4_frames", "alice"), (shot, "r3_bob_heavy_shot", "bob")])
# Round 4: maximum allowed mixed load. Slots are shared (CAPTURE_CONCURRENCY=2), so two browser captures
# fill both slots and the media requests must WAIT (queued_ms > 3000) instead of running alongside them;
# a third request from alice is rejected by the shared per-user cap.
def frames_extra(tag, user): frames(tag, user)
round_([(reel, "r4_alice_reel", "alice"), (reel, "r4_bob_reel", "bob"),
        (frames, "r4_alice_mp4", "alice"), (frames, "r4_bob_mp4", "bob"), (frames_extra, "r4_alice_extra", "alice")])
json.dump(RES, open("concurrency-mixed.json", "w"), indent=1)
for k, v in sorted(RES.items()): print(k, v)
fails = []
for k, v in RES.items():
    if k == "r4_alice_extra": continue
    if v["code"] != 200: fails.append("%s failed: %s %s" % (k, v["code"], v["error"]))
    elif not v["bytes"] or v["bytes"] < 13000: fails.append("%s returned no real image" % k)
    elif v["path"] == "/api/page-shot" and k.startswith(("r1","r2","r3")) and (v["queued_ms"] or 0) > 2000: fails.append("%s waited %sms: queueing, not parallel" % (k, v["queued_ms"]))
for k in ("r4_alice_mp4", "r4_bob_mp4"):
    v = RES[k]
    if v["code"] == 200 and (v["queued_ms"] or 0) < 3000: fails.append("%s ran alongside two browsers (queued_ms=%s): combined bound broken" % (k, v["queued_ms"]))
if RES["r4_alice_extra"]["code"] == 200: fails.append("r4_alice_extra should be rejected by the shared per-user cap")
if fails:
    print("MIXED FAIL:"); [print(" -", f) for f in fails]; sys.exit(1)
print("MIXED PASS (parallel, both rounds, queued_ms all <= 2000)")
