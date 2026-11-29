import json, os, sys, threading, time, urllib.request

BASE = os.environ["BASE"]
KEYS = {"alice": os.environ["ALICE_KEY"], "bob": os.environ["BOB_KEY"]}
PAGE = os.environ["PAGE_URL"]
EXPECT = os.environ["EXPECT"]  # "queue" (concurrency 1) or "parallel" (concurrency 2)
RES = {}

def shot(tag, user):
    t0 = time.time()
    body = json.dumps({"url": PAGE, "wait_ms": 6000, "focus_video": True}).encode()
    req = urllib.request.Request(BASE + "/api/page-shot", data=body, method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + KEYS[user]})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            d = json.loads(r.read().decode()); code = r.status
    except urllib.error.HTTPError as e:
        code = e.code; d = json.loads(e.read().decode())
    RES[tag] = {"user": user, "code": code, "secs": round(time.time() - t0, 1),
                "queued_ms": d.get("queued_ms"), "error": d.get("error"),
                "image": len(d.get("data_base64") or ""), "video": d.get("video")}

plan = [("a1", "alice"), ("b1", "bob")]
if EXPECT == "queue":
    plan = [("a1", "alice"), ("a2", "alice"), ("a3", "alice"), ("b1", "bob")]
ths = []
for tag, u in plan:
    th = threading.Thread(target=shot, args=(tag, u)); th.start(); ths.append(th); time.sleep(0.4)
for th in ths: th.join()
json.dump(RES, open("concurrency-%s.json" % EXPECT, "w"), indent=1)
for k, v in sorted(RES.items()): print(k, v)
fails = []
okres = {k: v for k, v in RES.items() if v["code"] == 200 and v["image"] > 13000}
if EXPECT == "parallel":
    if len(okres) != 2: fails.append("expected both captures to succeed, got %s" % sorted(okres))
    else:
        q = [v["queued_ms"] for v in okres.values()]
        if max(q) > 2000: fails.append("a capture waited %sms: that is queueing, not parallel" % max(q))
        a, b = RES["a1"]["secs"], RES["b1"]["secs"]
        print("PARALLEL wall: a1=%ss b1=%ss queued_ms=%s" % (a, b, q))
else:
    rej = [k for k, v in RES.items() if v["code"] != 200 and "already have" in (v["error"] or "")]
    if len(rej) != 1 or rej[0] != "a3": fails.append("expected exactly a3 rejected by the per-user cap, got %s" % rej)
    if not all(RES[k]["code"] == 200 for k in ("a1", "a2", "b1")): fails.append("a1/a2/b1 must all succeed (queued), got %s" % {k: RES[k]["code"] for k in RES})
    qs = sorted(RES[k]["queued_ms"] or 0 for k in ("a1", "a2", "b1"))
    if not (qs[0] < 2000 and qs[1] > 3000 and qs[2] > 3000): fails.append("expected one immediate and two queued captures, queued_ms=%s" % qs)
if fails:
    print("CONCURRENCY FAIL (%s):" % EXPECT); [print(" -", f) for f in fails]; sys.exit(1)
print("CONCURRENCY PASS (%s)" % EXPECT)
