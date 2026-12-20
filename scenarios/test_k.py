import json, os, shutil, subprocess, sys, threading, time

STUB = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "oh2p_nand_backup.py"))
d = os.path.join(STUB, "case_K")
shutil.rmtree(d, ignore_errors=True)
os.makedirs(d)
out = os.path.join(d, "backup")
flag, confused = os.path.join(d, "window.open"), os.path.join(d, "confused")


def power():
    time.sleep(0.5)
    open(flag, "w").close()


threading.Thread(target=power, daemon=True).start()
p = subprocess.run([sys.executable, SCRIPT, "--tool", sys.executable, "--tool", os.path.join(STUB, "stub_update.py"),
                    "--out", out, "--timeout-scale", "0.02", "--wait-min", "0.5", "--passes", "2",
                    "--seed-stall", "tpl=0", "--seed-note", "test: tpl not read in passes",
                    "--extra-probe", "tpl=0x10000"], env=dict(os.environ, STUB_DIR=d),
                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300)
m = json.load(open(os.path.join(out, "manifest.json"), encoding="utf-8"))
p1 = {n: i.get("status") for n, i in m["dumps"]["pass1"].items()}
pr = {x["name"]: (x.get("status"), x.get("size")) for x in m["probes"]}
ok = True
print("[K seeded skip + extra probe] rc=%s" % p.returncode)
for label, cond in [
    ("tpl not read in pass 1 (seeded 0)", "tpl" not in p1 and m["plan"]["tpl"] == 0),
    ("other 7 read fully", sum(1 for n, s in p1.items() if s == "ok" and m["dumps"]["pass1"][n]["coverage"] == "full") == 7),
    ("extra probe tpl single slot accepted (stub)", pr.get("tpl") == ("ok", 0x10000)),
    ("the 7 default probes follow the extra one: oversize x5 (capacity-reached) + numeric x2 (rejected)",
     len(m["probes"]) == 1 + 7 and [x["status"] for x in m["probes"][1:]] == ["capacity-reached"] * 5 + ["rejected"] * 2),
    ("no power cycle needed, no STOP", not os.path.exists(confused) and "STOP" not in open(os.path.join(out, "progress.txt"), encoding="utf-8").read()),
]:
    ok &= bool(cond)
    print("  %s %s" % ("PASS" if cond else "FAIL", label))
print("PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
