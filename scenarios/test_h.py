import json, os, shutil, subprocess, sys, threading, time

STUB = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "oh2p_nand_backup.py"))
PY = sys.executable
d = os.path.join(STUB, "case_H")
shutil.rmtree(d, ignore_errors=True)
os.makedirs(d)
out = os.path.join(d, "backup")
flag, confused = os.path.join(d, "window.open"), os.path.join(d, "confused")
cycles = [4]


def power():
    time.sleep(0.5)
    open(flag, "w").close()
    while True:
        if os.path.exists(confused) and cycles[0] > 0:
            cycles[0] -= 1
            for f in (flag, confused):
                if os.path.exists(f):
                    os.remove(f)
            time.sleep(1.0)
            open(flag, "w").close()
        time.sleep(0.05)


threading.Thread(target=power, daemon=True).start()
p = subprocess.run([PY, SCRIPT, "--tool", PY, "--tool", os.path.join(STUB, "stub_update.py"), "--out", out,
                    "--timeout-scale", "0.02", "--wait-min", "0.5", "--no-probes", "--passes", "1"],
                   env=dict(os.environ, STUB_DIR=d, STUB_NODATA="pass1:tpl"),
                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=600)
m = json.load(open(os.path.join(out, "manifest.json"), encoding="utf-8"))
p1 = {n: i.get("status") for n, i in m["dumps"]["pass1"].items()}
ok = True
lines = open(os.path.join(out, "progress.txt"), encoding="utf-8").read().splitlines()
stops = [i for i, l in enumerate(lines) if "STOP:" in l]
print("[H no-data partition] rc=%s" % p.returncode)
for label, cond in [
    ("tpl ends as not read (no data twice)", p1.get("tpl") == "stalled" and m["plan"]["tpl"] is None),
    ("tpl stalled at 0 both times", [s["stall_at"] for s in m["stalls"] if s["name"] == "tpl"] == [0, 0]),
    ("chunk read, then single-slot probe", [(s["requested"]) for s in m["stalls"] if s["name"] == "tpl"] == [0x190000, 0x10000]),
    ("all other 7 partitions read fully", sum(1 for n, s in p1.items() if s == "ok") == 7),
    ("one power cycle consumed", sum("waiting for the USB burn window" in l for l in lines) == 2),
    ("no waiting once nothing is left", "nothing left to read in this pass" in lines[stops[1] + 1]),
]:
    ok &= bool(cond)
    print("  %s %s" % ("PASS" if cond else "FAIL", label))
print("PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
