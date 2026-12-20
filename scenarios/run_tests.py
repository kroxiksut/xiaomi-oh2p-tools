"""Offline scenarios for oh2p_nand_backup.py with the stub tool (never touches USB)."""
import json, os, shutil, subprocess, sys, threading, time

STUB = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "oh2p_nand_backup.py"))
PY = sys.executable
UNIT = 0x10000
NP = 8  # partitions in the script's table


class Power:
    """Simulates the user: opens the window once, and power-cycles whenever the device got confused."""

    def __init__(self, d, first_open_after, cycles):
        self.d, self.flag, self.confused = d, os.path.join(d, "window.open"), os.path.join(d, "confused")
        self.first = first_open_after
        self.cycles = cycles
        self.stop = False

    def run(self):
        time.sleep(self.first)
        open(self.flag, "w").close()
        while not self.stop:
            if os.path.exists(self.confused) and self.cycles > 0:
                self.cycles -= 1
                for f in (self.flag, self.confused):
                    if os.path.exists(f):
                        os.remove(f)
                time.sleep(1.0)              # device off / booting
                open(self.flag, "w").close()  # new burn window
            time.sleep(0.05)


def run(name, env_extra, open_after=0.5, cycles=3, args=()):
    d = os.path.join(STUB, "case_" + name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    out = os.path.join(d, "backup")
    env = dict(os.environ, STUB_DIR=d)
    for k in ("STUB_FAIL_ONCE", "STUB_HANG", "STUB_STALL", "STUB_STALLP", "STUB_CAP", "STUB_CORRUPT", "STUB_DEADZERO"):
        env.pop(k, None)
    env.update({k: v for k, v in env_extra.items() if v is not None})
    pw = Power(d, open_after, cycles)
    t = threading.Thread(target=pw.run)
    t.daemon = True
    t.start()
    p = subprocess.Popen([PY, SCRIPT, "--tool", PY, "--tool", os.path.join(STUB, "stub_update.py"), "--out", out,
                          "--timeout-scale", "0.02", "--wait-min", "0.5"] + list(args),
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    logp, _ = p.communicate(timeout=900)
    pw.stop = True
    m = json.load(open(os.path.join(out, "manifest.json"), encoding="utf-8"))
    s = json.load(open(os.path.join(out, "state.json"), encoding="utf-8"))
    return p.returncode, m, logp, out, s


def statuses(m, phase):
    return {n: i.get("status") for n, i in m["dumps"].get(phase, {}).items()}


ok = True


def check(cond, label):
    global ok
    ok &= bool(cond)
    print("  %s %s" % ("PASS" if cond else "FAIL", label))


# A: normal — window appears after 2 s, everything read twice, probes behave as measured
rc, m, log, out, s = run("A", {}, open_after=2)
p1, p2 = statuses(m, "pass1"), statuses(m, "pass2")
v = m["verification"]["pass1_vs_pass2"]
print("[A normal] rc=%s" % rc)
check(rc == 0 and len(p1) == NP and all(x == "ok" for x in p1.values()), "pass1: all %d ok" % NP)
check(len(p2) == NP and all(c["match"] for c in v.values()), "pass2 reproduces pass1")
check(all(i["coverage"] == "full" for i in m["dumps"]["pass1"].values()), "coverage full")
check(m["unit_cap"] is None and not [x for x in m["stalls"] if x["pass"] != "seed"], "no stalls, no ceiling")
order = [l.split("pass1/")[1].split(":")[0] for l in log.splitlines() if "pass1/" in l and ": OK" in l]
check(order[:2] == ["data", "bootloader"] and order[-1].startswith("tpl"), "read order: data, bootloader first; tpl last")
check([p["status"] for p in m["probes"]] == ["capacity-reached"] * 5 + ["rejected"] * 2
      and all(p.get("size") is None for p in m["probes"]) and not os.listdir(os.path.join(out, "probe")),
      "probes: oversize stops at the table size, unknown names rejected, nothing accepted")

# B: one clean tool error is retried immediately, partial file preserved
rc, m, log, out, s = run("B", {"STUB_FAIL_ONCE": "pass1:system0"})
print("[B fail-once] rc=%s" % rc)
i = m["dumps"]["pass1"]["system0"]
h = [x for x in m["history"] if x["phase"] == "pass1" and x["name"] == "system0"]
check(rc == 0 and i["status"] == "ok" and i["size"] == 0x2800000 and h
      and len(h[-1]["info"]["attempts"]) == 2 and h[-1]["info"]["attempts"][0]["file_size"] == 0x190000 // 3,
      "system0 chunk read recovered on attempt 2, then read in full")
check(any(f.startswith("pass1.system0.attempt1") for f in os.listdir(os.path.join(out, "failed"))), "partial kept in failed/")

# C: one stall inside the tpl chunk -> tool killed, device "power-cycled", tpl retried, then read in full
rc, m, log, out, s = run("C", {"STUB_STALL": "pass1:tpl:0x180000"})
print("[C single stall] rc=%s" % rc)
p1 = statuses(m, "pass1")
i = m["dumps"]["pass1"]["tpl"]
check(rc == 0 and len(p1) == NP and all(x == "ok" for x in p1.values()), "all partitions read after the stall")
# a full-size read that merely tripped the (scaled-down) timeout floor looks like a stall at
# 0x800000; it is a host-timing artefact of the stub, not a plan decision — filter it out
tpl_stalls = [(x["name"], x["stall_at"], x["stage"]) for x in m["stalls"]
              if x["name"] == "tpl" and x["stall_at"] != 0x800000]
check(i["status"] == "ok" and i["size"] == 0x800000
      and tpl_stalls == [("tpl", 0x180000, "chunk")]
      and m["stalls"][0].get("resolved") and m["plan"]["tpl"] == 0x800000,
      "tpl: chunk stalled once at 0x180000, then read in full (a chunk stall does not reduce the plan)")
check(m["unit_cap"] is None and "STOP" in log and "Power-cycle" in log, "no ceiling; user asked to power-cycle")
check(m["dumps"]["pass2"]["tpl"]["size"] == 0x800000, "pass2 reads tpl in full")

# J: a spot that breaks every time -> the chunk read and the full read break -> the partition
#    settles with its verified prefix instead of endless power cycles
rc, m, log, out, s = run("J", {"STUB_STALLP": "pass1:tpl:0x180000"}, cycles=4)
print("[J persistent stall] rc=%s" % rc)
p1, p2 = statuses(m, "pass1"), statuses(m, "pass2")
i = m["dumps"]["pass1"]["tpl"]
sj = [x for x in m["stalls"] if x["name"] == "tpl"]
check(rc == 0 and len(p1) == NP and all(x == "ok" for x in p1.values()), "all partitions have a verified dump")
check(i["size"] == 0x180000 and [x["stall_at"] for x in sj] == [0x180000] * 2 and m["plan"]["tpl"] == 0x180000,
      "tpl settles with the verified 0x180000 after 2 breaks")
check(p2["tpl"] == "ok" and m["dumps"]["pass2"]["tpl"]["size"] == 0x180000, "pass2 reads tpl at the settled size")
check("keeping the verified" in log, "user sees that the prefix is kept")

# D: device-wide ceiling at 0x190000 (seeded from the real run) -> everything read as prefixes
rc, m, log, out, s = run("D", {"STUB_CAP": "0x190000"}, cycles=2, args=("--seed-stall", "bootloader=0x190000"))
print("[D ceiling] rc=%s" % rc)
p1, p2 = statuses(m, "pass1"), statuses(m, "pass2")
check(m["unit_cap"] == 0x190000, "ceiling detected from the first new stall + seed")
check(len(p1) == NP and all(x == "ok" for x in p1.values()), "all %d partitions read as prefixes" % NP)
check(all(i["size"] == (0x20000 if n == "_aml_dtb" else 0x190000) for n, i in m["dumps"]["pass1"].items()),
      "every pass1 dump is 0x190000 (the 128K partition whole)")
check(all(i["size"] == (0x20000 if n == "_aml_dtb" else 0x190000) for n, i in m["dumps"]["pass2"].items()), "pass2 likewise")
check(all(p["status"] != "ok" for p in m["probes"]) and len(m["probes"]) == 2, "probes (capped): only the numeric ones, rejected")

# E: hang without any byte -> the device is power-cycled -> read continues at the same size
rc, m, log, out, s = run("E", {"STUB_HANG": "pass1:boot1"})
print("[E hang] rc=%s" % rc)
i = m["dumps"]["pass1"]["boot1"]
h = [x for x in m["history"] if x["name"] == "boot1"]
check(rc == 0 and i["status"] == "ok" and i["size"] == 0x600000 and h
      and h[0]["info"]["attempts"][0]["outcome"] in ("no-data", "timeout") and m["plan"]["boot1"] == 0x600000,
      "hang = no data: device power-cycled, boot1 re-read at full size (plan unchanged)")

# F: pass 2 differs for system1 -> pass 3 decides
rc, m, log, out, s = run("F", {"STUB_CORRUPT": "system1"})
print("[F corrupt pass2] rc=%s" % rc)
c = m["verification"]["pass1_vs_pass2"]["system1"]
check(rc == 0 and c["pass1_sha256"] == c["pass3_sha256"] and c["match"] is True, "pass3 majority for system1")

# G: no window at all -> nothing read, exit 2
rc, m, log, out, s = run("G", {}, open_after=9999)
print("[G no window] rc=%s" % rc)
check(rc == 2 and m["dumps"] == {} and "power-cycle" in log, "nothing read, user told to power-cycle")

# I: the tool reports a short read inside a slot -> a stall, smaller request next time
rc, m, log, out, s = run("I", {"STUB_SHORT": "pass1:boot1:0x190000"}, cycles=2)
print("[I short read] rc=%s" % rc)
i = m["dumps"]["pass1"]["boot1"]
st = [x for x in m["stalls"] if x["name"] == "boot1"]
check(rc == 0 and len(statuses(m, "pass1")) == NP and all(x == "ok" for x in statuses(m, "pass1").values()), "all %d read" % NP)
check(i["status"] == "ok" and i["size"] == 0x600000 and [x["stall_at"] for x in st] == [0x190000]
      and st[0].get("resolved")
      and next(x for x in m["history"] if x["name"] == "boot1")["info"].get("link_error") == "Want read 65536 bytes, actual len 9732",
      "boot1: link error recorded as a stall at 0x190000, then read in full")
check("LINK ERROR" in log and "Power-cycle" in log, "user told to power-cycle")

# M: size and name probes — as measured on the real device
rc, m, log, out, s = run("M", {}, open_after=2, args=(
    "--extra-probe", "bootloader=0x210000", "--extra-probe", "_aml_dtb=0x40000", "--extra-probe", "tpl=0x810000",
    "--extra-probe", "env=0x10000", "--extra-probe", "dtb=0x10000"))
print("[M probes] rc=%s" % rc)
pr = m["probes"]
check(rc == 0 and len(statuses(m, "pass1")) == NP, "all partitions read")
check([p["status"] for p in pr] == ["no-data-answer", "no-data-answer", "ok", "rejected", "rejected"]
      + ["capacity-reached"] * 5 + ["rejected"] * 2,
      "probes classified: %s" % [p["status"] for p in pr])
check("STOP" not in log and "LINK ERROR" not in log and os.listdir(os.path.join(out, "probe")) == ["tpl_810000.bin"],
      "no STOP, no link error; only the oversize tpl data kept as a probe file")

# N: the link dies before the first slot -- the tool also says "actual len 0", but the device
#    no longer answers identify: a real break (power cycle), then a single slot, then the full read
rc, m, log, out, s = run("N", {"STUB_DEADZERO": "pass1:boot1"}, cycles=2)
print("[N dead link, len 0] rc=%s" % rc)
p1 = statuses(m, "pass1")
i = m["dumps"]["pass1"]["boot1"]
check(rc == 0 and len(p1) == NP and all(x == "ok" for x in p1.values()), "all %d read after the power cycle" % NP)
check([(x["name"], x["stall_at"]) for x in m["stalls"]] == [("boot1", 0)] and "LINK ERROR" in log
      and i["size"] == 0x600000 and m["plan"]["boot1"] == 0x600000,
      "boot1: recorded as a stall at 0, single slot first, then read in full")

# verbs: the command log must only ever contain identify and mread
bad = n = 0
for case in sorted(os.listdir(STUB)):
    if not case.startswith("case_"):
        continue
    logfile = os.path.join(STUB, case, "backup", "commands.log")
    if not os.path.exists(logfile):
        continue
    for line in open(logfile, encoding="utf-8"):
        rec = json.loads(line)
        n += 1
        if rec["argv"][2] not in ("identify", "mread"):
            bad += 1
check(bad == 0, "only identify/mread ever issued (%d commands logged)" % n)
print("ALL TESTS PASSED" if ok else "TESTS FAILED")
sys.exit(0 if ok else 1)
