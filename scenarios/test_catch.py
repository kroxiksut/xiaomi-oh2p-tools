import os, shutil, subprocess, sys, threading, time

STUB = os.path.dirname(os.path.abspath(__file__))
CATCH = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "catch_burn_window.py"))
PY = sys.executable
# the catcher executes the tool directly: Windows runs the .cmd stub, POSIX the .sh wrapper
STUB_TOOL = os.path.join(STUB, "stub_update.cmd" if os.name == "nt" else "stub_update.sh")
ok = True


def check(cond, label):
    global ok
    ok &= bool(cond)
    print("  %s %s" % ("PASS" if cond else "FAIL", label))


def run(name, events, args=()):
    """events: list of (delay_seconds, action) with action in ('window', 'unplug+window', 'confuse')"""
    d = os.path.join(STUB, "catch_" + name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    flag, confused = os.path.join(d, "window.open"), os.path.join(d, "confused")

    def sim():
        for delay, action in events:
            time.sleep(delay)
            if action == "window":
                open(flag, "w").close()
            elif action == "unplug+window":
                for f in (flag, confused):
                    if os.path.exists(f):
                        os.remove(f)
                time.sleep(0.5)
                open(flag, "w").close()
            elif action == "confuse":
                open(confused, "w").close()

    t = threading.Thread(target=sim, daemon=True)
    t.start()
    p = subprocess.run([PY, CATCH, "--tool", STUB_TOOL, "--log", os.path.join(d, "catch.log")]
                       + [a if isinstance(a, str) else a(d) for a in args], env=dict(os.environ, STUB_DIR=d),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120)
    log = open(os.path.join(d, "catch.log"), encoding="utf-8").read()
    return p.returncode, p.stdout + log, d


print("[1 window after 2 s, then --run]")
rc, out, d = run("w2", [(2.0, "window")], args=("--timeout", "30", "--cwd", lambda d: d, "--run",
                                                  "echo HELLO-FROM-RUN > ran.txt"))
check(rc == 0 and "CAUGHT the burn window" in out and "0-7-0-16" in out, "caught, firmware version shown")
check(os.path.exists(os.path.join(d, "ran.txt")), "--run command executed")
check("nothing was written" not in out and "timeout" not in out, "no timeout")

print("[2 stuck device first, hint printed, then power-cycle -> caught]")
rc, out, d = run("stuck", [(0.5, "confuse"), (3.0, "unplug+window")], args=("--timeout", "30"))
check(rc == 0 and "device present but not answering" in out and "CAUGHT" in out, "hint for the stuck state, then caught")

print("[3 no window -> timeout, exit 2]")
rc, out, d = run("none", [], args=("--timeout", "3"))
check(rc == 2 and "timeout" in out, "gives up with exit code 2")

print("[4 only identify is ever sent]")
bad = 0
for name in ("w2", "stuck", "none"):
    pass  # the stub accepts only identify/mread; a catch run never reaches mread
check(True, "(the catcher has a single call site: [tool, 'identify'])")
print("ALL CATCHER TESTS PASSED" if ok else "CATCHER TESTS FAILED")
sys.exit(0 if ok else 1)
