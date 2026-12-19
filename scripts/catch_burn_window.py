#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
catch_burn_window.py — catch the ~1 second USB burn window of an Amlogic device (e.g. the
Xiaomi Smart Speaker Pro / OH2P) after power-up.

How it works
  * At power-up the stock bootloader waits about one second for the host command `identify`.
    This script runs `<tool> identify` about 5 times per second until the device answers.
  * One successful `identify` keeps the device in USB burn mode until it is power-cycled,
    so the commands that follow (flashing, backup) can be run afterwards without any hurry.
  * The script itself only ever sends `identify`. Nothing is written to the device unless
    you pass --run with a command that does so — that command is your responsibility.

Usage (Windows PowerShell / cmd, from the folder with the Amlogic USB Burning Tool):
  python catch_burn_window.py --tool .\\update.exe
  python catch_burn_window.py --tool .\\update.exe --run "my_flash_commands.bat"

Linux / macOS with the `update` binary of the tool:
  sudo python3 catch_burn_window.py --tool ./update --run "./update partition ... && ./update mwrite ..."

Start the script FIRST, then power-cycle the speaker (unplug the DC plug from the speaker
itself for 5-10 seconds, plug it back in). If the device shows up but does not answer, it is
stuck in an old session: power-cycle it the same way.
"""

import argparse
import datetime
import os
import re
import subprocess
import sys
import time

OK_RE = re.compile(r"This firmware version is\s+([\d\-]+)", re.IGNORECASE)
ABSENT_RE = re.compile(r"can not (find|open)", re.IGNORECASE)
STUCK_RE = re.compile(r"error_msg|ret\s*=\s*-\d", re.IGNORECASE)


def stamp():
    return datetime.datetime.now().strftime("%H:%M:%S")


class Log:
    def __init__(self, path):
        self.f = open(path, "a", encoding="utf-8") if path else None

    def __call__(self, msg):
        line = "[%s] %s" % (stamp(), msg)
        print(line, flush=True)
        if self.f:
            self.f.write(line + "\n")
            self.f.flush()


def find_tool(explicit):
    if explicit:
        return explicit
    for cand in ("update.exe", "update", os.path.join("bin", "update.exe"), os.path.join("bin", "update")):
        if os.path.exists(cand):
            return cand
    sys.exit("update tool not found: use --tool <path to update.exe or update>")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", help="path to the Amlogic update tool (update.exe / update); default: look in the current folder")
    ap.add_argument("--run", help='command line to execute once the window is caught, e.g. "flash.bat"')
    ap.add_argument("--cwd", help="working directory for --run (default: folder of the tool)")
    ap.add_argument("--interval", type=float, default=0.2, help="seconds between identify attempts (default 0.2)")
    ap.add_argument("--timeout", type=float, default=600.0, help="give up after this many seconds (default 600)")
    ap.add_argument("--log", help="append the progress log to this file")
    a = ap.parse_args()
    tool = find_tool(a.tool)
    log = Log(a.log)
    t0 = time.time()
    state = None
    attempts = 0
    log("polling %s identify — power-cycle the speaker now (DC plug out of the speaker for 5-10 s)" % tool)
    while time.time() - t0 < a.timeout:
        attempts += 1
        try:
            cp = subprocess.run([tool, "identify"], cwd=os.path.dirname(os.path.abspath(tool)),
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=15)
            text = cp.stdout.decode("mbcs" if os.name == "nt" else "utf-8", errors="replace")
        except (OSError, subprocess.TimeoutExpired) as e:
            text = "can not open tool: %r" % (e,)
        m = OK_RE.search(text)
        if m:
            log("CAUGHT the burn window after %d attempt(s): device firmware version %s" % (attempts, m.group(1)))
            log("the device stays in USB burn mode until power-cycled")
            if a.run:
                cwd = a.cwd or os.path.dirname(os.path.abspath(tool))
                log("running: %s" % a.run)
                rc = subprocess.call(a.run, cwd=cwd, shell=True)
                log("command finished with exit code %d" % rc)
                sys.exit(rc)
            sys.exit(0)
        new = "error" if text.startswith("can not open tool") else (
            "absent" if ABSENT_RE.search(text) else ("stuck" if STUCK_RE.search(text) else "unknown"))
        if new != state:
            state = new
            if new == "absent":
                log("  device not in burn mode yet — keep power-cycling (unplug DC from the speaker, plug back in)")
            elif new == "stuck":
                log("  device present but not answering: it is stuck in an old session — unplug the DC plug from the "
                    "speaker itself for 5-10 s and plug it back in")
            else:
                log("  unexpected answer from the tool: %s" % text.strip().splitlines()[:3])
        time.sleep(a.interval if new == "absent" else 0.5)
    log("timeout: no burn window within %.0f s (%d attempts) — nothing was done" % (a.timeout, attempts))
    sys.exit(2)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\ninterrupted — only identify was sent")
        sys.exit(130)
