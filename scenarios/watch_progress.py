#!/usr/bin/env python3
"""watch_progress.py — exit (and thus wake the agent) when the backup log shows a new STOP or finishes.
usage: watch_progress.py <progress.txt> <from_line> [max_seconds]
Prints the new lines."""
import sys, time

path, start = sys.argv[1], int(sys.argv[2])
limit = float(sys.argv[3]) if len(sys.argv) > 3 else 3600
t0 = time.time()
seen = start
while time.time() - t0 < limit:
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        lines = []
    new = lines[seen:]
    seen = len(lines)
    if any(("STOP" in l) or ("=== done" in l) or ("unexpected error" in l) or ("interrupted" in l) for l in new):
        print("\n".join(lines[-25:]))
        sys.exit(0)
    time.sleep(1)
print("watch timeout; last lines:\n" + "\n".join(lines[-10:]))
sys.exit(2)
