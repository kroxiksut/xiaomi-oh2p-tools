#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
oh2p_nand_backup.py — read-only NAND backup of Xiaomi Smart Speaker Pro (OH2P)
through the Amlogic `update.exe` USB burn protocol.

Safety model
  * The only device operations this script can issue are `identify` and `mread`
    (device side: `upload` = read storage -> RAM -> USB). There is no code path
    that runs partition/mwrite/erase/bulkcmd/setenv/reset.
  * The tool command line is assembled from whitelists: partition names must
    match ^[A-Za-z0-9_]+$, sizes are non-negative integers.
  * A file's existence is never treated as success. A dump is accepted only if
    its size equals the requested size, the tool reported no error and printed a
    completion marker; a second pass must reproduce the same SHA-256.
  * A stalled transfer is detected by the output file no longer growing. The
    tool is killed and NO further command is sent to the device in this state:
    after an aborted transfer the speaker only answers again after a power
    cycle, so the script just waits for a new burn window.
  * On any error the script only retries the read or waits for the device. It
    never "repairs" anything.

Typical use (run first, power-cycle the speaker when the script asks for it):
  python oh2p_nand_backup.py --out D:\\path\\backup-YYYYMMDD
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time

# name, size in bytes, as measured on the OH2P unit this script was written for (stock 1.62.41).
# Order: the kernel device tree (partition `_aml_dtb`) lists tpl, boot0, boot1, system0, system1
# and data = "the rest"; the bootloader comes first, `_aml_dtb` is only in the U-Boot table.
# How each size was established is written in PARTITION_EVIDENCE and in the manifest.
PARTITIONS = [
    ("bootloader", 0x200000),
    ("tpl", 0x800000),
    ("boot0", 0x600000),
    ("boot1", 0x600000),
    ("system0", 0x2800000),
    ("system1", 0x2800000),
    ("_aml_dtb", 0x20000),
    ("data", 0x9400000),
]
PARTITION_EVIDENCE = {
    "bootloader": "content ends at 0x8e000 (BL2 + USB-burn U-Boot), 0xff up to 0x200000; larger requests deliver nothing",
    "tpl": "content (U-Boot package) ends at 0x682000; requests up to 0x2000000 are accepted but the extra data "
           "does not match the neighbouring partitions, so only 0x800000 is trusted",
    "boot0": "a request of 0x610000 delivers exactly 0x600000 and stops",
    "boot1": "a request of 0x700000 delivers exactly 0x600000 and stops",
    "system0": "a request of 0x2900000 delivers exactly 0x2800000 and stops",
    "system1": "a request of 0x2c00000 delivers exactly 0x2800000 and stops",
    "_aml_dtb": "one erase block: 0x20000 is delivered, 0x40000 and more deliver nothing",
    "data": "a request of 0x10000000 delivers exactly 0x9400000 and stops; all 1184 erase blocks carry valid "
            "UBI headers of one image",
}
CHIP_SIZE = 0x10000000  # 256 MB: 0x6600000 before `data` + 0x9400000 `data`; ~6 MB are not in any named partition
UNIT = 0x10000  # the device transfers data in 64 KB slots
# A transfer is read in two stages per pass: first every partition as a chunk of at most this
# size, then at full size. Long streams broke on the real device at random offsets (1.6 and
# 2.75 MB) while requests of 1.6 MB went through repeatedly; the small stage guarantees a
# verified prefix of everything before any long read risks the session.
FIRST_CHUNK = 0x190000
TOOL_SHA256 = "2ee4a5c87acbf8a2a2c96b4ca25a40fba105ade4752ef112682f63ecb1947277"
TOOL_VERSION_LINE = "Amlogic upgrade firmware through USB(Ver 0.8.1)"

# Read order: what exists nowhere else first (device data in `data`, `bootloader`), then both
# kernel slots and the rootfs slots, then `tpl` last -- it is the least reliable one on a bad link.
READ_ORDER = ["data", "bootloader", "_aml_dtb", "boot0", "boot1", "system0", "system1", "tpl"]
# Partitions that delivered no data at all in an earlier session are read at the very end of a pass,
# so that a hang on them cannot cost the reads scheduled before.
PROBE_LAST = ["tpl"]

# Read-only size checks at the end: one 512-byte sector more than the table says. The device
# delivers exactly the partition and then stops ("capacity-reached"), which confirms the table
# for the unit in hand. Numeric names are expected to be rejected.
PROBES = [(n, s + 0x10000) for n, s in PARTITIONS if n not in ("bootloader", "tpl", "_aml_dtb")] + [
    ("0x0", 0x10000),
    ("0x1600000", 0x10000),
]

NAME_RE = re.compile(r"^[A-Za-z0-9_]+$")
IDENTIFY_OK = re.compile(r"This firmware version is\s+([\d\-]+)")
ERR_RE = re.compile(
    r"\[update\]ERR|ERR:|\bfailed\b|\bFailed\b|\bFAIL|can not (find|open)|not success|"
    r"ret\w*\s*=\s*-\d|error_msg|Want (read|write)|strncmp != 0",
    re.IGNORECASE,
)
DONE_RE = re.compile(r"operate finished|Total upload|Transfer size", re.IGNORECASE)
DEVICE_GONE_RE = re.compile(r"can not find|can not open|ret=-5|ret=-110", re.IGNORECASE)
# What the device answered to the last command. "success" and "failed:…" are regular answers
# (a rejected request — unknown partition name, oversized read — is answered with "failed:").
# After an aborted transfer the status read returns garbage instead (seen on the real device).
STATUS_RE = re.compile(r"Read status return ([^\r\n]*)")


def status_reply(text):
    last = None
    for m in STATUS_RE.finditer(text):
        last = m.group(1).strip("\xff\x00 \t")
    return last


def device_confused(text):
    reply = status_reply(text)
    if reply is None:
        return bool(re.search(r"Read status failed|AmlUsbReadStatus failed", text))
    return not (reply.startswith("success") or reply.startswith("failed"))
# the tool itself reports a broken stream: "Want read 65536 bytes, actual len 9732"
SHORT_READ_RE = re.compile(r"Want read (\d+) bytes, actual len (\d+)")


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def blank_stats(path):
    """Share of 0xFF and 0x00 bytes — an all-blank dump is suspicious."""
    ff = zz = total = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            total += len(chunk)
            ff += chunk.count(b"\xff")
            zz += chunk.count(b"\x00")
    if not total:
        return {"ff": 1.0, "00": 1.0}
    return {"ff": round(ff / total, 4), "00": round(zz / total, 4)}


def normalize(text):
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def floor_unit(n):
    return max(0, (n // UNIT) * UNIT)


def write_json_atomic(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


class Backup:
    def __init__(self, a):
        self.a = a
        self.tool_prefix = list(a.tool)  # executable + optional leading arguments (offline tests only)
        self.tool_dir = os.path.dirname(os.path.abspath(self.tool_prefix[0]))
        self.enc = "mbcs" if os.name == "nt" else "utf-8"
        self.out = os.path.abspath(a.out)
        os.makedirs(self.out, exist_ok=True)
        for d in ("pass1", "pass2", "pass3", "probe", "failed"):
            os.makedirs(os.path.join(self.out, d), exist_ok=True)
        self.cmd_log = os.path.join(self.out, "commands.log")
        self.progress = os.path.join(self.out, "progress.txt")
        self.state_path = os.path.join(self.out, "state.json")
        self.state = {
            "schema": "oh2p-nand-backup-state/2",
            "started_utc": utcnow(),
            "passes": {},
            "probes": [],
            "identify": {"attempts": 0, "ok": 0},
            "plan": {name: size for name, size in PARTITIONS},
            "stalls": [],
            "unit_cap": None,
            "events": [],
        }
        self.t_start = time.time()
        self.deadline = self.t_start + a.budget_min * 60
        self.rate_seen = []  # KB/s of accepted reads; sets the timeout of the following ones
        self.fw_version = None
        if a.resume and os.path.exists(self.state_path):
            with open(self.state_path, encoding="utf-8") as f:
                self.state = json.load(f)
            self.fw_version = self.state.get("device", {}).get("burn_fw_version")
            for info in self.state["passes"].get("pass1", {}).values():
                if info.get("status") == "ok" and info.get("rate_kbs"):
                    self.rate_seen.append(info["rate_kbs"])
            self.say("resuming: state.json loaded (%s)" % self.state_path)
        for seed in a.seed_stall or []:
            name, _, off = seed.partition("=")
            self.state["plan"][name] = floor_unit(int(off, 0))
            self.state["stalls"].append(
                {"pass": "seed", "name": name, "requested": dict(PARTITIONS)[name], "stall_at": int(off, 0), "note": a.seed_note}
            )
            self.say("seeded: %s will be read as at most 0x%x bytes (%s)" % (name, self.state["plan"][name], a.seed_note))
        self.probes = [(i.partition("=")[0], int(i.partition("=")[2], 0)) for i in (a.extra_probe or [])] + list(PROBES)
        for name, _ in self.probes:
            if not NAME_RE.match(name):
                raise ValueError("probe name rejected: %r" % name)

    # ---------- logging ----------
    def say(self, msg):
        line = "[%s] %s" % (datetime.datetime.now().strftime("%H:%M:%S"), msg)
        print(line, flush=True)
        with open(self.progress, "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def event(self, kind, **kw):
        rec = {"ts": utcnow(), "event": kind}
        rec.update(kw)
        self.state["events"].append(rec)
        self.save_state()

    def log_cmd(self, phase, argv, rc, dur, text, extra=None):
        rec = {
            "ts": utcnow(),
            "phase": phase,
            "argv": argv,
            "rc": rc,
            "duration_s": round(dur, 3),
            "output": normalize(text)[:20000],
        }
        if extra:
            rec.update(extra)
        with open(self.cmd_log, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def save_state(self):
        self.state["updated_utc"] = utcnow()
        write_json_atomic(self.state_path, self.state)
        self.build_manifest()  # kept current, so an interrupted run still leaves a manifest

    # ---------- tool invocation ----------
    def run_tool(self, argv, timeout, phase):
        """Run exactly one short whitelisted command; returns (rc, text, duration, timed_out)."""
        for token in argv:
            if "\x00" in token or "\n" in token:
                raise ValueError("illegal token")
        timeout = max(1.0, timeout * self.a.timeout_scale)  # scale < 1 is for offline tests only
        full = self.tool_prefix + argv
        t0 = time.time()
        timed_out = False
        rc = None
        text = ""
        try:
            cp = subprocess.run(
                full,
                cwd=self.tool_dir,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout,
            )
            rc = cp.returncode
            text = cp.stdout.decode(self.enc, errors="replace")
        except subprocess.TimeoutExpired as e:
            timed_out = True
            text = "[script] timeout after %ds, process killed" % timeout
        dur = time.time() - t0
        verbs = self.state.setdefault("verbs_issued", {})
        verbs[argv[0]] = verbs.get(argv[0], 0) + 1
        self.log_cmd(phase, full, rc, dur, text, {"timed_out": timed_out})
        return rc, text, dur, timed_out

    def run_mread(self, argv, path, timeout, phase):
        """Run one `mread` and watch the output file. Returns (rc, text, dur, outcome) where
        outcome is one of: exited, timeout, stalled."""
        for token in argv:
            if "\x00" in token or "\n" in token:
                raise ValueError("illegal token")
        timeout = max(1.0, timeout * self.a.timeout_scale)
        full = self.tool_prefix + argv
        stall_s = self.a.stall_s * self.a.timeout_scale
        tool_out = os.path.join(self.out, "failed", "tool-output.%s.tmp" % phase)
        t0 = time.time()
        outcome = "exited"
        rc = None
        last_size = -1
        grew = False
        last_change = t0
        with open(os.devnull, "rb") as dn, open(tool_out, "wb") as of:
            p = subprocess.Popen(full, cwd=self.tool_dir, stdin=dn, stdout=of, stderr=subprocess.STDOUT)
            while True:
                rc = p.poll()
                if rc is not None:
                    break
                now = time.time()
                if now - t0 > timeout:
                    outcome = "timeout"
                    break
                sz = os.path.getsize(path) if os.path.exists(path) else -1
                if sz > last_size:
                    last_size = sz
                    last_change = now
                    grew = True
                if grew and sz >= 0 and now - last_change > stall_s:
                    outcome = "stalled"  # data was flowing and stopped
                    break
                if not grew and now - t0 > self.a.initial_grace_s * self.a.timeout_scale:
                    outcome = "no-data"  # the device never started to deliver
                    break
                time.sleep(0.25)
            if rc is None:
                p.kill()
                p.wait()
        dur = time.time() - t0
        try:
            with open(tool_out, "rb") as f:
                text = f.read().decode(self.enc, errors="replace")
        except OSError:
            text = ""
        try:
            os.remove(tool_out)
        except OSError:
            pass
        text += "\n[script] outcome=%s, file_size=%d" % (outcome, last_size)
        verbs = self.state.setdefault("verbs_issued", {})
        verbs[argv[0]] = verbs.get(argv[0], 0) + 1
        self.log_cmd(phase, full, rc, dur, text, {"timed_out": outcome == "timeout", "stalled": outcome == "stalled"})
        return rc, text, dur, outcome

    def identify(self, phase):
        rc, text, dur, timed_out = self.run_tool(["identify"], 8, phase)
        self.state["identify"]["attempts"] += 1
        m = IDENTIFY_OK.search(text)
        ok = bool(m) and not timed_out
        if ok:
            self.state["identify"]["ok"] += 1
            ver = m.group(1).rstrip("-")
            if self.fw_version is None:
                self.fw_version = ver
                self.state["device"] = {
                    "model": "Xiaomi Smart Speaker Pro (OH2P)",
                    "usb_burn_vid_pid": "1B8E:C003",
                    "burn_fw_version": ver,
                }
                self.say("device in USB burn window: firmware version %s" % ver)
        self.save_state()
        return ok, text, dur

    def wait_for_window(self, phase, budget_s, announce=True):
        """Poll `identify` (~5 Hz) until the device answers, like the reference scripts do."""
        if announce:
            self.say("waiting for the USB burn window: power-cycle the speaker (unplug DC, plug it back in)")
        t0 = time.time()
        last_key = None
        while time.time() - t0 < budget_s and time.time() < self.deadline:
            ok, text, dur = self.identify(phase)
            if ok:
                return True
            key = "absent" if "can not find device" in text else "present but not answering (stalled session?)"
            if key != last_key:
                self.say("  identify: device %s" % key)
                last_key = key
            time.sleep(0.15 if last_key == "absent" else 0.3)
        return False

    def ensure_window(self, phase):
        """Device should still be in the window; if not, wait for a new power cycle."""
        for _ in range(3):
            ok, _, _ = self.identify(phase)
            if ok:
                return True
            time.sleep(0.2)
        self.event("window_lost", phase=phase)
        return self.wait_for_window(phase, self.deadline - time.time())

    def remaining(self):
        return self.deadline - time.time()

    # ---------- reads ----------
    def mread_timeout(self, size):
        """Until the real rate is known: 180 s + a pessimistic 40 KB/s (40 MB -> 20 min).
        Afterwards: 4x the time the slowest accepted read would need, at least 240 s, at most 45 min.
        (The floor covers process startup and host stalls; a healthy full-partition read
        takes seconds, so the floor only ever matters on a genuinely wedged transfer.)"""
        if self.rate_seen:
            t = 240 + size / 1024.0 / (min(self.rate_seen) / 4.0)
            return min(t, 45 * 60)
        return 180 + size / (40 * 1024)

    def read_once(self, name, size, path, phase, attempts=None):
        """One guarded read (with retries only for clean tool errors). Never raises for tool errors.
        Returns (accepted, info, kind); kind is one of ok / stall / dead / error / none.
        stall: the output file stopped growing (size will be reduced).
        dead:  the device answers with an invalid status (needs a power cycle, plan unchanged)."""
        attempts = attempts or self.a.attempts
        if not NAME_RE.match(name):
            raise ValueError("partition name rejected: %r" % name)
        info = {"name": name, "requested_size": size, "path": path, "attempts": [], "status": "not-read"}
        kind = "none"
        incoming = path[:-4] + ".incoming.bin" if path.endswith(".bin") else path + ".incoming"
        for attempt in range(1, attempts + 1):
            if self.remaining() <= 0:
                info["status"] = "budget-exhausted"
                return False, info, "none"
            if not self.ensure_window(phase):
                info["status"] = "window-lost"
                return False, info, "none"
            # The tool writes to a side file: a verified dump is replaced only by a newer verified one.
            if os.path.exists(incoming):
                os.remove(incoming)  # the tool must never append to or reuse an old file
            argv = ["mread", "store", name, "normal", "0x%x" % size, incoming]
            rc, text, dur, outcome = self.run_mread(argv, incoming, self.mread_timeout(size), phase)
            size_now = os.path.getsize(incoming) if os.path.exists(incoming) else -1
            errors = sorted({m.group(0) for m in ERR_RE.finditer(text)})
            marker = DONE_RE.search(text)
            rec = {
                "attempt": attempt,
                "rc": rc,
                "outcome": outcome,
                "duration_s": round(dur, 1),
                "file_size": size_now,
                "size_ok": size_now == size,
                "errors": errors,
                "completion_marker": marker.group(0) if marker else None,
                "output_tail": normalize(text)[-1500:],
            }
            info["attempts"].append(rec)
            if outcome == "exited" and rec["size_ok"] and not errors and marker:
                os.replace(incoming, path)  # becomes the dump of record only now
                nominal = dict(PARTITIONS).get(name)
                if nominal is None:
                    self.say("  %s: DISCOVERED a partition that is not in the nominal table" % name)
                info.update(
                    status="ok",
                    size=size_now,
                    sha256=sha256_file(path),
                    read_duration_s=round(dur, 1),
                    rate_kbs=round(size / 1024.0 / dur, 1) if dur else None,
                    blank=blank_stats(path),
                    coverage=("full" if size == nominal else "prefix 0x%x of 0x%x" % (size, nominal))
                    if nominal else "not a table partition: %d bytes" % size,
                )
                self.say(
                    "  %s/%s: OK %d bytes in %.0fs (%.0f KB/s) sha256=%s"
                    % (phase, name, size_now, dur, info["rate_kbs"] or 0, info["sha256"][:16])
                )
                if info["rate_kbs"]:
                    self.rate_seen.append(info["rate_kbs"])
                for s in self.state["stalls"]:  # an accepted read settles the stalls it got past
                    if s["name"] == name and size_now > s["stall_at"] and (s["stall_at"] > 0 or size_now > UNIT):
                        s["resolved"] = True
                self.state.setdefault("dead_count", {})["%s:%s" % (phase, name)] = 0
                return True, info, "ok"
            # never count a failed/partial file; keep it for forensics
            if size_now >= 0:
                tag = "stall" if outcome == "stalled" else "attempt%d" % attempt
                keep = os.path.join(self.out, "failed", "%s.%s.%s@%d.bin" % (phase, name, tag, size_now))
                try:
                    os.replace(incoming, keep)
                    rec["partial_kept_as"] = keep
                except OSError:
                    pass
            if outcome == "stalled" or (outcome == "timeout" and size_now > 0):
                info["status"] = "stalled"
                info["stall_at"] = size_now
                self.say("  %s/%s: STALLED after %d of %d bytes — tool killed" % (phase, name, size_now, size))
                return False, info, "stall"
            short = SHORT_READ_RE.search(text)
            if outcome == "exited" and short:
                info["link_error"] = short.group(0)
                alive = None
                if int(short.group(2)) == 0:
                    # The device acknowledged the request and then sent nothing for a whole slot: how
                    # it answers an oversized read (nothing at all, or exactly the partition's size).
                    # The session normally stays usable, but a dead link looks the same — ask.
                    alive = self.identify(phase)[0]
                    if alive:
                        info["status"] = "no-data-answer" if size_now <= 0 else "capacity-reached"
                        self.say("  %s/%s: %s (%d of %d bytes)" % (phase, name, info["status"], max(size_now, 0), size))
                        return False, info, "none"
                if size_now > 0 or alive is False:
                    # a real break in the stream: the device stopped inside a slot, or died.
                    # Handled like a stall (the session needs a power cycle).
                    at = max(0, size_now)
                    info["status"] = "stalled"
                    info["stall_at"] = at
                    self.say("  %s/%s: USB LINK ERROR after %d of %d bytes (%s) — device needs a power cycle"
                             % (phase, name, at, size, info["link_error"]))
                    return False, info, "stall"
            if outcome in ("no-data", "timeout"):
                info["status"] = "no-data" if outcome == "no-data" else "timeout"
                self.say("  %s/%s: the device delivered no data — tool killed" % (phase, name))
                return False, info, "dead"
            if device_confused(text):
                info["status"] = "device-confused"
                self.say("  %s/%s: the device answers with an invalid status (aborted transfer earlier)" % (phase, name))
                return False, info, "dead"
            reply = status_reply(text)
            if reply is not None and reply.startswith("failed"):
                info["status"] = "rejected"  # a regular negative answer, e.g. unknown partition name
            else:
                info["status"] = "device-gone" if DEVICE_GONE_RE.search(text) else "tool-error"
            self.say(
                "  %s/%s attempt %d: %s (rc=%s, size=%d, errors=%s)"
                % (phase, name, attempt, info["status"], rc, size_now, errors or "-")
            )
            kind = "error"
            if attempt < attempts:
                time.sleep(1.0)
        return False, info, kind

    def accepted_size(self, phase, name):
        """Size of the verified dump of this partition in this pass (-1 if there is none)."""
        i = self.state["passes"].get(phase, {}).get(name)
        return i["size"] if i and i.get("status") == "ok" else -1

    def handle_stall(self, phase, name, info, chunk_stage):
        """Book-keeping after a broken transfer. Returns the size of the next request
        (0 = nothing more to do for this partition in this pass).
        plan[name] is the full-size target of the partition; it shrinks only when a full-size
        read breaks, never because a chunk read did."""
        size, at = info["requested_size"], info.get("stall_at", 0)
        full, plan, chunk = dict(PARTITIONS)[name], self.state["plan"], self.a.first_chunk
        acc = self.accepted_size(phase, name)
        stall = {"pass": phase, "name": name, "requested": size, "stall_at": at, "ts": utcnow(),
                 "stage": "chunk" if chunk_stage else "full"}
        if info.get("link_error"):
            stall["tool_report"] = info["link_error"]
        self.state["stalls"].append(stall)
        if at <= 0:
            # Not even the first 64 KB arrived: this is not a bad spot inside the partition.
            # One minimal request (a single slot) decides in the next session whether the
            # partition is readable at all; the plan itself stays unchanged.
            retry = UNIT if size > UNIT else 0
            if retry:
                self.say("  %s: no data at all — next attempt is a single 64K slot" % name)
        else:
            retry = floor_unit(at) if at < size else size - UNIT
            if retry <= acc:  # broke before what is verified already: ask for one slot more
                retry = min(acc + UNIT, full)
            if not chunk_stage:
                plan[name] = retry
        breaks = len([s for s in self.state["stalls"]
                      if s["name"] == name and s["pass"] != "seed" and not s.get("resolved")])
        same = [s for s in self.state["stalls"] if s["name"] != name and s["stall_at"] == at and 0 < at < s["requested"]]
        if self.state["unit_cap"] is None and same and at == floor_unit(at) and at < size:
            self.state["unit_cap"] = at
            self.say("  ceiling detected: another partition also stalled at 0x%x -> limiting every read to 0x%x" % (at, at))
        early = {s["name"] for s in self.state["stalls"]
                 if s.get("stage") == "full" and 0 < s["stall_at"] < min(2 * chunk, s["requested"])}
        if chunk and self.state["unit_cap"] is None and len(early) >= 2:
            # long streams broke early in two partitions: this link does not carry them
            self.state["unit_cap"] = chunk
            self.say("  long transfers broke early in 2 partitions: limiting the remaining reads to 0x%x" % chunk)
        if self.state["unit_cap"] is not None:
            retry = min(retry, self.state["unit_cap"])
            for other in plan:  # a ceiling applies to every partition
                if plan[other]:
                    plan[other] = min(plan[other], self.state["unit_cap"])
        if acc >= 0:
            if retry <= acc or breaks >= 2:
                # the spot broke twice, or nothing larger than the verified data is left to ask for
                plan[name], retry = acc, 0
                stall["result"] = "settled with the verified 0x%x" % acc
                self.say("  %s: keeping the verified 0x%x bytes" % (name, acc))
            else:
                stall["result"] = "next request 0x%x" % retry
                self.say("  %s: next attempt will read 0x%x bytes" % (name, retry))
        elif retry <= 0 or breaks >= self.a.max_stalls:
            plan[name], retry = None, 0
            stall["result"] = "given up after %d stalls" % breaks
            self.say("  %s: given up (stalled %d times)" % (name, breaks))
        else:
            stall["result"] = "next request 0x%x" % retry
            self.say("  %s: next attempt will read 0x%x bytes" % (name, retry))
        self.save_state()
        return retry

    def read_pass(self, pass_no):
        """One pass = two stages. Stage 1 reads every partition as a chunk of at most
        --first-chunk bytes (a size that went through the link repeatedly), stage 2 at full
        size. So a link that breaks long transfers still yields a verified prefix of everything."""
        phase = "pass%d" % pass_no
        st = self.state["passes"].setdefault(phase, {})
        plan = self.state["plan"]
        chunk = self.a.first_chunk
        early = [n for n in READ_ORDER if n not in PROBE_LAST]
        queue = [(n, min(plan[n], chunk)) for n in early if plan.get(n)]
        queue += [(n, plan[n]) for n in early if plan.get(n, 0) > chunk]
        for n in PROBE_LAST:  # the least certain partitions go last: a hang must not cost the reads before them
            if plan.get(n):
                queue.append((n, min(plan[n], chunk)))
                if plan[n] > chunk:
                    queue.append((n, plan[n]))

        def left():
            return any(min(w, self.state["plan"].get(n) or 0) > max(self.accepted_size(phase, n), 0) for n, w in queue)

        def requeue(name, want):
            # in front of the partition's later (larger) entries
            queue.insert(next((k for k, (n, _) in enumerate(queue) if n == name), len(queue)), (name, want))

        reads = 0
        while queue:
            if reads > 6 * len(PARTITIONS) or self.remaining() <= 0 or not left():
                break
            name, want = queue.pop(0)
            size = min(want, self.state["plan"].get(name) or 0)
            if size <= max(self.accepted_size(phase, name), 0):
                continue  # never issue a request of 0 bytes
            reads += 1
            path = os.path.join(self.out, phase, "%s.bin" % name)
            accepted, info, kind = self.read_once(name, size, path, phase)
            info["finished_utc"] = utcnow()
            hist = self.state.setdefault("history", [])
            if accepted:
                if name in st and st[name].get("status") == "ok":  # the earlier (smaller) verified read stays on record
                    hist.append({"phase": phase, "name": name, "info": st[name]})
                st[name] = info
                target = self.state["plan"].get(name) or 0
                if target > info["size"] and not any(n == name and w > info["size"] for n, w in queue):
                    requeue(name, target)  # e.g. a single slot succeeded: the full read follows
            else:
                hist.append({"phase": phase, "name": name, "info": info})
                if not (name in st and st[name].get("status") == "ok"):
                    st[name] = info  # a failed read never hides a verified dump
            self.save_state()
            if kind in ("stall", "dead"):
                if kind == "stall":
                    retry = self.handle_stall(phase, name, info, size <= chunk)
                    self.event("stall", phase=phase, name=name, at=info.get("stall_at"))
                else:
                    self.event("device_confused", phase=phase, name=name)
                    retry = min(want, self.state["plan"].get(name) or 0)
                    key = "%s:%s" % (phase, name)
                    n_dead = self.state.setdefault("dead_count", {})
                    n_dead[key] = n_dead.get(key, 0) + 1
                    if n_dead[key] >= 2:
                        retry = 0
                        self.say("  %s/%s: no data twice in this pass — left for a later pass" % (phase, name))
                self.say("STOP: no more commands in this state. Power-cycle the speaker to continue (unplug DC, plug it back in).")
                requeue(name, retry)
                if not left():
                    self.say("  nothing left to read in this pass")
                    break
                if not self.wait_for_window("wait-after-stall", self.deadline - time.time()):
                    return
            elif not accepted:
                self.say("  %s/%s: NOT read (%s) — continuing" % (phase, name, info["status"]))
        self.save_state()

    def compare_passes(self):
        p1, p2 = self.state["passes"].get("pass1", {}), self.state["passes"].get("pass2", {})
        cmp = {}
        for name, _ in PARTITIONS:
            a, b = p1.get(name), p2.get(name)
            if a and b and a.get("status") == b.get("status") == "ok" and a["size"] == b["size"]:
                cmp[name] = {"size": a["size"], "pass1_sha256": a["sha256"], "pass2_sha256": b["sha256"], "match": a["sha256"] == b["sha256"]}
            elif a and a.get("status") == "ok":
                cmp[name] = {"size": a["size"], "pass1_sha256": a["sha256"], "pass2_sha256": None, "match": None}
        self.state["verification"] = {"pass1_vs_pass2": cmp}
        self.save_state()
        return cmp

    def third_pass(self, cmp):
        """A third read decides partitions whose two passes disagree."""
        p3 = self.state["passes"].setdefault("pass3", {})
        for name, c in cmp.items():
            if c["match"] is False:
                path = os.path.join(self.out, "pass3", "%s.bin" % name)
                accepted, info, kind = self.read_once(name, c["size"], path, "pass3")
                info["finished_utc"] = utcnow()
                p3[name] = info
                self.save_state()
                if accepted:
                    votes = [c["pass1_sha256"], c["pass2_sha256"], info["sha256"]]
                    c["pass3_sha256"] = info["sha256"]
                    c["majority"] = next((v for v in set(votes) if votes.count(v) >= 2), None)
                    c["match"] = c["majority"] is not None
                elif kind in ("stall", "dead"):
                    self.say("STOP after %s in pass 3. Power-cycle the speaker if you want to continue." % kind)
                    self.wait_for_window("wait-after-stall", min(600, self.remaining()))
        self.save_state()

    def run_probes(self):
        cap = self.state["unit_cap"]
        for name, size in self.probes:
            key = "%s_%x" % (name, size)
            if any(p.get("key") == key for p in self.state["probes"]):
                continue
            if cap is not None and size > cap:
                if not name.startswith("0x"):
                    continue  # an oversized read of a named partition would only repeat the capped dump
                size = cap
                if size < 0x10000:
                    continue
                key = "%s_%x" % (name, size)
            path = os.path.join(self.out, "probe", "%s_%x.bin" % (name, size))
            accepted, info, kind = self.read_once(name, size, path, "probe", attempts=1)
            info["key"] = key
            info["finished_utc"] = utcnow()
            self.state["probes"].append(info)
            self.save_state()
            if kind in ("stall", "dead"):
                self.say("  probe %s (0x%x): %s — no further probes" % (name, size, kind))
                break
            if not accepted:
                self.say("  probe %s (0x%x): rejected/failed -> %s" % (name, size, info["status"]))
            elif dict(PARTITIONS).get(name) is None:
                self.event("partition_discovered", name=name, size=size)

    def build_manifest(self):
        # Offsets before `_aml_dtb` follow from the order in the kernel device tree and the
        # measured sizes; where exactly `_aml_dtb` and the unnamed service area sit was not measured.
        table, off = [], 0
        for name, size in PARTITIONS:
            inferred = name not in ("_aml_dtb", "data")
            table.append(
                {
                    "name": name,
                    "nominal_offset": ("0x%08x" % off) if inferred else None,
                    "offset_status": "order + sum of the measured sizes" if inferred else "not measured",
                    "nominal_size": size,
                    "nominal_size_hex": "0x%x" % size,
                    "size_evidence": PARTITION_EVIDENCE[name],
                    "read_method": "update.exe mread store %s normal 0x%x <file>" % (name, size),
                }
            )
            if inferred:
                off += size
        table[-1]["nominal_offset"] = "0x%08x" % (CHIP_SIZE - PARTITIONS[-1][1])
        table[-1]["offset_status"] = "inferred: end of the chip minus the measured size"
        tool_path = os.path.abspath(self.tool_prefix[0])
        if getattr(self, "_tool_hash", None) is None:
            self._tool_hash = sha256_file(tool_path) if os.path.exists(tool_path) else None
        tool_hash = self._tool_hash
        self.created = getattr(self, "created", None) or utcnow()
        manifest = {
            "schema": "oh2p-nand-backup/2",
            "created_utc": self.created,
            "updated_utc": utcnow(),
            "device": self.state.get("device", {}),
            "device_notes": {
                "xiaomi_firmware_before_backup": "1.62.41 (stock, not modified by this backup)",
                "usb_id_in_burn_mode": "USB\\VID_1B8E&PID_C003 (\"WorldCup Device\", libusb-win32)",
            },
            "host": {"os": sys.platform, "python": sys.version.split()[0], "script": "oh2p_nand_backup.py"},
            "tool": {
                "path": tool_path,
                "sha256": tool_hash,
                "sha256_matches_audited_binary": tool_hash == TOOL_SHA256 if tool_hash else None,
                "version_line": TOOL_VERSION_LINE,
            },
            "operations": {
                "device_verbs_issued": self.state.get("verbs_issued", {}),
                "write_erase_env_reset_commands": 0,
            },
            "partition_table_nominal": table,
            "named_partitions_end": "0x%08x" % off,
            "assumed_chip_size": "0x%08x" % CHIP_SIZE,
            "chip_size_note": "256 MB follows from the layout (data = 'the rest' in the kernel device tree, "
                              "0x9400000 measured); about 6 MB belong to no named partition",
            "identify": self.state["identify"],
            "plan": self.state["plan"],
            "stalls": self.state["stalls"],
            "unit_cap": self.state["unit_cap"],
            "history": self.state.get("history", []),
            "dumps": self.state["passes"],
            "probes": self.state["probes"],
            "verification": self.state.get("verification", {}),
            "limitations": [
                "Partition names and sizes are resolved by the device's own U-Boot table; sizes were measured "
                "on one unit (see size_evidence), offsets are inferred from the order.",
                "About 6 MB of the chip belong to no named partition (bad-block table, bootloader copies and "
                "similar service data); they cannot be read through `upload`.",
                "Reads are logical: the device skips bad blocks, exactly as its write commands do.",
                "OOB (spare area) and the bad-block table are not returned by the USB `upload` command.",
                "Files in `failed/` and `probe/` are incomplete attempts and experiments; only `pass1/` and "
                "`pass2/` are the backup.",
            ],
        }
        write_json_atomic(os.path.join(self.out, "manifest.json"), manifest)
        return manifest

    def run(self):
        a = self.a
        self.say("=== OH2P NAND backup (read-only: identify + mread) -> %s" % self.out)
        self.event("start", argv=sys.argv[1:])
        if not self.wait_for_window("wait", a.wait_min * 60):
            self.say("no USB burn window within %.1f min — nothing was read; rerun and power-cycle the speaker" % a.wait_min)
            self.build_manifest()
            return 2
        self.event("window_caught")
        for pass_no in range(1, a.passes + 1):
            self.say("--- pass %d of %d" % (pass_no, a.passes))
            self.read_pass(pass_no)
        cmp = self.compare_passes() if a.passes >= 2 else {}
        if cmp and any(c["match"] is False for c in cmp.values()):
            self.say("--- pass 3 for partitions with mismatching passes")
            self.third_pass(cmp)
        if a.probes:
            self.say("--- exploratory read-only probes")
            self.run_probes()
        manifest = self.build_manifest()
        ok1 = [n for n, i in manifest["dumps"].get("pass1", {}).items() if i.get("status") == "ok"]
        self.say("=== done: %d of %d partitions read in pass 1 (%s)" % (len(ok1), len(PARTITIONS), ", ".join(ok1) or "none"))
        self.say("manifest: %s" % os.path.join(self.out, "manifest.json"))
        self.say("The speaker is still in USB burn mode: unplug USB and power-cycle it to boot normally.")
        self.event("finish", pass1_ok=ok1)
        return 0 if len(ok1) == len(PARTITIONS) else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", action="append",
                    help="update.exe path; repeat the option to add leading arguments (offline tests only). "
                         "Default: bin\\update.exe of Amlogic Flash Tool 6.0.0 in the Desktop folder")
    ap.add_argument("--out", required=True, help="backup directory (new or existing for resume)")
    ap.add_argument("--wait-min", type=float, default=40.0, help="minutes to wait for the first USB burn window")
    ap.add_argument("--budget-min", type=float, default=150.0, help="total wall-clock budget")
    ap.add_argument("--passes", type=int, default=2, choices=(1, 2))
    ap.add_argument("--attempts", type=int, default=3, help="read attempts per partition and pass")
    ap.add_argument("--max-stalls", type=int, default=3, help="stalls of one partition before it is given up")
    ap.add_argument("--stall-s", type=float, default=30.0, help="seconds without file growth that count as a stall")
    ap.add_argument("--initial-grace-s", type=float, default=150.0,
                    help="seconds a read may produce no bytes at all before it counts as a stall")
    ap.add_argument("--no-probes", dest="probes", action="store_false")
    ap.add_argument("--no-resume", dest="resume", action="store_false")
    ap.add_argument("--seed-stall", action="append", metavar="NAME=OFFSET",
                    help="start with NAME limited to the offset an earlier run stalled at")
    ap.add_argument("--seed-note", default="from an earlier run")
    ap.add_argument("--extra-probe", action="append", metavar="NAME=SIZE",
                    help="additional read-only probe at the very end, e.g. tpl=0x10000 "
                         "(a single 64K slot of a partition that delivered no data before)")
    ap.add_argument("--first-chunk", type=lambda s: int(s, 0), default=FIRST_CHUNK, metavar="BYTES",
                    help="stage 1 of every pass reads each partition as at most this many bytes "
                         "(default 0x%x; 0 disables the staged approach)" % FIRST_CHUNK)
    ap.add_argument("--timeout-scale", type=float, default=1.0, help="<1 only for offline tests with a stub tool")
    a = ap.parse_args()
    if not a.tool:
        a.tool = [os.path.join(os.path.expanduser("~"), "Desktop",
                               "Amlogic_Flash_Tool_v6.0.0", "bin", "update.exe")]
    try:
        os.path.abspath(a.out).encode("ascii")
    except UnicodeEncodeError:
        sys.exit("output path must be ASCII-only (update.exe uses ANSI file APIs)")
    need = a.passes * sum(s for _, s in PARTITIONS) + 0x8000000
    free = shutil.disk_usage(os.path.splitdrive(os.path.abspath(a.out))[0] + os.sep).free
    if free < need:
        sys.exit("not enough free space: need ~%d MB, have %d MB" % (need >> 20, free >> 20))
    b = Backup(a)
    try:
        rc = b.run()
    except KeyboardInterrupt:
        b.say("interrupted by user — no reset issued; power-cycle the speaker to leave USB burn mode")
        rc = 130
    except Exception as e:  # never leave the device in an unknown state silently
        b.say("unexpected error: %r — no reset issued; power-cycle the speaker to leave USB burn mode" % (e,))
        b.event("exception", error=repr(e))
        rc = 3
    sys.exit(rc)


if __name__ == "__main__":
    main()
