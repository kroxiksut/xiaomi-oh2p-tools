#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
verify_ssh_rootfs.py — independent offline verification of a built SSH rootfs image.

Re-implements the checks (it does not import the builder's results) and can be pointed at
any image plus its original root.squashfs:

  sudo python3 scripts/verify_ssh_rootfs.py --image root-patched.squashfs \
       --rootfs root.squashfs [--manifest rootfs-manifest.json]

Checks: image unpacks; only the expected files differ from the original; metadata
(modes/owners/types/symlinks/special files) matches; dev/console is char 5:1 mode 600;
etc/shadow has a well-formed root hash and mode 600; no file turned empty; no .orig/.rej;
size fits the 0x2800000 partition; manifest values (size/sha256) match the file on disk.

Exit code 0 = all checks passed. The password or its hash is never printed.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys

EXPECTED_CHANGED_FILES = [
    "bin/flash.sh", "bin/ota", "etc/init.d/dropbear", "etc/init.d/wireless",
    "etc/inittab", "etc/pam.d/common-auth", "etc/rc.local", "etc/shadow",
]
AUTHORIZED_KEY_FILES = ["etc/dropbear/authorized_keys", "root/.ssh/authorized_keys"]
HASH_RE = [re.compile(r"^\$6\$[A-Za-z0-9./]{8,16}\$[A-Za-z0-9./]{86}$"),
           re.compile(r"^\$1\$[A-Za-z0-9./]{8,8}\$[A-Za-z0-9./]{22}$")]
PARTITION_LIMIT = 0x2800000


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot(tree):
    out = {}
    for root, dirs, files in os.walk(tree, followlinks=False):
        for name in dirs + files:
            p = os.path.join(root, name)
            rel = os.path.relpath(p, tree).replace(os.sep, "/")
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("link", stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, os.readlink(p), 0, None)
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = ("dir", stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, None, 0, None)
            elif stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode):
                out[rel] = ("dev", stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, None, 0,
                            (os.major(st.st_rdev), os.minor(st.st_rdev)))
            elif stat.S_ISREG(st.st_mode):
                out[rel] = ("file", stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, None, st.st_size,
                            sha256_file(p) if st.st_size else None)
            else:
                out[rel] = ("other", stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, None, st.st_size, None)
    return out


def unpack(squashfs, dest):
    if os.path.exists(dest):
        shutil.rmtree(dest)
    cp = subprocess.run(["unsquashfs", "-no-progress", "-dest", dest, squashfs],
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if cp.returncode != 0:
        raise SystemExit("unsquashfs failed on %s:\n%s" % (squashfs, cp.stdout[-1500:]))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--image", required=True, help="the built root-patched.squashfs")
    ap.add_argument("--rootfs", help="the original stock root.squashfs (enables the full diff)")
    ap.add_argument("--manifest", help="rootfs-manifest.json to cross-check")
    ap.add_argument("--work", default="verify-work", help="scratch directory (removed afterwards)")
    a = ap.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("run as root: metadata comparison needs real owners/modes (sudo / wsl -u root)")
    if not os.path.isfile(a.image):
        raise SystemExit("image not found: %s" % a.image)
    checks = []
    ok = True

    def check(cond, label):
        nonlocal ok
        ok &= bool(cond)
        checks.append({"ok": bool(cond), "label": label})
        print("  %s %s" % ("PASS" if cond else "FAIL", label))

    image_sha, image_size = sha256_file(a.image), os.path.getsize(a.image)
    print("image: %s  %d bytes  sha256 %s" % (a.image, image_size, image_sha))
    os.makedirs(a.work, exist_ok=True)
    check_dir = os.path.join(a.work, "check")
    unpack(a.image, check_dir)
    sc = snapshot(check_dir)

    check(not [p for p in sc if p.endswith((".orig", ".rej"))], "no .orig/.rej files")
    st = os.lstat(os.path.join(check_dir, "dev", "console"))
    check(stat.S_ISCHR(st.st_mode) and os.major(st.st_rdev) == 5 and os.minor(st.st_rdev) == 1
          and stat.S_IMODE(st.st_mode) == 0o600, "dev/console is char 5:1, mode 600")
    shadow = open(os.path.join(check_dir, "etc", "shadow"), encoding="utf-8").readline().rstrip("\n").split(":")
    check(len(shadow) == 9 and shadow[0] == "root" and any(r.match(shadow[1]) for r in HASH_RE),
          "etc/shadow root line has 9 fields with a well-formed $6$/$1$ hash (%d characters)"
          % len(shadow[1] if len(shadow) > 1 else ""))
    check(stat.S_IMODE(os.stat(os.path.join(check_dir, "etc", "shadow")).st_mode) == 0o600,
          "etc/shadow mode 600")
    check(image_size < PARTITION_LIMIT, "size %d fits the 0x%x partition" % (image_size, PARTITION_LIMIT))
    links = {p: v[4] for p, v in sc.items() if v[0] == "link"}
    # absolute targets (/tmp/…, /rom/…) only resolve on the device; relative ones are
    # resolved against the link's own directory inside the unpacked image
    broken = [p for p, t in links.items() if not t.startswith("/")
              and not os.path.lexists(os.path.normpath(os.path.join(check_dir, os.path.dirname(p), t)))]
    check(not broken, "all %d relative symlinks point somewhere inside the image (%s)"
          % (len([t for t in links.values() if not t.startswith("/")]), broken[:3] or "none broken"))
    # /root/.ssh/authorized_keys never exists in the stock image: its presence marks a build
    # with --authorized-key, which also modifies etc/dropbear/authorized_keys
    key_embedded = "root/.ssh/authorized_keys" in sc
    expected = list(EXPECTED_CHANGED_FILES) + (AUTHORIZED_KEY_FILES if key_embedded else [])

    if a.rootfs:
        orig_dir = os.path.join(a.work, "orig")
        unpack(a.rootfs, orig_dir)
        so = snapshot(orig_dir)
        changed = sorted(set(so) ^ set(sc) | {k for k in set(so) & set(sc) if so[k] != sc[k]})
        check(changed == sorted(expected),
              "exactly the expected files differ from the original: got %s" % (changed or "none"))
        emptied = [p for p, v in so.items()
                   if v[0] == "file" and v[5] > 0 and p not in expected and sc.get(p, ("?",) * 7)[5] == 0]
        check(not emptied, "no protected file turned empty (%d regular files checked)"
              % len([1 for v in so.values() if v[0] == "file"]))
    if a.manifest:
        m = json.load(open(a.manifest, encoding="utf-8"))
        check(m["image"]["sha256"] == image_sha and m["image"]["size"] == image_size,
              "manifest size/sha256 match the file on disk")
        check(sorted(m["changed_files"]) == sorted(expected), "manifest changed_files matches reality")
        v = m.get("verification", {})
        check(v.get("all_ok") is True, "builder's own verification recorded all_ok=true")
    shutil.rmtree(a.work, ignore_errors=True)
    print("=== %s (%d checks)" % ("ALL VERIFIED" if ok else "PROBLEMS FOUND", len(checks)))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
