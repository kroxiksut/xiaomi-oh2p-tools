#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_ssh_rootfs.py — build a flashable SSH-enabled rootfs for the Xiaomi Smart Speaker
Pro (OH2P) from an official firmware image.

What it does
  1. unpacks the stock root.squashfs (as root, so owners/modes/devices survive);
  2. applies the four Open-XiaoAI patches (01-ssh, 02-login, 03-ota, 04-start) strictly:
     a --dry-run first; any error or fuzz aborts the build, offsets are allowed but reported;
  3. sets the root password hash in etc/shadow — interactive, generated, or from a file;
  4. (optional) embeds an SSH public key;
  5. restores the original file mtimes and builds the SquashFS deterministically
     (-mkfs-time 0), so the same inputs always give the same SHA-256;
  6. verifies the result independently: unpacks the image again and compares it with both
     the patched tree and the original tree;
  7. writes rootfs-manifest.json (sizes, hashes, patch hashes — never the password).

The password never comes from argv and never goes to logs, the manifest or the work tree.
Hash formats: sha512crypt ($6$, default — the device runs glibc 2.25, and its dropbear and
pam_unix both verify through libcrypt, which supports $6$ since glibc 2.7) and md5crypt
($1$, the format of the stock firmware itself — the conservative fallback, --hash md5).

Run on Linux or WSL2 as root:
  sudo python3 scripts/build_ssh_rootfs.py --rootfs root.squashfs --interactive
  sudo python3 scripts/build_ssh_rootfs.py --rootfs root.squashfs \
       --generate-initial-password --save-password-to ~/.oh2p-ssh/password.txt
"""

import argparse
import datetime
import getpass
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys

EXPECTED_CHANGED_FILES = [
    "bin/flash.sh",
    "bin/ota",
    "etc/init.d/dropbear",
    "etc/init.d/wireless",
    "etc/inittab",
    "etc/pam.d/common-auth",
    "etc/rc.local",
    "etc/shadow",
]
AUTHORIZED_KEY_FILES = ["etc/dropbear/authorized_keys", "root/.ssh/authorized_keys"]
PASSWORD_PLACEHOLDER = "{SSH_PASSWORD}"
PARTITION_LIMIT = 0x2800000  # size of system0/system1 on the OH2P
ROOTFS_SHA_KNOWN = {
    # official 1.62.41 (mico_all_3c21565bd_1.62.41.bin)
    "5424d481729a1daba76da702e5ab42029154a176ebebe71a9a97c4647b15df3d": "1.62.41 (release)",
}
HASH_FORMATS = {
    "sha512": re.compile(r"^\$6\$[A-Za-z0-9./]{8,16}\$[A-Za-z0-9./]{86}$"),
    "md5": re.compile(r"^\$1\$[A-Za-z0-9./]{8,8}\$[A-Za-z0-9./]{22}$"),
}
PATCH_NAMES = ("01-ssh", "02-login", "03-ota", "04-start")
MKSQUASHFS_FLAGS = ["-comp", "xz", "-b", "131072", "-noappend", "-all-root",
                    "-always-use-fragments", "-no-xattrs", "-no-exports", "-mkfs-time", "0"]


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def log(msg):
    print(msg, flush=True)


# ---------- password ----------

def read_password_interactive(min_len):
    while True:
        p1 = getpass.getpass("New SSH password (root): ")
        if len(p1) < min_len:
            log("  too short: need at least %d characters" % min_len)
            continue
        p2 = getpass.getpass("Confirm password: ")
        if p1 != p2:
            log("  passwords do not match, try again")
            continue
        return p1


def generate_password():
    return secrets.token_urlsafe(15)  # ~120 bits of entropy


def read_password_file(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.readline().rstrip("\r\n")


def make_hash(password, algo):
    """sha512crypt / md5crypt via the crypt module, falling back to `openssl passwd`."""
    fmt = HASH_FORMATS[algo]
    try:
        import crypt
        method = {"sha512": crypt.METHOD_SHA512, "md5": crypt.METHOD_MD5}[algo]
        h = crypt.crypt(password, crypt.mksalt(method))
        if fmt.match(h):
            return h
    except Exception:
        pass
    flag = {"sha512": "-6", "md5": "-1"}[algo]
    cp = subprocess.run(["openssl", "passwd", flag, "-stdin"], input=password + "\n",
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    h = cp.stdout.strip()
    if cp.returncode != 0 or not fmt.match(h):
        raise SystemExit("could not create a %s hash (crypt module and openssl both failed)" % algo)
    return h


def save_password(path, password):
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(password + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    if path.startswith(("/mnt/", "/media/")):
        log("  note: %s is on a Windows drive — Linux mode bits do not apply there; keep the file "
            "inside your user profile so only your Windows account can read it" % path)


# ---------- tree snapshot / compare ----------

def snapshot(tree):
    """path -> (type, mode, uid, gid, mtime_ns, link_target, size, sha256|dev|None)."""
    out = {}
    for root, dirs, files in os.walk(tree, followlinks=False):
        for name in dirs + files:
            p = os.path.join(root, name)
            rel = os.path.relpath(p, tree).replace(os.sep, "/")
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("link", stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_mtime_ns,
                            os.readlink(p), len(os.readlink(p)), None)
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = ("dir", stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_mtime_ns,
                            None, 0, None)
            elif stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode):
                out[rel] = ("dev", stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_mtime_ns,
                            None, 0, (os.major(st.st_rdev), os.minor(st.st_rdev)))
            elif stat.S_ISREG(st.st_mode):
                out[rel] = ("file", stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_mtime_ns,
                            None, st.st_size, sha256_file(p) if st.st_size else None)
            else:
                out[rel] = ("other", stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_mtime_ns,
                            None, st.st_size, None)
    return out


def compare_trees(a, b, ignore_mtime=False):
    """Paths whose snapshot differs between two trees ('/'-separated, no leading slash).
    With ignore_mtime=True only content/metadata that the build is responsible for is
    compared — mtimes are restored from the original tree later in the pipeline."""
    sa, sb = snapshot(a), snapshot(b)

    def strip(v):
        return v[:4] + v[5:] if ignore_mtime else v

    diff = set(sa) ^ set(sb)
    diff |= {k for k in set(sa) & set(sb) if strip(sa[k]) != strip(sb[k])}
    return sorted(diff)


def restore_mtimes(src_tree, dst_tree):
    """Copy atime/mtime from src to dst, symlinks included — byte-reproducibility."""
    for root, dirs, files in os.walk(src_tree, followlinks=False):
        for name in dirs + files:
            sp = os.path.join(root, name)
            dp = os.path.join(dst_tree, name if os.path.samefile(root, src_tree)
                              else os.path.join(dst_tree, os.path.relpath(sp, src_tree)))
            st = os.lstat(sp)
            try:
                os.utime(dp, ns=(st.st_atime_ns, st.st_mtime_ns), follow_symlinks=False)
            except (OSError, NotImplementedError):
                pass


def copy_tree_special(src, dst):
    """cp -a equivalent that never opens special files: devices are re-created with
    mknod, fifos with mkfifo (shutil.copytree would try to READ /dev/console and hang)."""
    os.mkdir(dst, mode=0o755)
    shutil.copystat(src, dst, follow_symlinks=False)
    for root, dirs, files in os.walk(src, followlinks=False):
        rel = os.path.relpath(root, src)
        droot = os.path.join(dst, rel) if rel != "." else dst
        for d in dirs:
            s, dp = os.path.join(root, d), os.path.join(droot, d)
            st = os.lstat(s)
            if stat.S_ISLNK(st.st_mode):
                os.symlink(os.readlink(s), dp)
            else:
                os.mkdir(dp, mode=stat.S_IMODE(st.st_mode))
            shutil.copystat(s, dp, follow_symlinks=False)
        for f in files:
            s, dp = os.path.join(root, f), os.path.join(droot, f)
            st = os.lstat(s)
            if stat.S_ISLNK(st.st_mode):
                os.symlink(os.readlink(s), dp)
                shutil.copystat(s, dp, follow_symlinks=False)
            elif stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode):
                os.mknod(dp, stat.S_IMODE(st.st_mode) | (stat.S_IFCHR if stat.S_ISCHR(st.st_mode) else stat.S_IFBLK),
                         st.st_rdev)
                shutil.copystat(s, dp, follow_symlinks=False)
            elif stat.S_ISFIFO(st.st_mode):
                os.mkfifo(dp, stat.S_IMODE(st.st_mode))
                shutil.copystat(s, dp, follow_symlinks=False)
            else:
                shutil.copy2(s, dp, follow_symlinks=False)


# ---------- build steps ----------

def check_tools():
    missing = [t for t in ("unsquashfs", "mksquashfs", "patch") if not shutil.which(t)]
    if missing:
        raise SystemExit("missing tools: %s (Debian/Ubuntu: apt-get install squashfs-tools patch)"
                         % ", ".join(missing))


def check_rootfs(path):
    if not os.path.isfile(path):
        raise SystemExit("rootfs not found: %s" % path)
    h = sha256_file(path)
    log("source rootfs: %s  sha256 %s" % (path, h))
    known = ROOTFS_SHA_KNOWN.get(h)
    if known:
        log("  recognized as official firmware %s" % known)
    else:
        log("  WARNING: this rootfs is not in the known-official list; building anyway")
    return h


def unpack(squashfs, dest):
    if os.path.exists(dest):
        shutil.rmtree(dest)
    cp = subprocess.run(["unsquashfs", "-no-progress", "-dest", dest, squashfs],
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if cp.returncode != 0:
        raise SystemExit("unsquashfs failed:\n" + cp.stdout[-2000:])


def apply_patches(tree, patches_dir, hash_value):
    applied, offsets = [], []
    for name in PATCH_NAMES:
        p = os.path.join(patches_dir, name + ".patch")
        if not os.path.isfile(p):
            raise SystemExit("patch not found: %s" % p)
        text = open(p, encoding="utf-8", errors="replace").read()
        if PASSWORD_PLACEHOLDER in text:
            text = text.replace(PASSWORD_PLACEHOLDER, hash_value)
        for m in re.finditer(r"^\+root:([^:]*):", text, re.M):
            if not (HASH_FORMATS["sha512"].match(m.group(1)) or HASH_FORMATS["md5"].match(m.group(1))):
                raise SystemExit("substitution produced a malformed hash in %s" % name)
        for step, dry in (("dry-run", True), ("apply", False)):
            cmd = ["patch", "-p1", "-d", tree, "--batch", "--no-backup-if-mismatch", "-r", "/dev/null"]
            if dry:
                cmd.insert(1, "--dry-run")
            cp = subprocess.run(cmd, input=text, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if cp.returncode != 0:
                raise SystemExit("%s (%s) failed:\n%s" % (name, step, cp.stdout[-2000:]))
            if dry:
                if "fuzz" in cp.stdout.lower():
                    raise SystemExit("%s applies with fuzz — refusing to build" % name)
                offsets += ["%s: %s" % (name, m.group(0))
                            for m in re.finditer(r"offset -?\d+ lines?", cp.stdout)]
        applied.append(name)
    leftovers = []
    for root, dirs, files in os.walk(tree):
        for f in files:
            if f.endswith((".orig", ".rej")):
                leftovers.append(os.path.relpath(os.path.join(root, f), tree))
    if leftovers:
        raise SystemExit("patch leftovers: %s" % leftovers)
    return applied, offsets


def check_shadow(tree, algo):
    p = os.path.join(tree, "etc", "shadow")
    if not os.path.isfile(p):
        raise SystemExit("etc/shadow missing")
    line = open(p, encoding="utf-8").readline().rstrip("\n")
    fields = line.split(":")
    if len(fields) != 9 or fields[0] != "root":
        raise SystemExit("etc/shadow root line has %d fields (expected 9)" % len(fields))
    if not HASH_FORMATS[algo].match(fields[1]):
        raise SystemExit("etc/shadow root hash is not a %s hash (got %d characters)"
                         % (algo, len(fields[1])))
    mode = stat.S_IMODE(os.stat(p).st_mode)
    if mode != 0o600:
        raise SystemExit("etc/shadow mode is %o, expected 600" % mode)
    return len(fields[1])


def add_authorized_key(tree, key_path):
    line = open(key_path, encoding="utf-8").read().strip()
    if "\n" in line or not re.match(r"^(ssh-(rsa|ed25519)|ecdsa-sha2-\S+) [A-Za-z0-9+/=]+(?: .*)?$", line):
        raise SystemExit("not a plausible single-line SSH public key: %s" % key_path)
    ak = os.path.join(tree, "etc", "dropbear", "authorized_keys")
    existing = open(ak, encoding="utf-8").read() if os.path.isfile(ak) else ""
    if line not in existing:
        with open(ak, "a", encoding="utf-8") as f:
            f.write(("\n" if existing and not existing.endswith("\n") else "") + line + "\n")
    os.chmod(ak, 0o600)
    ssh_dir = os.path.join(tree, "root", ".ssh")
    os.makedirs(ssh_dir, exist_ok=True)
    os.chmod(ssh_dir, 0o700)
    home_ak = os.path.join(ssh_dir, "authorized_keys")
    with open(home_ak, "w", encoding="utf-8") as f:
        f.write(line + "\n")
    os.chmod(home_ak, 0o600)
    return hashlib.sha256(line.encode()).hexdigest()[:16]


def build_image(tree, out_file):
    if os.path.exists(out_file):
        os.remove(out_file)
    cp = subprocess.run(["mksquashfs", tree, out_file] + MKSQUASHFS_FLAGS,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if cp.returncode != 0 or not os.path.isfile(out_file):
        raise SystemExit("mksquashfs failed:\n" + cp.stdout[-2000:])


# ---------- verification ----------

def verify_image(image, orig, tree, expected_files, algo):
    results = []

    def check(cond, label):
        results.append({"ok": bool(cond), "label": label})
        log("  %s %s" % ("PASS" if cond else "FAIL", label))
        return bool(cond)

    check_dir = os.path.join(os.path.dirname(os.path.abspath(tree)), "verify")
    unpack(image, check_dir)
    ok = True
    ok &= check(compare_trees(tree, check_dir) == [],
                "image unpacks identical to the built tree (content and metadata)")
    changed = compare_trees(orig, check_dir)
    ok &= check(changed == sorted(expected_files),
                "exactly the expected files differ from the original (%d)" % len(expected_files))
    st = os.lstat(os.path.join(check_dir, "dev", "console"))
    ok &= check(stat.S_ISCHR(st.st_mode) and os.major(st.st_rdev) == 5 and os.minor(st.st_rdev) == 1
                and stat.S_IMODE(st.st_mode) == 0o600,
                "dev/console is a character device 5:1 with mode 600")
    ok &= check(check_shadow(check_dir, algo) > 0,
                "etc/shadow carries a valid %s root hash with mode 600" % algo)
    ok &= check(os.path.getsize(image) < PARTITION_LIMIT,
                "image %d bytes fits the 0x%x partition" % (os.path.getsize(image), PARTITION_LIMIT))
    so, sc = snapshot(orig), snapshot(check_dir)
    files_orig = [p for p, v in so.items() if v[0] == "file"]
    emptied = [p for p, v in so.items()
               if v[0] == "file" and v[6] > 0 and p not in expected_files and sc.get(p, ("?",) * 8)[6] == 0]
    ok &= check(not emptied, "no protected file turned empty (%d regular files checked)" % len(files_orig))
    ok &= check(not [p for p in sc if p.endswith((".orig", ".rej"))], "no .orig/.rej files in the image")
    shutil.rmtree(check_dir, ignore_errors=True)
    return ok, results, changed


# ---------- main ----------

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    pwd = ap.add_mutually_exclusive_group(required=True)
    pwd.add_argument("--interactive", action="store_true", help="ask for the password twice, hidden input")
    pwd.add_argument("--generate-initial-password", action="store_true",
                     help="generate a strong unique password (print and/or save to a file)")
    pwd.add_argument("--password-file", metavar="FILE", help="read the password from FILE (first line)")
    ap.add_argument("--rootfs", required=True, help="path to the stock root.squashfs")
    ap.add_argument("--patches-dir",
                    help="directory with the 01-ssh…04-start patches (default: ../patches next to this script)")
    ap.add_argument("--out", default="out", help="output directory (default ./out)")
    ap.add_argument("--work", help="work directory (default <out>/work)")
    ap.add_argument("--hash", choices=sorted(HASH_FORMATS), default="sha512",
                    help="password hash format (default sha512; md5 = stock-compatible fallback)")
    ap.add_argument("--min-password-length", type=int, default=10)
    ap.add_argument("--save-password-to", metavar="FILE", help="save the password to FILE (mode 600)")
    ap.add_argument("--no-echo-password", action="store_true",
                    help="never print the password (for automated runs; use with --save-password-to)")
    ap.add_argument("--authorized-key", metavar="FILE",
                    help="embed this SSH public key into the image (adds %s to the changed set)"
                         % ", ".join(AUTHORIZED_KEY_FILES))
    ap.add_argument("--skip-mtime-restore", action="store_true",
                    help="skip copying mtimes from the original tree (breaks reproducibility)")
    a = ap.parse_args()

    if os.name == "nt":
        raise SystemExit("run this inside Linux or WSL2 (unsquashfs/mksquashfs and root ownership are required)")
    if os.geteuid() != 0:
        raise SystemExit("must run as root (owners, modes and /dev/console require it): sudo python3 … or wsl -u root")
    check_tools()
    patches_dir = os.path.abspath(a.patches_dir or
                                  os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "patches"))
    if not os.path.isdir(patches_dir):
        raise SystemExit("patches directory not found: %s" % patches_dir)

    rootfs_sha = check_rootfs(a.rootfs)
    out = os.path.abspath(a.out)
    work = os.path.abspath(a.work) if a.work else os.path.join(out, "work")
    os.makedirs(out, exist_ok=True)
    os.makedirs(work, exist_ok=True)

    # --- the password exists in this scope only; below the marker it is gone for good ---
    if a.interactive:
        password = read_password_interactive(a.min_password_length)
    elif a.generate_initial_password:
        password = generate_password()
    else:
        password = read_password_file(a.password_file)
        if len(password) < a.min_password_length:
            raise SystemExit("password from %s is shorter than %d characters"
                             % (a.password_file, a.min_password_length))
    if a.save_password_to:
        save_password(a.save_password_to, password)
        log("password saved to %s" % a.save_password_to)
    if a.generate_initial_password:
        if a.no_echo_password:
            log("initial password generated (not printed; it is in %s)"
                % (a.save_password_to or "nowhere — rerun with --save-password-to"))
        else:
            log("initial password (shown once): %s" % password)
    hash_value = make_hash(password, a.hash)
    if not HASH_FORMATS[a.hash].match(hash_value):
        raise SystemExit("generated hash does not match the %s format" % a.hash)
    del password
    # --- end of the password scope ---
    log("password hash: format %s, %d characters" % (a.hash, len(hash_value)))

    log("--- unpacking the original rootfs")
    orig = os.path.join(work, "orig")
    unpack(a.rootfs, orig)
    tree = os.path.join(work, "tree")
    if os.path.exists(tree):
        shutil.rmtree(tree)
    log("--- copying the tree")
    copy_tree_special(orig, tree)

    log("--- applying the patches")
    applied, offsets = apply_patches(tree, patches_dir, hash_value)
    if offsets:
        log("  patch offsets (allowed): %s" % "; ".join(offsets))
    del hash_value

    hash_len = check_shadow(tree, a.hash)
    log("  etc/shadow: root hash present, %d characters, mode 600" % hash_len)

    key_fp = None
    expected_files = list(EXPECTED_CHANGED_FILES)
    if a.authorized_key:
        key_fp = add_authorized_key(tree, a.authorized_key)
        expected_files += AUTHORIZED_KEY_FILES
        log("  authorized key embedded (key sha256 prefix %s)" % key_fp)

    changed_now = compare_trees(orig, tree, ignore_mtime=True)
    if changed_now != sorted(expected_files):
        raise SystemExit("unexpected tree changes: %s\nexpected: %s" % (changed_now, sorted(expected_files)))

    if not a.skip_mtime_restore:
        log("--- restoring mtimes from the original tree")
        restore_mtimes(orig, tree)

    image = os.path.join(out, "root-patched.squashfs")
    log("--- building the image")
    build_image(tree, image)
    image_sha, image_size = sha256_file(image), os.path.getsize(image)
    log("  image: %s  %d bytes  sha256 %s" % (image, image_size, image_sha))

    log("--- independent verification")
    ok, results, _ = verify_image(image, orig, tree, sorted(expected_files), a.hash)
    if not ok:
        raise SystemExit("verification FAILED — the image was built but must not be flashed")

    manifest = {
        "schema": "oh2p-ssh-rootfs/1",
        "created_utc": utcnow(),
        "builder": {"script": "build_ssh_rootfs.py", "host_machine": os.uname().machine, "uid": os.geteuid()},
        "source": {"path": os.path.abspath(a.rootfs), "sha256": rootfs_sha,
                   "known_as": ROOTFS_SHA_KNOWN.get(rootfs_sha)},
        "patches": {"dir": patches_dir,
                    "files": {n + ".patch": sha256_file(os.path.join(patches_dir, n + ".patch"))
                              for n in PATCH_NAMES}},
        "password": {"mode": "interactive" if a.interactive else
                     ("generated" if a.generate_initial_password else "file"),
                     "hash_format": a.hash, "hash_length": hash_len,
                     "saved_to": os.path.abspath(a.save_password_to) if a.save_password_to else None},
        "authorized_key": {"embedded": bool(key_fp), "key_sha256_16": key_fp},
        "image": {"path": image, "size": image_size, "sha256": image_sha,
                  "fits_partition": image_size < PARTITION_LIMIT, "partition_limit": PARTITION_LIMIT,
                  "mksquashfs_flags": MKSQUASHFS_FLAGS,
                  "mtime_restored_from_original": not a.skip_mtime_restore},
        "changed_files": sorted(expected_files),
        "verification": {"all_ok": ok, "checks": results},
    }
    mpath = os.path.join(out, "rootfs-manifest.json")
    with open(mpath, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    log("=== done: %s (%d bytes, sha256 %s)" % (image, image_size, image_sha))
    log("    manifest: %s" % mpath)
    return 0


if __name__ == "__main__":
    sys.exit(main())
