#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
verify_backup.py — offline verification of a backup made by oh2p_nand_backup.py.

Nothing here talks to the device. The script re-reads every dump from disk and checks it
against the manifest, compares the passes, validates the on-disk formats (Android boot
image, squashfs, UBI, U-Boot environment) and optionally compares partitions with official
firmware images. A file is never trusted because it exists.

  python verify_backup.py <backup-dir> [--reference <dir with official images>] [--json out.json]

Exit code 0: every dump recorded as "ok" in the manifest is present with the recorded size
and SHA-256. 1: at least one check failed. 2: no manifest.
The report contains hashes, offsets and structural fields only — no device identifiers and
no key material from the dumps.
"""

import argparse
import hashlib
import json
import os
import re
import struct
import sys
import zlib

UBI_EC_MAGIC, UBI_VID_MAGIC = b"UBI#", b"UBI!"
UBI_LAYOUT_VOL_ID = 0x7FFFEFFF
ENV_SIZES = (0x4000, 0x8000, 0x10000, 0x20000, 0x40000)
# environment variables whose *values* are printed; everything else is listed by name only
ENV_VALUE_OK = ("boot_part", "bootdelay", "bootcmd", "upgrade_step", "reboot_mode", "bootcount", "upgrade_num",
                "store", "bootargs")
# keywords that mark personal/identifying data in a dump; counted, never printed
SENSITIVE = ("wpa-psk", "psk=", "password", "passwd", "token", "secret", "deviceId=", "deviceId\":", "mac=", "sn=",
             "oob", "wifi_pass", "ssid", "bssid", "miio", "session", "auth")
REF_NAMES = {
    "bootloader": ("u-boot.bin.encrypt.usb.bl2", "u-boot.bin.encrypt.bl2", "u-boot.bin"),
    "tpl": ("u-boot.bin.encrypt.usb.tpl", "u-boot.bin.encrypt.tpl"),
    "boot0": ("boot.img.encrypt", "boot.img"),
    "boot1": ("boot.img.encrypt", "boot.img"),
    "system0": ("root.squashfs",),
    "system1": ("root.squashfs",),
    "_aml_dtb": ("dtb.img.encrypt",),
}


def crc32_be(b):
    """CRC32 as used by UBI and U-Boot (no final inversion), big-endian."""
    return zlib.crc32(b) ^ 0xFFFFFFFF


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def load(path):
    with open(path, "rb") as f:
        return f.read()


def first_non_ff(data):
    i = len(data)
    while i > 0 and data[i - 1] == 0xFF:
        i -= 1
    return i


def common_prefix(a, b):
    n, m = 0, min(len(a), len(b))
    while n < m and a[n] == b[n]:
        n += 1
    return n


# ---------- on-disk formats ----------

def check_fdt(d):
    """Flattened Device Tree header (partition `_aml_dtb`)."""
    if d[:4] != b"\xd0\x0d\xfe\xed":
        return {"format": "device tree", "valid": False, "reason": "FDT magic not at offset 0"}
    magic, total, off_struct, off_strings, _rsv, version, _last = struct.unpack(">7I", d[:28])
    names = []
    for m in re.finditer(rb"[\x20-\x7e]{3,24}\x00", d[off_strings:off_strings + 0x2000]):
        names.append(m.group(0)[:-1].decode("ascii"))
    return {"format": "device tree (FDT)", "valid": total <= len(d), "total_size": total, "version": version,
            "tail_after_image": "0xFF" if len(d) > total and d.count(0xFF, total) == len(d) - total else "has data",
            "partition_names_in_tree": sorted({n for n in names if n in (
                "bootloader", "tpl", "boot0", "boot1", "system0", "system1", "data", "_aml_dtb")})}


def check_boot_image(d):
    """Android boot image header (fields that matter for writing it back)."""
    if d[:8] != b"ANDROID!":
        return {"format": "android boot image", "valid": False, "reason": "magic ANDROID! not at offset 0"}
    ks, ka, rs, ra, ss, sa, ta, ps, hv, osv = struct.unpack("<10I", d[8:48])
    r = {"format": "android boot image", "valid": True, "header_version": hv, "page_size": ps,
         "kernel_size": ks, "ramdisk_size": rs, "second_size": ss,
         "os_version": "%d.%d.%d" % ((osv >> 25) & 0x7F, (osv >> 18) & 0x7F, (osv >> 11) & 0x7F)}
    if hv >= 1:
        rdtbo, rdtbo_off, hsz = struct.unpack("<QQQ", d[1632:1656])
        r["recovery_dtbo_size"], r["header_size"] = rdtbo, hsz
    if hv >= 1 and len(d) >= 1664:
        r["dtb_size"], = struct.unpack("<I", d[1648:1652])
    end = ps
    for sz in (ks, rs, ss):
        if sz:
            end += (sz + ps - 1) // ps * ps
    if hv >= 1:
        r["dtb_size"] = r.get("dtb_size", 0)
        if r["dtb_size"]:
            end += (r["dtb_size"] + ps - 1) // ps * ps
    r["image_end"] = end
    r["fits_in_dump"] = end <= len(d)
    r["tail_after_image"] = "0xFF" if len(d) > end and d.count(0xFF, end) == len(d) - end else "has data"
    return r


def check_squashfs(d):
    if d[:4] != b"hsqs":
        return {"format": "squashfs", "valid": False, "reason": "magic hsqs not at offset 0"}
    comp = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}
    (inodes, mkfs, bsize, frags, cid, blog, flags, noids, maj, mn) = struct.unpack("<IIIIHHHHHH", d[4:32])
    bytes_used, = struct.unpack("<Q", d[40:48])
    return {"format": "squashfs", "valid": True, "compression": comp.get(cid, cid), "block_size": bsize,
            "inodes": inodes, "fragments": frags, "version": "%d.%d" % (maj, mn), "bytes_used": bytes_used,
            "mkfs_time_epoch": mkfs, "complete_in_dump": bytes_used <= len(d),
            "tail_after_fs": "0xFF" if len(d) > bytes_used and d.count(0xFF, bytes_used) == len(d) - bytes_used
            else ("has data" if len(d) > bytes_used else "not in dump")}


def check_ubi(d, peb=0x20000):
    """Walk the UBI erase-block headers. Returns a structural summary (no volume content)."""
    r = {"format": "UBI", "peb_size": peb, "pebs_in_dump": len(d) // peb, "ec_headers_ok": 0, "ec_headers_bad": 0,
         "ec_range": None, "image_seq": None, "vid_hdr_offset": None, "data_offset": None, "volumes": {},
         "mapped_lebs": 0}
    ecs, volumes = [], {}
    for i in range(len(d) // peb):
        b = d[i * peb:(i + 1) * peb]
        ec = b[:64]
        if ec[:4] != UBI_EC_MAGIC:
            r["blank_pebs" if b.count(0xFF) == len(b) else "pebs_without_ec"] = r.get(
                "blank_pebs" if b.count(0xFF) == len(b) else "pebs_without_ec", 0) + 1
            continue
        ecv, vo, do, seq = struct.unpack(">QIII", ec[8:28])
        if crc32_be(ec[:60]) != struct.unpack(">I", ec[60:64])[0]:
            r["ec_headers_bad"] += 1
            continue
        r["ec_headers_ok"] += 1
        ecs.append(ecv)
        r["image_seq"], r["vid_hdr_offset"], r["data_offset"] = seq, vo, do
        vid = b[vo:vo + 64]
        if vid[:4] != UBI_VID_MAGIC or crc32_be(vid[:60]) != struct.unpack(">I", vid[60:64])[0]:
            continue
        vol_type = vid[5]
        vol_id, lnum = struct.unpack(">II", vid[8:16])
        v = volumes.setdefault(vol_id, {"type": "dynamic" if vol_type == 1 else "static", "lebs": []})
        v["lebs"].append((lnum, i))
    if ecs:
        r["ec_range"] = [min(ecs), max(ecs)]
    for vol_id, v in volumes.items():
        v["lebs"].sort()
        v["mapped_lebs"] = len(v["lebs"])
        v["highest_leb"] = max(l for l, _ in v["lebs"]) + 1 if v["lebs"] else 0
        v["pebs"] = [p for _, p in v["lebs"]]
        v["lebs"] = [l for l, _ in v["lebs"]]
        r["mapped_lebs"] += v["mapped_lebs"]
        if vol_id == UBI_LAYOUT_VOL_ID:
            names = parse_vtbl(d, v["pebs"][0], r["data_offset"])
            if names:
                r["volume_table"] = names
    for vol_id, name in (r.get("volume_table") or {}).items():
        if vol_id in volumes:
            volumes[vol_id]["name"] = name
    r["volumes"] = {("%d" % k): v for k, v in sorted(volumes.items())}
    return r


def parse_vtbl(d, peb, data_off):
    """Volume table records of the layout volume (names and geometry only)."""
    out = {}
    body = d[peb * 0x20000 + data_off:(peb + 1) * 0x20000]
    for i in range(128):
        rec = body[i * 172:(i + 1) * 172]
        if len(rec) < 172 or rec[:4] == b"\xff\xff\xff\xff" or rec.count(0) == len(rec):
            continue
        reserved, align, pad, vt = struct.unpack("<IIIB", rec[:13])
        name = rec[16:144].split(b"\x00")[0]
        if crc32_be(rec[:124]) != struct.unpack(">I", rec[168:172])[0]:
            continue
        try:
            out[i] = {"name": name.decode("ascii"), "type": "dynamic" if vt == 1 else "static",
                      "reserved_lebs": reserved, "alignment": align}
        except UnicodeDecodeError:
            out[i] = {"name": "<non-ascii>", "type": "static" if vt == 2 else "dynamic", "reserved_lebs": reserved}
    return out


def check_uboot_env(d):
    """Find a CRC-protected U-Boot environment: CRC32 (big-endian) + NUL-separated 'var=value' text."""
    hits = []
    for m in re.finditer(rb"(bootcmd|bootdelay|boot_part)=", d):
        start = m.start()
        for size in ENV_SIZES:
            base = (start // size) * size  # environments live at the start of an erase block
            if base + size > len(d):
                continue
            body = d[base + 4:base + size]
            if crc32_be(body) == struct.unpack(">I", d[base:base + 4])[0]:
                text = body.split(b"\x00\x00")[0]
                pairs = [p.split(b"=", 1) for p in text.split(b"\x00") if b"=" in p]
                names = [p[0].decode("ascii", "replace") for p in pairs]
                shown = {p[0].decode(): p[1].decode("ascii", "replace") for p in pairs
                         if p[0].decode("ascii", "replace") in ENV_VALUE_OK}
                hits.append({"offset": base, "size": size, "variables": len(pairs), "crc_ok": True,
                             "variable_names": sorted(names), "selected_values": shown})
                break
        if len(hits) >= 4:
            break
    return hits


def sensitive_counts(d):
    low = d.lower()
    return {k: low.count(k.encode()) for k in SENSITIVE if low.count(k.encode())}


def reference_check(name, d, refdir):
    """Compare a partition with official firmware images when they are available."""
    res = []
    for rn in REF_NAMES.get(name, ()):
        p = os.path.join(refdir, rn)
        if not os.path.exists(p):
            continue
        img = load(p)
        n = common_prefix(img, d)
        res.append({"image": rn, "image_size": len(img), "image_sha256": sha256(img), "matches_partition_bytes": n,
                    "complete_match": n == len(img), "first_difference": "none" if n == len(img) else "0x%x" % n})
    return res


# ---------- main ----------

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("backup_dir")
    ap.add_argument("--reference", help="directory with official firmware images to compare with")
    ap.add_argument("--json", help="write the full report to this file (default: verification.json in the backup)")
    a = ap.parse_args()
    mpath = os.path.join(a.backup_dir, "manifest.json")
    if not os.path.exists(mpath):
        print("no manifest.json in %s" % a.backup_dir, file=sys.stderr)
        sys.exit(2)
    m = load(mpath).decode("utf-8")
    m = json.loads(m)
    table = {t["name"]: t for t in m.get("partition_table_nominal", [])}
    nominal = {n: t["nominal_size"] for n, t in table.items()}
    phases = ("pass1", "pass2", "pass3")
    report = {"schema": "oh2p-nand-backup-verification/1", "backup_dir": os.path.abspath(a.backup_dir),
              "manifest_created_utc": m.get("created_utc"), "checks": [], "dumps": {}, "format": {},
              "partitions": {}, "failed": False}
    ok_all = True

    def check(cond, label):
        report["checks"].append({"ok": bool(cond), "label": label})
        print("  %s %s" % ("PASS" if cond else "FAIL", label))
        return bool(cond)

    print("=== dumps recorded in the manifest")
    data = {}
    for ph in phases:
        for name, info in sorted(m.get("dumps", {}).get(ph, {}).items()):
            if info.get("status") != "ok":
                report["dumps"]["%s/%s" % (ph, name)] = {"status": info.get("status")}
                continue
            path = os.path.join(a.backup_dir, ph, "%s.bin" % name)
            rec = {"status": "ok", "recorded_size": info["size"], "recorded_sha256": info["sha256"]}
            if not os.path.exists(path):
                rec["error"] = "file missing"
                ok_all &= check(False, "%s/%s: file exists" % (ph, name))
                report["dumps"]["%s/%s" % (ph, name)] = rec
                continue
            d = load(path)
            data[(ph, name)] = d
            rec.update(actual_size=len(d), actual_sha256=sha256(d))
            good = check(len(d) == info["size"], "%s/%s: size %d == manifest" % (ph, name, info["size"])) & \
                check(rec["actual_sha256"] == info["sha256"], "%s/%s: SHA-256 == manifest" % (ph, name))
            ok_all &= good
            report["dumps"]["%s/%s" % (ph, name)] = rec

    print("=== passes compared")
    cmp = {}
    for name in nominal:
        d1, d2, d3 = data.get(("pass1", name)), data.get(("pass2", name)), data.get(("pass3", name))
        if d1 is not None and d2 is not None:
            same = len(d1) == len(d2) and d1 == d2
            c = {"size": len(d1), "pass1_pass2_identical": same}
            if not same and d3 is not None:
                c["pass3_matches_pass1"] = d1 == d3
                c["pass3_matches_pass2"] = d2 == d3
            cmp[name] = c
            if len(d1) == len(d2):
                ok_all &= check(same, "%s: pass 1 and pass 2 identical" % name)
        elif d1 is not None:
            cmp[name] = {"size": len(d1), "pass2": "not read"}
    report["passes_compared"] = cmp

    print("=== backup completeness")
    expected_names = {"bootloader", "tpl", "boot0", "boot1", "system0", "system1", "_aml_dtb", "data"}
    ok_all &= check(set(nominal) == expected_names, "all eight OH2P partitions in manifest")
    for name in sorted(expected_names):
        expected_size = nominal.get(name)
        for phase in ("pass1", "pass2"):
            record = m.get("dumps", {}).get(phase, {}).get(name, {})
            raw = data.get((phase, name))
            complete = (
                expected_size is not None and record.get("status") == "ok"
                and raw is not None and len(raw) == expected_size
            )
            ok_all &= check(complete, "%s/%s: full partition coverage" % (phase, name))
        p1, p2 = data.get(("pass1", name)), data.get(("pass2", name))
        if p1 is not None and p2 is not None:
            ok_all &= check(p1 == p2, "%s: both passes identical" % name)

    print("=== content of the verified pass-1 dumps")
    for name, size in nominal.items():
        d = data.get(("pass1", name))
        if d is None:
            continue
        info = {"nominal_size": size, "verified_bytes": len(d),
                "coverage": "full" if len(d) >= size else "prefix 0x%x of 0x%x" % (len(d), size),
                "data_ends_at": "0x%x" % first_non_ff(d), "ff_share": round(d.count(0xFF) / len(d), 4),
                "sensitive_markers": sensitive_counts(d)}
        for fn in (check_boot_image, check_squashfs, check_fdt):
            r = fn(d)
            if r["valid"]:
                info["format"] = r
                break
        if d[:4] == UBI_EC_MAGIC:
            info["format"] = check_ubi(d)
        env = check_uboot_env(d)
        if env:
            info["uboot_env"] = env
        if a.reference:
            info["reference_images"] = reference_check(name, d, a.reference)
        report["partitions"][name] = info
        print("  %-10s %8d B  data ends 0x%-8x  %s" % (
            name, len(d), first_non_ff(d),
            (info.get("format") or {}).get("format", "raw") + ("" if (info.get("format") or {}).get("valid", True) else " INVALID")))
        if "uboot_env" in info:
            for e in info["uboot_env"]:
                print("      U-Boot environment at 0x%x (%d B, CRC ok, %d variables): %s" % (
                    e["offset"], e["size"], e["variables"], e["selected_values"] or "no whitelisted variables"))
        if info["sensitive_markers"]:
            print("      sensitive-data markers (counts only): %s" % info["sensitive_markers"])

    print("=== partial (unverified) files")
    fdir = os.path.join(a.backup_dir, "failed")
    partials = []
    if os.path.isdir(fdir):
        for fn in sorted(os.listdir(fdir)):
            mm = re.match(r"(pass\d|probe|seed)\.([A-Za-z0-9_]+)\.(.+)@(\d+)\.bin$", fn)
            if not mm:
                continue
            ph, name, size = mm.group(1), mm.group(2), int(mm.group(4))
            d = load(os.path.join(fdir, fn))
            rec = {"file": fn, "partition": name, "phase": ph, "size": len(d)}
            verified = data.get(("pass1", name))
            if verified is not None:
                n = common_prefix(verified, d)
                rec["agrees_with_verified_dump_up_to"] = "0x%x" % n
                rec["beyond_verified"] = max(0, len(d) - len(verified))
            partials.append(rec)
    report["partials"] = partials
    for r in partials:
        print("  %-44s %9d B  %s" % (r["file"], r["size"],
                                    "agrees with the verified dump up to %s, %d B beyond it" % (
                                        r["agrees_with_verified_dump_up_to"], r["beyond_verified"])
                                    if "agrees_with_verified_dump_up_to" in r else "no verified dump of this partition"))
    report["failed"] = not ok_all
    out = a.json or os.path.join(a.backup_dir, "verification.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print("=== %s — report: %s" % ("ALL VERIFIED" if ok_all else "PROBLEMS FOUND", out))
    sys.exit(0 if ok_all else 1)


if __name__ == "__main__":
    main()
