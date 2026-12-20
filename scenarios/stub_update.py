#!/usr/bin/env python3
"""stub_update.py — offline stand-in for Amlogic update.exe (for tests only; never touches USB).

Mimics the real tool's observable behaviour: exit code 0 in every case, success and failure
texts, a short-lived "burn window" controlled by a flag file, the "confused" state a device
gets into after an aborted transfer, and injectable faults.

Answers to an `mread`, as measured on the real OH2P:
  unknown partition name      -> "Read status return failed:"
  bootloader / _aml_dtb, too large -> status "success", then not a single byte
  tpl, larger than 0x800000   -> the requested number of bytes is delivered (unexplained data)
  other partition, too large  -> exactly the partition's size, then "actual len 0"

Environment:
  STUB_DIR          directory for state files (default: this file's directory)
  STUB_FAIL_ONCE    "<pass>:<part>"  first read of that partition in that pass fails (short file + ERR)
  STUB_HANG         "<pass>:<part>"  that read never produces a byte (sleeps)
  STUB_STALL        "<pass>:<part>:<bytes>"  that read delivers <bytes> then never finishes
  STUB_STALLP       "<pass>:<part>:<bytes>"  every read larger than <bytes> delivers <bytes>, then hangs
  STUB_CAP          "<bytes>"        every read larger than this delivers at most <bytes>, then hangs
  STUB_SHORT        "<pass>:<part>:<bytes>"  tool reports a short read inside a slot after <bytes>
  STUB_DEADZERO     "<pass>:<part>"  the link dies before the first slot ("actual len 0", device gone)
  STUB_NODATA       "<pass>:<part>"  persistent: this partition never delivers
  STUB_CORRUPT      "<part>"         pass2 read of that partition differs by one byte

State files in STUB_DIR:
  window.open       device is in its burn window (healthy)
  confused          device got stuck after an aborted transfer (until "power cycle")
  done_<tag>        one-shot markers

Files are written sparse (1 MiB of content, then a hole) so that 148 MB partitions stay fast.
"""
import hashlib
import os
import random
import sys
import time

args = sys.argv[1:]
stub_dir = os.environ.get("STUB_DIR") or os.path.dirname(os.path.abspath(__file__))
flag = os.path.join(stub_dir, "window.open")
confused = os.path.join(stub_dir, "confused")

NOMINAL = {"bootloader": 0x200000, "tpl": 0x800000, "boot0": 0x600000, "boot1": 0x600000,
           "system0": 0x2800000, "system1": 0x2800000, "_aml_dtb": 0x20000, "data": 0x9400000}
NO_DATA_ON_OVERSIZE = ("bootloader", "_aml_dtb")
REAL = 1 << 20


def out(s):
    sys.stdout.write(s + "\n")
    sys.stdout.flush()


def once(tag):
    m = os.path.join(stub_dir, "done_" + tag)
    if os.path.exists(m):
        return False
    open(m, "w").close()
    return True


def content_for(part, size):
    magic = {b"system": b"hsqs", b"boot0": b"ANDROID!", b"boot1": b"ANDROID!", b"_aml_dtb": b"\xd0\x0d\xfe\xed",
             b"tpl": b"\xaa\x55\xaa\x55"}.get(part.encode(), b"\xaa\x55\xaa\x55")
    block = random.Random(int(hashlib.sha256(part.encode()).hexdigest()[:16], 16)).randbytes(1 << 20)
    data = magic + block
    return (data * (size // len(data) + 1))[:size]


def write_dump(path, size):
    with open(path, "wb") as f:
        f.write(content_for(part, min(size, REAL)))
        f.truncate(size)  # sparse tail
        f.flush()


def short_read(total, got):
    out("Want read 65536 bytes, actual len 0")
    out("AmlReadMedia failed")
    out("")
    out("Total upload [%d] Failed, readsize %x" % (total, total - got))
    out("ERR: ReadMediaFile failed!")


if not args:
    out("=====Amlogic upgrade firmware through USB(Ver 0.8.1)================")
    out("(stub usage)")
    sys.exit(0)

cmd = args[0]
if cmd == "identify":
    if os.path.exists(flag):
        out("AmlUsbIdentifyHost")
        out("This firmware version is 0-7-0-16")
    elif os.path.exists(confused):
        out("AmlUsbIdentifyHost")
        out("IOCTL_IDENTIFY_HOST_Handler ret=-5 error_msg=libusb0-dll:err [control_msg] sending control message failed")
    else:
        out("can not find device")
    sys.exit(0)

if cmd == "mread":
    media, part, ftype, size_s, path = args[1:6]
    size = int(size_s, 0)
    phase = next((p for p in ("pass1", "pass2", "pass3", "probe") if p in os.path.normpath(path).split(os.sep)), "?")
    if not os.path.exists(flag):
        out("can not find device")
        sys.exit(0)
    head = ("AmlUsbIdentifyHost\n"
            "AmlUsbTplCmd = upload store %s %s 0x%x rettemp = 1 buffer = upload store %s %s 0x%x\n"
            "AmlUsbReadStatus retusb = 1\n" % (part, ftype, size, part, ftype, size))
    if os.path.exists(confused):
        out("AmlUsbBulkCmd = upload store %s %s 0x%x rettemp = 1 buffer = upload store %s %s 0x%x" % (part, ftype, size, part, ftype, size))
        out("Read status return " + "\xff" * 227 + "\nstrncmp != 0")
        out("ERR: AmlUsbBulkCmd failed!")
        sys.exit(0)
    if part not in NOMINAL:  # unknown partition name: a regular negative answer
        out(head)
        out("Read status return failed:")
        out("strncmp != 0")
        out("ERR: AmlUsbBulkCmd failed!")
        sys.exit(0)
    oversize = size > NOMINAL[part]
    if oversize and part in NO_DATA_ON_OVERSIZE:
        out(head)
        out("Read status return success")
        short_read(size, 0)
        sys.exit(0)
    key = "%s:%s" % (phase, part)
    if os.environ.get("STUB_HANG") == key and once("hang"):
        time.sleep(3600)
    stall_to = None
    if os.environ.get("STUB_STALL") and tuple(os.environ["STUB_STALL"].split(":")[:2]) == (phase, part) and once("stall"):
        stall_to = int(os.environ["STUB_STALL"].split(":")[2], 0)
    persistent = os.environ.get("STUB_STALLP")  # "<pass>:<part>:<bytes>": every read larger than this breaks there
    if persistent and tuple(persistent.split(":")[:2]) == (phase, part) and size > int(persistent.split(":")[2], 0):
        stall_to = int(persistent.split(":")[2], 0)
    cap = int(os.environ.get("STUB_CAP") or "0", 0)
    if cap and size > cap:
        stall_to = cap
    # the real tool's own report of a broken stream (device stopped inside a 64K slot)
    short_to = None
    if os.environ.get("STUB_SHORT") and tuple(os.environ["STUB_SHORT"].split(":")[:2]) == (phase, part) and once("short"):
        short_to = int(os.environ["STUB_SHORT"].split(":")[2], 0) // 0x10000 * 0x10000
    if os.environ.get("STUB_DEADZERO") == key and once("deadzero"):
        # the link died before the first slot: the tool reports "actual len 0" and the device is gone
        out(head)
        out("Read status return success")
        out("Want read 65536 bytes, actual len 0")
        out("AmlReadMedia failed")
        out("")
        out("Total upload [0] Failed, readsize %x" % size)
        out("ERR: ReadMediaFile failed!")
        open(confused, "w").close()
        sys.exit(0)
    if os.environ.get("STUB_NODATA") == key:  # persistent: this partition never delivers
        open(path, "wb").close()
        open(confused, "w").close()
        time.sleep(3600)
    out(head)
    out("Read status return success")
    out("Uploading....")
    want = size
    if oversize and part != "tpl":
        want = NOMINAL[part]
    if short_to is not None:
        want = short_to
    elif stall_to is not None:
        want = stall_to
    write_dump(path, want)
    if short_to is not None:
        open(confused, "w").close()  # the device is stuck until a power cycle
        out("." * (short_to // 0x8000) + "Want read 65536 bytes, actual len 9732")
        out("AmlReadMedia failed")
        out("")
        out("Total upload [%d] Failed, readsize %x" % (size, size - short_to))
        out("ERR: ReadMediaFile failed!")
        sys.exit(0)
    if stall_to is not None:
        open(confused, "w").close()  # the device is now stuck until a power cycle
        time.sleep(3600)
    if oversize and part != "tpl":
        out("." * (want // 0x8000))
        short_read(size, want)
        sys.exit(0)
    fail_once = os.environ.get("STUB_FAIL_ONCE")
    if fail_once == key and once("fail"):
        with open(path, "r+b") as f:
            f.truncate(size // 3)
        out("ERR: ReadMediaFile failed!")
        sys.exit(0)
    if phase == "pass2" and os.environ.get("STUB_CORRUPT") == part:
        with open(path, "r+b") as f:
            f.seek(size - 10)
            f.write(b"\x5a")
    out("." * (want // 0x8000))
    out("Total upload [%d] success, readsize 0x%x" % (size, size))
    out("[update]:operate finished!")
    sys.exit(0)

out("ERR: unknown command (stub refuses everything except identify/mread)")
sys.exit(0)
