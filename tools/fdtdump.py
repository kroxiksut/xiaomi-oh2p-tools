# Parse the device tree blob read from the _aml_dtb partition (structure only).
import struct, sys, re

d = open(sys.argv[1], "rb").read()
magic, totalsize, off_struct, off_strings, off_rsv, version, last_comp, cpuid, size_strings, size_struct = struct.unpack(
    ">10I", d[:40])
assert magic == 0xD00DFEED, hex(magic)
print("FDT: total %d bytes, version %d, struct at 0x%x (%d bytes), strings at 0x%x (%d bytes)" % (
    totalsize, version, off_struct, size_struct, off_strings, size_strings))
strings = d[off_strings:off_strings + size_strings]
HIDE = re.compile(r"mac|serial|(^|_)sn$|key|wifi|wlan|bt_|bluetooth|eth|uuid|passw|token", re.I)


def sname(off):
    return strings[off:].split(b"\x00")[0].decode("ascii", "replace")


def show(node_path, name, val):
    if HIDE.search(name):
        return "<%d bytes hidden>" % len(val)
    if len(val) == 0:
        return "true"
    if len(val) in (4, 8) and len(val) % 4 == 0:
        nums = struct.unpack(">%dI" % (len(val) // 4), val)
        return " ".join("0x%x" % n for n in nums)
    if all(32 <= c < 127 for c in val) and val[-1:] == b"\x00":
        return '"%s"' % val[:-1].decode("ascii")
    if len(val) % 4 == 0 and len(val) <= 64:
        nums = struct.unpack(">%dI" % (len(val) // 4), val)
        return " ".join("0x%x" % n for n in nums)
    if all(32 <= c < 127 or c == 0 for c in val):
        return " / ".join(x.decode("ascii") for x in val.split(b"\x00") if x)
    return "<%d bytes>" % len(val)


pos, depth, path = off_struct, 0, []
want = re.compile(r"partition|nand|mtd|env|uboot|u-boot|storage|spi|flash|memory|aml_nftl|bl40|reserve", re.I)
only = len(sys.argv) > 2 and sys.argv[2] == "--all"
out_lines = []
while pos < off_struct + size_struct:
    tok, = struct.unpack(">I", d[pos:pos + 4])
    pos += 4
    if tok == 9:
        break
    if tok == 4:
        continue
    if tok == 1:
        end = d.index(b"\x00", pos)
        nm = d[pos:end].decode("ascii", "replace")
        pos = (end + 4) & ~3
        path.append(nm)
        depth += 1
        out_lines.append(("node", "/".join(p for p in path if p)))
        continue
    if tok == 2:
        depth -= 1
        path.pop()
        continue
    if tok == 3:
        plen, noff = struct.unpack(">II", d[pos:pos + 8])
        pos += 8
        val = d[pos:pos + plen]
        pos = (pos + plen + 3) & ~3
        out_lines.append(("prop", "/".join(p for p in path if p), sname(noff), show(None, sname(noff), val)))
        continue
    raise SystemExit("bad token %d at 0x%x" % (tok, pos - 4))

# top-level nodes
tops = [l[1] for l in out_lines if l[0] == "node" and "/" not in l[1]]
print("top-level nodes:", tops)
cur_node_printed = False
for l in out_lines:
    if l[0] == "node":
        cur_node_printed = bool(only or want.search(l[1]))
        if cur_node_printed:
            print("node %s" % l[1])
    elif cur_node_printed:
        print("    %-28s %s" % (l[2], l[3]))
