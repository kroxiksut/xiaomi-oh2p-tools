# Minimal UBIFS listing for the `data` partition: file and directory NAMES with sizes, no contents.
# On-flash layout (little-endian): common header 24 bytes = magic 06101831, crc, sqnum, len, type, padding;
# CRC = crc32 from byte 8 without the final inversion. Node types as observed: 0 inode, 1 data,
# 2 directory entry, 4 truncation, 5 LEB reference, 6 superblock, 7 master, 8 orphan, 9 index.
import collections, struct, sys, zlib

d = open(sys.argv[1], "rb").read()
PEB, VO, DO = 0x20000, 0x800, 0x1000
MAGIC = b"\x31\x18\x10\x06"

vols = collections.defaultdict(dict)
for i in range(len(d) // PEB):
    b = d[i * PEB:(i + 1) * PEB]
    vid = b[VO:VO + 64]
    if b[:4] == b"UBI#" and vid[:4] == b"UBI!":
        vol_id, lnum = struct.unpack(">II", vid[8:16])
        vols[vol_id][lnum] = i

for vol_id, lebs in sorted(vols.items()):
    if vol_id == 0x7FFFEFFF:
        continue
    inodes, dents, counts = {}, {}, collections.Counter()
    for lnum, peb in lebs.items():
        data = d[peb * PEB + DO:(peb + 1) * PEB]
        pos = 0
        while pos + 24 <= len(data):
            if data[pos:pos + 4] == MAGIC:
                ln, = struct.unpack("<I", data[pos + 16:pos + 20])
                if 24 <= ln <= len(data) - pos:
                    node = data[pos:pos + ln]
                    crc, = struct.unpack("<I", node[4:8])
                    if (zlib.crc32(node[8:]) ^ 0xFFFFFFFF) == crc:
                        nt = node[20]
                        sqnum, = struct.unpack("<Q", node[8:16])
                        counts[nt] += 1
                        if nt == 0 and len(node) >= 120:  # inode
                            inum, = struct.unpack("<I", node[24:28])
                            size, = struct.unpack("<Q", node[40:48])
                            mode, = struct.unpack("<I", node[116:120])
                            if inum not in inodes or inodes[inum][0] < sqnum:
                                inodes[inum] = (sqnum, size, mode)
                        elif nt == 2 and len(node) >= 56:  # directory entry
                            parent, = struct.unpack("<I", node[24:28])
                            inum, = struct.unpack("<Q", node[40:48])
                            nlen, = struct.unpack("<H", node[50:52])
                            name = node[56:56 + nlen]
                            if 0 < nlen <= 255 and all(32 <= c < 127 for c in name):
                                k = (parent, name.decode("ascii"))
                                if k not in dents or dents[k][0] < sqnum:
                                    dents[k] = (sqnum, inum)
                        pos += (ln + 7) & ~7
                        continue
            pos += 8
    print("volume %d: %d mapped LEBs; nodes: %s" % (vol_id, len(lebs), dict(sorted(counts.items()))))
    print("inodes with a node: %d; directory entries (current names): %d" % (len(inodes), len(dents)))
    by_parent = collections.defaultdict(list)
    for (parent, name), (sqnum, inum) in dents.items():
        by_parent[parent].append((name, inum))
    shown = files = dirs = 0
    total_bytes = 0


    def walk(inum, depth):
        global shown, files, dirs, total_bytes
        if depth > 8:
            return
        for name, child in sorted(by_parent.get(inum, [])):
            is_dir = child in by_parent or (inodes.get(child, (0, 0, 0))[2] & 0o170000) == 0o040000
            shown += 1
            if shown > 400:
                return
            if is_dir:
                dirs += 1
                print("  %s%s/" % ("    " * depth, name))
                walk(child, depth + 1)
            else:
                files += 1
                sz = inodes.get(child, (0, 0, 0))[1]
                total_bytes += sz
                print("  %s%s  (%d bytes)" % ("    " * depth, name, sz))


    walk(1, 0)
    print("listed: %d directories, %d files, %d bytes of file data" % (dirs, files, total_bytes))
