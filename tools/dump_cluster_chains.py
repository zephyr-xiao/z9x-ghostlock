#!/usr/bin/env python3
"""打印 perf_ip 原始日志里每个 SP 簇的调用链偏移（相对 KASLR base）。

用法: python dump_cluster_chains.py <log> [base]
"""
import re
import sys

LOG = sys.argv[1]
BASE = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0xFFFFFFD5AC800000


def main():
    clusters = {}
    for line in open(LOG, "r", errors="replace"):
        if not line.startswith("raw "):
            continue
        m = re.match(r"raw ip=(0x[0-9a-f]+) sp=(0x[0-9a-f]+) nr=(\d+) cc=", line)
        if not m:
            continue
        sp = int(m.group(2), 16)
        nr = int(m.group(3))
        cc = [int(x, 16) for x in line.split("cc=", 1)[1].strip().rstrip(",").split(",") if x]
        if not sp:
            continue
        s_entry = ((sp & ~0x3FFF) + 0x4000) - 0x110
        delta = (s_entry - sp) & ~0xF
        clusters.setdefault(delta, []).append(cc[:nr])

    for delta in sorted(clusters):
        rows = clusters[delta]
        freq = {}
        for cc in rows:
            for a in cc:
                if a < BASE or a >= BASE + 0x1C40000:
                    continue
                off = a - BASE
                freq[off] = freq.get(off, 0) + 1
        top = sorted(freq.items(), key=lambda kv: -kv[1])[:10]
        print("S-0x%03x n=%d" % (delta, len(rows)))
        for off, cnt in top:
            print("    0x%06x  x%d" % (off, cnt))
        print()


if __name__ == "__main__":
    main()
