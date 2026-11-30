#!/usr/bin/env python3
"""从 perf_ip 的 raw 采样里算内核镜像基址 / KASLR slide。

用法: python slide_from_perf.py perf_raw.txt
判据：把所有采样 IP 的 [min,max] 窗口套到 OTA 的 [_stext,_etext] 上，
取使窗口最贴合（两端余量之和最小）的 2MB 对齐基址。
"""
import re
import sys

STEXT = 0x10000
ETEXT = 0x1C40000
KIMAGE = 0xFFFFFFC008000000


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "perf_raw.txt"
    ips = []
    for line in open(path, errors="replace"):
        m = re.match(r"raw ip=(0x[0-9a-f]+)", line)
        if not m:
            continue
        v = int(m.group(1), 16)
        if v >= 0xFFFFFF8000000000:
            ips.append(v)
    if not ips:
        print("no kernel IPs")
        return 1
    mn, mx = min(ips), max(ips)
    print("kernel samples=%d min=0x%016x max=0x%016x" % (len(ips), mn, mx))
    best = None
    start = (mn - 0x60000000) & ~0x1FFFFF
    b = start
    while b < mn + 0x20000000:
        c = 0
        for ip in ips:
            off = ip - b
            if STEXT <= off < ETEXT:
                c += 1
        if best is None or c > best[0]:
            best = (c, b)
        b += 0x200000
    if not best:
        print("no candidate base fits")
        return 2
    c, b = best
    slide = (b - KIMAGE) & 0xFFFFFFFFFFFFFFFF
    print("base=0x%016x slide=0x%x in-text=%d/%d (%.1f%%)" %
          (b, slide, c, len(ips), 100.0 * c / len(ips)))
    print("GLK_SLIDE=0x%x" % slide)
    return 0


if __name__ == "__main__":
    sys.exit(main())
