#!/usr/bin/env python3
"""把 perf_ip 的原始 SP 采样按簇归类，并用 OTA 符号表把每个簇映射到函数。

用法: python analyze_ptrace_sp.py ptrace_sp.log vivo-pd2353/vivo-vmlinux.elf

背景：ptrace(NT_PRFPREG) 的 fpr_set 在栈上有 0x210 字节缓冲区，但设备内核
与 OTA 不是同一构建，帧大小要用设备实测的 SP 簇来校准。S = 栈顶-0x110。
"""
import re
import sys
from bisect import bisect_right

from elftools.elf.elffile import ELFFile

LOG = sys.argv[1]
ELF = sys.argv[2]
BASE = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0xFFFFFFD5AC800000
KIMAGE = 0xFFFFFFC008000000


def load_syms(path):
    syms = []
    with open(path, "rb") as f:
        elf = ELFFile(f)
        st = elf.get_section_by_name(".symtab")
        for s in st.iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and s["st_value"]:
                syms.append((s["st_value"], s.name))
    syms.sort()
    return syms


SYMS = load_syms(ELF)
ADDRS = [a for a, _ in SYMS]


def sym_of(addr):
    i = bisect_right(ADDRS, addr) - 1
    if i < 0:
        return "?"
    a, name = SYMS[i]
    return "%s+0x%x" % (name, addr - a)


def parse_log(path):
    samples = []
    with open(path, "r", errors="replace") as f:
        for line in f:
            if not line.startswith("raw "):
                continue
            m = re.match(r"raw ip=(0x[0-9a-f]+) sp=(0x[0-9a-f]+) nr=(\d+) cc=", line)
            if not m:
                continue
            ip = int(m.group(1), 16)
            sp = int(m.group(2), 16)
            nr = int(m.group(3))
            rest = line.split("cc=", 1)[1].strip().rstrip(",")
            cc = [int(x, 16) for x in rest.split(",") if x]
            samples.append((ip, sp, nr, cc[:nr]))
    return samples


def main():
    samples = parse_log(LOG)
    print("samples=%d" % len(samples))
    # 用 el0_sync 锚定 slide：callchain 里 el0_sync+0x1b8 的地址减 0x1b8
    # 必须落在 2MB 对齐的 base+0x12700。
    bases = {}
    for ip, sp, nr, cc in samples:
        for a in cc:
            if a >= 0xFFFFFFFFFF000000:
                continue
            cand = (a - 0x1B8) & ~0x1FFFFF
            bases[cand] = bases.get(cand, 0) + 1
    print("slide candidates (top 5):")
    for b, n in sorted(bases.items(), key=lambda kv: -kv[1])[:5]:
        print("  base=0x%016x n=%d slide=0x%x" % (b, n, b - 0xFFFFFFC008000000))

    # 按 SP 簇统计：簇 = (S - sp) & ~0xF，S 由 16KB 栈顶推出
    clusters = {}
    for ip, sp, nr, cc in samples:
        if not sp:
            continue
        top = (sp & ~0x3FFF) + 0x4000
        s_entry = top - 0x110
        delta = (s_entry - sp) & ~0xF
        clusters.setdefault(delta, []).append((ip, cc))
    print("\nSP clusters (S-0x%x):" % 0)
    for delta in sorted(clusters):
        rows = clusters[delta]
        syms = {}
        for ip, cc in rows:
            for a in [ip] + cc:
                if a >= 0xFFFFFFFFFF000000:
                    continue
                if not (BASE <= a < BASE + 0x1C40000):
                    continue
                name = sym_of(a - BASE + KIMAGE).split("+")[0]
                syms[name] = syms.get(name, 0) + 1
        top = sorted(syms.items(), key=lambda kv: -kv[1])[:6]
        print("  S-0x%03x n=%d: %s" % (delta, len(rows),
              ", ".join("%s(%d)" % (k, v) for k, v in top)))


if __name__ == "__main__":
    main()
