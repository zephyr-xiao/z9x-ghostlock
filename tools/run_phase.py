#!/usr/bin/env python3
"""等设备启动 → 测 slide → 用 ptrace 载体跑 mode4 的一个相位。

用法: python run_phase.py <phase> [timeout_s]

流程：
  1. adb wait-for-device + 等 sys.boot_completed=1
  2. push perf_ip / glk_scan，chmod 755
  3. perf_ip 1 0 0 1 采内核 IP，按 OTA [_stext,_etext] 拟合 2MB 对齐基址
  4. GLK_CARRIER=ptrace GLK_MCAST_SCAN=4 GLK_PHASE=<phase> 跑 glk_scan
"""
import os
import re
import subprocess
import sys
import time

ADB = ["adb"]
TMP = "/data/local/tmp"
STEXT = 0x10000
ETEXT = 0x1C40000
KIMAGE = 0xFFFFFFC008000000
# 本地工作目录：默认取本仓库根（tools/ 的上一级），可用 GLK_HOST 覆盖
HOST = os.environ.get("GLK_HOST") or os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))


def sh(cmd, timeout=30, check=False):
    r = subprocess.run(ADB + ["shell", cmd], capture_output=True, text=True,
                       timeout=timeout, errors="replace")
    if check and r.returncode != 0:
        raise RuntimeError("adb shell failed: %s\n%s" % (cmd, r.stderr))
    return r


def wait_boot(timeout=240):
    subprocess.run(ADB + ["wait-for-device"], timeout=timeout)
    end = time.time() + timeout
    while time.time() < end:
        try:
            r = sh("getprop sys.boot_completed", timeout=10)
            if r.stdout.strip() == "1":
                return True
        except Exception:
            pass
        time.sleep(2)
    return False


def measure_slide():
    subprocess.run(ADB + ["push", os.path.join(HOST, "prebuilt", "perf_ip"), TMP + "/perf_ip"],
                   capture_output=True, timeout=60)
    sh("chmod 755 %s/perf_ip" % TMP, timeout=10)
    r = sh("cd %s && ./perf_ip 1 0 0 1" % TMP, timeout=60)
    ips = []
    for line in r.stdout.splitlines():
        m = re.match(r"raw ip=(0x[0-9a-f]+)", line)
        if m:
            v = int(m.group(1), 16)
            if v >= 0xFFFFFF8000000000:
                ips.append(v)
    if not ips:
        return None, r.stdout[-500:]
    mn, mx = min(ips), max(ips)
    best = None
    b = (mn - 0x60000000) & ~0x1FFFFF
    while b < mn + 0x20000000:
        c = sum(1 for ip in ips if STEXT <= ip - b < ETEXT)
        if best is None or c > best[0]:
            best = (c, b)
        b += 0x200000
    c, base = best
    return (base - KIMAGE, base, c, len(ips)), None


def main():
    phase = sys.argv[1] if len(sys.argv) > 1 else "0x10"
    timeout = int(sys.argv[2]) if len(sys.argv) > 2 else 200
    if not wait_boot():
        print("device did not boot")
        return 2
    slide_info, err = measure_slide()
    if not slide_info:
        print("slide measure failed:", err)
        return 3
    slide, base, hit, total = slide_info
    print("slide=0x%x base=0x%016x in_text=%d/%d" % (slide, base, hit, total))

    subprocess.run(ADB + ["push", os.path.join(HOST, "prebuilt", "glk_scan"),
                          TMP + "/glk_scan"], capture_output=True, timeout=60)
    sh("chmod 755 %s/glk_scan" % TMP, timeout=10)
    cmd = ("cd %s && GLK_SLIDE=0x%x GLK_ZL_OFF=0x2d3a000 GLK_CARRIER=ptrace "
           "GLK_ZEROLOCK=1 GLK_MCAST=1 GLK_MCAST_SCAN=4 GLK_PHASE=%s "
           "./glk_scan --write1" % (TMP, slide, phase))
    print("running phase", phase)
    try:
        r = sh(cmd, timeout=timeout)
        out = r.stdout + r.stderr
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        print("TIMEOUT after %ds" % timeout)
    for line in out.splitlines():
        print(line)
    if "W1 SUCCESS" in out:
        print("RESULT: SUCCESS")
        return 0
    if "STUCK" in out:
        print("RESULT: STUCK (miss)")
        return 1
    print("RESULT: unknown")
    return 4


if __name__ == "__main__":
    sys.exit(main())
