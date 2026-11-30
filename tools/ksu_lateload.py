#!/usr/bin/env python3
"""KernelSU late-load 一键脚本（iQOO Z9x 临时 root 专用）。

前置：设备已通过 GhostLock 拿到临时 root（SELinux Permissive + 本机
127.0.0.1:31337 的 root shell）。脚本负责：下载并校验 KernelSU 发布资产 →
安装管理器 → 通过 root shell 执行 `ksud late-load` → 验证 su 与模块系统。

设计约束：
- 全程不写分区、不重启；late-load 只在本次开机有效，重启即消失。
- 管理器必须在 late-load 之前安装：加载成功后 KernelSU 会把 SELinux
  切回 Enforcing（设计行为），届时再装应用会受限制。
- Z9x 的 uname 是 `5.10.246-gki-...`，不含 `androidNN`，ksud 自动 KMI
  检测必失败，因此固定传 `--kmi android12-5.10`。
- 下载优先直连 GitHub；直连不通时用 KSU_DOWNLOAD_MIRROR 前缀
  （例如 https://gh-proxy.com/），不内置第三方镜像。
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
import zipfile

RELEASE_TAG = "v3.3.1"
KMI = "android12-5.10"
MANAGER_PKG = "me.weishu.kernelsu"
DEV_TMP = "/data/local/tmp"
ROOT_PORT = 31337

# KernelSU late-load 重载 SELinux 策略时会把 network_peer_controls 置 1，
# 而本机 vivo 策略缺少 `allow ... unlabeled packet send`：内核改按 peer_sid
# （unlabeled）检查发包，DNS/TCP/ICMP 全部被拒，表现为 Wi-Fi 有 IP 但无互联网、
# 移动数据也不可用。实测 v3.3.1 + PD2353，补这条规则后可在 Enforcing 下恢复。
NETFIX_RULE = "allow domain unlabeled packet { send recv };\n"

HOST = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKSPACE = os.path.dirname(HOST)
TMP_DIR = os.environ.get("KSU_TMP_DIR") or os.path.join(WORKSPACE, "tmp", "ksu")


def sh(cmd, timeout=30):
    """在设备上执行一条 shell 命令，合并返回 stdout/stderr。"""
    r = subprocess.run(["adb", "shell", cmd], capture_output=True, text=True,
                       timeout=timeout, errors="replace")
    return (r.stdout or "") + (r.stderr or "")


def download(url, dest, timeout=280):
    """用 curl 下载；成功返回 True。Windows 下 curl 走系统代理更可控。"""
    r = subprocess.run(["curl", "-sL", "--max-time", str(timeout), "-o", dest, url],
                       capture_output=True)
    return r.returncode == 0 and os.path.exists(dest) and os.path.getsize(dest) > 0


def fetch_release():
    """取 GitHub Release 元数据（含每个资产的 sha256 digest）。"""
    dest = os.path.join(TMP_DIR, "release.json")
    api = "https://api.github.com/repos/tiann/KernelSU/releases/tags/%s" % RELEASE_TAG
    if not download(api, dest, 60):
        raise RuntimeError("无法获取 Release 元数据；请检查网络或设置 KSU_DOWNLOAD_MIRROR")
    with open(dest, encoding="utf-8") as f:
        return json.load(f)


def asset_urls(asset, mirror):
    """直连优先，其次镜像前缀。mirror 为空时只试直连。"""
    urls = [asset["browser_download_url"]]
    if mirror:
        urls.append(mirror.rstrip("/") + "/" + asset["browser_download_url"])
    return urls


def download_asset(asset, mirror):
    """下载并校验 sha256；校验失败继续试下一个来源。"""
    name = asset["name"]
    dest = os.path.join(TMP_DIR, name)
    digest = (asset.get("digest") or "").split(":", 1)
    for url in asset_urls(asset, mirror):
        if not download(url, dest):
            continue
        if len(digest) == 2 and digest[0] == "sha256":
            h = hashlib.sha256()
            with open(dest, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            if h.hexdigest() != digest[1]:
                print("  [warn] %s 校验失败，换下一个来源" % name)
                continue
        print("  [ok] %s (%d bytes)" % (name, os.path.getsize(dest)))
        return dest
    raise RuntimeError("下载失败：%s（可设置 KSU_DOWNLOAD_MIRROR）" % name)


def extract_libksud(apk_path):
    """APK 里的 libksud.so 与 ksud 同源，作为备用可执行文件。"""
    dest = os.path.join(TMP_DIR, "libksud.so")
    with zipfile.ZipFile(apk_path) as z:
        data = z.read("lib/arm64-v8a/libksud.so")
    with open(dest, "wb") as f:
        f.write(data)
    return dest


def is_ksu_loaded():
    return "kernelsu" in sh("cat /proc/modules | grep kernelsu || true")


def root_shell_alive():
    return bool(sh("cat /proc/net/tcp | grep -i 7A69 || true").strip())


def selinux_state():
    return sh("getenforce").strip()


def ensure_root(args):
    """没有可用临时 root 时调用 run_w1w2.py 重新提权。"""
    if selinux_state() == "Permissive" and root_shell_alive():
        return True
    print("未检测到可用临时 root，调用 run_w1w2.py 重新提权（可能需要重试）...")
    cmd = [sys.executable, "-I", os.path.join(HOST, "run_limited.py"), "5",
           sys.executable, "-I", os.path.join(HOST, "tools", "run_w1w2.py"),
           str(args.w1_slot), str(args.w2_slot), str(args.zt_base)]
    subprocess.run(cmd, check=False)
    if selinux_state() == "Permissive" and root_shell_alive():
        return True
    raise RuntimeError("临时 root 未就绪；请手动跑 run_w1w2.py（同 boot 重试要换 slot）")


def push(src, dst, timeout=120):
    r = subprocess.run(["adb", "push", src, dst], capture_output=True, text=True,
                       timeout=timeout, errors="replace")
    if r.returncode != 0:
        raise RuntimeError("adb push 失败：%s\n%s" % (src, r.stderr))


def install_manager(apk):
    push(apk, DEV_TMP + "/KernelSU.apk")
    out = sh("pm install -r %s/KernelSU.apk" % DEV_TMP, timeout=180)
    if "Success" not in out:
        raise RuntimeError("管理器安装失败：\n%s" % out)
    if MANAGER_PKG not in sh("pm list packages | grep %s || true" % MANAGER_PKG):
        raise RuntimeError("管理器包未出现：%s" % MANAGER_PKG)


def run_late_load():
    """通过 31337 的 root shell 喂命令给 nc；ksud 会 daemonize。"""
    lines = [
        "%s/ksud late-load --allow-shell --package-name %s --kmi %s > %s/ksu_lateload.log 2>&1"
        % (DEV_TMP, MANAGER_PKG, KMI, DEV_TMP),
        "sync",
        "exit",
    ]
    quoted = " ".join('"%s"' % line.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")
                      for line in lines)
    return sh('printf "%%s\\n" %s | nc 127.0.0.1 %d' % (quoted, ROOT_PORT), timeout=90)


def _default_gateway():
    """从策略路由表里取 IPv4 默认网关（Android 的 main 表里没有 default）。"""
    return sh("ip route show table all 2>/dev/null | "
              "grep -m1 -E '^default via [0-9]' | awk '{print $3}'").strip()


def _probe_gateway(gateway, tries=3):
    """用网关 ICMP 探测出站是否恢复；Enforcing 下被拒时 ping 会失败。"""
    if not gateway:
        return False
    for _ in range(tries):
        if sh("ping -c 1 -W 2 %s >/dev/null 2>&1; echo $?" % gateway).strip() == "0":
            return True
        time.sleep(2)
    return False


def apply_netfix():
    """补 SELinux 网络规则，修掉 late-load 重载策略后的全量断网。

    `ksud sepolicy apply` 把规则补进内核里的活动策略。实测这条规则**不是每次
    都生效**（同一个 v3.3.1，有的 boot 生效、有的 boot 仍被静默拒绝），所以
    应用后用网关 ICMP 探一次；探不通就退回 Permissive 保网络，并明确打印。

    规则语法是 KernelSU 自己的格式：类名独立成词、不加冒号（写成
    `unlabeled:packet` 会解析失败）。
    """
    rule = os.path.join(TMP_DIR, "netfix.rule")
    with open(rule, "w", encoding="utf-8") as f:
        f.write(NETFIX_RULE)
    push(rule, DEV_TMP + "/netfix.rule")
    out = sh("su -c '%s/ksud sepolicy apply %s/netfix.rule'"
             % (DEV_TMP, DEV_TMP), timeout=60)
    applied = "NormalPerm" in out
    cap = sh("su -c 'cat /sys/fs/selinux/policy_capabilities/network_peer_controls'").strip()
    print("[netfix] network_peer_controls=%s rule=%s"
          % (cap, "applied" if applied else "FAILED"))
    gateway = _default_gateway()
    if applied and _probe_gateway(gateway):
        print("[netfix] 网关 %s 可达，保持 %s" % (gateway, selinux_state()))
        return True
    print("[netfix] 规则未恢复网络（网关=%s）；退回 Permissive 保网络"
          % (gateway or "?"))
    sh("su -c 'setenforce 0'")
    print("[netfix] SELinux=%s（本次开机为 Permissive；重启即恢复）"
          % selinux_state())
    return False


def verify():
    mod = sh("cat /proc/modules | grep kernelsu || true").strip()
    enf = sh("getenforce").strip()
    su = sh("su -c id 2>&1").strip()
    print("\n=== 验证 ===")
    print("kernelsu 模块: %s" % (mod or "(未加载)"))
    print("SELinux: %s" % enf)
    print("su -c id: %s" % su)
    return bool(mod) and "uid=0" in su


def main():
    ap = argparse.ArgumentParser(description="KernelSU late-load 一键脚本")
    ap.add_argument("--mirror", default=os.environ.get("KSU_DOWNLOAD_MIRROR", ""),
                    help="GitHub 下载前缀，如 https://gh-proxy.com/")
    ap.add_argument("--w1-slot", type=int, default=45)
    ap.add_argument("--w2-slot", type=int, default=40)
    ap.add_argument("--zt-base", type=int, default=3)
    args = ap.parse_args()

    os.makedirs(TMP_DIR, exist_ok=True)
    print("资产目录: %s" % TMP_DIR)

    if is_ksu_loaded():
        print("KernelSU 已加载（本次开机有效），无需重复 late-load")
        verify()
        apply_netfix()
        return 0

    ensure_root(args)

    print("获取 KernelSU %s 发布信息..." % RELEASE_TAG)
    release = fetch_release()
    wanted = {
        "KernelSU_v3.3.1_32680-release.apk": None,
        "ksud-aarch64-linux-android": None,
    }
    for asset in release.get("assets", []):
        if asset["name"] in wanted:
            wanted[asset["name"]] = asset
    missing = [k for k, v in wanted.items() if v is None]
    if missing:
        raise RuntimeError("Release 缺少资产：%s" % ", ".join(missing))

    print("下载并校验资产...")
    apk = download_asset(wanted["KernelSU_v3.3.1_32680-release.apk"], args.mirror)
    ksud = download_asset(wanted["ksud-aarch64-linux-android"], args.mirror)
    backup_ksud = extract_libksud(apk)

    push(ksud, DEV_TMP + "/ksud")
    push(backup_ksud, DEV_TMP + "/ksud_apk")
    sh("chmod 755 %s/ksud %s/ksud_apk" % (DEV_TMP, DEV_TMP))

    kmis = sh("%s/ksud boot-info supported-kmis" % DEV_TMP)
    if KMI not in kmis:
        raise RuntimeError("ksud 内嵌资产不含 %s：\n%s" % (KMI, kmis))
    print("ksud 支持 KMI：%s" % KMI)

    print("安装 KernelSU 管理器（必须在 late-load 之前）...")
    install_manager(apk)

    print("执行 late-load ...")
    out = run_late_load()
    print(out.strip())
    time.sleep(3)

    if not verify():
        print("\n失败：请抓 `adb logcat -d -s ksud:*` 与 `su -c dmesg | tail`；"
              "若内核 panic，重启后重跑本脚本（换 slot）")
        return 1

    apply_netfix()

    print("\n成功：KernelSU 已在越狱模式下工作。")
    print("日常：重启 → run_w1w2.py 提权 → 本脚本；重启后所有内存改动消失。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
