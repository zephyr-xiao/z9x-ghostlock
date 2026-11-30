# iQOO Z9x 临时 root 工具箱 — 快速上手

> **⚠️ 免责声明**：本项目（含文档与代码）**由 AI 生成**，仅用于**作者个人手机**的
> 安全研究。涉及内核漏洞利用，可能导致 panic、崩溃循环甚至无法开机。请自行独立
> 验证，风险自负。详见 [README.md](README.md) 的免责声明一节。

完整技术记录见 [README.md](README.md)。

## 目录

| 路径 | 内容 |
| --- | --- |
| `src/` | 利用源码（`src/core` + `src/devices`） |
| `tools/` | 宿主机脚本与设备侧探针源码 |
| `prebuilt/` | 已编译好的设备二进制（`glk_scan`、`perf_ip`、`perf_leak`、`perf_tid`、`ptrace_probe`） |
| `evidence/` | 设备 profile（偏移）、panic 记录样本、运行日志 |
| `build.sh` | 构建 `glk_scan`（NDK 路径走 `NDK_CC`/`NDK_ROOT` 环境变量） |
| `run_limited.py` | 跑 Python 时的 5G 内存硬上限包装 |

## 构建

```bash
# Git Bash（Windows）示例；NDK 路径按本机给
export NDK_ROOT=/path/to/android-ndk-r27c
API=34 ./build.sh            # 生成 prebuilt/glk_scan
```

## 复现 W1（关 SELinux）

```bash
# 1) 每次重启后先测 slide（run_w1w2.py 会自动做）
# 2) 设备侧：
adb push prebuilt/glk_scan /data/local/tmp/glk_scan
adb shell chmod 755 /data/local/tmp/glk_scan
adb shell "cd /data/local/tmp && \
  GLK_SLIDE=0x... GLK_ZL_OFF=0x2d3a000 GLK_CARRIER=ptrace GLK_ZEROLOCK=1 \
  GLK_MCAST=1 GLK_MCAST_SCAN=4 GLK_PHASE=0x30,0x20,0x10,0x00 GLK_SLOT_BASE=45 \
  ./glk_scan --write1"
# 成功标志：w1 plant ... enforce_off=1 / W1 SUCCESS
```

## 复现 W1+W2（拿到 root shell）

宿主机一条命令：

```bash
python run_limited.py 5 python -I tools/run_w1w2.py 45 40 3
# 内部等价于设备侧：
#   GLK_MCAST_SCAN=5 GLK_W1_SLOT_BASE=45 GLK_SLOT_BASE=40 GLK_ZT_BASE=3
```

成功后 root shell 在设备本机 `127.0.0.1:31337`（只监听回环）：

```bash
adb forward tcp:31337 tcp:31337
# 用任意 TCP 客户端连 127.0.0.1:31337；或者
adb shell "nc 127.0.0.1 31337"
# 验证：Uid: 0 0 0 0；ls /data 可列
```

**临时性**：SELinux 与 cred 都是内存写，重启全部恢复；root shell 服务进程是
exploit 的子进程，父进程退出后由 init 收养，能一直用到重启。

## KernelSU 临时加载（可选，重启消失）

在 W1+W2 临时 root 就绪后：

```bash
KSU_DOWNLOAD_MIRROR=<镜像前缀> \
  python run_limited.py 5 python -I tools/ksu_lateload.py
```

脚本会：下载并校验 KernelSU → 安装管理器 → 通过 31337 root shell 执行
`ksud late-load --allow-shell --kmi android12-5.10` → 验证 `su -c id` → 补 SELinux
网络规则。

**必须处理 SELinux 断网**：late-load 重载策略会把 `network_peer_controls` 置 1，
本机 vivo 策略缺少 `allow ... unlabeled packet send`，导致所有出站包被拒（Wi-Fi
有 IP 但无互联网、移动数据同样不可用）。脚本会自动 `ksud sepolicy apply` 补规则，
并用网关 ICMP 探测；**规则不是每个 boot 都生效**，探不通会自动 `setenforce 0`
退回 Permissive 保网络。详见 README 的「late-load 断网根因」一节。

**KMI 必须手动传 `android12-5.10`**：本机 uname `5.10.246-gki-...` 不含 `androidNN`，
ksud 自动检测必失败。

## 关键前提 / 常见坑

1. **slide 每次重启都变**：用 `el0_sync+0x1b8`（设备偏移 `0x128b8`）锚点测，别用纯 IP 拟合。
2. **幽灵搭建约一半 boot 会卡死**（futex 丢唤醒/链内 spin → RCU stall）：失败就重跑。
3. **同一 boot 第二次运行必须换 `GLK_SLOT_BASE`**（45/40 → 35/30），否则 stale 树根会 hang。
4. **plant 之后到触发之前不能有任何 syscall**（会覆盖 waiter 的内核栈）。
5. **panic 重启不刷页缓存**：日志要宿主侧每 3s `sync; cat`，否则全 NUL。
6. `adb push` 常丢执行位：push 后必须 `chmod 755`。
7. **千万不要写 `empty_zero_page`**（全局共享零页）：链的 parent 写会把目标地址存进去，
   所有新匿名页都带着这个垃圾指针 → 开机后 zygote/ART 在 `LoadImage` 里 SIGSEGV
   崩溃循环（停在 logo）。伪 task 一律用 `__hyp_bss`（本仓库 W1/W2 已修）；
   万一踩到，**重启即恢复**（纯内存污染）。
8. **late-load 后网络全断**：KernelSU 把 `network_peer_controls` 置 1，SELinux 拒绝所有
   出站包。脚本会补 `allow domain unlabeled packet { send recv };` 并探测；
   **规则不是每个 boot 都生效**，无效时自动 `su -c setenforce 0` 退回 Permissive。

## 偏移只对本机构建有效

所有偏移、帧大小、符号地址**只对 `5.10.246-gki-gf078fbf46bfa`
（PD2353_A_14.0.14.16.W10）** 有效。换机型、换固件、换内核版本后**全部失效**，
硬套会直接 panic。换机型的推导方法见 README「内核镜像获取与几何推导方法」。
