# evidence/ 说明

本目录是**设备现场证据**，不是「用本仓库二进制现在就能复现」的回归测试集。

| 文件 | 说明 |
| --- | --- |
| `z9x_profile.json` | 本机（5.10.246-gki-gf078fbf46bfa）的 kernel profile：全局符号偏移、task_struct/cred 字段偏移、执行参数。**与 `src/devices/pd2353/offsets.h` 一致**。 |
| `exp_sample_13h.txt` | 一条 vivo 内核崩溃记录（`/data/bbkpanic/exp_*.txt`）样本，展示 PC/LR 绝对地址与完整 backtrace——README §八「用 panic 记录对账 slide」的方法就是靠它。尾部 NUL 是该文件按 4096 字节整页写入的原始特征，未清理。 |
| `run6.log` | 早期运行日志。保留了其中一条关键现场：`page ... stores an even byte over selinux_state.initialized`，即 README §6.2 记录的「写入值破坏 initialized 导致 enforce 读回仍是 1」这一发现的最初证据。 |
| `ksu_lateload_success.txt` | KernelSU late-load 成功后的现场：`/proc/modules`、`getenforce`、`su -c id`。**这是本目录里唯一可直接用当前流程复现的验证点。** |

## 重要：日志来自更早的构建

`run6.log` 是作者在**更早版本的二进制**上跑出来的，输出格式（例如
`W1: SELinux attempt 1/15`、`label=ghostlock_oplus`）与当前 `src/` 构建
（输出 `pselect route setup attempt=`、`Write 1 attempt`、`label=ghostlock_oneplus`）
**不同**，不能逐行对照。

要得到与当前源码一致的日志，请用 `prebuilt/glk_scan` 或自己 `build.sh` 重编后
在设备上重跑。README §7.2 展示的成功日志是**格式示例**，同样不作为本目录留存记录。

## 已移除的早期日志

`r1.log` ~ `r4.log`、`run4.log`、`run5.log` 是更早阶段的失败运行记录（pselect /
MCAST 路由阶段，全部以 `Write 1 failed` 或截断结束），与当前构建无关，已从公开
副本中移除，避免误导。

## 隐私

本目录已脱敏：不含设备序列号 / Android ID / IMEI / MAC / BSSID / 内网 IP /
账号 / token，也不含任何手机截图。内核地址（`0xffff...`）是技术数据，非个人信息。
