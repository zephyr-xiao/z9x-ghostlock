#!/usr/bin/env bash
# 构建 glk_scan（GhostLock W1/W2 利用程序）。
#
# 用法（NDK 路径按本机环境给，不写死）：
#   NDK_CC=/path/to/toolchains/llvm/prebuilt/<host>/bin/aarch64-linux-android34-clang ./build.sh
#   或：NDK_ROOT=/path/to/ndk API=34 ./build.sh
#
# Windows Git Bash 下 NDK_CC 指向 .../aarch64-linux-android34-clang.cmd 也可以。
set -euo pipefail
cd "$(dirname "$0")"

if [ -z "${NDK_CC:-}" ] && [ -n "${NDK_ROOT:-}" ]; then
  API="${API:-34}"
  for host in windows-x86_64 linux-x86_64 darwin-x86_64; do
    cand="$NDK_ROOT/toolchains/llvm/prebuilt/$host/bin/aarch64-linux-android${API}-clang"
    if [ -x "$cand" ] || [ -f "$cand.cmd" ]; then
      NDK_CC="$cand"
      break
    fi
  done
fi
if [ -z "${NDK_CC:-}" ]; then
  echo "error: 需要设置 NDK_CC 或 NDK_ROOT（指向 aarch64-linux-android<API>-clang）" >&2
  echo "例: NDK_ROOT=/path/to/ndk API=34 $0" >&2
  exit 1
fi

SRCS="src/core/main.c src/core/util.c src/core/slide.c src/core/fops.c \
src/core/pipe_physrw.c src/core/root.c src/core/miniadb.c src/core/umh_root.c"

# shellcheck disable=SC2086
"$NDK_CC" -O2 -Wall -Wno-unused-parameter -Wno-sign-compare \
  -Wno-unused-function -Isrc/core -Isrc/devices \
  -DTARGET_CONFIG_H='"target.h"' -fPIE -pie -pthread \
  $SRCS -o prebuilt/glk_scan

echo "built: $(pwd)/prebuilt/glk_scan"
