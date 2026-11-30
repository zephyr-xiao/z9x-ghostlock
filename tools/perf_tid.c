/* perf_tid.c — 采样指定线程的全部寄存器（x0..x30/SP/PC），用于把 A 读出来。
 *
 * 用法: perf_tid <tid> <秒>
 *
 * 背景：预检卡住时 consumer 线程卡在 rt_mutex_adjust_prio_chain 的 retry 循环，
 * 链内的 `waiter` 指针（= 幽灵 A）会落在某个 callee-saved 寄存器里。
 * 采这个线程的 REGS_INTR 全寄存器就能直接读出 A 的绝对地址，
 * 不用再猜载体窗口。
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/perf_event.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifndef PERF_REG_ARM64_SP
#define PERF_REG_ARM64_SP 31
#endif
#define ARM64_REGS_ALL ((1ULL << 33) - 1) /* X0..X29, LR, SP, PC */

static int perf_open(struct perf_event_attr *a, pid_t pid, int cpu, int g,
                     unsigned long f) {
  return (int)syscall(__NR_perf_event_open, a, pid, cpu, g, f);
}

static long now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * 1000000000L + ts.tv_nsec;
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "usage: %s <tid> [seconds]\n", argv[0]);
    return 1;
  }
  pid_t tid = (pid_t)atoi(argv[1]);
  double seconds = (argc > 2) ? atof(argv[2]) : 2.0;
  uint64_t pc_lo = (argc > 3) ? strtoull(argv[3], NULL, 0) : 0;
  uint64_t pc_hi = (argc > 4) ? strtoull(argv[4], NULL, 0) : ~0ULL;
  long page = sysconf(_SC_PAGESIZE);
  int data_pages = 64;

  struct perf_event_attr attr;
  memset(&attr, 0, sizeof(attr));
  attr.size = sizeof(attr);
  attr.type = PERF_TYPE_HARDWARE;
  attr.config = PERF_COUNT_HW_CPU_CYCLES;
  attr.sample_period = 2000;
  attr.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TID | PERF_SAMPLE_REGS_INTR;
  attr.sample_regs_intr = ARM64_REGS_ALL;
  attr.exclude_user = 1;
  attr.exclude_kernel = 0;
  attr.disabled = 0;

  int fd = perf_open(&attr, tid, -1, -1, 0);
  if (fd < 0) {
    fprintf(stderr, "perf_event_open(tid=%d) failed errno=%d (%s)\n", tid, errno,
            strerror(errno));
    return 1;
  }
  size_t map_len = (size_t)(1 + data_pages) * (size_t)page;
  void *base = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (base == MAP_FAILED) {
    fprintf(stderr, "mmap failed errno=%d\n", errno);
    return 1;
  }
  struct perf_event_mmap_page *meta = (struct perf_event_mmap_page *)base;
  char *data = (char *)base + page;
  size_t data_size = map_len - (size_t)page;

  ioctl(fd, PERF_EVENT_IOC_RESET, 0);
  ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);

  /* 边采边解析：目标线程可能随时 panic 重启，必须把匹配的样本立刻落盘。 */
  long end = now_ns() + (long)(seconds * 1e9);
  int printed = 0;
  int sync_tick = 0;
  while (now_ns() < end) {
    __sync_synchronize();
    uint64_t head = meta->data_head;
    uint64_t tail = meta->data_tail;
    size_t used = (size_t)(head - tail);
    if (used > data_size) { tail = head - data_size; used = data_size; }
    size_t off = 0;
    while (off + sizeof(struct perf_event_header) <= used && printed < 200) {
      struct perf_event_header *h =
          (struct perf_event_header *)(data + ((tail + off) % data_size));
      if (h->size < sizeof(*h) || off + h->size > used) break;
      if (h->type == PERF_RECORD_SAMPLE) {
        char *p = (char *)h + sizeof(*h);
        char *hend = (char *)h + h->size;
        uint64_t ip = 0, abi = 0;
        if (p + 8 <= hend) { memcpy(&ip, p, 8); p += 8; }
        if (p + 8 <= hend) { p += 8; }
        if (p + 8 <= hend) { memcpy(&abi, p, 8); p += 8; }
        if (abi == PERF_SAMPLE_REGS_ABI_64) {
          uint64_t regs[33];
          int nr = 0;
          for (int i = 0; i < 33 && p + 8 <= hend; i++) {
            memcpy(&regs[i], p, 8);
            p += 8;
            nr++;
          }
          if (nr == 33 && ip >= pc_lo && ip < pc_hi) {
            printf("S ip=0x%llx", (unsigned long long)ip);
            for (int i = 0; i < 33; i++)
              if (regs[i] >= 0xffffff8000000000ULL)
                printf(" r%d=0x%llx", i, (unsigned long long)regs[i]);
            printf("\n");
            fflush(stdout);
            if (++sync_tick >= 5) { sync(); sync_tick = 0; }
            printed++;
          }
        }
      }
      off += h->size;
    }
    meta->data_tail = tail + off;
    usleep(20000);
  }
  printf("stream done printed=%d\n", printed);
  fflush(stdout);
  sync();
  close(fd);
  return 0;



}
