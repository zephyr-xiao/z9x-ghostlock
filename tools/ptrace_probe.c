/* ptrace_probe.c — 确认 PTRACE_SETREGSET(NT_PRFPREG, len=0x210) 可用。
 *
 * fpr_set 在栈上有 0x210 字节缓冲区（sp+0x20），拷贝发生在权限/内容校验之前，
 * 只要返回 0 就说明整块 0x210 字节被拷到了内核栈。
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
  pid_t pid = fork();
  if (pid == 0) {
    ptrace(PTRACE_TRACEME, 0, 0, 0);
    raise(SIGSTOP);
    for (;;) pause();
    _exit(0);
  }
  if (pid < 0) {
    printf("fork errno=%d\n", errno);
    return 1;
  }
  int st = 0;
  if (waitpid(pid, &st, 0) < 0) {
    printf("waitpid errno=%d\n", errno);
    return 1;
  }
  printf("child stopped=%d sig=%d\n", WIFSTOPPED(st), WSTOPSIG(st));

  static unsigned char buf[0x210];
  memset(buf, 0, sizeof(buf));
  struct iovec iov = {.iov_base = buf, .iov_len = sizeof(buf)};
  errno = 0;
  long r = syscall(SYS_ptrace, PTRACE_SETREGSET, pid, 2 /*NT_PRFPREG*/, &iov);
  printf("SETREGSET len=0x210 ret=%ld errno=%d\n", r, errno);

  iov.iov_len = 0x208;
  errno = 0;
  r = syscall(SYS_ptrace, PTRACE_SETREGSET, pid, 2, &iov);
  printf("SETREGSET len=0x208 ret=%ld errno=%d\n", r, errno);

  iov.iov_len = 0x110;
  errno = 0;
  r = syscall(SYS_ptrace, PTRACE_SETREGSET, pid, 2, &iov);
  printf("SETREGSET len=0x110 ret=%ld errno=%d\n", r, errno);

  kill(pid, SIGKILL);
  return 0;
}
