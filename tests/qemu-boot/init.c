/* Minimal PID 1 for the QEMU-boot runtime CI job (see
 * .github/workflows/qemu-boot-test.yml) - actually boots a kernel,
 * insmod's av.ko, and confirms EICAR detection fires for real, unlike
 * build-matrix.yml's compile-only testing. No busybox, no shell -
 * just enough libc + a couple of direct syscalls to mount what's
 * needed, load the module, exec a clean file and an EICAR file, check
 * the results against dmesg, print one final PASS/FAIL line to the
 * serial console, and power off. Statically linked.
 *
 * See also cold_launcher.c (same directory) - a dedicated companion
 * binary this one execs partway through, as a regression test for
 * #87 (cold userspace pathname pages missed by the old syscall-entry
 * kprobe - see its own header comment, and av/main.c's
 * handler_pre_bprm_check()).
 *
 * All output goes through outmsg() (vsnprintf into a buffer + a raw
 * write(2) to fd 1) rather than stdio - printf()+fflush() was tried
 * first and its output never reached the serial console (kernel
 * printk output appeared fine; only userspace stdio output was
 * lost), for reasons not fully root-caused. write() sidesteps
 * whatever that was rather than chasing it further.
 *
 * Runs in one of three modes:
 *   - argv[1] == "--clean-marker": immediately exit(42). This is what
 *     gets exec'd as the "definitely not malicious" test case - no
 *     separate coreutils/busybox binary needed, we just re-exec
 *     ourselves.
 *   - argv[1] == "--self-unlink" / "--self-unlink-early" /
 *     "--self-rename" / "--self-move-unlink" / "--self-badexec-unlink":
 *     the child half of the self-delete cases, run from a copy of this
 *     binary - delete or replace a name, then linger (exit 43 if still
 *     alive). See the comments on each in main().
 *   - no args (PID 1): the actual init/test-runner logic below.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <linux/reboot.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
/* After <sys/mount.h>: it defines the MS_* flags as macros, which breaks
 * the enum in older glibc versions of that header. */
#include <linux/io_uring.h>

#define EICAR                                                                \
  "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

static void outmsg(const char *fmt, ...) {
  static char buf[65536];
  va_list ap;
  int n;

  va_start(ap, fmt);
  n = vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  if (n < 0)
    return;
  if ((size_t)n >= sizeof(buf))
    n = sizeof(buf) - 1;
  write(1, buf, (size_t)n);
}

static void die(const char *msg) __attribute__((noreturn));
static void die(const char *msg) {
  outmsg("QEMU_TEST: FAIL: %s: %s\n", msg, strerror(errno));
  sync();
  reboot(RB_POWER_OFF);
  _exit(1);
}

static void pass_and_poweroff(void) {
  outmsg("QEMU_TEST: PASS\n");
  sync();
  reboot(RB_POWER_OFF);
  _exit(0);
}

static void write_file(const char *path, const char *content) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0700);
  if (fd < 0)
    die("open for write");
  if (write(fd, content, strlen(content)) < 0)
    die("write");
  close(fd);
}

/* Runs `path` and reports how it terminated via *killed_by_sigkill /
 * *exited_cleanly. Blocks until it exits. `arg1`, if non-NULL, is
 * passed as argv[1] (used to re-exec /init itself with
 * --clean-marker). */
static void run_and_wait(const char *path, const char *arg1,
                         int *killed_by_sigkill, int *exited_cleanly,
                         int *exit_code) {
  pid_t pid = fork();
  int status;

  if (pid < 0)
    die("fork");

  if (pid == 0) {
    char *const argv[] = {(char *)path, (char *)arg1, NULL};

    /* Touch `path`'s first byte before exec, forcing its page
     * resident. Historically required: the old syscall-entry kprobe
     * copied the pathname in atomic context and silently skipped
     * execs whose pathname sat on a cold page (#87). The
     * security_bprm_check() hook no longer reads userspace memory, so
     * this is now only belt-and-braces for the primary checks. It is
     * deliberately NOT applied to cold_launcher.c's own internal exec,
     * which exists to exercise the untouched-page case (see main()'s
     * cold-pathname regression block). */
    {
      volatile char touch = path[0];
      (void)touch;
    }

    execv(path, argv);
    /* Only reached if execv itself failed (e.g. ENOEXEC for a
     * non-ELF/non-script file like eicar.com). The kill for a
     * malicious file is workqueue-deferred (async), so it can in
     * principle race against this process's own synchronous
     * failure-and-exit path. 1 second, not a token 100ms: matches
     * tests/test_detection.sh's own `sleep 1` for the identical
     * async-kill-vs-local-exit race on real hardware - no reason this
     * environment's workqueue would be reliably faster. */
    usleep(1000000);
    _exit(127);
  }

  if (waitpid(pid, &status, 0) < 0)
    die("waitpid");

  *killed_by_sigkill = WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
  *exited_cleanly = WIFEXITED(status);
  *exit_code = *exited_cleanly ? WEXITSTATUS(status) : -1;
}

/* Reads the full kernel log ring buffer via the same syslog(2)
 * mechanism `dmesg` uses - no /dev/kmsg or dmesg binary needed. */
static char *read_kernel_log(void) {
  static char buf[65536];
  int n;

  /* av.ko logs a kill right after sending the signal, so the target can be
   * reaped a moment before its line is there. */
  usleep(50 * 1000);
  n = syscall(SYS_syslog, /* SYSLOG_ACTION_READ_ALL */ 3, buf,
              sizeof(buf) - 1);
  if (n < 0)
    die("syslog(SYSLOG_ACTION_READ_ALL)");
  buf[n] = '\0';
  return buf;
}

/* ---- helpers for the self-delete correlation case ---- */

/* av.ko's test-only knob that parks each deferred exec work item before
 * it d_path()s and hashes the file (see av_toctou_test_delay_ms in
 * av/main.c). Used only by the unlinked-before-d_path() self-delete
 * cases, and reset to 0 right after them. */
#define TOCTOU_DELAY_PARAM "/sys/module/av/parameters/av_toctou_test_delay_ms"
/* av.ko's test-only knob that makes the exec identity skip its
 * dentry-pointer comparison, simulating a reclaimed script dentry (see
 * av_exec_ident_test_no_dentry in av/behavior.c). tmpfs pins every
 * dentry, so this is the only way the script cases below can reach the
 * by-value comparison. Set around those cases, reset right after. */
#define NO_DENTRY_PARAM "/sys/module/av/parameters/av_exec_ident_test_no_dentry"

/* Set an integer sysfs/module-param attribute. No O_CREAT/O_TRUNC: the
 * target is an existing kernel attribute, and a failure to open it is a
 * real error worth reporting distinctly - most likely av.ko was built
 * without the test-only knob, or sysfs was not mounted. */
static void write_param_int(const char *path, int val) {
  char buf[16];
  int fd = open(path, O_WRONLY);
  int n;

  if (fd < 0)
    die("open module param (av.ko without the toctou test knob?)");
  n = snprintf(buf, sizeof(buf), "%d", val);
  if (n < 0 || (size_t)n >= sizeof(buf)) {
    close(fd);
    die("format module param value");
  }
  if (write(fd, buf, (size_t)n) != n) {
    close(fd);
    die("write module param");
  }
  close(fd);
}

static void sleep_ms(long ms) {
  struct timespec ts = {.tv_sec = ms / 1000,
                        .tv_nsec = (ms % 1000) * 1000 * 1000L};

  nanosleep(&ts, NULL);
}

static void copy_file(const char *src, const char *dst) {
  char buf[65536];
  int in = open(src, O_RDONLY);
  int out;
  ssize_t n;

  if (in < 0)
    die("open copy source");
  out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0700);
  if (out < 0)
    die("open copy destination");
  while ((n = read(in, buf, sizeof(buf))) > 0) {
    if (write(out, buf, (size_t)n) != n)
      die("write copy destination");
  }
  if (n < 0)
    die("read copy source");
  close(in);
  close(out);
}

/* Waits up to timeout_ms for `pid`, SIGKILLing (and reaping) it if it
 * is still running then. *exit_code is -1 unless it exited normally;
 * *term_sig is 0 unless a signal ended it. A timeout reports the
 * timeout's own SIGKILL as -1/0 so it can't pass for a detection. */
static void wait_for_exit(pid_t pid, int timeout_ms, int *exit_code,
                          int *term_sig) {
  int status;
  int waited = 0;

  for (;;) {
    pid_t r = waitpid(pid, &status, WNOHANG);

    if (r < 0)
      die("waitpid");
    if (r == pid)
      break;
    if (waited >= timeout_ms) {
      kill(pid, SIGKILL);
      if (waitpid(pid, &status, 0) < 0)
        die("waitpid after timeout");
      *exit_code = -1;
      *term_sig = 0;
      return;
    }
    sleep_ms(50);
    waited += 50;
  }
  *exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  *term_sig = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
}

/* Execs `exec_path` (a copy of /init) as `exec_path mode arg2 [arg3]`
 * (the --self-* child modes, see main()), lets it act once av.ko has
 * recorded the exec (calling `on_record` first, if non-NULL and the
 * record was seen), and reports how it ended and the child's pid, for
 * matching its kill line. `recorded_path` is the d_path() av.ko logs
 * for the exec (symlinks followed, through the mount it was exec'd
 * via); its event=clean line for this pid is the signal that
 * av_behavior_record_exec() has run, since av_work_fn() records before
 * it logs. The kill decision does not depend on that record - the
 * identity it matches on is committed synchronously during execve() -
 * but waiting for it puts the deletion after the exec worker, the
 * ordering most cases are about. The line is ratelimited, so if it
 * never shows the case proceeds after SELF_DELETE_RECORD_WAIT_MS
 * anyway. Returns 1 if the child was SIGKILLed. */
#define SELF_DELETE_RECORD_WAIT_MS 5000
/* av_toctou_test_delay_ms for the unlinked-before-d_path() self-delete
 * cases: long enough that the child's own unlink (its first syscall
 * after exec) always beats the parked work item's d_path(), i.e. lands
 * before av.ko has recorded anything about the exec. */
#define SELF_DELETE_EARLY_DELAY_MS 500
/* Attempts per unlinked-before-d_path() case: the fixed delay makes
 * the "(deleted)" record overwhelmingly likely, but only that log line
 * proves the ordering, so a run without it is retried, never counted. */
#define SELF_DELETE_EARLY_ATTEMPTS 3
/* Set around a run_self_delete_case() call to chroot() the child (and
 * chdir() it to the new "/") before it execs: exec_path and the unlink
 * path are then spelled from inside that root. Cases R and S. */
static const char *sd_chroot_dir;

/* Whether dmesg has av.ko's SUCCESSFUL exec record for `path` and `pid`:
 * a line holding both "event=clean " and `path="<path>" pid=<pid> `. The
 * bare path/pid pair is not enough, since the exec worker also logs
 * failures (a hash error, say) with the same shape, and a case that goes
 * on to assert "not killed" must not pass on an exec av.ko never vetted.
 * Both clean variants (type=daemon, type=fail-open) have the shape;
 * the hash-error line does not carry event=clean. */
static int saw_clean_exec_record(const char *path, pid_t pid) {
  const char *log = read_kernel_log();
  char needle[256];
  const char *p = log;

  snprintf(needle, sizeof(needle), "path=\"%s\" pid=%d ", path, (int)pid);
  while ((p = strstr(p, needle)) != NULL) {
    const char *line = p;
    const char *clean;

    while (line > log && line[-1] != '\n')
      line--;
    clean = strstr(line, "event=clean ");
    if (clean && clean < p)
      return 1;
    p += strlen(needle);
  }
  return 0;
}

static int run_self_delete_case(const char *exec_path, const char *mode,
                                const char *arg2, const char *arg3,
                                const char *recorded_path,
                                void (*on_record)(void), int *exit_code,
                                int *term_sig, int *saw_record,
                                pid_t *child_pid) {
  int sync_fd[2];
  pid_t pid;
  int waited = 0;

  if (pipe(sync_fd) != 0)
    die("pipe(self-delete sync)");
  pid = fork();
  if (pid < 0)
    die("fork(self-delete)");
  if (pid == 0) {
    char *const cargv[] = {(char *)exec_path, (char *)mode, (char *)arg2,
                           (char *)arg3, NULL};

    close(sync_fd[1]);
    if (sync_fd[0] != 3) {
      if (dup2(sync_fd[0], 3) < 0)
        _exit(126);
      close(sync_fd[0]);
    }
    if (sd_chroot_dir && (chroot(sd_chroot_dir) != 0 || chdir("/") != 0))
      _exit(125);
    execv(exec_path, cargv);
    _exit(127);
  }
  close(sync_fd[0]);
  *child_pid = pid;

  *saw_record = 0;
  while (waited < SELF_DELETE_RECORD_WAIT_MS) {
    if (saw_clean_exec_record(recorded_path, pid)) {
      *saw_record = 1;
      break;
    }
    sleep_ms(50);
    waited += 50;
  }
  /* Between the record and the child's unlink: case G's retarget. */
  if (on_record && *saw_record)
    on_record();

  /* EPIPE means the child is already gone: in D/E the helper unlinks
   * its image before waiting on fd 3, so it is normally killed before
   * this write - a correct detection, judged by the wait and the
   * caller's assertions below like any other. (pid 1 never takes
   * SIGPIPE's default action, so the write returns the error rather
   * than killing init.) */
  if (write(sync_fd[1], "x", 1) != 1 && errno != EPIPE)
    die("write(self-delete sync)");
  close(sync_fd[1]);
  wait_for_exit(pid, 15000, exit_code, term_sig);
  return *term_sig == SIGKILL;
}

/* Whether dmesg has av.ko's behavioral kill line for `pid` with
 * `reason` ("self-deleting binary" or "self-overwriting binary"). By
 * pid, not path: the logged name is the exec-time d_path() when the
 * exec worker had recorded it, else the path within the filesystem
 * (dentry_path_raw()), and which one depends on timing. The trailing
 * newline keeps pid=2 from matching pid=28. */
static int saw_kill_reason(pid_t pid, const char *reason) {
  char needle[160];

  snprintf(needle, sizeof(needle),
           "reason=\"%s (possible dropper/backdoor)\" pid=%d\n", reason,
           (int)pid);
  return strstr(read_kernel_log(), needle) != NULL;
}

/* Case G's on_record hook: re-point /tmp/sd_ralias from /tmp/sd_real
 * to /tmp/sd_other after av.ko has recorded the exec through it. */
static void retarget_sd_ralias(void) {
  if (unlink("/tmp/sd_ralias") != 0)
    die("unlink /tmp/sd_ralias");
  if (symlink("/tmp/sd_other", "/tmp/sd_ralias") != 0)
    die("symlink /tmp/sd_ralias -> /tmp/sd_other");
}

/* Script case s4's on_record hook: put a different file where the
 * script was, once av.ko has recorded the exec. The name is the same,
 * the inode is not. */
static void replace_sd_script(void) {
  if (unlink("/tmp/sd_sc/s4") != 0)
    die("unlink /tmp/sd_sc/s4");
  write_file("/tmp/sd_sc/s4", "a different file at the same name\n");
}

/* Case X's on_record hook: move the image to /tmp/sd_xb/renamed, point
 * /tmp/sd_x/alias at /tmp/sd_xb, and put an unrelated "x" there. */
static void move_sd_x_image(void) {
  if (rename("/tmp/sd_xa/x", "/tmp/sd_xb/renamed") != 0)
    die("rename /tmp/sd_xa/x");
  if (unlink("/tmp/sd_x/alias") != 0)
    die("unlink /tmp/sd_x/alias");
  if (symlink("/tmp/sd_xb", "/tmp/sd_x/alias") != 0)
    die("symlink /tmp/sd_x/alias -> /tmp/sd_xb");
  write_file("/tmp/sd_xb/x", "not the executable\n");
}

/* ---- helpers for the unlink/rmdir/rename route cases ----
 *
 * av.ko must see a sensitive path removed or renamed whichever way the
 * call enters the kernel. Its former probes on the __x64_sys_* wrappers
 * missed io_uring and 32-bit calls everywhere, and rmdir(). Each case
 * forks a child that makes one call; the exec machinery is not involved. */

enum route { R_SYSCALL, R_IO_URING, R_COMPAT };
enum path_op { OP_UNLINK, OP_RMDIR, OP_RENAME, OP_WRITE };

static long neg_errno(long ret) { return ret < 0 ? -errno : ret; }

/* One io_uring request, with raw syscalls (no liburing here). Returns the
 * request's result, or -EPROTO if the ring itself did not work. */
static long uring_path_op(enum path_op op, int dfd, const char *a,
                          const char *b) {
  struct io_uring_params pr;
  struct io_uring_sqe *sqe;
  char *sq, *cq;
  unsigned int *tail;
  int fd;

  memset(&pr, 0, sizeof(pr));
  fd = (int)syscall(SYS_io_uring_setup, 1, &pr);
  if (fd < 0)
    return -EPROTO;
  sq = mmap(NULL, pr.sq_off.array + pr.sq_entries * sizeof(unsigned int),
            PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd,
            IORING_OFF_SQ_RING);
  cq = mmap(NULL, pr.cq_off.cqes + pr.cq_entries * sizeof(struct io_uring_cqe),
            PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd,
            IORING_OFF_CQ_RING);
  sqe = mmap(NULL, pr.sq_entries * sizeof(*sqe), PROT_READ | PROT_WRITE,
             MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQES);
  if (sq == MAP_FAILED || cq == MAP_FAILED || (void *)sqe == MAP_FAILED)
    return -EPROTO;

  memset(sqe, 0, sizeof(*sqe));
  sqe->fd = dfd;
  sqe->addr = (unsigned long)a;
  if (op == OP_RENAME) {
    sqe->opcode = IORING_OP_RENAMEAT;
    sqe->len = (unsigned int)AT_FDCWD;
    sqe->addr2 = (unsigned long)b;
  } else {
    sqe->opcode = IORING_OP_UNLINKAT;
    sqe->unlink_flags = op == OP_RMDIR ? AT_REMOVEDIR : 0;
  }
  *(unsigned int *)(sq + pr.sq_off.array) = 0;
  tail = (unsigned int *)(sq + pr.sq_off.tail);
  __atomic_store_n(tail, *tail + 1, __ATOMIC_RELEASE);
  if (syscall(SYS_io_uring_enter, fd, 1, 1, IORING_ENTER_GETEVENTS, NULL,
              0) != 1)
    return -EPROTO;
  if (__atomic_load_n((unsigned int *)(cq + pr.cq_off.tail),
                      __ATOMIC_ACQUIRE) == 0)
    return -EPROTO;
  return ((struct io_uring_cqe *)(cq + pr.cq_off.cqes))->res;
}

/* A 32-bit system call from this 64-bit process. Pointers must be below
 * 4 GiB, see low_copy(). */
static long int80(long nr, long a, long b) {
  long ret;

  __asm__ volatile("int $0x80"
                   : "=a"(ret)
                   : "a"(nr), "b"(a), "c"(b), "d"(0L)
                   : "memory", "cc", "r8", "r9", "r10", "r11");
  return (int)ret;
}

static char *low_copy(const char *str) {
  char *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);

  if (p == MAP_FAILED)
    _exit(44);
  strcpy(p, str);
  return p;
}

struct route_case {
  const char *what;
  enum route route;
  enum path_op op;
  int at; /* use the *at() form of the call */
  const char *a;
  const char *b;
  const char *dir;        /* open this and pass `a` relative to it */
  const char *chroot_dir; /* chroot here first */
  long want;              /* the call's result: 0 or -errno */
  int kill;               /* whether av.ko must kill the caller */
  int hide;               /* then rename the .ssh it is chrooted into, before
                           * av.ko's worker can look at it from outside */
};

static long do_route(const struct route_case *c) {
  int dfd = AT_FDCWD;

  if (c->hide) {
    struct route_case inner = *c;
    struct sched_param sp = {.sched_priority = 1};
    int rt = open("/tmp/rt", O_RDONLY | O_DIRECTORY);
    long ret;

    /* Real-time, so that on a one-CPU guest the worker has to wait. */
    if (rt < 0 || sched_setscheduler(0, SCHED_FIFO, &sp) != 0)
      _exit(44);
    inner.hide = 0;
    ret = do_route(&inner);
    if (syscall(SYS_renameat2, rt, ".ssh", rt, "other", RENAME_EXCHANGE) != 0)
      _exit(44);
    return ret;
  }
  if (c->chroot_dir && (chroot(c->chroot_dir) != 0 || chdir("/") != 0))
    _exit(44);
  if (c->dir) {
    dfd = open(c->dir, O_RDONLY | O_DIRECTORY);
    if (dfd < 0)
      _exit(44);
  }
  if (c->route == R_IO_URING)
    return uring_path_op(c->op, dfd, c->a, c->b);
  if (c->route == R_COMPAT) {
    /* The i386 numbers: unlink 10, rename 38, rmdir 40. */
    long nr = c->op == OP_UNLINK ? 10 : c->op == OP_RENAME ? 38 : 40;

    return int80(nr, (long)low_copy(c->a), c->b ? (long)low_copy(c->b) : 0);
  }
  if (c->op == OP_WRITE) {
    int fd = open(c->a, O_WRONLY);

    if (fd < 0)
      return -errno;
    close(fd);
    return 0;
  }
  /* syscall(), not the libc wrappers: which entry point is used is the
   * whole point. */
  if (c->op == OP_RENAME)
    return neg_errno(c->at ? syscall(SYS_renameat2, dfd, c->a, AT_FDCWD, c->b,
                                     0)
                           : syscall(SYS_rename, c->a, c->b));
  if (c->at)
    return neg_errno(syscall(SYS_unlinkat, dfd, c->a,
                             c->op == OP_RMDIR ? AT_REMOVEDIR : 0));
  return neg_errno(syscall(c->op == OP_RMDIR ? SYS_rmdir : SYS_unlink, c->a));
}

/* A filesystem of its own below the harmless chroot /tmp/rt, like a mounted
 * disk image. Seen from its root, its files are in /etc/sudoers.d; from
 * anywhere else they are not. */
#define IMG "/tmp/rt/mnt"

/* Starts one case and returns the child's pid. The fixtures are remade each
 * time, by PID 1, which av.ko never kills. */
static pid_t start_route_case(const struct route_case *c) {
  static const char *const files[] = {"/tmp/rt/.ssh/key", "/tmp/rt/.ssh/boot/x",
                                      "/tmp/rt/plain", "/tmp/rt/plain2",
                                      "/tmp/rt/plain3", "/tmp/rt/plain4",
                                      "/tmp/rt/plain5", "/tmp/rt/.ssh/proc/x",
                                      IMG "/etc/sudoers.d/a",
                                      IMG "/etc/sudoers.d/b",
                                      IMG "/etc/sudoers.d/c"};
  size_t i;
  pid_t pid;

  if ((mkdir("/tmp/rt", 0755) != 0 && errno != EEXIST) ||
      (mkdir("/tmp/rt/.ssh", 0755) != 0 && errno != EEXIST) ||
      (mkdir("/tmp/rt/.ssh/boot", 0755) != 0 && errno != EEXIST) ||
      (mkdir("/tmp/rt/.ssh/proc", 0755) != 0 && errno != EEXIST) ||
      (mkdir("/tmp/rt/.ssh/dir", 0755) != 0 && errno != EEXIST) ||
      (mkdir("/tmp/rt/dir", 0755) != 0 && errno != EEXIST) ||
      (mkdir("/tmp/rt/other", 0755) != 0 && errno != EEXIST) ||
      (symlink(".ssh", "/tmp/rt/alias") != 0 && errno != EEXIST))
    die("route case fixtures");
  if (mkdir(IMG, 0755) == 0) {
    if (mount("tmpfs", IMG, "tmpfs", 0, NULL) != 0 ||
        mkdir(IMG "/etc", 0755) != 0 ||
        mkdir(IMG "/etc/sudoers.d", 0755) != 0)
      die("route case image");
  } else if (errno != EEXIST) {
    die("route case image");
  }
  for (i = 0; i < sizeof(files) / sizeof(files[0]); i++)
    write_file(files[i], "x");

  pid = fork();
  if (pid < 0)
    die("fork(route case)");
  if (pid == 0) {
    if (do_route(c) != c->want)
      _exit(45);
    sleep_ms(1500); /* let the asynchronous kill land */
    _exit(43);
  }
  return pid;
}

/* Waits for a case's child; returns nonzero (having said why) if the case
 * failed. */
static int finish_route_case(const struct route_case *c, pid_t pid) {
  char needle[160], where[64] = "";
  int code, sig, logged, killed;

  wait_for_exit(pid, 15000, &code, &sig);
  killed = sig == SIGKILL;
  /* The renaming in a `hide` case is sensitive too, so there the path (as
   * seen from the root of the tmpfs on /tmp) tells the two kills apart. */
  if (c->hide && c->op == OP_RENAME)
    snprintf(where, sizeof(where), "path=\"/rt/.ssh%s\" ", c->b);
  snprintf(needle, sizeof(needle), "%sreason=\"%s\" pid=%d\n", where,
           c->op == OP_RENAME  ? "rename involving sensitive path"
           : c->op == OP_WRITE ? "write-intent open of sensitive path"
                              : "deletion of sensitive path",
           (int)pid);
  logged = strstr(read_kernel_log(), needle) != NULL;
  outmsg("QEMU_TEST: route case (%s) -> %s (exit=%d sig=%d)\n", c->what,
         killed ? "killed" : "not killed", code, sig);
  if (killed != c->kill || logged != c->kill || (!killed && code != 43)) {
    outmsg("QEMU_TEST: FAIL: route case (%s): expected %s; kill line %s, "
           "exit %d (43 = survived, 44 = setup broke, 45 = the call did not "
           "return %ld)\n",
           c->what, c->kill ? "a kill" : "no kill",
           logged ? "logged" : "not logged", code, c->want);
    return 1;
  }
  return 0;
}

/* ---- account tools ----
 *
 * The system's own account tools replace /etc/passwd and its siblings all the
 * time; that is logged. Anything else doing it is killed, and so is such a
 * tool when it touches something that is not an account file. */
#define AT_UPDATE "--account-update"   /* open, rename over and unlink */
#define AT_QUICK "--account-quick"     /* same, and exit before the worker runs */
#define AT_SUDOERS "--account-sudoers" /* an account file and /etc/sudoers */

static const struct account_case {
  const char *what;
  const char *image;
  mode_t mode;
  const char *arg;
  int shadowed; /* bind-mounted over the image in a namespace of its own */
  int kill;
} account_cases[] = {
    {"account tool", "/usr/sbin/useradd", 0755, AT_UPDATE, 0, 0},
    {"account tool in /usr/bin", "/usr/bin/passwd", 04755, AT_QUICK, 0, 0},
    {"account tool that exits at once", "/usr/sbin/usermod", 0755, AT_QUICK, 0,
     0},
    {"its name elsewhere", "/tmp/useradd", 0755, AT_UPDATE, 0, 1},
    {"another program in /usr/bin", "/usr/bin/other", 0755, AT_UPDATE, 0, 1},
    {"account tool anyone can change", "/usr/bin/chage", 0777, AT_UPDATE, 0, 1},
    {"another file mounted on an account tool", "/usr/sbin/userdel", 0755,
     AT_UPDATE, 1, 1},
    {"account tool and sudoers", "/usr/sbin/groupadd", 0755, AT_SUDOERS, 0, 1},
};

/* The child half, running as the copy. */
static void account_tool_child(const char *arg) {
  if (!strcmp(arg, AT_SUDOERS)) {
    if (rename("/etc/passwd+", "/etc/sudoers") != 0)
      _exit(45);
  } else {
    int fd = open("/etc/passwd", O_RDWR);

    if (fd < 0 || close(fd) != 0 ||
        rename("/etc/passwd+", "/etc/passwd") != 0 ||
        unlink("/etc/shadow-") != 0)
      _exit(45);
  }
  if (strcmp(arg, AT_QUICK))
    sleep_ms(1500); /* let the asynchronous kill land */
  _exit(43);
}

static int check_account_tools(void) {
  static const char *const reasons[] = {"write-intent open of sensitive path",
                                        "rename involving sensitive path",
                                        "deletion of sensitive path"};
  static const char *const dirs[] = {"/etc", "/usr", "/usr/bin", "/usr/sbin"};
  size_t i, j;
  int failed = 0;

  for (i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
    if (mkdir(dirs[i], 0755) != 0 && errno != EEXIST)
      die("account tool directories");
  }
  copy_file("/init", "/tmp/at_other");
  for (i = 0; i < sizeof(account_cases) / sizeof(account_cases[0]); i++) {
    const struct account_case *c = &account_cases[i];
    int code, sig, ok;
    pid_t pid;

    copy_file("/init", c->image);
    if (chmod(c->image, c->mode) != 0)
      die("chmod account tool");
    write_file("/etc/passwd", "x");
    write_file("/etc/passwd+", "x");
    write_file("/etc/shadow-", "x");
    pid = fork();
    if (pid < 0)
      die("fork(account tool)");
    if (pid == 0) {
      if (c->shadowed &&
          (unshare(CLONE_NEWNS) != 0 ||
           mount("/tmp/at_other", c->image, NULL, MS_BIND, NULL) != 0))
        _exit(44);
      execl(c->image, c->image, c->arg, (char *)NULL);
      _exit(44);
    }
    wait_for_exit(pid, 15000, &code, &sig);
    ok = c->kill ? sig == SIGKILL : code == 43 && sig == 0;
    /* A survivor did all three things, and each was logged as such. One that
     * exits at once can be gone before the worker gets to it. */
    for (j = 0; !c->kill && j < sizeof(reasons) / sizeof(reasons[0]); j++) {
      char needle[160];
      int waited = 0;

      snprintf(needle, sizeof(needle), "reason=\"%s\" pid=%d\n", reasons[j],
               (int)pid);
      while (!strstr(read_kernel_log(), needle) && waited < 1500) {
        sleep_ms(50);
        waited += 50;
      }
      if (!strstr(read_kernel_log(), needle)) {
        outmsg("QEMU_TEST: no log line for: %s\n", needle);
        ok = 0;
      }
    }
    if (!c->kill) {
      char tail[32];
      const char *line = read_kernel_log();

      snprintf(tail, sizeof(tail), " pid=%d\n", (int)pid);
      while ((line = strstr(line, "action=kill")) != NULL) {
        const char *end = strchr(line, '\n');
        size_t n = strlen(tail);

        if (end && end + 1 - line > (long)n && !strncmp(end + 1 - n, tail, n)) {
          outmsg("QEMU_TEST: a kill was logged for pid %d\n", (int)pid);
          ok = 0;
          break;
        }
        line++;
      }
    }
    outmsg("QEMU_TEST: account files (%s) -> exit=%d sig=%d\n", c->what, code,
           sig);
    if (!ok) {
      outmsg("QEMU_TEST: FAIL: account files (%s) should %s (43 = survived, "
             "44 = setup broke, 45 = a call failed)\n",
             c->what, c->kill ? "be killed" : "survive and be logged");
      failed = 1;
    }
  }
  return failed;
}

/* ---- write-intent open bursts ----
 *
 * Opening many existing files for writing is killed as a rapid
 * modification. Message queues are not files, and an unnamed temporary
 * file is a new one: bursts of those must survive. Each of these returns
 * nonzero when the call failed. */
#define OB_DIR "/tmp/ob"
#define OB_SSH OB_DIR "/.ssh"

static int ob_existing(int i) {
  char path[64];
  int fd;

  snprintf(path, sizeof(path), OB_DIR "/f%d", i);
  fd = open(path, O_WRONLY);
  return fd < 0 || close(fd) != 0;
}

static int ob_mqueue(int i) {
  struct mq_attr attr = {.mq_maxmsg = 1, .mq_msgsize = 1};
  char name[32];
  long fd;

  snprintf(name, sizeof(name), "obq%d", i);
  fd = syscall(SYS_mq_open, name, O_CREAT | O_RDWR, 0600, &attr);
  return fd < 0 || close((int)fd) != 0 || syscall(SYS_mq_unlink, name) != 0;
}

/* The two kinds of O_TMPFILE: without O_EXCL it can be given a name. */
static int ob_tmpfile(int i) {
  int fd = open(OB_DIR, O_TMPFILE | O_RDWR | (i % 2 ? O_EXCL : 0), 0600);

  return fd < 0 || close(fd) != 0;
}

/* Create a file, delete it, and open it again through /proc. O_EXCL, as
 * mkstemp() uses: without it, on a guest whose clock only moves once per
 * tick, creating and then deleting looks like deleting and recreating. */
static int ob_deleted(int i) {
  char path[64];
  int fd, again;

  snprintf(path, sizeof(path), OB_DIR "/d%d", i);
  fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0600);
  if (fd < 0 || unlink(path) != 0)
    return 1;
  snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
  again = open(path, O_WRONLY);
  return again < 0 || close(again) != 0 || close(fd) != 0;
}

static int ob_sensitive_tmpfile(int i) {
  int fd = open(OB_SSH, O_TMPFILE | O_RDWR, 0600);

  (void)i;
  return fd < 0 || close(fd) != 0;
}

static int check_open_bursts(void) {
  enum { BURST = 150 };
  static const struct {
    const char *name;
    int (*open_one)(int i);
    int count;
    const char *reason; /* NULL: must survive */
  } cases[] = {
      {"message queues", ob_mqueue, BURST, NULL},
      {"unnamed temporary files", ob_tmpfile, BURST, NULL},
      {"deleted files, reopened", ob_deleted, BURST, NULL},
      {"existing files", ob_existing, BURST,
       "rapid file modification (possible ransomware pattern)"},
      {"one unnamed file in .ssh", ob_sensitive_tmpfile, 1,
       "write-intent open of sensitive path"},
  };
  enum { N = sizeof(cases) / sizeof(cases[0]) };
  pid_t pids[N];
  char path[64];
  int i, failed = 0;

  if (mkdir(OB_DIR, 0755) != 0 || mkdir(OB_SSH, 0700) != 0)
    die("mkdir " OB_SSH);
  for (i = 0; i < BURST; i++) {
    snprintf(path, sizeof(path), OB_DIR "/f%d", i);
    write_file(path, "x");
  }
  for (i = 0; i < N; i++) {
    pids[i] = fork();
    if (pids[i] < 0)
      die("fork(open burst)");
    if (pids[i] == 0) {
      int j;

      for (j = 0; j < cases[i].count; j++) {
        if (cases[i].open_one(j))
          _exit(45);
      }
      sleep_ms(1500); /* let the asynchronous kill land */
      _exit(43);
    }
  }
  for (i = 0; i < N; i++) {
    int code, sig, ok;

    wait_for_exit(pids[i], 15000, &code, &sig);
    if (cases[i].reason) {
      char needle[160];

      snprintf(needle, sizeof(needle), "reason=\"%s\" pid=%d\n",
               cases[i].reason, (int)pids[i]);
      ok = sig == SIGKILL && strstr(read_kernel_log(), needle) != NULL;
    } else {
      ok = code == 43 && sig == 0;
    }
    outmsg("QEMU_TEST: open burst (%s) -> exit=%d sig=%d\n", cases[i].name,
           code, sig);
    if (!ok) {
      outmsg("QEMU_TEST: FAIL: open burst (%s) should %s (43 = survived, "
             "45 = a call failed)\n",
             cases[i].name, cases[i].reason ? "be killed" : "survive");
      failed = 1;
    }
  }
  return failed;
}

/* printk cuts a record off at 1024 bytes. A longer path must not push the
 * reason and the pid out of a detection's line: its middle is left out. */
static int check_long_path_case(void) {
  static char path[1400], want[600];
  const char *log = "";
  size_t n;
  int i, status;
  pid_t pid;

  strcpy(path, "/tmp/long");
  if (mkdir(path, 0755) != 0)
    die("mkdir /tmp/long");
  for (i = 0; i < 5; i++) {
    n = strlen(path);
    path[n] = '/';
    memset(path + n + 1, 'a' + i, 230);
    path[n + 231] = '\0';
    if (mkdir(path, 0755) != 0)
      die("mkdir long path");
  }
  strcat(path, "/x");
  write_file(path, EICAR);

  pid = fork();
  if (pid < 0)
    die("fork(long path case)");
  if (pid == 0) {
    execl(path, path, (char *)NULL);
    sleep(30); /* ENOEXEC: not a program, but av.ko has seen the exec */
    _exit(0);
  }
  if (waitpid(pid, &status, 0) != pid)
    die("waitpid(long path case)");

  n = strlen(path);
  snprintf(want, sizeof(want),
           "event=detected action=kill type=signature path=\"%.100s\\...%s\" "
           "reason=\"signature:EICAR-Test-File\" pid=%d dev=",
           path, path + n - 196, (int)pid);
  for (i = 0; i < 50; i++) {
    log = read_kernel_log();
    if (strstr(log, want))
      break;
    usleep(100 * 1000);
  }
  if (i < 50 && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL)
    return 0;
  outmsg("QEMU_TEST: FAIL: long path case: status 0x%x, expected a kill and "
         "this in the log: %s\n",
         status, want);
  return 1;
}

/* mq_unlink() reaches security_inode_unlink() without security_path_unlink().
 * Before the first real unlink, that must not make av.ko report the path hook
 * as dead. Run right after the module is loaded; returns nonzero on failure. */
static int check_no_false_dead_hook(void) {
  /* As small as possible: a few default-sized ones reach RLIMIT_MSGQUEUE. */
  struct mq_attr attr = {.mq_maxmsg = 1, .mq_msgsize = 1};
  int i;

  for (i = 0; i < 40; i++) {
    long fd = syscall(SYS_mq_open, "avq", O_CREAT | O_RDWR, 0600, &attr);

    if (fd < 0)
      die("mq_open (CONFIG_POSIX_MQUEUE)");
    close((int)fd);
    if (syscall(SYS_mq_unlink, "avq") != 0)
      die("mq_unlink");
  }
  if (strstr(read_kernel_log(), "never fires")) {
    outmsg("QEMU_TEST: FAIL: mq_unlink() alone made av.ko report a path hook "
           "as dead\n");
    return 1;
  }
  return 0;
}

/* An extension-append rename burst from a chroot whose root lies under a
 * "/.cache/" directory. Cache paths are exempt from the burst counter, but
 * the caller's own names have no such part, so it must be killed. */
static int check_chroot_rename_burst(void) {
#define BURST_ROOT "/tmp/.cache/rootfs"
  enum { BURST = 150 };
  char from[64], to[64], needle[128];
  int i, code, sig;
  pid_t pid;

  if ((mkdir("/tmp/.cache", 0755) != 0 && errno != EEXIST) ||
      (mkdir(BURST_ROOT, 0755) != 0 && errno != EEXIST))
    die("mkdir " BURST_ROOT);
  for (i = 0; i < BURST; i++) {
    snprintf(from, sizeof(from), BURST_ROOT "/f%d", i);
    write_file(from, "x");
  }
  pid = fork();
  if (pid < 0)
    die("fork(rename burst)");
  if (pid == 0) {
    if (chroot(BURST_ROOT) != 0 || chdir("/") != 0)
      _exit(44);
    for (i = 0; i < BURST; i++) {
      snprintf(from, sizeof(from), "/f%d", i);
      snprintf(to, sizeof(to), "/f%d.crypt", i);
      if (rename(from, to) != 0)
        _exit(45);
    }
    sleep_ms(1500); /* let the asynchronous kill land */
    _exit(43);
  }
  wait_for_exit(pid, 15000, &code, &sig);
  snprintf(needle, sizeof(needle), "encryption pass)\" pid=%d\n", (int)pid);
  outmsg("QEMU_TEST: chroot rename burst -> exit=%d sig=%d\n", code, sig);
  if (sig != SIGKILL || !strstr(read_kernel_log(), needle)) {
    outmsg("QEMU_TEST: FAIL: rename burst in a chroot under /.cache/ was not "
           "killed, or not for the burst (43 = survived)\n");
    return 1;
  }
  return 0;
#undef BURST_ROOT
}

/* ---- a second thread does it, not the thread group leader ----
 *
 * An execve() from such a thread takes over the leader's pid and drops the
 * thread's own, and a thread can also exit right after the call. A kill aimed
 * at the thread id then finds nobody, and the process gets away. */
#define FLAGGED_SCRIPT "/tmp/flagged"
#define FLAGGED_SCRIPT_TEXT "#!/init --await-kill\n"
#define FLAGGED_SCRIPT_SHA256                                                  \
  "aaf7a65a8f202c435ed030fc4493170f5d606b32261614a3310389d0b4ce6272"

static void *exec_thread(void *arg) {
  (void)arg;
  execl(FLAGGED_SCRIPT, FLAGGED_SCRIPT, (char *)NULL);
  _exit(45);
}

static void *write_and_exit_thread(void *arg) {
  struct sched_param sp = {.sched_priority = 1};

  (void)arg;
  /* So that on a one-CPU guest av.ko's worker runs only once this thread is
   * gone. */
  if (sched_setscheduler(0, SCHED_FIFO, &sp) != 0)
    _exit(44);
  if (open("/tmp/rt/.ssh/key", O_WRONLY) < 0)
    _exit(45);
  syscall(SYS_exit, 0); /* this thread only; _exit() is exit_group() */
  return NULL;
}

static int check_thread_case(const char *what, void *(*fn)(void *)) {
  int code, sig;
  pid_t pid = fork();

  if (pid < 0)
    die("fork(thread case)");
  if (pid == 0) {
    pthread_t t;

    if (pthread_create(&t, NULL, fn, NULL) != 0)
      _exit(44);
    sleep(5);
    _exit(43);
  }
  wait_for_exit(pid, 15000, &code, &sig);
  outmsg("QEMU_TEST: thread case (%s) -> exit=%d sig=%d\n", what, code, sig);
  if (sig != SIGKILL) {
    outmsg("QEMU_TEST: FAIL: thread case (%s) was not killed (43 = survived, "
           "44 = setup broke, 45 = the call failed)\n",
           what);
    return 1;
  }
  return 0;
}

static int check_thread_cases(void) {
  int i, failed;

  write_file(FLAGGED_SCRIPT, FLAGGED_SCRIPT_TEXT);
  write_file("/proc/kernel_av_signatures",
             "add sha256 " FLAGGED_SCRIPT_SHA256 " boot-test-script\n");
  /* Hold the verdict back until the exec is through. */
  write_param_int(TOCTOU_DELAY_PARAM, 500);
  failed = check_thread_case("exec of a flagged file", exec_thread);
  write_param_int(TOCTOU_DELAY_PARAM, 0);

  if ((mkdir("/tmp/rt", 0755) != 0 && errno != EEXIST) ||
      (mkdir("/tmp/rt/.ssh", 0755) != 0 && errno != EEXIST))
    die("thread case fixtures");
  write_file("/tmp/rt/.ssh/key", "x");
  /* With more CPUs it is a race against the worker, so more than once. */
  for (i = 0; i < 5; i++)
    failed |= check_thread_case("sensitive open, then the thread exits",
                                write_and_exit_thread);
  return failed;
}

/* The kernel log line holding `needle`, up to 5 s after the fact, copied to
 * `line`; returns 0 if there is none. */
static int find_log_line(const char *needle, char *line, size_t size) {
  int i;

  for (i = 0; i < 50; i++) {
    const char *log = read_kernel_log();
    const char *p = strstr(log, needle);

    if (p) {
      const char *start = p;

      while (start > log && start[-1] != '\n')
        start--;
      snprintf(line, size, "%.*s", (int)strcspn(start, "\n"), start);
      return 1;
    }
    usleep(100 * 1000);
  }
  return 0;
}

/* av.ko's verdict comes from a worker. A process that is gone by then cannot
 * be killed any more, but what it did must still be in the log, and not as a
 * kill. */
static int check_exited_cases(void) {
  char needle[160], line[1024];
  int i, status, gone = 0, failed = 0;
  pid_t pid;

  write_file("/tmp/eicar_gone.com", EICAR);
  /* The delay holds the verdict back while the process exits and is reaped,
   * but does not guarantee that order: on a slow machine the verdict can still
   * come first, and is then rightly logged as a kill. Only that is tried
   * again, with a longer delay. */
  for (i = 0; i < 3; i++) {
    write_param_int(TOCTOU_DELAY_PARAM, 500 << i);
    pid = fork();
    if (pid < 0)
      die("fork(exited case)");
    if (pid == 0) {
      execl("/tmp/eicar_gone.com", "/tmp/eicar_gone.com", (char *)NULL);
      _exit(0); /* ENOEXEC: not a program, but av.ko has seen the exec */
    }
    if (waitpid(pid, &status, 0) != pid)
      die("waitpid(exited case)");
    snprintf(needle, sizeof(needle), " pid=%d dev=", (int)pid);
    if (!find_log_line(needle, line, sizeof(line)))
      line[0] = '\0';
    if (!strstr(line, "event=detected action=kill type=signature "))
      break;
    outmsg("QEMU_TEST: exited case (exec): the verdict came before the "
           "process was reaped (delay %d ms)\n",
           500 << i);
  }
  write_param_int(TOCTOU_DELAY_PARAM, 0);
  outmsg("QEMU_TEST: exited case (exec): status 0x%x, log: %s\n", status,
         line);
  if (status != 0 ||
      !strstr(line, "event=detected action=none target=exited type=signature "
                    "path=\"/tmp/eicar_gone.com\"")) {
    outmsg("QEMU_TEST: FAIL: exited case (exec): expected a normal exit and "
           "an action=none target=exited line\n");
    failed = 1;
  }

  /* No way to hold this verdict back, so either side can win. */
  for (i = 0; i < 20; i++) {
    int killed, none;

    write_file("/tmp/rt/.ssh/key", "x");
    pid = fork();
    if (pid < 0)
      die("fork(exited case)");
    if (pid == 0)
      _exit(unlink("/tmp/rt/.ssh/key") != 0);
    if (waitpid(pid, &status, 0) != pid)
      die("waitpid(exited case)");
    snprintf(needle, sizeof(needle),
             "reason=\"deletion of sensitive path\" pid=%d", (int)pid);
    if (!find_log_line(needle, line, sizeof(line)))
      line[0] = '\0';
    killed = strstr(line, "action=kill") != NULL;
    none = strstr(line, "action=none") && strstr(line, " target=exited");
    gone += none;
    if (killed == none || (WIFEXITED(status) && WEXITSTATUS(status) != 0)) {
      outmsg("QEMU_TEST: FAIL: exited case (unlink %d): status 0x%x, log: %s\n",
             i, status, line);
      failed = 1;
    }
  }
  outmsg("QEMU_TEST: exited case (unlink): %d of 20 were gone before the "
         "verdict\n",
         gone);
  return failed;
}

int main(int argc, char *const argv[]) {
  if (argc > 1 && !strcmp(argv[1], "--clean-marker")) {
    _exit(42);
  }
  /* What FLAGGED_SCRIPT runs. */
  if (argc > 1 && !strcmp(argv[1], "--await-kill")) {
    sleep(5);
    _exit(43);
  }
  if (argc > 1 && (!strcmp(argv[1], AT_UPDATE) || !strcmp(argv[1], AT_QUICK) ||
                   !strcmp(argv[1], AT_SUDOERS)))
    account_tool_child(argv[1]);
  /* Child halves of the self-delete cases below, run as a COPY of this
   * binary. Each blocks until the parent writes one byte to fd 3 (it
   * does so once av.ko has recorded this exec), does its one deletion,
   * then lingers so the kernel's asynchronous self-delete kill has time
   * to land. Exit 43 means it was NOT killed; 44 (sync read), 45 (the
   * deletion failed) and 46 (an exec that should fail did not) mean the
   * helper itself broke.
   *
   * --self-unlink <path>: unlink(path). */
  if (argc > 2 && !strcmp(argv[1], "--self-unlink")) {
    char c;

    if (read(3, &c, 1) != 1)
      _exit(44);
    if (unlink(argv[2]) != 0)
      _exit(45);
    sleep(5);
    _exit(43);
  }
  /* --self-unlink-last: unlink(the LAST argument). For the script cases:
   * a script "#!<this binary> --self-unlink-last" run as
   * `script mode arg2 arg3` reaches main() as {this binary,
   * "--self-unlink-last", script, mode, arg2, arg3}, so the path to
   * delete is whatever the case passed last - the script itself, a hard
   * link to it, or anything else - while argv[2] is always the script. */
  if (argc > 2 && !strcmp(argv[1], "--self-unlink-last")) {
    char c;

    if (read(3, &c, 1) != 1)
      _exit(44);
    if (unlink(argv[argc - 1]) != 0)
      _exit(45);
    sleep(5);
    _exit(43);
  }
  /* --self-unlink-early <path>: unlink(path) (this image) straight
   * away, before waiting on fd 3, while av.ko's exec work item is parked
   * by av_toctou_test_delay_ms - so the deletion lands before av.ko has
   * recorded anything for this exec, and d_path() later renders it with
   * the " (deleted)" suffix. */
  if (argc > 2 && !strcmp(argv[1], "--self-unlink-early")) {
    char c;

    if (unlink(argv[2]) != 0)
      _exit(45);
    if (read(3, &c, 1) != 1)
      _exit(44);
    sleep(5);
    _exit(43);
  }
  /* --self-rename <from> <to>: rename(from, to), replacing <to>. */
  if (argc > 3 && !strcmp(argv[1], "--self-rename")) {
    char c;

    if (read(3, &c, 1) != 1)
      _exit(44);
    if (rename(argv[2], argv[3]) != 0)
      _exit(45);
    sleep(5);
    _exit(43);
  }
  /* --self-move-unlink <from> <to>: rename(from, to) onto a free name,
   * then unlink(to). */
  if (argc > 3 && !strcmp(argv[1], "--self-move-unlink")) {
    char c;

    if (read(3, &c, 1) != 1)
      _exit(44);
    if (rename(argv[2], argv[3]) != 0 || unlink(argv[3]) != 0)
      _exit(45);
    sleep(5);
    _exit(43);
  }
  /* --self-badexec-unlink <bad> <path>: execv(bad), which must fail
   * with ENOEXEC after the kernel has already opened and checked <bad>,
   * then unlink(path). */
  if (argc > 3 && !strcmp(argv[1], "--self-badexec-unlink")) {
    char *const bargv[] = {argv[2], NULL};
    char c;

    if (read(3, &c, 1) != 1)
      _exit(44);
    execv(argv[2], bargv);
    if (errno != ENOEXEC)
      _exit(46);
    if (unlink(argv[3]) != 0)
      _exit(45);
    sleep(5);
    _exit(43);
  }

  /* ---- pid 1 setup ---- */
  if (mount("proc", "/proc", "proc", 0, NULL) != 0)
    die("mount /proc");
  /* CONFIG_DEVTMPFS_MOUNT already auto-mounts /dev before init runs -
   * EBUSY here just means that already happened, not a real failure. */
  if (mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) != 0 && errno != EBUSY)
    die("mount /dev");
  if (mount("tmpfs", "/tmp", "tmpfs", 0, NULL) != 0)
    die("mount /tmp");
  /* For TOCTOU_DELAY_PARAM. The initramfs ships an empty /sys. */
  if (mount("sysfs", "/sys", "sysfs", 0, NULL) != 0 && errno != EBUSY)
    die("mount /sys");

  outmsg("QEMU_TEST: init started\n");

  /* ---- load av.ko (init_module(2) directly - no insmod binary) ---- */
  {
    int fd = open("/av.ko", O_RDONLY);
    struct stat st;
    void *image;

    if (fd < 0)
      die("open /av.ko");
    if (fstat(fd, &st) != 0)
      die("fstat /av.ko");
    /* st_size is attacker-influenced only in the sense that /av.ko comes
     * from the test initramfs we built ourselves, but validating it here
     * costs nothing and keeps a truncated/corrupt image from turning into
     * a huge malloc or a short read passed to init_module as if whole. */
    if (!S_ISREG(st.st_mode))
      die("/av.ko not a regular file");
    if (st.st_size <= 0 || st.st_size > (off_t)(32 * 1024 * 1024))
      die("/av.ko size out of bounds");
    image = malloc((size_t)st.st_size);
    if (!image)
      die("malloc for module image");
    {
      size_t remaining = (size_t)st.st_size;
      char *p = image;
      while (remaining > 0) {
        ssize_t n = read(fd, p, remaining);
        if (n < 0)
          die("read /av.ko");
        if (n == 0)
          die("read /av.ko: short read");
        p += n;
        remaining -= (size_t)n;
      }
    }
    close(fd);

    if (syscall(SYS_init_module, image, (unsigned long)st.st_size, "") != 0)
      die("init_module(av.ko)");
    free(image);
  }
  outmsg("QEMU_TEST: av.ko loaded\n");

  if (check_no_false_dead_hook()) {
    reboot(RB_POWER_OFF);
    return 1;
  }

  /* ---- clean-file check: exec ourselves with --clean-marker, must
   * exit(42) normally, not be killed ---- */
  {
    int killed, exited, code;
    run_and_wait("/init", "--clean-marker", &killed, &exited, &code);
    if (killed) {
      outmsg("QEMU_TEST: FAIL: clean-marker exec was killed (false "
             "positive)\n");
      reboot(RB_POWER_OFF);
      return 1;
    }
    if (!exited || code != 42) {
      outmsg("QEMU_TEST: FAIL: clean-marker exec exited unexpectedly "
             "(exited=%d code=%d)\n",
             exited, code);
      reboot(RB_POWER_OFF);
      return 1;
    }
  }
  outmsg("QEMU_TEST: clean-file check passed\n");

  /* ---- EICAR check: must be killed with SIGKILL, and dmesg must
   * show the structured detection line ---- */
  {
    int killed, exited, code;

    write_file("/tmp/eicar.com", EICAR);
    run_and_wait("/tmp/eicar.com", NULL, &killed, &exited, &code);

    if (!killed) {
      outmsg("QEMU_TEST: FAIL: EICAR exec was NOT killed by SIGKILL "
             "(exited=%d code=%d)\n",
             exited, code);
      outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
      reboot(RB_POWER_OFF);
      return 1;
    }

    {
      char *log = read_kernel_log();
      if (!strstr(log, "event=detected") || !strstr(log, "action=kill") ||
          !strstr(log, "type=signature") ||
          !strstr(log, "path=\"/tmp/eicar.com\"")) {
        outmsg("QEMU_TEST: FAIL: EICAR was killed but dmesg is missing the "
               "expected structured detection line\n");
        outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", log);
        reboot(RB_POWER_OFF);
        return 1;
      }
    }
  }
  outmsg("QEMU_TEST: EICAR detection check passed\n");

  if (check_long_path_case()) {
    outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
    reboot(RB_POWER_OFF);
    return 1;
  }
  outmsg("QEMU_TEST: long path check passed\n");

  if (check_thread_cases()) {
    outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
    reboot(RB_POWER_OFF);
    return 1;
  }
  outmsg("QEMU_TEST: thread check passed\n");
  if (check_exited_cases()) {
    outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
    reboot(RB_POWER_OFF);
    return 1;
  }
  outmsg("QEMU_TEST: exited process check passed\n");

  /* ---- regression case: cold-pathname exec (#87) ----
   * The old syscall-entry kprobe copied the pathname with
   * strncpy_from_user() in atomic context; a pathname on a
   * not-yet-resident page failed with -EFAULT and the exec went
   * unscanned. The hook now sits on security_bprm_check() and pins
   * bprm->file directly, so the kprobe never reads userspace memory.
   * cold_launcher.c is a separate binary so its embedded pathname
   * literal is genuinely untouched at exec time (see its header
   * comment). A kill is the expected outcome; anything else is a
   * FAIL. */
  {
    int killed, exited, code;

    write_file("/tmp/eicar_cold.com", EICAR);
    run_and_wait("/cold_launcher", NULL, &killed, &exited, &code);

    if (!killed) {
      /* code == 1 is cold_launcher.c's own `return 1` after its inner
       * execve() fails ENOEXEC without being killed - the #87 bypass
       * regressing. code == 127 is run_and_wait's OWN outer execv()
       * failing (/cold_launcher missing or broken in the initramfs). */
      outmsg("QEMU_TEST: FAIL: cold-pathname exec was NOT killed "
             "(exited=%d code=%d)%s\n",
             exited, code,
             (exited && code == 1) ? " - #87 bypass regressed"
                                   : " - /cold_launcher itself looks broken");
      outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
      reboot(RB_POWER_OFF);
      return 1;
    }
  }
  outmsg("QEMU_TEST: cold-pathname check passed\n");

  /* ---- regression cases: self-delete detection (#230) ----
   * av.ko kills a process that unlinks the directory entry it was
   * exec'd from, or renames another file over it. The decision is made
   * in kprobes on security_inode_unlink()/security_inode_rename(), by
   * comparing the dentry the kernel resolved for the deletion against
   * the one this process was exec'd from (see struct av_exec_ident in
   * av/behavior.c). It used to compare path strings, which every
   * spelling of the name the kernel resolves differently - directory
   * symlinks, "..", bind mounts, /proc/<pid>/cwd - could defeat in one
   * direction or the other; cases A-M and P below are each one of
   * those spellings.
   *
   * All of these wait until av.ko's exec worker has recorded the exec
   * before deleting. Kills must carry the expected reason; non-kills
   * must exit 43 (the helper ran and survived), so a broken helper
   * cannot pass for a correct non-kill. */
  {
    static const struct {
      const char *name;     /* /tmp/sd_real/<name> is the image */
      const char *exec;     /* the name it is exec'd by */
      const char *recorded; /* d_path() av.ko logs for it */
      const char *link;     /* hard link to make to the image, or NULL */
      const char *mode;
      const char *arg2, *arg3;
      const char *reason; /* expected kill reason, NULL = not killed */
      const char *survivor; /* must still exist afterwards, or NULL */
      const char *what;
    } cases[] = {
        {"a", "/tmp/sd_alias/a", "/tmp/sd_real/a", NULL, "--self-unlink",
         "/tmp/sd_alias/a", NULL, "self-deleting binary", NULL,
         "exec via dir symlink, unlink via it"},
        {"b", "/tmp/sd_alias/b", "/tmp/sd_real/b", NULL, "--self-unlink",
         "/tmp/sd_real/b", NULL, "self-deleting binary", NULL,
         "exec via dir symlink, unlink via real dir"},
        {"c", "/tmp/sd_alias/c", "/tmp/sd_real/c", NULL, "--self-unlink",
         "/tmp/sd_real/c_other", NULL, NULL, "/tmp/sd_real/c",
         "control: unlink an unrelated file"},
        {"i", "/tmp/sd_real/i", "/tmp/sd_real/i", NULL, "--self-unlink",
         "/tmp/sd_alias/i", NULL, "self-deleting binary", NULL,
         "exec via real dir, unlink via dir symlink"},
        {"j", "/tmp/sd_real/j", "/tmp/sd_real/j", NULL, "--self-unlink",
         "/proc/self/cwd/tmp/sd_real/j", NULL, "self-deleting binary", NULL,
         "unlink via /proc/self/cwd"},
        {"k", "/tmp/sd_real/k", "/tmp/sd_real/k", "/tmp/sd_real/k_link",
         "--self-unlink", "/tmp/sd_real/k_link", NULL, NULL,
         "/tmp/sd_real/k", "hard link: unlink the OTHER name"},
        {"l", "/tmp/sd_real/l", "/tmp/sd_real/l", "/tmp/sd_real/l_keep",
         "--self-unlink", "/tmp/sd_real/l", NULL, "self-deleting binary",
         "/tmp/sd_real/l_keep", "hard link: unlink the exec'd name"},
        {"m", "/tmp/sd_bind/m", "/tmp/sd_bind/m", NULL, "--self-unlink",
         "/tmp/sd_real/m", NULL, "self-deleting binary", NULL,
         "exec via bind mount, unlink via original"},
        {"n", "/tmp/sd_real/n", "/tmp/sd_real/n", NULL, "--self-rename",
         "/tmp/sd_real/n_decoy", "/tmp/sd_real/n", "self-overwriting binary",
         NULL, "rename a decoy over own image"},
        {"o", "/tmp/sd_real/o", "/tmp/sd_real/o", NULL, "--self-rename",
         "/tmp/sd_real/o_decoy", "/tmp/sd_real/o_other", NULL,
         "/tmp/sd_real/o", "control: rename a decoy over an unrelated file"},
        {"p", "/tmp/sd_real/p", "/tmp/sd_real/p", NULL, "--self-move-unlink",
         "/tmp/sd_real/p", "/tmp/sd_alias/p_moved", "self-deleting binary",
         NULL, "rename own image away, unlink the new name"},
        {"q", "/tmp/sd_real/q", "/tmp/sd_real/q", NULL,
         "--self-badexec-unlink", "/tmp/sd_real/q_bad", "/tmp/sd_real/q",
         "self-deleting binary", NULL,
         "failed execve() of another file, then unlink own image"},
    };
    int failed = 0;

    if (mkdir("/tmp/sd_real", 0755) != 0)
      die("mkdir /tmp/sd_real");
    if (symlink("/tmp/sd_real", "/tmp/sd_alias") != 0)
      die("symlink /tmp/sd_alias");
    if (mkdir("/tmp/sd_bind", 0755) != 0)
      die("mkdir /tmp/sd_bind");
    if (mount("/tmp/sd_real", "/tmp/sd_bind", NULL, MS_BIND, NULL) != 0)
      die("bind mount /tmp/sd_real on /tmp/sd_bind");
    write_file("/tmp/sd_real/c_other", "not the executable\n");
    write_file("/tmp/sd_real/n_decoy", "decoy\n");
    write_file("/tmp/sd_real/o_decoy", "decoy\n");
    write_file("/tmp/sd_real/o_other", "not the executable\n");
    /* No ELF magic, no "#!": every binfmt declines it with ENOEXEC,
     * after security_bprm_check() has already seen it. */
    write_file("/tmp/sd_real/q_bad", "not an executable format\n");

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
      char real[64];
      int code, sig, saw_record, killed;
      pid_t child;
      struct stat st;

      snprintf(real, sizeof(real), "/tmp/sd_real/%s", cases[i].name);
      copy_file("/init", real);
      if (cases[i].link && link(real, cases[i].link) != 0)
        die("link self-delete case image");
      killed = run_self_delete_case(cases[i].exec, cases[i].mode,
                                    cases[i].arg2, cases[i].arg3,
                                    cases[i].recorded, NULL, &code, &sig,
                                    &saw_record, &child);
      outmsg("QEMU_TEST: self-delete case %s (%s): exec %s, %s %s%s%s -> "
             "%s (exit=%d sig=%d, exec record %s)\n",
             cases[i].name, cases[i].what, cases[i].exec, cases[i].mode,
             cases[i].arg2, cases[i].arg3 ? " " : "",
             cases[i].arg3 ? cases[i].arg3 : "",
             killed ? "killed" : "not killed", code, sig,
             saw_record ? "seen" : "not seen in log");
      if (!saw_record) {
        /* Without the record the deletion may have run before the
         * exec worker - not the ordering these cases are about. */
        outmsg("QEMU_TEST: FAIL: self-delete case %s never logged its "
               "exec record\n",
               cases[i].name);
        failed = 1;
      } else if (killed != (cases[i].reason != NULL)) {
        outmsg("QEMU_TEST: FAIL: self-delete case %s expected %s\n",
               cases[i].name, cases[i].reason ? "a kill" : "no kill");
        failed = 1;
      } else if (!killed && code != 43) {
        outmsg("QEMU_TEST: FAIL: self-delete case %s exited %d, not 43 - "
               "the helper itself broke (44 = sync read, 45 = the "
               "deletion, 46 = exec did not fail with ENOEXEC)\n",
               cases[i].name, code);
        failed = 1;
      } else if (killed && !saw_kill_reason(child, cases[i].reason)) {
        outmsg("QEMU_TEST: FAIL: self-delete case %s was killed but dmesg "
               "has no reason=\"%s ...\" pid=%d line\n",
               cases[i].name, cases[i].reason, (int)child);
        failed = 1;
      } else if (cases[i].survivor && stat(cases[i].survivor, &st) != 0) {
        outmsg("QEMU_TEST: FAIL: self-delete case %s removed %s, which "
               "the case needs to survive\n",
               cases[i].name, cases[i].survivor);
        failed = 1;
      }
    }
    /* av.ko keeps the exec'd dentry only as a compared cookie, never a
     * reference: a held vfsmount would make this -EBUSY. That is all this
     * checks - umount() looks at the mount's reference count, so a leaked
     * dentry reference alone would still unmount. The exec worker's own
     * file reference is dropped just after it logs the record, so allow
     * it a moment. */
    if (!failed) {
      int tries = 0;

      while (umount2("/tmp/sd_bind", 0) != 0) {
        if (errno != EBUSY || ++tries >= 40) {
          outmsg("QEMU_TEST: FAIL: umount /tmp/sd_bind after the "
                 "self-delete cases: %s\n",
                 strerror(errno));
          failed = 1;
          break;
        }
        sleep_ms(50);
      }
    }
    /* D/E: the image unlinked as the child's first syscall, before
     * av.ko's exec worker has run at all - the knob parks it, and the
     * " (deleted)" suffix on its eventual record proves the unlink came
     * first (a run without it is retried, never counted). The identity
     * the unlink is matched against is committed during execve() itself
     * (security_bprm_committing_creds()), so this is still a kill. When
     * self-delete matching compared path strings recorded by that
     * worker, this ordering had to be handled separately (CodeRabbit on
     * #110).
     *
     *   D: exec via the dir symlink, unlink via it    -> killed
     *   E: exec via the dir symlink, unlink via real dir -> killed */
    if (!failed) {
      static const struct {
        const char *name;
        const char *unlink;
      } early[] = {
          {"d", "/tmp/sd_alias/d"},
          {"e", "/tmp/sd_real/e"},
      };

      write_param_int(TOCTOU_DELAY_PARAM, SELF_DELETE_EARLY_DELAY_MS);
      for (size_t i = 0; i < sizeof(early) / sizeof(early[0]); i++) {
        char real[64], alias[64], recorded[80];
        int code, sig, saw_record, killed;
        pid_t child;

        snprintf(real, sizeof(real), "/tmp/sd_real/%s", early[i].name);
        snprintf(alias, sizeof(alias), "/tmp/sd_alias/%s", early[i].name);
        snprintf(recorded, sizeof(recorded), "%s (deleted)", real);
        for (int attempt = 0; attempt < SELF_DELETE_EARLY_ATTEMPTS;
             attempt++) {
          copy_file("/init", real);
          killed = run_self_delete_case(alias, "--self-unlink-early",
                                        early[i].unlink, NULL, recorded, NULL,
                                        &code, &sig, &saw_record, &child);
          if (saw_record)
            break;
          outmsg("QEMU_TEST: self-delete case %s attempt %d: no \"%s\" "
                 "record, retrying\n",
                 early[i].name, attempt + 1, recorded);
        }
        outmsg("QEMU_TEST: self-delete case %s (unlinked before the exec "
               "worker ran): exec %s, unlink %s -> %s (exit=%d sig=%d, "
               "\"(deleted)\" record %s)\n",
               early[i].name, alias, early[i].unlink,
               killed ? "killed" : "not killed", code, sig,
               saw_record ? "seen" : "not seen in log");
        if (!saw_record) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s never logged the "
                 "\"%s\" record in %d attempts - the unlink-before-record "
                 "ordering it tests was not reached\n",
                 early[i].name, recorded, SELF_DELETE_EARLY_ATTEMPTS);
          failed = 1;
        } else if (!killed) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s expected a kill%s\n",
                 early[i].name,
                 code == 45 ? " (helper's unlink failed)" : "");
          failed = 1;
        } else if (!saw_kill_reason(child, "self-deleting binary")) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s was killed but dmesg "
                 "has no reason=\"self-deleting binary ...\" pid=%d line\n",
                 early[i].name, (int)child);
          failed = 1;
        }
      }
      write_param_int(TOCTOU_DELAY_PARAM, 0);
    }
    /* F: exec through a symlink to the FILE (/tmp/sd_flink/f ->
     * /tmp/sd_real/f, /tmp/sd_flink a real directory), then unlink that
     * symlink -> NOT killed: it removes the symlink, not the image. A
     * path-string match on "same final name" killed here (CodeRabbit on
     * x86 #229); the symlink's own dentry never matches the image's. */
    if (!failed) {
      int code, sig, saw_record, killed;
      pid_t child;

      if (mkdir("/tmp/sd_flink", 0755) != 0)
        die("mkdir /tmp/sd_flink");
      copy_file("/init", "/tmp/sd_real/f");
      if (symlink("/tmp/sd_real/f", "/tmp/sd_flink/f") != 0)
        die("symlink /tmp/sd_flink/f");
      killed = run_self_delete_case("/tmp/sd_flink/f", "--self-unlink",
                                    "/tmp/sd_flink/f", NULL, "/tmp/sd_real/f",
                                    NULL, &code, &sig, &saw_record, &child);
      outmsg("QEMU_TEST: self-delete case f (file symlink, same name): "
             "exec /tmp/sd_flink/f, unlink /tmp/sd_flink/f -> %s "
             "(exit=%d sig=%d, exec record %s)\n",
             killed ? "killed" : "not killed", code, sig,
             saw_record ? "seen" : "not seen in log");
      if (!saw_record || killed || code != 43) {
        outmsg("QEMU_TEST: FAIL: self-delete case f expected a seen exec "
               "record, no kill and exit 43 (44 = sync read, 45 = "
               "unlink)\n");
        failed = 1;
      }
    }
    /* G: exec through a directory alias, then point the alias somewhere
     * else before unlinking through it -> NOT killed. /tmp/sd_ralias ->
     * /tmp/sd_real at exec; once the record exists the parent re-points
     * the alias at /tmp/sd_other, which holds its own "g", and the
     * child's unlink removes that one. The unlink spelling is the same
     * as the exec's, which a path-string match killed on (CodeRabbit on
     * #229); the dentry it resolves to now is a different one. */
    if (!failed) {
      int code, sig, saw_record, killed;
      pid_t child;
      struct stat st;

      if (mkdir("/tmp/sd_other", 0755) != 0)
        die("mkdir /tmp/sd_other");
      if (symlink("/tmp/sd_real", "/tmp/sd_ralias") != 0)
        die("symlink /tmp/sd_ralias");
      copy_file("/init", "/tmp/sd_real/g");
      copy_file("/init", "/tmp/sd_other/g");
      killed = run_self_delete_case("/tmp/sd_ralias/g", "--self-unlink",
                                    "/tmp/sd_ralias/g", NULL,
                                    "/tmp/sd_real/g", retarget_sd_ralias,
                                    &code, &sig, &saw_record, &child);
      outmsg("QEMU_TEST: self-delete case g (alias retargeted after exec): "
             "exec /tmp/sd_ralias/g, alias -> /tmp/sd_other, unlink "
             "/tmp/sd_ralias/g -> %s (exit=%d sig=%d, exec record %s)\n",
             killed ? "killed" : "not killed", code, sig,
             saw_record ? "seen" : "not seen in log");
      if (!saw_record || killed || code != 43) {
        outmsg("QEMU_TEST: FAIL: self-delete case g expected a seen exec "
               "record, no kill and exit 43 (44 = sync read, 45 = "
               "unlink)\n");
        failed = 1;
      } else if (stat("/tmp/sd_real/g", &st) != 0 ||
                 stat("/tmp/sd_other/g", &st) == 0) {
        outmsg("QEMU_TEST: FAIL: self-delete case g's unlink did not "
               "remove /tmp/sd_other/g and leave /tmp/sd_real/g - the "
               "retarget did not take effect\n");
        failed = 1;
      }
    }
    /* H: exec through a directory symlink, then unlink through that
     * symlink followed by ".." -> NOT killed. /tmp/sd_hx/link ->
     * /tmp/sd_hy/sub; the child execs /tmp/sd_hx/link/h and unlinks
     * /tmp/sd_hx/link/../link/h. That collapses lexically to the exec's
     * own spelling, but the kernel follows the link before the "..", so
     * the unlink removes /tmp/sd_hy/link/h and the image is untouched
     * (CodeRabbit on x86 #229). */
    if (!failed) {
      int code, sig, saw_record, killed;
      pid_t child;
      struct stat st;

      if (mkdir("/tmp/sd_hx", 0755) != 0 || mkdir("/tmp/sd_hy", 0755) != 0 ||
          mkdir("/tmp/sd_hy/sub", 0755) != 0 ||
          mkdir("/tmp/sd_hy/link", 0755) != 0)
        die("mkdir case h dirs");
      if (symlink("/tmp/sd_hy/sub", "/tmp/sd_hx/link") != 0)
        die("symlink /tmp/sd_hx/link");
      copy_file("/init", "/tmp/sd_hy/sub/h");
      copy_file("/init", "/tmp/sd_hy/link/h");
      killed = run_self_delete_case(
          "/tmp/sd_hx/link/h", "--self-unlink", "/tmp/sd_hx/link/../link/h",
          NULL, "/tmp/sd_hy/sub/h", NULL, &code, &sig, &saw_record, &child);
      outmsg("QEMU_TEST: self-delete case h (\"..\" after a dir symlink): "
             "exec /tmp/sd_hx/link/h, unlink /tmp/sd_hx/link/../link/h -> "
             "%s (exit=%d sig=%d, exec record %s)\n",
             killed ? "killed" : "not killed", code, sig,
             saw_record ? "seen" : "not seen in log");
      if (!saw_record || killed || code != 43) {
        outmsg("QEMU_TEST: FAIL: self-delete case h expected a seen exec "
               "record, no kill and exit 43 (44 = sync read, 45 = "
               "unlink)\n");
        failed = 1;
      } else if (stat("/tmp/sd_hy/sub/h", &st) != 0 ||
                 stat("/tmp/sd_hy/link/h", &st) == 0) {
        outmsg("QEMU_TEST: FAIL: self-delete case h's unlink did not "
               "remove /tmp/sd_hy/link/h and leave /tmp/sd_hy/sub/h - the "
               "\"..\" did not resolve physically\n");
        failed = 1;
      }
    }
    /* R/S: a chroot()ed task (CodeRabbit on x86 #229). Root
     * /tmp/sd_j, inside which /tmp/sd_j/alias -> real, so the task's
     * own "/tmp/sd_j/alias/<x>" is the host's
     * /tmp/sd_j/tmp/sd_j/real/<x> - the image. The host's
     * /tmp/sd_j/alias/<x>, the task's "/alias/<x>", is a different
     * file. Each child execs "/tmp/sd_j/alias/<x>" from inside the
     * chroot and unlinks relative to its "/".
     *
     *   R: unlink "alias/r" -> the unrelated host /tmp/sd_j/alias/r ->
     *      NOT killed.
     *   S: unlink "tmp/sd_j/alias/s" -> the image -> killed.
     *
     * #229's path-string keys needed the task's root to tell these
     * apart. Matching the dentry the kernel resolved for the unlink
     * doesn't depend on any spelling, so the root no longer matters. */
    if (!failed) {
      static const struct {
        const char *name, *unlink, *survivor, *gone;
        int expect_kill;
      } jc[] = {
          {"r", "alias/r", "/tmp/sd_j/tmp/sd_j/real/r", "/tmp/sd_j/alias/r",
           0},
          {"s", "tmp/sd_j/alias/s", NULL, "/tmp/sd_j/tmp/sd_j/real/s", 1},
      };

      if (mkdir("/tmp/sd_j", 0755) != 0 || mkdir("/tmp/sd_j/alias", 0755) != 0 ||
          mkdir("/tmp/sd_j/tmp", 0755) != 0 ||
          mkdir("/tmp/sd_j/tmp/sd_j", 0755) != 0 ||
          mkdir("/tmp/sd_j/tmp/sd_j/real", 0755) != 0)
        die("mkdir case r/s dirs");
      if (symlink("real", "/tmp/sd_j/tmp/sd_j/alias") != 0)
        die("symlink /tmp/sd_j/tmp/sd_j/alias");
      for (size_t i = 0; i < sizeof(jc) / sizeof(jc[0]) && !failed; i++) {
        char image[64], exec_in[64], unrelated[64];
        int code, sig, saw_record, killed;
        pid_t child;
        struct stat st;

        snprintf(image, sizeof(image), "/tmp/sd_j/tmp/sd_j/real/%s",
                 jc[i].name);
        snprintf(exec_in, sizeof(exec_in), "/tmp/sd_j/alias/%s", jc[i].name);
        snprintf(unrelated, sizeof(unrelated), "/tmp/sd_j/alias/%s",
                 jc[i].name);
        copy_file("/init", image);
        write_file(unrelated, "not the executable\n");
        sd_chroot_dir = "/tmp/sd_j";
        killed = run_self_delete_case(exec_in, "--self-unlink", jc[i].unlink,
                                      NULL, image, NULL, &code, &sig,
                                      &saw_record, &child);
        sd_chroot_dir = NULL;
        outmsg("QEMU_TEST: self-delete case %s (chroot /tmp/sd_j): exec "
               "%s, unlink %s -> %s (exit=%d sig=%d, exec record %s)\n",
               jc[i].name, exec_in, jc[i].unlink,
               killed ? "killed" : "not killed", code, sig,
               saw_record ? "seen" : "not seen in log");
        if (!saw_record || killed != jc[i].expect_kill) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s expected a seen exec "
                 "record and %s\n",
                 jc[i].name, jc[i].expect_kill ? "a kill" : "no kill");
          failed = 1;
        } else if (!killed && code != 43) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s exited %d, not 43 "
                 "(44 = sync read, 45 = unlink, 125 = chroot)\n",
                 jc[i].name, code);
          failed = 1;
        } else if (killed && !saw_kill_reason(child, "self-deleting binary")) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s was killed but dmesg "
                 "has no reason=\"self-deleting binary ...\" pid=%d line\n",
                 jc[i].name, (int)child);
          failed = 1;
        } else if ((jc[i].survivor && stat(jc[i].survivor, &st) != 0) ||
                   stat(jc[i].gone, &st) == 0) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s's unlink did not "
                 "remove %s%s%s\n",
                 jc[i].name, jc[i].gone,
                 jc[i].survivor ? " and leave " : "",
                 jc[i].survivor ? jc[i].survivor : "");
          failed = 1;
        }
      }
    }
    /* T/U: exec spellings whose lexical key used to be dropped
     * (CodeRabbit on x86 #229). Both must be killed.
     *
     *   T: ".." in the EXEC spelling (case H has it in the unlink).
     *      /tmp/sd_tx/link -> /tmp/sd_ty/sub, so an exec of
     *      /tmp/sd_tx/link/../t runs /tmp/sd_ty/t. The key was checked
     *      collapsed, as /tmp/sd_tx/t, whose directory is not the
     *      image's, and dropped; unlinking the same spelling then
     *      matched neither key.
     *   U: chroot /tmp/sd_u, inside which /tmp/sd_u -> "..", i.e. the
     *      task's own "/". Exec "tmp/sd_u/u" from "/" runs the host's
     *      /tmp/sd_u/u. Its canonical name equals the task-rooted key,
     *      so the key was dropped as redundant, but the unlink of
     *      "tmp/sd_u/u" is /tmp/sd_u/tmp/sd_u/u as this side spells
     *      it, and only the key matches it.
     *
     * Those were #229's path-string keys. Matching the dentry the
     * kernel resolved for the unlink is spelling- and root-independent,
     * so here they just pin that down. */
    if (!failed) {
      static const struct {
        const char *name, *chroot_dir, *exec, *image, *unlink;
      } kc[] = {
          {"t", NULL, "/tmp/sd_tx/link/../t", "/tmp/sd_ty/t",
           "/tmp/sd_tx/link/../t"},
          {"u", "/tmp/sd_u", "tmp/sd_u/u", "/tmp/sd_u/u", "tmp/sd_u/u"},
      };

      if (mkdir("/tmp/sd_tx", 0755) != 0 || mkdir("/tmp/sd_ty", 0755) != 0 ||
          mkdir("/tmp/sd_ty/sub", 0755) != 0 ||
          mkdir("/tmp/sd_u", 0755) != 0 || mkdir("/tmp/sd_u/tmp", 0755) != 0)
        die("mkdir case t/u dirs");
      if (symlink("/tmp/sd_ty/sub", "/tmp/sd_tx/link") != 0)
        die("symlink /tmp/sd_tx/link");
      if (symlink("..", "/tmp/sd_u/tmp/sd_u") != 0)
        die("symlink /tmp/sd_u/tmp/sd_u");
      for (size_t i = 0; i < sizeof(kc) / sizeof(kc[0]) && !failed; i++) {
        int code, sig, saw_record, killed;
        struct stat st;
        pid_t child;

        copy_file("/init", kc[i].image);
        sd_chroot_dir = kc[i].chroot_dir;
        killed = run_self_delete_case(kc[i].exec, "--self-unlink",
                                      kc[i].unlink, NULL, kc[i].image, NULL,
                                      &code, &sig, &saw_record, &child);
        sd_chroot_dir = NULL;
        outmsg("QEMU_TEST: self-delete case %s%s%s%s: exec %s, unlink %s "
               "-> %s (exit=%d sig=%d, exec record %s)\n",
               kc[i].name, kc[i].chroot_dir ? " (chroot " : "",
               kc[i].chroot_dir ? kc[i].chroot_dir : "",
               kc[i].chroot_dir ? ")" : "", kc[i].exec, kc[i].unlink,
               killed ? "killed" : "not killed", code, sig,
               saw_record ? "seen" : "not seen in log");
        if (!saw_record || !killed) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s expected a seen exec "
                 "record and a kill%s\n",
                 kc[i].name,
                 code == 45 ? " (helper's unlink failed)"
                 : code == 125 ? " (chroot failed)"
                               : "");
          failed = 1;
        } else if (!saw_kill_reason(child, "self-deleting binary")) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s was killed but dmesg "
                 "has no reason=\"self-deleting binary ...\" pid=%d line\n",
                 kc[i].name, (int)child);
          failed = 1;
        } else if (stat(kc[i].image, &st) == 0) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s's unlink did not "
                 "remove %s\n",
                 kc[i].name, kc[i].image);
          failed = 1;
        }
      }
    }
    /* V/W: absolute unlinks from inside a chroot (CodeRabbit on arm64
     * #134). Root /tmp/sd_v; each child execs its own "/<x>", the
     * host's /tmp/sd_v/<x>, whose d_path() key is "/tmp/sd_v/<x>".
     *
     *   V: unlink "/tmp/sd_v/v", the host's /tmp/sd_v/tmp/sd_v/v - an
     *      unrelated file whose spelling equals the exec's d_path()
     *      -> NOT killed. #229's string comparison had to be taught
     *      this; matching the exec'd dentry gets it by construction.
     *   W: unlink "/w", its own image -> killed. */
    if (!failed) {
      static const struct {
        const char *name, *exec, *unlink, *survivor, *gone;
        int expect_kill;
      } vc[] = {
          {"v", "/v", "/tmp/sd_v/v", "/tmp/sd_v/v", "/tmp/sd_v/tmp/sd_v/v",
           0},
          {"w", "/w", "/w", NULL, "/tmp/sd_v/w", 1},
      };

      if (mkdir("/tmp/sd_v", 0755) != 0 || mkdir("/tmp/sd_v/tmp", 0755) != 0 ||
          mkdir("/tmp/sd_v/tmp/sd_v", 0755) != 0)
        die("mkdir case v/w dirs");
      for (size_t i = 0; i < sizeof(vc) / sizeof(vc[0]) && !failed; i++) {
        char image[64];
        int code, sig, saw_record, killed;
        struct stat st;
        pid_t child;

        snprintf(image, sizeof(image), "/tmp/sd_v/%s", vc[i].name);
        copy_file("/init", image);
        if (!vc[i].expect_kill)
          write_file(vc[i].gone, "not the executable\n");
        sd_chroot_dir = "/tmp/sd_v";
        killed = run_self_delete_case(vc[i].exec, "--self-unlink",
                                      vc[i].unlink, NULL, image, NULL, &code,
                                      &sig, &saw_record, &child);
        sd_chroot_dir = NULL;
        outmsg("QEMU_TEST: self-delete case %s (chroot /tmp/sd_v): exec %s, "
               "unlink %s -> %s (exit=%d sig=%d, exec record %s)\n",
               vc[i].name, vc[i].exec, vc[i].unlink,
               killed ? "killed" : "not killed", code, sig,
               saw_record ? "seen" : "not seen in log");
        if (!saw_record || killed != vc[i].expect_kill) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s expected a seen exec "
                 "record and %s\n",
                 vc[i].name, vc[i].expect_kill ? "a kill" : "no kill");
          failed = 1;
          continue;
        }
        if (!killed && code != 43) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s exited %d, not 43 "
                 "(44 = sync read, 45 = unlink, 125 = chroot)\n",
                 vc[i].name, code);
          failed = 1;
          continue;
        }
        if (killed && !saw_kill_reason(child, "self-deleting binary")) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s was killed but dmesg "
                 "has no reason=\"self-deleting binary ...\" pid=%d line\n",
                 vc[i].name, (int)child);
          failed = 1;
          continue;
        }
        if ((vc[i].survivor && stat(vc[i].survivor, &st) != 0) ||
            stat(vc[i].gone, &st) == 0) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s's unlink did not "
                 "remove %s%s%s\n",
                 vc[i].name, vc[i].gone, vc[i].survivor ? " and leave " : "",
                 vc[i].survivor ? vc[i].survivor : "");
          failed = 1;
        }
      }
    }
    /* X: the image moved away after exec, and an unrelated file put
     * where its alias now points (CodeRabbit on #229) -> NOT
     * killed. The child execs /tmp/sd_x/alias/x, alias -> /tmp/sd_xa;
     * once the exec is recorded the image moves to /tmp/sd_xb/renamed,
     * the alias is pointed at /tmp/sd_xb, and an unrelated /tmp/sd_xb/x
     * appears. The child's unlink of /tmp/sd_x/alias/x removes that
     * file, a different dentry from the image. The string-matching
     * branch had to check the lexical key's name and parent from one
     * snapshot to get this right, with the rename landing between its
     * d_path() and that check; matching the exec'd dentry gets it by
     * construction, wherever the rename lands. */
    if (!failed) {
      int code, sig, saw_record, killed;
      struct stat st;
      pid_t child;

      if (mkdir("/tmp/sd_x", 0755) != 0 || mkdir("/tmp/sd_xa", 0755) != 0 ||
          mkdir("/tmp/sd_xb", 0755) != 0)
        die("mkdir case x dirs");
      if (symlink("/tmp/sd_xa", "/tmp/sd_x/alias") != 0)
        die("symlink /tmp/sd_x/alias");
      copy_file("/init", "/tmp/sd_xa/x");
      killed = run_self_delete_case("/tmp/sd_x/alias/x", "--self-unlink",
                                    "/tmp/sd_x/alias/x", NULL, "/tmp/sd_xa/x",
                                    move_sd_x_image, &code, &sig, &saw_record,
                                    &child);
      outmsg("QEMU_TEST: self-delete case x (image moved after exec): "
             "exec /tmp/sd_x/alias/x, image -> /tmp/sd_xb/renamed, alias "
             "-> /tmp/sd_xb, unlink /tmp/sd_x/alias/x -> %s (exit=%d sig=%d, "
             "exec record %s)\n",
             killed ? "killed" : "not killed", code, sig,
             saw_record ? "seen" : "not seen in log");
      if (!saw_record || killed || code != 43) {
        outmsg("QEMU_TEST: FAIL: self-delete case x expected a seen exec "
               "record, no kill and exit 43 (44 = sync read, 45 = "
               "unlink)\n");
        failed = 1;
      } else if (stat("/tmp/sd_xb/renamed", &st) != 0 ||
                 stat("/tmp/sd_xb/x", &st) == 0) {
        outmsg("QEMU_TEST: FAIL: self-delete case x's unlink did not "
               "remove /tmp/sd_xb/x and leave /tmp/sd_xb/renamed\n");
        failed = 1;
      }
    }
    /* Interpreted images: a "#!" script whose dentry has been reclaimed
     * (CodeRabbit on #233). The process runs the interpreter, so nothing
     * pins the script's dentry; once reclaimed, the next lookup of the
     * name allocates a new one and the dentry-pointer comparison cannot
     * match. The identity therefore also records the entry by value
     * (filesystem, inode number and generation, parent directory, name
     * hash) for every image. tmpfs never reclaims a dentry, so
     * av_exec_ident_test_no_dentry makes the matcher skip the pointer
     * comparison, which is the state reclamation leaves it in; the
     * by-value comparison alone then has to decide.
     *
     *   s0: dentry intact, unlink the script                  -> killed
     *       (an interpreted exec is recorded and matched at all)
     *   s1: reclaimed, unlink the script                      -> killed
     *   s2: reclaimed, unlink another hard link to it         -> NOT killed
     *   s3: reclaimed, hard link kept, unlink the exec'd name -> killed
     *   s4: reclaimed, a different file put at the name, and
     *       the child unlinks that                            -> NOT killed
     *   s5: reclaimed, unlink a same-named hard link in
     *       another directory                                 -> NOT killed
     *   n0: a native image, dentry skipped, unlink it         -> killed
     *
     * s2 and s4 are the controls that keep the by-value key from turning
     * into the pathname matching this branch replaced: another name of
     * the same file, and another file at the same name, must still not
     * count. s1 proves they are controls, not vacuous. */
    if (!failed) {
      static const struct {
        const char *name; /* /tmp/sd_sc/<name> is the script */
        int no_dentry;    /* skip the dentry comparison */
        int native;       /* a copy of /init run directly, not a script */
        const char *link; /* hard link to make to the script, or NULL */
        const char *unlink; /* what the child unlinks */
        void (*on_record)(void);
        const char *reason;   /* expected kill reason, NULL = not killed */
        const char *survivor; /* must still exist afterwards, or NULL */
        const char *what;
      } sc[] = {
          {"s0", 0, 0, NULL, "/tmp/sd_sc/s0", NULL, "self-deleting binary",
           NULL, "dentry intact: unlink the script"},
          {"s1", 1, 0, NULL, "/tmp/sd_sc/s1", NULL, "self-deleting binary",
           NULL, "dentry reclaimed: unlink the script"},
          {"s2", 1, 0, "/tmp/sd_sc/s2_link", "/tmp/sd_sc/s2_link", NULL, NULL,
           "/tmp/sd_sc/s2", "dentry reclaimed, unlink the OTHER hard link"},
          {"s3", 1, 0, "/tmp/sd_sc/s3_keep", "/tmp/sd_sc/s3", NULL,
           "self-deleting binary", "/tmp/sd_sc/s3_keep",
           "dentry reclaimed, unlink the exec'd name, other link kept"},
          {"s4", 1, 0, NULL, "/tmp/sd_sc/s4", replace_sd_script, NULL, NULL,
           "dentry reclaimed, different file put at the name"},
          /* Same basename, other directory: only the parent differs, so
           * this is the control for the parent-directory part of the key. */
          {"s5", 1, 0, "/tmp/sd_sc2/s5", "/tmp/sd_sc2/s5", NULL, NULL,
           "/tmp/sd_sc/s5",
           "dentry reclaimed, unlink a same-named link in ANOTHER directory"},
          /* A native image gets the same fallback: its dentry can be
           * invalidated by the filesystem even though mm->exe_file pins it. */
          {"n0", 1, 1, NULL, "/tmp/sd_sc/n0", NULL, "self-deleting binary",
           NULL, "native image, dentry invalidated: unlink the image"},
      };

      if (mkdir("/tmp/sd_sc", 0755) != 0)
        die("mkdir /tmp/sd_sc");
      if (mkdir("/tmp/sd_sc2", 0755) != 0)
        die("mkdir /tmp/sd_sc2");
      copy_file("/init", "/tmp/sd_sc/interp");

      for (size_t i = 0; i < sizeof(sc) / sizeof(sc[0]) && !failed; i++) {
        char script[64];
        int code, sig, saw_record, killed;
        pid_t child;
        struct stat st;

        snprintf(script, sizeof(script), "/tmp/sd_sc/%s", sc[i].name);
        if (sc[i].native)
          copy_file("/init", script);
        else
          write_file(script, "#!/tmp/sd_sc/interp --self-unlink-last\n");
        if (sc[i].link && link(script, sc[i].link) != 0)
          die("link script case image");
        write_param_int(NO_DENTRY_PARAM, sc[i].no_dentry);
        if (sc[i].native)
          killed = run_self_delete_case(script, "--self-unlink", sc[i].unlink,
                                        NULL, script, sc[i].on_record, &code,
                                        &sig, &saw_record, &child);
        else
          killed = run_self_delete_case(script, "--script", "-", sc[i].unlink,
                                        script, sc[i].on_record, &code, &sig,
                                        &saw_record, &child);
        write_param_int(NO_DENTRY_PARAM, 0);
        outmsg("QEMU_TEST: self-delete script case %s (%s): unlink %s -> %s "
               "(exit=%d sig=%d, exec record %s)\n",
               sc[i].name, sc[i].what, sc[i].unlink,
               killed ? "killed" : "not killed", code, sig,
               saw_record ? "seen" : "not seen in log");
        if (!saw_record) {
          outmsg("QEMU_TEST: FAIL: self-delete script case %s never logged "
                 "its exec record\n",
                 sc[i].name);
          failed = 1;
        } else if (killed != (sc[i].reason != NULL)) {
          outmsg("QEMU_TEST: FAIL: self-delete script case %s expected %s\n",
                 sc[i].name, sc[i].reason ? "a kill" : "no kill");
          failed = 1;
        } else if (!killed && code != 43) {
          outmsg("QEMU_TEST: FAIL: self-delete script case %s exited %d, not "
                 "43 - the helper itself broke (44 = sync read, 45 = the "
                 "deletion)\n",
                 sc[i].name, code);
          failed = 1;
        } else if (killed && !saw_kill_reason(child, sc[i].reason)) {
          outmsg("QEMU_TEST: FAIL: self-delete script case %s was killed but "
                 "dmesg has no reason=\"%s ...\" pid=%d line\n",
                 sc[i].name, sc[i].reason, (int)child);
          failed = 1;
        } else if (sc[i].survivor && stat(sc[i].survivor, &st) != 0) {
          outmsg("QEMU_TEST: FAIL: self-delete script case %s's unlink did "
                 "not leave %s in place\n",
                 sc[i].name, sc[i].survivor);
          failed = 1;
        }
      }
    }
    if (failed) {
      outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
      reboot(RB_POWER_OFF);
      return 1;
    }
  }
  outmsg("QEMU_TEST: self-delete correlation check passed\n");

  {
#define KEY "/tmp/rt/.ssh/key"
#define SDIR "/tmp/rt/.ssh/dir"
#define OUT "/tmp/rt/moved"
    static const struct route_case cases[] = {
        {"unlink", R_SYSCALL, OP_UNLINK, 0, KEY, 0, 0, 0, 0, 1, 0},
        {"unlinkat", R_SYSCALL, OP_UNLINK, 1, KEY, 0, 0, 0, 0, 1, 0},
        {"rmdir", R_SYSCALL, OP_RMDIR, 0, SDIR, 0, 0, 0, 0, 1, 0},
        {"unlinkat AT_REMOVEDIR", R_SYSCALL, OP_RMDIR, 1, SDIR, 0, 0, 0, 0, 1,
         0},
        {"rename out", R_SYSCALL, OP_RENAME, 0, KEY, OUT, 0, 0, 0, 1, 0},
        {"renameat2 in", R_SYSCALL, OP_RENAME, 1, "/tmp/rt/plain", KEY, 0, 0, 0,
         1, 0},
        {"io_uring unlink", R_IO_URING, OP_UNLINK, 1, KEY, 0, 0, 0, 0, 1, 0},
        {"io_uring rmdir", R_IO_URING, OP_RMDIR, 1, SDIR, 0, 0, 0, 0, 1, 0},
        {"io_uring rename", R_IO_URING, OP_RENAME, 1, KEY, OUT, 0, 0, 0, 1, 0},
        {"32-bit unlink", R_COMPAT, OP_UNLINK, 0, KEY, 0, 0, 0, 0, 1, 0},
        {"32-bit rmdir", R_COMPAT, OP_RMDIR, 0, SDIR, 0, 0, 0, 0, 1, 0},
        {"32-bit rename", R_COMPAT, OP_RENAME, 0, KEY, OUT, 0, 0, 0, 1, 0},
        /* The path spelled so that the string alone does not show it. */
        {"unlinkat, bare name in a dirfd", R_SYSCALL, OP_UNLINK, 1, "key", 0,
         "/tmp/rt/.ssh", 0, 0, 1, 0},
        {"unlink through a symlinked directory", R_SYSCALL, OP_UNLINK, 0,
         "/tmp/rt/alias/key", 0, 0, 0, 0, 1, 0},
        {"unlink inside a chroot", R_SYSCALL, OP_UNLINK, 0, "/key", 0, 0,
         "/tmp/rt/.ssh", 0, 1, 0},
        {"rename inside a chroot", R_SYSCALL, OP_RENAME, 0, "/key", "/key2", 0,
         "/tmp/rt/.ssh", 0, 1, 0},
        /* Only logged by the name inside, a kill by the one outside. */
        {"unlink of /boot/x inside a chroot", R_SYSCALL, OP_UNLINK, 0,
         "/boot/x", 0, 0, "/tmp/rt/.ssh", 0, 1, 0},
        {"rename of /boot/x inside a chroot", R_SYSCALL, OP_RENAME, 0,
         "/boot/x", "/boot/y", 0, "/tmp/rt/.ssh", 0, 1, 0},
        {"write to /boot/x inside a chroot", R_SYSCALL, OP_WRITE, 0,
         "/boot/x", 0, 0, "/tmp/rt/.ssh", 0, 1, 0},
        {"write to /proc/x inside a chroot", R_SYSCALL, OP_WRITE, 0,
         "/proc/x", 0, 0, "/tmp/rt/.ssh", 0, 1, 0},
        {"write inside a chroot", R_SYSCALL, OP_WRITE, 0, "/key", 0, 0,
         "/tmp/rt/.ssh", 0, 1, 0},
        /* The chroot's own directory is renamed right after the call. */
        {"unlink inside a chroot, then renamed", R_SYSCALL, OP_UNLINK, 0,
         "/key", 0, 0, "/tmp/rt/.ssh", 0, 1, 1},
        {"rename inside a chroot, then renamed", R_SYSCALL, OP_RENAME, 0,
         "/key", "/key2", 0, "/tmp/rt/.ssh", 0, 1, 1},
        {"unlink of /boot/x inside a chroot, then renamed", R_SYSCALL,
         OP_UNLINK, 0, "/boot/x", 0, 0, "/tmp/rt/.ssh", 0, 1, 1},
        {"rename of /boot/x inside a chroot, then renamed", R_SYSCALL,
         OP_RENAME, 0, "/boot/x", "/boot/y", 0, "/tmp/rt/.ssh", 0, 1, 1},
        {"write to /boot/x inside a chroot, then renamed", R_SYSCALL, OP_WRITE,
         0, "/boot/x", 0, 0, "/tmp/rt/.ssh", 0, 1, 1},
        /* And what must be left alone. These run side by side, each on a
         * file of its own, since every one of them sits out its full wait. */
        {"control: unlink", R_SYSCALL, OP_UNLINK, 0, "/tmp/rt/plain", 0, 0, 0,
         0, 0, 0},
        {"control: rmdir", R_SYSCALL, OP_RMDIR, 0, "/tmp/rt/dir", 0, 0, 0, 0,
         0, 0},
        {"control: rename", R_SYSCALL, OP_RENAME, 0, "/tmp/rt/plain2", OUT, 0,
         0,
         0, 0, 0},
        {"control: unlink in a harmless chroot", R_SYSCALL, OP_UNLINK, 0,
         "/plain3", 0, 0, "/tmp/rt", 0, 0, 0},
        {"control: write in a harmless chroot", R_SYSCALL, OP_WRITE, 0,
         "/plain5", 0, 0, "/tmp/rt", 0, 0, 0},
        /* Sensitive only as seen from the root of the image's filesystem. */
        {"control: unlink in a mounted image", R_SYSCALL, OP_UNLINK, 0,
         "/mnt/etc/sudoers.d/a", 0, 0, "/tmp/rt", 0, 0, 0},
        {"control: rename in a mounted image", R_SYSCALL, OP_RENAME, 0,
         "/mnt/etc/sudoers.d/b", "/mnt/etc/sudoers.d/b2", 0, "/tmp/rt", 0, 0,
         0},
        {"control: write in a mounted image", R_SYSCALL, OP_WRITE, 0,
         "/mnt/etc/sudoers.d/c", 0, 0, "/tmp/rt", 0, 0, 0},
        {"control: unlink via .ssh/..", R_SYSCALL, OP_UNLINK, 0,
         "/tmp/rt/.ssh/../plain4", 0, 0, 0, 0, 0, 0},
        {"control: unlink of a missing sensitive name", R_SYSCALL, OP_UNLINK,
         0, "/tmp/rt/.ssh/none", 0, 0, 0, -ENOENT, 0, 0},
    };
#undef KEY
#undef SDIR
#undef OUT
    const size_t n = sizeof(cases) / sizeof(cases[0]);
    pid_t controls[sizeof(cases) / sizeof(cases[0])];
    size_t i;
    int failed = 0;

    for (i = 0; i < n; i++) {
      pid_t child = start_route_case(&cases[i]);

      if (cases[i].kill)
        failed |= finish_route_case(&cases[i], child);
      else
        controls[i] = child;
    }
    for (i = 0; i < n; i++) {
      if (!cases[i].kill)
        failed |= finish_route_case(&cases[i], controls[i]);
    }
    failed |= check_chroot_rename_burst();
    if (failed) {
      outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
      reboot(RB_POWER_OFF);
      return 1;
    }
  }
  outmsg("QEMU_TEST: unlink/rmdir/rename route check passed\n");

  if (check_account_tools()) {
    outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
    reboot(RB_POWER_OFF);
    return 1;
  }
  outmsg("QEMU_TEST: account tool check passed\n");

  if (check_open_bursts()) {
    outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
    reboot(RB_POWER_OFF);
    return 1;
  }
  outmsg("QEMU_TEST: open burst check passed\n");

  pass_and_poweroff();
  return 0; /* unreached */
}
