/*
 * main.c - av module entry point: kprobe on security_bprm_check (exec),
 * workqueue-deferred multi-algorithm hashing (MD5/SHA-1/SHA-256),
 * lookup against the runtime-managed signature table (sigtable.c),
 * kill on match.
 *
 * ARCHITECTURE NOTE: kprobe pre-handlers run in an ATOMIC context - no
 * sleeping, no file I/O, no GFP_KERNEL. handler_pre_bprm_check() only
 * pins the exec's struct file and schedules a work item; all file I/O,
 * hashing, and signature lookups happen in av_work_fn(), which runs in
 * a normal sleepable process context via a dedicated workqueue. See the
 * v0.1.0 changelog for the incident that made this non-negotiable: an
 * earlier version did the hashing directly in the kprobe handler and
 * corrupted kernel state on every execve.
 *
 * v0.2.0 changes from v0.1.0:
 *   - signatures are no longer hardcoded - they live in a kernel
 *     hashtable (sigtable.c), managed at runtime via
 *     /proc/kernel_av_signatures
 *   - hashes are computed for MD5, SHA-1, and SHA-256 in a single file
 *     read pass; a match on any one algorithm triggers a kill
 *
 * v0.3.0-prep changes:
 *   - added a Generic Netlink channel (netlink_chan.c) to a userspace
 *     daemon (avd). On a signature miss, the daemon gets a second look
 *     (stubbed as always-clean until the real YARA/heuristic logic
 *     lands in avd - see docs/netlink-protocol.md and
 *     userspace/avd/avd.c). Fail-open if no daemon is connected or it
 *     doesn't respond within DAEMON_TIMEOUT_MS.
 *
 * v0.8.0 changes: behavioral heuristics (behavior.c), back on the
 * kernel side after several userspace-only milestones. Three new
 * kprobe hooks - openat, unlink, unlinkat - follow the SAME atomic-
 * context discipline as the execve hook: pre-handlers only copy a
 * path string (GFP_ATOMIC) and schedule work; all logic (sensitive-
 * path matching, sliding-window counting, self-delete comparison,
 * the actual kill) happens in behavior.c, called from workqueue
 * context. Deliberately hooks openat (path directly available as a
 * user pointer) rather than write() (only gives an fd - resolving
 * that to a path from a DIFFERENT process's file table inside a
 * workqueue is a genuinely risky, version-fragile kernel API area
 * that this design avoids entirely).
 *
 * Later addition: rename/renameat/renameat2 hooks, closing a
 * previously-documented gap - ransomware's actual encryption-pass
 * signature is renaming files to add an extension (document.docx ->
 * document.docx.crypt), which none of the hooks above observed. Same
 * atomic-context discipline again: pre-handlers copy TWO path strings
 * and schedule work; av_behavior_check_rename() in behavior.c does
 * the actual extension-append-shape detection, sliding-window
 * counting, and sensitive-path check. See behavior.h/behavior.c and
 * README.md for the detection design.
 *
 * Since then, every behavioral hook has moved off the syscall entry
 * points: opens to security_file_open(), and unlink/rename to the
 * security_path_*() hooks (see "path hooks" below), which also see
 * io_uring and 32-bit calls.
 *
 * Build:   make
 * Load:    sudo insmod av.ko
 * Seed:    a default EICAR SHA-256 signature is added at module load
 *          (see av_init) so testing works out of the box; add more via
 *          /proc/kernel_av_signatures or the avctl CLI
 *          (userspace/avctl/).
 * Check:   dmesg | tail -20
 * Unload:  sudo rmmod av
 */

#include <crypto/hash.h>
#include <linux/binfmts.h>
#include <linux/crypto.h>
#include <linux/dcache.h>
#include <linux/delay.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/kdev_t.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/magic.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/pid.h>
#include <linux/proc_fs.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task_stack.h> /* task_pt_regs() needs task_stack_page() */
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>

#include "behavior.h"
#include "logfmt.h"
#include "netlink_chan.h"
#include "netlink_proto.h"
#include "sigtable.h"

/* x86_64 only, for now (see CONTRIBUTING.md). No hook depends on it any
 * more: all of them probe arch-neutral functions and read arguments with
 * regs_get_kernel_argument(). But the module has never been loaded on
 * another architecture, and CI neither builds nor boots one, so refuse at
 * compile time rather than ship an untested detector (#261). */
#ifndef CONFIG_X86_64
#error "av.ko is x86_64-only for now - it has not been tested on any other architecture (see CONTRIBUTING.md)"
#endif

/* The exec hook probes security_bprm_check() (#87, #102), not the
 * execve/execveat syscall entry points. By the time the kernel calls
 * it, the pathname has already been copied in by getname() and the
 * target is open as bprm->file, so the pre-handler never has to read
 * user memory from atomic context. The old syscall-entry hook did, via
 * strncpy_from_user(), and a pathname on a not-yet-resident page made
 * that copy fail with -EFAULT and the exec go unscanned every time.
 * Hashing bprm->file itself also means the file hashed is the file
 * being executed, not whatever a later re-open of the path finds.
 *
 * Without CONFIG_SECURITY, security_bprm_check() is a static inline
 * stub in <linux/security.h> with no symbol to probe, so
 * register_kprobe() would fail at load with a bare -ENOENT/-EINVAL.
 * Fail at build time instead. Every mainstream distro kernel sets it;
 * CI's tinyconfig kernels enable it explicitly. */
#ifndef CONFIG_SECURITY
#error "av.ko needs CONFIG_SECURITY=y: the exec hook probes security_bprm_check(), which is an inline stub without it"
#endif
/* Same for the unlink/rmdir/rename hooks, which need the path-based LSM
 * hooks specifically. AppArmor, TOMOYO and Landlock all select this. */
#ifndef CONFIG_SECURITY_PATH
#error "av.ko needs CONFIG_SECURITY_PATH=y: the unlink/rename hooks probe security_path_unlink(), security_path_rmdir() and security_path_rename(), which are inline stubs without it"
#endif
#define AV_EXEC_HOOK_SYMBOL "security_bprm_check"
#define READ_CHUNK_SIZE 4096
#define MAX_HASH_FILE_SIZE                                                     \
  (256 * 1024 * 1024) /* 256 MB cap on what                                    \
                       * hash_file_multi() will read - without                 \
                       * it, execve of a multi-GB binary hashes                \
                       * the whole thing inline in the worker,                 \
                       * tying up a workqueue thread for as                    \
                       * long as that takes; see the i_size                    \
                       * and read-loop checks below. */
#define DAEMON_TIMEOUT_MS                                                      \
  12000 /* fail-open if the daemon doesn't answer                              \
         * in time - see docs/netlink-protocol.md                              \
         * for the fail-open vs fail-closed                                    \
         * discussion.                                                         \
         *                                                                     \
         * Was 2000: avd's own SCAN_TIMEOUT_SECS                               \
         * (avd.c) is 10s, so any scan taking                                  \
         * longer than 2s had its verdict                                      \
         * dropped as an "unknown/expired reqid"                               \
         * here regardless of what avd decided -                               \
         * the exec got killed by THIS timeout's                               \
         * fail-open path, and avd's 10s budget                                \
         * was effectively dead code. 12000ms                                  \
         * gives a couple seconds of headroom                                  \
         * over avd's real worst case rather                                   \
         * than matching it exactly, so a scan                                 \
         * that legitimately takes close to 10s                                \
         * still gets to deliver its verdict                                   \
         * instead of racing this timeout. */

static struct kprobe kp_bprm_check = {
    .symbol_name = AV_EXEC_HOOK_SYMBOL,
};
/* Self-delete detection on exec identity (#230): the commit point of an
 * exec, and the two places a name is removed. All three are
 * CONFIG_SECURITY entry points with signatures unchanged across every
 * supported kernel, like security_bprm_check(). Probed rather than
 * registered as LSM hooks because modules cannot register LSM hooks. */
static struct kprobe kp_bprm_committing = {
    .symbol_name = "security_bprm_committing_creds",
};
static struct kprobe kp_inode_unlink = {
    .symbol_name = "security_inode_unlink",
};
static struct kprobe kp_inode_rename = {
    .symbol_name = "security_inode_rename",
};
/* Write-intent open tracking (#105, #94). security_file_open() is the
 * preferred probe: it is called from do_dentry_open() on BOTH the normal
 * path (vfs_open() -> do_dentry_open()) and the atomic-open path
 * (fs -> finish_open() -> do_dentry_open()), so it preserves the
 * coverage the old probe had, including NFSv4/FUSE atomic opens that
 * set FMODE_OPENED and skip vfs_open() entirely.
 *
 * On Clang thin-LTO kernels security_file_open() is inlined into the LSM
 * static-call trampolines and the out-of-line symbol has no callers. The
 * load-time /dev/null self-test detects that and falls back to vfs_open(),
 * which still has live call sites there. On the fallback, atomic opens
 * (->atomic_open() -> finish_open() -> do_dentry_open()) set FMODE_OPENED,
 * so do_open() skips vfs_open() and they are invisible to it; register a
 * finish_open() kretprobe alongside vfs_open() in that case. finish_open()
 * is reached exactly when the filesystem finishes the open itself, so the
 * two probes are disjoint by construction and need no dedup, and both feed
 * the same av_fileopen_work path. Since Linux 7.4 do_open() calls
 * vfs_open_consume() where it called vfs_open(), so that is probed instead
 * where it exists; everything said about vfs_open() here holds for it too.
 * What still calls vfs_open() there is O_PATH, nfsd and kernel-internal
 * opens. If neither probe can be used,
 * write-intent tracking stays off and avctl hook reports NONE - see
 * av_register_open_probe(). */
struct av_fileopen_work; /* defined with the deferred work item below */
static struct kretprobe kr_file_open = {
    .kp.symbol_name = "security_file_open",
    .data_size = sizeof(struct av_fileopen_work *),
};
/* Separate struct for the fallback: re-registering the same kretprobe
 * after unregistering it fails with -EINVAL because registration state
 * (kp.addr, list heads) is left behind. */
static struct kretprobe kr_file_open_vfs = {
    .kp.symbol_name = "vfs_open",
    .data_size = sizeof(struct av_fileopen_work *),
};
/* The same fallback on Linux 7.4+, with the same two arguments. It takes
 * over the caller's path reference and clears *path, so argument 0 is only
 * valid at entry; the exit handler uses file->f_path. */
static struct kretprobe kr_file_open_consume = {
    .kp.symbol_name = "vfs_open_consume",
    .data_size = sizeof(struct av_fileopen_work *),
};
/* Complement to the vfs_open() fallback: finish_open() is reached exactly
 * when a filesystem finishes the open itself, which is precisely when
 * do_open() skips vfs_open(). Registered alongside vfs_open() only when
 * the fallback won at load (never with security_file_open()). Disjoint by
 * construction from vfs_open() - an open reaching finish_open() sets
 * FMODE_OPENED, so vfs_open() is never called for it - and needs no dedup.
 * finish_open() is EXPORT_SYMBOL'd on v6.18+/v7.3; on kernels where it is
 * not exported registration simply fails and we keep vfs_open() alone. */
static struct kretprobe kr_file_open_finish = {
    .kp.symbol_name = "finish_open",
    .data_size = sizeof(struct av_fileopen_work *),
};
static struct kretprobe *kr_active; /* whichever probe won at load */
/* Set when the security_file_open probe is registered: its arguments are
 * (file, cred) and file->f_path is already initialised, unlike vfs_open()
 * where the path is argument 0 and file->f_path is not yet set. */
static bool av_open_hook_is_security;
/* Set when the finish_open() complement above is registered alongside
 * vfs_open(). Written once at load, before either probe can fire, so the
 * entry handler reads it without locking. Mutually exclusive with
 * av_open_hook_is_security. */
static bool av_open_hook_is_finish_open;
/* Sensitive-path removal and rename tracking - see "path hooks" below. */
static struct kprobe kp_path_unlink = {
    .symbol_name = "security_path_unlink",
};
static struct kprobe kp_path_rmdir = {
    .symbol_name = "security_path_rmdir",
};
static struct kprobe kp_path_rename = {
    .symbol_name = "security_path_rename",
};

static struct workqueue_struct *av_wq;

/* Bound on struct av_work / av_fileopen_work / av_remove_work /
 * av_rename_work allocations currently in flight - kmalloc'd by a
 * kprobe *_pre handler in atomic context, not yet kfree'd by the
 * matching *_work_fn() once it runs on av_wq. Each of these structs
 * carries one or two PATH_MAX buffers, so with no cap here a fast
 * unlink/rename/openat storm (rm -rf on a big tree, a git checkout,
 * a container build, or an attacker's own loop) queues an unbounded
 * number of GFP_ATOMIC allocations - gigabytes off the atomic
 * reserves - before a single item is drained by the workqueue.
 * Past this bound, handlers fail open (skip the event, exec/open/
 * unlink/rename proceeds unobserved) rather than allocate further -
 * a handful of dropped behavioral events under extreme, sustained
 * load is a far smaller risk than exhausting atomic memory
 * system-wide, which affects every other kernel subsystem too. */
#define AV_MAX_INFLIGHT_WORK 4096
/* Kretprobe instances for the write-intent open probe, independent of the
 * work budget above: a callback that blocks after security_file_open()
 * (FUSE, FIFO) holds an instance until it returns, but takes no work slot
 * now that admission moved to the return handler. Larger than the work
 * cap so a burst of stalled opens cannot starve unrelated opens of probe
 * instances; still bounded so the per-instance observation records cannot
 * grow without limit. */
#define AV_OPEN_PROBE_MAXACTIVE 8192
#define AV_OPEN_PROBE_MAXACTIVE_MIN 256
#define AV_OPEN_PROBE_MAXACTIVE_MAX 32768
/* Operator-tunable at load time: the kernel allocates a pointer ring of
 * roundup_pow_of_two(maxactive) entries PER POSSIBLE CPU for each kretprobe,
 * so the default costs 64 KiB/CPU (16 MiB on a 256-CPU host) even with no
 * opens in flight. Clamped to the range below at registration; operators
 * should only raise it when av_file_open_nmissed shows instance exhaustion. */
static int av_open_probe_maxactive = AV_OPEN_PROBE_MAXACTIVE;
module_param(av_open_probe_maxactive, int, 0444);
MODULE_PARM_DESC(av_open_probe_maxactive,
                 "write-intent open probe instances (default 8192; clamped to "
                 "256..32768). Per-CPU ring memory is 8 bytes * "
                 "roundup_pow_of_two(value) per possible CPU: 8192 = 64 KiB/CPU "
                 "= 16 MiB on a 256-CPU host. Raising it costs real memory even "
                 "when idle; use av_file_open_nmissed to decide.");
/* Slots reserved exclusively for the exec hook: openat/unlink/
 * unlinkat/rename/renameat/renameat2 are capped at
 * (AV_MAX_INFLIGHT_WORK - AV_EXEC_RESERVED_WORK) via
 * av_work_admit_nonexec() below, so a burst of those (e.g. `rm -rf`
 * on a big tree) can never fully starve exec detection - exec always
 * has this much headroom to itself, on top of whatever the non-exec
 * hooks aren't currently using. One shared counter, not a separate
 * one per class: exec is still free to use the full budget when
 * non-exec traffic is quiet, it just can't be shut out entirely. */
#define AV_EXEC_RESERVED_WORK 512
static atomic_t av_inflight_work = ATOMIC_INIT(0);
/* A separate budget for matched self-delete reports (see
 * schedule_selfdel_work()), not a slice of av_inflight_work. A process
 * whose image is already staged can have exec work filling
 * AV_MAX_INFLIGHT_WORK around it, and admitting its report from that
 * budget would drop the unlink or rename it was matched on, letting it
 * remove its own image with no report and no kill. A match is rare (each
 * one ends the process), so this stays small; what it bounds is the
 * PATH_MAX buffer every item carries. It still has to be a bound: a
 * process the kill is suppressed for (a protected exe) can repeat the
 * attempt, and so can one that keeps going until the kill lands. */
#define AV_MAX_INFLIGHT_SELFDEL 256
static atomic_t av_inflight_selfdel = ATOMIC_INIT(0);

/* Workqueue concurrency cap - see the comment beside its use in
 * av_init() below. A module param (not just a compile-time constant)
 * since the right value depends on the host's core count and how
 * bursty its exec/write workload is, which an operator shouldn't have
 * to rebuild the module to tune. Read-only: av_wq is created once at
 * module load from this value, so changing it after load wouldn't do
 * anything without also plumbing workqueue_set_max_active() through a
 * write callback - not worth the complexity for a knob this rarely
 * touched. Set it at `insmod`/modprobe.d time instead. */
#define AV_WQ_MAX_ACTIVE_DEFAULT 32
#define AV_WQ_MAX_ACTIVE_MIN 1
/* WQ_UNBOUND_MAX_ACTIVE (include/linux/workqueue.h) is the kernel's
 * own hard cap on an unbound workqueue's max_active - alloc_workqueue()
 * silently clamps anything above it down rather than erroring, so
 * accepting a wider range here would let an operator set a value this
 * module keeps reporting back via the module param while the
 * actually-effective cap was silently lower. This constant has moved
 * across kernel versions (512 for a long time, later bumped higher) -
 * referencing it directly, rather than hardcoding whatever number
 * today's kernel happens to define, means this bound always matches
 * whatever the kernel THIS MODULE WAS ACTUALLY BUILT AGAINST enforces,
 * regardless of version. */
#define AV_WQ_MAX_ACTIVE_MAX WQ_UNBOUND_MAX_ACTIVE
static int av_wq_max_active = AV_WQ_MAX_ACTIVE_DEFAULT;
module_param(av_wq_max_active, int, 0444);
MODULE_PARM_DESC(av_wq_max_active,
                 "Max concurrently-running kernel_av_wq workers (default 32; must be within [1, the kernel's own WQ_UNBOUND_MAX_ACTIVE ceiling], otherwise reset to the default)");

/* TEST-ONLY: parks every deferred exec work item for this many ms
 * before it looks at the file at all (d_path() and the hash), so
 * tests/test_netlink.sh can rename or unlink the exec'd pathname while
 * the request is still in flight and prove that avd scans the file the
 * kernel hashed, not whatever the path names by then (issue #227), and
 * the QEMU boot test can unlink an image before d_path() runs and
 * prove the self-delete kill does not wait for this work item. The
 * hash itself reads the pinned
 * bprm->file, so the delay cannot change what is hashed - only how
 * late avd gets to open the path. Ported from the arm64 tree, where
 * the same knob drives the QEMU boot test's exec-time TOCTOU cases.
 *
 * Default 0 = disabled, so every production configuration is byte-for-byte
 * unaffected (the sleep is not even entered). Writable (0644) so the test
 * can enable it around its cases and clear it again via
 * /sys/module/av/parameters/av_toctou_test_delay_ms; read once per work
 * item and clamped, so a concurrent out-of-range write can never turn it
 * into an unbounded sleep. The _test_ infix marks it as never an
 * operational knob. */
#define AV_TOCTOU_TEST_DELAY_MAX_MS 2000
static int av_toctou_test_delay_ms; /* = 0: disabled unless a test sets it */
module_param(av_toctou_test_delay_ms, int, 0644);
MODULE_PARM_DESC(av_toctou_test_delay_ms,
                 "TEST ONLY: ms to sleep before the deferred exec work looks at the file, so a regression test can swap or unlink the pathname mid-flight and prove avd scans the hashed file (default 0 = disabled; clamped to [0, 2000]); never set in production");

/* Force one of the two kretprobes for debugging. 0 (default) = prefer
 * security_file_open, fall back to vfs_open when its self-test fails;
 * 1 = security_file_open only; 2 = vfs_open only (vfs_open_consume where
 * the kernel has it, Linux 7.4+). A forced mode that cannot
 * be used leaves write-intent tracking off (with a loud load-time error);
 * it never silently switches to the other probe. */
static int av_open_hook; /* 0 = auto, 1 = security_file_open, 2 = vfs_open */
static int av_open_hook_set(const char *val, const struct kernel_param *kp) {
  int ret = param_set_int(val, kp);

  if (ret)
    return ret;
  /* Anything outside 0..2 would silently fall through to auto in the
   * selection loop. Reject it at load/sysfs-write time instead. */
  if (av_open_hook < 0 || av_open_hook > 2) {
    pr_err("kernel-av: av_open_hook=%d out of range (0..2)\n", av_open_hook);
    return -EINVAL;
  }
  return 0;
}
static const struct kernel_param_ops av_open_hook_ops = {
    .set = av_open_hook_set,
    .get = param_get_int,
};
module_param_cb(av_open_hook, &av_open_hook_ops, &av_open_hook, 0444);
MODULE_PARM_DESC(av_open_hook,
                 "Force a write-intent open kretprobe: 0 = auto (prefer security_file_open, fall back to vfs_open), 1 = security_file_open only, 2 = vfs_open only, or vfs_open_consume on Linux 7.4+ (default 0; debugging aid; values outside 0..2 are rejected)");

/* Which hook actually won at load, for operators and CI. */
static const char *av_active_open_hook = "none";
static int av_active_open_hook_get(char *buffer,
                                   const struct kernel_param *kp) {
  return sprintf(buffer, "%s\n", av_active_open_hook);
}
static const struct kernel_param_ops av_active_open_hook_ops = {
    .get = av_active_open_hook_get,
};
module_param_cb(av_active_open_hook, &av_active_open_hook_ops, NULL, 0444);
MODULE_PARM_DESC(av_active_open_hook,
                 "active write-intent open hook (read-only: security_file_open, vfs_open_consume, vfs_open, or none)");
/* Read-only: "yes" when the finish_open() kretprobe complements the
 * vfs_open() fallback (registered at load), "no" otherwise. avctl hook
 * uses it to report whether atomic opens are observed too. */
static int av_open_hook_finish_get(char *buffer,
                                   const struct kernel_param *kp) {
  return sprintf(buffer, "%s\n",
                 READ_ONCE(av_open_hook_is_finish_open) ? "yes" : "no");
}
static const struct kernel_param_ops av_open_hook_finish_ops = {
    .get = av_open_hook_finish_get,
};
module_param_cb(av_open_hook_finish, &av_open_hook_finish_ops, NULL, 0444);
MODULE_PARM_DESC(av_open_hook_finish,
                 "finish_open() kretprobe complement to the vfs_open() fallback (read-only: yes/no)");

/* Read-only observability for the active open kretprobe. nmissed
 * counts probe hits for which no return-probe instance was available: in
 * that case even entry_file_open() is skipped, so the work-admission
 * budget never gets a chance to decide. It counts ALL opens, including
 * read-only ones the entry handler would have filtered out, so a nonzero
 * value signals that write-intent coverage MAY have been lost, not that
 * a qualifying write was definitely missed. A callback that blocks after
 * security_file_open() (FUSE, FIFO) holds an instance until it returns, so
 * a sustained storm can push this above zero even though the work budget
 * is untouched - that is why avctl hook reports it too. */
static bool av_open_nmissed_warned;
/* A sysfs getter can run while av_exit() is tearing down, so read kr_active
 * once and use that snapshot for both the check and the dereference; a
 * compiler reload between the two could otherwise observe NULL. */
/* Fill `rps` (caller's stack array, at least two entries) with every
 * registered open probe so nmissed reporting covers the finish_open()
 * complement as well as the probe that won at load. Returns the count. */
static int av_open_probe_snapshot(struct kretprobe *rps[2]) {
  int nr = 0;

  rps[nr++] = READ_ONCE(kr_active);
  if (READ_ONCE(av_open_hook_is_finish_open))
    rps[nr++] = &kr_file_open_finish;
  return nr;
}

static void av_open_nmissed_check(void) {
  struct kretprobe *rps[2];
  int nr, i;

  if (av_open_nmissed_warned)
    return;
  nr = av_open_probe_snapshot(rps);
  for (i = 0; i < nr; i++) {
    struct kretprobe *rp = rps[i];
    int nmissed;

    if (!rp)
      continue;
    nmissed = READ_ONCE(rp->nmissed);
    if (nmissed > 0) {
      av_open_nmissed_warned = true;
      pr_warn("kernel-av: open probe %s missed %d invocation(s) since load - "
              "write-intent coverage may be incomplete; check 'avctl hook' "
              "and av_file_open_nmissed\n",
              rp->kp.symbol_name, nmissed);
      return;
    }
  }
}
static int av_file_open_nmissed_get(char *buffer,
                                    const struct kernel_param *kp) {
  struct kretprobe *rps[2];
  int nr, i, total = 0;

  av_open_nmissed_check();
  nr = av_open_probe_snapshot(rps);
  for (i = 0; i < nr; i++) {
    struct kretprobe *rp = rps[i];

    if (rp)
      total += READ_ONCE(rp->nmissed);
  }
  return sprintf(buffer, "%d\n", total);
}
static const struct kernel_param_ops av_file_open_nmissed_ops = {
    .get = av_file_open_nmissed_get,
};
module_param_cb(av_file_open_nmissed, &av_file_open_nmissed_ops, NULL, 0444);
MODULE_PARM_DESC(av_file_open_nmissed,
                 "active open kretprobe instances missed since load (read-only; nonzero means write-intent open coverage may have been lost)");

/* How many write-intent opens the ACTIVE hook's entry handler has seen
 * since load, counted before work admission so an overloaded workqueue
 * cannot make a firing hook look dead. The active kretprobe increments it.
 * Zero after real write activity means the
 * hook is not firing at all - nmissed above cannot tell you that, because
 * it only counts misses of a probe that actually ran. Exposed to sysfs
 * so CI (and operators) can assert coverage on a given kernel. */
static atomic64_t av_open_hook_hits = ATOMIC64_INIT(0);
/* Candidates are registered and self-tested before selection. While false,
 * entry handlers only count hits and release their probe instance: they
 * never pin a path, allocate work or take an admission slot. That way
 * unregistering a candidate whose self-test failed cannot strand return
 * handlers that would have released those references (Linux disables
 * outstanding return handlers on unregister rather than calling them). */
static bool av_open_probe_live;
static int av_open_hook_hits_get(char *buffer,
                                 const struct kernel_param *kp) {
  return sprintf(buffer, "%lld\n", (long long)atomic64_read(&av_open_hook_hits));
}
static const struct kernel_param_ops av_open_hook_hits_ops = {
    .get = av_open_hook_hits_get,
};
module_param_cb(av_open_hook_hits, &av_open_hook_hits_ops, NULL, 0444);
MODULE_PARM_DESC(av_open_hook_hits,
                 "write-intent opens seen by the active open hook's entry handler since load (read-only; zero after writes means the hook is not firing)");

/* Hits seen while a candidate is still being self-tested must not leak into
 * the exported counter: the candidate may be unregistered immediately after,
 * and avctl must never attribute its hits to the hook it reports as active. */
static atomic64_t av_open_probe_test_hits = ATOMIC64_INIT(0);
/* Load-time verdict, mirrored to sysfs so avctl can distinguish a probe that
 * proved itself from one whose self-test was inconclusive (test target
 * unavailable) or failed. Never conflate INCONCLUSIVE with a dead hook. */
static const char *av_open_probe_test_result = "pending";
static int av_open_probe_test_result_get(char *buffer,
                                         const struct kernel_param *kp) {
  return sprintf(buffer, "%s\n", READ_ONCE(av_open_probe_test_result));
}
static const struct kernel_param_ops av_open_probe_test_result_ops = {
    .get = av_open_probe_test_result_get,
};
module_param_cb(av_open_hook_selftest, &av_open_probe_test_result_ops, NULL,
                0444);
MODULE_PARM_DESC(av_open_hook_selftest,
                 "load-time open-probe self-test verdict (read-only: passed, "
                 "inconclusive, failed, or none)");

/* Attribute a write-intent entry to the right bucket. Provisional hits
 * belong to the self-test and vanish with the candidate; only hits from the
 * hook reported by avctl reach the exported counter. */
static inline void av_open_hook_count_hit(void) {
  if (likely(av_open_probe_live))
    atomic64_inc(&av_open_hook_hits);
  else
    atomic64_inc(&av_open_probe_test_hits);
}
/* Read-only liveness counter for the security_inode_rename kprobe. On
 * thin-LTO kernels the symbol can be inlined into vfs_rename and the probe
 * never fires, which would leave both the #263 bulk-replace log AND the
 * rename-based self-delete check (#233) silently dead. Tests read this
 * before/after a known rename so a missing event can be reported as an
 * honest SKIP rather than a pass. */
static atomic_t av_inode_rename_hits = ATOMIC_INIT(0);

static int av_inode_rename_hits_get(char *buffer,
                                    const struct kernel_param *kp) {
  return sprintf(buffer, "%d\n", atomic_read(&av_inode_rename_hits));
}
static const struct kernel_param_ops av_inode_rename_hits_ops = {
    .get = av_inode_rename_hits_get,
};
module_param_cb(av_inode_rename_hits, &av_inode_rename_hits_ops, NULL, 0444);
MODULE_PARM_DESC(av_inode_rename_hits,
                 "security_inode_rename kprobe hits since load (read-only; zero after a known rename means the probe is dead on this kernel)");

/* The same liveness counters for the three path hooks. A kprobe can
 * register and never fire: on a Clang thin-LTO 7.4 kernel the former
 * __x64_sys_unlink probe did exactly that, with nothing logged. There is
 * no side-effect-free way to reach these hooks from module init (no
 * exported function calls them), so there is no load-time self-test;
 * av_path_hook_check() catches a dead unlink or rename probe at run time
 * instead. */
static atomic_t av_path_unlink_hits = ATOMIC_INIT(0);
static atomic_t av_path_rmdir_hits = ATOMIC_INIT(0);
static atomic_t av_path_rename_hits = ATOMIC_INIT(0);

static int av_path_hits_get(char *buffer, const struct kernel_param *kp) {
  return sprintf(buffer, "%d\n", atomic_read((const atomic_t *)kp->arg));
}
static const struct kernel_param_ops av_path_hits_ops = {
    .get = av_path_hits_get,
};
module_param_cb(av_path_unlink_hits, &av_path_hits_ops, &av_path_unlink_hits,
                0444);
MODULE_PARM_DESC(av_path_unlink_hits,
                 "security_path_unlink kprobe hits since load (read-only; zero after a known unlink means the probe is dead on this kernel)");
module_param_cb(av_path_rmdir_hits, &av_path_hits_ops, &av_path_rmdir_hits,
                0444);
MODULE_PARM_DESC(av_path_rmdir_hits,
                 "security_path_rmdir kprobe hits since load (read-only; zero after a known rmdir means the probe is dead on this kernel)");
module_param_cb(av_path_rename_hits, &av_path_hits_ops, &av_path_rename_hits,
                0444);
MODULE_PARM_DESC(av_path_rename_hits,
                 "security_path_rename kprobe hits since load (read-only; zero after a known rename means the probe is dead on this kernel)");

/* Whether current is in a system call that cannot have reached the inode
 * hook without passing the path hook first. The inode hook alone proves
 * nothing: mq_unlink() and overlayfs reach it without the path hook, but
 * under other system calls (overlayfs renames a directory into place when it
 * copies it up, and a whiteout when a lower file is unlinked).
 * unlinkat(AT_REMOVEDIR) is left out because overlayfs can unlink whiteouts
 * while it removes a directory.
 * 32-bit calls have other numbers and are not counted, nor is io_uring. */
static bool av_in_unlink_syscall(void) {
  const struct pt_regs *regs = task_pt_regs(current);

  if (in_ia32_syscall())
    return false;
  return regs->orig_ax == __NR_unlink ||
         (regs->orig_ax == __NR_unlinkat && !(regs->dx & AT_REMOVEDIR));
}

static bool av_in_rename_syscall(void) {
  const struct pt_regs *regs = task_pt_regs(current);

  if (in_ia32_syscall())
    return false;
  return regs->orig_ax == __NR_rename || regs->orig_ax == __NR_renameat ||
         regs->orig_ax == __NR_renameat2;
}

/* Called from the matching security_inode_*() probe, which runs after the
 * path hook in every unlink and rename system call. If a number of those
 * calls arrive while the path probe has never fired, it is dead on this
 * kernel: say so once, since nothing else would. More than one, because
 * calls already past the path hook when its probe was registered arrive
 * here unmatched. This cannot help if the inode hook is inlined away as
 * well; the counters above still show it. */
#define AV_PATH_HOOK_DEAD_AFTER 16
static void av_path_hook_check(const atomic_t *path_hits, atomic_t *unmatched,
                               bool (*in_syscall)(void), const char *sym) {
  if (likely(atomic_read(path_hits)) || (current->flags & PF_KTHREAD) ||
      !in_syscall())
    return;
  if (atomic_inc_return(unmatched) == AV_PATH_HOOK_DEAD_AFTER)
    pr_err("kernel-av: %s hook registered but never fires on this kernel; "
           "sensitive-path detection for it is INACTIVE\n",
           sym);
}

static inline bool av_work_admit_capped(unsigned int cap) {
  if (atomic_inc_return(&av_inflight_work) > cap) {
    atomic_dec(&av_inflight_work);
    return false;
  }
  return true;
}

/* Call before allocating a struct av_work in the exec (bprm_check)
 * pre-handler. Returns true if under the cap (caller may proceed to
 * kmalloc); false if at or over it (caller must skip the event
 * without allocating). Must be paired with exactly one
 * av_work_release() call on every path that follows a true return,
 * whether the *_pre handler bails out early afterward (validation
 * failure) or the work item runs to completion on the workqueue. */
static inline bool av_work_admit(void) {
  return av_work_admit_capped(AV_MAX_INFLIGHT_WORK);
}

/* Same contract as av_work_admit(), for the non-exec hooks (open/
 * unlink/rmdir/rename) - capped short of the
 * full budget so those always leave AV_EXEC_RESERVED_WORK slots for
 * exec detection. */
static inline bool av_work_admit_nonexec(void) {
  return av_work_admit_capped(AV_MAX_INFLIGHT_WORK - AV_EXEC_RESERVED_WORK);
}

static inline void av_work_release(void) {
  atomic_dec(&av_inflight_work);
}

/* Same contract as av_work_admit(), against the self-delete budget only:
 * paired with exactly one av_selfdel_release() on every path after a true
 * return. */
static inline bool av_selfdel_admit(void) {
  if (atomic_inc_return(&av_inflight_selfdel) > AV_MAX_INFLIGHT_SELFDEL) {
    atomic_dec(&av_inflight_selfdel);
    return false;
  }
  return true;
}

static inline void av_selfdel_release(void) {
  atomic_dec(&av_inflight_selfdel);
}

struct av_work {
  struct work_struct work;
  struct pid *target_pid;
  pid_t tgid;      /* thread-group (process) ID - see the tgid-vs-pid note
                    * on the file-open work below; captured here so
                    * av_behavior_record_exec() keys behavior state by
                    * process rather than by the individual thread that
                    * happened to call execve(). */
  u64 start_time;  /* thread-group leader's start_time
                    * (current->group_leader->start_time, the same cookie
                    * the open/unlink probes capture), captured here while
                    * still running in the exec'ing task's own context -
                    * see av_behavior_record_exec()'s comment for why this
                    * is needed to distinguish a genuine pid reuse from
                    * the same process exec'ing again. A non-leader thread
                    * exec'ing takes over the former leader's start_time,
                    * so the leader's value is the one later opens see. */
  struct file *file; /* bprm->file - the file the kernel itself opened
                      * for this exec - pinned with get_file() in
                      * handler_pre_bprm_check() (a refcount bump,
                      * atomic-safe) and fput() in av_work_fn()'s
                      * cleanup. Hashing and path logging both go
                      * through THIS, never a re-open of a pathname. */
  bool fail_closed; /* av_daemon_fail_closed, snapshotted here (kprobe
                     * time) rather than re-read in av_work_fn() at
                     * verdict time - see the policy-flip race note on
                     * av_daemon_fail_closed's own declaration below.
                     * Locks in "policy as of launch" semantics instead
                     * of "policy as of verdict", so an operator toggling
                     * fail-closed mid-flight can no longer retroactively
                     * kill an exec that was already committed under
                     * fail-open. */
};

struct algo_ctx {
  bool active;
  /* Borrowed from the matching av_tfm_* below (allocated once in
   * av_crypto_init(), freed in av_crypto_exit()) - never allocated or
   * freed per-exec here. Every crypto_shash_* call on it runs under
   * av_tfm_lock. */
  struct crypto_shash *tfm;
  struct shash_desc *desc;
  u8 *digest_bin;
  size_t digest_bin_len;
  char *digest_hex; /* points into the matching field of av_digest */
};
/* Cached crypto_shash transforms, one per hash algorithm (issue #118).
 * hash_file_multi() used to crypto_alloc_shash() a fresh transform on
 * every exec, so an allocation failure under memory pressure skipped
 * the signature match AND the daemon scan with no verdict and no log
 * line at all - a silent, complete fail-open. Allocating once at load
 * moves that failure to module-load time, where it is loud (pr_err,
 * and fatal for SHA-256: the trusted-hash lookup and the daemon scan
 * key on it unconditionally, so loading without it would silently
 * degrade every exec to "no hash at all").
 *
 * SHA-256 is mandatory; MD5/SHA-1 only matter when the sigtable holds
 * entries of that algo, so a missing MD5/SHA-1 transform (e.g. on a
 * kernel with the algo unavailable) warns and skips that algo instead
 * of refusing to load. A sigtable entry added later for an unavailable
 * algo then never matches - no worse than a sigtable holding no such
 * entries in the first place.
 *
 * av_tfm_lock is taken around each individual crypto_shash_* call
 * (init/update/final), never across file IO: the workqueue runs
 * av_work_fn() on multiple threads at once, and sharing one transform
 * across them must not interleave on it. Locking per call (rather
 * than once for the whole file) keeps concurrent execs hashing in
 * parallel - a slow or huge file being read by one worker must not
 * stall every other exec's verdict behind a single lock-holder.
 * Sleepable context only (workqueue, never the kprobe pre-handler),
 * so a plain mutex is fine. */
static struct crypto_shash *av_tfm_md5;
static struct crypto_shash *av_tfm_sha1;
static struct crypto_shash *av_tfm_sha256;
static DEFINE_MUTEX(av_tfm_lock);

static int __init av_crypto_init(void) {
  /* Mandatory first: on failure nothing else is allocated yet, so the
   * caller can just return err with no cleanup. */
  av_tfm_sha256 = crypto_alloc_shash("sha256", 0, 0);
  if (IS_ERR(av_tfm_sha256)) {
    int err = PTR_ERR(av_tfm_sha256);

    av_tfm_sha256 = NULL;
    pr_err("kernel-av: crypto_alloc_shash(sha256) failed: %d - refusing to "
           "load without it\n",
           err);
    return err;
  }
  av_tfm_md5 = crypto_alloc_shash("md5", 0, 0);
  if (IS_ERR(av_tfm_md5)) {
    pr_warn("kernel-av: crypto_alloc_shash(md5) failed: %d - MD5 sigtable "
            "entries will never match\n",
            (int)PTR_ERR(av_tfm_md5));
    av_tfm_md5 = NULL;
  }
  av_tfm_sha1 = crypto_alloc_shash("sha1", 0, 0);
  if (IS_ERR(av_tfm_sha1)) {
    pr_warn("kernel-av: crypto_alloc_shash(sha1) failed: %d - SHA-1 sigtable "
            "entries will never match\n",
            (int)PTR_ERR(av_tfm_sha1));
    av_tfm_sha1 = NULL;
  }
  return 0;
}

static void av_crypto_exit(void) {
  /* No lifetime worry: both callers run after every hash_file_multi()
   * has finished - av_exit() calls this after destroy_workqueue()
   * flushes all pending work, and av_init()'s error path only reaches
   * it when init failed before any work could be queued. */
  crypto_free_shash(av_tfm_md5);
  crypto_free_shash(av_tfm_sha1);
  crypto_free_shash(av_tfm_sha256);
  av_tfm_md5 = NULL;
  av_tfm_sha1 = NULL;
  av_tfm_sha256 = NULL;
}

/* Captures the identity of the file hash_file_multi() hashed, so a
 * signature/daemon verdict can be logged against something more
 * forensically specific than a path string alone. Since the exec hook
 * moved to security_bprm_check, that file is the exec's own
 * bprm->file, so dev/ino here identify the image that actually ran. */
struct av_file_identity {
  dev_t dev;
  unsigned long ino;
  loff_t size;
};

static void bin_to_hex(const u8 *bin, size_t bin_len, char *hex_out) {
  size_t i;

  for (i = 0; i < bin_len; i++)
    snprintf(hex_out + i * 2, 3, "%02x", bin[i]);
  hex_out[bin_len * 2] = '\0';
}

/* Computes MD5, SHA-1, and SHA-256 of `f` in a single read pass. MUST
 * be called from a sleepable (process) context only. `f` is the exec's
 * own bprm->file (see struct av_work) - borrowed, not opened or closed
 * here. The kernel opened it for exec with O_RDONLY, so FMODE_READ is
 * set even for an execute-only (--x) binary, and kernel_read() with a
 * local `pos` never touches f->f_pos, which the binfmt loader may be
 * using concurrently. `ident_out` (optional, may be NULL) is filled in
 * with `f`'s identity - see struct av_file_identity above. */
static int hash_file_multi(struct file *f, struct av_digest *out,
                           struct av_file_identity *ident_out) {
  u8 md5_bin[16], sha1_bin[20], sha256_bin[32];
  /* SHA-256 is always computed - av_behavior_record_exec()'s
   * trusted-hash lookup and the netlink scan request to avd
   * both key on it unconditionally, regardless of what the sigtable
   * holds. MD5/SHA-1 exist purely to match against sigtable entries
   * of that algo, so skip computing them when the sigtable holds
   * none - wasted crypto work in the common case (SHA-256-only
   * signature DBs). */
  bool need_md5 = av_sigtable_algo_count(AV_ALGO_MD5) > 0;
  bool need_sha1 = av_sigtable_algo_count(AV_ALGO_SHA1) > 0;
  struct algo_ctx ctx[3] = {
      {need_md5 && av_tfm_md5, av_tfm_md5, NULL, md5_bin, sizeof(md5_bin),
       out->md5},
      {need_sha1 && av_tfm_sha1, av_tfm_sha1, NULL, sha1_bin,
       sizeof(sha1_bin), out->sha1},
      /* SHA-256 is always usable here: av_crypto_init() refuses to load
       * without it (see above), so no NULL check needed. */
      {true, av_tfm_sha256, NULL, sha256_bin, sizeof(sha256_bin), out->sha256},
  };
  void *buf = NULL;
  loff_t pos = 0;
  ssize_t n;
  int ret = 0;
  int i;

  /* Skipped algos' out->{md5,sha1} must not be left as uninitialized
   * stack garbage - av_sigtable_match() will still strlen()/hash
   * whatever's in there for every algo, even ones with zero entries
   * to match against, so an unterminated buffer here is a kernel
   * out-of-bounds read waiting to happen. */

  memset(out, 0, sizeof(*out));

  /* Only hash regular files, and only up to MAX_HASH_FILE_SIZE - see
   * the macro comment. The exec path's own open already refuses a
   * non-regular file (-EACCES) before security_bprm_check() runs, so
   * the S_ISREG check is defense in depth rather than a live case. */
  if (!S_ISREG(file_inode(f)->i_mode)) {
    ret = -EINVAL;
    goto out;
  }
  if (i_size_read(file_inode(f)) > MAX_HASH_FILE_SIZE) {
    ret = -EFBIG;
    goto out;
  }

  /* Identity of the file we're about to hash - captured here, right
   * after confirming it's a regular file we're actually going to
   * read, so it reflects the exact inode the digest below was
   * computed from. */
  if (ident_out) {
    struct inode *inode = file_inode(f);

    ident_out->dev = inode->i_sb->s_dev;
    ident_out->ino = inode->i_ino;
    ident_out->size = i_size_read(inode);
  }

  for (i = 0; i < 3; i++) {
    if (!ctx[i].active)
      continue;
    /* Per-exec shash_desc on the shared cached transform (see
     * av_tfm_*): only the desc and read buffer can still fail here
     * with -ENOMEM, and av_work_fn() already logs those distinctly. */
    ctx[i].desc = kmalloc(
        sizeof(*ctx[i].desc) + crypto_shash_descsize(ctx[i].tfm), GFP_KERNEL);
    if (!ctx[i].desc) {
      ret = -ENOMEM;
      goto out;
    }
    ctx[i].desc->tfm = ctx[i].tfm;
    /* Per-op av_tfm_lock (see its comment): serialize on the shared
     * transform for exactly this call, never across file IO. */
    mutex_lock(&av_tfm_lock);
    ret = crypto_shash_init(ctx[i].desc);
    mutex_unlock(&av_tfm_lock);
    if (ret)
      goto out;
  }

  buf = kmalloc(READ_CHUNK_SIZE, GFP_KERNEL);
  if (!buf) {
    ret = -ENOMEM;
    goto out;
  }

  while ((n = kernel_read(f, buf, READ_CHUNK_SIZE, &pos)) > 0) {
    /* The i_size_read() check above only bounds the size at open
     * time - a file that keeps growing while this loop reads it
     * (e.g. a shell script appending to itself; ETXTBSY only
     * protects an exec'd interpreter's own image, not a script file
     * it's reading) would otherwise let kernel_read() keep consuming
     * data forever, pinning this worker thread indefinitely. `pos`
     * is kernel_read()'s own running byte count, so re-checking it
     * against the same cap here catches that case the same way. */
    if (pos > MAX_HASH_FILE_SIZE) {
      ret = -EFBIG;
      goto out;
    }
    for (i = 0; i < 3; i++) {
      if (!ctx[i].active)
        continue;
      /* Same per-op locking as the init loop above - the read itself
       * stays outside the lock so workers hash in parallel. */
      mutex_lock(&av_tfm_lock);
      ret = crypto_shash_update(ctx[i].desc, buf, n);
      mutex_unlock(&av_tfm_lock);
      if (ret)
        goto out;
    }
    /* Sleepable kworker: yield each chunk so a large cached file can't
     * monopolize the CPU on CONFIG_PREEMPT_NONE. */
    cond_resched();
  }
  if (n < 0) {
    ret = n;
    goto out;
  }

  for (i = 0; i < 3; i++) {
    if (!ctx[i].active)
      continue;
    mutex_lock(&av_tfm_lock);
    ret = crypto_shash_final(ctx[i].desc, ctx[i].digest_bin);
    mutex_unlock(&av_tfm_lock);
    if (ret)
      goto out;
    bin_to_hex(ctx[i].digest_bin, ctx[i].digest_bin_len, ctx[i].digest_hex);
  }

out:
  kfree(buf);
  for (i = 0; i < 3; i++)
    kfree(ctx[i].desc);
  return ret;
}

/* ---- operator-configurable daemon-unavailable policy ----
 *
 * See docs/netlink-protocol.md's fail-open/fail-closed discussion:
 * when av_netlink_scan_request() below returns non-zero (no daemon
 * registered, or it didn't answer within DAEMON_TIMEOUT_MS), the
 * original design always failed open (let the exec proceed, log it
 * as such) on the reasoning that avd crashing/restarting shouldn't
 * itself become a denial-of-service against every unsigned exec on
 * the system. That's still the default (0 = fail-open) - this only
 * makes it a runtime choice instead of a fixed one, for an operator
 * who'd rather block on "no verdict" than risk letting something
 * through unscanned (a hardened/high-assurance deployment, e.g.).
 * Plain atomic_t, not a mutex-guarded value: it's a single word read
 * on every daemon-path exec and written rarely (an operator toggling
 * it), so atomic load/store is both sufficient and cheaper than a
 * lock for this access pattern.
 *
 * TIMING NOTE, and the fix for it: this flag used to be read directly
 * inside av_work_fn() below - i.e. asynchronously, whenever that
 * exec's workqueue item happened to run - rather than captured at the
 * kprobe/exec moment itself. That meant an exec that started (and was
 * allowed past the kprobe) while this was still fail-open could still
 * be killed if an operator flipped it to fail-closed before that
 * specific exec's work item was processed - the process saw the
 * policy as of *verdict* time, not launch time, and that window grew
 * with workqueue backlog. handler_pre_bprm_check() now snapshots
 * this into struct av_work's fail_closed field at kprobe time
 * instead, so av_work_fn() enforces the policy that was in
 * effect when the exec was actually observed - flipping this
 * interactively no longer risks retroactively killing execs (including
 * your own shell's) that already committed under the old policy. */
static atomic_t av_daemon_fail_closed = ATOMIC_INIT(0);

static int daemon_policy_proc_show(struct seq_file *m, void *v) {
  seq_printf(m, "%s\n",
             atomic_read(&av_daemon_fail_closed) ? "fail-closed" : "fail-open");
  return 0;
}

static int daemon_policy_proc_open(struct inode *inode, struct file *file) {
  return single_open(file, daemon_policy_proc_show, NULL);
}

/* Small, fixed-vocabulary write ("fail-open" or "fail-closed" plus a
 * trailing newline) - same terminator-required convention as
 * protected_proc_write() in behavior.c, for the same reason (a
 * mandatory trailing newline is what actually distinguishes a
 * complete write from a truncated first chunk of a larger one, not
 * just the size cap alone). ppos is only read here, but proc_write
 * must match struct proc_ops's fixed non-const loff_t * signature
 * exactly - same class of false positive as protected_proc_write()'s
 * own identical suppression. */
/* cppcheck-suppress constParameterCallback */
static ssize_t daemon_policy_proc_write(struct file *file, const char __user *ubuf, size_t count, loff_t *ppos) {
  char kbuf[32];
  size_t len;

  if (*ppos != 0)
    return -EINVAL;
  if (count >= sizeof(kbuf))
    return -EINVAL;
  if (copy_from_user(kbuf, ubuf, count))
    return -EFAULT;
  kbuf[count] = '\0';

  len = strlen(kbuf);
  if (len == 0 || kbuf[len - 1] != '\n')
    return -EINVAL;
  kbuf[--len] = '\0';
  if (len > 0 && kbuf[len - 1] == '\r')
    kbuf[--len] = '\0';

  /* Compare the fully trimmed buffer directly, not just its first
   * whitespace-delimited token (an earlier sscanf(kbuf, "%15s", ...)
   * version parsed only the first token, so a write like
   * "fail-closed unexpected\n" silently enabled fail-closed instead
   * of being rejected - this keeps the proc interface's documented
   * fixed-vocabulary contract actually enforced). */
  if (!strcasecmp(kbuf, "fail-open")) {
    atomic_set(&av_daemon_fail_closed, 0);
  } else if (!strcasecmp(kbuf, "fail-closed")) {
    atomic_set(&av_daemon_fail_closed, 1);
  } else {
    return -EINVAL;
  }

  pr_info("kernel-av: daemon-unavailable policy set to %s\n", kbuf);
  return count;
}

static const struct proc_ops daemon_policy_proc_ops = {
    .proc_open = daemon_policy_proc_open,
    .proc_read = seq_read,
    .proc_write = daemon_policy_proc_write,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

static struct proc_dir_entry *daemon_policy_proc_entry;

/* Shared kill-and-log helper, mirroring behavior.c's kill_with_reason -
 * see its comment for why the PID-1 guard is unconditional and
 * non-negotiable regardless of what triggered detection.
 *
 * v1.0.0-merge: structured key=value log format (event=... type=...
 * etc.) instead of free-form sentences, so dmesg output is grep/awk-
 * parseable for any future log aggregation. Kept on one line per
 * event deliberately.
 *
 * `target_pid` names the thread group. Never a thread id: exec from a
 * thread other than the leader takes over the leader's pid and drops its
 * own, so a pid taken in the exec hook would name nothing by the time a
 * verdict is in. */
static void av_kill(struct pid *target_pid, const char *path, const char *type,
                    const char *reason, const struct av_file_identity *ident) {
  char *protected_path;
  char *esc_path;
  bool killed;
  /* path/protected_exe go through av_log_escape() (logfmt.c), not a
   * bare %s or %*pE, in every log line here (#166): a filename can
   * contain quotes or newlines, which would otherwise forge extra
   * fields or whole log lines in these quoted key=value records -
   * and %*pE leaves '"' unescaped, see logfmt.c. Ordinary paths
   * render identically, so nothing greppable changes for them. Same
   * idiom as the hash-error/clean lines in av_work_fn(). A kmalloc
   * failure logs "?" for the field, never skips the check or kill. */
  esc_path = av_log_escape(path, GFP_KERNEL);
  /* PID 1 checked before the PATH_MAX allocation below: killing init
   * can panic the kernel, so bail before spending it. */
  if (pid_nr(target_pid) == 1) {
    pr_alert("kernel-av: event=suppressed action=none type=%s "
             "path=\"%s\" reason=\"%s\" pid=1\n",
             type, av_log_str(esc_path), reason);
    kfree(esc_path);
    return;
  }
  /* PATH_MAX (4096) is far too large for the kernel stack - heap-
   * allocate rather than declare a PATH_MAX array here, same reasoning
   * as kill_with_reason()'s identical pattern in behavior.c. Sleepable
   * context (workqueue), GFP_KERNEL is fine. A kmalloc failure just
   * drops the protected-exe path from the log line, not the check
   * itself - av_behavior_target_is_protected() tolerates NULL path_out. */
  protected_path = kmalloc(PATH_MAX, GFP_KERNEL);

  /* See behavior.h's comment on av_behavior_target_is_protected() -
   * an operator-managed allow-list, same suppressed-not-skipped
   * treatment as the PID-1 guard above. */
  if (av_behavior_target_is_protected(target_pid, protected_path, PATH_MAX)) {
    char *esc_exe =
        protected_path ? av_log_escape(protected_path, GFP_KERNEL) : NULL;

    pr_alert("kernel-av: event=suppressed action=none type=%s "
             "path=\"%s\" reason=\"%s\" pid=%d protected_exe=\"%s\"\n",
             type, av_log_str(esc_path), reason, pid_nr(target_pid),
             av_log_str(esc_exe));
    kfree(esc_exe);
    kfree(protected_path);
    kfree(esc_path);
    return;
  }
  kfree(protected_path);

  /* Signals the whole group through a live thread. If the process is
   * already gone, the detection is still logged: see the same call in
   * behavior.c. */
  killed = kill_pid(target_pid, SIGKILL, 1) != -ESRCH;
  /* The only current callers always pass &ident (a local struct,
   * never NULL) - but av_kill() takes a pointer and this is a
   * module that SIGKILLs things, so a cheap guard against a future
   * caller passing NULL (or ident becoming optional) is worth it
   * over a kernel NULL-deref here. Falls back to a log line
   * without the dev/ino/size identity fields rather than skipping
   * the kill - inconclusive identity info doesn't mean don't act
   * on the type/reason that got us to av_kill() in the first
   * place. target=exited comes before the path: printk cuts a record
   * off at 1024 bytes, and a path can be longer. */
  if (ident) {
    pr_alert(
        "kernel-av: event=detected action=%s type=%s "
        "path=\"%s\" reason=\"%s\" pid=%d dev=%u:%u ino=%lu size=%lld\n",
        killed ? "kill" : "none target=exited", type, av_log_str(esc_path),
        reason, pid_nr(target_pid), MAJOR(ident->dev), MINOR(ident->dev),
        ident->ino, (long long)ident->size);
  } else {
    pr_alert("kernel-av: event=detected action=%s type=%s "
             "path=\"%s\" reason=\"%s\" pid=%d\n",
             killed ? "kill" : "none target=exited", type,
             av_log_str(esc_path), reason, pid_nr(target_pid));
  }
  kfree(esc_path);
}

/* Releases everything an av_work holds. */
static void av_work_free(struct av_work *aw) {
  fput(aw->file);
  put_pid(aw->target_pid);
  kfree(aw);
  av_work_release();
}

/* Identity of the pinned exec file in the form userspace fstat() reports
 * it, for the daemon's "is this still the file the kernel hashed" check
 * (issue #227). Deliberately vfs_getattr() rather than inode->i_sb->s_dev/
 * i_ino (what av_file_identity carries for logging): btrfs subvolumes and
 * overlayfs report a different st_dev/st_ino through ->getattr than the
 * raw inode fields, and a mismatch there would make avd refuse every
 * legitimate exec on those filesystems. Returns false when getattr
 * fails. The daemon is then not asked at all: an identity-free request
 * is avd's compatibility mode for pre-#227 modules, which scans
 * whatever the path names now, so av_work_fn() treats the exec as
 * unverified instead (fail-closed kills, fail-open logs it). */
static bool av_scan_ident_of(struct file *file, struct av_scan_ident *out) {
  struct kstat st;

  if (vfs_getattr(&file->f_path, &st, STATX_INO, AT_STATX_SYNC_AS_STAT))
    return false;
  out->dev_major = MAJOR(st.dev);
  out->dev_minor = MINOR(st.dev);
  out->ino = st.ino;
  return true;
}

/* Runs in a kernel worker thread - safe to sleep, do file I/O, use
 * GFP_KERNEL. This is where all "heavy" work happens.
 *
 * What's hashed is aw->file, the exec's own bprm->file pinned in
 * handler_pre_bprm_check(), so the digest is of the exact image the
 * kernel is executing. An earlier design hashed a SEPARATE, LATER
 * open of the pathname and could be raced by swapping the file or a
 * symlink in between; with no second open, there's nothing to swap.
 *
 * STILL KILL-AFTER-EXEC: this runs asynchronously, so the exec has
 * usually already committed and the new image may run briefly before
 * a verdict kills it. Holding the exec until a verdict exists is the
 * fanotify FAN_OPEN_EXEC_PERM work in avd (#176), not something a
 * kprobe can do. */
static void av_work_fn(struct work_struct *w) {
  struct av_work *aw = container_of(w, struct av_work, work);
  struct av_digest digest;
  struct av_file_identity ident;
  char sig_name[AV_SIG_NAME_LEN];
  char reason[AV_SIG_NAME_LEN + 32];
  char *abs_path;
  char *esc_path;
  int ret;

  /* TEST-ONLY delay (see av_toctou_test_delay_ms): a no-op whenever the
   * knob is at its default 0, i.e. in every production configuration.
   * Placed before this work item looks at the file at all - the
   * d_path() below and the hash - so a test can rename or unlink the
   * pathname while it is parked. The request then carries the
   * " (deleted)" form d_path() gives an unlinked image, which avd
   * cannot open either, so #227's UNAVAILABLE answer is unchanged.
   * The self-delete check does not depend on this record at all (it
   * matches on the dentry, from the exec-time kprobe). Read once and
   * clamped so a
   * racing sysfs write of a bogus value cannot stall a worker
   * indefinitely. */
  {
    int delay_ms = READ_ONCE(av_toctou_test_delay_ms);

    if (delay_ms > 0) {
      if (delay_ms > AV_TOCTOU_TEST_DELAY_MAX_MS)
        delay_ms = AV_TOCTOU_TEST_DELAY_MAX_MS;
      msleep(delay_ms);
    }
  }

  /* d_path() of the kernel's own resolved f_path, used in every log
   * line below and recorded as this process's exec_path, which the
   * self-delete report prefers for its log line. Absolute, with
   * symlinks already followed (a /usr/bin/python symlink exec records
   * the real target's path), and " (deleted)"-suffixed if the file was
   * unlinked after the exec opened it. A d_path() failure leaves an
   * empty string rather than a misleading partial path. */
  abs_path = kmalloc(PATH_MAX, GFP_KERNEL);
  if (!abs_path) {
    av_work_free(aw);
    return;
  }
  {
    char *p = d_path(&aw->file->f_path, abs_path, PATH_MAX);

    if (IS_ERR(p))
      abs_path[0] = '\0';
    else
      memmove(abs_path, p, strlen(p) + 1);
  }
  ret = hash_file_multi(aw->file, &digest, &ident);
  if (ret) {
    /* A hash failure skips both the signature match and the daemon
     * scan below, i.e. the exec is allowed without any verdict -
     * fail-open. Log it distinctly (with the errno) instead of
     * silently folding it into a clean skip: the errno tells a
     * benign race (-ENOENT, target already gone) apart from a
     * resource failure (-ENOMEM from the per-exec shash_desc/read-buffer
     * kmallocs - the transforms themselves are allocated once at load
     * now, so their allocation failure fails the load instead of an
     * exec - or a crypto_shash_init/update/final error) that left real
     * executables unscanned. pr_warn_ratelimited, not pr_info: an
     * unscanned exec is worth a warning, and _ratelimited caps the
     * flood if this ever fires per-exec under memory pressure.
     * Path goes through av_log_escape(), not %s or %*pE: a filename
     * can contain quotes or newlines, which would otherwise forge
     * extra fields or whole log lines in this quoted key=value
     * record (see logfmt.c for why %*pE isn't enough). Ordinary
     * paths render identically, so nothing greppable changes for
     * them. No behavior change - still skips to out. */
    esc_path = av_log_escape(abs_path, GFP_KERNEL);
    pr_warn_ratelimited("kernel-av: event=skip reason=hash-error path=\"%s\" "
                        "pid=%d err=%d\n",
                        av_log_str(esc_path), pid_nr(aw->target_pid), ret);
    kfree(esc_path);
    goto out;
  }

  /* Record regardless of verdict below - if this process gets killed
   * immediately it'll never reach the unlink hook anyway, and this
   * keeps the recording logic in one place rather than duplicated
   * across the signature-match/daemon-match/clean branches. */
  av_behavior_record_exec(aw->tgid, abs_path, aw->file->f_path.dentry,
                          digest.sha256, aw->start_time);

  if (av_sigtable_match(&digest, sig_name, sizeof(sig_name))) {
    snprintf(reason, sizeof(reason), "signature:%s", sig_name);
    av_kill(aw->target_pid, abs_path, "signature", reason, &ident);
    goto out;
  }

  /* No signature match - ask the userspace daemon (avd) for a second
   * opinion (YARA/heuristics, once those land in v0.3.0+). Fail-open:
   * if there's no daemon connected or it doesn't answer in time, we
   * fall through and log clean rather than blocking exec indefinitely
   * or killing on inconclusive information. See docs/netlink-protocol.md. */
  {
    int verdict = AV_VERDICT_CLEAN;
    char rule_name[AV_RULE_NAME_MAXLEN + 1] = "";
    struct av_scan_ident sid;
    bool have_sid = av_scan_ident_of(aw->file, &sid);
    int nl_ret;

    if (have_sid) {
      nl_ret = av_netlink_scan_request(
          abs_path, digest.sha256, pid_nr(aw->target_pid), &sid, &verdict,
          rule_name, sizeof(rule_name), DAEMON_TIMEOUT_MS);
    } else {
      /* We hashed the pinned file but can't name it to avd, which
       * could then only scan whatever the path names now - or answer
       * CLEAN if it names nothing. Don't ask: take the same "no
       * verdict for the hashed file" branch as an UNAVAILABLE reply,
       * so aw->fail_closed decides, never a by-path scan. */
      nl_ret = 0;
      verdict = AV_VERDICT_UNAVAILABLE;
    }
    if (nl_ret == 0 && verdict == AV_VERDICT_MALICIOUS) {
      snprintf(reason, sizeof(reason), "daemon:%s", rule_name);
      av_kill(aw->target_pid, abs_path, "daemon", reason, &ident);
    } else if (nl_ret == 0 && verdict == AV_VERDICT_UNAVAILABLE) {
      /* No verdict for the inode we hashed. Either avd answered
       * UNAVAILABLE - the path names a different file now
       * (rename-swap) or nothing (unlink), and /proc/<pid>/exe didn't
       * lead back to it either (issue #227) - or vfs_getattr() failed
       * and avd was never asked (have_sid above). That is "no
       * verdict", not "clean" - same policy as a timeout
       * (aw->fail_closed, captured at kprobe time), but logged
       * distinctly at warn because a swap in this window is exactly
       * what an evasion attempt looks like. */
      if (aw->fail_closed) {
        av_kill(aw->target_pid, abs_path, "fail-closed",
                have_sid ? "daemon-unavailable" : "identity-unavailable",
                &ident);
      } else {
        esc_path = av_log_escape(abs_path, GFP_KERNEL);
        pr_warn_ratelimited("kernel-av: event=unverified type=daemon "
                            "path=\"%s\" pid=%d sha256=%s dev=%u:%u ino=%lu "
                            "(%s)\n",
                            av_log_str(esc_path), pid_nr(aw->target_pid),
                            digest.sha256, MAJOR(ident.dev), MINOR(ident.dev),
                            ident.ino,
                            have_sid ? "daemon could not open the hashed file"
                                     : "could not read the hashed file's "
                                       "identity; daemon not asked");
        kfree(esc_path);
      }
    } else if (nl_ret == 0) {
      /* pr_info_ratelimited, not plain pr_info: this fires for
       * every exec that reaches the daemon path (i.e. every
       * clean, non-signature-matched exec on the system), which
       * used to mean an unconditional dmesg line per exec.
       * Deliberately NOT pr_debug_ratelimited - that would make
       * it a silent no-op by default (needs CONFIG_DYNAMIC_DEBUG
       * enabled per call site, which this project doesn't set
       * up anywhere, and would also break test_detection.sh's
       * dmesg grep for this exact line below). _ratelimited()
       * keeps it visible at its current pr_info level while
       * capping it to the kernel's default rate limit
       * (10 msgs/5s) instead of one line per exec. */
      esc_path = av_log_escape(abs_path, GFP_KERNEL);
      pr_info_ratelimited("kernel-av: event=clean type=daemon path=\"%s\" "
                          "pid=%d md5=%s sha1=%s sha256=%s dev=%u:%u ino=%lu\n",
                          av_log_str(esc_path), pid_nr(aw->target_pid),
                          digest.md5, digest.sha1, digest.sha256,
                          MAJOR(ident.dev), MINOR(ident.dev), ident.ino);
      kfree(esc_path);
    } else if (aw->fail_closed) {
      /* Operator had opted into fail-closed via
       * /proc/kernel_av_daemon_policy as of THIS exec's kprobe time
       * (see the policy comment above av_daemon_fail_closed's
       * declaration for why that's aw->fail_closed and not a fresh
       * atomic_read() here) - -ENOTCONN/-ETIMEDOUT/other error is
       * treated as "no verdict, don't trust it" rather than "clean".
       * Goes through the same av_kill() as every other kill path, so
       * it still respects the PID-1 guard and the operator-managed
       * protected-path allow-list - fail-closed mode changes what
       * "inconclusive" means, not those existing safety rails. */
      snprintf(reason, sizeof(reason), "no-verdict:err=%d", nl_ret);
      av_kill(aw->target_pid, abs_path, "fail-closed", reason, &ident);
    } else {
      /* -ENOTCONN (no daemon), -ETIMEDOUT, or another error -
       * fail open (the default - see the policy comment above this
       * function), but log distinctly so this is visible/greppable
       * separately from a genuine daemon-confirmed clean verdict.
       * Same pr_info_ratelimited reasoning as above. */
      esc_path = av_log_escape(abs_path, GFP_KERNEL);
      pr_info_ratelimited("kernel-av: event=clean type=fail-open path=\"%s\" "
                          "pid=%d md5=%s sha1=%s sha256=%s err=%d\n",
                          av_log_str(esc_path), pid_nr(aw->target_pid),
                          digest.md5, digest.sha1, digest.sha256, nl_ret);
      kfree(esc_path);
    }
  }

out:
  kfree(abs_path);
  av_work_free(aw);
}

/* Atomic context - the ONLY things allowed here: taking references,
 * GFP_ATOMIC allocation, reading regs, and scheduling work.
 *
 * Probes security_bprm_check(struct linux_binprm *bprm), which the
 * exec path calls from search_binary_handler() after opening the
 * target and before trying any binfmt loader. That one call site
 * covers execve, execveat (including AT_EMPTY_PATH and memfd fileless
 * exec, where bprm->file is the fd's own file), fexecve, and
 * kernel-initiated execs (kernel_execve(), usermode helpers), with no
 * syscall-specific argument decoding.
 *
 * This replaces kprobes on __x64_sys_execve/__x64_sys_execveat, which
 * had to strncpy_from_user() the pathname from atomic context. That
 * copy can't fault in a non-resident page, so a pathname on a cold
 * page made it fail with -EFAULT and the exec went unscanned
 * deterministically (#87, reproduced every CI run by
 * tests/qemu-boot/cold_launcher.c). Here the pathname is already in
 * kernel memory and nothing reads user memory at all.
 *
 * search_binary_handler() runs again for each interpreter level: a
 * "#!/bin/sh" script calls this once for the script, then again with
 * bprm->file = /bin/sh. Only the first level is scanned, matching the
 * old syscall-entry hook, which saw only the path passed to execve().
 * Scanning the interpreter too would hash /bin/sh on every script
 * exec, and the self-delete identity would become the interpreter's
 * instead of the script's. alloc_bprm() sets bprm->interp = bprm->filename, and
 * only bprm_change_interp() (binfmt_script, binfmt_misc) repoints
 * interp, so pointer equality identifies the first level. */
static int handler_pre_bprm_check(struct kprobe *p, struct pt_regs *regs) {
  struct linux_binprm *bprm =
      (struct linux_binprm *)regs_get_kernel_argument(regs, 0);
  struct av_work *aw;

  if (!bprm || !bprm->file)
    return 0;
  if (bprm->interp != bprm->filename)
    return 0;

  /* Before the work budget check: the identity is a cheap, bounded
   * record of its own, and an exec flood that exhausts the budget must
   * not also blind the self-delete check for that exec. */
  av_behavior_exec_ident_stage(bprm->file);

  if (!av_work_admit())
    return 0;

  aw = kmalloc(sizeof(*aw), GFP_ATOMIC);
  if (!aw) {
    av_work_release();
    return 0;
  }

  aw->file = get_file(bprm->file);
  /* The group, not the thread: see av_kill(). */
  aw->target_pid = get_pid(task_tgid(current));
  aw->tgid = task_tgid_nr(current);
  aw->start_time = current->group_leader->start_time;
  aw->fail_closed = atomic_read(&av_daemon_fail_closed);
  INIT_WORK(&aw->work, av_work_fn);
  queue_work(av_wq, &aw->work);

  return 0;
}

/* Probes security_bprm_committing_creds(), which begin_new_exec()
 * calls once per exec, after the point of no return. It promotes
 * whatever handler_pre_bprm_check() staged for this thread group to the
 * identity of the image now running (see struct av_exec_ident in
 * behavior.c for why staging and committing are separate). No argument
 * is needed: it promotes whatever handler_pre_bprm_check() staged. Atomic
 * context, like every pre-handler here. */
/* cppcheck-suppress constParameterCallback */
static int handler_pre_bprm_committing(struct kprobe *p, struct pt_regs *regs) {
  av_behavior_exec_ident_commit();
  return 0;
}

/* ---- self-delete: security_inode_unlink / security_inode_rename ---- */

struct av_selfdel_work {
  struct work_struct work;
  struct pid *target_pid;
  pid_t tgid;
  const struct dentry *cookie; /* compared, never dereferenced */
  bool overwrite;              /* rename over the image, not unlink */
  char *path;                  /* PATH_MAX, dentry_path_raw() fallback */
};

static void av_selfdel_work_fn(struct work_struct *w) {
  struct av_selfdel_work *sw = container_of(w, struct av_selfdel_work, work);

  av_behavior_report_self_delete(sw->tgid, sw->cookie, sw->path, PATH_MAX,
                                 sw->overwrite, sw->target_pid);
  kfree(sw->path);
  put_pid(sw->target_pid);
  kfree(sw);
  av_selfdel_release();
}

/* A matched self-delete whose report could not be queued: the process
 * removes its image unobserved, so say so. Atomic context. */
static void selfdel_missed(const char *why) {
  pr_warn_ratelimited("kernel-av: event=skip reason=%s pid=%d\n", why,
                      task_tgid_nr(current));
}

/* Called from the two inode-level probes below with the dentry about to
 * be removed (unlink) or replaced (rename's target). Atomic context.
 * The decision is made here, on the dentry the kernel resolved, so no
 * spelling of the name - symlinked directories, "..", bind mounts,
 * another mount namespace, /proc/self/cwd/... - changes the answer; see
 * struct av_exec_ident in behavior.c.
 *
 * Only a match costs anything beyond an RCU hash lookup. It then
 * renders a log name here, because the work item may not hold a
 * reference to the dentry (a dentry pinned past umount is a "busy
 * inodes" bug at superblock shutdown): dentry_path_raw() is RCU-walk
 * and seqlock based, safe in atomic context, and gives the path within
 * the dentry's filesystem. The report replaces it with the exec-time
 * d_path() when that was recorded.
 *
 * Admitted from av_selfdel_admit()'s own budget, not av_work_admit()
 * (shared with exec work) or the _nonexec one: a self-delete is a kill
 * path and the process is already matched, so neither a burst of exec
 * work nor a flood of unrelated unlinks may crowd its report out. A
 * report that is still dropped (budget or memory) is logged by
 * selfdel_missed().
 *
 * The report targets the thread GROUP (task_tgid()), not the calling
 * thread: the thread that unlinks can exit before the work runs, and a
 * thread pid that no longer names a task would skip the kill while the
 * rest of the process carried on. kill_with_reason() then kills the
 * group through that pid, which also works when the leader is already a
 * zombie. */
static void schedule_selfdel_work(const struct inode *dir,
                                  struct dentry *dentry, bool overwrite) {
  struct av_selfdel_work *sw;
  char *p;

  if (!av_behavior_exec_ident_match(dir, dentry))
    return;
  if (!av_selfdel_admit()) {
    selfdel_missed("selfdel-budget-full");
    return;
  }

  sw = kmalloc(sizeof(*sw), GFP_ATOMIC);
  if (!sw) {
    av_selfdel_release();
    selfdel_missed("selfdel-alloc-failed");
    return;
  }
  sw->path = kmalloc(PATH_MAX, GFP_ATOMIC);
  if (!sw->path) {
    kfree(sw);
    av_selfdel_release();
    selfdel_missed("selfdel-alloc-failed");
    return;
  }
  p = dentry_path_raw(dentry, sw->path, PATH_MAX);
  if (IS_ERR(p))
    strscpy(sw->path, "?", PATH_MAX);
  else
    memmove(sw->path, p, strlen(p) + 1);

  sw->cookie = dentry;
  sw->overwrite = overwrite;
  sw->tgid = task_tgid_nr(current);
  sw->target_pid = get_pid(task_tgid(current));
  INIT_WORK(&sw->work, av_selfdel_work_fn);
  queue_work(av_wq, &sw->work);
}

/* security_inode_unlink(struct inode *dir, struct dentry *dentry):
 * vfs_unlink() calls it with the target's inode locked, after
 * may_delete() and before the filesystem's ->unlink(). Every unlink
 * and unlinkat(fd, name, 0) reaches it whatever the spelling, and so
 * do kernel-internal callers (overlayfs's own upper-layer unlinks, in
 * the same task, pass the upper dentry, which never matches an exec'd
 * overlay dentry; nfsd and other kthreads never have an exec identity).
 * The unlink can still fail after this (a mountpoint's -EBUSY, the
 * filesystem refusing); the attempt is what is flagged, as with the
 * syscall-level hook before. */
static int handler_pre_inode_unlink(struct kprobe *p, struct pt_regs *regs) {
  static atomic_t unmatched = ATOMIC_INIT(0);
  const struct inode *dir =
      (const struct inode *)regs_get_kernel_argument(regs, 0);
  struct dentry *dentry = (struct dentry *)regs_get_kernel_argument(regs, 1);

  av_path_hook_check(&av_path_unlink_hits, &unmatched, av_in_unlink_syscall,
                     "security_path_unlink");
  if (dentry) {
    schedule_selfdel_work(dir, dentry, false);
    /* #266: record the unlink observation HERE, synchronously, on the
     * entry the kernel resolved - before any later open can queue its
     * work item. Deferring this to av_wq let an open that recreated the
     * path run its check before the unlink worker had recorded anything;
     * it also made correlation depend on two workers agreeing on a
     * pathname rendering. Kernel threads have no behavior entry and
     * opens from them are filtered, so skip them. */
    if (!(current->flags & PF_KTHREAD))
      av_behavior_note_unlink_observed(
          task_tgid_nr(current), current->group_leader->start_time,
          av_behavior_dentry_identity(dentry), ktime_get_ns());
  }
  return 0;
}

/* ---- #263: log-only bulk-replacement accounting -----------------------
 * security_inode_rename sees EVERY rename in the system, including the
 * thousands of temp-file replacements a package update or rsync performs.
 * This work item feeds only the new log-only ring in behavior.c;
 * av_behavior_check_rename() stays on the path hook, so each
 * replacement is counted exactly once and no kill path is touched.
 *
 * The cheap checks (RENAME_EXCHANGE, positive target dentry, regular
 * source) run in the atomic pre-handler BEFORE admission or allocation.
 * Allocation is GFP_ATOMIC and a failure just drops the event: a log-only
 * signal can tolerate loss and must never delay or fail the rename. Path
 * rendering mirrors schedule_selfdel_work(): dentry_path_raw() is RCU-walk
 * and seqlock based, safe in atomic context, and gives the path WITHIN the
 * dentry's filesystem - it can be mount-relative, not absolute. */
struct av_replace_work {
  struct work_struct work;
  pid_t tgid;
  u64 process_cookie; /* renaming thread group's leader start_time */
  char *path; /* PATH_MAX, dentry_path_raw() fallback */
};

static void av_replace_work_fn(struct work_struct *w) {
  struct av_replace_work *rw = container_of(w, struct av_replace_work, work);

  av_behavior_note_replace(rw->tgid, rw->path, rw->process_cookie);
  kfree(rw->path);
  kfree(rw);
  av_work_release();
}

static void schedule_replace_work(struct dentry *dentry) {
  struct av_replace_work *rw;
  char *p;

  /* Bounded by the shared non-exec budget so a flood of replacements
   * cannot pin unbounded PATH_MAX buffers. Losing events under pressure
   * is fine here: nothing is killed based on this ring. */
  if (!av_work_admit_nonexec())
    return;

  rw = kmalloc(sizeof(*rw), GFP_ATOMIC);
  if (!rw) {
    av_work_release();
    return;
  }
  rw->path = kmalloc(PATH_MAX, GFP_ATOMIC);
  if (!rw->path) {
    kfree(rw);
    av_work_release();
    return;
  }
  p = dentry_path_raw(dentry, rw->path, PATH_MAX);
  if (IS_ERR(p))
    strscpy(rw->path, "?", PATH_MAX);
  else
    memmove(rw->path, p, strlen(p) + 1);

  rw->tgid = task_tgid_nr(current);
  rw->process_cookie = current->group_leader->start_time;
  INIT_WORK(&rw->work, av_replace_work_fn);
  queue_work(av_wq, &rw->work);
}

/* security_inode_rename(old_dir, old_dentry, new_dir, new_dentry,
 * flags): a rename onto the exec'd name removes it just as an unlink
 * does (rename(decoy, own_exe)). vfs_rename() has already returned for
 * a rename of a name onto itself or another link of the same inode
 * (source == target), so this only sees real replacements. Skipped:
 * a negative new_dentry (nothing is replaced) and RENAME_EXCHANGE
 * (both names survive, swapped). Renaming the executed file itself
 * away is not a delete; its dentry moves with it, so an unlink of the
 * new name later still matches.
 *
 * This also catches an updater that renames a new build over its own
 * running binary. That is the atomic-update idiom, and it is also how
 * a dropper replaces itself with a decoy; the protected-exe list is the
 * per-binary escape hatch, as for every behavioral kill. */
static int handler_pre_inode_rename(struct kprobe *p, struct pt_regs *regs) {
  static atomic_t unmatched = ATOMIC_INIT(0);
  const struct dentry *old_dentry =
      (const struct dentry *)regs_get_kernel_argument(regs, 1);
  const struct inode *new_dir =
      (const struct inode *)regs_get_kernel_argument(regs, 2);
  struct dentry *new_dentry = (struct dentry *)regs_get_kernel_argument(regs, 3);
  unsigned int flags = (unsigned int)regs_get_kernel_argument(regs, 4);

  atomic_inc(&av_inode_rename_hits);
  av_path_hook_check(&av_path_rename_hits, &unmatched, av_in_rename_syscall,
                     "security_path_rename");
  if (!new_dentry || (flags & RENAME_EXCHANGE) || !d_is_positive(new_dentry))
    return 0;
  schedule_selfdel_work(new_dir, new_dentry, true);

  /* #263: count only replacements of EXISTING REGULAR files. The
   * destination is the file being replaced, so it must be regular too:
   * renaming a regular file over a symlink is not a regular-file
   * replacement. Keep that check separate from the source-type check.
   * All cheap checks are done here, before any admission or allocation.
   * This is log-only; it never changes the rename's outcome. */
  if (old_dentry && d_is_reg(old_dentry) && d_is_reg(new_dentry))
    schedule_replace_work(new_dentry);
  return 0;
}

/* ---- vfs_open: write-intent open tracking at the VFS layer ----
 *
 * The source for the rapid-write and sensitive-path-write heuristics.
 * Why the VFS layer rather than a syscall-entry probe:
 *   - No user-memory copy. The syscall-entry hook copied the filename
 *     with strncpy_from_user() in atomic context, which fails (the event
 *     is silently dropped) when the string sits on a page that is not
 *     resident, and reads the string before the kernel does, so another
 *     thread can rewrite it in between. Here the kernel has already
 *     resolved the file; we pin its struct path and freeze the sensitive
 *     path verdict at hook entry, before an ancestor can be renamed.
 *     The full pathname is re-rendered in the worker only for logging
 *     and the rapid-write hash - never for the sensitive-path decision.
 *   - Every spelling of open is seen: open(), creat(), openat2(),
 *     io_uring, not just openat().
 *   - The path is canonical (symlinks followed, no "..", no dfd/cwd
 *     resolution to get wrong).
 *   - Only opens that passed the permission checks are seen: a denied
 *     write to a sensitive path is no longer counted. That is deliberate:
 *     a write the kernel refused did no harm, and counting it only adds
 *     false-positive kill risk.
 *
 * Skipped: kernel threads, O_PATH, and FMODE_BACKING files (overlayfs
 * opens a backing file for every overlay open; the overlay file itself
 * is the one the user sees, and counting both would double every open in
 * a container toward the rapid-write threshold), and POSIX message
 * queues, which are files only inside the kernel. A file without a name
 * (O_TMPFILE) counts as a new file, see av_open_is_unnamed().
 *
 * entry_file_open() freezes f_flags (O_CREAT/O_EXCL/O_TRUNC), FMODE_CREATED
 * (as seen at entry) and the entry-rendered path verdicts; the exit handler
 * widens `created` with FMODE_CREATED at probed-fn exit and, for finish_open(),
 * a late-set atomic-open creation (see av_finish_open_creates_late()), so
 * behavior.c can apply the created-vs-existing split from #256. A successful open can
 * still be denied later by security_file_post_open(), so the exit handler's
 * zero return is not a final guarantee - the same residual false-positive
 * risk the old hook had. */
/* Observation captured at kretprobe entry. It lives in ri->data and holds
 * NO references at all: no path_get(), no get_task_pid(), no work slot.
 * That is deliberate - unregister_kretprobe() disables the return handlers
 * of outstanding instances rather than calling them, so any reference
 * taken at entry would leak on rmmod while a FUSE/FIFO opener is blocked,
 * pinning a mount and preventing unmount. The raw struct file pointer is
 * safe here: the open itself holds a reference to it until the probed
 * function returns, and the exit handler runs in the opening task's
 * context. Work admission, allocation and path pinning happen there. */
struct av_fileopen_obs {
  const struct file *file; /* borrowed; valid only until probed fn returns */
  pid_t pid;
  int flags;
  enum av_path_class cls;
  bool cls_known;
  bool pseudo;
  bool noise;
  bool chrooted; /* av_task_is_chrooted() around the entry rendering */
  bool created; /* FMODE_CREATED at entry; consumed by #263's split */
  /* finish_open() only: the dentry argument was negative at entry (not
   * found by lookup). Distinguishes a create attempt from opening an
   * existing file for filesystems that reach finish_open() for both and
   * do not set FMODE_CREATED for nonexclusive creates (cifs on 6.17+). */
  bool entry_negative;
  u32 path_hash;
  /* #266 correlation inputs, frozen at observation time: the resolved
   * directory entry's identity, the thread group's start_time (shared by
   * all its threads, changed by pid reuse) and probe-time timestamps
   * (monotonic ns for exact unlink/open ordering, jiffies for the
   * recreate ring). The worker must correlate against what was
   * observed, not against when it happened to run. */
  u64 unlink_identity;
  u64 unlink_observed_ns; /* matching unlink frozen at entry, 0 = none */
  u64 process_cookie;
  u64 observed_ns;
  unsigned long observed;
  bool has_file;
};

/* Whether the caller's root is a plain chroot() into a directory. d_path()
 * then hides everything above it: a process chrooted into ~/.ssh (possible
 * without privileges, in a user namespace) would delete "/id_ed25519". The
 * worker then renders the path from outside as well. A container or a
 * switch_root()ed system has a mount root here instead, and is not affected.
 * The mount is freed after an RCU grace period. A thread sharing this
 * task's fs_struct can chroot() at any time, so callers ask both before and
 * after rendering; only a root changed and changed back between the two
 * goes unnoticed. */
static bool av_task_is_chrooted(void) {
  const struct fs_struct *fs = current->fs;
  const struct vfsmount *mnt;
  bool chrooted = false;

  if (!fs)
    return false;
  rcu_read_lock();
  mnt = READ_ONCE(fs->root.mnt);
  if (mnt)
    chrooted = READ_ONCE(fs->root.dentry) != mnt->mnt_root;
  rcu_read_unlock();
  return chrooted;
}

struct av_fileopen_work {
  struct work_struct work;
  struct pid *target_pid;
  struct file *tool; /* av_behavior_hold_account_tool(), or NULL */
  pid_t pid; /* tgid, not thread id - behavior.c keys by thread group */
  int flags;
  enum av_path_class cls; /* verdict from the entry-rendered path */
  /* Entry rendering can fail (GFP_ATOMIC kmalloc or d_path() error). In
   * that case cls is not a real "no" verdict but "unknown", and the
   * worker must not treat it as AV_PATH_NORMAL - see av_fileopen_work_fn().
   * pseudo/noise have a safe default (false = "not excluded") and need no
   * such flag. */
  bool cls_known;
  bool pseudo;
  bool noise;
  bool chrooted; /* the entry path hides what is above the chroot */
  /* Created-vs-existing input for the #256 split in behavior.c:
   * obs->created at entry || FMODE_CREATED at probed-fn exit ||
   * late-set atomic-open creation (see av_finish_open_creates_late()). */
  bool created;
  u32 path_hash; /* rapid-write sliding-window key from the entry path */
  u64 unlink_identity; /* #266: resolved dentry identity at entry */
  u64 unlink_observed_ns; /* #266: matching unlink frozen at entry */
  u64 process_cookie;  /* #266: thread group leader start_time */
  u64 observed_ns;     /* #266: probe-time monotonic timestamp */
  unsigned long observed; /* #266: probe-time jiffies for the recreate ring */
  struct path path; /* pinned with path_get() in the entry handler, released
                     * in av_fileopen_work_fn(); d_path()'d there only for
                     * the log line and the rapid-write hash */
};

static void av_fileopen_work_fn(struct work_struct *w) {
  struct av_fileopen_work *fw = container_of(w, struct av_fileopen_work, work);
  char *buf = kmalloc(PATH_MAX, GFP_KERNEL);
  const char *abs_path = NULL;
  bool render_ok = false;
  bool pseudo = fw->pseudo;
  enum av_path_class cls;
  char fallback[128];

  if (buf) {
    char *rendered = d_path(&fw->path, buf, PATH_MAX);

    if (!IS_ERR(rendered)) {
      /* Account tools open /etc/passwd and then rename a new one over it.
       * Without the suffix it is still recognised as an account file. */
      if (fw->tool && d_unlinked(fw->path.dentry)) {
        size_t len = strlen(rendered);
        size_t suffix = strlen(" (deleted)");

        if (len > suffix && !strcmp(rendered + len - suffix, " (deleted)"))
          rendered[len - suffix] = '\0';
      }
      abs_path = rendered;
      render_ok = true;
    }
  }
  if (!abs_path) {
    /* Late rendering can fail (kmalloc, or ENAMETOOLONG after an
     * ancestor is renamed deeper). The frozen verdicts are still valid,
     * so the check must still run. A constant placeholder here would
     * merge every unresolved write into one rapid-write counter; the
     * (tgid, dentry) pair keeps unrelated files apart. */
    snprintf(fallback, sizeof(fallback), "<unresolved:%d:%p>", fw->pid,
             fw->path.dentry);
    abs_path = fallback;
  }

  if (fw->cls_known) {
    cls = fw->cls;
    /* As for unlink and rename, the higher class of the names inside and
     * outside a chroot() decides. The hook has already looked for a kill
     * within the file's own filesystem; this adds the mounts above it. The
     * name comes from this worker, so it may only raise the frozen class,
     * never lower it. */
    if (fw->chrooted && render_ok) {
      enum av_path_class outside = av_behavior_classify_path(abs_path);

      if (outside == AV_PATH_KILL)
        pseudo = false; /* as in the hook */
      cls = max(cls, outside);
    }
  } else {
    /* The entry handler could not render the path, so it has no policy
     * verdict to freeze. "unknown" must not silently become "not
     * sensitive": a write to /etc/passwd whose GFP_ATOMIC allocation
     * failed would otherwise escape the sensitive-path check. Classify
     * from the late render when it worked (best available information),
     * and fail closed otherwise so the check still runs. The late render
     * uses this worker's root: a chrooted task's /etc/passwd shows up as
     * /rootfs/etc/passwd, which must not pass for a harmless copy. */
    cls = render_ok ? av_behavior_classify_unrooted_path(abs_path)
                    : AV_PATH_KILL;
  }
  /* 'noise', and 'pseudo' but for the case above, are the entry-time
   * decisions: reapplying either exclusion to a worker-rendered path would
   * drop a chrooted /etc/passwd (rendered under /dev/) or turn
   * /documents/fN into a fake cache path under /.cache/rootfs/. */
  av_behavior_check_openat_preclassified(fw->pid, abs_path, fw->flags,
                                         fw->target_pid, fw->tool, cls,
                                         pseudo, fw->noise,
                                         fw->path_hash, fw->created,
                                         fw->unlink_identity,
                                         fw->unlink_observed_ns,
                                         fw->process_cookie, fw->observed_ns,
                                         fw->observed);
  kfree(buf);
  path_put(&fw->path);
  if (fw->tool)
    fput(fw->tool);
  put_pid(fw->target_pid);
  kfree(fw);
  av_work_release();
}

#ifndef VBOXSF_SUPER_MAGIC
#define VBOXSF_SUPER_MAGIC 0x786f4256
#endif
#ifndef CIFS_SUPER_MAGIC
#define CIFS_SUPER_MAGIC 0xFF534D42
#endif

/* True when a finish_open() entry could still be classified as a creation
 * at return time by av_finish_open_creates_late(): v9fs and vboxsf set
 * FMODE_CREATED only after finish_open() returns, so at entry neither
 * FMODE_CREATED nor (on 6.12 9p dotl, which enters with a positive dentry)
 * a negative dentry reveals it. Used only to decide whether to freeze the
 * unlink snapshot at entry; the snapshot is consumed by the worker only
 * when the return handler confirms creation, so existing-file opens on
 * these filesystems still take the existing-file path. */
static bool av_finish_open_may_create_late(const struct path *path,
                                            unsigned int flags) {
  unsigned long magic;

  if (!(flags & O_CREAT) || !path->dentry || !path->dentry->d_sb)
    return false;
  magic = path->dentry->d_sb->s_magic;
  return magic == V9FS_MAGIC || magic == VBOXSF_SUPER_MAGIC;
}

/* mq_open() reaches the open hooks through dentry_open(), with a path like
 * "/name" on the kernel's own mount of this filesystem. A queue is IPC, not
 * a file being modified. MQUEUE_MAGIC is private to ipc/mqueue.c. */
#define AV_MQUEUE_MAGIC 0x19800202

/* True for a file that has no name: O_TMPFILE, or already deleted and
 * reopened through /proc. Each O_TMPFILE file has a path of its own
 * ("/tmp/#123 (deleted)") and FMODE_CREATED is not set for it, so a burst
 * looked like as many existing files being overwritten. Nothing that
 * existed is modified; counting it as a creation logs the burst instead
 * of killing for it. The sensitive-path check still applies. */
static bool av_open_is_unnamed(const struct dentry *dentry) {
  const struct inode *inode = d_inode(dentry);

  return inode && !inode->i_nlink && d_unhashed(dentry);
}

/* Entry half for whichever kretprobe won at load:
 *  security_file_open(file, cred): argument 0 is the file. do_dentry_open()
 *      has already set file->f_path before the LSM call, so use it.
 *  vfs_open(path, file): argument 0 is the resolved path, argument 1 the
 *      file. file->f_path is still uninitialised here, so the path MUST
 *      come from argument 0.
 *  vfs_open_consume(path, file): same as vfs_open().
 *  finish_open(file, dentry, ...): argument 0 is the file and argument 1
 *      the dentry. At entry the probed function has not stored the dentry
 *      into file->f_path yet (it assigns file->f_path.dentry = dentry in
 *      its own body; on newer kernels ->atomic_open() pre-set the sentinel
 *      DENTRY_NOT_SET there), so never dereference file->f_path.dentry.
 *      Build a local path { file->f_path.mnt, dentry-from-argument-1 }
 *      instead; the FIFO filter and d_path() both use it, and both degrade
 *      gracefully (<unresolved> placeholder, fail-closed sensitive check)
 *      if the dentry is unusable.
 * Nothing is queued in this half; the exit handler drops failed opens. */
static int entry_file_open(struct kretprobe_instance *ri,
                           struct pt_regs *regs) {
  const struct path *path;
  const struct file *file;
  struct av_fileopen_obs *obs = (struct av_fileopen_obs *)ri->data;
  unsigned int flags;
  struct path finish_path; /* finish_open(): local path from mnt + arg 1 */
  bool unnamed = false;

  obs->has_file = false;
  obs->entry_negative = false;
  av_open_nmissed_check();
  /* Key the argument layout on the probe that actually fired
   * (get_kretprobe(ri)), not on a load-time flag: security_file_open(),
   * vfs_open() and finish_open() all have different signatures. The flag
   * is only publication status for sysfs and unregister. */
  if (get_kretprobe(ri) == &kr_file_open_finish) {
    /* finish_open(struct file *file, struct dentry *dentry, ...):
     * argument 0 is the file, argument 1 is the dentry. */
    file = (const struct file *)regs_get_kernel_argument(regs, 0);
    finish_path.mnt = file ? file->f_path.mnt : NULL;
    finish_path.dentry = (struct dentry *)regs_get_kernel_argument(regs, 1);
    /* Negative dentry at entry = the file was not found by lookup, i.e.
     * this open is a create attempt (see av_finish_open_creates_late()). */
    obs->entry_negative =
        finish_path.dentry && d_is_negative(finish_path.dentry);
    path = &finish_path;
  } else if (get_kretprobe(ri) == &kr_file_open) {
    /* security_file_open(struct file *file, struct cred *cred):
     * argument 0 is the file; file->f_path is already initialised. */
    file = (const struct file *)regs_get_kernel_argument(regs, 0);
    path = file ? &file->f_path : NULL;
  } else {
    /* vfs_open(const struct path *path, struct file *file, ...) and
     * vfs_open_consume(struct path *path, struct file *file): argument 0
     * is the path; file->f_path is not yet initialised. */
    path = (const struct path *)regs_get_kernel_argument(regs, 0);
    file = (const struct file *)regs_get_kernel_argument(regs, 1);
  }
  /* A filtered call returns 1 so the kretprobe instance is recycled
   * immediately instead of being held across a blocking filesystem
   * callback. Only the return 0 at the end owns a pinned path/pid. */
  if (!file || !path || (current->flags & PF_KTHREAD))
    return 1;
  if (file->f_mode & FMODE_BACKING)
    return 1;
  flags = file->f_flags;
  if (flags & O_PATH)
    return 1;
  /* Same cheap integer pre-filter as the syscall hook: read-only opens
   * are the overwhelming majority and behavior.c would discard them. */
  if (!(flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)))
    return 1;
  /* FIFOs are IPC, not file modifications. A FIFO writer with no reader
   * blocks in fifo_open() between entry and return, so admitting one here
   * would pin its instance (and, before the completion design, a work
   * slot) for the whole wait. Drop them before hits/admission/allocation. */
  if (path->dentry && d_is_positive(path->dentry)) {
    const struct inode *inode = d_inode(path->dentry);

    if (inode && S_ISFIFO(inode->i_mode))
      return 1;
    if (path->dentry->d_sb->s_magic == AV_MQUEUE_MAGIC)
      return 1;
    unnamed = av_open_is_unnamed(path->dentry);
  }
  av_open_hook_count_hit();

  /* A candidate probe is still being self-tested: count the hit, but take
   * no admission slot and pin nothing, so unregistering it on failure
   * cannot strand references the disabled return handler would have
   * released. */
  if (!av_open_probe_live)
    return 1;

  /* Freeze the policy input while the pathname is still the one the
   * kernel observed. A concurrent rename of an ancestor keeps obs->path
   * valid (path_get pins the object) but changes what d_path() would
   * return in the worker. d_path() here is atomic-safe
   * (RCU/seqcount only) and uses the opening task's root, unlike the
   * workqueue thread's root. */
  {
    char *buf = kmalloc(PATH_MAX, GFP_ATOMIC);
    const char *entry_path = NULL;

    obs->chrooted = av_task_is_chrooted();
    if (buf) {
      entry_path = d_path(path, buf, PATH_MAX);
      if (IS_ERR(entry_path))
        entry_path = NULL;
    }
    if (entry_path) {
      obs->cls = av_behavior_classify_path(entry_path);
      obs->pseudo = av_behavior_path_is_pseudo_fs(entry_path);
      obs->noise = av_behavior_path_is_rapid_write_noise(entry_path);
      /* The counting key must be the observed pathname: a worker that
       * renders after a batch of renames can collapse /documents/f1..f51
       * onto /documents/sink and defeat the sliding-window threshold. */
      obs->path_hash = av_behavior_path_hash(entry_path);
    } else {
      /* Entry rendering failed. Keep the key distinct per (tgid, dentry)
       * so unresolved opens do not merge into one bucket; a constant
       * placeholder here would have the same collapsing effect as a
       * late-rendered renamed path. */
      char fallback[128];

      snprintf(fallback, sizeof(fallback), "<unresolved:%d:%p>",
               task_tgid_nr(current), path->dentry);
      obs->path_hash = av_behavior_path_hash(fallback);
      /* 'cls' is unknown, not a real "no" verdict: the worker must
       * reclassify from its own render or fail closed. The same applies
       * to the two exclusions: kretprobe instances are recycled, so a
       * stale pseudo=true from a previous open would skip BOTH heuristics
       * here and a stale noise=true would suppress rapid-write counting,
       * even when the worker renders this path successfully. When the
       * render succeeded above, keep the entry-time exclusions (the
       * worker's root may give a different, misleading pathname). */
      obs->cls = AV_PATH_NORMAL;
      obs->pseudo = false;
      obs->noise = false;
    }
    obs->chrooted |= av_task_is_chrooted();
    obs->cls_known = (entry_path != NULL);
    /* The worker classifies the name outside a chroot() as well, but an
     * ancestor may be renamed before it runs. The path from the root of the
     * filesystem is available here and shows a ~/.ssh above the chroot. It
     * leaves out where that filesystem is mounted, so only the credential
     * directories count, which are the same everywhere. This overwrites
     * buf, and with it entry_path. */
    if (entry_path && obs->chrooted && obs->cls != AV_PATH_KILL) {
      const char *fs_path = dentry_path_raw(path->dentry, buf, PATH_MAX);

      if (!IS_ERR(fs_path) && av_behavior_path_is_credential(fs_path)) {
        obs->cls = AV_PATH_KILL;
        obs->pseudo = false; /* ~/.ssh/proc/x is not a pseudo-filesystem */
      }
    }
    kfree(buf);
  }

  /* #266: freeze the unlink-correlation inputs while this open is still
   * the one the kernel observed. The identity comes from the resolved
   * dentry (never a lexical rendering of the name), and the timestamp is
   * probe time, so a worker that runs late still compares against when
   * the unlink and the open actually happened. group_leader's start_time
   * is shared by every thread of the process and differs on pid reuse. */
  /* 0 = matches no unlink: reopening a file this process has deleted does
   * not recreate its name. */
  obs->unlink_identity =
      unnamed ? 0 : av_behavior_dentry_identity(path->dentry);
  obs->process_cookie = current->group_leader->start_time;
  obs->observed_ns = ktime_get_ns();
  obs->observed = jiffies;
  /* Freeze the unlink match HERE, for created opens only: the table
   * refreshes one timestamp per entry, so a later unlink of the same
   * entry would otherwise erase the evidence this open needs by the
   * time its worker runs. Doing the scan only for a possible creation
   * keeps it off the common write-intent path. The worker still does a
   * fallback lookup for creates only learned at return time. finish_open()
   * opens that may be classified as creates only at return (9p/vboxsf set
   * FMODE_CREATED after finish_open() returns, with a positive dentry at
   * entry on 6.12 dotl) are included here too: without the entry-time
   * freeze, a later unlink refreshing the slot before the worker runs
   * would make the fallback lookup reject the newer timestamp. The frozen
   * value is used only when the return handler confirms creation. */
  obs->unlink_observed_ns = 0;
  if ((file->f_mode & FMODE_CREATED) || obs->entry_negative ||
      (get_kretprobe(ri) == &kr_file_open_finish &&
       av_finish_open_may_create_late(path, flags)))
    obs->unlink_observed_ns = av_behavior_unlink_observation_lookup(
        task_tgid_nr(current), obs->process_cookie, obs->unlink_identity,
        obs->observed_ns);

  /* Borrow the file pointer only. The open itself holds the file (and
   * therefore its path/vfsmount) until the probed function returns, so no
   * reference of ours can outlive the return handler on unload. The exit
   * handler pins what the work item needs. */
  obs->file = file;
  obs->flags = (int)flags;
  /* FMODE_CREATED is set before both security_file_open() and vfs_open()
   * run (namei.c do_open()), so it is valid at kretprobe entry.
   * A file without a name counts as created too. */
  obs->created = unnamed || (file->f_mode & FMODE_CREATED);
  obs->pid = task_tgid_nr(current);
  obs->has_file = true;
  /* Per the kretprobe contract, 0 means the return handler runs. It is
   * the only place that knows whether the open succeeded. */
  return 0;
}

/* Filesystems whose ->atomic_open() sets FMODE_CREATED only AFTER
 * finish_open() returns (v9fs dotl + legacy, vboxsf as of Linux 6.17), so
 * the flag is not yet visible in our finish_open() exit handler. All of
 * them reach finish_open() solely on the create path ("Only creates":
 * O_CREAT set and the dentry negative; otherwise finish_no_open()), hence
 * a successful finish_open() with O_CREAT there IS a creation.
 *
 * cifs is different: since Linux 6.17 cifs_atomic_open() sets FMODE_CREATED
 * only for O_CREAT|O_EXCL, so a nonexclusive O_CREAT create reaches
 * finish_open() without the flag, yet cifs also reaches finish_open() for
 * an EXISTING file (O_CREAT on a file another client already created). O_CREAT
 * alone therefore cannot tell the two apart; the dentry is negative at entry
 * only when lookup did not find the file, i.e. a create attempt. Rely on that
 * for cifs. Other atomic_open users (NFS, ceph, gfs2, fuse) set FMODE_CREATED
 * before finish_open() and can reach it for existing files, so they keep
 * relying on the flag. */
static bool av_finish_open_creates_late(const struct file *file, int flags,
                                        bool entry_negative) {
  const struct dentry *d = file->f_path.dentry;
  unsigned long magic;

  if (!(flags & O_CREAT) || !d || !d->d_sb)
    return false;
  magic = d->d_sb->s_magic;
  if (magic == V9FS_MAGIC || magic == VBOXSF_SUPER_MAGIC)
    return true; /* reach finish_open() only on the create path */
  /* cifs reaches finish_open() for existing files too and (6.17+) leaves
   * FMODE_CREATED clear for nonexclusive creates, so require the dentry to
   * have been negative at entry. This shares the lookup race documented for
   * 9p in docs/evasion-findings.md: another client may create the file
   * between lookup and finish_open(), misclassifying that write as creation
   * (log-only) rather than an in-place modification. */
  if (magic == CIFS_SUPER_MAGIC)
    return entry_negative;
  return false;
}

/* finish_open() returns int on v6.17+ (0 = success) but struct file * on
 * older kernels (a valid pointer = success, ERR_PTR() = failure). Decode
 * its result by that DECLARED return type, fixed at compile time from the
 * probed kernel's own prototype - never by inspecting the value, which
 * cannot tell a zero-extended int errno from a real pointer. */
static inline bool av_finish_open_returns_int(void) {
  return __builtin_types_compatible_p(
      __typeof__(finish_open(0, 0, 0)), int);
}

/* Exit half: only an open vfs_open() reported as successful becomes a
 * behavioral event; counting a rejected attempt would risk killing a
 * process for a write the kernel never permitted. Admission and the fw
 * allocation happen here, not at entry, so a stalled filesystem callback
 * holds a probe instance but never a shared work slot. */
static int exit_file_open(struct kretprobe_instance *ri,
                          struct pt_regs *regs) {
  struct av_fileopen_obs *obs = (struct av_fileopen_obs *)ri->data;
  struct av_fileopen_work *fw;

  unsigned long ret = regs_return_value(regs);
  bool failed;

  if (!obs->has_file)
    return 0;
  obs->has_file = false; /* this handler is the only consumer */
  /* regs_return_value() yields the full 64-bit rax. security_file_open()
   * and vfs_open() return int (0 = success): the x86-64 ABI leaves the
   * upper 32 bits undefined, so a negative errno such as -EACCES arrives
   * zero-extended (0x00000000FFFFFFF3), which IS_ERR_VALUE() does not
   * recognise as an error - sign-truncate to int for those probes.
   * finish_open() is decoded by its declared return type (see
   * av_finish_open_returns_int()): an int return is an error when any of
   * the low 32 bits is set, a struct file * return when IS_ERR_VALUE(). */
  if (get_kretprobe(ri) == &kr_file_open_finish) {
    failed = av_finish_open_returns_int() ? (int)ret != 0
                                          : IS_ERR_VALUE(ret);
  } else {
    failed = (int)ret != 0;
  }
  if (failed)
    return 0; /* a rejected write did no harm; never kill for it */
  if (!av_work_admit_nonexec())
    return 0;
  fw = kmalloc(sizeof(*fw), GFP_ATOMIC);
  if (!fw) {
    av_work_release();
    return 0;
  }
  /* Pin only now, in the opening task's context with a live struct file.
   * Nothing is pinned at entry, so an outstanding instance on rmmod
   * cannot leak a path/vfsmount reference. d_path() in the worker still
   * uses the frozen verdicts above and only renders for the log line. */
  fw->path = obs->file->f_path;
  path_get(&fw->path);
  /* The group: a thread that exits right after its open must not take the
   * target with it. */
  fw->target_pid = get_pid(task_tgid(current));
  fw->tool = av_behavior_hold_account_tool();
  fw->pid = obs->pid;
  fw->flags = obs->flags;
  fw->cls = obs->cls;
  fw->cls_known = obs->cls_known;
  fw->pseudo = obs->pseudo;
  fw->noise = obs->noise;
  fw->chrooted = obs->chrooted;
  /* FMODE_CREATED is visible at entry for security_file_open()/vfs_open(),
   * but for finish_open() it is set by the probed function's own body
   * (or by the filesystem calling it) before do_dentry_open() runs, so
   * capture it here at exit, once the probed function has finished. An
   * atomically-created file must land in the creation window (#256's
   * log-only split), not the in-place-modification kill counter. Some
   * filesystems set the flag only after finish_open() returns, so the
   * flag alone would misclassify their creations as existing-file writes
   * (a new kill path): see av_finish_open_creates_late(). Preserve
   * entry-time classification too (e.g. NFS). */
  if (get_kretprobe(ri) == &kr_file_open_finish)
    fw->created = obs->created ||
                  !!(obs->file->f_mode & FMODE_CREATED) ||
                  av_finish_open_creates_late(obs->file, obs->flags,
                                              obs->entry_negative);
  else
    fw->created = obs->created;
  fw->path_hash = obs->path_hash;
  fw->unlink_identity = obs->unlink_identity;
  fw->unlink_observed_ns = obs->unlink_observed_ns;
  fw->process_cookie = obs->process_cookie;
  fw->observed_ns = obs->observed_ns;
  fw->observed = obs->observed;
  INIT_WORK(&fw->work, av_fileopen_work_fn);
  queue_work(av_wq, &fw->work);
  return 0;
}

/* A kretprobe can register successfully and still never fire, e.g. when
 * the probed function is inlined or reached through another symbol on a
 * newer kernel. nmissed cannot detect that case: it only counts hits for
 * which no return instance was available, so a probe that never runs
 * leaves it at zero. Open a throwaway write-only file from process
 * context and require the entry handler to have seen it. /dev/null is
 * a pseudo-file the behavior engine ignores, so the self-test does not
 * feed a real event into the rapid-write window. */
enum av_open_probe_test {
  AV_OPEN_PROBE_TEST_PASS,
  AV_OPEN_PROBE_TEST_FAIL,
  /* The test target was unusable. This says nothing about whether the
   * registered probe works: keep it and report UNCONFIRMED, never
   * INACTIVE, and never treat it as a probe miss. */
  AV_OPEN_PROBE_TEST_INCONCLUSIVE,
};

/* Check the pinned target BEFORE opening it. A stray FIFO at /dev/null in
 * the loader's root (initramfs, chroot) would otherwise make a synchronous
 * O_WRONLY open block in fifo_open() and hang module load; the probe's FIFO
 * filter only decides whether to track the open, not whether it blocks. */
static int av_open_selftest_target_check(void) {
  struct path path;
  int ret = kern_path("/dev/null", LOOKUP_FOLLOW, &path);

  if (ret)
    return ret;
  if (!path.dentry || !d_is_positive(path.dentry) || !d_inode(path.dentry) ||
      !S_ISCHR(d_inode(path.dentry)->i_mode)) {
    path_put(&path);
    return -ENODEV;
  }
  path_put(&path);
  return 0;
}

static enum av_open_probe_test av_open_probe_selftest(const char *sym) {
  struct file *f;
  long long before, after;
  int ret;

  ret = av_open_selftest_target_check();
  if (ret) {
    pr_warn("kernel-av: open-hook self-test target /dev/null is unavailable "
            "(%d); keeping %s registered with coverage UNCONFIRMED - check "
            "av_open_hook_hits under real write activity\n",
            ret, sym);
    WRITE_ONCE(av_open_probe_test_result, "inconclusive");
    return AV_OPEN_PROBE_TEST_INCONCLUSIVE;
  }

  /* Start from zero for this candidate: a hit left by an earlier probe's
   * test must not make this one look live. O_NONBLOCK is a second guard
   * in case the root changes between the check and the open. */
  atomic64_set(&av_open_probe_test_hits, 0);
  before = atomic64_read(&av_open_probe_test_hits);
  f = filp_open("/dev/null", O_WRONLY | O_NOCTTY | O_NONBLOCK, 0);
  if (IS_ERR(f)) {
    pr_warn("kernel-av: open-hook self-test could not open /dev/null (%ld); "
            "keeping %s registered with coverage UNCONFIRMED - check "
            "av_open_hook_hits under real write activity\n",
            PTR_ERR(f), sym);
    WRITE_ONCE(av_open_probe_test_result, "inconclusive");
    return AV_OPEN_PROBE_TEST_INCONCLUSIVE;
  }
  filp_close(f, NULL);
  after = atomic64_read(&av_open_probe_test_hits);
  if (after <= before) {
    struct kretprobe *rp = READ_ONCE(kr_active);
    int nmissed = rp ? READ_ONCE(rp->nmissed) : 0;

    pr_err("kernel-av: %s open hook registered but never fired in self-test "
           "(hits %lld -> %lld, nmissed=%d); write-intent heuristics would be "
           "INACTIVE\n",
           sym, before, after, nmissed);
    WRITE_ONCE(av_open_probe_test_result, "failed");
    return AV_OPEN_PROBE_TEST_FAIL;
  }
  pr_info("kernel-av: %s self-test passed (write-intent hits %lld -> %lld)\n",
          sym, before, after);
  WRITE_ONCE(av_open_probe_test_result, "passed");
  return AV_OPEN_PROBE_TEST_PASS;
}

/* Register whichever open probe this load uses. Defined after the
 * handlers so the kretprobe callbacks are in scope. */
/* Never fails the module load: with no usable probe the module stays up
 * with write-intent tracking off (see the NONE path below). */
static void av_register_open_probe(void) {
  /* In order of preference. vfs_open_consume() before vfs_open(): where both
   * exist, ordinary opens only go through the former. */
  static struct kretprobe *const candidates[] = {
      &kr_file_open, &kr_file_open_consume, &kr_file_open_vfs};
  int i;
  int maxactive = av_open_probe_maxactive;

  if (maxactive < AV_OPEN_PROBE_MAXACTIVE_MIN ||
      maxactive > AV_OPEN_PROBE_MAXACTIVE_MAX) {
    pr_warn("kernel-av: av_open_probe_maxactive=%d out of range %d..%d; "
            "clamping (each possible CPU allocates a ring of this size)\n",
            maxactive, AV_OPEN_PROBE_MAXACTIVE_MIN,
            AV_OPEN_PROBE_MAXACTIVE_MAX);
    maxactive = clamp(maxactive, AV_OPEN_PROBE_MAXACTIVE_MIN,
                      AV_OPEN_PROBE_MAXACTIVE_MAX);
  }

  /* The kernel default when maxactive == 0 is only max(10, 2*CPUs).
   * Deliberately do NOT tie this to the work-admission cap any more:
   * a filesystem callback (FUSE FUSE_OPEN, or a FIFO wait) can hold a
   * return instance long after security_file_open() has returned, and
   * exhausting the pool would skip entry_file_open() for unrelated
   * opens. Admission and allocation now happen in the exit handler, so
   * the shared work budget is never held across that wait. The instance
   * pool is still bounded (each instance carries one av_fileopen_obs);
   * a sufficiently large storm of stalled callbacks can still make the
   * probe skip opens - nmissed reports that. */
  kr_file_open.maxactive = maxactive;
  kr_file_open.data_size = sizeof(struct av_fileopen_obs);
  kr_file_open.entry_handler = entry_file_open;
  kr_file_open.handler = exit_file_open;
  kr_file_open_vfs.maxactive = maxactive;
  kr_file_open_vfs.data_size = sizeof(struct av_fileopen_obs);
  kr_file_open_vfs.entry_handler = entry_file_open;
  kr_file_open_vfs.handler = exit_file_open;
  kr_file_open_consume.maxactive = maxactive;
  kr_file_open_consume.data_size = sizeof(struct av_fileopen_obs);
  kr_file_open_consume.entry_handler = entry_file_open;
  kr_file_open_consume.handler = exit_file_open;
  kr_file_open_finish.maxactive = maxactive;
  kr_file_open_finish.data_size = sizeof(struct av_fileopen_obs);
  kr_file_open_finish.entry_handler = entry_file_open;
  kr_file_open_finish.handler = exit_file_open;

  /* At most one candidate stays registered. security_file_open() covers
   * both normal and atomic opens, so prefer it; the others are only used
   * where the LTO kernel has inlined the security hook away. av_open_hook
   * forces either choice for debugging. */
  for (i = 0; i < ARRAY_SIZE(candidates); i++) {
    struct kretprobe *rp = candidates[i];
    const char *sym = rp->kp.symbol_name;
    bool last = av_open_hook == 1 || i == ARRAY_SIZE(candidates) - 1;
    enum av_open_probe_test test;
    int ret;

    if ((av_open_hook == 1 && rp != &kr_file_open) ||
        (av_open_hook == 2 && rp == &kr_file_open))
      continue;

    av_open_hook_is_security = (rp == &kr_file_open);
    av_open_nmissed_warned = false;
    ret = register_kretprobe(rp);
    if (ret == -ENOENT && rp == &kr_file_open_consume)
      continue; /* before Linux 7.4: use vfs_open() */
    if (ret < 0) {
      pr_warn("kernel-av: register_kretprobe(%s) failed: %d; %s\n", sym, ret,
              last ? "leaving write-intent hook off" : "trying next hook");
      continue;
    }
    WRITE_ONCE(kr_active, rp);
    test = av_open_probe_selftest(sym);
    if (test == AV_OPEN_PROBE_TEST_PASS ||
        test == AV_OPEN_PROBE_TEST_INCONCLUSIVE) {
      /* Selection succeeded, or the test target was unusable. In either
       * case this probe is registered and may be firing; keep it and stop
       * trying candidates. An inconclusive target is NOT a probe failure
       * and must not be treated as one. */
      av_open_probe_live = true;
      av_active_open_hook = sym;
      if (test == AV_OPEN_PROBE_TEST_INCONCLUSIVE)
        pr_warn("kernel-av: %s registered but self-test was inconclusive "
                "(test target unavailable); coverage UNCONFIRMED - check "
                "av_open_hook_hits under real write activity\n", sym);
      /* With the vfs_open() fallback, add a finish_open() kretprobe:
       * do_open() calls vfs_open() only when FMODE_OPENED is not set, and
       * ->atomic_open() -> finish_open() -> do_dentry_open() sets
       * FMODE_OPENED, so atomic opens skip vfs_open() - finish_open() is
       * reached exactly then. The two probes are disjoint by construction
       * and need no dedup; both feed av_fileopen_work. Registration
       * failure is non-fatal: vfs_open() alone still covers non-atomic
       * opens, same as before this complement existed. */
      if (!av_open_hook_is_security) {
        /* The entry and exit handlers key their argument mapping on
         * ri->rp, not on this flag, so publish it only after a
         * successful registration. On failure the flag stays false, so
         * the unregistered complement never looks live and the warning
         * below fires. */
        int ret2 = register_kretprobe(&kr_file_open_finish);

        if (ret2 < 0) {
          pr_warn("kernel-av: register_kretprobe(finish_open) failed: %d; "
                  "atomic opens that skip %s() remain unobserved\n",
                  ret2, sym);
        } else {
          av_open_hook_is_finish_open = true;
          pr_info("kernel-av: finish_open kretprobe registered alongside "
                  "%s(): atomic opens completing via "
                  "->atomic_open()/finish_open() are observed too\n", sym);
        }
      }
      if (!av_open_hook_is_security && !av_open_hook_is_finish_open)
        pr_warn("kernel-av: %s fallback active: atomic opens that "
                "set FMODE_OPENED via ->atomic_open()/finish_open() skip "
                "it and are NOT observed; see "
                "docs/evasion-findings.md\n", sym);
      return;
    }
    WRITE_ONCE(kr_active, NULL);
    pr_warn("kernel-av: %s self-test failed; unregistering and %s\n", sym,
            last ? "leaving write-intent hook off" : "trying next hook");
    unregister_kretprobe(rp);
  }
  av_open_hook_is_security = false;

  /* No last-resort fallback. The removed __x64_sys_openat kprobe saw only
   * syscall arguments, so it had no FMODE_CREATED bit and could not apply
   * #256's created-vs-existing split; it was also itself dead on Clang
   * thin-LTO kernels. Keep the module loaded - the exec, unlink and rename
   * probes are still live - but be loud: write-intent heuristics are off
   * until a kernel with a working probe is loaded. avctl hook reports
   * COVERAGE: NONE in this state. */
  WRITE_ONCE(av_open_probe_test_result, "none");
  pr_err("kernel-av: no write-intent open probe could be registered or "
         "passed its self-test; rapid-write and sensitive-path-write "
         "heuristics are OFF (avctl hook reports NONE)\n");
}

static void av_unregister_open_probe(void) {
  /* Stop taking new admission slots before removing the return handlers;
   * anything already queued drains through av_wq as usual. */
  av_open_probe_live = false;
  av_open_nmissed_warned = false;
  {
    struct kretprobe *rp = READ_ONCE(kr_active);

    if (rp)
      unregister_kretprobe(rp);
  }
  if (READ_ONCE(av_open_hook_is_finish_open)) {
    unregister_kretprobe(&kr_file_open_finish);
    av_open_hook_is_finish_open = false;
  }
  WRITE_ONCE(kr_active, NULL);
  WRITE_ONCE(av_open_probe_test_result, "none");
  av_active_open_hook = "none";
  av_open_hook_is_security = false;
}

/* ---- path hooks: sensitive-path removal, and rename tracking ----
 *
 * security_path_unlink/rmdir(dir, dentry) and security_path_rename(
 * old_dir, old_dentry, new_dir, new_dentry, flags), called by the kernel's
 * common unlink/rmdir/rename code. (Self-delete is the inode-level probe
 * above.) They replace kprobes on the __x64_sys_* wrappers, which had
 * holes no wrapper-level probe can close:
 *   - io_uring and 32-bit (int 0x80) calls never go through them, and on
 *     a Clang thin-LTO kernel plain unlink() did not either. Every route
 *     reaches these hooks.
 *   - They copied the name with strncpy_from_user() in atomic context,
 *     which drops the event if the page is not resident and reads the
 *     string before the kernel does, so another thread could change it.
 *   - They only had a string. Here the kernel has resolved the name, so a
 *     symlinked directory or ".." cannot disguise it.
 *
 * What is NOT seen, unlike before: calls that fail before the hook - a
 * missing file or directory, no search permission, a read-only filesystem.
 * They removed nothing. Calls refused after it (no write permission on the
 * directory, sticky or immutable) are still seen and still counted.
 * Nor is a sensitive directory bind-mounted elsewhere recognized: the path
 * is the one through the mount in use.
 *
 * The parent directories are locked by the caller, so the names cannot
 * change under the handler. The path is rendered right here rather than in
 * the worker, so renaming an ancestor afterwards does not change the
 * verdict. For a caller in a plain chroot() the hook looks above the chroot
 * as well, but only up to the root of the file's own filesystem
 * (av_look_above_chroot()). Its full path as seen from outside can only be
 * rendered in the worker (d_path() uses the calling task's root, and the
 * kernel exports no form that does not). So a sensitive directory above the
 * file's mount is missed if an ancestor is renamed before the worker runs. */

/* A rendered directory plus '/' plus one name always fits. */
#define AV_EVENT_PATH_MAX (PATH_MAX + NAME_MAX + 2)

/* Writes `dir`'s path into `out` (AV_EVENT_PATH_MAX bytes) followed by '/'
 * and leaves room for a name. Returns the offset to write that at. d_path()
 * is RCU/seqcount based and safe in atomic context; it renders relative to
 * the calling task's root. It fails for a directory more than PATH_MAX deep,
 * which becomes "?": every path on the sensitive list is far shorter, so
 * only something buried that deep below one goes unmatched, and a rename
 * still counts towards the burst check. */
static size_t av_render_dir(const struct path *dir, char *out) {
  const char *p = d_path(dir, out, PATH_MAX);
  size_t len;

  if (IS_ERR(p)) {
    strscpy(out, "?/", AV_EVENT_PATH_MAX);
    return 2;
  }
  len = strlen(p);
  memmove(out, p, len);
  if (!len || out[len - 1] != '/')
    out[len++] = '/';
  return len;
}

/* Hook-time rendering of entry `dentry` of `dir`. Atomic context. The path
 * is built from the parent, not the entry, because a rename's target may
 * not exist, and d_path() marks an unhashed entry "(deleted)". */
static void av_render_entry(const struct path *dir, struct dentry *dentry,
                            char *out) {
  size_t len = av_render_dir(dir, out);
  size_t name_len;

  spin_lock(&dentry->d_lock);
  name_len = min_t(size_t, dentry->d_name.len, NAME_MAX);
  memcpy(out + len, dentry->d_name.name, name_len);
  spin_unlock(&dentry->d_lock);
  out[len + name_len] = '\0';
}

/* Worker-time rendering of the same entry: the pinned directory from the
 * worker's root, plus the name `entry` (an av_render_entry() result) ends
 * in. */
static void av_render_late(const struct path *dir, const char *entry,
                           char *out) {
  size_t len = av_render_dir(dir, out);

  strscpy(out + len, strrchr(entry, '/') + 1, AV_EVENT_PATH_MAX - len);
}

/* What removing `path` leads to, as av_behavior_check_unlink() decides it. */
static enum av_path_class av_removal_class(const char *path) {
  return av_behavior_path_is_pseudo_fs(path) ? AV_PATH_NORMAL
                                             : av_behavior_classify_path(path);
}

/* By the time the worker looks from outside a chroot, someone can have
 * renamed the directory the caller is chrooted into. So look above it in the
 * hook too, as far as atomic context allows: up to the root of the file's own
 * filesystem. That leaves out where the filesystem is mounted, so only the
 * credential directories count, which are the same everywhere. `inside` is
 * the path within the chroot. Returns the name that kills, for the caller to
 * kfree(), or NULL if there is none or `inside` kills by itself. */
static char *av_look_above_chroot(const struct dentry *dentry,
                                  const char *inside) {
  char *buf, *p;

  if (av_removal_class(inside) == AV_PATH_KILL)
    return NULL;
  buf = kmalloc(PATH_MAX, GFP_ATOMIC);
  if (!buf)
    return NULL;
  p = dentry_path_raw(dentry, buf, PATH_MAX);
  if (IS_ERR(p) || !av_behavior_path_is_credential(p)) {
    kfree(buf);
    return NULL;
  }
  memmove(buf, p, strlen(p) + 1);
  return buf;
}

struct av_remove_work {
  struct work_struct work;
  struct pid *target_pid; /* the thread group: an io_uring worker thread
                           * may be the one running, and may exit first */
  struct file *tool; /* av_behavior_hold_account_tool(), or NULL */
  struct path dir; /* pinned only if `late`; released by the worker */
  bool late;       /* av_task_is_chrooted(): render from outside too */
  char path[AV_EVENT_PATH_MAX];
};

static void av_remove_work_fn(struct work_struct *w) {
  struct av_remove_work *rw = container_of(w, struct av_remove_work, work);

  if (rw->late) {
    enum av_path_class cls = av_removal_class(rw->path);

    /* The higher class of the two names decides: one that is only logged
     * must not hide one that kills. */
    if (cls != AV_PATH_KILL) {
      char *buf = kmalloc(AV_EVENT_PATH_MAX, GFP_KERNEL);

      if (buf) {
        av_render_late(&rw->dir, rw->path, buf);
        if (av_removal_class(buf) > cls)
          strscpy(rw->path, buf, sizeof(rw->path));
        kfree(buf);
      }
    }
    path_put(&rw->dir);
  }
  av_behavior_check_unlink(rw->path, rw->target_pid, rw->tool);
  if (rw->tool)
    fput(rw->tool);

  put_pid(rw->target_pid);
  kfree(rw);
  av_work_release();
}

/* Sensitive paths are the only thing a removal is checked for, so the
 * verdict is reached here and the vast majority of removals queue nothing:
 * an rm -rf cannot use up the work budget. */
static int schedule_remove_work(const struct path *dir,
                                struct dentry *dentry) {
  struct av_remove_work *rw;

  if (!dir || !dentry || (current->flags & PF_KTHREAD))
    return 0;

  rw = kmalloc(sizeof(*rw), GFP_ATOMIC);
  if (!rw)
    return 0;
  rw->late = av_task_is_chrooted();
  av_render_entry(dir, dentry, rw->path);
  rw->late |= av_task_is_chrooted();
  if (rw->late) {
    char *outside = av_look_above_chroot(dentry, rw->path);

    if (outside)
      strscpy(rw->path, outside, sizeof(rw->path));
    kfree(outside);
  }
  if ((!rw->late && av_removal_class(rw->path) == AV_PATH_NORMAL) ||
      !av_work_admit_nonexec()) {
    kfree(rw);
    return 0;
  }
  if (rw->late) {
    rw->dir = *dir;
    path_get(&rw->dir);
  }
  rw->target_pid = get_pid(task_tgid(current));
  rw->tool = av_behavior_hold_account_tool();
  INIT_WORK(&rw->work, av_remove_work_fn);
  queue_work(av_wq, &rw->work);
  return 0;
}

static int handler_pre_path_unlink(struct kprobe *p, struct pt_regs *regs) {
  atomic_inc(&av_path_unlink_hits);
  return schedule_remove_work(
      (const struct path *)regs_get_kernel_argument(regs, 0),
      (struct dentry *)regs_get_kernel_argument(regs, 1));
}

/* unlinkat(AT_REMOVEDIR), rmdir() and their io_uring form. */
static int handler_pre_path_rmdir(struct kprobe *p, struct pt_regs *regs) {
  atomic_inc(&av_path_rmdir_hits);
  return schedule_remove_work(
      (const struct path *)regs_get_kernel_argument(regs, 0),
      (struct dentry *)regs_get_kernel_argument(regs, 1));
}

/* Extension-append burst + sensitive-path rename tracking; the logic
 * lives in av_behavior_check_rename(). */
struct av_rename_work {
  struct work_struct work;
  struct pid *target_pid; /* the thread group, as in av_remove_work */
  struct file *tool;      /* as in av_remove_work */
  pid_t pid;              /* tgid - behavior.c keys by thread group */
  u64 process_cookie;     /* renaming thread group's leader start_time,
                           * captured at probe time like the open probe's:
                           * initializes/validates the entry incarnation in
                           * behavior.c (see av_behavior_check_rename()). */
  struct path old_dir;    /* both pinned only if `late` */
  struct path new_dir;
  bool late;
  char *old_outside; /* av_look_above_chroot() results, freed by the worker. */
  char *new_outside; /* Kept apart from the names below, which the burst
                      * check and its exclusions need as the caller sees them */
  char oldpath[AV_EVENT_PATH_MAX];
  char newpath[AV_EVENT_PATH_MAX];
};

static void av_rename_work_fn(struct work_struct *w) {
  struct av_rename_work *rw = container_of(w, struct av_rename_work, work);

  if (rw->late) {
    /* A name the hook already found to be sensitive stays as it was. */
    if (!rw->old_outside) {
      rw->old_outside = kmalloc(AV_EVENT_PATH_MAX, GFP_KERNEL);
      if (rw->old_outside)
        av_render_late(&rw->old_dir, rw->oldpath, rw->old_outside);
    }
    if (!rw->new_outside) {
      rw->new_outside = kmalloc(AV_EVENT_PATH_MAX, GFP_KERNEL);
      if (rw->new_outside)
        av_render_late(&rw->new_dir, rw->newpath, rw->new_outside);
    }
    path_put(&rw->old_dir);
    path_put(&rw->new_dir);
  }
  av_behavior_check_rename(rw->pid, rw->oldpath, rw->newpath, rw->old_outside,
                           rw->new_outside, rw->target_pid, rw->tool,
                           rw->process_cookie);
  if (rw->tool)
    fput(rw->tool);
  kfree(rw->new_outside);
  kfree(rw->old_outside);

  put_pid(rw->target_pid);
  kfree(rw);
  av_work_release();
}

/* flags are not used: RENAME_EXCHANGE and RENAME_NOREPLACE are not
 * distinguished by this heuristic. */
static int handler_pre_path_rename(struct kprobe *p, struct pt_regs *regs) {
  const struct path *old_dir =
      (const struct path *)regs_get_kernel_argument(regs, 0);
  struct dentry *old_dentry =
      (struct dentry *)regs_get_kernel_argument(regs, 1);
  const struct path *new_dir =
      (const struct path *)regs_get_kernel_argument(regs, 2);
  struct dentry *new_dentry =
      (struct dentry *)regs_get_kernel_argument(regs, 3);
  struct av_rename_work *rw;

  atomic_inc(&av_path_rename_hits);
  if (!old_dir || !old_dentry || !new_dir || !new_dentry ||
      (current->flags & PF_KTHREAD))
    return 0;

  if (!av_work_admit_nonexec())
    return 0;
  rw = kmalloc(sizeof(*rw), GFP_ATOMIC);
  if (!rw) {
    av_work_release();
    return 0;
  }

  rw->late = av_task_is_chrooted();
  av_render_entry(old_dir, old_dentry, rw->oldpath);
  av_render_entry(new_dir, new_dentry, rw->newpath);
  rw->late |= av_task_is_chrooted();
  rw->old_outside = NULL;
  rw->new_outside = NULL;
  if (rw->late) {
    rw->old_outside = av_look_above_chroot(old_dentry, rw->oldpath);
    rw->new_outside = av_look_above_chroot(new_dentry, rw->newpath);
    rw->old_dir = *old_dir;
    rw->new_dir = *new_dir;
    path_get(&rw->old_dir);
    path_get(&rw->new_dir);
  }
  rw->pid = task_tgid_nr(current);
  rw->process_cookie = current->group_leader->start_time;
  rw->target_pid = get_pid(task_tgid(current));
  rw->tool = av_behavior_hold_account_tool();
  INIT_WORK(&rw->work, av_rename_work_fn);
  queue_work(av_wq, &rw->work);
  return 0;
}

/* ---- pre-existing kernel taint check ----
 *
 * Checked once, as the very first thing av_init() does, before this
 * module sets up anything else - the point is visibility into what
 * state the kernel was ALREADY in before av.ko loaded, not a
 * decision this module makes on its own. A kernel that's already
 * tainted by something else (a prior OOPS, a forced/crash-driven
 * module unload, a machine check, RANDSTRUCT disabled, etc.) means
 * this module's own detection guarantees may not hold - something
 * else may have already had the opportunity to compromise kernel
 * state before av.ko ever got a chance to hook anything, and results
 * from a module running on top of that should be trusted less, not
 * silently trusted the same as on a clean boot.
 *
 * This does NOT refuse to load on a tainted kernel: same reasoning
 * as the daemon fail-open default elsewhere in this file - a
 * security module that won't even start on an already-imperfect
 * system is a worse outcome than one that starts and says so loudly
 * via dmesg, where an operator or analyst can actually see and
 * act on it.
 *
 * Deliberately does NOT check TAINT_OOT_MODULE or
 * TAINT_UNSIGNED_MODULE: av.ko itself is out-of-tree and (in every
 * documented workflow in this repo) unsigned, so both of those flags
 * get set by THIS module's own load, unconditionally, on every
 * single insmod, on every system - checking for them would just mean
 * this warning fires 100% of the time regardless of system history,
 * carrying zero information about whether anything ELSE tainted the
 * kernel first. Every flag below is one this module's own load
 * cannot cause by itself, so seeing any of them set means something
 * else is responsible. Only test_taint() is used, not get_taint():
 * the latter isn't EXPORT_SYMBOL'd (confirmed against this project's
 * own build - absent from Module.symvers), so it's not callable from
 * an out-of-tree module at all; test_taint() (one flag at a time) is
 * the only externally-usable primitive here. */
struct av_taint_flag {
  unsigned int flag;
  char letter;
  const char *name;
};

static const struct av_taint_flag av_taint_flags_of_interest[] = {
    {TAINT_PROPRIETARY_MODULE, 'P', "PROPRIETARY_MODULE"},
    {TAINT_FORCED_MODULE, 'F', "FORCED_MODULE"},
    {TAINT_CPU_OUT_OF_SPEC, 'S', "CPU_OUT_OF_SPEC"},
    {TAINT_FORCED_RMMOD, 'R', "FORCED_RMMOD"},
    {TAINT_MACHINE_CHECK, 'M', "MACHINE_CHECK"},
    {TAINT_BAD_PAGE, 'B', "BAD_PAGE"},
    {TAINT_USER, 'U', "USER"},
    {TAINT_DIE, 'D', "DIE"},
    {TAINT_OVERRIDDEN_ACPI_TABLE, 'A', "OVERRIDDEN_ACPI_TABLE"},
    {TAINT_WARN, 'W', "WARN"},
    {TAINT_CRAP, 'C', "CRAP"},
    {TAINT_FIRMWARE_WORKAROUND, 'I', "FIRMWARE_WORKAROUND"},
    {TAINT_SOFTLOCKUP, 'L', "SOFTLOCKUP"},
    {TAINT_LIVEPATCH, 'K', "LIVEPATCH"},
    {TAINT_AUX, 'X', "AUX"},
#ifdef TAINT_RANDSTRUCT
    {TAINT_RANDSTRUCT, 'T', "RANDSTRUCT"},
#endif
};

/* Letters follow the same convention as the kernel's own "Tainted:"
 * dmesg/print_tainted() line, so this is directly cross-referenceable
 * against Documentation/admin-guide/tainted-kernels.rst without
 * needing a separate lookup table. */
static void av_check_preexisting_taint(void) {
  char letters[ARRAY_SIZE(av_taint_flags_of_interest) + 1];
  char names[512];
  size_t n_letters = 0;
  size_t names_len = 0;
  size_t i;

  names[0] = '\0';
  for (i = 0; i < ARRAY_SIZE(av_taint_flags_of_interest); i++) {
    if (!test_taint(av_taint_flags_of_interest[i].flag))
      continue;
    letters[n_letters++] = av_taint_flags_of_interest[i].letter;
    names_len += scnprintf(names + names_len, sizeof(names) - names_len,
                           "%s%s", names_len ? "," : "",
                           av_taint_flags_of_interest[i].name);
  }
  letters[n_letters] = '\0';

  if (n_letters == 0)
    return;

  pr_alert("kernel-av: event=kernel_tainted flags=\"%s\" reasons=\"%s\" "
           "note=\"kernel was already tainted before av.ko loaded - "
           "detection is running on a kernel whose own integrity "
           "isn't guaranteed, treat results with reduced confidence\"\n",
           letters, names);
}

static int __init av_init(void) {
  int ret;

  av_check_preexisting_taint();

  ret = av_crypto_init();
  if (ret)
    return ret;

  ret = av_sigtable_init();
  if (ret)
    return ret;

  ret = av_sigtable_proc_init();
  if (ret) {
    pr_err("kernel-av: failed to create /proc/kernel_av_signatures: %d\n", ret);
    goto err_sigtable;
  }

  /* Deliberately left 0644 while the three IOC entries went 0640
   * root:hyprav (#143, "include or leave" - leave): this is a single
   * fail-open/fail-closed flag, not fingerprintable IOC content, and
   * the GUI policy display plus `avctl policy get` read it
   * unprivileged. Restricting reads would break those with no
   * hardening gain - writes stay root-only via DAC, same as before. */
  daemon_policy_proc_entry = proc_create(
      "kernel_av_daemon_policy", 0644, NULL, &daemon_policy_proc_ops);
  if (!daemon_policy_proc_entry) {
    pr_err("kernel-av: failed to create /proc/kernel_av_daemon_policy\n");
    ret = -ENOMEM;
    goto err_proc;
  }

  /* Seed a default signature so testing works out of the box without
   * needing a separate `avctl add` step first. Not fatal to av_init()
   * if this fails - detection still works via avctl/the daemon path,
   * just without the EICAR convenience entry - but silently ignoring
   * the return value would leave "why doesn't EICAR trigger a kill on
   * a fresh module load" with no dmesg trail to explain it, so log it
   * loudly enough to notice. */
  ret = av_sigtable_add(
      AV_ALGO_SHA256,
      "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
      "EICAR-Test-File");
  if (ret)
    pr_warn("kernel-av: failed to seed default EICAR signature: %d\n", ret);

  ret = av_behavior_init();
  if (ret) {
    pr_err("kernel-av: failed to init behavior tracking: %d\n", ret);
    goto err_daemon_policy_proc;
  }

  /* max_active bounded to av_wq_max_active rather than 0 (per-CPU
   * default, effectively unbounded for WQ_UNBOUND at this queue's
   * volume) - bounds how many *_work_fn instances run concurrently, so
   * a burst (build, checkout, rm -rf) can't spin up hundreds of worker
   * threads all doing PATH_MAX kmallocs and path resolution at once.
   * NOT a strict, single-counter global ceiling: current kernels
   * enforce WQ_UNBOUND's max_active per NUMA node (proportional to
   * each node's online CPUs, with an 8-per-node floor), so the true
   * aggregate across all nodes can exceed this value by a small,
   * kernel-version-dependent amount on multi-node hardware - see
   * WQ_UNBOUND_MAX_ACTIVE's own kernel documentation. Still the right
   * knob for this module's actual goal (avoid an unbounded pile of
   * concurrent worker threads under a burst), just not an exact one.
   * Pending items beyond that still queue (bounded separately by
   * av_inflight_work / AV_MAX_INFLIGHT_WORK above) and drain as
   * workers free up, rather than being dropped. */
  if (av_wq_max_active < AV_WQ_MAX_ACTIVE_MIN ||
      av_wq_max_active > AV_WQ_MAX_ACTIVE_MAX) {
    pr_warn("kernel-av: av_wq_max_active=%d out of range [%d,%d], "
            "using default %d\n",
            av_wq_max_active, AV_WQ_MAX_ACTIVE_MIN, AV_WQ_MAX_ACTIVE_MAX,
            AV_WQ_MAX_ACTIVE_DEFAULT);
    av_wq_max_active = AV_WQ_MAX_ACTIVE_DEFAULT;
  }
  av_wq = alloc_workqueue("kernel_av_wq", WQ_UNBOUND, av_wq_max_active);
  if (!av_wq) {
    pr_err("kernel-av: failed to allocate workqueue\n");
    ret = -ENOMEM;
    goto err_behavior;
  }

  ret = av_netlink_init();
  if (ret) {
    pr_err("kernel-av: failed to register netlink family: %d\n", ret);
    goto err_wq;
  }

  kp_bprm_check.pre_handler = handler_pre_bprm_check;
  ret = register_kprobe(&kp_bprm_check);
  if (ret < 0) {
    pr_err("kernel-av: register_kprobe(" AV_EXEC_HOOK_SYMBOL ") failed: %d\n",
           ret);
    goto err_netlink;
  }

  av_register_open_probe();

  kp_path_unlink.pre_handler = handler_pre_path_unlink;
  ret = register_kprobe(&kp_path_unlink);
  if (ret < 0) {
    pr_err("kernel-av: register_kprobe(security_path_unlink) failed: %d\n",
           ret);
    goto err_open_probe;
  }

  kp_path_rmdir.pre_handler = handler_pre_path_rmdir;
  ret = register_kprobe(&kp_path_rmdir);
  if (ret < 0) {
    pr_err("kernel-av: register_kprobe(security_path_rmdir) failed: %d\n",
           ret);
    goto err_kp_path_unlink;
  }

  kp_path_rename.pre_handler = handler_pre_path_rename;
  ret = register_kprobe(&kp_path_rename);
  if (ret < 0) {
    pr_err("kernel-av: register_kprobe(security_path_rename) failed: %d\n",
           ret);
    goto err_kp_path_rmdir;
  }

  kp_bprm_committing.pre_handler = handler_pre_bprm_committing;
  ret = register_kprobe(&kp_bprm_committing);
  if (ret < 0) {
    pr_err("kernel-av: register_kprobe(security_bprm_committing_creds) "
           "failed: %d\n",
           ret);
    goto err_kp_path_rename;
  }

  kp_inode_unlink.pre_handler = handler_pre_inode_unlink;
  ret = register_kprobe(&kp_inode_unlink);
  if (ret < 0) {
    pr_err("kernel-av: register_kprobe(security_inode_unlink) failed: %d\n",
           ret);
    goto err_kp_bprm_committing;
  }

  kp_inode_rename.pre_handler = handler_pre_inode_rename;
  ret = register_kprobe(&kp_inode_rename);
  if (ret < 0) {
    pr_err("kernel-av: register_kprobe(security_inode_rename) failed: %d\n",
           ret);
    goto err_kp_inode_unlink;
  }

  pr_info("kernel-av: loaded, %zu signature(s) active\n", av_sigtable_count());
  return 0;

err_kp_inode_unlink:
  unregister_kprobe(&kp_inode_unlink);
err_kp_bprm_committing:
  unregister_kprobe(&kp_bprm_committing);
err_kp_path_rename:
  unregister_kprobe(&kp_path_rename);
err_kp_path_rmdir:
  unregister_kprobe(&kp_path_rmdir);
err_kp_path_unlink:
  unregister_kprobe(&kp_path_unlink);
err_open_probe:
  av_unregister_open_probe();
  unregister_kprobe(&kp_bprm_check);
err_netlink:
  av_netlink_exit();
err_wq:
  destroy_workqueue(av_wq);
err_behavior:
  av_behavior_exit();
err_daemon_policy_proc:
  remove_proc_entry("kernel_av_daemon_policy", NULL);
err_proc:
  av_sigtable_proc_exit();
err_sigtable:
  av_sigtable_exit();
  /* Funnels every av_init() failure path, so one call here covers
   * them all (av_crypto_init() runs before anything else above). */
  av_crypto_exit();
  return ret;
}

static void __exit av_exit(void) {
  unregister_kprobe(&kp_inode_rename);
  unregister_kprobe(&kp_inode_unlink);
  unregister_kprobe(&kp_bprm_committing);
  unregister_kprobe(&kp_path_rename);
  unregister_kprobe(&kp_path_rmdir);
  unregister_kprobe(&kp_path_unlink);
  av_unregister_open_probe();
  unregister_kprobe(&kp_bprm_check);
  /* destroy_workqueue() flushes all pending work first, so no work
   * item can run against unloaded module .text after this returns. */
  destroy_workqueue(av_wq);
  av_netlink_exit();
  av_behavior_exit();
  remove_proc_entry("kernel_av_daemon_policy", NULL);
  av_sigtable_proc_exit();
  av_sigtable_exit();
  av_crypto_exit();
  pr_info("kernel-av: unloaded\n");
}

module_init(av_init);
module_exit(av_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Keane");
MODULE_DESCRIPTION("Signature-based execve detection with runtime-managed "
                   "signature DB and behavioral heuristics");
MODULE_VERSION("1.0.0");
