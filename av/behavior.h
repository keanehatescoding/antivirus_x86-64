/*
 * behavior.h - v0.8.0: behavioral heuristics.
 *
 * Four signals, all deferred to a workqueue (never the atomic kprobe
 * path - see main.c's architecture note, this is the same lesson from
 * v0.1.0 applied again):
 *   1. Rapid write-intent file opens in a short window (ransomware-like:
 *      touching many files fast), including a burst of unlink-then-
 *      recreate at the same paths (#266)
 *   2. Write-intent opens or deletions targeting sensitive paths
 *      (/etc/passwd, /etc/shadow, ~/.ssh, /boot)
 *   3. A process deleting the very executable it was started from
 *      (self-deleting binary - dropper/backdoor behavior)
 *   4. Rapid extension-append renames in a short window (ransomware's
 *      actual encryption-pass signature: document.docx ->
 *      document.docx.crypt), plus renames touching a sensitive path
 *      on either end - see av_behavior_check_rename() below
 *
 * All per-PROCESS state lives in a single mutex-protected hashtable,
 * since every access to it happens from workqueue context only - the
 * atomic kprobe handlers in main.c do nothing but copy a path string
 * and schedule work. The one exception is the unlink-observation table
 * used for #266 correlation: it is a small raw-spinlock-protected ring
 * written directly by the inode-level unlink probe, because ordering
 * the unlink before a later open cannot be left to workqueue
 * scheduling. See av_behavior_note_unlink_observed().
 *
 * IMPORTANT: every `pid_t pid` below is a tgid (thread-group/process
 * ID, i.e. what `ps` calls PID), NOT the individual calling thread's
 * id. main.c captures it via task_tgid_nr(current), not current->pid.
 * Keying by the per-thread id would let a multi-threaded process
 * evade the rapid-write-open heuristic by spreading writes across
 * threads, each with its own independent counter - this was fixed
 * after review; keep new call sites consistent with tgid.
 *
 * v1.0.0-cont: trusted-process exemption for the rapid-write heuristic
 * specifically (signature/YARA/fuzzy checks still fully apply to
 * trusted processes - this ONLY exempts the write-count heuristic).
 * Added after this exact heuristic produced FOUR separate real false
 * positives against browsers (systemd cgroup writes, browser cache
 * repeat-writes, browser cache/journal churn, per-origin storage
 * metadata files) - each fix so far excluded a specific PATH PATTERN,
 * and each fix was followed by a new pattern the previous one didn't
 * cover. Path-pattern exclusion is whack-a-mole against an application
 * that will keep inventing new file-naming conventions; exempting the
 * PROCESS (by binary hash, not path - path is spoofable, hash isn't)
 * is the standard real-world EDR answer to "this legitimate app is
 * just inherently write-heavy in ways no path pattern fully captures".
 * See av_behavior_trust_add() below and docs on WHY this doesn't
 * weaken detection against actually-unknown processes: it only ever
 * suppresses the volume-based signal for binaries whose IDENTITY
 * (exact SHA-256) has been explicitly vouched for - malware can't
 * "become trusted" by mimicking a path or file name.
 */

#ifndef AV_BEHAVIOR_H
#define AV_BEHAVIOR_H

#include <linux/types.h>
#include <linux/pid.h>

struct dentry;
struct file;

int av_behavior_init(void);
void av_behavior_exit(void);

/* Called after a process's execve has been checked clean (signature +
 * YARA/daemon), so later unlink checks can tell if it's deleting its
 * own binary, and so the rapid-write heuristic can tell if this
 * process's binary is on the trusted list. `pid` is the tgid - see
 * the note above. `sha256_hex` is the already-computed digest from
 * hash_file_multi() in main.c - reused, not recomputed. `start_time`
 * is the exec'ing task's `task_struct->start_time`, captured by the
 * caller while running in that task's own context - see the
 * pid-reuse-vs-re-exec note on this function's definition for why
 * it's needed.
 *
 * `path` is the executed file's d_path(), kept only for the
 * self-delete log line; `dentry` is that file's dentry, a cookie (never
 * dereferenced) that av_behavior_report_self_delete() uses to tell
 * whether `path` names the file a match was made on. */
void av_behavior_record_exec(pid_t pid, const char *path,
                              const struct dentry *dentry,
                              const char *sha256_hex, u64 start_time);

/* What a write, delete or rename on a path leads to. Ordered: of two paths
 * (a rename), the higher value decides. */
enum av_path_class {
  AV_PATH_NORMAL = 0,
  AV_PATH_LOG,  /* logged with action=log, the process goes on */
  AV_PATH_KILL, /* logged and the process is killed */
};

/* Classifications exposed for the write-intent open kretprobe. It renders
 * the kernel's pathname in its kretprobe entry handler and freezes all
 * three verdicts there: deferring the decision lets another thread rename
 * an ancestor (e.g. .ssh -> stash) before the worker runs, which would
 * hide the write that was observed. */
enum av_path_class av_behavior_classify_path(const char *path);
/* For a path rendered outside the observed task's root, when rendering it
 * inside that root failed: "/x/etc/passwd" may then be the task's own
 * /etc/passwd, so a copy of an account file is AV_PATH_KILL here. */
enum av_path_class av_behavior_classify_unrooted_path(const char *path);
/* Only the kill rules that hold wherever a filesystem is mounted: ~/.ssh and
 * the like. For a path that starts at the root of some filesystem, where
 * "/etc/passwd" may be /mnt/image/etc/passwd. */
bool av_behavior_path_is_credential(const char *path);
bool av_behavior_path_is_pseudo_fs(const char *path);
bool av_behavior_path_is_rapid_write_noise(const char *path);
u32 av_behavior_path_hash(const char *path);

/* #266 unlink-then-recreate correlation. The identity is a hash of the
 * directory entry the kernel resolved - the superblock plus every name
 * from the dentry up to its filesystem root - so two spellings that reach
 * the same entry (a symlinked directory, "..", a bind mount) agree, and
 * two different entries that only LOOK the same lexically (unlink of
 * /a/link/../f0 removing /b/f0, followed by creation of /a/f0) do not.
 * Callable from the atomic inode-level unlink probe and from the open
 * kretprobe entry handler; returns 0 when no identity can be formed (or
 * when a stable ancestry snapshot cannot be validated). */
u64 av_behavior_dentry_identity(struct dentry *dentry);

/* Record an unlink observation from security_inode_unlink(), in ATOMIC
 * context, at the moment the kernel resolved the entry. Doing this here
 * rather than in the deferred unlink work item is what guarantees a
 * creating open can match an unlink that happened earlier in the same
 * process regardless of workqueue scheduling; `observed_ns` is a
 * probe-time monotonic timestamp, not worker time. `pid` is the tgid and
 * `process_cookie` the thread group's start_time, so pid reuse cannot
 * alias two processes. A repeated unlink of the same entry refreshes its
 * timestamp. */
void av_behavior_note_unlink_observed(pid_t pid, u64 process_cookie,
                                      u64 identity, u64 observed_ns);

/* Latest unlink observation of `identity` by this process incarnation
 * that is not after `observed_ns` and still within the unlink window;
 * 0 when there is none. Called at open observation time (the answer is
 * frozen into the work item) and as a worker fallback. Capturing at open
 * time matters: the table refreshes one timestamp per entry, so a later
 * unlink of the same entry would otherwise erase the evidence a pending
 * open still needs. */
u64 av_behavior_unlink_observation_lookup(pid_t pid, u64 process_cookie,
                                          u64 identity, u64 observed_ns);

/* If the open is write-intent (flags indicate O_WRONLY/O_RDWR/O_CREAT/
 * O_TRUNC), update the sliding-window counter and check the sensitive-path
 * list, killing target_pid and logging if either heuristic trips - UNLESS
 * this process's binary hash is on the trusted list, in which case the
 * rapid-write counter is skipped entirely (the sensitive-path check still
 * applies regardless of trust). All verdicts and the sliding-window key
 * are captured at observation time by the caller. 'path' is used only for the log
 * line; the rapid-write counter must NOT hash a worker-rendered string,
 * which can collapse distinct opens onto a later-renamed name. If entry
 * rendering failed, the caller supplies a per-(tgid, dentry) key so
 * unrelated files do not merge. The pseudo/noise exclusions must not be
 * recomputed from the late string either (the worker's root can render a
 * chrooted /documents/f under /.cache/). `created` is the hook-time
 * FMODE_CREATED bit: opens that created a new file go into a separate
 * window that logs bulk creation instead of killing (#256), since
 * tar/unzip/rpm/git extraction creates hundreds of new files - UNLESS
 * the same directory entry was unlinked within the window, in which case
 * the open is counted as an unlink-then-recreate and a burst kills
 * (#266) - except an O_EXCL recreate, the git-checkout/replace shape,
 * which stays in the log-only creation ring. `unlink_identity` is
 * av_behavior_dentry_identity() of the opened entry,
 * `unlink_observed_ns` the unlink match frozen at open observation time
 * (0 when none), `process_cookie` the opening thread group's start_time,
 * `observed_ns` the probe-time monotonic timestamp used to order the
 * unlink against this open, and `observed` probe-time jiffies for the
 * recreate window - all captured at kretprobe entry so a late worker
 * still correlates against what was observed, not against whenever it
 * happened to run. This is the only open-driven entry point:
 * the write-intent kretprobe supplies every classification, including
 * the FMODE_CREATED bit. `pid` is the tgid. */
void av_behavior_check_openat_preclassified(
    pid_t pid, const char *path, int flags, struct pid *target_pid,
    const struct file *tool,
    enum av_path_class cls, bool pseudo, bool noise, u32 path_hash,
    bool created, u64 unlink_identity, u64 unlink_observed_ns,
    u64 process_cookie,
    u64 observed_ns, unsigned long observed);

/* Called in the open, unlink and rename hooks: the program `current` is
 * running if it has the name of an account tool (useradd, passwd, ...), else
 * NULL. Pass it on as `tool` to the checks below, which log instead of kill
 * when it is really one of them and only account files are involved. Drop it
 * with fput(). */
struct file *av_behavior_hold_account_tool(void);

/* Called from the unlink/rmdir path-hook work handler. Kills target_pid if
 * `path` (the absolute path of the entry the kernel resolved) is
 * AV_PATH_KILL, only logs if it is AV_PATH_LOG. Trust status does NOT exempt
 * this check. The unlink-then-
 * recreate evidence is NOT recorded here: it is captured synchronously
 * in the inode-level probe, see av_behavior_note_unlink_observed().
 * The self-delete heuristic is not here either: it is decided on the
 * resolved dentry, see av_behavior_exec_ident_match(). */
void av_behavior_check_unlink(const char *path, struct pid *target_pid,
                              const struct file *tool);

/* Self-delete detection on exec identity (see the comment above
 * struct av_exec_ident in behavior.c). The first three run in kprobe
 * (atomic) context and act on `current`'s thread group.
 *
 * av_behavior_exec_ident_stage(): from the security_bprm_check()
 * probe, first binfmt level only - remembers `file` as the exec in
 * flight. av_behavior_exec_ident_commit(): from
 * security_bprm_committing_creds(), past exec's point of no return -
 * makes the staged file the one the process is running. Where the
 * filesystem's inode numbers are unique per superblock, the identity also
 * keeps the directory entry by value - the name and parent as they were at
 * exec - so a match survives the dentry being reclaimed or invalidated.
 * btrfs, bcachefs and FUSE are left out and keep the exact dentry
 * comparison alone (see struct av_exec_ident in behavior.c).
 * av_behavior_exec_ident_match(): from security_inode_unlink() /
 * security_inode_rename() - true when `dentry` (positive, an entry of
 * `dir`) is the directory entry the running image was exec'd from.
 *
 * av_behavior_report_self_delete(): sleepable, from the work item a
 * match queues. Logs and kills target_pid (subject to the protected
 * list, as every behavioral kill). `path` is a writable buffer of
 * `path_len` bytes holding a fallback rendering of the name; it is
 * replaced by the exec-time d_path() when that was recorded for
 * `cookie`. `overwrite` selects the rename-over-own-binary reason. */
void av_behavior_exec_ident_stage(const struct file *file);
void av_behavior_exec_ident_commit(void);
bool av_behavior_exec_ident_match(const struct inode *dir,
                                  struct dentry *dentry);
void av_behavior_report_self_delete(pid_t pid, const struct dentry *cookie,
                                    char *path, size_t path_len,
                                    bool overwrite, struct pid *target_pid);

/* Called from the rename path-hook work handler. Flags a
 * burst of "extension-append" renames (oldpath's basename with a
 * non-empty ".something" suffix tacked on - e.g. document.docx ->
 * document.docx.crypt) within a short window against DISTINCT source
 * files: the observable shape of ransomware's encryption pass,
 * regardless of which specific extension a given family happens to
 * use, rather than a brittle hardcoded extension blocklist. Also
 * flags a rename involving a sensitive path on either end. Same
 * trust exemption as av_behavior_check_openat: trust skips the
 * volume-based signal only, never the sensitive-path check. `pid` is
 * the tgid - see the note above. `process_cookie` is the renaming
 * thread group's leader start_time, captured in the rename probe: it
 * initializes/validates the entry's incarnation (see
 * entry_begin_incarnation in behavior.c) so rename activity recorded
 * before the first exec/open is preserved, and a deferred worker from
 * a previous incarnation of the pid cannot record into the entry.
 * `old_outside`/`new_outside` are the same names as seen from outside the
 * caller's chroot(), or NULL; they are used for the sensitive-path check
 * only. */
void av_behavior_check_rename(pid_t pid, const char *oldpath,
                              const char *newpath, const char *old_outside,
                              const char *new_outside, struct pid *target_pid,
                              const struct file *tool, u64 process_cookie);

/* #263: log-only accounting for a rename that replaced an EXISTING regular
 * file. Called from the work item queued by the security_inode_rename kprobe
 * in main.c, never from the rename path hook (that keeps feeding
 * av_behavior_check_rename()). Emits at most one event=bulk-replace line per
 * process incarnation; there is deliberately no kill path. `pid` is the
 * tgid - see the note above. `path` is the hook-time rendering of the new
 * (replaced) name; it may be mount-relative. `process_cookie` is the
 * renaming thread group's leader start_time, captured in the inode-rename
 * probe, with the same incarnation ownership rule as
 * av_behavior_check_rename(). */
void av_behavior_note_replace(pid_t pid, const char *path,
                              u64 process_cookie);

/* Trusted-binary-hash management, mirroring sigtable.c's pattern.
 * Returns 0 on success, negative errno on failure (-EINVAL for a
 * malformed hex string, -ENOMEM on allocation failure). */
int av_behavior_trust_add(const char *sha256_hex, const char *name);
int av_behavior_trust_del(const char *sha256_hex);

/* Creates/removes /proc/kernel_av_trusted for runtime management
 * (add/del/list), same usage pattern as sigtable.c's
 * /proc/kernel_av_signatures. Call after av_behavior_init() / before
 * av_behavior_exit(). */
int av_behavior_trust_proc_init(void);
void av_behavior_trust_proc_exit(void);

/* Protected-path allow-list: an operator-managed set of exact absolute
 * exe paths that av_kill() (main.c) and kill_with_reason() (this file)
 * refuse to SIGKILL regardless of what triggered detection - logged
 * as suppressed, same shape as the unconditional PID-1 guard, which
 * stays in place independent of this list's contents. This exists
 * because a loadable module has no portable way to know which
 * binaries are "critical" on a given distro (systemd's own path,
 * sshd, etc. all vary) - see behavior.c's own comment on this. Exact
 * path match, not prefix: protecting one binary should not silently
 * protect everything under its directory. Returns 0 on success,
 * negative errno on failure (-EINVAL for a non-absolute or oversized
 * path, -ENOMEM on allocation failure, -ENOENT from _del if no such
 * entry exists). */
int av_behavior_protect_add(const char *path);
int av_behavior_protect_del(const char *path);

/* Creates/removes /proc/kernel_av_protected for runtime management
 * (add/del/list), same usage pattern as the trust list above. Call
 * after av_behavior_init() / before av_behavior_exit(). */
int av_behavior_protect_proc_init(void);
void av_behavior_protect_proc_exit(void);

/* Resolves target_pid's own exe path (task->mm->exe_file - what the
 * process actually IS, not any path string a caller happens to be
 * passing around for logging) and checks it against the protected
 * list above. Sleepable - callable only from process/workqueue
 * context, same as every other kill-path helper in this codebase.
 * `path_out` (optional, may be NULL) is filled with the resolved path
 * on a match, so callers can log which protected binary was matched.
 * Returns false (not protected) for a task with no mm (kernel thread,
 * already past exit_mm()) - same fail-open-on-inconclusive-info stance
 * as the rest of this codebase, not a security hole: such a task
 * cannot be "the" protected binary anyway.
 *
 * SCOPING NOTE, confirmed during testing: since this checks the
 * target's CURRENT exe_file, it only protects a process that has
 * actually BECOME the protected binary by the time av_kill()/
 * kill_with_reason() runs (async, on the workqueue - see the TOCTOU
 * note in main.c). For av_kill()'s exec-time signature path
 * specifically, that means a still-in-flight or failed execve() (e.g.
 * a non-executable file, or a real race) is not protected - the
 * calling process's exe_file is still whatever it was BEFORE the
 * attempted exec, not the (never-completed) target. This is the
 * intended, correct behavior for the actual use case (don't kill a
 * currently-running critical service on a false positive - by the
 * time this check runs, a successfully-exec'd protected binary's
 * exe_file already correctly reflects it) rather than a gap: a
 * process that never became the flagged binary was never really "the"
 * protected binary to begin with. */
bool av_behavior_target_is_protected(struct pid *target_pid, char *path_out,
                                     size_t path_out_len);

#endif /* AV_BEHAVIOR_H */
