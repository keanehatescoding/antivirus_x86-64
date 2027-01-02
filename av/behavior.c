/*
 * behavior.c - v0.8.0: behavioral heuristics implementation.
 * See behavior.h for the design summary.
 *
 * v0.8.1: per-PID entries in behavior_table were never reclaimed on
 * process exit - fine for a demo session, a real leak on long uptime
 * (every process that ever did a write-intent open or an execve leaves
 * a permanent kzalloc'd entry). Fixed with a periodic GC sweep
 * (behavior_gc_fn) rather than hooking process exit directly: our key
 * is a tgid, and correctly detecting "the whole process is gone" from
 * an exit hook means reasoning about thread-group-leader-vs-last-
 * thread teardown timing, which is exactly the kind of version-
 * fragile kernel API area main.c's openat/write() comment already
 * avoids elsewhere. A sweep that checks liveness via
 * pid_task(find_vpid(pid), PIDTYPE_TGID) gets the same end state
 * (stale entries eventually reclaimed) without that fragility, and
 * reuses the same delayed_work idiom as everything else here.
 *
 * Later fix: the rapid-write/rename counters were a FIXED (discrete)
 * window despite being called "sliding" in comments/docs - the
 * counter reset to 0/1 whenever more than WINDOW_MS had elapsed since
 * the window started, with no memory of activity in the PREVIOUS
 * window. A process could write up to THRESHOLD files, pause just
 * past the window boundary, and repeat indefinitely without ever
 * tripping either heuristic, regardless of total volume over time -
 * documented as evasion finding #4 in docs/evasion-findings.md.
 * sliding_window_note() (below) replaces the reset-on-boundary logic
 * with a real trailing window: each ring slot now carries its own
 * jiffies timestamp, and the count checked against each threshold is
 * "how many distinct entries fall within the last WINDOW_MS as of
 * right now", continuously, not "how many since the window last
 * reset". There is no longer a boundary to pace around.
 */

#include <linux/capability.h>
#include <linux/ctype.h>
#include <linux/dcache.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs_struct.h>
#include <linux/hashtable.h>
#include <linux/jiffies.h>
#include <linux/magic.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/stringhash.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>
#include <linux/workqueue.h>

#include "behavior.h"
#include "logfmt.h"

#define BEHAVIOR_BITS 10          /* 1024 buckets */
/* Hard cap on live behavior_table entries. Each entry is a
 * kzalloc(sizeof(struct av_behavior_entry)) slab (~6-9KB, dominated by
 * the PATH_MAX exec_path buffer plus the fixed sliding-window rings)
 * reachable by any unprivileged process
 * that can execve() - see get_or_create_entry() below. Without a cap,
 * `while true; do /bin/true; done` from any local shell allocates
 * unreclaimable kernel memory as fast as GC_INTERVAL_MS lets exited
 * entries fall behind. 8192 entries is ~58MB worst case, comfortably
 * above any realistic concurrent-process count while still bounding
 * the DoS. */
#define MAX_BEHAVIOR_ENTRIES 8192
#define WRITE_OPEN_WINDOW_MS 2000 /* sliding window size */
#define WRITE_OPEN_THRESHOLD                                                   \
  50 /* DISTINCT write-intent opens within                                     \
      * the window that trip the "rapid                                        \
      * modification" heuristic - tunable,                                     \
      * not derived from any real                                              \
      * ransomware sample; raised from an                                      \
      * initial 20 after real VM testing                                       \
      * showed systemd's routine cgroup                                        \
      * writes tripping it well within                                         \
      * normal boot activity - see README                                      \
      * for the incident writeup */
#define MAX_TRACKED_PATHS WRITE_OPEN_THRESHOLD
/* Sized to exactly cover the
 * threshold: a real mass-distinct-
 * file writer will trip `rapid`
 * from the dedup set alone by the
 * time it's full, so there's no
 * window where the ring buffer
 * overflowing could hide a genuine
 * positive. See the note on
 * recent_path_hashes below for why
 * distinct-path counting exists at
 * all. */

#define GC_INTERVAL_MS                                                         \
  30000 /* how often to sweep behavior_table for                               \
         * entries whose process has since exited.                             \
         * Tunable - not latency-sensitive (this                               \
         * is purely memory reclamation, not a                                 \
         * detection path), and sweep cost is                                  \
         * O(number of tracked processes), which                               \
         * stays small in practice. 30s is a                                   \
         * starting point, not a tuned value. */

#define RENAME_WINDOW_MS 2000
#define RENAME_THRESHOLD                                                       \
  20 /* DISTINCT extension-append renames                                      \
      * within the window before this trips -                                  \
      * tunable, not derived from a real                                       \
      * ransomware sample. Deliberately LOWER                                  \
      * than WRITE_OPEN_THRESHOLD (50): this                                   \
      * only counts renames matching the                                       \
      * specific extension-append SHAPE (see                                   \
      * is_extension_append_rename() below),                                   \
      * not "any rename" the way the write                                     \
      * counter counts "any write-intent                                       \
      * open" - that's already a much rarer,                                   \
      * more specific signal, so it can trip                                   \
      * sooner without the same false-positive                                 \
      * exposure. */
#define MAX_TRACKED_RENAMES RENAME_THRESHOLD
/* Same sizing rationale as
 * MAX_TRACKED_PATHS above - sized
 * to exactly cover the threshold. */

/* #263: renames that REPLACE an existing regular file are counted in their
 * own sliding window and LOG (event=bulk-replace) once per process
 * incarnation - never kill. This restores visibility lost when created-file
 * opens stopped feeding the rapid-write kill counter: write fN.tmp, rename
 * over fN is exactly what rsync/rpm/dpkg/git do, so a kill path here would
 * reproduce #256 for package managers. Separate ring, same window/threshold
 * as the write-open counter; the log is bounded to one line per process. */
#define REPLACE_WINDOW_MS WRITE_OPEN_WINDOW_MS
#define REPLACE_THRESHOLD WRITE_OPEN_THRESHOLD
#define MAX_TRACKED_REPLACES REPLACE_THRESHOLD

/* #266: unlink-then-recreate correlation. #263's creation/modification
 * split lets a process evade the rapid-write kill by unlinking existing
 * files and recreating them at the same paths: the recreating opens carry
 * FMODE_CREATED and go to the log-only creation ring, while the unlink
 * side had no volume signal at all. A created open whose directory entry
 * was recently unlinked by the same process is counted in a second ring,
 * and a burst of those kills. Plain creation bursts (extraction,
 * checkout, package install) never match the unlink evidence, so #256's
 * log-only treatment is unchanged. Same-entry correlation (rather than
 * "creation-heavy AND unlink-heavy") is deliberate: rsync --delete, git
 * checkout and similar tools legitimately unlink and create many
 * DIFFERENT entries in one process, which must not kill.
 *
 * The unlink side is recorded synchronously in the inode-level unlink
 * probe, keyed by the resolved dentry identity and stamped with
 * probe-time jiffies (see av_behavior_note_unlink_observed()). That is
 * what makes the correlation independent of av_wq scheduling, of which
 * spelling reached the entry, and of how long the workers took to run.
 * MAX_UNLINK_OBSERVATIONS bounds the global table; exceeding it evicts
 * the oldest observation (a false negative, never a false positive). */
#define UNLINK_WINDOW_MS WRITE_OPEN_WINDOW_MS
#define MAX_UNLINK_OBSERVATIONS 1024
#define RECREATE_WINDOW_MS WRITE_OPEN_WINDOW_MS
#define RECREATE_THRESHOLD WRITE_OPEN_THRESHOLD
#define MAX_TRACKED_RECREATES RECREATE_THRESHOLD

/* Paths under these prefixes are excluded from BOTH the rapid-write
 * counter and the sensitive-path check entirely - not just given a
 * pass on one heuristic. These are pseudo-filesystems (sysfs, procfs)
 * and device nodes, not user data: systemd alone writes to dozens of
 * cgroup control files under /sys/fs/cgroup/ as completely routine
 * service management, and terminal I/O under /dev/tty* triggered a
 * false positive in real testing. Ransomware-style "rapid file
 * modification" is meaningful for user data (documents, /home,
 * mounted volumes) - it is not meaningful for kernel control-plane
 * interfaces, and treating them the same caused this heuristic to
 * try to kill PID 1 during ordinary system operation. */
static const char *const excluded_path_prefixes[] = {
    "/sys/",
    "/proc/",
    "/dev/",
};
#define NUM_EXCLUDED_PREFIXES ARRAY_SIZE(excluded_path_prefixes)

/* Substring match (not prefix - these can appear anywhere in a path,
 * e.g. /home/keane/.cache/zen/...) for directories whose whole PURPOSE
 * is disposable, regenerable data - real ransomware has essentially no
 * reason to target application cache, whereas the rapid-write heuristic
 * can't tell that apart from bulk-encrypting user documents. Added
 * after real testing: Zen browser's cache2 entries under ~/.cache/zen/
 * tripped this heuristic (pid 1921) even after the earlier distinct-
 * path-dedup fix, since the dedup fix only stops COUNTING REPEATS of
 * the same file - it does nothing when 50+ genuinely distinct cache
 * files get touched in one window, which is normal browser behavior. */
static const char *const excluded_path_cache_substrings[] = {
    "/.cache/",
};
#define NUM_EXCLUDED_CACHE_SUBSTRINGS ARRAY_SIZE(excluded_path_cache_substrings)

/* Suffix match for SQLite's own transient implementation files.
 * -journal and -wal files are created and deleted by SQLite as part of
 * ordinary transaction commits - not user content, and their churn
 * rate scales with how many SQLite databases an application has open,
 * not with anything resembling malicious intent. Added after real
 * testing: Zen/Firefox-style browsers keep many small SQLite databases
 * (permissions, bounce-tracking-protection, places, etc.) and normal
 * startup/browsing activity legitimately touches 50+ distinct -journal
 * paths within a couple of seconds. -shm (SQLite's shared-memory index
 * file) is the same family and included for the same reason. */
static const char *const excluded_path_suffixes[] = {
    "-journal",
    "-wal",
    "-shm",
};
#define NUM_EXCLUDED_SUFFIXES ARRAY_SIZE(excluded_path_suffixes)

/* Pseudo-filesystem/device paths (see excluded_path_prefixes above) are
 * exempt from EVERY behavior check, sensitive-path included - /sys, /proc,
 * and /dev aren't user data and were never meant to be reachable via the
 * sensitive-path list either. */
static bool path_is_pseudo_fs(const char *path) {
  size_t i;

  for (i = 0; i < NUM_EXCLUDED_PREFIXES; i++) {
    size_t len = strlen(excluded_path_prefixes[i]);

    if (!strncmp(path, excluded_path_prefixes[i], len))
      return true;
  }

  return false;
}

/* Cache/journal/wal/shm paths (see excluded_path_cache_substrings and
 * excluded_path_suffixes above) are noise ONLY for the volume-based
 * rapid-write/rapid-rename counters - they must NOT exempt a path from
 * av_behavior_classify_path(). A path like ~/.cache/staged is trivially
 * attacker-controlled; folding this into the same check that also skips the
 * sensitive-path test let a rename such as
 * `mv ~/.cache/staged ~/.ssh/authorized_keys` bypass detection entirely
 * via the old-path cache match. Callers must run av_behavior_classify_path()
 * unconditionally and use this function only to gate the rapid-write
 * heuristics. */
static bool path_is_rapid_write_noise(const char *path) {
  size_t i;
  size_t path_len = strlen(path);

  for (i = 0; i < NUM_EXCLUDED_CACHE_SUBSTRINGS; i++) {
    if (strstr(path, excluded_path_cache_substrings[i]))
      return true;
  }

  for (i = 0; i < NUM_EXCLUDED_SUFFIXES; i++) {
    size_t suffix_len = strlen(excluded_path_suffixes[i]);

    if (path_len >= suffix_len &&
        !strcmp(path + path_len - suffix_len, excluded_path_suffixes[i]))
      return true;
  }

  return false;
}

/* Paths a write, delete or rename is judged against, in three groups. See
 * av_behavior_classify_path() for how they combine.
 *
 * sensitive_etc_files: the account databases and sudo policy. The real file
 * (the path starts with the entry) is AV_PATH_KILL. The same name under
 * another directory is only AV_PATH_LOG: initramfs, image and chroot
 * builders write their own copies, e.g. /tmp/mkinitcpio.XXXX/root/etc/passwd,
 * and killing those left /boot without an initramfs. Both match whole path
 * components only (path_has_bounded_substring()), so the shadow(5) backup
 * copies need their own entries. */
static const char *const sensitive_etc_files[] = {
    "/etc/passwd",  "/etc/passwd-",  "/etc/shadow",  "/etc/shadow-",
    "/etc/gshadow", "/etc/gshadow-", "/etc/sudoers",
};

/* The programs that maintain the account databases, by file name. What they
 * do to those databases is logged, not killed: a kill left the system without
 * the user a package was installing (#359). See is_account_tool() for what
 * counts as one of these programs. */
static const char *const account_tools[] = {
    "systemd-sysusers", "useradd",   "usermod",   "userdel",   "newusers",
    "groupadd",         "groupmod",  "groupdel",  "groupmems", "gpasswd",
    "passwd",           "chpasswd",  "chgpasswd", "chage",     "chfn",
    "chsh",             "pwconv",    "pwunconv",  "grpconv",   "grpunconv",
    "pwck",             "grpck",     "vipw",      "cppw",      "unix_update",
    "update-passwd",
};

/* Where distributions install them. */
static const char *const account_tool_dirs[] = {
    "/usr/bin/",
    "/usr/sbin/",
    "/bin/",
    "/sbin/",
};

/* Per-user credentials: SSH and GnuPG keys, long-lived cloud and cluster
 * credentials. Bare substrings so they match under any home directory.
 * Always AV_PATH_KILL. */
static const char *const sensitive_path_substrings[] = {
    "/.ssh/", "/.gnupg/", "/.aws/", "/.kube/", "/.config/gcloud/",
};

/* Prefix match, not substring: "boot" is a common directory name in source
 * trees, and "/etc/sudoers.d/" is not covered by the bounded "/etc/sudoers"
 * match above. */
static const char *const sensitive_path_prefixes[] = {
    "/etc/sudoers.d/",
};

/* Directories package updates routinely write, delete and rename in:
 * kernels, initramfs images and boot loaders, and the OpenSSH package's
 * configuration. AV_PATH_LOG. Killing here hit the package manager and the
 * install/rm/cp helpers its hooks run, which left machines without a
 * bootable kernel or without ssh. The trust list cannot cover this: those
 * helpers are the same binaries everything else uses. */
static const char *const log_only_path_prefixes[] = {
    "/boot/",
    "/etc/ssh/",
};

struct av_behavior_entry {
  struct hlist_node node;
  pid_t pid; /* tgid (process ID), not a thread id - see behavior.h */
  char exec_path[PATH_MAX]; /* recorded at execve time, empty if unknown */
  /* The executed file's dentry when exec_path was recorded. Only a
   * cookie, compared and never dereferenced: it tells
   * av_behavior_report_self_delete() whether exec_path still describes
   * the file a self-delete match was made on, or belongs to some other
   * exec (a later one, or the record has not landed yet). */
  const struct dentry *exec_dentry;

  /* Dedup ring buffer for the rapid-write-open heuristic - counts
   * DISTINCT paths written in a TRUE trailing window (see
   * sliding_window_note() below), not raw open() calls and not a
   * fixed/discrete window that resets on an interval boundary (the
   * v0.8.x behavior - see evasion finding #4 in
   * docs/evasion-findings.md: pacing bursts just under the threshold,
   * one per fixed window, evaded it indefinitely, since the window
   * had no memory of the PREVIOUS window's activity). Without the
   * dedup half of this, a process rewriting a handful of its own
   * files repeatedly (browser IndexedDB/storage metadata, sqlite WAL
   * files, log rotation) trips the same counter as one touching 50
   * separate user documents - a real false positive seen in testing
   * (Firefox/Zen's storage engine rewriting its own ".metadata-v2"
   * file). Real mass-encryption ransomware still trips this because
   * it touches many DISTINCT files within any trailing window; an app
   * hammering its own small file set no longer does. Hashes only (not
   * full paths) to keep this cheap and fixed-size - a 32-bit hash
   * collision could theoretically under-count two different paths as
   * one, which only makes the heuristic slightly less sensitive,
   * never more trigger-happy. recent_path_jiffies is co-indexed with
   * recent_path_hashes (same slot = same event), NOT necessarily in
   * oldest-to-newest order once the ring has wrapped - sliding_window_
   * note() does a full scan every time rather than assuming order,
   * since MAX_TRACKED_PATHS (50) is small enough that this costs
   * nothing meaningful. */
  u64 recent_path_hashes[MAX_TRACKED_PATHS];
  unsigned long recent_path_jiffies[MAX_TRACKED_PATHS];
  unsigned int recent_path_next; /* ring buffer write cursor */
  unsigned int
      recent_path_filled; /* valid entries, caps at MAX_TRACKED_PATHS */

  /* Separate ring for opens that CREATED their file (FMODE_CREATED at
   * security_file_open). Bulk extraction legitimately creates hundreds
   * of distinct files in one window; counting those toward the kill
   * threshold killed `tar xzf` (and previously PID 1) while a process
   * overwriting existing files still trips the kill unchanged. Kept as
   * its own ring so a 200-file extraction cannot prime the kill
   * counter and kill the same process on its first in-place write. */
  u64 recent_created_hashes[MAX_TRACKED_PATHS];
  unsigned long recent_created_jiffies[MAX_TRACKED_PATHS];
  unsigned int recent_created_next;
  unsigned int recent_created_filled;
  /* Log the creation burst once per process incarnation, not once per
   * file and not re-armed by a count dropping back below the threshold:
   * a ratelimited pr_info can be suppressed by an earlier extraction and
   * hide a later burst entirely, and a cleared flag lets a single burst
   * emit several lines after an unlink/recreate of a counted path. */
  bool bulk_create_logged;

  /* #266: unlink-then-recreate ring - DISTINCT entries recreated after a
   * recent unlink of the same directory entry. Ring capacity ==
   * RECREATE_THRESHOLD and the kill fires at >=, because the unlink
   * evidence table can hold many correlatable observations: requiring
   * one more than the capacity (the ">" convention of the other rings)
   * would be unreachable for an all-unlinks-first burst. */
  u64 recent_recreate_hashes[MAX_TRACKED_RECREATES];
  unsigned long recent_recreate_jiffies[MAX_TRACKED_RECREATES];
  unsigned int recent_recreate_next;
  unsigned int recent_recreate_filled;

  /* Rename-over-existing-target ring (#263). Own ring and one-shot flag,
   * fed only by av_behavior_note_replace() from the inode-level rename
   * probe - never from the syscall rename hook, so each replacement is
   * counted exactly once. Log-only: no kill path uses this ring. */
  u64 recent_replace_hashes[MAX_TRACKED_REPLACES];
  unsigned long recent_replace_jiffies[MAX_TRACKED_REPLACES];
  unsigned int recent_replace_next;
  unsigned int recent_replace_filled;
  bool bulk_replace_logged;

  /* Same true-sliding-window dedup-ring-buffer idea as
   * recent_path_hashes above, but for the rename heuristic: counts
   * DISTINCT source files renamed with an extension-append shape
   * within a trailing window, keyed on the OLD path (the file's
   * identity before the rename, mirroring "distinct paths written"
   * for the write-open counter). See av_behavior_check_rename() and
   * is_extension_append_rename(). */
  u64 recent_rename_hashes[MAX_TRACKED_RENAMES];
  unsigned long recent_rename_jiffies[MAX_TRACKED_RENAMES];
  unsigned int recent_rename_next;
  unsigned int recent_rename_filled;

  bool trusted; /* set at record_exec time if this binary's SHA-256
                 * is on the trust list - exempts the rapid-write
                 * counter specifically, see behavior.h */

  u64 start_time; /* task_struct->start_time of the task that last
                   * recorded an exec into this entry - set at fork
                   * and unchanged across that same task's own later
                   * execve() calls, so comparing it against the
                   * current exec's start_time lets
                   * av_behavior_record_exec() tell a genuine pid
                   * reuse (different task, different start_time)
                   * apart from the same still-running process
                   * exec'ing again. See that function for why this
                   * matters. */

  unsigned long last_touched; /* jiffies at the most recent
                               * get_or_create_entry() lookup (hit or
                               * miss) for this pid - see that
                               * function's LRU-eviction comment for
                               * why this exists. */
};

/* Shared true-sliding-window dedup check for both the write-open and
 * rename counters (same pattern, different ring buffers - see the
 * struct comment above for why a fixed/discrete window doesn't hold
 * up against paced bursts). `hashes`/`jiffies_arr` are co-indexed ring
 * buffers of capacity `cap`; `*filled` is how many of their first
 * `cap` slots hold valid entries (not necessarily oldest-to-newest
 * once the ring has wrapped) and `*next` is the write cursor.
 *
 * Scans every currently-valid slot, counting how many fall within the
 * trailing `window_ms` ((anchor - timestamp) <= msecs_to_jiffies(window_ms),
 * where `anchor` is the newest event time in the ring or `now` - see the
 * out-of-order comment in the body; entries older than that have "aged
 * out" of the window without needing to be physically
 * removed; they simply stop counting until the ring cursor eventually
 * overwrites them) and whether `hash` is already among them. If `hash`
 * is already present within the window, this is a repeat of something
 * already counted - return 0 (nothing new to add) without touching the
 * ring. Otherwise records `hash` at the ring cursor (evicting whatever
 * was there, which by construction can only still be within-window in
 * the exact edge case where the returned count below already exceeds
 * any real-world threshold - see the call sites) and returns the number
 * of distinct entries within the window INCLUDING this new one, for the
 * caller to compare against its own threshold. Keys are 64-bit so the
 * recreate ring can use the resolved entry identity directly.
 * A genuinely stale event (older than the window around `anchor`)
 * returns 0 without touching the ring.
 *
 * `refresh_on_repeat` is for the recreate ring only: a repeated
 * unlink-then-recreate of an entry still in the window must move that
 * slot's timestamp forward, otherwise a paced attacker can repeat the
 * same files after their original observations expire and stay below
 * the distinct-entry kill threshold. The stored timestamp is only ever
 * moved forward (work items can complete out of order). The repeat
 * still returns 0 so it is not counted twice. Other rings deliberately
 * keep the no-refresh behaviour - refreshing their repeats would keep
 * repeated writes/renames counted longer and change their kill rules. */
static unsigned int sliding_window_note(u64 hash, unsigned long now,
                                        unsigned int window_ms, u64 *hashes,
                                        unsigned long *jiffies_arr,
                                        unsigned int cap, unsigned int *next,
                                        unsigned int *filled,
                                        bool refresh_on_repeat) {
  unsigned int in_window = 0;
  unsigned int i, j;
  unsigned long anchor = now;
  unsigned long window_jiffies = msecs_to_jiffies(window_ms);
  bool seen = false;

  /* Work items complete out of order (WQ_UNBOUND, and behavior_lock
   * does not order them), so a later event can already be in the ring
   * when an earlier one is noted. `anchor` is the newest event time in
   * the ring: it decides which events are genuinely stale (below) and
   * which slots have expired. Subtracting a FUTURE timestamp from `now`
   * would underflow to a huge age, hence the anchor. */
  for (i = 0; i < *filled; i++) {
    if (time_after(jiffies_arr[i], anchor))
      anchor = jiffies_arr[i];
  }

  /* Is this hash already counted near `now`? Any entry within one
   * window of it, before or after, shares a window with it. */
  for (i = 0; i < *filled; i++) {
    if (hashes[i] != hash)
      continue;
    if (!time_before(jiffies_arr[i], now - window_jiffies) &&
        !time_after(jiffies_arr[i], now + window_jiffies)) {
      seen = true;
      /* A repeated recreate in the window keeps the entry alive; work
       * items can complete out of order, so never move its timestamp
       * backward. Reporting 0 still avoids double counting the same
       * entry. */
      if (refresh_on_repeat && time_before(jiffies_arr[i], now))
        jiffies_arr[i] = now;
    }
  }

  /* Count the densest window that contains `now`. In observation order
   * every other entry is at or before `now`, so the window that ends at
   * `now` is the best one. A late arrival (`now` older than some entries
   * already in the ring) can also belong to a window that ends at one of
   * those later entries, and must be judged there: 49 recreates at t=0
   * and one at t=2.1 are not a burst, but the same 49 plus a late one at
   * t=1.9 are, and arrival order must not change that (#286). Each
   * candidate window ends at `now` or at a later entry within one window
   * of it, and counts what lies in (end - window, end]; this is a
   * distinct-identity count in a real window, never the whole backlog. */
  for (i = 0; i <= *filled && !seen; i++) {
    unsigned long end = i < *filled ? jiffies_arr[i] : now;
    unsigned int n = 0;

    if (i < *filled &&
        (time_before(end, now) || time_after(end, now + window_jiffies)))
      continue;
    for (j = 0; j < *filled; j++) {
      unsigned int k;
      bool dup = false;

      if (time_before(jiffies_arr[j], end - window_jiffies) ||
          time_after(jiffies_arr[j], end))
        continue;
      /* One identity can hold two slots (observations more than a
       * window apart, then a delayed repeat refreshes the older one
       * into the newer one's window): count it once. */
      for (k = 0; k < j && !dup; k++)
        dup = hashes[k] == hashes[j] &&
              !time_before(jiffies_arr[k], end - window_jiffies) &&
              !time_after(jiffies_arr[k], end);
      if (!dup)
        n++;
    }
    if (n > in_window)
      in_window = n;
  }

  if (seen)
    return 0;

  /* Stale event: older than the window around the newest observation.
   * Counting or storing it would either credit a burst that is already
   * over or evict live evidence, so report nothing new. */
  if (anchor - now > window_jiffies)
    return 0;

  /* The cursor can point at a live entry while expired slots exist:
   * recreate repeats refresh timestamps in place, and probe-time
   * timestamps (created/write rings) can leave the longest-lived entry
   * at the cursor after out-of-order processing. Prefer an expired slot
   * over overwriting a live one, for every ring; repeat entries are
   * still refreshed only when refresh_on_repeat. */
  if (*filled == cap) {
    for (i = 0; i < cap; i++) {
      unsigned int s = (*next + i) % cap;

      if (anchor - jiffies_arr[s] > window_jiffies) {
        *next = s;
        break;
      }
    }
  }

  hashes[*next] = hash;
  jiffies_arr[*next] = now;
  *next = (*next + 1) % cap;
  if (*filled < cap)
    (*filled)++;

  return in_window + 1;
}

/* #266 unlink observations: written synchronously by the inode-level
 * unlink probe (atomic context, so a raw spinlock, not behavior_lock),
 * read by the open work item. Each entry is one resolved directory entry
 * unlinked by one process incarnation; a repeat unlink of the same entry
 * refreshes its timestamp instead of occupying another slot (the review
 * case: unlink/recreate 49 paths at t=0 and t=0.1, unlink them again at
 * t=1.9 - the old timestamps must not expire while newer unlinks exist).
 * `process_cookie` is the thread group leader's start_time, shared by
 * every thread of the process and changed by pid reuse, so a recycled
 * pid cannot inherit another process's evidence. */
struct av_unlink_observation {
  u64 identity;
  u64 process_cookie;
  u64 observed_ns;
  pid_t tgid;
};

static struct av_unlink_observation unlink_observations
    [MAX_UNLINK_OBSERVATIONS];
static unsigned int unlink_observation_next;
static unsigned int unlink_observation_filled;
static DEFINE_RAW_SPINLOCK(unlink_observation_lock);

#define UNLINK_WINDOW_NS ((u64)UNLINK_WINDOW_MS * NSEC_PER_MSEC)

/* Deepest ancestry a single walk follows before giving up. A path can
 * legally have thousands of components (PATH_MAX/2 at the minimum
 * component size), so this is only a loop guard against a torn chain,
 * not a realistic path limit. */
#define DENTRY_IDENTITY_MAX_DEPTH 4096

/* One RCU ancestry walk, hashing superblock plus every component name
 * from `dentry` up to its filesystem root. Atomic context.
 *
 * Every component's name AND parent are read under that dentry's
 * d_lock: d_lock is what keeps d_name (the pointer and the length
 * together) and d_parent stable, so a concurrent rename can never hand
 * us an old length with a new pointer - the mismatch that made
 * full_name_hash() read past an inline name after a rename from a long
 * external name to a short one. Hashing while the lock is held means the
 * bytes are covered by the same snapshot as the length.
 *
 * Returns false when the walk cannot be completed safely. */
static bool dentry_identity_walk(struct dentry *dentry, u64 *out) {
  struct dentry *d = dentry;
  u64 h = (u64)(uintptr_t)dentry->d_sb;
  unsigned int depth = 0;

  rcu_read_lock();
  for (;;) {
    struct dentry *parent;

    if (depth++ >= DENTRY_IDENTITY_MAX_DEPTH) {
      rcu_read_unlock();
      return false;
    }
    spin_lock(&d->d_lock);
    parent = d->d_parent;
    /* The filesystem root's own name is not a path component. */
    if (parent != d)
      h = h * 0x9E3779B97F4A7C15ULL +
          full_name_hash(NULL, d->d_name.name, d->d_name.len);
    spin_unlock(&d->d_lock);
    if (parent == d)
      break;
    d = parent;
  }
  rcu_read_unlock();

  *out = h;
  return true;
}

/* Hash of the resolved directory entry: superblock plus every component
 * name from the dentry up to its filesystem root. RCU-safe (kprobe
 * context); `dentry` itself is pinned by the caller for the duration.
 * Returns 0 when no identity can be formed - 0 is the "unknown"
 * sentinel, so a real hash of 0 is remapped to 1.
 *
 * The ancestry is observed optimistically, so it is validated by taking
 * two full walks and accepting only when they agree: a rename of any
 * component between them changes a name or a parent, and a rename during
 * one of them makes that walk differ from the other. Retried a bounded
 * number of times; when no stable snapshot can be obtained the identity
 * is reported unknown rather than guessed. */
u64 av_behavior_dentry_identity(struct dentry *dentry) {
  unsigned int attempt;

  if (!dentry || !dentry->d_sb)
    return 0;

  for (attempt = 0; attempt < 3; attempt++) {
    u64 first, second;

    if (!dentry_identity_walk(dentry, &first) ||
        !dentry_identity_walk(dentry, &second))
      return 0;
    if (first == second)
      return first ? first : 1;
  }

  return 0;
}

void av_behavior_note_unlink_observed(pid_t pid, u64 process_cookie,
                                      u64 identity, u64 observed_ns) {
  unsigned long flags;
  unsigned int i;

  if (!identity)
    return;

  raw_spin_lock_irqsave(&unlink_observation_lock, flags);
  for (i = 0; i < unlink_observation_filled; i++) {
    struct av_unlink_observation *o = &unlink_observations[i];

    if (o->identity == identity && o->tgid == pid &&
        o->process_cookie == process_cookie) {
      /* Refresh, never move backwards (duplicate unlink of the same
       * entry is newer evidence for the same slot). */
      if (o->observed_ns <= observed_ns)
        o->observed_ns = observed_ns;
      goto out;
    }
  }

  i = unlink_observation_next;
  unlink_observation_next = (unlink_observation_next + 1) %
                            MAX_UNLINK_OBSERVATIONS;
  unlink_observations[i].identity = identity;
  unlink_observations[i].process_cookie = process_cookie;
  unlink_observations[i].observed_ns = observed_ns;
  unlink_observations[i].tgid = pid;
  if (unlink_observation_filled < MAX_UNLINK_OBSERVATIONS)
    unlink_observation_filled++;
out:
  raw_spin_unlock_irqrestore(&unlink_observation_lock, flags);
}

/* Latest unlink observation of `identity` by this process incarnation
 * that is not after `observed_ns` and still within the unlink window.
 * Returns 0 when there is none. Read-only: an open must never extend
 * unlink evidence.
 *
 * Called both when the open is observed (main.c freezes the answer into
 * the work item) and, as a fallback, from the worker. The entry-time
 * call is what keeps a later unlink from erasing the evidence a pending
 * open needs: the table refreshes one timestamp per entry, so by the
 * time a delayed worker runs, an unlink observed after its open can have
 * replaced the one it must match. Capturing at open time - before that
 * later unlink can exist - preserves it. */
u64 av_behavior_unlink_observation_lookup(pid_t pid, u64 process_cookie,
                                          u64 identity, u64 observed_ns) {
  unsigned long flags;
  u64 best = 0;
  unsigned int i;

  if (!identity)
    return 0;

  raw_spin_lock_irqsave(&unlink_observation_lock, flags);
  for (i = 0; i < unlink_observation_filled; i++) {
    const struct av_unlink_observation *o = &unlink_observations[i];

    if (o->identity != identity || o->tgid != pid ||
        o->process_cookie != process_cookie)
      continue;
    /* Require unlink observation <= open observation and a true
     * trailing window. A stale pair whose workers happened to drain
     * together is rejected here. */
    if (o->observed_ns > observed_ns)
      continue;
    if (observed_ns - o->observed_ns > UNLINK_WINDOW_NS)
      continue;
    if (o->observed_ns > best)
      best = o->observed_ns;
  }
  raw_spin_unlock_irqrestore(&unlink_observation_lock, flags);

  return best;
}

static DEFINE_HASHTABLE(behavior_table, BEHAVIOR_BITS);
static DEFINE_MUTEX(behavior_lock);
/* Live entry count, always read/written under behavior_lock - see
 * MAX_BEHAVIOR_ENTRIES and get_or_create_entry(). */
static unsigned int behavior_table_count;

static struct workqueue_struct *behavior_gc_wq;
static struct delayed_work behavior_gc_work;

/* ---- trusted-binary-hash table, mirroring sigtable.c's pattern ---- */

#define TRUST_BITS 8 /* 256 buckets - plenty for a trusted-app list */
#define SHA256_HEX_LEN 64
#define TRUST_NAME_LEN 64

struct av_trust_entry {
  struct hlist_node node;
  char sha256_hex[SHA256_HEX_LEN + 1];
  char name[TRUST_NAME_LEN];
};

static DEFINE_HASHTABLE(trust_table, TRUST_BITS);
static DEFINE_MUTEX(trust_lock);

static u32 hex_key(const char *hex) {
  return full_name_hash(NULL, hex, strlen(hex));
}

static bool hash_is_trusted(const char *sha256_hex, char *name_out,
                            size_t name_out_len) {
  /* e initialized to NULL only to satisfy static analyzers that
   * can't expand hash_for_each_possible() without full kernel
   * headers - see get_or_create_entry() above and av_sigtable_del()
   * in sigtable.c for the same workaround. */
  struct av_trust_entry *e = NULL;
  bool found = false;

  mutex_lock(&trust_lock);
  hash_for_each_possible(trust_table, e, node, hex_key(sha256_hex)) {
    if (!strncasecmp(e->sha256_hex, sha256_hex, SHA256_HEX_LEN)) {
      if (name_out)
        strscpy(name_out, e->name, name_out_len);
      found = true;
      break;
    }
  }
  mutex_unlock(&trust_lock);
  return found;
}
static void hex_tolower(char *hex) {
  for (; *hex; hex++)
    *hex = tolower(*hex);
}

int av_behavior_trust_add(const char *sha256_hex, const char *name) {
  /* Same NULL-initializer workaround as hash_is_trusted() above. */
  struct av_trust_entry *existing = NULL;
  struct av_trust_entry *e;
  char lower_hex[SHA256_HEX_LEN + 1];
  size_t i;

  if (strlen(sha256_hex) != SHA256_HEX_LEN)
    return -EINVAL;

  /* Length alone isn't enough: a non-hex 64-char string would be
   * canonicalized by hex_tolower() below and stored, but could never
   * match a real SHA-256 - same class #44/#54 closed for the
   * signature table (av_sigtable_add() validates [0-9a-f]+), mirrored
   * here for the trust table. */
  for (i = 0; i < SHA256_HEX_LEN; i++)
    if (!isxdigit(sha256_hex[i]))
      return -EINVAL;

  strscpy(lower_hex, sha256_hex, sizeof(lower_hex));
  hex_tolower(lower_hex); /* canonicalize before hashing - see hex_key() */

  e = kmalloc(sizeof(*e), GFP_KERNEL);
  if (!e)
    return -ENOMEM;

  strscpy(e->sha256_hex, lower_hex, sizeof(e->sha256_hex));
  strscpy(e->name, name, sizeof(e->name));

  mutex_lock(&trust_lock);
  /* Reject a duplicate instead of silently adding a second entry
   * alongside it - same reasoning as av_behavior_protect_add()'s
   * duplicate check above. Without this, av_behavior_trust_del()
   * would only ever remove ONE of the two entries, leaving the hash
   * still trusted after what looks like a successful `trust del`.
   * Checked under the same lock as the insert below - no separate
   * pre-check, so no TOCTOU window. */
  hash_for_each_possible(trust_table, existing, node, hex_key(lower_hex)) {
    if (!strncasecmp(existing->sha256_hex, lower_hex, SHA256_HEX_LEN)) {
      mutex_unlock(&trust_lock);
      kfree(e);
      return -EEXIST;
    }
  }
  hash_add(trust_table, &e->node, hex_key(lower_hex));
  mutex_unlock(&trust_lock);

  return 0;
}

int av_behavior_trust_del(const char *sha256_hex) {
  /* Same NULL-initializer workaround as hash_is_trusted() above. */
  struct av_trust_entry *e = NULL;
  struct hlist_node *tmp = NULL;
  int ret = -ENOENT;
  char lower_hex[SHA256_HEX_LEN + 1];

  if (strlen(sha256_hex) != SHA256_HEX_LEN)
    return -EINVAL;

  strscpy(lower_hex, sha256_hex, sizeof(lower_hex));
  hex_tolower(lower_hex);

  mutex_lock(&trust_lock);
  /* _safe iteration + no break: av_behavior_trust_add() now rejects
   * duplicates going forward, but any dupes already stored by an
   * older build should still all be cleared by a single del(). */
  hash_for_each_possible_safe(trust_table, e, tmp, node, hex_key(lower_hex)) {
    if (!strncasecmp(e->sha256_hex, lower_hex, SHA256_HEX_LEN)) {
      hash_del(&e->node);
      kfree(e);
      ret = 0;
    }
  }
  mutex_unlock(&trust_lock);
  return ret;
}

static int trust_proc_show(struct seq_file *m, void *v) {
  struct av_trust_entry *e;
  int bkt;

  mutex_lock(&trust_lock);
  hash_for_each(trust_table, bkt, e, node) {
    seq_printf(m, "%s %s\n", e->sha256_hex, e->name);
  }
  mutex_unlock(&trust_lock);
  return 0;
}

static int trust_proc_open(struct inode *inode, struct file *file) {
  return single_open(file, trust_proc_show, NULL);
}

/* ppos is only read here, but proc_write must match struct proc_ops's
 * fixed non-const loff_t * signature exactly - same class of false
 * positive as protected_proc_write()'s own identical suppression
 * below. */
/* cppcheck-suppress constParameterCallback */
static ssize_t trust_proc_write(struct file *file, const char __user *ubuf, size_t count, loff_t *ppos) {
  char kbuf[192];
  char cmd[8], hex[SHA256_HEX_LEN + 1], name[TRUST_NAME_LEN];
  int n;
  size_t len;

  /* DAC mode (0644) alone only checks UID 0, not the capability that
   * UID actually holds - any root process, even one that dropped
   * CAP_SYS_ADMIN, could otherwise mutate the trust list. The
   * netlink channel gates the equivalent operation behind
   * GENL_ADMIN_PERM; this proc handler needs the same bar.
   *
   * Checked against the OPENER's credentials (file->f_cred, captured
   * at open), not the writer's current ones: an fd opened by an
   * unprivileged process must stay unusable for privileged writes even
   * if the writer has since gained privilege (e.g. an open fd
   * inherited across a setuid exec), where a write-time capable()
   * would wrongly pass. */
  if (!file_ns_capable(file, &init_user_ns, CAP_SYS_ADMIN))
    return -EPERM;

  /* Reject anything but the first write to a freshly-opened fd - same
   * multi-chunk-truncation defense as protected_proc_write() below;
   * see its comment for why a size cap alone doesn't catch a large
   * write arriving as several separate, individually-small calls. */
  if (*ppos != 0)
    return -EINVAL;

  /* Reject oversized writes instead of silently truncating them -
   * same fix, same reasoning as sig_proc_write() in sigtable.c: the
   * old min(count, sizeof(kbuf) - 1) truncated the copied prefix
   * but still reported `count` bytes written, so a >191-byte write
   * got silently mangled yet looked like a full success to the
   * caller. */
  if (count >= sizeof(kbuf))
    return -EINVAL;

  if (copy_from_user(kbuf, ubuf, count))
    return -EFAULT;
  kbuf[count] = '\0';

  /* Require (and then strip) a trailing newline terminator - the other
   * half of the multi-chunk defense above: a write truncated mid-content
   * by chunked delivery ends mid-field, not on a newline, so this is
   * what actually rejects a truncated fragment instead of silently
   * parsing it as a short-but-valid hex hash. Same convention as
   * protected_proc_write()'s trailing-terminator requirement, optional
   * preceding \r included.
   *
   * Checked against `count` (what copy_from_user() actually copied),
   * not strlen(kbuf): copy_from_user() doesn't stop at an embedded
   * NUL, so a write containing one (e.g. "add <hex> name\n\0junk")
   * would have strlen() see only the truncated prefix - the trailing
   * '\n' check would pass against that prefix while `junk` after the
   * NUL was silently never validated, yet the handler still reports
   * the full `count` bytes as consumed below. Reject any embedded
   * NUL outright instead of just ignoring what follows it. */
  if (count == 0 || kbuf[count - 1] != '\n')
    return -EINVAL;
  if (memchr(kbuf, '\0', count - 1))
    return -EINVAL;
  len = count - 1;
  kbuf[len] = '\0';
  if (len > 0 && kbuf[len - 1] == '\r')
    kbuf[--len] = '\0';

  n = sscanf(kbuf, "%7s %64s %63[^\n]", cmd, hex, name);
  if (n < 2)
    return -EINVAL;

  if (!strcasecmp(cmd, "add")) {
    int ret;

    if (n < 3)
      return -EINVAL;
    /* Propagate the real error - specifically -EEXIST for a duplicate
     * add - rather than flattening every failure to -EINVAL, same
     * reasoning as sig_proc_write()'s identical fix in sigtable.c:
     * avctl's load path keys its "already present, skipping" branch on
     * -EEXIST, and genuine -ENOMEM should not look like malformed
     * input. */
    ret = av_behavior_trust_add(hex, name);
    if (ret)
      return ret;
  } else if (!strcasecmp(cmd, "del")) {
    /* cppcheck-suppress knownConditionTrueFalse
     * False positive: cppcheck can't expand hash_for_each_possible()
     * without full kernel headers, so its value-flow analysis
     * concludes av_behavior_trust_del() always returns -ENOENT.
     * At runtime the hashtable genuinely can contain a matching
     * entry - this is a real condition, not dead code. Same class
     * of false positive as av_sigtable_del() in sigtable.c;
     * version-dependent whether a NULL-initializer alone silences
     * it, hence the explicit suppression here instead. */
    if (av_behavior_trust_del(hex))
      return -ENOENT;
  } else {
    return -EINVAL;
  }

  return count;
}

static const struct proc_ops trust_proc_ops = {
    .proc_open = trust_proc_open,
    .proc_read = seq_read,
    .proc_write = trust_proc_write,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

static struct proc_dir_entry *trust_proc_entry;

int av_behavior_trust_proc_init(void) {
  /* 0640, not 0644 (#143): same reasoning as kernel_av_signatures in
   * sigtable.c - the trust list is fingerprintable IOC state, and
   * group ownership to hyprav is applied in userspace after load
   * (packaging/apply-ioc-group.sh). Writes were already root-only
   * (DAC plus the CAP_SYS_ADMIN check in trust_proc_write()). */
  trust_proc_entry =
      proc_create("kernel_av_trusted", 0640, NULL, &trust_proc_ops);
  if (!trust_proc_entry)
    return -ENOMEM;
  return 0;
}

void av_behavior_trust_proc_exit(void) { proc_remove(trust_proc_entry); }

static void trust_table_destroy(void) {
  struct av_trust_entry *e;
  struct hlist_node *tmp;
  int bkt;

  mutex_lock(&trust_lock);
  hash_for_each_safe(trust_table, bkt, tmp, e, node) {
    hash_del(&e->node);
    kfree(e);
  }
  mutex_unlock(&trust_lock);
}

/* ---- protected-path allow-list ----
 *
 * The only hard-coded kill guard anywhere in this module is "never
 * target PID 1" (see kill_with_reason() below and av_kill() in
 * main.c) - deliberately minimal, since a loadable module has no
 * portable, distro-independent way to know which OTHER binaries on a
 * given system are "critical" (systemd's own path varies by distro,
 * sshd might be OpenSSH or something else entirely, etc.). Baking in
 * a hardcoded binary-name list would be exactly the kind of fragile,
 * distro-specific guess this codebase avoids elsewhere.
 *
 * Instead: an operator-managed allow-list of exact absolute exe
 * paths, mirroring the trusted-hash-list pattern above almost
 * exactly. A match here suppresses the KILL action only (same
 * log-then-skip shape as the PID-1 guard) - detection itself, and the
 * log line explaining what would have happened, are unaffected.
 * Exact-path match rather than prefix: protecting "/usr/bin/ssh"
 * shouldn't silently also protect "/usr/bin/ssh-agent" or anything
 * else an operator didn't explicitly list. */

#define PROTECTED_PATH_LEN PATH_MAX

struct av_protected_entry {
  struct hlist_node node;
  char path[PROTECTED_PATH_LEN];
};

static DEFINE_HASHTABLE(protected_table, TRUST_BITS);
static DEFINE_MUTEX(protected_lock);

static u32 path_key(const char *path) {
  return full_name_hash(NULL, path, strlen(path));
}

static bool path_is_on_protected_list(const char *path) {
  /* Same NULL-initializer workaround as hash_is_trusted() above. */
  struct av_protected_entry *e = NULL;
  bool found = false;

  mutex_lock(&protected_lock);
  hash_for_each_possible(protected_table, e, node, path_key(path)) {
    if (!strcmp(e->path, path)) {
      found = true;
      break;
    }
  }
  mutex_unlock(&protected_lock);
  return found;
}

int av_behavior_protect_add(const char *path) {
  /* Same NULL-initializer workaround as hash_is_trusted() above. */
  struct av_protected_entry *existing = NULL;
  struct av_protected_entry *e;

  if (path[0] != '/' || strlen(path) >= PROTECTED_PATH_LEN)
    return -EINVAL;

  e = kmalloc(sizeof(*e), GFP_KERNEL);
  if (!e)
    return -ENOMEM;

  strscpy(e->path, path, sizeof(e->path));

  mutex_lock(&protected_lock);
  /* Reject a duplicate instead of silently adding a second entry
   * alongside it - same reasoning as av_sigtable_add()'s duplicate
   * check in sigtable.c. Without this, av_behavior_protect_del()
   * would only ever remove ONE of the two entries (it stops at the
   * first match), leaving the path still protected after what looks
   * like a successful `protect del`. Checked under the same lock as
   * the insert below - no separate pre-check, so no TOCTOU window. */
  hash_for_each_possible(protected_table, existing, node, path_key(e->path)) {
    if (!strcmp(existing->path, e->path)) {
      mutex_unlock(&protected_lock);
      kfree(e);
      return -EEXIST;
    }
  }
  hash_add(protected_table, &e->node, path_key(e->path));
  mutex_unlock(&protected_lock);

  return 0;
}

int av_behavior_protect_del(const char *path) {
  /* Same NULL-initializer workaround as hash_is_trusted() above. */
  struct av_protected_entry *e = NULL;
  int ret = -ENOENT;

  mutex_lock(&protected_lock);
  hash_for_each_possible(protected_table, e, node, path_key(path)) {
    if (!strcmp(e->path, path)) {
      hash_del(&e->node);
      kfree(e);
      ret = 0;
      break;
    }
  }
  mutex_unlock(&protected_lock);
  return ret;
}

/* The address space of the process `task` belongs to. A group leader
 * that has exited keeps its task_struct (and is what a tgid pid names)
 * while other threads run, but has no mm of its own any more; the mm is
 * shared, so any live thread's is the process's. Looking only at the
 * leader would read "no mm" as "not protected" and let the kill through
 * for a protected executable. Caller drops it with mmput(); NULL when
 * the whole group is past exit_mm(). */
static struct mm_struct *av_group_get_mm(struct task_struct *task) {
  struct mm_struct *mm = get_task_mm(task);
  struct task_struct *t;

  if (mm)
    return mm;
  rcu_read_lock();
  for_each_thread(task, t) {
    mm = get_task_mm(t);
    if (mm)
      break;
  }
  rcu_read_unlock();
  return mm;
}

/* Resolves target_pid's own exe path (task->mm->exe_file, i.e. what
 * ACTUALLY exec'd - not any path string a caller might be passing
 * around for logging) and checks it against the protected list.
 * get_task_mm() is the standard, safe kernel API for the mm; the exe
 * file itself is pulled via get_file_rcu(&mm->exe_file) rather than
 * the more convenient get_mm_exe_file() wrapper, which does exactly
 * the same rcu_read_lock()+get_file_rcu() internally but is NOT
 * EXPORT_SYMBOL'd - confirmed against this kernel's own Module.symvers
 * (absent entirely, unlike get_task_mm/mmput/fput/d_path, all
 * EXPORT_SYMBOL(_GPL)), so an out-of-tree module can't link against it
 * even though it's declared in the public mm.h header. Handle a task
 * with no mm (kernel thread, already past exit_mm() during exit) by
 * simply returning false, same fail-open-on-inconclusive-info stance
 * as the rest of this codebase. Sleepable (get_task_mm() itself does
 * not sleep, but this is only ever called from workqueue/process
 * context here, same as everything else that calls kill_with_reason()/
 * av_kill()). `path_out` (optional) is filled with the resolved path
 * on a match, for logging. */
/* `strip_deleted`: the caller is reporting that the target removed or
 * replaced its own image (self-delete / self-update rename). The unlink
 * has usually already happened by the time this runs, so d_path() renders
 * the exe as "/usr/sbin/sshd (deleted)", which no exact-path entry
 * matches, and the protected list would be bypassed exactly when a
 * protected service updates itself. With the flag set, a genuinely
 * unlinked exe has that suffix cut before the lookup.
 *
 * Whether the suffix is the kernel's is decided from d_unlinked(),
 * sampled on both sides of d_path(). d_path() adds the marker exactly
 * when the dentry is unlinked at the moment it looks, and an unlinked
 * dentry never becomes linked again, so:
 *  - unlinked before and after: the marker is there. Exactly one
 *    " (deleted)" is cut, and only that one, so a file whose real name
 *    ends in " (deleted)" and that has been unlinked is looked up under
 *    its real name, and still matches its allow-list entry.
 *  - linked before and after: there is no marker, nothing is cut, and a
 *    literal " (deleted)" in a still-linked file's name stays, so
 *    "/opt/x/updater (deleted)" cannot borrow the entry of
 *    "/opt/x/updater".
 *  - linked before, unlinked after: the unlink (or the rename of a
 *    self-update, which the probe reports before it completes) landed
 *    inside the call, so whether d_path() saw it is unknown. Render again;
 *    the dentry is unlinked now, so the second pass is the first case.
 * An internal mount's "pseudo" names are left alone. Only paths that
 * start with '/' are looked up: the fallback renderings for names with
 * no mount path are never allow-list keys. */
static bool target_is_protected(struct pid *target_pid, char *path_out,
                                size_t path_out_len, bool strip_deleted) {
  struct task_struct *task;
  struct mm_struct *mm;
  struct file *exe_file;
  char *buf;
  bool protected = false;

  rcu_read_lock();
  task = pid_task(target_pid, PIDTYPE_PID);
  if (task)
    get_task_struct(task);
  rcu_read_unlock();

  if (!task)
    return false;

  mm = av_group_get_mm(task);
  put_task_struct(task);
  if (!mm)
    return false;

  rcu_read_lock();
  exe_file = get_file_rcu(&mm->exe_file);
  rcu_read_unlock();
  mmput(mm);
  if (!exe_file)
    return false;

  buf = kmalloc(PATH_MAX, GFP_KERNEL);
  if (buf) {
    struct dentry *exe_dentry = exe_file->f_path.dentry;
    bool before, after;
    char *resolved;

    /* Linked before and unlinked after means the unlink landed inside
     * d_path(), so repeat: the dentry is unlinked now, the second pass
     * has before == after, and the loop cannot run a third time. */
    do {
      before = d_unlinked(exe_dentry);
      resolved = d_path(&exe_file->f_path, buf, PATH_MAX);
      after = d_unlinked(exe_dentry);
    } while (!before && after);

    if (strip_deleted && before && after && !IS_ERR(resolved) &&
        resolved[0] == '/' &&
        !(exe_file->f_path.mnt->mnt_flags & MNT_INTERNAL)) {
      static const char suffix[] = " (deleted)";
      size_t len = strlen(resolved);

      if (len > sizeof(suffix) - 1 &&
          !strcmp(resolved + len - (sizeof(suffix) - 1), suffix))
        resolved[len - (sizeof(suffix) - 1)] = '\0';
    }

    /* cppcheck-suppress knownConditionTrueFalse
     * Same false positive as hash_is_trusted()'s call site above -
     * path_is_on_protected_list() genuinely returns true at runtime
     * for a path added via av_behavior_protect_add(); cppcheck just
     * cannot trace hash_for_each_possible() without full kernel
     * headers. */
    if (!IS_ERR(resolved) && path_is_on_protected_list(resolved)) {
      protected = true;
      if (path_out)
        strscpy(path_out, resolved, path_out_len);
    }
    kfree(buf);
  }
  fput(exe_file);

  return protected;
}

bool av_behavior_target_is_protected(struct pid *target_pid, char *path_out,
                                     size_t path_out_len) {
  return target_is_protected(target_pid, path_out, path_out_len, false);
}

static int protected_proc_show(struct seq_file *m, void *v) {
  struct av_protected_entry *e;
  int bkt;

  mutex_lock(&protected_lock);
  hash_for_each(protected_table, bkt, e, node) {
    seq_printf(m, "%s\n", e->path);
  }
  mutex_unlock(&protected_lock);
  return 0;
}

static int protected_proc_open(struct inode *inode, struct file *file) {
  return single_open(file, protected_proc_show, NULL);
}

/* Content this write handler will accept in a single call: the "add "/
 * "del " prefix, a full PATH_MAX-1 path, a mandatory trailing
 * terminator (see the *ppos/terminator comments below), and slack for
 * the NUL. Sized to the full path range avctl itself already accepts
 * (userspace/avctl/avctl.c rejects a path at or above PATH_MAX before
 * ever sending it) - a shorter cap here would silently reject
 * otherwise-valid CLI input with no way for the caller to tell why. */
#define PROTECTED_WRITE_MAXLEN (PATH_MAX + 16)

/* ppos is only read here, but proc_write must match struct proc_ops's
 * fixed non-const loff_t * signature exactly - same class of false
 * positive as av_netlink_notify()'s data parameter in netlink_chan.c. */
/* cppcheck-suppress constParameterCallback */
static ssize_t protected_proc_write(struct file *file, const char __user *ubuf, size_t count, loff_t *ppos) {
  /* kbuf/path are PATH_MAX-scale buffers (unlike sig_proc_write()/
   * trust_proc_write(), which only ever handle a 64-hex-char digest) -
   * heap-allocate both rather than declare them on the kernel stack;
   * this write handler runs in ordinary process context (a user's
   * write() syscall), so GFP_KERNEL is fine. */
  char *kbuf;
  char cmd[8];
  char *path;
  int n;
  ssize_t ret;

  /* Same DAC-vs-capability gap as trust_proc_write() above - see its
   * comment. Checked against the opener's credentials (file->f_cred)
   * for the same inherited-fd reason. */
  if (!file_ns_capable(file, &init_user_ns, CAP_SYS_ADMIN))
    return -EPERM;

  /* Reject anything but the first write to a freshly-opened fd - a
   * genuine continuation of an earlier call (its *ppos already
   * advanced past 0) is never a complete, standalone command on its
   * own and must not be parsed as one. This alone is not enough,
   * though: verified empirically that a single userspace write() near
   * PAGE_SIZE does NOT reliably arrive here as one call in the first
   * place - common libc/shell stdio buffering (bash's own `>`/
   * `printf` redirection included) flushes in ~4096-byte chunks, so a
   * large enough write shows up as SEVERAL separate calls, each
   * individually small enough to slip under a size check that doesn't
   * also know whether the content it received is actually complete.
   * The mandatory trailing terminator required below is what actually
   * closes that gap (a truncated first chunk from mid-content
   * splitting won't end in one), not the size cap alone. */
  if (*ppos != 0)
    return -EINVAL;

  /* Reject oversized writes instead of silently truncating them - same
   * reasoning as sig_proc_write()/trust_proc_write(). */
  if (count >= PROTECTED_WRITE_MAXLEN)
    return -EINVAL;

  kbuf = kmalloc(PROTECTED_WRITE_MAXLEN, GFP_KERNEL);
  path = kmalloc(PATH_MAX, GFP_KERNEL);
  if (!kbuf || !path) {
    ret = -ENOMEM;
    goto out;
  }

  if (copy_from_user(kbuf, ubuf, count)) {
    ret = -EFAULT;
    goto out;
  }
  kbuf[count] = '\0';

  /* Not sscanf("%7s %4095[^\n]", ...) for the path half: a FIXED-width
   * field silently truncates an oversized path to 4095 bytes rather
   * than rejecting it, and the truncated result can still be short
   * enough to pass av_behavior_protect_add()'s own length check -
   * i.e. a >PATH_MAX write here would silently protect/unprotect a
   * DIFFERENT (truncated) path than the one the caller actually sent,
   * without any error. Parse cmd the same way, but take the path as
   * "everything after cmd and its following whitespace" directly, so
   * an oversized path is detected and rejected instead of quietly
   * mutated. */
  n = sscanf(kbuf, "%7s", cmd);
  if (n < 1) {
    ret = -EINVAL;
    goto out;
  }

  {
    char *rest = kbuf + strcspn(kbuf, " \t");
    size_t rest_len;

    rest += strspn(rest, " \t");
    rest_len = strlen(rest);

    /* Require (and then strip) a trailing terminator rather than
     * just taking whatever's left as the path:
     *
     * 1. It's the real fix for the multi-chunk truncation risk the
     *    *ppos check above only partially covers - a write that got
     *    cut mid-content by chunked delivery ends mid-path, not on a
     *    newline, so requiring one here is what actually rejects a
     *    truncated fragment instead of silently accepting it as a
     *    complete path.
     * 2. Without stripping it, a completely ordinary `echo "add
     *    /path" > .../kernel_av_protected` (this proc file's own
     *    documented usage pattern, same as sigtable.c's) would store
     *    "/path\n" - trailing newline included - which then never
     *    matches any real resolved executable path (d_path() output
     *    never ends in a newline), silently making every entry added
     *    this way permanently ineffective. avctl's own writes get the
     *    same terminator via write_command_to() so this applies
     *    uniformly regardless of caller.
     *
     * An optional preceding \r is stripped too, for a caller on the
     * other side of a CRLF-translating pipe. */
    if (rest_len == 0 || rest[rest_len - 1] != '\n') {
      ret = -EINVAL;
      goto out;
    }
    rest[--rest_len] = '\0';
    if (rest_len > 0 && rest[rest_len - 1] == '\r')
      rest[--rest_len] = '\0';

    if (rest_len == 0 || rest_len >= PATH_MAX) {
      ret = -EINVAL;
      goto out;
    }
    strscpy(path, rest, PATH_MAX);
  }

  if (!strcasecmp(cmd, "add")) {
    /* Propagate the real error - specifically -EEXIST for a
     * duplicate add - rather than flattening every failure to
     * -EINVAL, same reasoning as sig_proc_write()'s identical fix
     * in sigtable.c. */
    ret = av_behavior_protect_add(path);
    if (ret)
      goto out;
  } else if (!strcasecmp(cmd, "del")) {
    /* cppcheck-suppress knownConditionTrueFalse
     * Same false positive as av_behavior_trust_del()'s call site
     * above - cppcheck cannot expand hash_for_each_possible() without
     * full kernel headers. */
    if (av_behavior_protect_del(path)) {
      ret = -ENOENT;
      goto out;
    }
  } else {
    ret = -EINVAL;
    goto out;
  }

  ret = count;
out:
  kfree(path);
  kfree(kbuf);
  return ret;
}

static const struct proc_ops protected_proc_ops = {
    .proc_open = protected_proc_open,
    .proc_read = seq_read,
    .proc_write = protected_proc_write,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

static struct proc_dir_entry *protected_proc_entry;

int av_behavior_protect_proc_init(void) {
  /* 0640, not 0644 (#143): same reasoning as kernel_av_signatures in
   * sigtable.c - the protected-path list reveals which paths the
   * operator considers critical, and group ownership to hyprav is
   * applied in userspace after load
   * (packaging/apply-ioc-group.sh). Writes were already root-only
   * (DAC plus the CAP_SYS_ADMIN check in protected_proc_write()). */
  protected_proc_entry =
      proc_create("kernel_av_protected", 0640, NULL, &protected_proc_ops);
  if (!protected_proc_entry)
    return -ENOMEM;
  return 0;
}

void av_behavior_protect_proc_exit(void) { proc_remove(protected_proc_entry); }

static void protected_table_destroy(void) {
  struct av_protected_entry *e;
  struct hlist_node *tmp;
  int bkt;

  mutex_lock(&protected_lock);
  hash_for_each_safe(protected_table, bkt, tmp, e, node) {
    hash_del(&e->node);
    kfree(e);
  }
  mutex_unlock(&protected_lock);
}

/* Returns the raw key for hash_add()/hash_for_each_possible() to hash
 * themselves via hash_min() - same convention as hex_key() above.
 * Previously pre-hashed with hash_32(pid, BEHAVIOR_BITS), which already
 * folds down to a BEHAVIOR_BITS-wide value; hash_min() then hashed that
 * *again* down to the same width. Harmless (insert and lookup used the
 * same function, so entries were always found), just redundant work
 * repeated on every insert and lookup - hash_min() already does the one
 * reduction that is needed. */
static u32 pid_key(pid_t pid) { return (u32)pid; }

/* Evicts the single least-recently-touched entry in behavior_table
 * (smallest last_touched, updated by every get_or_create_entry()
 * lookup below - see that field's comment) to make room for a new
 * one when the table is already at MAX_BEHAVIOR_ENTRIES. O(n) full
 * scan, same cost class as behavior_gc_fn()'s existing sweep at the
 * same scale, called only on the create-while-full path (not every
 * lookup). Returns false if the table was empty (can't happen in
 * practice - this is only ever called once behavior_table_count has
 * already reached a nonzero MAX_BEHAVIOR_ENTRIES - but checked rather
 * than assumed).
 *
 * Why eviction instead of an outright refusal (this cap's original
 * shape): a hard "refuse once full" cap has no reclaim path for
 * entries whose *process is still alive* - behavior_gc_fn() only
 * reclaims dead pids. An unprivileged user well within a typical
 * RLIMIT_NPROC can start MAX_BEHAVIOR_ENTRIES live processes (no
 * malicious activity needed, just staying alive) and permanently fill
 * the table with entries GC will never touch. Every subsequent
 * process then gets e == NULL from get_or_create_entry() forever -
 * and the self-delete kill used to depend entirely on exec_path
 * having been recorded, which never happens for an untracked pid (it
 * now matches on exec_ident_table instead, which has its own cap -
 * see exec_ident_stage()). That's not "only degrading the volume-based
 * heuristics" (this function's stance before this comment) - it's a
 * cheap, durable bypass of a real kill path. LRU eviction closes that:
 * the table can never stay permanently full of untouchable entries,
 * because SOME entry is always the least-recently-touched one and
 * becomes evictable. A process actively triggering the checks that
 * record activity for it (openat/rename/exec/unlink)
 * keeps refreshing its own last_touched and is never the eviction
 * target; only idle entries - the ones least likely to be mid-attack
 * right now - get reclaimed under pressure. */
static bool evict_lru_entry(void) {
  /* e deliberately left uninitialized (unlike get_or_create_entry()'s
   * NULL-initialized e above) - hash_for_each() always assigns it via
   * hlist_entry_safe() before the loop body runs, same as
   * hash_for_each_possible() elsewhere in this file, but cppcheck's
   * inability to expand this macro without full kernel headers
   * manifests differently here: instead of a knownConditionTrueFalse
   * false positive on `e` itself, it misreads the whole `oldest = e`
   * assignment below as copying from an uninitialized struct. Explicit
   * suppression, same false-positive class as every other
   * hash_for_each*() call site in this file. */
  struct av_behavior_entry *e, *oldest = NULL;
  int bkt;

  hash_for_each(behavior_table, bkt, e, node) {
    /* cppcheck-suppress knownConditionTrueFalse
     * False positive: cppcheck can't see that hash_for_each() may run
     * its body zero or more times, so it doesn't track `oldest`
     * possibly still being NULL here across iterations - at runtime
     * this genuinely can be true on the first matching iteration. */
    if (!oldest || time_before(e->last_touched, oldest->last_touched))
      /* cppcheck-suppress uninitvar
       * See the comment on `e`'s declaration above - hash_for_each()
       * always assigns e to a real table entry before this runs. */
      oldest = e;
  }

  if (!oldest)
    return false;

  hash_del(&oldest->node);
  kfree(oldest);
  behavior_table_count--;
  return true;
}

/* Read-only lookup for `pid`: returns the existing entry or NULL,
 * never allocating, evicting, or writing to the entry it finds - not
 * even last_touched, so a caller that only consults the table (see
 * av_behavior_report_self_delete()) leaves LRU order exactly as it was.
 * Refreshing last_touched is get_or_create_entry()'s job, on its hit
 * path. Always called under behavior_lock. */
static struct av_behavior_entry *find_entry(pid_t pid) {
  /* Initialized to NULL only to satisfy static analyzers that can't
   * expand hash_for_each_possible() (a nested kernel macro requiring
   * full kernel headers to resolve) - the macro itself always
   * assigns e via hlist_entry_safe() before the loop body runs, so
   * this has no effect on actual behavior, just quiets a known false
   * positive category for Linux kernel list-iteration macros. */
  struct av_behavior_entry *e = NULL;

  hash_for_each_possible(behavior_table, e, node, pid_key(pid)) {
    if (e->pid == pid)
      return e;
  }
  return NULL;
}

/* Finds or creates the entry for `pid`. Always called under
 * behavior_lock. Returns NULL only on allocation failure (kzalloc, or
 * the table was somehow at capacity with nothing evictable - see
 * evict_lru_entry()'s "can't happen in practice" note). */
static struct av_behavior_entry *get_or_create_entry(pid_t pid) {
  struct av_behavior_entry *e = find_entry(pid);

  if (e) {
    /* Hit: refresh LRU position here rather than inside find_entry(),
     * which stays free of writes - only the hooks that actually
     * register activity for a pid (openat/rename/exec) should keep it
     * off the eviction block. */
    e->last_touched = jiffies;
    return e;
  }

  if (behavior_table_count >= MAX_BEHAVIOR_ENTRIES) {
    /* At capacity - kick GC to run as soon as possible (instead of
     * waiting up to GC_INTERVAL_MS) so a burst of short-lived,
     * already-exited processes recovers headroom quickly, then evict
     * whichever live entry has gone longest untouched to make room
     * regardless - see evict_lru_entry()'s comment for why a live
     * table can't be allowed to just stay full. */
    mod_delayed_work(behavior_gc_wq, &behavior_gc_work, 0);
    if (!evict_lru_entry())
      return NULL;
  }

  e = kzalloc(sizeof(*e), GFP_KERNEL);
  if (!e)
    return NULL;

  e->pid = pid;
  e->last_touched = jiffies;
  hash_add(behavior_table, &e->node, pid_key(pid));
  behavior_table_count++;
  return e;
}

/* strstr() alone treats "/etc/passwd" as a substring match against
 * "/etc/passwd.bak", "/etc/passwd.new", or any other .../etc/passwd*
 * path - not just the real file. Since this feeds a heuristic that
 * can get a process killed (av_behavior_classify_path() below, via
 * av_behavior_check_openat_preclassified()/_unlink()/_rename()), a
 * backup/staging file with the real name as a prefix shouldn't count as touching
 * the sensitive path itself. Requires a '/' or end-of-string right
 * after the match - i.e. the matched segment has to be a complete
 * path component, not merely a prefix of one. Needles that already
 * end in '/' (like "/.ssh/") are self-anchored on that side by
 * construction - a false positive on this side of a
 * "/.ssh/id_rsa"-style match structurally can't happen. */
static bool path_has_bounded_substring(const char *path, const char *needle) {
  size_t needle_len = strlen(needle);
  bool self_anchored = needle_len > 0 && needle[needle_len - 1] == '/';
  const char *p = path;

  while ((p = strstr(p, needle)) != NULL) {
    if (self_anchored || p[needle_len] == '\0' || p[needle_len] == '/')
      return true;
    p++;
  }
  return false;
}

static bool path_has_prefix_in(const char *path, const char *const *list,
                               size_t n) {
  size_t i;

  for (i = 0; i < n; i++) {
    if (!strncmp(path, list[i], strlen(list[i])))
      return true;
  }
  return false;
}

bool av_behavior_path_is_credential(const char *path) {
  size_t i;

  for (i = 0; i < ARRAY_SIZE(sensitive_path_substrings); i++) {
    if (path_has_bounded_substring(path, sensitive_path_substrings[i]))
      return true;
  }
  return false;
}

enum av_path_class av_behavior_classify_path(const char *path) {
  enum av_path_class cls = AV_PATH_NORMAL;
  size_t i;

  /* Every AV_PATH_KILL rule is tried before settling for AV_PATH_LOG, so a
   * path matching both (/boot/x/.ssh/id) is still a kill. */
  if (av_behavior_path_is_credential(path))
    return AV_PATH_KILL;

  if (path_has_prefix_in(path, sensitive_path_prefixes,
                         ARRAY_SIZE(sensitive_path_prefixes)))
    return AV_PATH_KILL;

  for (i = 0; i < ARRAY_SIZE(sensitive_etc_files); i++) {
    size_t len = strlen(sensitive_etc_files[i]);

    if (!strncmp(path, sensitive_etc_files[i], len) &&
        (path[len] == '\0' || path[len] == '/'))
      return AV_PATH_KILL;
    if (path_has_bounded_substring(path, sensitive_etc_files[i]))
      cls = AV_PATH_LOG;
  }

  if (path_has_prefix_in(path, log_only_path_prefixes,
                         ARRAY_SIZE(log_only_path_prefixes)))
    cls = AV_PATH_LOG;
  return cls;
}

enum av_path_class av_behavior_classify_unrooted_path(const char *path) {
  size_t i;

  for (i = 0; i < ARRAY_SIZE(sensitive_etc_files); i++) {
    if (path_has_bounded_substring(path, sensitive_etc_files[i]))
      return AV_PATH_KILL;
  }
  return av_behavior_classify_path(path);
}

static const char *path_basename(const char *path) {
  const char *slash = strrchr(path, '/');

  return slash ? slash + 1 : path;
}

/* One of the account databases or its backup, here or in a chroot: every
 * sensitive_etc_files entry but the sudo policy, which no account tool
 * writes. */
static bool path_is_account_file(const char *path) {
  size_t i;

  for (i = 0; i < ARRAY_SIZE(sensitive_etc_files); i++) {
    if (strcmp(sensitive_etc_files[i], "/etc/sudoers") &&
        path_has_bounded_substring(path, sensitive_etc_files[i]))
      return true;
  }
  return false;
}

/* True if account files are the only reason to kill for these names: one of
 * them is an account file, and none is anything else that is AV_PATH_KILL. */
static bool only_account_files(const char *const *names, size_t n) {
  bool found = false;
  size_t i;

  for (i = 0; i < n; i++) {
    if (!names[i])
      continue;
    if (path_is_account_file(names[i]) &&
        !av_behavior_path_is_credential(names[i]) &&
        !path_has_prefix_in(names[i], sensitive_path_prefixes,
                            ARRAY_SIZE(sensitive_path_prefixes)))
      found = true;
    else if (av_behavior_classify_path(names[i]) == AV_PATH_KILL)
      return false;
  }
  return found;
}

static bool name_is_account_tool(const char *name) {
  size_t i;

  for (i = 0; i < ARRAY_SIZE(account_tools); i++) {
    if (!strcmp(name, account_tools[i]))
      return true;
  }
  return false;
}

static bool path_is_account_tool(const char *path) {
  const char *base = path_basename(path);
  size_t i;

  for (i = 0; i < ARRAY_SIZE(account_tool_dirs); i++) {
    if (strlen(account_tool_dirs[i]) == (size_t)(base - path) &&
        !strncmp(path, account_tool_dirs[i], base - path))
      break;
  }
  return i < ARRAY_SIZE(account_tool_dirs) && name_is_account_tool(base);
}

/* The program `current` is running, if its file has the name of an account
 * tool, else NULL. Called in the hook, so that the check below looks at the
 * program that did it: these tools often exit before the worker runs, and any
 * other program could exec one after its own write. Atomic context. The
 * caller drops it with fput(). */
struct file *av_behavior_hold_account_tool(void) {
  struct mm_struct *mm = current->mm;
  struct file *exe_file;

  if (!mm)
    return NULL;
  rcu_read_lock();
  exe_file = get_file_rcu(&mm->exe_file);
  if (exe_file && !name_is_account_tool((const char *)READ_ONCE(
                      exe_file->f_path.dentry->d_name.name))) {
    fput(exe_file);
    exe_file = NULL;
  }
  rcu_read_unlock();
  return exe_file;
}

/* Look `name` up from the system's own root, i.e. that of its init process,
 * and return it as an O_PATH file, or an ERR_PTR. This worker's own root will
 * not do: newer kernels give kernel threads an empty one. */
static struct file *open_from_system_root(const char *name) {
  struct task_struct *init;
  struct path root = {};
  struct file *file;

  rcu_read_lock();
  init = pid_task(find_pid_ns(1, &init_pid_ns), PIDTYPE_PID);
  if (init)
    get_task_struct(init);
  rcu_read_unlock();
  if (!init)
    return ERR_PTR(-ESRCH);
  task_lock(init);
  if (init->fs)
    get_fs_root(init->fs, &root);
  task_unlock(init);
  put_task_struct(init);
  if (!root.mnt)
    return ERR_PTR(-ESRCH);

  file = file_open_root(&root, name, O_PATH, 0);
  path_put(&root);
  return file;
}

/* True if `exe_file`, from av_behavior_hold_account_tool() or NULL, is one of
 * account_tools[] as installed on this system. The name alone is not enough: a
 * container or a private mount namespace can have any file at
 * /usr/sbin/useradd. So the path is looked up again from the system's own
 * root, and must lead to the very file being
 * executed, which only root may be able to change.
 *
 * This does not stop someone who is already root: they can make one of these
 * programs do the change for them, or run one right after making it
 * themselves. The access is still logged. Everyone else cannot write the
 * account files in the first place.
 *
 * Worker context only: this sleeps. */
static bool is_account_tool(const struct file *exe_file) {
  const struct inode *inode;
  bool match = false;
  char *buf, *name;

  if (!exe_file)
    return false;
  inode = file_inode(exe_file);
  buf = kmalloc(PATH_MAX, GFP_KERNEL);
  if (buf && S_ISREG(inode->i_mode) && uid_eq(inode->i_uid, GLOBAL_ROOT_UID) &&
      !(inode->i_mode & 0022)) {
    name = d_path(&exe_file->f_path, buf, PATH_MAX);
    if (!IS_ERR(name) && path_is_account_tool(name)) {
      struct file *installed = open_from_system_root(name);

      if (!IS_ERR(installed)) {
        match = file_inode(installed) == inode;
        fput(installed);
      }
    }
  }
  kfree(buf);
  return match;
}

/* The class to act on: AV_PATH_KILL becomes AV_PATH_LOG when the only reason
 * for it is an account file and `tool` is one of the system's own account
 * tools. `names` may hold NULLs. */
static enum av_path_class allow_account_tool(enum av_path_class cls,
                                             const struct file *tool,
                                             const char *const *names,
                                             size_t n) {
  if (cls == AV_PATH_KILL && only_account_files(names, n) &&
      is_account_tool(tool))
    return AV_PATH_LOG;
  return cls;
}

/* True if new_path's basename is old_path's basename with a non-empty
 * ".something" suffix appended - the observable shape of ransomware's
 * encryption pass (document.docx -> document.docx.crypt), independent
 * of which specific extension string a given family happens to use.
 *
 * Deliberately does NOT match:
 *   - moves that preserve the basename (mv file.txt newdir/file.txt -
 *     same length, not "extended")
 *   - ordinary renames to an unrelated name (draft.txt -> final.txt -
 *     not a prefix relationship at all)
 *   - atomic write-then-rename / temp-file finalization
 *     (file.txt.tmp -> file.txt - shorter, not an addition)
 * all of which are extremely common legitimate patterns that a bare
 * "did the extension change" check would also have caught. */
static bool is_extension_append_rename(const char *old_path,
                                       const char *new_path) {
  const char *old_base = path_basename(old_path);
  const char *new_base = path_basename(new_path);
  size_t old_len = strlen(old_base);
  size_t new_len = strlen(new_base);

  if (new_len <= old_len)
    return false;
  if (strncmp(old_base, new_base, old_len))
    return false;
  return new_base[old_len] == '.';
}

/* Shared kill-and-log helper - same pid_task/rcu_read_lock pattern as
 * main.c's execve path (av_kill()), duplicated here rather than shared
 * across modules to keep behavior.c self-contained. Like av_kill() it
 * kills through kill_pid(), i.e. the whole thread group, so a tgid
 * target works even when its leader has exited.
 *
 * SAFETY NET: never target PID 1, full stop, regardless of what
 * triggered detection. Killing init can panic the kernel outright.
 * This was NOT a hypothetical risk - an earlier version of this
 * heuristic actually tried to kill PID 1 on real hardware/VM testing
 * (systemd's routine cgroup writes tripped the rapid-write threshold).
 * The real fix is not over-triggering in the first place (see the
 * path exclusions below), but this guard stays regardless - defense
 * in depth for a security tool that can SIGKILL things is worth the
 * one branch.
 *
 * v1.0.0-merge: structured key=value log format, matching main.c's
 * av_kill - see its comment for why. */
/* Always writes one record: killed, suppressed by the PID-1 guard or the
 * protected list, or already gone. `image_may_be_gone` is for the
 * self-delete reports: the protected-list lookup then looks through the
 * " (deleted)" suffix, see target_is_protected(). */
static void kill_target(struct pid *target_pid, const char *path,
                        const char *reason, bool image_may_be_gone) {
  char *protected_path;
  /* av_log_escape() for path/protected_exe, not %s or %*pE (#166) -
   * same log-injection reasoning as av_kill() in main.c, see its
   * comment and logfmt.c. */
  char *esc_path = av_log_escape(path, GFP_KERNEL);
  /* PID-1 guard before the PATH_MAX allocation: never spend it on a
   * target that is unconditionally suppressed. */
  if (pid_nr(target_pid) == 1) {
    pr_alert("kernel-av: event=suppressed action=none type=behavioral "
             "path=\"%s\" reason=\"%s\" pid=1\n",
             av_log_str(esc_path), reason);
    kfree(esc_path);
    return;
  }
  /* PATH_MAX (4096) is far too large for the kernel stack (typically
   * 8-16KB total, shared with everything else on this call path) -
   * heap-allocate rather than declare a PATH_MAX array here. Sleepable
   * context (workqueue), so GFP_KERNEL is fine. A kmalloc failure just
   * means the protected-exe path is missing from the log line below,
   * not that the protection check is skipped - av_behavior_target_
   * is_protected() tolerates a NULL path_out for exactly this case. */
  protected_path = kmalloc(PATH_MAX, GFP_KERNEL);

  if (target_is_protected(target_pid, protected_path, PATH_MAX,
                          image_may_be_gone)) {
    char *esc_exe =
        protected_path ? av_log_escape(protected_path, GFP_KERNEL) : NULL;

    pr_alert("kernel-av: event=suppressed action=none type=behavioral "
             "path=\"%s\" reason=\"%s\" pid=%d protected_exe=\"%s\"\n",
             av_log_str(esc_path), reason, pid_nr(target_pid),
             av_log_str(esc_exe));
    kfree(esc_exe);
    kfree(protected_path);
    kfree(esc_path);
    return;
  }
  kfree(protected_path);

  /* kill_pid(), not send_sig(): send_sig() is thread-scoped, and to a
   * thread-group leader that has already exited (a zombie, still the
   * task a tgid pid names while other threads run) it does not start a
   * group exit at all, so the rest of the process would carry on.
   * kill_pid() delivers to the group, picking a live thread. priv=1:
   * this is the module acting, not a signal from user space, so no
   * kill() permission check.
   *
   * -ESRCH: this runs in a worker, and by now the process exited by
   * itself or another worker killed it. What it did still happened, so
   * record it, but without claiming a kill. */
  if (kill_pid(target_pid, SIGKILL, 1) != -ESRCH)
    pr_alert("kernel-av: event=detected action=kill type=behavioral "
             "path=\"%s\" reason=\"%s\" pid=%d\n",
             av_log_str(esc_path), reason, pid_nr(target_pid));
  else
    pr_alert("kernel-av: event=detected action=none target=exited "
             "type=behavioral path=\"%s\" reason=\"%s\" pid=%d\n",
             av_log_str(esc_path), reason, pid_nr(target_pid));
  kfree(esc_path);
}

static void kill_with_reason(struct pid *target_pid, const char *path,
                             const char *reason) {
  kill_target(target_pid, path, reason, false);
}

/* AV_PATH_LOG: record the access and let the process go on. Rate limited,
 * since nothing stops the process from repeating it. `oldpath` is the source
 * of a rename (either end can be the sensitive one), NULL otherwise. */
static void log_sensitive(struct pid *target_pid, const char *oldpath,
                          const char *path, const char *reason) {
  char *esc_path = av_log_escape(path, GFP_KERNEL);
  char *esc_old = oldpath ? av_log_escape(oldpath, GFP_KERNEL) : NULL;

  if (oldpath)
    pr_warn_ratelimited("kernel-av: event=detected action=log type=behavioral "
                        "path=\"%s\" oldpath=\"%s\" reason=\"%s\" pid=%d\n",
                        av_log_str(esc_path), av_log_str(esc_old), reason,
                        pid_nr(target_pid));
  else
    pr_warn_ratelimited("kernel-av: event=detected action=log type=behavioral "
                        "path=\"%s\" reason=\"%s\" pid=%d\n",
                        av_log_str(esc_path), reason, pid_nr(target_pid));
  kfree(esc_old);
  kfree(esc_path);
}

/* Periodic sweep: reclaims behavior_table entries for processes that
 * have since exited. Runs from process context (workqueue), so it's
 * fine to hold behavior_lock across the whole scan - this never runs
 * on the atomic kprobe path.
 *
 * Liveness check: find_vpid(pid) resolves the tgid number back to a
 * struct pid in this namespace (NULL if no such pid exists at all -
 * fully exited and reaped); pid_task(..., PIDTYPE_TGID) then confirms
 * a task in that thread group is still attached (NULL for a pid that
 * exists only as, e.g., a distinct PID-namespace artifact). Either
 * NULL means "gone" - safe to reclaim.
 *
 * PID reuse: if the pid number gets recycled by an unrelated new process
 * before this sweep runs, the stale entry still looks "alive" by the
 * pid-exists check alone. Compare the live task's start_time against the
 * entry's recorded start_time (same discriminator av_behavior_record_exec()
 * uses): a mismatch with a non-zero recorded start_time means this pid was
 * recycled since the entry's last exec, so reset the sliding-window state
 * and drop the stale exec_path/trust rather than letting the new occupant
 * inherit the previous process's counters before its own first execve
 * overwrites them. Entries that never recorded an exec (start_time == 0)
 * are left alone - they may still belong to the same pre-exec process,
 * and record_exec() will initialise them on its first exec. */
static unsigned int exec_ident_sweep_dead(void);

static void behavior_gc_fn(struct work_struct *w) {
  /* Initialized to NULL only to satisfy static analyzers that can't
   * expand hash_for_each_safe() (same false-positive category as
   * get_or_create_entry()'s hash_for_each_possible() NULL init below) -
   * the macro always assigns e before the loop body runs. */
  struct av_behavior_entry *e = NULL;
  struct hlist_node *tmp;
  int bkt;
  unsigned int removed = 0;

  mutex_lock(&behavior_lock);
  hash_for_each_safe(behavior_table, bkt, tmp, e, node) {
    struct pid *p;
    struct task_struct *task;
    bool alive;
    u64 cur_start = 0;

    rcu_read_lock();
    p = find_vpid(e->pid);
    task = p ? pid_task(p, PIDTYPE_TGID) : NULL;
    if (task)
      cur_start = READ_ONCE(task->start_time);
    alive = (task != NULL);
    rcu_read_unlock();

    if (!alive) {
      hash_del(&e->node);
      kfree(e);
      removed++;
    } else if (e->start_time != 0 && e->start_time != cur_start) {
      /* PID recycled since this entry's last exec - start clean so the
       * new occupant is never judged on the previous process's activity.
       * Reset every incarnation-owned ring, not just path/rename: the
       * created, recreate and replace rings (and their log flags) belong
       * to the previous incarnation too, as in av_behavior_record_exec(). */
      e->start_time = cur_start;
      e->exec_path[0] = '\0';
      e->exec_dentry = NULL;
      e->trusted = false;
      e->recent_path_next = 0;
      e->recent_path_filled = 0;
      e->recent_created_next = 0;
      e->recent_created_filled = 0;
      e->bulk_create_logged = false;
      e->recent_recreate_next = 0;
      e->recent_recreate_filled = 0;
      e->recent_replace_next = 0;
      e->recent_replace_filled = 0;
      e->bulk_replace_logged = false;
      e->recent_rename_next = 0;
      e->recent_rename_filled = 0;
    }
  }
  behavior_table_count -= removed;
  mutex_unlock(&behavior_lock);

  removed += exec_ident_sweep_dead();

  if (removed)
    pr_debug("kernel-av: event=gc type=behavioral reclaimed=%u\n", removed);

  queue_delayed_work(behavior_gc_wq, &behavior_gc_work,
                     msecs_to_jiffies(GC_INTERVAL_MS));
}

void av_behavior_record_exec(pid_t pid, const char *path,
                             const struct dentry *dentry,
                             const char *sha256_hex, u64 start_time) {
  struct av_behavior_entry *e;
  /* cppcheck-suppress knownConditionTrueFalse
   * Same false positive as av_behavior_trust_del() above -
   * hash_is_trusted() genuinely returns true at runtime for a hash
   * that was added via av_behavior_trust_add(); cppcheck just can't
   * trace hash_for_each_possible() without full kernel headers. */
  bool trusted = hash_is_trusted(sha256_hex, NULL, 0);

  mutex_lock(&behavior_lock);
  e = get_or_create_entry(pid);
  if (e) {
    strscpy(e->exec_path, path, sizeof(e->exec_path));
    e->exec_dentry = dentry;
    e->trusted = trusted;
    /* A reused pid can land on a stale entry left behind by a
     * previous, unrelated process (get_or_create_entry() matches on
     * pid alone), but av_behavior_record_exec() also fires on every
     * OTHER execve of a process that's still running (e.g. a shell
     * `exec`, or a process re-executing itself) - NOT just on actual
     * pid reuse. Resetting the window unconditionally on every exec
     * would let any process wipe its own write/rename counters on
     * demand simply by exec'ing something, turning this into an
     * attacker-controlled evasion primitive instead of a PID-reuse
     * fix. task_struct->start_time is set at fork and untouched by
     * that same task's own later execve() calls, so a differing
     * start_time (including the zeroed value on a freshly-kzalloc'd
     * entry) reliably means this pid was actually recycled by a
     * different task - only then is it safe to clear the sliding-
     * window state rather than letting it age out on its own over up
     * to WRITE_OPEN_WINDOW_MS. */
    if (e->start_time != start_time) {
      e->start_time = start_time;
      e->recent_path_next = 0;
      e->recent_path_filled = 0;
      e->recent_rename_next = 0;
      e->recent_rename_filled = 0;
      /* #256: the creation-only window and its one-shot log flag belong
       * to this task incarnation too. Without the reset, a recycled pid
       * inherits a full creation ring and an already-set flag, so its
       * first burst is neither counted nor logged. */
      e->recent_created_next = 0;
      e->recent_created_filled = 0;
      e->bulk_create_logged = false;
      /* #266: the unlink-then-recreate ring is per-task incarnation as
       * well - a recycled pid must not inherit it. The global unlink
       * observation table is keyed by process_cookie, so it needs no
       * per-entry reset. */
      e->recent_recreate_next = 0;
      e->recent_recreate_filled = 0;
      /* #263: the replacement ring and its log flag belong to this task
       * incarnation too, for the same reason as the creation ring. */
      e->recent_replace_next = 0;
      e->recent_replace_filled = 0;
      e->bulk_replace_logged = false;
    }
  }
  mutex_unlock(&behavior_lock);
}

bool av_behavior_path_is_pseudo_fs(const char *path) {
  return path_is_pseudo_fs(path);
}

bool av_behavior_path_is_rapid_write_noise(const char *path) {
  return path_is_rapid_write_noise(path);
}

u32 av_behavior_path_hash(const char *path) {
  return full_name_hash(NULL, path, strlen(path));
}

/* A deferred worker's captured cookie is only still valid while the
 * TGID it was captured from is alive with that same start_time. If the
 * process exited and its pid was reused before the worker ran, applying
 * the saved event would modify the new occupant's entry (and, via the
 * incarnation reset below, clear its rings/trust). A current event for
 * the new occupant carries the new cookie and passes. No cookie (0)
 * means the caller captured no identity - nothing to validate. */
static bool process_cookie_current(pid_t pid, u64 cookie) {
  struct pid *p;
  struct task_struct *task;
  u64 cur_start = 0;
  bool alive;

  if (!cookie)
    return true;

  rcu_read_lock();
  p = find_vpid(pid);
  task = p ? pid_task(p, PIDTYPE_TGID) : NULL;
  if (task)
    cur_start = READ_ONCE(task->start_time);
  alive = (task != NULL);
  rcu_read_unlock();
  return alive && cur_start == cookie;
}

/* Bring `e` (under behavior_lock) under `cookie`'s incarnation. A zero
 * recorded cookie means no exec/open/rename/replace path has claimed
 * this entry yet: initialize it WITHOUT clearing, preserving activity
 * recorded before the first cookie-bearing event - there is no trust or
 * exec identity to inherit in that state, because only
 * av_behavior_record_exec() sets those, and it sets start_time too. A
 * differing nonzero cookie is a verified incarnation change (callers
 * validate it against the live task first): reset the same state
 * av_behavior_record_exec() resets - exec identity and trust (a recycled
 * pid must not inherit a trusted binary's exemption) plus every
 * sliding-window ring and its one-shot log flag. */
static void entry_begin_incarnation(struct av_behavior_entry *e, u64 cookie) {
  if (!e || !cookie || e->start_time == cookie)
    return;
  if (e->start_time == 0) {
    e->start_time = cookie;
    return;
  }
  e->start_time = cookie;
  e->exec_path[0] = '\0';
  e->exec_dentry = NULL;
  e->trusted = false;
  e->recent_path_next = 0;
  e->recent_path_filled = 0;
  e->recent_created_next = 0;
  e->recent_created_filled = 0;
  e->bulk_create_logged = false;
  e->recent_recreate_next = 0;
  e->recent_recreate_filled = 0;
  e->recent_replace_next = 0;
  e->recent_replace_filled = 0;
  e->bulk_replace_logged = false;
  e->recent_rename_next = 0;
  e->recent_rename_filled = 0;
}

static void av_behavior_check_openat_common(
    pid_t pid, const char *path, int flags, struct pid *target_pid,
    const struct file *tool,
    enum av_path_class cls, bool pseudo, bool noise, u32 path_hash,
    bool created, u64 unlink_identity, u64 unlink_observed_ns,
    u64 process_cookie,
    u64 observed_ns, unsigned long observed) {
  struct av_behavior_entry *e;
  bool rapid = false;
  bool recreate = false;

  /* Read-only opens aren't interesting for either heuristic here. */
  if (!(flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)))
    return;

  /* Pseudo-filesystem/device paths never count toward either
   * heuristic - see the comment on excluded_path_prefixes for why.
   * The caller supplies the verdict from the observed pathname: the
   * worker's d_path() uses the workqueue thread's root, which can turn
   * a chrooted /etc/passwd into /dev/shm/rootfs/etc/passwd and wrongly
   * match this exclusion. */
  if (pseudo)
    return;

  /* Reject a deferred open from a previous incarnation of this pid: the
   * saved event must not modify the current occupant's entry. A current
   * open carries the live cookie and passes; entry_begin_incarnation()
   * then resets state only on a verified incarnation change. */
  if (!process_cookie_current(pid, process_cookie))
    return;

  mutex_lock(&behavior_lock);
  e = get_or_create_entry(pid);
  entry_begin_incarnation(e, process_cookie);
  if (e && !e->trusted && !noise) {
    /* Rapid-write counting is skipped ENTIRELY for a trusted
     * process (see behavior.h) or a cache/journal-shaped path -
     * not just given a higher threshold. The sensitive-path check
     * above still applies regardless; only the volume-based signal
     * is exempted. */
    if (created) {
      /* #266: a created open whose resolved directory entry was
       * unlinked by this same process incarnation within the window is
       * not a fresh extraction file - it is an unlink-then-recreate,
       * the shape #263's creation split left uncounted. The evidence
       * was recorded synchronously at the unlink probe with its
       * observation timestamp, so worker scheduling cannot hide it and
       * a stale unlink/open pair is rejected. `unlink_observed_ns` is
       * the match frozen when the open was observed; the lookup is only
       * a fallback for opens whose creation was learned at return time.
       *
       * O_EXCL is excluded from the kill ring: git's checkout unlinks a
       * tracked file and recreates it with O_CREAT|O_EXCL (write_entry),
       * one process changing hundreds of files; a legitimate checkout
       * is exactly the shape this ring would otherwise kill. Ransomware
       * replacing files in place does not need exclusivity, so it keeps
       * feeding the ring - and an attacker who deliberately adds
       * O_EXCL trades a loud, kill-worthy pattern for the log-only
       * creation ring. O_EXCL recreates are still counted there, so the
       * bulk-create line still reports them. */
      u64 matched_ns = unlink_observed_ns;

      if (!matched_ns)
        matched_ns = av_behavior_unlink_observation_lookup(
            pid, process_cookie, unlink_identity, observed_ns);

      if (matched_ns && !(flags & O_EXCL)) {
        unsigned int recreate_n = sliding_window_note(
            unlink_identity, observed, RECREATE_WINDOW_MS,
            e->recent_recreate_hashes, e->recent_recreate_jiffies,
            MAX_TRACKED_RECREATES, &e->recent_recreate_next,
            &e->recent_recreate_filled, true);

        if (recreate_n >= RECREATE_THRESHOLD)
          recreate = true;
      } else {
        /* No recent unlink of this entry (or an exclusive recreate, the
         * checkout/replace shape above): tar/unzip/rpm/git extraction
         * creates hundreds of distinct files and is not ransomware.
         * Count these in their own ring and only log a burst, preserving
         * the standalone kill for writes to existing files. */
        unsigned int created_n = sliding_window_note(
            path_hash, observed, WRITE_OPEN_WINDOW_MS,
            e->recent_created_hashes, e->recent_created_jiffies,
            MAX_TRACKED_PATHS, &e->recent_created_next,
            &e->recent_created_filled, false);
        if (created_n > WRITE_OPEN_THRESHOLD && !e->bulk_create_logged) {
          char *esc = av_log_escape(path, GFP_KERNEL);

          /* One line per process incarnation. Do not reset this on the
           * count falling back below the threshold: unlink-and-recreate
           * of a recently counted path makes sliding_window_note()
           * return zero, which would otherwise let one burst log
           * twice. */
          e->bulk_create_logged = true;
          pr_info(
              "kernel-av: event=bulk-create type=behavioral path=\"%s\" "
              "count=%u (new files; not killed)\n",
              av_log_str(esc), created_n);
          kfree(esc);
        }
      }
    } else {
      unsigned int in_window = sliding_window_note(
          path_hash, jiffies, WRITE_OPEN_WINDOW_MS, e->recent_path_hashes,
          e->recent_path_jiffies, MAX_TRACKED_PATHS, &e->recent_path_next,
          &e->recent_path_filled, false);

      if (in_window > WRITE_OPEN_THRESHOLD)
        rapid = true;
    }
  }
  mutex_unlock(&behavior_lock);

  cls = allow_account_tool(cls, tool, &path, 1);

  /* A log-only path still counts toward the volume heuristics below. */
  if (cls == AV_PATH_LOG)
    log_sensitive(target_pid, NULL, path,
                  "write-intent open of sensitive path");

  if (cls == AV_PATH_KILL)
    kill_with_reason(target_pid, path, "write-intent open of sensitive path");
  else if (recreate)
    kill_with_reason(
        target_pid, path,
        "rapid unlink-and-recreate (possible ransomware pattern)");
  else if (rapid)
    kill_with_reason(target_pid, path,
                     "rapid file modification (possible ransomware pattern)");
}

void av_behavior_check_openat_preclassified(
    pid_t pid, const char *path, int flags, struct pid *target_pid,
    const struct file *tool,
    enum av_path_class cls, bool pseudo, bool noise, u32 path_hash,
    bool created, u64 unlink_identity, u64 unlink_observed_ns,
    u64 process_cookie,
    u64 observed_ns, unsigned long observed) {
  av_behavior_check_openat_common(pid, path, flags, target_pid, tool, cls,
                                  pseudo, noise, path_hash, created,
                                  unlink_identity, unlink_observed_ns,
                                  process_cookie, observed_ns, observed);
}

void av_behavior_check_unlink(const char *path, struct pid *target_pid,
                              const struct file *tool) {
  enum av_path_class cls;

  if (path_is_pseudo_fs(path))
    return;
  cls = allow_account_tool(av_behavior_classify_path(path), tool, &path, 1);
  if (cls == AV_PATH_KILL)
    kill_with_reason(target_pid, path, "deletion of sensitive path");
  else if (cls == AV_PATH_LOG)
    log_sensitive(target_pid, NULL, path, "deletion of sensitive path");
}

/* ---- exec identity: the self-delete heuristic (#230) ----
 *
 * "Did this process just delete its own executable?" used to be a
 * string comparison: the unlink target, made absolute and normalized
 * in a worker, against the d_path() of the executed file plus a second,
 * second, unresolved spelling of the exec'd name. Every alias the kernel resolves
 * differently from a string - a directory symlink retargeted between
 * exec and unlink, a ".." after a symlink, a bind mount, another mount
 * namespace's view, /proc/self/cwd/... - was a way either to escape the
 * kill or to be killed for deleting something else.
 *
 * Now the decision is made where the kernel has already resolved the
 * name: the security_inode_unlink() and security_inode_rename() kprobes
 * in main.c see the dentry being removed and compare it with the dentry
 * this process was exec'd from. However the unlink was spelled, it is a
 * self-delete exactly when it removes that directory entry. Paths are
 * only rendered for the log line.
 *
 * Dentry, not inode, identity: unlinking another hard link to the same
 * inode (busybox-style `rm` of a sibling name, a package manager
 * replacing a linked copy) leaves the executed name in place and is not
 * a self-delete; hard-linking the image elsewhere and then unlinking the
 * exec'd name is. A rename of the executed file moves its dentry, so a
 * later unlink of the new name still matches. The inode, superblock and
 * inode number are compared too, so a dentry freed and reallocated at
 * the same address for a different file cannot match.
 *
 * Kprobe handlers run in atomic context and behavior_lock is a mutex, so
 * the identities live in their own RCU hashtable: writers take
 * exec_ident_lock, the unlink-side reader only rcu_read_lock(). Keyed by
 * the thread group's struct pid (a counted reference), so pid number
 * reuse can never alias two processes. The cookies are never
 * dereferenced and hold no references: a dentry or vfsmount reference
 * held for the life of the process would keep the filesystem busy
 * (umount -EBUSY, or "busy inodes" at shutdown).
 *
 * Two stages, so a failing exec cannot replace the identity of the image
 * that is still running: security_bprm_check() (first binfmt level -
 * the script, not its interpreter) stages the file, and
 * security_bprm_committing_creds(), past exec's point of no return,
 * makes the staged identity the active one. Without that, a dropper
 * could execve() a non-executable file (ENOEXEC) and then delete itself
 * unnoticed.
 *
 * The dentry pointer alone is not enough to recognise the entry, because
 * a live process can lose its dentry without losing its image. For an
 * interpreted image (a "#!" script, binfmt_misc) nothing pins the
 * script's dentry after exec - the process holds the interpreter, not
 * the script - so under memory pressure it is reclaimed. And even a
 * native image's dentry, pinned by mm->exe_file, can be invalidated
 * (unhashed while still referenced) by a filesystem that revalidates,
 * FUSE and the network filesystems among them. Either way the next
 * lookup of the name allocates a new dentry that the pointer comparison
 * no longer recognises. Every identity therefore also records the
 * directory entry by value, which neither can change: the filesystem,
 * the file's inode number and generation, the parent directory's inode
 * number and generation, and a hash of the entry's name. An unlink that
 * misses the dentry comparison is still a self-delete if all of that
 * matches. That keeps the dentry policy: another hard link has the same
 * file but a different name (or directory); a file put in the exec'd
 * name's place has a different inode, whose number and generation differ
 * (a freed inode number can be handed out again, its generation is what
 * tells the two files apart); neither matches. The name is compared by
 * hash, which can only add a match between two names of the same file in
 * the same directory, never lose one. The mount is deliberately not part
 * of the tuple: a bind mount of the same entry is the same entry.
 *
 * The tuple names one entry only where a filesystem has one inode number
 * space. btrfs (and bcachefs) number inodes per subvolume, so a snapshot
 * holds a copy at the same inode number and generation, under the same
 * parent number and basename, on the same superblock: an unlink of the
 * copy would be taken for a self-delete. Those filesystems keep the
 * exact dentry comparison alone (exec_ident_tuple_is_unique()); so does
 * FUSE, whose reported inode numbers need not tell nodes apart.
 *
 * Known gaps: a forked child (no exec) deleting its parent's image is a
 * different thread group with no identity; an image renamed after exec
 * whose dentry is then reclaimed or invalidated is looked up under its
 * new name, which the recorded one no longer describes; and on btrfs or
 * bcachefs an image whose dentry is reclaimed or invalidated is not
 * recognised. All fail open.
 *
 * The opposite error - a kill for an unlink that does not remove the
 * image - is possible where hard links to the image exist, and only when
 * the process shuffles them itself:
 *  - exec /tmp/app, which has another link /tmp/app.other; move /tmp/app
 *    to /tmp/app.saved and /tmp/app.other to /tmp/app; unlink /tmp/app.
 *    The dentries moved with their names, so the exact comparison
 *    rejects the entry at /tmp/app, but the by-value comparison takes it
 *    for the entry recorded at exec (same inode, parent and name).
 *  - the image's dentry is reclaimed and the dentry allocated for a
 *    lookup of another link of the same inode lands at the same address,
 *    so the exact comparison matches it.
 * Telling these apart needs a fresh lookup of the image's current entry,
 * which an atomic-context probe cannot do. The kill lands on the process
 * that is rearranging its own image's links, so it is left as is. */

struct av_exec_file_id {
  const struct dentry *dentry;
  const struct inode *inode;
  const struct super_block *sb;
  unsigned long ino;
  /* The entry by value, which reclamation and invalidation of the dentry
   * cannot change (see above). Valid only when `stable`; not recorded on
   * filesystems whose inode numbers are not unique per superblock. */
  bool stable;
  u32 gen;               /* the file's i_generation */
  unsigned long dir_ino; /* the parent directory's inode number... */
  u32 dir_gen;           /* ...and generation */
  u32 name_hash;         /* full_name_hash() of the entry's name */
};

struct av_exec_ident {
  struct hlist_node node;
  struct rcu_head rcu;
  struct pid *tgid;              /* counted; put in exec_ident_free_rcu() */
  struct av_exec_file_id active; /* the image the process is running.
                                  * Immutable once published - a commit
                                  * publishes a new node instead. */
  struct av_exec_file_id staged; /* the exec in flight, written and read
                                  * only under exec_ident_lock */
  bool has_active;
  bool has_staged;
};

#define EXEC_IDENT_BITS 12
/* One ~100-byte node per live process that has exec'd since load. A
 * full table is first swept for dead thread groups inline, at most once
 * per EXEC_IDENT_SWEEP_MIN_INTERVAL; if it is still full, a new
 * process's exec is not recorded (its self-delete is then missed) and a
 * warning says so. 65536 live processes is above any realistic system
 * and costs ~6.5 MiB at most. */
#define MAX_EXEC_IDENTS 65536
/* The inline sweep walks every node and pid_task()s each, under
 * exec_ident_lock with IRQs off, inside the exec kprobe. With a table
 * full of live processes it frees nothing, so repeating it for every new
 * process's first exec would stall each one for nothing. The periodic GC
 * sweeps as well; a full table that has just been swept (by either) is
 * left alone until this has passed. The cost: a new process can go
 * unrecorded for up to this long after the table fills, even if a thread
 * group has exited since. */
#define EXEC_IDENT_SWEEP_MIN_INTERVAL HZ
static DEFINE_HASHTABLE(exec_ident_table, EXEC_IDENT_BITS);
static DEFINE_SPINLOCK(exec_ident_lock);
static unsigned int exec_ident_count;       /* under exec_ident_lock */
static unsigned long exec_ident_last_sweep; /* under exec_ident_lock */
/* Separate from the timestamp: jiffies starts about five minutes before
 * wraparound (INITIAL_JIFFIES), so a zero timestamp would make
 * time_after() false for the first ~300 s of uptime and the inline sweep
 * would never run in that window. */
static bool exec_ident_swept; /* under exec_ident_lock */

static void exec_ident_free_rcu(struct rcu_head *rcu) {
  struct av_exec_ident *n = container_of(rcu, struct av_exec_ident, rcu);

  /* RCU callback context: put_pid() is fine here, the kernel's own
   * delayed_put_pid() does the same. Dropping the reference only after
   * the grace period means a reader still walking this node can never
   * see its tgid pointer freed and reused for the reader's own pid. */
  put_pid(n->tgid);
  kfree(n);
}

#ifndef BTRFS_SUPER_MAGIC
#define BTRFS_SUPER_MAGIC 0x9123683EUL
#endif
/* Spelled here: bcachefs has come and gone from <linux/magic.h> across
 * the kernels this module builds against. */
#define AV_BCACHEFS_SUPER_MAGIC 0xca451a4eUL
#ifndef FUSE_SUPER_MAGIC
#define FUSE_SUPER_MAGIC 0x65735546UL
#endif

/* True when (superblock, inode number, generation) plus the parent and
 * name identify one directory entry on `sb`, i.e. its inode numbers are
 * unique per superblock. btrfs and bcachefs number them per subvolume,
 * and a snapshot keeps a copy of a file at the same tuple; the subvolume
 * is not available to a module (and the mount is no substitute: a bind
 * mount of the same entry must still match), so those two are left out
 * rather than risk taking the copy for the image. FUSE is left out too:
 * the kernel tells its inodes apart by the server's node ID, but i_ino
 * and i_generation are whatever the server reports, and distinct nodes
 * can report the same pair. Unknown filesystems are included: the
 * by-value match is what a reclaimed or invalidated dentry needs, and the
 * ones known to break the assumption are few. */
static bool exec_ident_tuple_is_unique(const struct super_block *sb) {
  return sb->s_magic != BTRFS_SUPER_MAGIC &&
         sb->s_magic != AV_BCACHEFS_SUPER_MAGIC &&
         sb->s_magic != FUSE_SUPER_MAGIC;
}

/* Atomic context. Fills in both the dentry cookies and the
 * reclamation-stable name (where the filesystem allows one, see
 * exec_ident_tuple_is_unique()). The parent is read under the dentry's
 * d_lock, which holds d_parent and d_name still, and a dentry keeps a
 * reference on its parent, so the parent (and its inode) cannot go away
 * while `file` pins the child. */
static void exec_ident_file_id(const struct file *file,
                               struct av_exec_file_id *id) {
  struct dentry *dentry = file->f_path.dentry;
  const struct inode *inode = d_inode(dentry);
  const struct inode *dir;

  /* Everything, so a node never carries stack leftovers in the stable
   * fields it does not use. */
  memset(id, 0, sizeof(*id));
  id->dentry = dentry;
  id->inode = inode;
  id->sb = dentry->d_sb;
  id->ino = inode ? inode->i_ino : 0;
  if (!inode || !exec_ident_tuple_is_unique(dentry->d_sb))
    return;

  spin_lock(&dentry->d_lock);
  dir = d_inode(dentry->d_parent);
  if (dir) {
    id->gen = inode->i_generation;
    id->dir_ino = dir->i_ino;
    id->dir_gen = dir->i_generation;
    id->name_hash =
        full_name_hash(NULL, dentry->d_name.name, dentry->d_name.len);
    id->stable = true;
  }
  spin_unlock(&dentry->d_lock);
}

/* TEST ONLY: when nonzero, av_behavior_exec_ident_match() skips the
 * dentry-pointer comparison, as if the exec'd image's dentry had been
 * reclaimed or invalidated and the name looked up afresh. tmpfs pins
 * every dentry, so the QEMU boot test cannot make the kernel do either;
 * this puts the matcher in the state they leave it in, so the by-value
 * comparison is the only thing that can match.
 *
 * Compiled only when built with -DAV_TEST_KNOBS, which the QEMU boot
 * test's build passes and no shipped module does. It is a 0644 module
 * parameter, and the standard setter does not carry the capability
 * checks the trust and protected-exe controls enforce: on a writable
 * sysfs a root service without CAP_SYS_ADMIN could change it live, and
 * the dentry comparison is what native self-delete detection leans on
 * first. */
#ifdef AV_TEST_KNOBS
static int av_exec_ident_test_no_dentry; /* = 0: disabled unless a test sets it */
module_param(av_exec_ident_test_no_dentry, int, 0644);
MODULE_PARM_DESC(av_exec_ident_test_no_dentry,
                 "TEST ONLY: skip the exec identity's dentry-pointer comparison, simulating a reclaimed or invalidated dentry (default 0 = disabled); never set in production");
#define AV_EXEC_IDENT_NO_DENTRY() READ_ONCE(av_exec_ident_test_no_dentry)
#else
#define AV_EXEC_IDENT_NO_DENTRY() 0
#endif

/* exec_ident_lock held. */
static struct av_exec_ident *exec_ident_find_locked(struct pid *tgid) {
  struct av_exec_ident *n;

  hash_for_each_possible(exec_ident_table, n, node, (unsigned long)tgid)
    if (n->tgid == tgid)
      return n;
  return NULL;
}

/* exec_ident_lock held. Unpublishes `n` and frees it after a grace
 * period. */
static void exec_ident_drop_locked(struct av_exec_ident *n) {
  hash_del_rcu(&n->node);
  exec_ident_count--;
  call_rcu(&n->rcu, exec_ident_free_rcu);
}

/* exec_ident_lock and rcu_read_lock() held (pid_task() needs the
 * latter). */
static unsigned int exec_ident_sweep_dead_locked(void) {
  struct av_exec_ident *n;
  struct hlist_node *tmp;
  unsigned int removed = 0;
  int bkt;

  exec_ident_last_sweep = jiffies;
  exec_ident_swept = true;
  hash_for_each_safe(exec_ident_table, bkt, tmp, n, node) {
    if (!pid_task(n->tgid, PIDTYPE_TGID)) {
      /* cppcheck-suppress uninitvar
       * False positive: cppcheck can't expand hash_for_each_safe(),
       * which always points n at a real table entry before this runs. */
      exec_ident_drop_locked(n);
      removed++;
    }
  }
  return removed;
}

/* GC: drop identities of thread groups that have exited. */
static unsigned int exec_ident_sweep_dead(void) {
  unsigned long flags;
  unsigned int removed;

  rcu_read_lock();
  spin_lock_irqsave(&exec_ident_lock, flags);
  removed = exec_ident_sweep_dead_locked();
  spin_unlock_irqrestore(&exec_ident_lock, flags);
  rcu_read_unlock();
  return removed;
}

void av_behavior_exec_ident_stage(const struct file *file) {
  struct pid *tgid = task_tgid(current);
  struct av_exec_ident *n, *fresh;
  struct av_exec_file_id id;
  unsigned long flags;
  bool full = false;

  if (!file)
    return;
  exec_ident_file_id(file, &id);
  /* Allocated before the lock, used only when this thread group has no
   * node yet (its first exec since load). */
  fresh = kzalloc(sizeof(*fresh), GFP_ATOMIC);

  rcu_read_lock();
  spin_lock_irqsave(&exec_ident_lock, flags);
  n = exec_ident_find_locked(tgid);
  if (n) {
    /* Not visible to readers - see the struct. */
    n->staged = id;
    n->has_staged = true;
  } else if (fresh) {
    if (exec_ident_count >= MAX_EXEC_IDENTS &&
        (!exec_ident_swept ||
         time_after(jiffies, exec_ident_last_sweep +
                                 EXEC_IDENT_SWEEP_MIN_INTERVAL)))
      exec_ident_sweep_dead_locked();
    if (exec_ident_count >= MAX_EXEC_IDENTS) {
      full = true;
    } else {
      fresh->tgid = get_pid(tgid);
      fresh->staged = id;
      fresh->has_staged = true;
      hash_add_rcu(exec_ident_table, &fresh->node, (unsigned long)tgid);
      exec_ident_count++;
      fresh = NULL;
    }
  }
  spin_unlock_irqrestore(&exec_ident_lock, flags);
  rcu_read_unlock();

  kfree(fresh);
  /* cppcheck cannot prove that exec_ident_sweep_dead_locked() can drop
   * exec_ident_count below the cap, so it reports this reachable guard
   * as always false. Keep the guard: load-bearing under table churn. */
  // cppcheck-suppress knownConditionTrueFalse
  if (full)
    pr_warn_ratelimited("kernel-av: event=skip reason=exec-ident-table-full "
                        "pid=%d\n",
                        pid_nr(tgid));
}

void av_behavior_exec_ident_commit(void) {
  struct pid *tgid = task_tgid(current);
  struct av_exec_ident *n, *next;
  unsigned long flags;

  /* The replacement is allocated before the lock; it is only needed
   * when something is staged, which is nearly always true here. */
  next = kzalloc(sizeof(*next), GFP_ATOMIC);

  spin_lock_irqsave(&exec_ident_lock, flags);
  n = exec_ident_find_locked(tgid);
  if (n && n->has_staged) {
    if (next) {
      next->tgid = get_pid(tgid);
      next->active = n->staged;
      next->has_active = true;
      hlist_replace_rcu(&n->node, &next->node);
      call_rcu(&n->rcu, exec_ident_free_rcu);
      next = NULL;
    } else {
      /* Cannot publish the new image's identity, and the old one no
       * longer describes what this process runs: forget both. */
      exec_ident_drop_locked(n);
    }
  }
  spin_unlock_irqrestore(&exec_ident_lock, flags);

  kfree(next);
}

/* The by-value comparison for an interpreted image whose dentry the
 * pointer comparison missed: true when `dentry`, in `dir`, is the
 * directory entry `a` recorded, whatever dentry now represents it. The
 * cheap fields are compared first - this runs for every unlink and
 * rename of a process that has an identity, nearly all of which are
 * unrelated files - and only a file that already agrees on filesystem,
 * inode number and generation, and parent directory has its name read.
 * Atomic context: the unlink and rename paths hold the directory's
 * i_rwsem, so the name is stable, and d_lock is taken anyway to read it
 * the way every other reader does. */
static bool exec_ident_stable_match(const struct av_exec_file_id *a,
                                    const struct inode *dir,
                                    struct dentry *dentry,
                                    const struct inode *inode) {
  bool same;

  if (!a->stable || !dir)
    return false;
  if (a->sb != dentry->d_sb || a->ino != inode->i_ino ||
      a->gen != inode->i_generation || a->dir_ino != dir->i_ino ||
      a->dir_gen != dir->i_generation)
    return false;
  spin_lock(&dentry->d_lock);
  same = a->name_hash ==
         full_name_hash(NULL, dentry->d_name.name, dentry->d_name.len);
  spin_unlock(&dentry->d_lock);
  return same;
}

/* Whether `dentry` (an entry of `dir`, with inode `inode`) is the
 * directory entry the image recorded in `n` was exec'd from: the exact
 * dentry first, then, for an interpreted image, the entry by value.
 * Split out of av_behavior_exec_ident_match() so that function's
 * table-walk loop variable is touched on one line only. */
static bool exec_ident_node_match(const struct av_exec_ident *n,
                                  const struct inode *dir,
                                  struct dentry *dentry,
                                  const struct inode *inode) {
  const struct av_exec_file_id *a = &n->active;

  if (!n->has_active)
    return false;
  if (!AV_EXEC_IDENT_NO_DENTRY() && a->dentry == dentry && a->inode == inode &&
      a->sb == dentry->d_sb && a->ino == inode->i_ino)
    return true;
  return exec_ident_stable_match(a, dir, dentry, inode);
}

bool av_behavior_exec_ident_match(const struct inode *dir,
                                  struct dentry *dentry) {
  const struct pid *tgid = task_tgid(current);
  const struct inode *inode = d_inode(dentry);
  const struct av_exec_ident *n;
  bool match = false;

  if (!inode)
    return false;
  rcu_read_lock();
  hash_for_each_possible_rcu(exec_ident_table, n, node, (unsigned long)tgid) {
    /* cppcheck-suppress uninitvar
     * False positive: cppcheck can't expand hash_for_each_possible_rcu(),
     * which assigns n before running the body. */
    if (n->tgid != tgid)
      continue;
    /* cppcheck-suppress uninitvar
     * Same false positive: n is the loop variable assigned above. */
    match = exec_ident_node_match(n, dir, dentry, inode);
    break;
  }
  rcu_read_unlock();
  return match;
}

void av_behavior_report_self_delete(pid_t pid, const struct dentry *cookie,
                                    char *path, size_t path_len,
                                    bool overwrite, struct pid *target_pid) {
  const struct av_behavior_entry *e;
  const char *reason;

  /* The exec worker's d_path() is the better name to log (absolute,
   * through this process's own mounts) when it has been recorded for
   * this same file; otherwise keep main.c's filesystem-relative
   * dentry_path_raw() rendering. The exec worker runs asynchronously,
   * so an image deleted right after exec may not be recorded yet. */
  mutex_lock(&behavior_lock);
  e = find_entry(pid);
  if (e && e->exec_dentry == cookie && e->exec_path[0] == '/')
    strscpy(path, e->exec_path, path_len);
  mutex_unlock(&behavior_lock);

  reason = overwrite ? "self-overwriting binary (possible dropper/backdoor)"
                     : "self-deleting binary (possible dropper/backdoor)";
  kill_target(target_pid, path, reason, true);
}

void av_behavior_check_rename(pid_t pid, const char *oldpath,
                              const char *newpath, const char *old_outside,
                              const char *new_outside, struct pid *target_pid,
                              const struct file *tool, u64 process_cookie) {
  struct av_behavior_entry *e;
  const char *logged_old = oldpath;
  const char *logged = newpath;
  const char *const names[] = {oldpath, newpath, old_outside, new_outside};
  enum av_path_class cls, outside = AV_PATH_NORMAL;
  bool rapid = false;

  /* Sensitive-path check applies to either end - renaming FROM a
   * sensitive path (e.g. relocating /etc/shadow out from under the
   * system) or TO one (e.g. clobbering /etc/passwd via rename) are
   * both worth flagging, and neither direction is really "safer"
   * than the other. Computed unconditionally, and NOT folded into the
   * pseudo-fs skip below: an early return on "either end is pseudo-fs"
   * would let a rename like `mv /dev/shm/x /etc/shadow` suppress
   * detection of the genuinely sensitive newpath just because oldpath
   * happened to match /dev/ - the two paths are independent, and a
   * pseudo-fs match on one end says nothing about the other end. */
  cls = max(av_behavior_classify_path(oldpath),
            av_behavior_classify_path(newpath));

  /* The names seen from outside a chroot count for this check only. The
   * exclusions below must not see them: a chroot under a "/.cache/"
   * directory would exempt every rename made inside it. */
  if (old_outside)
    outside = av_behavior_classify_path(old_outside);
  if (new_outside)
    outside = max(outside, av_behavior_classify_path(new_outside));
  if (outside > cls) {
    cls = outside;
    if (old_outside)
      logged_old = old_outside;
    if (new_outside)
      logged = new_outside;
  }
  cls = allow_account_tool(cls, tool, names, ARRAY_SIZE(names));

  /* Pseudo-filesystem/device paths never count toward the volume-based
   * heuristic - same reasoning as av_behavior_check_openat_preclassified.
   * Checked on BOTH ends: a rename touching /proc, /sys, or /dev on either side
   * isn't a meaningful signal for that heuristic. This only gates the
   * rapid-rename counter below, never the sensitive-path check above. */
  if (is_extension_append_rename(oldpath, newpath) &&
      process_cookie_current(pid, process_cookie)) {
    mutex_lock(&behavior_lock);
    e = get_or_create_entry(pid);
    entry_begin_incarnation(e, process_cookie);
    if (e && !e->trusted && !path_is_pseudo_fs(oldpath) &&
        !path_is_pseudo_fs(newpath) && !path_is_rapid_write_noise(oldpath) &&
        !path_is_rapid_write_noise(newpath)) {
      /* Same true-sliding-window + distinct-source-file dedup pattern
       * as av_behavior_check_openat_preclassified's write-open counter,
       * just with its own independent ring-buffer fields - see the struct
       * comment. Trust and cache/journal-shaped-path exemptions are
       * identical too: they skip ONLY this volume-based signal, the
       * sensitive-path check above still applies regardless. */
      u32 path_hash = full_name_hash(NULL, oldpath, strlen(oldpath));
      unsigned int in_window = sliding_window_note(
          path_hash, jiffies, RENAME_WINDOW_MS, e->recent_rename_hashes,
          e->recent_rename_jiffies, MAX_TRACKED_RENAMES,
          &e->recent_rename_next, &e->recent_rename_filled, false);

      if (in_window > RENAME_THRESHOLD)
        rapid = true;
    }
    mutex_unlock(&behavior_lock);
  }

  /* A log-only path still counts toward the rename heuristic below. */
  if (cls == AV_PATH_LOG)
    log_sensitive(target_pid, logged_old, logged,
                  "rename involving sensitive path");

  if (cls == AV_PATH_KILL)
    kill_with_reason(target_pid, logged, "rename involving sensitive path");
  else if (rapid)
    kill_with_reason(
        target_pid, newpath,
        "rapid extension-append renames (possible ransomware encryption pass)");
}

/* #263: log-only accounting for renames that REPLACE an existing regular
 * file. Called from the work item queued by main.c's security_inode_rename
 * kprobe - NEVER from the rename path hook, which continues to drive
 * av_behavior_check_rename() (extension-append kill + sensitive-path check)
 * unchanged. Feeding one replacement from both paths would double-count it.
 *
 * The decision to log is made here on the path rendered at hook time, not
 * on a worker-rendered name: an ancestor can be renamed before the worker
 * runs, and a late string could collapse distinct files onto one name.
 * Trusted / pseudo-fs / noise exemptions match the other volume-based
 * signals; this function has no kill path of any kind, so losing an event
 * under pressure is acceptable. */
void av_behavior_note_replace(pid_t pid, const char *path,
                              u64 process_cookie) {
  struct av_behavior_entry *e;
  u32 path_hash;

  if (path_is_pseudo_fs(path) || path_is_rapid_write_noise(path))
    return;
  if (!process_cookie_current(pid, process_cookie))
    return;

  path_hash = full_name_hash(NULL, path, strlen(path));
  mutex_lock(&behavior_lock);
  e = get_or_create_entry(pid);
  entry_begin_incarnation(e, process_cookie);
  if (e && !e->trusted) {
    unsigned int in_window = sliding_window_note(
        path_hash, jiffies, REPLACE_WINDOW_MS, e->recent_replace_hashes,
        e->recent_replace_jiffies, MAX_TRACKED_REPLACES,
        &e->recent_replace_next, &e->recent_replace_filled, false);

    if (in_window > REPLACE_THRESHOLD && !e->bulk_replace_logged) {
      char *esc = av_log_escape(path, GFP_KERNEL);

      /* Once per process incarnation: re-arming on a count falling back
       * below the threshold would let one long replacement burst emit
       * several lines. PID reuse resets the flag in
       * av_behavior_record_exec()/entry_begin_incarnation(). */
      e->bulk_replace_logged = true;
      pr_info("kernel-av: event=bulk-replace type=behavioral path=\"%s\" "
              "count=%u (existing files replaced; not killed)\n",
              av_log_str(esc), in_window);
      kfree(esc);
    }
  }
  mutex_unlock(&behavior_lock);
}

int av_behavior_init(void) {
  int ret;

  hash_init(behavior_table);
  hash_init(trust_table);
  hash_init(protected_table);

  ret = av_behavior_trust_proc_init();
  if (ret)
    return ret;

  ret = av_behavior_protect_proc_init();
  if (ret) {
    av_behavior_trust_proc_exit();
    return ret;
  }

  behavior_gc_wq = alloc_workqueue("kernel_av_behavior_gc", WQ_UNBOUND, 0);
  if (!behavior_gc_wq) {
    av_behavior_protect_proc_exit();
    av_behavior_trust_proc_exit();
    return -ENOMEM;
  }

  INIT_DELAYED_WORK(&behavior_gc_work, behavior_gc_fn);
  queue_delayed_work(behavior_gc_wq, &behavior_gc_work,
                     msecs_to_jiffies(GC_INTERVAL_MS));
  return 0;
}

void av_behavior_exit(void) {
  struct av_behavior_entry *e;
  struct hlist_node *tmp;
  int bkt;

  /* _sync so no gc_fn invocation can still be running (or queued to
   * run) once we start tearing down and freeing entries below. */
  cancel_delayed_work_sync(&behavior_gc_work);
  if (behavior_gc_wq) {
    destroy_workqueue(behavior_gc_wq);
    behavior_gc_wq = NULL;
  }

  mutex_lock(&behavior_lock);
  hash_for_each_safe(behavior_table, bkt, tmp, e, node) {
    hash_del(&e->node);
    kfree(e);
  }
  mutex_unlock(&behavior_lock);

  /* The kprobes that read and write exec_ident_table are unregistered
   * before this runs (av_exit()), so nothing else touches it. The
   * rcu_barrier() waits for every queued exec_ident_free_rcu() - module
   * text - to have run before the module can be freed. */
  {
    struct av_exec_ident *n;
    unsigned long flags;

    spin_lock_irqsave(&exec_ident_lock, flags);
    hash_for_each_safe(exec_ident_table, bkt, tmp, n, node) {
      /* cppcheck-suppress uninitvar
       * Same false positive as in exec_ident_sweep_dead_locked(). */
      exec_ident_drop_locked(n);
    }
    spin_unlock_irqrestore(&exec_ident_lock, flags);
    rcu_barrier();
  }

  av_behavior_protect_proc_exit();
  protected_table_destroy();
  av_behavior_trust_proc_exit();
  trust_table_destroy();
}
