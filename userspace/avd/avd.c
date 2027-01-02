/*
 * avd.c - userspace daemon: registers with the av kernel module over
 * Generic Netlink, receives scan requests, and replies with a verdict
 * based on YARA rule matching and fuzzy-hash similarity against the
 * file at the given path.
 *
 * v0.3.0: netlink plumbing + YARA rule matching (rules directory)
 * v0.7.0: fuzzy hashing (ssdeep/libfuzzy) - runs when no YARA rule
 *         matched, comparing the file's fuzzy hash against a corpus
 *         of known-bad hashes (default: ./corpus/fuzzy_hashes.txt,
 *         override with argv[2] or AVD_CORPUS_FILE). Catches
 *         near-identical variants that would evade exact hash
 *         matching (av/sigtable.c) entirely - verified in this
 *         sandbox: a file with a few bytes appended scores 100
 *         similarity against the original, while an unrelated file
 *         scores 0.
 * v1.0.0-merge: quarantine (on any MALICIOUS verdict, the file is
 *         moved to /var/lib/av-quarantine/ and chmod 0000'd - see
 *         quarantine_file() below) and an `override` meta tier on top
 *         of the v0.9.1 scoring system - a small set of rules convict
 *         on their own regardless of aggregate score. Added after
 *         discovering the pure-additive scoring model let the
 *         v0.9.0 entropy-dilution evasion finding through the WHOLE
 *         pipeline once Entry_Point_Outside_Text's weight was reduced
 *         - see elf_analysis.yar and docs/evasion-findings.md.
 *         SCOPE LIMIT: quarantine only covers detections that go
 *         through avd (YARA, heuristics, fuzzy hash) - kernel-only
 *         detections (exact signature match, behavioral heuristics)
 *         still only kill, since file rename/unlink from KERNEL space
 *         needs vfs_rename()/vfs_unlink(), genuinely risky and
 *         version-fragile kernel API territory. Userspace rename()/
 *         chmod() has none of that risk.
 * (post-v1.0.0): TLSH as a second fuzzy-hash algorithm alongside
 *         ssdeep - runs when ssdeep didn't match either (default:
 *         ./corpus/tlsh_hashes.txt, override with argv[4] or
 *         AVD_TLSH_CORPUS_FILE). Complementary, not redundant: the two
 *         algorithms fingerprint files differently, so this is real
 *         defense in depth, not the same check twice - see
 *         check_tlsh_corpus()'s comment. TLSH itself is vendored, pure
 *         C, in tlsh_core.{h,c} (a from-scratch port of upstream
 *         trendmicro/tlsh's algorithm, not a system library binding -
 *         upstream's only public API is a C++ class with no external
 *         "C" surface, which is why this used to need a small C++
 *         shim; that dependency is gone). tlsh_shim.{h,c} is now just
 *         the small plain-C bridge from that core algorithm to this
 *         file's fd-hashing/corpus-comparison usage. See tlsh_shim.h
 *         and tlsh_core.h for the full story.
 *
 * Compile-verified against real libnl-genl-3.0, libyara, and libfuzzy
 * headers (clean build, -Wall -Wextra, no warnings; TLSH has no
 * external header/library dependency at all anymore). The YARA rules
 * and fuzzy-hash comparison logic (both ssdeep and TLSH) were verified
 * against real samples (see README testing sections) using the exact
 * scan/compare patterns used here. NOT yet runtime-tested end-to-end
 * against the actual kernel module together with this - see
 * docs/netlink-protocol.md and the top-level README's netlink testing
 * section.
 *
 * Dependencies (Arch/CachyOS):  sudo pacman -S libnl yara ssdeep
 * Dependencies (Debian/Ubuntu): sudo apt install libnl-genl-3-dev libyara-dev
 * libfuzzy-dev
 * (TLSH fuzzy hashing is vendored pure C - no libtlsh/libtlsh-dev
 * package needed.)
 *
 * See docs/netlink-protocol.md for the full protocol design.
 *
 * (post-v1.0.0, GUI backend): a Unix domain control socket
 * (AVD_CONTROL_SOCK_PATH) for the avctl/GUI management path - status,
 * recent verdict history, quarantine list/restore/delete, and
 * on-demand scan. Separate from the kernel netlink channel above;
 * see docs/avd-socket-protocol.md for the wire protocol and
 * docs/netlink-protocol.md for why this couldn't just reuse that
 * channel (kernel-initiated only, CAP_NET_ADMIN, single daemon slot).
 */

/* struct ucred (SO_PEERCRED) is only visible with _GNU_SOURCE defined
 * before any system header pulls in <bits/socket.h> - must come first. */
#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#include <netlink/genl/ctrl.h>
#include <netlink/genl/genl.h>
#include <netlink/netlink.h>

#include <fuzzy.h>
#include <yara.h>

#include "../../av/netlink_proto.h"
#include "control_parse.h"
#include "fan_parse.h"
#include "privsep_client.h"
#include "privsep_parent.h"
#include "privsep_proto.h"
#include "sha256.h"
#include "tlsh_shim.h"
#include "wire_escape.h"

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000 /* glibc's plain <fcntl.h> doesn't define this
                              * (only <linux/fcntl.h> does, which risks
                              * conflicting struct/macro redefinitions if
                              * included alongside <fcntl.h> on some glibc
                              * versions) - the value itself is kernel UAPI,
                              * ABI-stable, safe to hardcode. Used by
                              * quarantine_file()'s linkat() call below. */
#endif

#define DEFAULT_RULES_DIR "rules"
#define DEFAULT_CORPUS_FILE "corpus/fuzzy_hashes.txt"
#define DEFAULT_TLSH_CORPUS_FILE "corpus/tlsh_hashes.txt"
#define DEFAULT_QUARANTINE_DIR "/var/lib/av-quarantine"
/* Matches packaging/avd.service's RuntimeDirectory=avd, which systemd
 * creates/cleans as /run/avd for us. Overridable (argv[5] or
 * AVD_SOCK_PATH) mainly for tests/manual runs outside systemd - see
 * ensure_parent_dir()'s use in start_control_socket() for the
 * non-systemd case, where avd creates the directory itself. */
#define DEFAULT_CONTROL_SOCK_PATH "/run/avd/control.sock"
/* Bounds one control-socket request/response line - generous enough
 * for a full PATH_MAX path plus the small fixed fields alongside it
 * (see docs/avd-socket-protocol.md). Defense in depth, same posture as
 * av_policy's maxlen fields below: nothing legitimate needs more than
 * this, so reject rather than silently truncate. */
#define AVD_SOCK_LINE_MAX (PATH_MAX + 256)
/* Bounds one QUARANTINE LIST / VERDICTS row: two PATH_MAX-sized fields at
 * most (id + original_path) plus the small fixed fields alongside them
 * (timestamps, 64-char sha256, rule name, tabs/NUL) - times
 * WIRE_ESCAPE_MAX_EXPANSION, because both path-sized fields are
 * percent-escaped on emit (see wire_escape.h: a hostile basename can
 * force every byte to triple). Named so the
 * headroom is a documented bound, not a magic buffer size. */
#define AVD_ROW_MAX (PATH_MAX * 2 * WIRE_ESCAPE_MAX_EXPANSION + 256)
/* Bounds one escaped path-sized field on the wire: a full PATH_MAX
 * path, every byte escaped. */
#define AVD_ESCAPED_PATH_MAX (PATH_MAX * WIRE_ESCAPE_MAX_EXPANSION)
/* Caps how many control-socket connections avd will service at once -
 * the socket is 0666 (see start_control_socket()'s comment), so
 * without this any local user could open connections without limit,
 * each spawning its own detached thread, and exhaust the daemon's
 * threads/fds. Deliberately generous relative to real concurrent
 * avctl/GUI usage (a handful at most) rather than tightly tuned. */
#define AVD_CONTROL_MAX_CONNS 32
/* Caps how many of AVD_CONTROL_MAX_CONNS's slots a single uid may hold at
 * once. Without this, the global cap alone doesn't stop one unprivileged
 * local user from opening AVD_CONTROL_MAX_CONNS connections and sitting on
 * them for AVD_CONTROL_RECV_TIMEOUT_SECS each (repeating indefinitely) -
 * every *other* user's avctl/GUI use gets "too many concurrent control
 * connections" for as long as that lasts, on a 0666 socket every local user
 * can reach. A quarter of the global cap is generous for one user's real
 * concurrent avctl/GUI usage while leaving room for others. */
#define AVD_CONTROL_MAX_CONNS_PER_UID (AVD_CONTROL_MAX_CONNS / 4)
/* Caps how many control-socket SCAN commands may wait on the shared scan
 * queue at once, separately from AVD_CONTROL_MAX_CONNS. SCAN is the one
 * control verb whose work lands on the same bounded worker pool as
 * kernel-triggered scans (see cmd_scan()/enqueue_ondemand_scan() - the
 * connection thread only waits for the result, the scan itself runs on
 * a pool worker). Without a cap of its own, a root-authenticated client
 * issuing AVD_CONTROL_MAX_CONNS concurrent SCANs would occupy every
 * control connection slot for up to SCAN_TIMEOUT_SECS each, starving
 * ordinary STATUS/VERDICTS/QUARANTINE LIST use by every other local
 * user for that whole window - left well under AVD_CONTROL_MAX_CONNS
 * so those verbs always have room regardless of how many SCANs are in
 * flight. */
#define AVD_CONTROL_MAX_SCAN_CONNS 4
/* AVD_CONTROL_RECV_TIMEOUT_SECS lives in control_parse.h alongside the
 * read_line() it bounds, so the adversarial test compiles the same
 * constant as the daemon. */
/* Bounded, in-memory, ring-buffered verdict history for the control
 * socket's VERDICTS command - deliberately NOT persisted to disk (lost
 * on daemon restart). This is an explicit, documented limitation, not
 * an oversight - see docs/avd-socket-protocol.md's "Known limitations"
 * section: it matches this codebase's existing convention that
 * kernel/avd runtime state is memory-only unless a save/load mechanism
 * was added as its own deliberate feature (see avctl's save/load). */
#define AVD_VERDICT_HISTORY_MAX 500
#define SCAN_TIMEOUT_SECS 10

/* Cap on what check_fuzzy_corpus()/check_tlsh_corpus() will read.
 * yr_rules_scan_fd() (the YARA path, see SCAN_TIMEOUT_SECS above) is
 * bounded by a timeout; libfuzzy's fuzzy_hash_file() and
 * av_tlsh_hash_fd() have no equivalent of their own and read to EOF
 * with nothing else stopping them. Only avd_scan_threads (default
 * at most AVD_SCAN_THREADS_DEFAULT) workers exist, so a few very large
 * files - kernel-triggered or a control-socket SCAN - can tie up the
 * whole pool for as long as the read takes; kernel-side scans then
 * queue past avd_scan_queue_max and fail open. Same 256MB value as
 * the kernel side's MAX_HASH_FILE_SIZE (av/main.c) for consistency,
 * though the two caps guard unrelated code paths. */
#define MAX_FUZZY_TLSH_FILE_SIZE (256 * 1024 * 1024)
#define MALICIOUS_SCORE_THRESHOLD 100
/* handle_scan_request() (YARA scan, up to SCAN_TIMEOUT_SECS, plus the
 * fuzzy-hash pass) used to run synchronously inside msg_handler(),
 * called directly from the single nl_recvmsgs_default() loop in
 * main(). A second SCAN_REQUEST arriving while a scan was in
 * progress got no verdict at all until the first one finished - the
 * kernel side's own DAEMON_TIMEOUT_MS would then fire and fail open,
 * so any burst of concurrent execs (or an attacker deliberately
 * racing many at once) silently dropped detection to zero for
 * everything but the first. Fixed by moving the scan itself onto a
 * worker pool (avd_scan_threads workers, by default one per CPU up to
 * AVD_SCAN_THREADS_DEFAULT) fed by a bounded queue (capacity
 * avd_scan_queue_max, default AVD_SCAN_QUEUE_MAX_DEFAULT) -
 * msg_handler() now only copies the request and enqueues it, keeping
 * the netlink recv loop free to keep accepting new requests while
 * scans run in parallel.
 *
 * Both pool sizes are runtime-tunable via the AVD_SCAN_THREADS/
 * AVD_SCAN_QUEUE_MAX environment variables (see parse_tunable_env() in
 * main()) rather than fixed at compile time - operators can raise
 * scan concurrency (more CPU cores, a bigger exec/open burst to
 * absorb) or lower it (constrained/embedded deployment) without a
 * rebuild. Clamped to [AVD_SCAN_THREADS_MIN, AVD_SCAN_THREADS_MAX] /
 * [AVD_SCAN_QUEUE_MIN, AVD_SCAN_QUEUE_MAX_MAX] - an unbounded operator
 * value would otherwise size a calloc()/pthread_create() loop (worker
 * count) or a producer/consumer backlog (queue depth) directly off an
 * environment variable.
 *
 * AVD_SCAN_THREADS_DEFAULT is a ceiling, not a fixed count: unless the
 * operator sets AVD_SCAN_THREADS, default_scan_threads() uses one thread per
 * CPU avd may run on, up to this many. A scan is CPU-bound, but its limits
 * (SCAN_TIMEOUT_SECS, AVD_PRIVSEP_SCAN_WAIT_MS) are wall-clock time. With
 * more scans than CPUs, each gets only a share of a CPU, so on a slow machine
 * all of them can run out of time together; their work is thrown away, the
 * results are inconclusive, and the next batch does the same (issue #327).
 * More threads than CPUs would not finish the queue any sooner. */
#define AVD_SCAN_THREADS_DEFAULT 8
/* Never below two by default, even on one CPU, so that a single slow file
 * does not hold up every other scan. */
#define AVD_SCAN_THREADS_DEFAULT_MIN 2
#define AVD_SCAN_THREADS_MIN 1
#define AVD_SCAN_THREADS_MAX 256
#define AVD_SCAN_QUEUE_MAX_DEFAULT 256
#define AVD_SCAN_QUEUE_MIN 1
#define AVD_SCAN_QUEUE_MAX_MAX 65536
/* Sum of every matching rule's `weight` meta (see the .yar files under rules/)
 * has to clear this before avd convicts. Added after real testing killed
 * /usr/bin/zsh, /bin/sh, and /usr/bin/uwsm - all legitimate binaries that each
 * matched exactly one low/medium-confidence rule. Any single weak import
 * heuristic (weight 5-15) or even a "verified" structural rule alone (weight
 * 30-55) now stays below threshold; conviction requires corroboration across
 * rules, which is what the documented real UPX-packed test sample actually
 * produces (No_Section_Headers + Entry_Point_Outside_Text +
 * High_Overall_Entropy firing together comfortably clears this). */
#define FUZZY_MATCH_THRESHOLD                                                  \
  60 /* 0-100; see corpus/fuzzy_hashes.txt                                     \
      * and the README's v0.7.0 testing                                        \
      * section for how this was picked -                                      \
      * a starting point, not a final tuned                                    \
      * value, and worth revisiting once                                       \
      * you have a real sample corpus. */
/* TLSH's totalDiff() is a DISTANCE, not a similarity score - the
 * OPPOSITE direction from FUZZY_MATCH_THRESHOLD above (lower diff
 * means MORE similar; 0 = identical). Calibrated against real
 * samples the same way FUZZY_MATCH_THRESHOLD was: a small compiled
 * test binary vs. that same binary with a few trailing bytes appended
 * (the near-identical-variant case this whole feature exists to
 * catch) measured diff=10; an unrelated small binary measured
 * diff=43. 30 sits with real margin on both sides of that gap - a
 * starting point, not a final tuned value, same caveat as
 * FUZZY_MATCH_THRESHOLD. See the README's TLSH testing section for
 * the exact repro. */
#define TLSH_MATCH_MAX_DIFF 30

struct fuzzy_corpus_entry {
  char hash[FUZZY_MAX_RESULT];
  char name[128];
};

/* Name carried by the demo fixture entries in corpus/fuzzy_hashes.txt
 * and corpus/tlsh_hashes.txt (see their TEST FIXTURE ONLY headers).
 * The loaders warn at startup when a corpus holds nothing but this
 * sample (#99): packaged installs never see make install's echo, but
 * every install - deb/rpm/tarball or source - runs these loaders, so
 * this is the channel that actually reaches the end user. */
#define DEMO_FIXTURE_NAME "test-ptrace-sample"

/* Hash field NOT compile-time sized off av_tlsh_hash_maxlen() -
 * avd.c never includes tlsh_core.h itself (see tlsh_shim.h), so it has
 * no compile-time knowledge of the vendored TLSH implementation's
 * exact digest length (TLSH_DIGEST_HEXLEN, tlsh_core.h - currently a
 * fixed 70 hex chars for the BUCKETS_128/CHECKSUM_1B config this
 * project implements, see tlsh_core.h). AV_TLSH_HASH_BUFSZ below is a
 * fixed, generously-sized upper bound - this MUST stay >=
 * av_tlsh_hash_maxlen() + 1, checked at runtime in load_tlsh_corpus()
 * below rather than assumed to match forever. */
#define AV_TLSH_HASH_BUFSZ 200

struct tlsh_corpus_entry {
  char hash[AV_TLSH_HASH_BUFSZ];
  char name[128];
};

static struct fuzzy_corpus_entry *fuzzy_corpus;
static size_t fuzzy_corpus_count;
static struct tlsh_corpus_entry *tlsh_corpus;
static size_t tlsh_corpus_count;
static const char *quarantine_dir = DEFAULT_QUARANTINE_DIR;

static struct nl_sock *sock;
static int family_id;
/* Read by the control and scan threads, written by the signal handler
 * and main(): must be a lock-free atomic, not volatile sig_atomic_t,
 * for both the handler (only lock-free atomics are async-signal-safe)
 * and the cross-thread accesses. */
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "running must be lock-free");

/* privsep_proto.h is standalone, so it restates two constants from
 * av/netlink_proto.h; keep them from drifting apart (#103). */
_Static_assert(PS_VERDICT_CLEAN == AV_VERDICT_CLEAN &&
                   PS_VERDICT_MALICIOUS == AV_VERDICT_MALICIOUS,
               "privsep verdict values must match the netlink protocol");
_Static_assert(PS_RULE_NAME_SIZE == AV_RULE_NAME_MAXLEN + 1,
               "privsep rule name size must match struct scan_result");
static atomic_int running = 1;
static YR_RULES *compiled_rules;

/* Runtime-tunable pool sizes - see AVD_SCAN_THREADS_DEFAULT's comment
 * above and parse_tunable_env() below. Set once in main() before any
 * worker thread or the netlink recv loop starts, read-only from
 * every other thread from then on - same "populated once at startup,
 * read-only after" reasoning as compiled_rules/fuzzy_corpus below, so
 * no lock guards them. */
static int avd_scan_threads = AVD_SCAN_THREADS_DEFAULT;
static int avd_scan_queue_max = AVD_SCAN_QUEUE_MAX_DEFAULT;
/* Test-only hook for tests/test_avd_socket.sh's parallel-SCAN section:
 * when AVD_TEST_SCAN_HOLD_PATH names a directory, the first
 * on-demand scan to arrive creates "$dir/entered" and then polls for
 * "$dir/release" - pinning the worker while a second SCAN proves it
 * queues behind instead of running synchronously on its own
 * connection thread. Unset in every real deployment (NULL here costs
 * one branch per scan), so this changes no production timing or
 * verdict path. */
static const char *avd_test_scan_hold_path;

/* nl_send_auto() touches `sock`'s internal sequence-number/port state,
 * which libnl does not guarantee is safe for concurrent callers - so
 * every send_verdict() call (now potentially from any of the
 * avd_scan_threads worker threads) takes this around the actual send.
 * Held only around message construction+send, never around the scan
 * itself, so contention is negligible. compiled_rules and
 * fuzzy_corpus need no such lock: both are populated once at startup
 * and are read-only from then on - yr_rules_scan_fd() (or
 * yr_rules_scan_file()) against a shared, unmodified YR_RULES is
 * documented as safe for concurrent callers on that basis. */
static pthread_mutex_t send_lock = PTHREAD_MUTEX_INITIALIZER;

struct scan_result {
  uint8_t verdict; /* AV_VERDICT_CLEAN / AV_VERDICT_MALICIOUS */
  char rule_name[AV_RULE_NAME_MAXLEN + 1];
  int score; /* YARA aggregate score - 0 for a fuzzy/TLSH-only match or
             * a clean result; supplementary info, not authoritative */
  char sha256_hex[65];
  /* True when the verdict is CLEAN only because the pipeline failed
   * open (no rules loaded, rewind or YARA error/timeout, or a SHA-256/
   * fuzzy/TLSH hashing failure that skipped a check) rather than
   * because every check ran and came back clean. The fanotify verdict
   * cache refuses to remember such a result - see fan_cache_store(). */
  bool inconclusive;
  /* Deterministic, attacker-controlled failure: the file is at or past
   * the scan cap and the content pipeline could not cover it. Unlike a
   * transient worker death/timeout, sizing a file to defeat the scan is
   * not a temporary condition, so it is handled by an explicit policy
   * (AVD_SCAN_LIMIT_POLICY) instead of a silent fail-open. */
  bool over_limit;
  /* Set from over_limit by the policy in perform_scan(); fanotify denies
   * the exec when this is true. It is kept separate from the verdict so
   * an unscannable file is refused without being quarantined as malware. */
  bool deny_exec;
};

/* Over-limit policy. Default deny: allowing a file whose size was chosen
 * to defeat the scanner is a silent fail-open. "alert" logs loudly and
 * still allows (for operators who need compatibility), "allow" keeps the
 * old silent behaviour. Parsed once at startup; a typo aborts startup. */
enum { AVD_SCAN_LIMIT_ALLOW, AVD_SCAN_LIMIT_ALERT, AVD_SCAN_LIMIT_DENY };
static int scan_limit_policy = AVD_SCAN_LIMIT_DENY;

/* Bounded producer/consumer queue between the scan producers (the single
 * netlink recv thread via msg_handler(), plus one control-connection
 * thread per in-flight on-demand SCAN via cmd_scan()) and the
 * avd_scan_threads scan workers (consumers). A linked list rather than
 * a ring buffer since depth is small and this isn't a hot path relative
 * to the scan itself. `shutting_down` lets both a full queue's
 * producer-side wait and an empty queue's consumer-side wait unblock
 * cleanly on SIGINT/SIGTERM instead of hanging the process past
 * `running = 0`. */
/* Identity of the file the kernel hashed, from AV_A_DEV_MAJOR/MINOR/INO
 * (issue #227). present=false for a request from a kernel module that
 * predates those attributes, and for every non-netlink task - see
 * handle_scan_request(). */
struct scan_ident {
  bool present;
  uint32_t dev_major;
  uint32_t dev_minor;
  uint64_t ino;
};

struct scan_task {
  struct scan_task *next;
  /* False: kernel-triggered scan, reported back over netlink via
   * send_verdict(reqid). True: control-socket SCAN, reported back by
   * copying the result into `completion` and signaling its waiter -
   * the waiting connection thread formats the OK/COUNT reply itself. */
  bool on_demand;
  uint64_t reqid;
  uint32_t pid;
  /* Kernel-triggered only: what the kernel hashed (issue #227). */
  struct scan_ident ident;
  char path[PATH_MAX];
  char sha256_hex[65];
  /* On-demand only: the already-open, regularity-checked fd cmd_scan()
   * handed off (see its comment for why the worker scans this fd
   * rather than re-opening `path`). The worker closes it once
   * perform_scan() returns; on an enqueue failure cmd_scan() closes it
   * instead, so exactly one side owns it on every path. */
  int fd;
  /* On-demand only: stack-allocated by the waiting connection thread,
   * which outlives the task (it waits for `completed` before
   * returning). The worker fills it in under `lock` and signals `done`
   * exactly once, then never touches it again. */
  struct scan_completion *completion;
  /* Non-NULL: a held fanotify exec (#176), scanned through the event's
   * own fd and answered with FAN_ALLOW/FAN_DENY by fan_run_task(). The
   * fd and every other field live in the pending record, which the
   * listener shares - see struct fan_pending. */
  struct fan_pending *fan;
  /* Timestamp when this task was enqueued, for pending latency metrics
   * (issue #105). Filled by queue_push() before the task is linked into
   * the queue. */
  struct timespec enqueue_time;
};

struct scan_completion {
  pthread_mutex_t lock;
  pthread_cond_t done;
  bool completed;
  /* Set with `completed` when the task was dropped unscanned (see
   * serve_wait()); `result` is then unset. */
  bool not_scanned;
  struct scan_result result;
};

static struct scan_task *queue_head, *queue_tail;
static size_t queue_len;
/* Tasks popped off the queue but not yet completed - see cmd_status()
 * for why STATUS reports queue_len + scan_in_flight rather than
 * queue_len alone. Guarded by queue_lock like everything else here. */
static size_t scan_in_flight;
/* Aggregate scan metrics for STATUS (issue #105, observability bullet).
 * Updated once per completed scan at perform_scan()'s single `record:`
 * exit path, so every scan - clean or malicious, kernel-triggered or
 * on-demand, early fail-open or full pipeline - counts exactly once.
 * STATUS answers any local peer with aggregate counts only (no paths or
 * hashes), so totals here leak nothing per-file. Guarded by their own
 * lock, not queue_lock: perform_scan() runs on worker threads
 * concurrently with cmd_status() readers. */
static pthread_mutex_t metrics_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t scans_total;
static uint64_t scans_malicious;
static uint64_t scan_time_total_ms;
static uint64_t scan_time_max_ms;
static uint64_t last_scan_ms;
/* Pending latency metrics (time from enqueue to dequeue) for STATUS
 * (issue #105). Updated once per scan at the point it is dequeued in
 * scan_worker_main(), guarded by metrics_lock like the scan metrics above. */
static uint64_t pending_time_total_ms;
static uint64_t pending_time_max_ms;
static uint64_t pending_count;
static pthread_mutex_t queue_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t queue_not_empty = PTHREAD_COND_INITIALIZER;
static pthread_cond_t queue_not_full = PTHREAD_COND_INITIALIZER;
static bool shutting_down;

/* Startup gate (#103). The scan workers take no task and the control thread
 * accepts no connection until main() opens it, once startup is complete: with
 * AVD_PRIVSEP=1, only after privsep_install_filter() has put the main
 * process's seccomp filter on, so no request is served without it. If avd
 * stops before getting there (the install failed, or startup was aborted),
 * main() closes it instead: the control thread exits without accepting, and
 * the workers answer whatever was queued meanwhile without scanning it (see
 * scan_worker_main()). Fanotify misses queued while it is shut are still
 * covered by the listener's watchdog. */
static pthread_mutex_t serve_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t serve_cond = PTHREAD_COND_INITIALIZER;
static int serve_state; /* 0 undecided, 1 serving, -1 never; serve_lock */

/* Blocks until main() decides. True: serve. */
static bool serve_wait(void) {
  bool serve;

  pthread_mutex_lock(&serve_lock);
  while (serve_state == 0)
    pthread_cond_wait(&serve_cond, &serve_lock);
  serve = serve_state > 0;
  pthread_mutex_unlock(&serve_lock);
  return serve;
}

/* Only the first call counts, so the shutdown path can close the gate
 * unconditionally: after a successful startup that is a no-op. Returns whether
 * the gate is open, i.e. whether the control thread may be parked in
 * accept(). If not, it has returned or is about to without accepting, so the
 * shutdown wake-up connection must be skipped: nothing would accept it, and
 * with the listen backlog full a blocking connect() would never return. */
static bool serve_decide(bool serve) {
  bool open;

  pthread_mutex_lock(&serve_lock);
  if (serve_state == 0) {
    serve_state = serve ? 1 : -1;
    pthread_cond_broadcast(&serve_cond);
  }
  open = serve_state > 0;
  pthread_mutex_unlock(&serve_lock);
  return open;
}

static time_t start_time;

/* One completed scan, kernel-triggered or on-demand (via the control
 * socket's SCAN command - see cmd_scan()). Written by
 * record_verdict_history(), called once from the single exit path of
 * perform_scan() so every completed scan gets an entry regardless of
 * which branch produced the verdict. */
struct verdict_record {
  uint64_t id;
  time_t timestamp;
  uint32_t pid; /* 0 for on-demand scans - no owning process */
  uid_t uid;    /* owner of the scanned file (fstat() at scan time), or
                 * (uid_t)-1 if that fstat() failed - see perform_scan().
                 * Used by cmd_verdicts_recent() to keep one user's scan
                 * history (paths, hashes) from leaking to another. */
  char path[PATH_MAX];
  char sha256_hex[65];
  uint8_t verdict; /* AV_VERDICT_CLEAN / AV_VERDICT_MALICIOUS */
  char rule_name[AV_RULE_NAME_MAXLEN + 1];
  int score;
  bool on_demand;
};

/* Fixed-size ring buffer, not a linked list like the scan queue above -
 * this one is bounded by design (AVD_VERDICT_HISTORY_MAX) rather than
 * needing backpressure, so there's no unbounded-growth case to guard
 * against and a plain array avoids the malloc/free churn of a list for
 * something written on every single scan. verdict_history_next is the
 * slot the NEXT record will be written to; the most recent entry is
 * therefore at (verdict_history_next - 1) mod MAX. */
static struct verdict_record verdict_history[AVD_VERDICT_HISTORY_MAX];
static size_t verdict_history_count;
static size_t verdict_history_next;
static uint64_t verdict_history_next_id = 1;
static pthread_mutex_t verdict_history_lock = PTHREAD_MUTEX_INITIALIZER;

/* Keeps the two operations that change a quarantined inode's mode apart:
 * quarantine_file() (scan workers), and cmd_quarantine_restore() (control
 * threads) from its rename to its fchmod(). Without it, a scan that opens
 * the file as restore publishes it could lock it down again only for the
 * restore's late fchmod() to undo that, or could record the interim mode
 * 0000 as the file's original one.
 *
 * Quarantining can mean a slow copy and sync, and a worker must not miss
 * its verdict's reply deadline waiting for someone else's. So the hold is
 * per inode, and scans share it: only a restore excludes others, and it
 * holds the inode for a rename, a chown and a chmod, never for a copy, a
 * hash or a path lookup: the destination directory is opened beforehand, so
 * an unresponsive mount there cannot hold up a scan. The rename then either
 * stays on the quarantine directory's own mount or fails at once. The long
 * wait falls on the restore. Should that mount stall in the middle of one,
 * a scan gives up after QUARANTINE_SCAN_WAIT_MS and reports its verdict
 * without quarantining: the file is still refused, and the next scan can
 * quarantine it. Each holder is on its caller's stack, linked in while it
 * owns the inode; quarantine_holds_lock only guards the list and is never
 * held across file I/O.
 *
 * A scan whose fstat() failed passes st == NULL: it cannot tell which inode
 * it has, so it and every restore exclude each other.
 *
 * A restore gives up after QUARANTINE_RESTORE_WAIT_SECS, well inside avctl's
 * 30 s reply timeout: otherwise the client reports a failure and the restore
 * still happens later, unseen. For the same reason it does not start to move
 * the file once QUARANTINE_RESTORE_MAX_SECS have gone by in all, which a slow
 * mount or hashing a large file can take. A move already started cannot be
 * called off, however long the filesystem takes over it. */
#define QUARANTINE_RESTORE_WAIT_SECS 10
#define QUARANTINE_RESTORE_MAX_SECS 25
/* A restore's hold normally lasts far less. A scan waits at most twice (for
 * its file, then for a copy of it), which fits in what the deadlines leave
 * over SCAN_TIMEOUT_SECS: 1 s with AVD_FAN_TIMEOUT_MS_DEFAULT, 2 s with the
 * kernel's DAEMON_TIMEOUT_MS. */
#define QUARANTINE_SCAN_WAIT_MS 500
struct quarantine_hold {
  struct quarantine_hold *next;
  dev_t dev;
  ino_t ino;
  bool any;     /* inode unknown: stands for all of them */
  bool restore; /* exclusive; scans share the inode with each other */
};
static struct quarantine_hold *quarantine_holds;
static pthread_mutex_t quarantine_holds_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t quarantine_holds_cv = PTHREAD_COND_INITIALIZER;

/* False, with nothing held, if the wait took too long. */
static bool quarantine_inode_lock(struct quarantine_hold *h,
                                  const struct stat *st, bool restore) {
  struct quarantine_hold *o;
  struct timespec until;
  int rc = 0;

  clock_gettime(CLOCK_MONOTONIC, &until);
  if (restore) {
    until.tv_sec += QUARANTINE_RESTORE_WAIT_SECS;
  } else {
    until.tv_nsec += QUARANTINE_SCAN_WAIT_MS * 1000000L;
    until.tv_sec += until.tv_nsec / 1000000000L;
    until.tv_nsec %= 1000000000L;
  }
  h->any = !st;
  h->dev = st ? st->st_dev : 0;
  h->ino = st ? st->st_ino : 0;
  h->restore = restore;
  pthread_mutex_lock(&quarantine_holds_lock);
  for (;;) {
    for (o = quarantine_holds; o; o = o->next)
      if ((o->restore || restore) &&
          (o->any || h->any || (o->dev == h->dev && o->ino == h->ino)))
        break;
    if (!o)
      break;
    if (rc == ETIMEDOUT) {
      pthread_mutex_unlock(&quarantine_holds_lock);
      return false;
    }
    rc = pthread_cond_clockwait(&quarantine_holds_cv, &quarantine_holds_lock,
                                CLOCK_MONOTONIC, &until);
  }
  h->next = quarantine_holds;
  quarantine_holds = h;
  pthread_mutex_unlock(&quarantine_holds_lock);
  return true;
}

static void quarantine_inode_unlock(struct quarantine_hold *h) {
  struct quarantine_hold **pp;

  pthread_mutex_lock(&quarantine_holds_lock);
  for (pp = &quarantine_holds; *pp != h; pp = &(*pp)->next)
    ;
  *pp = h->next;
  pthread_cond_broadcast(&quarantine_holds_cv);
  pthread_mutex_unlock(&quarantine_holds_lock);
}

/* For a scan that gave up in quarantine_inode_lock(). */
static void log_not_quarantined(const char *path) {
  char esc[PATH_MAX * WIRE_ESCAPE_MAX_EXPANSION];

  if (wire_escape(path, esc, sizeof(esc)) != 0)
    snprintf(esc, sizeof(esc), "?");
  fprintf(stderr,
          "avd: \"%s\" was NOT quarantined: a restore is taking too long\n",
          esc);
}

/* Durable quarantine sidecar - see write_quarantine_meta()'s comment on
 * quarantine_file() for why this exists and read_quarantine_meta() for
 * the parse side. */
struct quarantine_meta {
  char original_path[PATH_MAX];
  mode_t original_mode;
  uid_t original_uid;
  gid_t original_gid;
  time_t timestamp;
  char rule_name[AV_RULE_NAME_MAXLEN + 1];
  char sha256_hex[65];
};

static const char *control_sock_path = DEFAULT_CONTROL_SOCK_PATH;
static int control_sock_fd = -1;

/* Self-pipe the termination handler writes to, polled alongside the
 * netlink socket by the main receive loop. Needed because libnl's
 * nl_recv() retries recvmsg() on EINTR internally, so a signal alone
 * never makes nl_recvmsgs_default() return - shutdown would otherwise
 * wait for the next kernel scan request, which on an idle system may
 * never come. */
static int sig_wake_pipe[2] = {-1, -1};

static void handle_sigint(int signum) {
  int saved_errno = errno;

  (void)signum;
  atomic_store(&running, 0);
  if (sig_wake_pipe[1] >= 0)
    (void)!write(sig_wake_pipe[1], "x", 1);
  errno = saved_errno;
}

/*
 * Sends AV_C_VERDICT back to the kernel for the given request.
 * verdict: AV_VERDICT_CLEAN, AV_VERDICT_MALICIOUS, or AV_VERDICT_UNAVAILABLE
 * (the file the kernel hashed could not be reached - issue #227; only
 * sent for requests that carried the identity attributes, since an
 * older module rejects it).
 * rule_name: may be NULL/empty for a non-malicious verdict.
 */
static int send_verdict(uint64_t reqid, uint8_t verdict,
                        const char *rule_name) {
  struct nl_msg *msg;
  int ret;

  msg = nlmsg_alloc();
  if (!msg) {
    fprintf(stderr, "avd: nlmsg_alloc failed\n");
    return -1;
  }

  if (!genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, family_id, 0, 0,
                   AV_C_VERDICT, AV_GENL_VERSION)) {
    fprintf(stderr, "avd: genlmsg_put failed\n");
    nlmsg_free(msg);
    return -1;
  }

  NLA_PUT_U64(msg, AV_A_REQID, reqid);
  NLA_PUT_U8(msg, AV_A_VERDICT, verdict);
  if (rule_name && rule_name[0])
    NLA_PUT_STRING(msg, AV_A_RULE_NAME, rule_name);

  pthread_mutex_lock(&send_lock);
  ret = nl_send_auto(sock, msg);
  pthread_mutex_unlock(&send_lock);
  nlmsg_free(msg);

  if (ret < 0) {
    fprintf(stderr, "avd: failed to send verdict: %s\n", nl_geterror(ret));
    return -1;
  }
  return 0;

nla_put_failure:
  fprintf(stderr, "avd: NLA_PUT failed building verdict message\n");
  nlmsg_free(msg);
  return -1;
}

/* One rule file found in the rules directory. */
struct rule_file {
  char *path;
  bool skip; /* unreadable, or has compile errors */
};

static void rule_files_free(struct rule_file *files, size_t n) {
  for (size_t i = 0; i < n; i++)
    free(files[i].path);
  free(files);
}

/* Lists every *.yar or *.yara file in `dir`, in directory order. Returns 0,
 * or -1 (reported) with nothing left to free. */
static int rule_files_list(const char *dir, struct rule_file **files_out,
                           size_t *n_out) {
  struct rule_file *files = NULL;
  size_t n = 0, cap = 0;
  struct dirent *entry;
  DIR *d = opendir(dir);

  if (!d) {
    fprintf(stderr, "avd: could not open rules directory \"%s\": %s\n", dir,
            strerror(errno));
    return -1;
  }

  while ((entry = readdir(d)) != NULL) {
    size_t len = strlen(entry->d_name);
    size_t size = strlen(dir) + 1 + len + 1;
    bool is_yar = len >= 4 && !strcmp(entry->d_name + len - 4, ".yar");
    bool is_yara = len >= 5 && !strcmp(entry->d_name + len - 5, ".yara");
    char *path;

    if (!is_yar && !is_yara)
      continue;

    if (n == cap) {
      size_t ncap = cap ? cap * 2 : 64;
      struct rule_file *grown = realloc(files, ncap * sizeof(*files));

      if (!grown)
        goto oom;
      files = grown;
      cap = ncap;
    }
    /* Sized to fit, so the path is never cut short: one that is too long
     * for the kernel fails to open instead of naming another file. */
    path = malloc(size);
    if (!path)
      goto oom;
    snprintf(path, size, "%s/%s", dir, entry->d_name);
    files[n++] = (struct rule_file){.path = path};
  }
  closedir(d);
  *files_out = files;
  *n_out = n;
  return 0;

oom:
  fprintf(stderr, "avd: out of memory listing rules directory \"%s\"\n", dir);
  closedir(d);
  rule_files_free(files, n);
  return -1;
}

/*
 * Loads every *.yar or *.yara file in `dir`, compiles them together, and
 * stores the result in compiled_rules. Continues past individual file
 * compile errors (reporting them) rather than failing the whole daemon
 * over one bad rule file - a malformed rule shouldn't take detection
 * offline entirely.
 *
 * A YR_COMPILER is unusable once a file has had errors: the next
 * yr_compiler_add_file() or yr_compiler_get_rules() on it fails an assert()
 * inside libyara and aborts avd. So a bad file is marked, and the others are
 * compiled again from the start with a new compiler. Every restart marks one
 * more file, so this ends. Compiling each file on its own first would be
 * simpler but wrong: a rule may refer to a rule in another file.
 */
static int load_rules(const char *dir) {
  YR_COMPILER *compiler = NULL;
  struct rule_file *files = NULL;
  size_t n_files = 0, i;
  int loaded = 0;
  int total_errors = 0;
  int ret = -1;

  if (yr_initialize() != ERROR_SUCCESS) {
    fprintf(stderr, "avd: yr_initialize failed\n");
    return -1;
  }

  if (rule_files_list(dir, &files, &n_files) != 0) {
    yr_finalize();
    return -1;
  }

restart:
  if (yr_compiler_create(&compiler) != ERROR_SUCCESS) {
    fprintf(stderr, "avd: yr_compiler_create failed\n");
    compiler = NULL;
    goto out;
  }

  for (i = 0; i < n_files; i++) {
    FILE *fp;
    int errors;

    if (files[i].skip)
      continue;

    fp = fopen(files[i].path, "r");
    if (!fp) {
      fprintf(stderr, "avd: could not open rule file %s: %s\n", files[i].path,
              strerror(errno));
      files[i].skip = true;
      continue;
    }

    errors = yr_compiler_add_file(compiler, fp, NULL, files[i].path);
    fclose(fp);

    if (errors > 0) {
      fprintf(stderr, "avd: %d error(s) compiling %s - skipping\n", errors,
              files[i].path);
      total_errors += errors;
      files[i].skip = true;
      yr_compiler_destroy(compiler);
      compiler = NULL;
      goto restart;
    }
  }

  /* Only now is it certain which files are in. */
  for (i = 0; i < n_files; i++) {
    if (files[i].skip)
      continue;
    printf("avd: loaded rules from %s\n", files[i].path);
    loaded++;
  }

  if (loaded == 0)
    fprintf(stderr,
            "avd: no valid rule files loaded from \"%s\" - "
            "all scans will report clean\n",
            dir);
  if (total_errors > 0)
    fprintf(stderr,
            "avd: %d total compile error(s) across all rule "
            "files - continuing with whatever DID compile\n",
            total_errors);

  if (yr_compiler_get_rules(compiler, &compiled_rules) != ERROR_SUCCESS) {
    fprintf(stderr, "avd: yr_compiler_get_rules failed\n");
    goto out;
  }
  ret = 0; /* rules are now owned by compiled_rules */

out:
  if (compiler)
    yr_compiler_destroy(compiler);
  rule_files_free(files, n_files);
  if (ret != 0)
    yr_finalize();
  return ret;
}

/*
 * Loads the fuzzy-hash corpus from `path` (format: see
 * corpus/fuzzy_hashes.txt). Missing file or empty corpus is not fatal -
 * the daemon just won't have anything to fuzzy-match against, and logs
 * a warning once at startup rather than failing every scan silently.
 */
/*
 * Parses one raw corpus line of the shared "<hash>,<name>" format used
 * by both the ssdeep and TLSH corpus files. Mutates `line` in place
 * (strips the trailing newline, splits at the comma) and points
 * hash_part_out/name_part_out into it. `kind` ("fuzzy"/"TLSH") is
 * only used to label the malformed-line warning so callers stay
 * distinguishable in the log. Returns 1 with the out-params set on a
 * usable line, 0 to skip the line (comment/blank, or malformed -
 * already warned about in the latter case).
 */
static int parse_corpus_line(char *line, char **hash_part_out,
                             char **name_part_out, const char *kind) {
  char *comma;
  char *newline;

  /* strpbrk(), not strchr(line, '\n') alone: corpus files edited on
   * Windows can carry CRLF line endings, and stripping only '\n'
   * would leave a trailing '\r' stuck on name_part (and, for a
   * CRLF-only blank line, fail the blank-line check below since
   * line[0] would be '\r', not '\n' or '\0'). */
  newline = strpbrk(line, "\r\n");
  if (newline)
    *newline = '\0';

  if (line[0] == '#' || line[0] == '\0')
    return 0;

  comma = strchr(line, ',');
  if (!comma) {
    fprintf(stderr,
            "avd: skipping malformed %s corpus line "
            "(no comma): %s\n",
            kind, line);
    return 0;
  }
  *comma = '\0';
  if (line[0] == '\0' || comma[1] == '\0') {
    fprintf(stderr,
            "avd: skipping malformed %s corpus line "
            "(empty hash or name)\n",
            kind);
    return 0;
  }
  *hash_part_out = line;
  *name_part_out = comma + 1;
  return 1;
}

static int load_fuzzy_corpus(const char *path) {
  FILE *fp;
  char line[512];
  size_t capacity = 16;
  /* Stays true only while every loaded entry is the demo fixture
   * sample - any real entry clears it (see DEMO_FIXTURE_NAME). */
  int only_fixture = 1;

  fp = fopen(path, "r");
  if (!fp) {
    fprintf(stderr,
            "avd: could not open fuzzy corpus \"%s\": %s - "
            "fuzzy matching disabled\n",
            path, strerror(errno));
    return 0; /* not fatal - YARA rules still work without this */
  }

  fuzzy_corpus = malloc(capacity * sizeof(*fuzzy_corpus));
  if (!fuzzy_corpus) {
    fclose(fp);
    return -1;
  }

  while (fgets(line, sizeof(line), fp)) {
    char *hash_part, *name_part;

    if (!parse_corpus_line(line, &hash_part, &name_part, "fuzzy"))
      continue;
    /* Accept exactly what the scan path accepts: check_fuzzy_corpus()
     * scores entries with fuzzy_compare(), which returns -1 for a hash
     * it cannot parse (verified: garbage self-compares to -1 while a
     * valid "blocksize:part1:part2" signature self-compares to 100).
     * A stored unparseable entry could therefore never match anything
     * - it would just sit in the corpus silently matching nothing on
     * every scan. Reject it once, loudly, here instead. */
    if (fuzzy_compare(hash_part, hash_part) != 100) {
      fprintf(stderr,
              "avd: skipping malformed fuzzy corpus line "
              "(hash fails to parse): %s\n",
              name_part);
      continue;
    }

    if (fuzzy_corpus_count == capacity) {
      struct fuzzy_corpus_entry *grown;

      capacity *= 2;
      grown = realloc(fuzzy_corpus, capacity * sizeof(*fuzzy_corpus));
      if (!grown) {
        fclose(fp);
        return -1;
      }
      fuzzy_corpus = grown;
    }

    snprintf(fuzzy_corpus[fuzzy_corpus_count].hash,
             sizeof(fuzzy_corpus[fuzzy_corpus_count].hash), "%.*s",
             (int)sizeof(fuzzy_corpus[fuzzy_corpus_count].hash) - 1, hash_part);
    snprintf(fuzzy_corpus[fuzzy_corpus_count].name,
             sizeof(fuzzy_corpus[fuzzy_corpus_count].name), "%.*s",
             (int)sizeof(fuzzy_corpus[fuzzy_corpus_count].name) - 1, name_part);
    if (strcmp(name_part, DEMO_FIXTURE_NAME) != 0)
      only_fixture = 0;
    fuzzy_corpus_count++;
  }
  fclose(fp);

  if (fuzzy_corpus_count == 0)
    fprintf(stderr,
            "avd: fuzzy corpus \"%s\" loaded but empty - "
            "fuzzy matching will never trigger\n",
            path);
  else
    printf("avd: loaded %zu fuzzy hash(es) from %s\n", fuzzy_corpus_count,
           path);

  if (only_fixture && fuzzy_corpus_count > 0)
    fprintf(stderr,
            "avd: fuzzy corpus \"%s\" contains only the demo fixture "
            "sample - add real sample hashes before relying on fuzzy "
            "verdicts\n",
            path);

  return 0;
}

/*
 * Compares the already-open file `fd` against every entry in the
 * fuzzy corpus. On the best match at or above FUZZY_MATCH_THRESHOLD,
 * copies the corpus entry's name into name_out and the score into
 * score_out, returning 1. Returns 0 if nothing met the threshold (or
 * no corpus loaded), -1 on a hashing error.
 *
 * Takes `fd` rather than a path - see handle_scan_request()'s comment
 * on why the whole scan/quarantine sequence now reads through one fd
 * opened once at the top, instead of re-resolving a path string at
 * each step. Hashes via a dup()'d handle, same convention as
 * check_tlsh_corpus()/av_tlsh_hash_fd() - but unlike the
 * fuzzy_hash_file() this replaced (which explicitly seeks back to the
 * original position when done), that dup()'d handle is left wherever
 * the read loop stopped: dup()'d fds share the same underlying file
 * offset as the original, so `fd` itself is left there too. No
 * current caller relies on `fd`'s position surviving this call (every
 * one either re-seeks or closes it immediately after), but don't add
 * one that does without restoring the position first. Streamed
 * through libfuzzy's incremental fuzzy_update()/fuzzy_digest() API in
 * fixed-size chunks rather than handed to fuzzy_hash_file() directly -
 * see MAX_FUZZY_TLSH_FILE_SIZE's comment for why.
 */
/* Shared size gate for check_fuzzy_corpus()/check_tlsh_corpus() - see
 * MAX_FUZZY_TLSH_FILE_SIZE's comment for why this exists. Returns
 * true if `fd` is small enough to fuzzy/TLSH-hash; on fstat() failure
 * fails open (returns true) so a stat error alone doesn't disable
 * these checks for otherwise-normal files, matching this codebase's
 * general fail-open stance on inconclusive information.
 *
 * A REJECT-ONLY gate - callers must still read up to the fixed
 * MAX_FUZZY_TLSH_FILE_SIZE cap themselves (not whatever size this
 * check happened to measure). An earlier version of this function
 * also reported the measured size back to check_fuzzy_corpus() to
 * size its read buffer exactly; that size became the actual read
 * bound instead of just an accept/reject threshold, which under-hashed
 * a file that grew after this fstat() (hashing a stale, truncated
 * snapshot instead of current content) and produced a bogus empty-file
 * digest whenever st_size raced to 0 - worse than the unbounded
 * fuzzy_hash_file() this cap replaced. Streaming through a fixed
 * buffer (see check_fuzzy_corpus()) already made that size-hint
 * unnecessary for memory reasons, so it's gone entirely now - both
 * callers just read-to-EOF-or-MAX_FUZZY_TLSH_FILE_SIZE, exactly like
 * av_tlsh_hash_fd(). */
static bool fuzzy_tlsh_size_ok(int fd, const char *label) {
  struct stat st;

  /* Fail closed: an fstat() failure on an fd we already opened
   * successfully means something is wrong (not a legitimate "file is
   * small enough" case), so skip the hash rather than let it through
   * unbounded - same stance as this function's own over-cap rejection
   * just below. */
  if (fstat(fd, &st) != 0) {
    fprintf(stderr, "avd: skipping %s hash - fstat failed: %s\n", label,
            strerror(errno));
    return false;
  }
  if (st.st_size > (off_t)MAX_FUZZY_TLSH_FILE_SIZE) {
    fprintf(stderr,
            "avd: skipping %s hash - file is %lld bytes, over the %d cap\n",
            label, (long long)st.st_size, MAX_FUZZY_TLSH_FILE_SIZE);
    return false;
  }
  return true;
}

static int check_fuzzy_corpus(int fd, char *name_out, size_t name_out_len,
                              int *score_out) {
  char file_hash[FUZZY_MAX_RESULT];
  int best_score = -1;
  size_t best_idx = 0;
  size_t i;
  int dup_fd;
  unsigned char buf[65536];
  size_t total = 0;
  ssize_t n;
  struct fuzzy_state *state;
  int hash_ret;

  if (fuzzy_corpus_count == 0)
    return 0;
  if (!fuzzy_tlsh_size_ok(fd, "fuzzy"))
    return 0;

  dup_fd = dup(fd);
  if (dup_fd < 0)
    return -1;
  if (lseek(dup_fd, 0, SEEK_SET) < 0) {
    close(dup_fd);
    return -1;
  }

  state = fuzzy_new();
  if (!state) {
    close(dup_fd);
    return -1;
  }

  /* Stream at most MAX_FUZZY_TLSH_FILE_SIZE bytes through a fixed-size
   * buffer and libfuzzy's incremental fuzzy_update()/fuzzy_digest()
   * API - constant memory regardless of the cap, same shape as
   * av_tlsh_hash_fd()'s own 64KB-buffer loop in tlsh_shim.c, and the
   * same fixed bound check_tlsh_corpus() passes it (not whatever size
   * fuzzy_tlsh_size_ok() happened to measure a moment earlier - see
   * that function's comment for why reading to a stale measured size
   * instead of this fixed cap was itself a bug). An earlier version of
   * this loop instead read one malloc()'d `want`-sized snapshot before
   * calling fuzzy_hash_buf() on it - correct, but with 8 concurrent
   * scan workers and a cap up to 256MB, that traded the worker-thread-
   * time exhaustion this cap exists to fix for a ~2GB daemon-memory
   * exhaustion vector instead. Bounding the read itself (rather than
   * the buffer size) keeps the same concurrent-growth protection - the
   * loop still can never consume more than the cap - without ever
   * holding more than one 64KB chunk at a time. */
  while (total < MAX_FUZZY_TLSH_FILE_SIZE) {
    size_t chunk = sizeof(buf);

    if (MAX_FUZZY_TLSH_FILE_SIZE - total < chunk)
      chunk = MAX_FUZZY_TLSH_FILE_SIZE - total;

    n = read(dup_fd, buf, chunk);
    if (n == 0)
      break;
    if (n < 0) {
      if (errno == EINTR)
        continue;
      fuzzy_free(state);
      close(dup_fd);
      return -1;
    }
    if (fuzzy_update(state, buf, (size_t)n) != 0) {
      fuzzy_free(state);
      close(dup_fd);
      return -1;
    }
    total += (size_t)n;
  }
  close(dup_fd);

  hash_ret = fuzzy_digest(state, file_hash, 0);
  fuzzy_free(state);

  if (hash_ret != 0)
    return -1;

  for (i = 0; i < fuzzy_corpus_count; i++) {
    int score = fuzzy_compare(file_hash, fuzzy_corpus[i].hash);

    if (score > best_score) {
      best_score = score;
      best_idx = i;
    }
  }

  if (best_score >= FUZZY_MATCH_THRESHOLD) {
    snprintf(name_out, name_out_len, "%s", fuzzy_corpus[best_idx].name);
    *score_out = best_score;
    return 1;
  }

  return 0;
}

/*
 * Startup regression guard for the hand-ported TLSH implementation
 * (tlsh_core.c/tlsh_shim.c - see that port's own top comment: "any
 * transcription error here would silently produce plausible-looking
 * but wrong hashes for every input, not a crash"). Hashes the exact
 * same fixed input vector as tests/test_tlsh_core.sh's "kat_a.txt"
 * known-answer test (three repeated lines of pangram text, byte-for-
 * byte identical - the expected digest below is the same
 * oracle-generated value that test hardcodes) and asserts the result
 * still matches. That test only runs in CI/manual dev runs; this
 * makes the same check self-contained in the actual shipped daemon,
 * so a corrupted/bit-rotted build still catches the failure at
 * startup instead of shipping silently-wrong verdicts. Uses
 * memfd_create() rather than a real temp file - no filesystem
 * dependency (writable /tmp, disk space, cleanup) for what is purely
 * an in-memory known-input check. Returns 0 if the digest matches, -1
 * otherwise (caller should treat -1 as fatal - see its call site in
 * main()).
 */
static int av_tlsh_selftest(void) {
  static const char vector[] =
      "The quick brown fox jumps over the lazy dog. Pack my box with five "
      "dozen liquor jugs. How vexingly quick daft zebras jump! The five "
      "boxing wizards jump quickly. Sphinx of black quartz, judge my "
      "vow.\n"
      "The quick brown fox jumps over the lazy dog. Pack my box with five "
      "dozen liquor jugs. How vexingly quick daft zebras jump! The five "
      "boxing wizards jump quickly. Sphinx of black quartz, judge my "
      "vow.\n"
      "The quick brown fox jumps over the lazy dog. Pack my box with five "
      "dozen liquor jugs. How vexingly quick daft zebras jump! The five "
      "boxing wizards jump quickly. Sphinx of black quartz, judge my "
      "vow.\n";
  static const char expected_hash[] =
      "6DF023C4F665119516E9040C435E7572D1EC8A045313F63050745183205C1734CF06B5";
  int fd;
  char hash[AV_TLSH_HASH_BUFSZ];
  int ret;
  bool ok;
  size_t off = 0;
  const size_t vector_len = sizeof(vector) - 1;

  fd = memfd_create("av-tlsh-selftest", MFD_CLOEXEC);
  if (fd < 0) {
    fprintf(stderr, "avd: TLSH self-test: memfd_create failed: %s\n",
            strerror(errno));
    return -1;
  }

  /* Plain retry-on-partial-write loop, not write_all() (defined much
   * later in this file, alongside the control-socket code it's
   * otherwise only used by) - a memfd write of under 1KB always
   * completes in one call in practice, but looping costs nothing and
   * avoids depending on a short write never happening. */
  while (off < vector_len) {
    ssize_t n = write(fd, vector + off, vector_len - off);

    if (n < 0) {
      if (errno == EINTR)
        continue;
      fprintf(stderr, "avd: TLSH self-test: could not write test vector: %s\n",
              strerror(errno));
      close(fd);
      return -1;
    }
    off += (size_t)n;
  }
  lseek(fd, 0, SEEK_SET);

  ret = av_tlsh_hash_fd(fd, hash, sizeof(hash), (size_t)-1);
  close(fd);

  ok = (ret == 0 && strcmp(hash, expected_hash) == 0);
  if (!ok) {
    fprintf(stderr,
            "avd: TLSH self-test FAILED (ret=%d, got=%s, expected=%s) - "
            "the TLSH port may be corrupted; refusing to start\n",
            ret, ret == 0 ? hash : "(none)", expected_hash);
    return -1;
  }

  return 0;
}

/*
 * Loads the TLSH corpus from `path` (format: see
 * corpus/tlsh_hashes.txt - identical shape to fuzzy_hashes.txt:
 * <hex_hash>,<name> per line). Same not-fatal-if-missing stance as
 * load_fuzzy_corpus() and the same reasoning.
 */
static int load_tlsh_corpus(const char *path) {
  FILE *fp;
  char line[512];
  size_t capacity = 16;
  size_t hash_maxlen = av_tlsh_hash_maxlen();
  /* Same demo-fixture tracking as load_fuzzy_corpus() - see
   * DEMO_FIXTURE_NAME. */
  int only_fixture = 1;

  /* AV_TLSH_HASH_BUFSZ's comment promises this holds; check it rather
   * than trust it silently drifting true forever if either constant
   * ever changes without the other. */
  if (hash_maxlen + 1 > AV_TLSH_HASH_BUFSZ) {
    fprintf(stderr,
            "avd: BUG: AV_TLSH_HASH_BUFSZ (%d) is smaller than "
            "av_tlsh_hash_maxlen()+1 (%zu) - aborting rather than risk "
            "silently truncating TLSH hashes\n",
            AV_TLSH_HASH_BUFSZ, hash_maxlen + 1);
    return -1;
  }

  fp = fopen(path, "r");
  if (!fp) {
    fprintf(stderr,
            "avd: could not open TLSH corpus \"%s\": %s - "
            "TLSH matching disabled\n",
            path, strerror(errno));
    return 0; /* not fatal - everything else still works without this */
  }

  tlsh_corpus = malloc(capacity * sizeof(*tlsh_corpus));
  if (!tlsh_corpus) {
    fclose(fp);
    return -1;
  }

  while (fgets(line, sizeof(line), fp)) {
    char *hash_part, *name_part;

    if (!parse_corpus_line(line, &hash_part, &name_part, "TLSH"))
      continue;

    /* Accept exactly what the scan path accepts: av_tlsh_diff() parses
     * via tlsh_from_hex() (exactly av_tlsh_hash_maxlen() hex chars,
     * case-insensitive, no "T1" prefix) and returns -1 on anything
     * else, while a self-diff of a well-formed hash is always 0.
     * Gating here rejects a typo'd entry once, loudly at startup,
     * instead of storing it and having check_tlsh_corpus() silently
     * skip it on every scan. This subsumes the old oversized-only
     * length check - an overlong hash fails the parse the same way. */
    if (av_tlsh_diff(hash_part, hash_part) != 0) {
      fprintf(stderr,
              "avd: skipping malformed TLSH corpus line "
              "(hash is not a %zu-char hex digest): %s\n",
              hash_maxlen, name_part);
      continue;
    }

    if (tlsh_corpus_count == capacity) {
      struct tlsh_corpus_entry *grown;

      capacity *= 2;
      grown = realloc(tlsh_corpus, capacity * sizeof(*tlsh_corpus));
      if (!grown) {
        fclose(fp);
        return -1;
      }
      tlsh_corpus = grown;
    }

    snprintf(tlsh_corpus[tlsh_corpus_count].hash,
             sizeof(tlsh_corpus[tlsh_corpus_count].hash), "%.*s",
             (int)sizeof(tlsh_corpus[tlsh_corpus_count].hash) - 1, hash_part);
    snprintf(tlsh_corpus[tlsh_corpus_count].name,
             sizeof(tlsh_corpus[tlsh_corpus_count].name), "%.*s",
             (int)sizeof(tlsh_corpus[tlsh_corpus_count].name) - 1, name_part);
    if (strcmp(name_part, DEMO_FIXTURE_NAME) != 0)
      only_fixture = 0;
    tlsh_corpus_count++;
  }
  fclose(fp);

  if (tlsh_corpus_count == 0)
    fprintf(stderr,
            "avd: TLSH corpus \"%s\" loaded but empty - "
            "TLSH matching will never trigger\n",
            path);
  else
    printf("avd: loaded %zu TLSH hash(es) from %s\n", tlsh_corpus_count, path);

  if (only_fixture && tlsh_corpus_count > 0)
    fprintf(stderr,
            "avd: TLSH corpus \"%s\" contains only the demo fixture "
            "sample - add real sample hashes before relying on TLSH "
            "verdicts\n",
            path);

  return 0;
}

/*
 * Compares the already-open file `fd` against every entry in the TLSH
 * corpus. On the best (LOWEST - see TLSH_MATCH_MAX_DIFF's comment on
 * why this is the opposite direction from check_fuzzy_corpus()) diff
 * at or under TLSH_MATCH_MAX_DIFF, copies the corpus entry's name
 * into name_out and the diff into diff_out, returning 1. Returns 0 if
 * nothing met the threshold, no corpus loaded, OR the file simply
 * didn't have enough data for TLSH to produce a hash at all (-2 from
 * av_tlsh_hash_fd() - an expected, common, non-error outcome for
 * short files, NOT the same thing as a real hashing failure; treating
 * it as an error here used to make handle_scan_request() log a
 * spurious "TLSH hash ... failed" line for every small file scanned).
 * Returns -1 on an actual hashing error (I/O failure, or a hash that
 * somehow didn't fit the buffer - see av_tlsh_hash_fd()'s own -1/-3
 * distinction in tlsh_shim.h, both collapsed to -1 here since callers
 * only need "don't trust this result" either way). Same fd/dup()
 * convention as check_fuzzy_corpus() - see av_tlsh_hash_fd()'s own
 * comment in tlsh_shim.h.
 */
static int check_tlsh_corpus(int fd, char *name_out, size_t name_out_len,
                             int *diff_out) {
  char file_hash[AV_TLSH_HASH_BUFSZ];
  int best_diff = -1;
  size_t best_idx = 0;
  size_t i;
  int dup_fd;
  int hash_ret;

  if (tlsh_corpus_count == 0)
    return 0;
  if (!fuzzy_tlsh_size_ok(fd, "TLSH"))
    return 0;

  dup_fd = dup(fd);
  if (dup_fd < 0)
    return -1;

  /* max_len backstops fuzzy_tlsh_size_ok()'s earlier fstat()-based
   * check against a file that keeps growing after that check ran -
   * the read loop inside av_tlsh_hash_fd() itself now can never
   * consume more than MAX_FUZZY_TLSH_FILE_SIZE bytes regardless of
   * how much more data shows up concurrently. */
  hash_ret = av_tlsh_hash_fd(dup_fd, file_hash, sizeof(file_hash),
                             MAX_FUZZY_TLSH_FILE_SIZE);
  close(dup_fd);

  if (hash_ret == -2)
    return 0; /* too short/insufficiently diverse - not an error */
  if (hash_ret != 0)
    return -1;

  for (i = 0; i < tlsh_corpus_count; i++) {
    int diff = av_tlsh_diff(file_hash, tlsh_corpus[i].hash);

    if (diff < 0)
      continue; /* malformed corpus entry - skip, don't abort the scan */
    if (best_diff < 0 || diff < best_diff) {
      best_diff = diff;
      best_idx = i;
    }
  }

  if (best_diff >= 0 && best_diff <= TLSH_MATCH_MAX_DIFF) {
    snprintf(name_out, name_out_len, "%s", tlsh_corpus[best_idx].name);
    *diff_out = best_diff;
    return 1;
  }

  return 0;
}

struct yara_match_ctx {
  int matched;
  int match_count;
  int score;            /* sum of every matched rule's `weight` meta - see
                         * MALICIOUS_SCORE_THRESHOLD above */
  int override_matched; /* v1.0.0-merge: true if any matched rule
                         * carries `override = true` - convicts
                         * regardless of aggregate score. See
                         * elf_analysis.yar's header comment for
                         * why only a small, carefully-chosen set
                         * of rules get this. */
  char rule_name[AV_RULE_NAME_MAXLEN + 1]; /* comma-joined, truncated to fit */
};

static int yara_callback(YR_SCAN_CONTEXT *context, int message,
                         void *message_data, void *user_data) {
  struct yara_match_ctx *ctx = (struct yara_match_ctx *)user_data;

  (void)context;

  if (message == CALLBACK_MSG_RULE_MATCHING) {
    YR_RULE *rule = (YR_RULE *)message_data;
    YR_META *meta;
    size_t used = strlen(ctx->rule_name);
    size_t remaining = sizeof(ctx->rule_name) - used;

    ctx->matched = 1;
    ctx->match_count++;

    /* Every rule in the .yar files under rules/ carries a `weight` meta; a rule
     * missing one contributes 0 rather than crashing or silently
     * auto-convicting - fail toward "needs corroboration", not
     * toward "convict on anything". */
    yr_rule_metas_foreach(rule, meta) {
      if (meta->type == META_TYPE_INTEGER &&
          strcmp(meta->identifier, "weight") == 0) {
        ctx->score += (int)meta->integer;
      }
      if (meta->type == META_TYPE_BOOLEAN && meta->integer &&
          strcmp(meta->identifier, "override") == 0) {
        ctx->override_matched = 1;
      }
    }

    /* Collect every matching rule rather than stopping at the
     * first - with related rules (e.g. Imports_Ptrace and the
     * compound Multiple_Suspicious_Imports both matching the same
     * file), aborting early could hide the more meaningful
     * compound match behind a low-confidence single-API one. */
    if (remaining > 1) {
      snprintf(ctx->rule_name + used, remaining, "%s%s", used > 0 ? "," : "",
               rule->identifier);
    }
    return CALLBACK_CONTINUE;
  }

  return CALLBACK_CONTINUE;
}

/*
 * Records one completed scan into the ring buffer described by struct
 * verdict_record above. Called exactly once, from perform_scan()'s
 * single exit path, so every scan - kernel-triggered or on-demand,
 * clean or malicious, YARA/fuzzy/TLSH/no-rules-loaded - gets an entry.
 */
static void record_verdict_history(uint32_t pid, uid_t uid, const char *path,
                                    const char *sha256_hex, uint8_t verdict,
                                    const char *rule_name, int score,
                                    bool on_demand) {
  struct verdict_record *rec;

  pthread_mutex_lock(&verdict_history_lock);
  rec = &verdict_history[verdict_history_next];
  rec->id = verdict_history_next_id++;
  rec->timestamp = time(NULL);
  rec->pid = pid;
  rec->uid = uid;
  snprintf(rec->path, sizeof(rec->path), "%s", path ? path : "");
  snprintf(rec->sha256_hex, sizeof(rec->sha256_hex), "%s",
           sha256_hex ? sha256_hex : "");
  rec->verdict = verdict;
  snprintf(rec->rule_name, sizeof(rec->rule_name), "%s",
           rule_name ? rule_name : "");
  rec->score = score;
  rec->on_demand = on_demand;

  verdict_history_next = (verdict_history_next + 1) % AVD_VERDICT_HISTORY_MAX;
  if (verdict_history_count < AVD_VERDICT_HISTORY_MAX)
    verdict_history_count++;
  pthread_mutex_unlock(&verdict_history_lock);
}

/* Sidecar names. New sidecars are written as "<entry>.meta2" and hold
 * percent-escaped ORIGINAL_PATH/RULE_NAME (plus an ENCODING=pct1 line).
 * The suffix differs from the legacy ".meta" on purpose: an older avd,
 * started on a store that already holds new-format records (a rollback),
 * looks for "<entry>.meta", finds nothing, and treats the entry as having
 * no metadata - root-only in listings, refused for restore - instead of
 * misreading escaped text as a restore destination or splitting an
 * over-long line into forged KEY= records. Legacy ".meta" files are still
 * read (never percent-decoded) so entries quarantined before this change
 * keep working. */
#define QUARANTINE_META_SUFFIX ".meta2"
#define QUARANTINE_META_LEGACY_SUFFIX ".meta"

/*
 * One ORIGINAL_UID= / ORIGINAL_GID= value. Before #317 the writer used
 * "%d" on an (int) cast, so an ID above INT_MAX was stored as its
 * negative image (3000000000 -> "-1294967296"); it writes "%u" now. Both
 * forms map back to the same ID. Rejects an empty or non-numeric value,
 * trailing garbage, anything outside 32 bits, and -1 / 4294967295, which
 * fchown() would take as "leave unchanged".
 */
static bool parse_meta_id(const char *s, unsigned int *out) {
  _Static_assert(sizeof(uid_t) == sizeof(unsigned int) &&
                     sizeof(gid_t) == sizeof(unsigned int),
                 "sidecar IDs are 32-bit");
  char *end;

  errno = 0;
  if (s[0] == '-') {
    long long v;

    if (s[1] < '0' || s[1] > '9')
      return false;
    v = strtoll(s, &end, 10);
    if (errno || *end != '\0' || v < INT_MIN || v > -2)
      return false;
    *out = (unsigned int)(int)v;
    return true;
  }
  if (s[0] < '0' || s[0] > '9')
    return false;
  {
    unsigned long long v = strtoull(s, &end, 10);

    if (errno || *end != '\0' || v >= UINT_MAX)
      return false;
    *out = (unsigned int)v;
  }
  return true;
}

/*
 * Parses one quarantine sidecar file (see write_quarantine_meta()) into
 * `out`. Returns 0 on success, -1 if the file couldn't be opened or had
 * no ORIGINAL_PATH= line (the one field restore/list genuinely can't
 * proceed without). Unrecognized lines are ignored rather than treated
 * as an error - forward compatible with new fields added later.
 */
static int read_quarantine_meta(const char *meta_path,
                                struct quarantine_meta *out) {
  FILE *f = fopen(meta_path, "r");
  /* Sized for the percent-escaped ORIGINAL_PATH (up to 3x PATH_MAX, see
   * wire_escape.h) plus the "KEY=" prefix and newline. A smaller buffer
   * would let fgets() split one long line in two, and the second half -
   * whose start the filename's author controls - would then be parsed as
   * a fresh "KEY=value" line (field injection into the sidecar). */
  char line[PATH_MAX * WIRE_ESCAPE_MAX_EXPANSION + 64];
  /* The two free-text fields are held raw until the whole file has been
   * read: whether to percent-decode them depends on the ENCODING= marker,
   * which is not guaranteed to precede them in a hand-edited or legacy
   * file. Sized for the escaped maximum, then decoded into the (smaller)
   * struct fields. */
  char raw_path[PATH_MAX * WIRE_ESCAPE_MAX_EXPANSION + 1] = "";
  char raw_rule[AV_RULE_NAME_MAXLEN * WIRE_ESCAPE_MAX_EXPANSION + 4] = "";
  int encoded = 0;
  int unterminated = 0; /* last line had no trailing newline */

  if (!f)
    return -1;

  memset(out, 0, sizeof(*out));
  out->original_mode = 0600; /* sane fallback if ORIGINAL_MODE is
                              * missing or unparseable */

  while (fgets(line, sizeof(line), f)) {
    size_t len = strlen(line);

    if (len > 0 && line[len - 1] == '\n') {
      line[--len] = '\0';
    } else if (!feof(f)) {
      /* Over-long line even for the escaped maximum: not something
       * write_quarantine_meta() produces. Refuse the whole sidecar
       * rather than parse a fragment as if it were a line. */
      fclose(f);
      return -1;
    } else {
      /* Final line without a newline. write_quarantine_meta() ends
       * every line with one, so for a marked sidecar this means the
       * write was cut short (crash/ENOSPC) and the value may be a
       * truncated prefix - rejected after the loop. Legacy sidecars
       * keep their old lenient handling. */
      unterminated = 1;
    }

    /* "%.*s" with an explicit precision, not a bare "%s" - `line` is a
     * PATH_MAX+64 stack buffer whose actual content length gcc can't
     * bound at compile time, so a bare "%s" into these smaller fixed
     * struct fields trips -Wformat-truncation. Same pattern already
     * used by load_fuzzy_corpus()/load_tlsh_corpus() above for the
     * identical reason. */
    /* Only sidecars carrying "ENCODING=pct1" hold percent-escaped
     * values (see write_quarantine_meta()); an unmarked, legacy sidecar
     * stores the raw path, which may legitimately contain a literal
     * "%41" and must stay literal - decoding it would point a privileged
     * restore at a different destination. */
    if (!strncmp(line, "ENCODING=", 9))
      encoded = !strcmp(line + 9, "pct1");
    else if (!strncmp(line, "ORIGINAL_PATH=", 14))
      snprintf(raw_path, sizeof(raw_path), "%.*s",
               (int)sizeof(raw_path) - 1, line + 14);
    else if (!strncmp(line, "ORIGINAL_MODE=", 14)) {
      char *end;
      unsigned long v;

      if (line[14] >= '0' && line[14] <= '7') {
        v = strtoul(line + 14, &end, 8);
        if (end != line + 14 && *end == '\0' && v <= 07777)
          out->original_mode = (mode_t)v;
      }
    } else if (!strncmp(line, "ORIGINAL_UID=", 13)) {
      /* A rejected ID keeps the zeroed default: only root lists the
       * entry, and restore leaves it root-owned (what the quarantine
       * copy already is) rather than guessing an owner. */
      unsigned int id;

      if (parse_meta_id(line + 13, &id))
        out->original_uid = (uid_t)id;
    } else if (!strncmp(line, "ORIGINAL_GID=", 13)) {
      unsigned int id;

      if (parse_meta_id(line + 13, &id))
        out->original_gid = (gid_t)id;
    } else if (!strncmp(line, "TIMESTAMP=", 10)) {
      char *end;
      long long v;

      if (line[10] == '-' || (line[10] >= '0' && line[10] <= '9')) {
        errno = 0;
        v = strtoll(line + 10, &end, 10);
        if (!errno && end != line + 10 && *end == '\0' &&
            (long long)(time_t)v == v)
          out->timestamp = (time_t)v;
      }
    } else if (!strncmp(line, "RULE_NAME=", 10))
      snprintf(raw_rule, sizeof(raw_rule), "%.*s",
               (int)sizeof(raw_rule) - 1, line + 10);
    else if (!strncmp(line, "SHA256=", 7))
      snprintf(out->sha256_hex, sizeof(out->sha256_hex), "%.*s",
               (int)sizeof(out->sha256_hex) - 1, line + 7);
  }
  fclose(f);

  /* A truncated pct1 record could name a shortened restore destination
   * that RENAME_NOREPLACE would not catch. Fail closed. */
  if (encoded && unterminated)
    return -1;

  /* Decode BEFORE truncating into the struct field: the escaped form is
   * up to 3x the raw value, so truncating first could split a "%XX"
   * triplet and leave literal escape junk at the tail. */
  if (encoded) {
    wire_unescape(raw_path);
    wire_unescape(raw_rule);
  }
  snprintf(out->original_path, sizeof(out->original_path), "%.*s",
           (int)sizeof(out->original_path) - 1, raw_path);
  snprintf(out->rule_name, sizeof(out->rule_name), "%.*s",
           (int)sizeof(out->rule_name) - 1, raw_rule);

  if (out->original_path[0] == '\0')
    return -1;

  return 0;
}

/* What restore_owner_and_mode() did: the mode it meant to set, and the errno
 * of each call that failed (0 if it did not). */
struct restore_outcome {
  mode_t mode;
  int chown_errno, chmod_errno;
};

/*
 * Give a file restore has just moved out of quarantine, open as `qfd`, back
 * its recorded owner and mode. Owner first, then mode: chown()
 * clears set-uid on a regular file, and set-gid whenever group-exec is set,
 * whatever the caller holds (chown_common() always asks for ATTR_KILL_SUID),
 * so applying the mode first silently lost those bits on every restore.
 *
 * After a failed fchown() the mode is still set: the file keeps whatever
 * owner it has - root, when the quarantine had to copy rather than link it.
 * Its set-uid/set-gid bits are then NOT put back, which would turn a user's
 * set-uid file into a set-uid-root one. Returns -1 if either call fails. */
static int restore_owner_and_mode(int qfd, const struct quarantine_meta *meta,
                                  struct restore_outcome *out) {
  out->mode = meta->original_mode & 07777;
  out->chown_errno = out->chmod_errno = 0;
  if (fchown(qfd, meta->original_uid, meta->original_gid) != 0) {
    out->chown_errno = errno;
    out->mode &= ~(mode_t)(S_ISUID | S_ISGID);
  }
  if (fchmod(qfd, out->mode) != 0) {
    out->chmod_errno = errno;
  }
  return out->chown_errno || out->chmod_errno ? -1 : 0;
}

/* Logs what restore_owner_and_mode() could not do. Called with the inode no
 * longer held, so that logging keeps no scan waiting. `esc_dest` is the
 * quarantine entry, escaped. */
static void log_restore_outcome(int qfd, const struct quarantine_meta *meta,
                                const char *esc_dest,
                                const struct restore_outcome *out) {
  /* Escaped for the log only: the name may hold CR/LF. */
  char esc_orig[PATH_MAX * WIRE_ESCAPE_MAX_EXPANSION];
  struct stat st;

  if (wire_escape(meta->original_path, esc_orig, sizeof(esc_orig)) != 0)
    snprintf(esc_orig, sizeof(esc_orig), "?");
  if (out->chown_errno)
    fprintf(stderr,
            "avd: quarantine restore: \"%s\" was moved back to \"%s\", but "
            "setting its owner to %u:%u failed: %s (set it by hand; "
            "set-uid/set-gid withheld; metadata kept in quarantine)\n",
            esc_dest, esc_orig, (unsigned)meta->original_uid,
            (unsigned)meta->original_gid, strerror(out->chown_errno));
  if (out->chmod_errno) {
    /* The mode to set by hand is this one, not the sidecar's, which may have
     * set-uid/set-gid bits that were withheld. */
    fprintf(stderr,
            "avd: quarantine restore: \"%s\" was moved back to \"%s\", but "
            "setting its mode failed: %s (set it to %04o by hand; metadata "
            "kept in quarantine)\n",
            esc_dest, esc_orig, strerror(out->chmod_errno),
            (unsigned)out->mode);
    return;
  }
  /* fchmod() reports success but clears set-gid by itself when avd is not
   * in the file's group and lacks CAP_FSETID, which the shipped unit does
   * not grant. Say so rather than restore it silently changed. */
  if ((out->mode & S_ISGID) && fstat(qfd, &st) == 0 &&
      (st.st_mode & 07777) == (out->mode & ~(mode_t)S_ISGID))
    fprintf(stderr,
            "avd: quarantine restore: \"%s\" restored with mode %04o, not "
            "%04o (set-gid for a group avd is not in needs CAP_FSETID)\n",
            esc_orig, (unsigned)(st.st_mode & 07777), (unsigned)out->mode);
}

/* Reads the sidecar belonging to the quarantine entry at `entry_path`
 * ("<dir>/<id>.quarantined"): the new ".meta2" if present, otherwise the
 * legacy ".meta". A ".meta2" that exists but is unreadable or corrupt
 * does NOT fall back to ".meta" - fail closed, same as a missing sidecar.
 * Truncation of the composed name also fails closed. */
static int read_quarantine_meta_for(const char *entry_path,
                                    struct quarantine_meta *out) {
  char p[PATH_MAX * 2 + 16];
  int n = snprintf(p, sizeof(p), "%s" QUARANTINE_META_SUFFIX, entry_path);

  if (n < 0 || (size_t)n >= sizeof(p))
    return -1;
  {
    /* lstat(), not access(): access() also fails for an entry that exists
     * but cannot be resolved (a self-referential symlink gives ELOOP),
     * and that must NOT be mistaken for "no .meta2" - only a definite
     * ENOENT selects the legacy name. */
    struct stat st;

    if (lstat(p, &st) == 0)
      return read_quarantine_meta(p, out);
    /* ENAMETOOLONG is a definite "absent" too: a ".meta2" name beyond
     * the filename limit cannot exist as a directory entry, and an older
     * entry whose ".quarantined" name is 250..254 bytes still has a
     * ".meta" that fits (the producer allowed it before ".meta2"). Any
     * other error (ELOOP, EACCES, EIO...) is an entry we cannot rule out:
     * fail closed. */
    if (errno != ENOENT && errno != ENAMETOOLONG)
      return -1;
  }
  n = snprintf(p, sizeof(p), "%s" QUARANTINE_META_LEGACY_SUFFIX, entry_path);
  if (n < 0 || (size_t)n >= sizeof(p))
    return -1;
  return read_quarantine_meta(p, out);
}

/* Removes both sidecar spellings for the quarantine entry at `entry_path`
 * (best effort): the current ".meta2" and a legacy ".meta". */
static void unlink_quarantine_meta(const char *entry_path) {
  char p[PATH_MAX * 2 + 16];

  if (snprintf(p, sizeof(p), "%s" QUARANTINE_META_SUFFIX, entry_path) <
      (int)sizeof(p))
    unlink(p);
  if (snprintf(p, sizeof(p), "%s" QUARANTINE_META_LEGACY_SUFFIX, entry_path) <
      (int)sizeof(p))
    unlink(p);
}

/*
 * Writes the sidecar `<dest>.meta` next to a quarantined file, called
 * from quarantine_file() before that function chmod's the quarantine
 * copy to 0000 - see quarantine_file()'s own comment for why this has
 * to happen first. `orig_st` (may be NULL if the pre-quarantine fstat()
 * failed) supplies the mode/uid/gid to restore later; without it,
 * restore falls back to 0600/root:root rather than failing outright.
 *
 * ORIGINAL_PATH is written LAST and has no field after it - Linux
 * filenames may legally contain a literal newline (never NUL or '/'),
 * which would otherwise let a pathological path corrupt whatever line
 * came after it when this file is read back with fgets(). Putting it
 * last means that edge case can only truncate the path itself on
 * restore, never a different field - the same kind of narrow,
 * documented limitation as avctl's save/load format (see do_save()'s
 * comment in avctl.c for the equivalent caveat there).
 */
static int write_quarantine_meta(int qdirfd, const char *name,
                                 const struct stat *orig_st,
                                 const char *orig_path, const char *rule_name,
                                 const char *sha256_hex) {
  /* PATH_MAX + 8, not PATH_MAX - `name` is itself a PATH_MAX buffer
   * (quarantine_file()'s "<pid>_<nanotime>_<base>.quarantined"), so
   * appending ".meta" needs headroom beyond it for gcc's
   * -Wformat-truncation to prove this can't overflow (same margin
   * avctl.c's do_save() uses for its own "%s.tmp" append). */
  char meta_name[PATH_MAX + 8];
  char esc_path[sizeof(((struct quarantine_meta *)0)->original_path) *
                WIRE_ESCAPE_MAX_EXPANSION + 1];
  char esc_rule[sizeof(((struct quarantine_meta *)0)->rule_name) *
                WIRE_ESCAPE_MAX_EXPANSION + 1];
  FILE *f;
  int mfd;
  int mn;

  /* Fail closed on truncation: a silently-truncated meta name would
   * attach the sidecar to the wrong file with no error, leaving a
   * quarantine entry unrestorable. `name` holds no '/' (quarantine_file()
   * builds it from fixed fields plus a basename), so the openat() below
   * cannot leave the pinned directory - refuse rather than rely on the
   * caller if that ever stops holding. */
  if (strchr(name, '/') != NULL)
    return -1;
  mn = snprintf(meta_name, sizeof(meta_name), "%s" QUARANTINE_META_SUFFIX, name);
  if (mn < 0 || (size_t)mn >= sizeof(meta_name))
    return -1;
  /* O_EXCL|O_NOFOLLOW, not fopen("w"): name itself is an
   * unpredictable pid+nanotime name (see quarantine_file()), so a
   * planted symlink here is impractical - but fopen() would still
   * follow one if it ever existed, and O_EXCL also turns a
   * same-nanosecond collision into a loud failure instead of a
   * silent clobber. Best-effort either way (caller logs, quarantine
   * itself still stands). */
  mfd = openat(qdirfd, meta_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
               0600);
  if (mfd < 0)
    return -1;
  f = fdopen(mfd, "w");
  if (!f) {
    close(mfd);
    unlinkat(qdirfd, meta_name, 0);
    return -1;
  }

  /* The sidecar is a line-oriented key=value file, and its fields later
   * feed the tab/newline-framed control rows. A newline in orig_path
   * would make fgets() in read_quarantine_meta() truncate ORIGINAL_PATH
   * (restoring to the wrong location), and a tab/newline would break
   * the rows built from it (#59). Linux filenames may contain both, so
   * the two free-text fields are percent-escaped (see wire_escape.h)
   * instead of rejected: such a file stays restorable. The buffers are
   * 3x (WIRE_ESCAPE_MAX_EXPANSION), so escaping cannot truncate; a -1
   * still fails the sidecar write rather than record a half-escaped
   * path. sha256 is hex, never escaped, so a stray CR/LF there is
   * still refused. */
  if (sha256_hex && strpbrk(sha256_hex, "\r\n")) {
    fclose(f);
    unlinkat(qdirfd, meta_name, 0);
    return -1;
  }
  if (wire_escape(orig_path ? orig_path : "", esc_path, sizeof(esc_path)) != 0 ||
      wire_escape(rule_name ? rule_name : "", esc_rule, sizeof(esc_rule)) != 0) {
    fclose(f);
    unlinkat(qdirfd, meta_name, 0);
    return -1;
  }

  if (fprintf(f, "ENCODING=pct1\n") < 0 ||
      fprintf(f, "ORIGINAL_MODE=%o\n", orig_st ? (orig_st->st_mode & 07777) : 0600) < 0 ||
      fprintf(f, "ORIGINAL_UID=%u\n",
              orig_st ? (unsigned int)orig_st->st_uid : 0u) < 0 ||
      fprintf(f, "ORIGINAL_GID=%u\n",
              orig_st ? (unsigned int)orig_st->st_gid : 0u) < 0 ||
      fprintf(f, "TIMESTAMP=%lld\n", (long long)time(NULL)) < 0 ||
      fprintf(f, "RULE_NAME=%s\n", esc_rule) < 0 ||
      fprintf(f, "SHA256=%s\n", sha256_hex ? sha256_hex : "") < 0 ||
      fprintf(f, "ORIGINAL_PATH=%s\n", esc_path) < 0) {
    /* fclose() to avoid leaking mfd, then drop the partial sidecar so
     * a later restore never reads a truncated meta file as valid. */
    fclose(f);
    unlinkat(qdirfd, meta_name, 0);
    return -1;
  }

  if (fclose(f) != 0) {
    unlinkat(qdirfd, meta_name, 0);
    return -1;
  }
  return 0;
}

/* True when `path` carries an extended POSIX access ACL, or when that
 * cannot be ruled out. With an ACL present, stat() reports the ACL mask
 * as the group bits, so a root:root directory can look like a plain 0775
 * while a named user or group in the ACL can still replace entries in
 * it. A trivial ACL is not stored as an xattr, so "no xattr" means the
 * mode bits are the whole story. Fails closed: any error other than
 * "no such attribute" or "no xattr support" counts as an ACL. */
static bool dir_has_posix_acl(const char *path) {
  if (lgetxattr(path, "system.posix_acl_access", NULL, 0) >= 0)
    return true;
  return !(errno == ENODATA || errno == ENOTSUP);
}

/* Trust policy for one existing path component: lstat (never stat, so
 * a symlink is seen rather than followed), must be a real directory
 * owned by the daemon's own euid (avd runs as root, so in practice uid
 * 0) or by root, with no group/other write access unless the sticky
 * bit excuses it when allow_sticky_ww is set - see
 * dir_hierarchy_trusted() for how the flag differs between final and
 * ancestor components).
 *
 * One further exception, for ANCESTORS only (is_ancestor): group-write
 * is tolerated on a directory owned by uid 0 AND gid 0 (other-write is
 * never tolerated this way). Stock Fedora 43 Cloud ships "/" as
 * drwxrwxr-x root:root (image-builder umask 0002), and without this
 * avd cannot start its control socket or quarantine there. It relies
 * on Linux's convention that gid 0 has no non-root members, so
 * group-write by gid 0 is root-equivalent. That assumption does NOT
 * hold on BSD (gid 0 is wheel) or in OpenShift-style containers
 * (arbitrary non-root uids with primary gid 0); avd is Linux/systemd
 * only, and anything that targets such an environment must revisit
 * this. The exception is also withheld when the directory has an
 * extended POSIX ACL (dir_has_posix_acl()), since an ACL can grant a
 * non-root user write access without any non-root member of gid 0. The
 * final component (socket parent, quarantine dir) never gets
 * the exception. Returns 0 if trusted, -1 (error printed) otherwise. */
static int trust_one_component(const char *label, const char *comp,
                               bool allow_sticky_ww, bool is_ancestor) {
  struct stat st;
  uid_t euid = geteuid();

  if (lstat(comp, &st) != 0) {
    fprintf(stderr, "avd: %s \"%s\" vanished: %s\n", label, comp,
            strerror(errno));
    return -1;
  }
  if (S_ISLNK(st.st_mode)) {
    fprintf(stderr, "avd: %s \"%s\" is a symlink - refusing to follow it\n",
            label, comp);
    return -1;
  }
  if (!S_ISDIR(st.st_mode)) {
    fprintf(stderr, "avd: %s \"%s\" exists but is not a directory\n", label,
            comp);
    return -1;
  }
  if (st.st_uid != euid && st.st_uid != 0) {
    fprintf(stderr,
            "avd: %s \"%s\" is owned by uid %d - refusing to use a directory an unprivileged user controls\n",
            label, comp, (int)st.st_uid);
    return -1;
  }
  if ((st.st_mode & (S_IWGRP | S_IWOTH)) &&
      (!allow_sticky_ww || !(st.st_mode & S_ISVTX)) &&
      !(is_ancestor && (st.st_mode & (S_IWGRP | S_IWOTH)) == S_IWGRP &&
        st.st_uid == 0 && st.st_gid == 0 && !dir_has_posix_acl(comp))) {
    fprintf(stderr,
            "avd: %s \"%s\" is writable by other users%s - refusing to use a directory other users can modify\n",
            label, comp,
            allow_sticky_ww ? " without the sticky bit" : "");
    return -1;
  }
  return 0;
}

/* Full-hierarchy version of the trust gate: validating only the final
 * component leaves a gap - a writable non-sticky ancestor lets an
 * unprivileged user rename a root-owned mode-0755 directory after the
 * check (e.g. attacker-owned /tmp/attacker replaced wholesale, taking
 * /tmp/attacker/socket-parent with it), and every later path-based op
 * (bind/chmod by path, quarantine renames) re-resolves through the
 * swapped ancestor. So every ancestor from / down is checked with the
 * same ownership/symlink rules, shallow to deep: a symlinked ancestor
 * fails before anything beneath it is even examined (deeper prefixes
 * are never resolved through it), and an attacker-owned or
 * attacker-writable one fails on its own terms. Ancestors allow the
 * sticky exception unconditionally: a sticky ancestor (like /tmp
 * itself) cannot be renamed by non-owners, and without the exception
 * no chain beneath /tmp could ever validate - including the test
 * suite's throwaway dirs. The FINAL component uses allow_sticky_ww:
 * false keeps it strictly unshared (the quarantine dir - no group or
 * other write at all, so nobody else can even plant fake entries
 * there), true additionally permits a sticky-shared final dir (the
 * socket parent - a sticky socket dir is safe because only the entry
 * owner can touch the socket, and every socket op re-verifies it).
 * (".." and "." segments need no special handling: neither can be a
 * symlink, and each literal prefix is still lstat'd for
 * ownership/mode.) Applied on every path - including after a
 * successful mkdir(), whose fresh directory is ours but whose
 * ancestors merely allowed its creation (root can mkdir inside an
 * attacker-owned tree just as easily as anywhere else). Once the
 * whole chain is trusted, no unprivileged user can modify any of it -
 * which is also what closes the check-then-use gap without pinned fds
 * for every later operation: the window remains in theory, but there
 * is nobody left who is both unprivileged and able to write through
 * it. Returns 0 if the whole chain is trusted, -1 otherwise. */
static int dir_hierarchy_trusted(const char *label, const char *dir,
                                 bool allow_sticky_ww) {
  char buf[PATH_MAX];
  size_t len, i;
  int sn;

  if (!dir[0] || dir[0] != '/') {
    fprintf(stderr, "avd: %s \"%s\" must be an absolute path\n", label,
            dir);
    return -1;
  }
  sn = snprintf(buf, sizeof(buf), "%s", dir);
  if (sn < 0 || (size_t)sn >= sizeof(buf)) {
    fprintf(stderr, "avd: %s path too long: \"%s\"\n", label, dir);
    return -1;
  }
  /* Strip trailing slashes so "/a/b/" checks "/a/b" (root "/" keeps
   * its own slash). */
  len = strlen(buf);
  while (len > 1 && buf[len - 1] == '/')
    buf[--len] = '\0';
  /* "/" itself is an ancestor of everything: sticky-tolerant, like
   * all non-final components. (In practice root-owned 555/755.) */
  if (len == 1) {
    /* The directory IS "/": it is the final component, so it gets the
     * caller's policy and never the ancestor exception (a socket in
     * "/" with "/" group-writable must stay refused). */
    return trust_one_component(label, "/", allow_sticky_ww, false);
  }
  if (trust_one_component(label, "/", true, true) != 0)
    return -1;
  /* Every deeper prefix ending at a component boundary, shallow
   * first. Consecutive slashes yield empty segments, skipped. The
   * boundary at i == len is the final component and gets the
   * caller's allow_sticky_ww; anything before it is an ancestor. */
  for (i = 1; i <= len; i++) {
    if (buf[i] == '/' || buf[i] == '\0') {
      char saved;
      bool is_final = (i == len);
      int r;

      if (i == 1 || buf[i - 1] == '/')
        continue; /* leading or doubled slash: no new component */
      saved = buf[i];
      buf[i] = '\0';
      r = trust_one_component(label, buf,
                              is_final ? allow_sticky_ww : true,
                              !is_final);
      buf[i] = saved;
      if (r != 0)
        return -1;
    }
  }
  return 0;
}

static int open_quarantine_dir(void) {
  int dirfd;
  struct stat st;

  if (mkdir(quarantine_dir, 0700) != 0 && errno != EEXIST) {
    fprintf(stderr, "avd: could not create quarantine dir \"%s\": %s\n",
            quarantine_dir, strerror(errno));
    return -1;
  }
  /* mkdir() tolerating EEXIST must not treat "a symlink to /etc"
   * the same as "the directory already exists": an attacker who
   * pre-creates a symlink at quarantine_dir before avd starts would
   * otherwise redirect every quarantine write through it. And the
   * check runs after a successful mkdir() too: a fresh directory is
   * ours, but the ancestors that allowed its creation may still be
   * attacker-controlled (root can mkdir inside an attacker-owned tree
   * just as easily as anywhere else - an attacker-owned ancestor can
   * rename our new directory away afterwards). The full chain - not
   * just the final component - is validated, so no unprivileged user
   * can modify any of it. */
  if (dir_hierarchy_trusted("quarantine dir", quarantine_dir, false) != 0)
    return -1;
  /* Then pin it (#231): every later step goes through this fd, so the
   * directory that was just validated and the one written to are the
   * same open file description. The chain check above already makes an
   * ancestor swap unreachable for an unprivileged user; this removes the
   * check-then-use gap between the two outright instead of relying on
   * the chain staying trusted. O_NOFOLLOW plus the fstat() recheck
   * refuse a final component that turned into a symlink or changed
   * hands in between. */
  dirfd = open(quarantine_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (dirfd < 0) {
    fprintf(stderr, "avd: could not open quarantine dir \"%s\": %s\n",
            quarantine_dir, strerror(errno));
    return -1;
  }
  if (fstat(dirfd, &st) != 0 || !S_ISDIR(st.st_mode) ||
      (st.st_uid != geteuid() && st.st_uid != 0) ||
      (st.st_mode & (S_IWGRP | S_IWOTH))) {
    fprintf(stderr,
            "avd: quarantine dir \"%s\" failed identity recheck after open - refusing\n",
            quarantine_dir);
    close(dirfd);
    return -1;
  }
  return dirfd;
}

/* Fallback for quarantine_file()'s linkat() failing - see that
 * function's comment for the two real cases this covers (EXDEV:
 * quarantine dir on a different filesystem; ENOENT: the source's
 * link count already hit zero, e.g. an unlink()-then-replace race
 * rather than a rename()-away one - linkat(fd, "", ..., AT_EMPTY_PATH)
 * cannot resurrect a fully unlinked inode even though the fd itself
 * is still perfectly valid). Copies the already-open `fd`'s content
 * into `name` inside the pinned quarantine directory `dirfd`, reading
 * through `fd` rather than re-opening a path, so
 * this copy step itself reads the exact file that was scanned,
 * regardless of anything that may have happened to its original path
 * since - and regardless of which of the two cases above triggered
 * it. Does NOT unlink the original; the caller does that separately
 * once, since removing-by-path is the one operation here that still
 * has to re-resolve a path name and can't be done purely through `fd`
 * (see quarantine_file()'s identity re-check that guards it). */
static int copy_fd_to_at(int fd, int dirfd, const char *name) {
  int out_fd;
  char buf[65536];
  ssize_t n;
  int ret = 0;
  /* errno at the failure point: close()/unlinkat() below may clobber it,
   * but the caller logs strerror(errno) right after we return (see the
   * copy-fallback branch in quarantine_file()), so restore this before
   * returning -1. */
  int saved_errno = 0;

  if (lseek(fd, 0, SEEK_SET) < 0)
    return -1;

  out_fd = openat(dirfd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW |
                                O_CLOEXEC,
                  0600);
  if (out_fd < 0)
    return -1;

  for (;;) {
    /* EINTR is not a real I/O error (avd installs signal handlers) —
     * retry the read rather than aborting the copy. */
    do {
      n = read(fd, buf, sizeof(buf));
    } while (n < 0 && errno == EINTR);
    if (n == 0)
      break;
    if (n < 0) {
      saved_errno = errno;
      ret = -1;
      break;
    }
    /* Regular file: resume the remainder, same write_all() pattern as
     * the control-socket path. */
    {
      size_t off = 0;
      while (off < (size_t)n) {
        ssize_t w = write(out_fd, buf + off, (size_t)n - off);
        if (w < 0) {
          if (errno == EINTR)
            continue;
          saved_errno = errno;
          ret = -1;
          break;
        }
        /* Same no-progress guard as control_request()'s write loop in
         * avctl.c: a zero-byte write would otherwise spin forever.
         * Set EIO explicitly — a 0 return leaves errno untouched,
         * so without this the caller would log a stale strerror. */
        if (w == 0) {
          saved_errno = EIO;
          ret = -1;
          break;
        }
        off += (size_t)w;
      }
      if (ret != 0)
        break;
    }
  }
  if (n < 0)
    ret = -1;

  /* Persist the copy before handing it back: a crash between close()
   * and a later read must not surface a truncated quarantine file as
   * intact. EINTR is retryable (avd's signal handlers don't use
   * SA_RESTART); anything else is fatal. */
  if (ret == 0) {
    int r;
    do {
      r = fsync(out_fd);
    } while (r != 0 && errno == EINTR);
    if (r != 0) {
      saved_errno = errno;
      ret = -1;
    }
  }

  close(out_fd);

  if (ret != 0) {
    unlinkat(dirfd, name, 0); /* best-effort cleanup of the partial copy */
    /* Restore the failure-point errno clobbered by close()/unlinkat(). */
    if (saved_errno != 0)
      errno = saved_errno;
  }

  return ret;
}

/*
 * Removes quarantine_file()'s original at `path`, but only while that
 * name still refers to the inode `want` describes (the fstat() of the
 * scanned fd). Returns 0 once it is removed, 1 when refused because the
 * name is gone or now refers to another file, and -1 with errno set
 * on any other failure.
 *
 * unlink() has no fd form, so this pins the parent directory instead:
 * the identity check (fstatat) and the removal (unlinkat) both go
 * through one O_PATH dirfd. Swapping any directory on `path` for a
 * symlink, before or after the open(), can then only make the check
 * fail. It can never send the unlink somewhere else. A path-based
 * lstat()+unlink() pair could not promise that. Each call walked the
 * whole path again, so an ancestor swapped in between let root remove
 * a same-named file in an attacker-chosen directory (#231).
 *
 * What is left is a swap of the final name inside that one pinned
 * directory, between fstatat() and unlinkat(). Only a user who can
 * write to that directory can do that. They can only put in a file
 * they could already link or rename there, and could therefore remove
 * themselves: protected_hardlinks and the sticky bit stop them using
 * anyone else's. Flags 0 never removes a directory.
 */
static int unlink_original_pinned(const char *path, const struct stat *want) {
  char dir[PATH_MAX];
  const char *slash = strrchr(path, '/');
  const char *base;
  struct stat st;
  int dirfd;
  int rc;
  int saved_errno;

  if (!slash) {
    strcpy(dir, ".");
    base = path;
  } else {
    size_t len = slash == path ? 1 : (size_t)(slash - path);

    if (len >= sizeof(dir)) {
      errno = ENAMETOOLONG;
      return -1;
    }
    memcpy(dir, path, len);
    dir[len] = '\0';
    base = slash + 1;
  }
  if (!*base || !strcmp(base, ".") || !strcmp(base, "..")) {
    errno = EINVAL;
    return -1;
  }

  dirfd = open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC);
  if (dirfd < 0)
    return errno == ENOENT || errno == ENOTDIR ? 1 : -1;

  if (fstatat(dirfd, base, &st, AT_SYMLINK_NOFOLLOW) != 0) {
    saved_errno = errno;
    close(dirfd);
    if (saved_errno == ENOENT)
      return 1;
    errno = saved_errno;
    return -1;
  }
  if (st.st_dev != want->st_dev || st.st_ino != want->st_ino) {
    close(dirfd);
    return 1;
  }

  rc = unlinkat(dirfd, base, 0);
  saved_errno = errno;
  close(dirfd);
  errno = saved_errno;
  return rc == 0 ? 0 : -1;
}

/*
 * Moves the already-open file `fd` into the quarantine directory and
 * chmod's it to 0000 (unreadable/unwritable/unexecutable by anyone,
 * including root without an explicit chmod back - a deliberate speed
 * bump against accidental re-execution, not real access control).
 * `path` is used for the destination's basename and log messages, and
 * for one narrow unlink described below - it does NOT drive identity
 * for the quarantine copy itself. Logs the outcome either way; a
 * quarantine failure does NOT block the verdict already being sent
 * back to the kernel for the kill.
 *
 * `fd` was opened once at the very top of handle_scan_request(),
 * before scanning even began, and has been read from (never
 * re-opened by path) for every step since - see that function's
 * comment. The quarantine copy is created via linkat(fd, "", ...,
 * AT_EMPTY_PATH) - this creates a new directory entry pointing at
 * fd's underlying inode DIRECTLY, without re-walking `path`, so it's
 * immune to the swap-the-path race the previous, path-only version of
 * this function could only narrow (lstat/rename gap, double-swap)
 * rather than close: there's nothing left here to swap out from under
 * an fd-identified link. This is the "more complete fix" that
 * function's comment used to point at as a follow-up.
 *
 * NOTE: a plain rename() through /proc/self/fd/N looks like it should
 * do the same thing and was tried first - it doesn't. Verified
 * empirically: it always fails with EXDEV, because the kernel treats
 * the source as living on procfs itself for the cross-device check
 * rather than transparently resolving to the real file's actual
 * filesystem. linkat()+AT_EMPTY_PATH is the primitive that actually
 * targets the fd's real inode.
 *
 * linkat() can fail for reasons that have nothing to do with a swap -
 * same-filesystem-only like any hardlink (EXDEV if the quarantine dir
 * is elsewhere), and it cannot resurrect a fully unlinked inode
 * (ENOENT once `fd`'s link count hits zero - a real, not just
 * theoretical, case: an unlink()-then-replace race hits this, a
 * rename()-away-then-replace race doesn't, and an attacker doesn't
 * owe us a choice between the two). copy_fd_to_at() below is the
 * fallback for any such failure, still reading through `fd` rather
 * than `path` either way. Once the quarantine copy exists (by
 * whichever route), removing the ORIGINAL is the one step left that
 * still goes by name - unlink() has no fd-based equivalent. It goes
 * through unlink_original_pinned(), which checks the fd's identity and
 * unlinks through the same pinned parent dirfd, so a directory swapped
 * on `path` cannot redirect it. A mismatch only means the original
 * wasn't also cleaned up from its old location, never that the wrong
 * content got quarantined or a different file got removed.
 *
 * `rule_name`/`sha256_hex` (may be NULL/empty) are passed through only
 * for write_quarantine_meta()'s sidecar - purely informational, no
 * effect on the quarantine/unlink logic itself.
 */
static void quarantine_file(int fd, const char *path, const char *rule_name,
                            const char *sha256_hex) {
  /* Called through quarantine_scanned(), which holds fd's inode. */
  /* `name` is the entry created through the pinned quarantine dirfd
   * (link/copy/sidecar/chmod/cleanup all go through it, #231); `dest`
   * is the same entry as a full path, for log messages only. */
  char dest[PATH_MAX];
  char name[PATH_MAX];
  char safe_base[PATH_MAX];
  const char *base;
  struct timespec ts;
  struct stat fd_st;
  struct stat orig_st;
  bool have_orig_st;
  bool linked;
  struct quarantine_hold copy_hold;
  int qdirfd;

  qdirfd = open_quarantine_dir();
  if (qdirfd < 0)
    return;

  /* Captured before linkat()/fchmodat() below - once linkat() succeeds,
   * `name` is a second directory entry for fd's SAME inode (a
   * hardlink, not a copy), so fchmodat(qdirfd, name, 0000) further down would
   * otherwise also be the last read of the original's own mode. This
   * is the one place in this function that needs the pre-quarantine
   * permissions, for write_quarantine_meta()'s restore record - not to
   * be confused with the fd_st fstat() later on, which is a distinct,
   * unrelated identity recheck immediately before the original's
   * unlink().
   *
   * If an earlier scan already locked this inode down (another hard link,
   * or an fd opened before that), this reads 0000. It is recorded as is:
   * an owner's own chmod 0000 looks the same, so taking the mode from the
   * earlier entry could grant more on restore than the file had. */
  have_orig_st = (fstat(fd, &orig_st) == 0);

  base = strrchr(path, '/');
  base = base ? base + 1 : path;
  /* The basename becomes part of the quarantine id, which clients send
   * back as "QUARANTINE RESTORE/DELETE <id>" on a newline-framed
   * request line - so an id holding a control byte (tab/newline, legal
   * in a Linux filename) could be listed but never acted on. Neutralise
   * control bytes in the id; the true path lives in the sidecar's
   * ORIGINAL_PATH, so nothing is lost. */
  {
    size_t bi;
    size_t bl = strnlen(base, sizeof(safe_base) - 1);

    /* Cap the basename so "<pid>_<nanotime>_<base>.quarantined.meta2"
     * still fits one filename component (NAME_MAX): the sidecar suffix
     * is longer than the old ".meta", so an uncapped long basename would
     * quarantine fine but fail ENAMETOOLONG on the sidecar and leave the
     * entry unrestorable. The full original path is kept in the sidecar. */
    {
      /* "<pid>_<sec><nsec9>_": pid (<=10 digits) + '_' + sec (<=20) +
       * 9 nsec digits + '_' is under 48 bytes with room to spare. */
      const size_t prefix_max = 48;
      size_t room = NAME_MAX - prefix_max - strlen(".quarantined") -
                    strlen(QUARANTINE_META_SUFFIX);

      if (bl > room) {
        bl = room;
        /* Do not end the id inside a multibyte UTF-8 sequence: base[bl]
         * is the first dropped byte, so while it is a continuation byte
         * the cut is mid-character. avctl echoes the id and the GUI
         * validates that output as UTF-8, so a split character would
         * report a failure for an action that succeeded. Only lowers
         * bl, so the .meta2 reserve still holds. */
        while (bl > 0 && ((unsigned char)base[bl] & 0xC0) == 0x80)
          bl--;
      }
    }
    for (bi = 0; bi < bl; bi++) {
      unsigned char c = (unsigned char)base[bi];
      safe_base[bi] = (c < 0x20 || c == 0x7f) ? '_' : (char)c;
    }
    safe_base[bl] = '\0';
  }

  /* <pid>_<nanotime>_<base> rather than <epoch>_<base>: two files
   * with the same basename quarantined within the same wall-clock
   * second used to collide on this name, and the second link/copy
   * silently clobbered the first (avd is single-threaded today, but
   * this shouldn't quietly break if that ever changes). PID plus a
   * monotonic-clock nanosecond reading is unique per call even if
   * two quarantines land in the same second. */
  clock_gettime(CLOCK_MONOTONIC, &ts);
  /* Fail closed on truncation: a silently-truncated name would quarantine
   * into the wrong directory entry with no error. `base` is
   * attacker-influenced (the scanned file's own basename), so both the
   * dirfd-relative name and the full display path are checked. */
  {
    int nn = snprintf(name, sizeof(name), "%d_%ld%09ld_%s.quarantined",
                      (int)getpid(), (long)ts.tv_sec, ts.tv_nsec, safe_base);
    int dn;

    if (nn < 0 || (size_t)nn >= sizeof(name)) {
      fprintf(stderr, "avd: quarantine destination name would truncate - refusing\n");
      close(qdirfd);
      return;
    }
    dn = snprintf(dest, sizeof(dest), "%s/%s", quarantine_dir, name);
    if (dn < 0 || (size_t)dn >= sizeof(dest)) {
      fprintf(stderr, "avd: quarantine destination path would truncate - refusing\n");
      close(qdirfd);
      return;
    }
    /* `name` holds no '/' (fixed fields plus `base`, and a basename by
     * construction contains none), so the *at() calls below cannot
     * leave the pinned directory no matter what `base` held. */
  }

  /* Through the pinned dirfd, not AT_FDCWD with a full path: the
   * directory open_quarantine_dir() validated and the one entered here
   * are the same open file description. */
  linked = (linkat(fd, "", qdirfd, name, AT_EMPTY_PATH) == 0);
  if (!linked) {
    /* Fall back to the fd-based copy on ANY linkat failure, not just
     * EXDEV - see copy_fd_to_at()'s comment for why ENOENT (source fully
     * unlinked, not just renamed away) is an equally real case here,
     * and the copy is correct regardless of which one triggered it. */
    int linkat_errno = errno;

    if (copy_fd_to_at(fd, qdirfd, name) != 0) {
      fprintf(stderr,
              "avd: quarantine failed for \"%s\": linkat: %s; copy "
              "fallback: %s\n",
              path, strerror(linkat_errno), strerror(errno));
      close(qdirfd);
      return;
    }
  }

  /* The caller holds fd's inode, and a copy is a new one. Hold it too, until
   * it is locked down: the sidecar makes it restorable, and a restore could
   * otherwise move it out before the fchmodat(). No restore can know this
   * entry yet, so this waits only if the fstatat() fails, and then only for
   * a restore's short hold. If even that takes too long, drop the copy. */
  if (!linked) {
    struct stat copy_st;

    if (!quarantine_inode_lock(
            &copy_hold,
            fstatat(qdirfd, name, &copy_st, AT_SYMLINK_NOFOLLOW) == 0
                ? &copy_st
                : NULL,
            false)) {
      log_not_quarantined(path);
      unlinkat(qdirfd, name, 0);
      close(qdirfd);
      return;
    }
  }

  /* Sidecar metadata written before the fchmodat(..., 0000) below, and
   * before the original is touched at all - the whole point of this
   * file is to survive even if a later step here fails, so the
   * quarantine stays restorable. Best-effort: a metadata write failure
   * is logged but doesn't abort the quarantine itself - an
   * unrestorable-by-GUI quarantine is still a successful quarantine,
   * same "logging failure isn't a quarantine failure" stance as
   * everywhere else in this function. */
  if (write_quarantine_meta(qdirfd, name, have_orig_st ? &orig_st : NULL,
                            path, rule_name, sha256_hex) != 0)
    fprintf(stderr,
            "avd: could not write quarantine metadata for \"%s\" - restore "
            "via avctl will not be possible for this file\n",
            dest);

  /* Lock down the quarantine copy before touching the original at
   * all - this is what matters for "can this be re-executed". A
   * failed chmod means the copy is sitting there with whatever mode
   * the original had (potentially world-readable/executable), so
   * stop here rather than also removing the original: that would
   * trade a file we know the location and permissions of for one at
   * an unpredictable quarantine path that's LESS locked down, not
   * more. Best-effort remove the half-secured copy and leave the
   * original in place - a worse but at least contained outcome for
   * this specific (essentially unreachable in practice: this is a
   * freshly-created file we just opened successfully) failure. */
  if (fchmodat(qdirfd, name, 0000, 0) != 0) {
    fprintf(stderr, "avd: quarantined \"%s\" to \"%s\" but chmod failed: %s "
            "- leaving the original in place rather than removing it "
            "without a locked-down copy to show for it\n",
            path, dest, strerror(errno));
    unlinkat(qdirfd, name, 0);
    if (!linked)
      quarantine_inode_unlock(&copy_hold);
    close(qdirfd);
    return;
  }
  if (!linked)
    quarantine_inode_unlock(&copy_hold);

  /* Unlike the initial fd open at the top of handle_scan_request()
   * (which fails open on an inconclusive lstat - see that function's
   * comment), this fstat() is the immediate-pre-unlink recheck, and
   * gets the strict treatment: refuse rather than proceed if it
   * fails, matching this function's own stance everywhere else in
   * this recheck (a mismatch below also refuses). fstat() on our own
   * valid, already-successfully-read fd failing here would be
   * essentially unreachable in practice, but "essentially
   * unreachable" is exactly when failing closed instead of open costs
   * nothing and buys real margin. */
  if (fstat(fd, &fd_st) != 0) {
    fprintf(stderr,
            "avd: quarantined \"%s\" to \"%s\", but refusing to remove the "
            "original - fstat on our own fd failed unexpectedly: %s\n",
            path, dest, strerror(errno));
    close(qdirfd);
    return;
  }

  /* Removal is the one step here that has to go by name. It goes
   * through a pinned parent dirfd and re-checks the fd's identity there
   * - see unlink_original_pinned(). A mismatch means only that the
   * original is not also removed from its old location; the
   * quarantine copy above came from the fd either way. */
  switch (unlink_original_pinned(path, &fd_st)) {
  case 0:
    printf("avd: QUARANTINED \"%s\" -> \"%s\"%s\n", path, dest,
           linked ? "" : " (copy fallback)");
    break;
  case 1:
    fprintf(stderr,
            "avd: quarantined \"%s\" to \"%s\", but refusing to remove "
            "the original - path now resolves to a different file "
            "(possible symlink swap); remove it manually if "
            "appropriate\n",
            path, dest);
    break;
  default:
    fprintf(stderr, "avd: unlink of original \"%s\" failed: %s\n", path,
            strerror(errno));
    break;
  }
  close(qdirfd);
}

/* A scan's quarantine step: quarantine_file() with fd's inode held, so it
 * cannot overlap a restore of the same file. A network or FUSE filesystem
 * can fail fstat() on an open fd; the file is still quarantined then, with
 * every restore held off instead of just its own. If a restore has stalled
 * with the file, it is left where it is, so that the verdict is not late. */
static void quarantine_scanned(int fd, const char *path, const char *rule_name,
                               const char *sha256_hex) {
  struct quarantine_hold hold;
  struct stat st;

  if (!quarantine_inode_lock(&hold, fstat(fd, &st) == 0 ? &st : NULL,
                             false)) {
    log_not_quarantined(path);
    return;
  }
  quarantine_file(fd, path, rule_name, sha256_hex);
  quarantine_inode_unlock(&hold);
}

/* ---- fanotify exec-permission enforcement: shared state (#176) ----
 *
 * Phase 2 of #102. With AVD_FANOTIFY=1, avd holds every exec on a
 * marked local filesystem (FAN_OPEN_EXEC_PERM) until it has a verdict,
 * and answers FAN_DENY for a malicious image - prevention, where the
 * kernel module's bprm_check kprobe can only kill after the fact. The
 * kprobe stays loaded as the fallback detector for when avd is down.
 * The listener itself lives further down (fan_listener_main()); this
 * block is the state perform_scan() and handle_scan_request() consult,
 * so it has to be declared before them. */

/* Set once in main() before any thread starts, read-only after (same
 * reasoning as avd_scan_threads). fan_active is true only once
 * fanotify_init() and at least one filesystem mark succeeded; it is
 * atomic because the listener clears it again if it has to give the
 * group up (fan_disable()) while workers are running. fan_fd is only
 * ever closed under fan_pending_lock once threads exist, and is -1
 * from then on. */
static bool fan_enabled; /* AVD_FANOTIFY=1 */
static bool privsep_requested; /* AVD_PRIVSEP=1, see privsep_start() */
static atomic_bool fan_active;
static int fan_fd = -1;
static int avd_fan_timeout_ms;
#define AVD_FAN_TIMEOUT_MS_DEFAULT ((SCAN_TIMEOUT_SECS + 1) * 1000)
#define AVD_FAN_TIMEOUT_MS_MIN 100
#define AVD_FAN_TIMEOUT_MS_MAX 60000

/* Counters for STATUS, under metrics_lock like the scan metrics. */
static uint64_t fan_events_total;
static uint64_t fan_cache_hits;
static uint64_t fan_cache_misses; /* pre-exec lookups that needed a scan */
static uint64_t fan_denied;
static uint64_t fan_fallbacks; /* answered by policy, not by a verdict */

/* SHA-256 snapshot of /proc/kernel_av_signatures, sorted by hex for
 * bsearch(). Replaced wholesale by fan_sigs_refresh() (listener thread)
 * under the write lock; perform_scan() reads it under the read lock
 * from any worker. Empty unless fanotify enforcement is active. */
#define AVD_SIG_NAME_LEN 64 /* AV_SIG_NAME_LEN in av/sigtable.h */
struct fan_sig {
  char hex[65];
  char name[AVD_SIG_NAME_LEN];
};
static struct fan_sig *fan_sigs;
static size_t fan_sig_count;
static pthread_rwlock_t fan_sig_lock = PTHREAD_RWLOCK_INITIALIZER;

static int fan_sig_cmp(const void *a, const void *b) {
  return strcmp(((const struct fan_sig *)a)->hex,
                ((const struct fan_sig *)b)->hex);
}

static bool fan_sig_lookup(const char *sha256_hex, char *name_out,
                           size_t name_out_len) {
  struct fan_sig key;
  const struct fan_sig *hit = NULL;

  if (strlen(sha256_hex) != 64)
    return false;
  memcpy(key.hex, sha256_hex, sizeof(key.hex));
  pthread_rwlock_rdlock(&fan_sig_lock);
  if (fan_sig_count)
    hit = bsearch(&key, fan_sigs, fan_sig_count, sizeof(*fan_sigs),
                  fan_sig_cmp);
  if (hit)
    snprintf(name_out, name_out_len, "%s", hit->name);
  pthread_rwlock_unlock(&fan_sig_lock);
  return hit != NULL;
}

/* Verdict cache, so /bin/sh isn't run through YARA on every exec.
 * Direct-mapped on (dev, ino); an entry only answers for the exact
 * (size, mtime, ctime) it was scanned at. ctime is the change cookie:
 * userspace can set mtime back with utimensat() but cannot set ctime,
 * and every write, truncate, chmod or rename-over bumps it.
 *
 * A bump is only visible if it lands in a later timestamp tick than
 * the ctime we cached. Multigrain timestamps (6.13+, ext4/xfs/btrfs/
 * tmpfs) guarantee that once the file has been fstat()ed, but older
 * kernels and other filesystems do not: a same-size rewrite inside one
 * coarse tick (~1-4 ms, or the filesystem's own granularity) would keep
 * the key and be served the stale verdict. So a verdict is only stored
 * once the file has settled - its ctime was more than
 * FAN_CACHE_SETTLE_SECS old when the event arrived, before any of the
 * scanned bytes were read. Every later change then gets a ctime in a
 * newer tick, whatever the kernel. A freshly written file is rescanned
 * on each exec until it settles.
 *
 * `gen` ties each entry to the signature snapshot it was judged
 * against: fan_sigs_refresh() bumps fan_cache_gen whenever the
 * sigtable content changes, which invalidates every entry at once, so
 * an `avctl sig add` takes effect on already-cached files. */
#define FAN_CACHE_SLOTS 4096
/* Above the coarsest ctime granularity of a markable local filesystem
 * (2 s on the FAT family) plus a tick of slack. */
#define FAN_CACHE_SETTLE_SECS 3
struct fan_cache_entry {
  bool valid;
  uint64_t gen;
  dev_t dev;
  ino_t ino;
  off_t size;
  struct timespec mtim;
  struct timespec ctim;
  uint8_t verdict;
  char rule_name[AV_RULE_NAME_MAXLEN + 1];
};
static struct fan_cache_entry *fan_cache;
static uint64_t fan_cache_gen = 1;
static pthread_mutex_t fan_cache_lock = PTHREAD_MUTEX_INITIALIZER;

static size_t fan_cache_slot(dev_t dev, ino_t ino) {
  uint64_t h = (uint64_t)ino * 0x9E3779B97F4A7C15ULL ^ (uint64_t)dev;

  h ^= h >> 29;
  return (size_t)(h % FAN_CACHE_SLOTS);
}

static bool fan_stat_same(const struct stat *a, const struct stat *b) {
  return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
         a->st_size == b->st_size &&
         a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
         a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
         a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
         a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static uint64_t fan_cache_current_gen(void) {
  uint64_t gen;

  pthread_mutex_lock(&fan_cache_lock);
  gen = fan_cache_gen;
  pthread_mutex_unlock(&fan_cache_lock);
  return gen;
}

/* True with *verdict_out / rule_out filled when `st` matches a cached
 * verdict from the current signature generation. */
static bool fan_cache_lookup(const struct stat *st, uint8_t *verdict_out,
                             char *rule_out, size_t rule_out_len) {
  const struct fan_cache_entry *e;
  bool hit = false;

  if (!fan_cache)
    return false;
  pthread_mutex_lock(&fan_cache_lock);
  e = &fan_cache[fan_cache_slot(st->st_dev, st->st_ino)];
  if (e->valid && e->gen == fan_cache_gen && e->dev == st->st_dev &&
      e->ino == st->st_ino && e->size == st->st_size &&
      e->mtim.tv_sec == st->st_mtim.tv_sec &&
      e->mtim.tv_nsec == st->st_mtim.tv_nsec &&
      e->ctim.tv_sec == st->st_ctim.tv_sec &&
      e->ctim.tv_nsec == st->st_ctim.tv_nsec) {
    *verdict_out = e->verdict;
    if (rule_out)
      snprintf(rule_out, rule_out_len, "%s", e->rule_name);
    hit = true;
  }
  pthread_mutex_unlock(&fan_cache_lock);
  return hit;
}

/* True when `st`'s ctime was more than FAN_CACHE_SETTLE_SECS older
 * than `seen` (CLOCK_REALTIME, the clock file timestamps come from). A
 * ctime in the future - the clock was set back - is never settled. */
static bool fan_ctime_settled(const struct stat *st,
                              const struct timespec *seen) {
  time_t sec = st->st_ctim.tv_sec + FAN_CACHE_SETTLE_SECS;

  return seen->tv_sec > sec ||
         (seen->tv_sec == sec && seen->tv_nsec > st->st_ctim.tv_nsec);
}

/* Remembers a verdict only when it is safe to: the scan was conclusive,
 * the file had settled when the event arrived (`seen`, taken before
 * the `before` fstat() - see the cache comment above), its identity
 * did not change between that fstat() and the one after the scan
 * (`after` - a change means the bytes scanned may not be the bytes on
 * disk now), and the signature snapshot did not change mid-scan
 * (`gen`). */
static void fan_cache_store(const struct stat *before, const struct stat *after,
                            const struct timespec *seen, uint64_t gen,
                            const struct scan_result *res) {
  struct fan_cache_entry *e;

  if (!fan_cache || res->inconclusive || !fan_ctime_settled(before, seen) ||
      !fan_stat_same(before, after))
    return;
  pthread_mutex_lock(&fan_cache_lock);
  if (gen == fan_cache_gen) {
    e = &fan_cache[fan_cache_slot(before->st_dev, before->st_ino)];
    e->valid = true;
    e->gen = gen;
    e->dev = before->st_dev;
    e->ino = before->st_ino;
    e->size = before->st_size;
    e->mtim = before->st_mtim;
    e->ctim = before->st_ctim;
    e->verdict = res->verdict;
    snprintf(e->rule_name, sizeof(e->rule_name), "%s", res->rule_name);
  }
  pthread_mutex_unlock(&fan_cache_lock);
}

/*
 * Content half of the analysis: YARA, then the ssdeep and TLSH fallbacks.
 * This is the code that parses attacker-influenced file bytes, and the part
 * #103 Stage 1 moves into an unprivileged worker process. It needs only an
 * open `fd`, and the digest and path for log lines; it never quarantines and
 * never reads the signature snapshot, which can change at runtime and so
 * stays with the parent (docs/privilege-separation.md, "Stage 1").
 *
 * `out` arrives already initialised by analyze_fd() (verdict CLEAN, digest
 * filled in, `inconclusive` possibly set by a hashing failure) and is only
 * ever updated here: a conviction sets verdict/rule_name, a below-threshold
 * YARA match records its score, a skipped check sets `inconclusive`.
 */
static void analyze_content(int fd, const char *path, const char *hash,
                            uint32_t pid, bool on_demand,
                            struct scan_result *out) {
  struct yara_match_ctx ctx = {.matched = 0,
                               .match_count = 0,
                               .score = 0,
                               .override_matched = 0,
                               .rule_name = ""};
  int ret;

  if (!compiled_rules) {
    out->inconclusive = true;
    return;
  }

  printf("avd: %sscan \"%s\" pid=%u sha256=%s\n",
         on_demand ? "on-demand " : "", path, pid, hash[0] ? hash : "(unknown)");

  /* sha256_fd() above drains through a dup()'d handle, and dup() shares
   * the underlying file offset with the original fd (same open file
   * description) - so on any on-demand scan (no precomputed sha256_hex,
   * i.e. every avctl/GUI SCAN request) `fd` is sitting at EOF here and
   * YARA would scan zero bytes and always report CLEAN. Rewind before
   * scanning; yr_rules_scan_fd() does not do this itself. Fail open on
   * a rewind error, matching this function's stance on inconclusive
   * information elsewhere. */
  if (lseek(fd, 0, SEEK_SET) < 0) {
    fprintf(stderr, "avd: lseek(\"%s\", SEEK_SET) before YARA scan failed: "
                    "%s - failing open\n",
            path, strerror(errno));
    out->inconclusive = true;
    return;
  }

  ret = yr_rules_scan_fd(compiled_rules, fd, 0, yara_callback, &ctx,
                         SCAN_TIMEOUT_SECS);
  if (ret != ERROR_SUCCESS) {
    struct stat st;
    /* File vanished, permission denied, scan timeout, etc. - fail
     * open here too, matching the kernel side's own fail-open
     * stance on inconclusive information (see docs/netlink-protocol.md). */
    fprintf(stderr, "avd: yr_rules_scan_fd(\"%s\") failed: error %d\n", path,
            ret);
    out->inconclusive = true;
    /* A scan cap is 256 MiB for the fuzzy/TLSH passes, but YARA maps
     * the whole file. Two mapping/allocation failures are deterministic
     * when they track the file size rather than system state:
     *   - ERROR_INSUFFICIENT_MEMORY on a file at/past the scan cap: a
     *     padded sample can make libyara's ELF module allocations fail
     *     every time (transient system-wide OOM on a small file is the
     *     same code, so the size gate excludes it).
     *   - ERROR_COULD_NOT_MAP_FILE when the file exceeds this process's
     *     (or, under privsep, the worker's inherited) address-space
     *     budget: mmap() of an oversized file fails deterministically
     *     under a finite RLIMIT_AS. Transient ENOMEM is a different
     *     code (ERROR_INSUFFICIENT_MEMORY) and stays fail-open.
     * Native scan timeouts and the other YARA errors stay inconclusive. */
    if (ret == ERROR_INSUFFICIENT_MEMORY && fstat(fd, &st) == 0 &&
        st.st_size >= (off_t)MAX_FUZZY_TLSH_FILE_SIZE)
      out->over_limit = true;
    if (ret == ERROR_COULD_NOT_MAP_FILE) {
      struct rlimit as_limit;
      unsigned long long budget = 0;
      bool finite = false;

      /* The current process's own limit is the right budget: under privsep
       * the worker inherits it (and startup refuses a finite value below
       * the scan budget), so a finite limit here only happens in
       * in-process mode, which is exactly where this classification
       * matters. */
      if (getrlimit(RLIMIT_AS, &as_limit) == 0 &&
          as_limit.rlim_cur != RLIM_INFINITY) {
        finite = true;
        budget = as_limit.rlim_cur;
      }
      if (finite && fstat(fd, &st) == 0 &&
          (unsigned long long)st.st_size > budget)
        out->over_limit = true;
    }
    return;
  }

  if (ctx.matched) {
    /* Sum of matched rules' weights has to clear
     * MALICIOUS_SCORE_THRESHOLD before this convicts - a single
     * low-confidence import heuristic (or even one "verified"
     * structural rule alone) is logged for visibility but no
     * longer enough by itself. See the threshold's own comment
     * for why: real testing killed zsh/sh/uwsm on exactly this
     * single-weak-match pattern before this existed.
     *
     * EXCEPT: a small, deliberately narrow set of rules carry
     * `override = true` and convict on their own regardless of
     * score - added after discovering that pure additive scoring
     * let the v0.9.0 entropy-dilution evasion through the WHOLE
     * pipeline (not just the entropy layer) once Entry_Point_
     * Outside_Text's weight was reduced for its own false
     * positive. See elf_analysis.yar's header comment and
     * docs/evasion-findings.md for the full story. */
    if (ctx.override_matched || ctx.score >= MALICIOUS_SCORE_THRESHOLD) {
      printf("avd: MATCH \"%s\" -> %d rule(s), score=%d, override=%d: \"%s\"\n",
             path, ctx.match_count, ctx.score, ctx.override_matched,
             ctx.rule_name);
      out->verdict = AV_VERDICT_MALICIOUS;
      snprintf(out->rule_name, sizeof(out->rule_name), "%s", ctx.rule_name);
      out->score = ctx.score;
      return;
    }

    printf("avd: %d rule(s) matched \"%s\" but score=%d is below "
           "threshold (%d) and no override rule fired - not "
           "convicting: \"%s\"\n",
           ctx.match_count, path, ctx.score, MALICIOUS_SCORE_THRESHOLD,
           ctx.rule_name);
    out->score = ctx.score;
    /* Falls through to the fuzzy-hash check below rather than
     * declaring clean immediately - a below-threshold YARA match
     * plus a fuzzy-hash hit against the known-bad corpus is still
     * worth convicting on, even though neither alone was enough. */
  }

  /* No YARA rule fired - try fuzzy-hash similarity against the
   * corpus before declaring clean. This catches near-identical
   * variants of a known-bad file that would evade both the kernel's
   * exact hash check (av/sigtable.c) and exact YARA string/structure
   * matches. */
  {
    char fuzzy_name[128];
    int fuzzy_score = 0;
    int fret =
        check_fuzzy_corpus(fd, fuzzy_name, sizeof(fuzzy_name), &fuzzy_score);

    if (fret == 1) {
      /* fuzzy_compare()'s documented range is 0-100; clamping
       * here (defensive, should never actually trigger) also
       * gives the compiler's range analysis what it needs to
       * prove the snprintf below can't truncate. */
      if (fuzzy_score < 0)
        fuzzy_score = 0;
      if (fuzzy_score > 100)
        fuzzy_score = 100;

      out->verdict = AV_VERDICT_MALICIOUS;
      snprintf(out->rule_name, sizeof(out->rule_name), "Fuzzy:%.40s(%d)",
               fuzzy_name, fuzzy_score);
      printf("avd: FUZZY MATCH \"%s\" -> \"%s\" score=%d\n", path, fuzzy_name,
             fuzzy_score);
      return;
    }
    if (fret < 0) {
      fprintf(stderr, "avd: fuzzy hash of \"%s\" failed\n", path);
      /* -1 is a real hashing failure (dup/alloc/read), possibly
       * transient, so the check did not run - unlike an over-cap file,
       * which returns 0 and is the same answer every time. */
      out->inconclusive = true;
    }
  }

  /* ssdeep didn't match either - try TLSH before declaring clean.
   * Complementary, not redundant: the two algorithms fingerprint
   * files differently (ssdeep's rolling-hash context-triggered
   * piecewise hashing vs. TLSH's locality-sensitive quartile/bucket
   * histogram), so a variant that happens to fall below one
   * algorithm's similarity threshold isn't guaranteed to fall below
   * the other's too - running both is real defense in depth, not
   * just running the same check twice. */
  {
    char tlsh_name[128];
    int tlsh_diff = 0;
    int tret =
        check_tlsh_corpus(fd, tlsh_name, sizeof(tlsh_name), &tlsh_diff);

    if (tret == 1) {
      out->verdict = AV_VERDICT_MALICIOUS;
      snprintf(out->rule_name, sizeof(out->rule_name), "TLSH:%.40s(%d)",
               tlsh_name, tlsh_diff);
      printf("avd: TLSH MATCH \"%s\" -> \"%s\" diff=%d\n", path, tlsh_name,
             tlsh_diff);
      return;
    }
    if (tret < 0) {
      fprintf(stderr, "avd: TLSH hash of \"%s\" failed\n", path);
      /* Same as the fuzzy pass above. Over-cap and too-short inputs
       * return 0 from check_tlsh_corpus() and stay conclusive. */
      out->inconclusive = true;
    }
  }
}

/* ---- Privilege separation (#103, Stage 1e; AVD_PRIVSEP=1) ----
 *
 * With AVD_PRIVSEP=1 the content half of the analysis (analyze_content():
 * YARA, ssdeep, TLSH) runs in an unprivileged, seccomp-confined worker
 * process instead of in this root process. SHA-256, the signature lookup and
 * everything that acts on a verdict (quarantine, history, metrics) stay here.
 * See docs/privilege-separation.md. Opt-in for now, like AVD_FANOTIFY.
 *
 * Each scan thread owns one worker (a thread-local handle), spawned lazily on
 * its first scan, so the queue, the pool size and the fanotify deadline
 * handling are unchanged (contracts 3 and 4).
 *
 * Any worker failure (spawn failure, crash, timeout, malformed reply) leaves
 * the canonical failure result - CLEAN plus inconclusive - which is exactly
 * how the in-process pipeline already fails open (contract 5). Losing the
 * spawner is different: no worker can ever be replaced, so avd exits and
 * systemd restarts it. It never falls back to scanning in the root process,
 * which would silently defeat the point.
 *
 * Provisional numbers, to be revisited with the latency measurement the
 * design doc asks for (open question 3, worker lifetime): a worker is
 * recycled after AVD_PRIVSEP_MAX_SCANS scans, which also keeps it clear of
 * the cumulative RLIMIT_CPU. */
#define AVD_PRIVSEP_USER "hyprav-scan"
#define AVD_PRIVSEP_STARTUP_MS 5000
/* "A little above the spawner's own startup timeout" (privsep_client.h). */
#define AVD_PRIVSEP_SPAWN_WAIT_MS (AVD_PRIVSEP_STARTUP_MS + 2000)
/* How long the parent waits for one worker reply: YARA's own bound, then a
 * budget for each of the ssdeep and TLSH passes that follow it. Those two
 * have no timeout of their own; they are only bounded by reading at most
 * MAX_FUZZY_TLSH_FILE_SIZE (256 MiB). Measured on a 2.1 GHz Xeon with the
 * shipped rules and corpora, a 255 MiB file takes about 0.4 s in YARA, 1.5-2 s
 * in ssdeep and 2.5-2.7 s in TLSH (about 5 s together), for random and for
 * text content. 20 s per pass is roughly 8x that worst case, so a loaded or
 * slower machine still gets a real verdict instead of a worker that is killed
 * and an inconclusive CLEAN that would have convicted. A worker that really
 * hangs is still bounded by this wait. */
#define AVD_PRIVSEP_HASH_BUDGET_MS 20000
#define AVD_PRIVSEP_SCAN_WAIT_MS                                               \
  (SCAN_TIMEOUT_SECS * 1000 + 2 * AVD_PRIVSEP_HASH_BUDGET_MS)
#define AVD_PRIVSEP_MAX_SCANS 256
/* RLIMIT_CPU is cumulative over the worker's life, and a scan can use at most
 * its wait in CPU seconds (the worker is one thread), so this covers every
 * scan of a worker that is recycled after AVD_PRIVSEP_MAX_SCANS, with a second
 * of slack each. It is a backstop for a runaway worker whose parent is gone;
 * the wait above is what bounds a single scan. */
#define AVD_PRIVSEP_CPU_SECONDS                                                \
  (AVD_PRIVSEP_MAX_SCANS * (AVD_PRIVSEP_SCAN_WAIT_MS / 1000 + 1))
#define AVD_PRIVSEP_NOFILE 32
/* A worker's RLIMIT_DATA is "the data the spawner had when it was forked"
 * (the compiled rules and corpora every worker inherits) plus this much.
 * RLIMIT_DATA counts memory a worker can actually fill, and not the read-only
 * mapping of the scanned file that libyara makes whole, so a file of any size
 * is scanned exactly as in process (this replaced an RLIMIT_AS headroom under
 * which a file bigger than the headroom came back inconclusive). What the
 * headroom bounds is what the scan itself allocates, and the one thing that
 * grows with the input is libyara's ELF module: about 0.8 KiB per symbol, so a
 * crafted symbol table of a few tens of MB can ask for GiB. A scan that runs
 * out fails open (inconclusive), exactly as one that hits YARA's timeout does.
 * Measured with the shipped rules: real binaries (a 75 MB Go executable, a
 * 32 MB gcc) need under 100 MiB; 1M symbols need about 833 MiB. Set by
 * AVD_PRIVSEP_DATA_HEADROOM_MB. The floor keeps a typo (say "1" for GiB) from
 * making nearly every scan fail open; the helper rejects, it does not clamp. */
#define AVD_PRIVSEP_DATA_HEADROOM_MB_DEFAULT 1024
#define AVD_PRIVSEP_DATA_HEADROOM_MB_MIN 256
#define AVD_PRIVSEP_DATA_HEADROOM_MB_MAX 65536
static int privsep_data_headroom_mb = AVD_PRIVSEP_DATA_HEADROOM_MB_DEFAULT;
static unsigned long long privsep_data_limit_mb; /* the limit workers got */
/* Cached at startup for diagnostic logs. Only the CURRENT process's limit
 * matters: workers inherit it and cannot raise a hard limit after dropping
 * privileges. Unlimited is encoded as unlimited=true, value 0. */
static unsigned long long privsep_as_limit_mb;
static bool privsep_as_unlimited = true;

/* Each scan thread holds one worker and a replacement can briefly coexist
 * with its predecessor, so the spawner's table must cover twice the pool. */
_Static_assert(2 * AVD_SCAN_THREADS_MAX <= PS_SPAWNER_MAX_WORKERS,
               "the spawner's worker table must cover twice the scan pool");
_Static_assert(AVD_SCAN_THREADS_MAX <= PS_CLIENT_MAX_WAITERS,
               "every scan thread may have one SPAWN outstanding");

static bool privsep_enabled; /* AVD_PRIVSEP=1 and the spawner is up */
static struct ps_client privsep_cl;
static __thread struct ps_worker privsep_w;
static __thread bool privsep_w_init;
static __thread unsigned privsep_w_scans;

/* Worker side: runs under the worker's seccomp filter, which has no write()
 * and no open(). analyze_content() logs through stdout and stderr, so both
 * are pointed at fixed in-memory buffers (no syscalls) and the output is
 * dropped: the worker writes no logs, the parent logs from the verdict.
 * Assigning to stdout/stderr is a glibc property, which is all avd targets.
 * If either stream cannot be set up the reply stays the canonical failure,
 * since an unsuppressed log write would be a seccomp kill. */
static void privsep_worker_scan(int fd, void *ctx, struct ps_reply *rep) {
  static char out_buf[4096], err_buf[4096];
  static bool quiet;
  struct scan_result r;

  (void)ctx;
  if (!quiet) {
    FILE *o = fmemopen(out_buf, sizeof(out_buf), "w");
    FILE *e = fmemopen(err_buf, sizeof(err_buf), "w");

    if (!o || !e)
      return;
    stdout = o;
    stderr = e;
    quiet = true;
  }
  /* Start each scan at the beginning so the fixed buffers never fill up for
   * good, and clear any error a full buffer left behind. */
  rewind(stdout);
  rewind(stderr);

  memset(&r, 0, sizeof(r));
  r.verdict = AV_VERDICT_CLEAN;
  /* The path, digest, pid and mode only feed log lines in there, and the
   * logs are discarded in this process. */
  analyze_content(fd, "", "", 0, false, &r);

  rep->verdict = r.verdict == AV_VERDICT_MALICIOUS ? PS_VERDICT_MALICIOUS
                                                   : PS_VERDICT_CLEAN;
  rep->inconclusive = r.inconclusive ? 1u : 0u;
  rep->over_limit = r.over_limit ? 1u : 0u;
  rep->score = r.score;
  snprintf(rep->rule_name, sizeof(rep->rule_name), "%s", r.rule_name);
}

static void privsep_log(void *ctx, const char *msg) {
  (void)ctx;
  fprintf(stderr, "avd: privsep: %s\n", msg);
}

static void privsep_on_dead(void *ctx) {
  (void)ctx;
  fprintf(stderr, "avd: privsep: the spawner is gone, so no worker can be "
                  "replaced - exiting so the service manager restarts avd "
                  "(never falling back to scanning as root)\n");
  fflush(stdout);
  fflush(stderr);
  _exit(1);
}

/* Private writable memory of this process in bytes (VmData), 0 if it cannot be
 * read. This is the number the kernel checks RLIMIT_DATA against, and a forked
 * worker starts with the same figure, so limit = this + headroom. */
static unsigned long long privsep_vmdata_bytes(void) {
  FILE *f = fopen("/proc/self/status", "re");
  char line[256];
  unsigned long long kb = 0;

  if (!f)
    return 0;
  while (fgets(line, sizeof(line), f)) {
    if (sscanf(line, "VmData: %llu kB", &kb) == 1)
      break;
    kb = 0;
  }
  fclose(f);
  return kb * 1024ULL;
}

/* Total virtual address space of this process (VmSize), in bytes, 0 if it
 * cannot be read. RLIMIT_AS is checked against this, not VmData: libyara's
 * whole-file mapping is read-only and so is invisible to RLIMIT_DATA. */
static unsigned long long privsep_vmsize_bytes(void) {
  FILE *f = fopen("/proc/self/status", "re");
  char line[256];
  unsigned long long kb = 0;

  if (!f)
    return 0;
  while (fgets(line, sizeof(line), f)) {
    if (sscanf(line, "VmSize: %llu kB", &kb) == 1)
      break;
    kb = 0;
  }
  fclose(f);
  return kb * 1024ULL;
}

/* Fork the spawner and attach the client. Must be called while the process is
 * still single-threaded, after the rules and corpora are loaded (the spawner
 * and so every worker inherits them copy-on-write) and before any socket is
 * opened (it inherits nothing but its own channel). Returns 0 on success. */
static int privsep_start(uid_t uid, gid_t gid) {
  struct ps_spawner_cfg cfg;
  unsigned long long vm = privsep_vmdata_bytes();
  unsigned long long vm_size = privsep_vmsize_bytes();
  unsigned long long headroom = (unsigned long long)privsep_data_headroom_mb
                                << 20;
  pid_t spawner_pid;
  int ctl_fd;
  struct rlimit as_limit;

  /* libyara maps the whole scanned file (up to
   * MAX_FUZZY_TLSH_FILE_SIZE) with MAP_PRIVATE. RLIMIT_DATA does not
   * count that mapping, but RLIMIT_AS does. If the operator has set a
   * finite address-space limit (ulimit -v, systemd LimitAS=, a
   * container limit), a padded file cannot be mapped and the worker
   * answers CLEAN + inconclusive - which sends FAN_ALLOW, skips
   * quarantine and skips the verdict cache. Refuse to start privsep
   * with an actionable message instead of failing open silently. */
  if (getrlimit(RLIMIT_AS, &as_limit) == 0) {
    privsep_as_unlimited = as_limit.rlim_cur == RLIM_INFINITY;
    privsep_as_limit_mb = privsep_as_unlimited ? 0 : as_limit.rlim_cur >> 20;
    /* The kernel checks RLIMIT_AS against total virtual memory, which
     * includes mappings (the read-only file mapping among them) that
     * VmData excludes. Budget the inherited address space, one whole-file
     * mapping and the same allocation headroom the worker gets under
     * RLIMIT_DATA; otherwise a file below the scan cap can still be
     * unmappable and the worker would answer CLEAN + inconclusive. */
    if (!privsep_as_unlimited &&
        as_limit.rlim_cur < vm_size + MAX_FUZZY_TLSH_FILE_SIZE + headroom) {
      fprintf(stderr,
              "avd: privsep: RLIMIT_AS is %llu MiB but scanning needs the "
              "inherited %llu MiB of address space plus up to %u MiB of file "
              "mapping and %llu MiB of allocation headroom; raise it "
              "(ulimit -v unlimited or systemd LimitAS=infinity) - refusing "
              "to fail open on large files\n",
              privsep_as_limit_mb, vm_size >> 20,
              MAX_FUZZY_TLSH_FILE_SIZE >> 20, headroom >> 20);
      return -1;
    }
  }

  memset(&cfg, 0, sizeof(cfg));
  cfg.harden.uid = uid;
  cfg.harden.gid = gid;
  cfg.harden.ipc_fd = -1; /* filled in per worker */
  cfg.harden.log_fd = -1;
  /* If VmData cannot be read there is no base to add to, so use a flat limit
   * that is generous rather than none. */
  cfg.harden.data_bytes = (rlim_t)(vm ? vm + headroom : 8ULL << 30);
  privsep_data_limit_mb = (unsigned long long)cfg.harden.data_bytes >> 20;
  cfg.harden.cpu_seconds = AVD_PRIVSEP_CPU_SECONDS;
  cfg.harden.nofile = AVD_PRIVSEP_NOFILE;
  cfg.scan = privsep_worker_scan;
  cfg.startup_timeout_ms = AVD_PRIVSEP_STARTUP_MS;

  /* fork() would otherwise copy unflushed stdio into the spawner, and from
   * there into every worker. */
  fflush(stdout);
  fflush(stderr);
  if (ps_spawner_start(&cfg, &ctl_fd, &spawner_pid) < 0) {
    fprintf(stderr, "avd: privsep: could not start the spawner: %s\n",
            strerror(errno));
    return -1;
  }
  if (ps_client_attach(&privsep_cl, ctl_fd, spawner_pid, uid, gid, true) != 0)
    return -1;
  privsep_cl.log = privsep_log;
  privsep_cl.on_dead = privsep_on_dead;

  /* The spawner has its capabilities now (it inherited them at fork), so the
   * main process can give up everything it does not use. This has to happen
   * BEFORE ps_client_start() creates the reader thread: capabilities, the
   * bounding set and NO_NEW_PRIVS belong to a thread, not to the process, and
   * a thread created earlier keeps the full root set for as long as it lives.
   * Every thread created after this inherits the reduced set from this one.
   * Fail closed: with privilege separation asked for, a parent that is still
   * root with every capability is not what the operator asked for. */
  {
    int pstep = ps_parent_lockdown();

    if (pstep != 0) {
      fprintf(stderr,
              "avd: privsep: parent lockdown step %d failed: %s (step 1 also "
              "fails if the bounding set lacks CAP_NET_ADMIN, CAP_SYS_ADMIN, "
              "CAP_DAC_READ_SEARCH, CAP_DAC_OVERRIDE, CAP_FOWNER or "
              "CAP_CHOWN)\n",
              pstep, strerror(errno));
      ps_client_stop(&privsep_cl);
      return -1;
    }
  }

  if (ps_client_start(&privsep_cl) != 0) {
    fprintf(stderr, "avd: privsep: could not start the reader thread\n");
    ps_client_stop(&privsep_cl);
    return -1;
  }

  /* ps_spawner_start() returns as soon as the spawner is forked; it locks
   * itself down afterwards, in the child, and nothing above says how that
   * went. Get one worker from it now and check it the way every later worker
   * is checked. A spawner that failed its lockdown (or was killed by its own
   * filter) never answers, and the channel closing ends avd through
   * privsep_on_dead(); a worker that cannot harden under both filters is
   * reported here with its reason. Either way avd does not claim privilege
   * separation is on, and does not go on starting up, until a real worker has
   * come back. */
  {
    struct ps_worker probe;
    struct ps_spawn_info si;
    enum ps_spawn_status st;

    ps_worker_init(&probe);
    memset(&si, 0, sizeof(si));
    st = ps_client_spawn(&privsep_cl, &probe, AVD_PRIVSEP_SPAWN_WAIT_MS, &si);
    if (st != PS_SPAWN_OK) {
      fprintf(stderr,
              "avd: privsep: the spawner did not produce a hardened worker "
              "at startup (status %d, reason %u, detail %d%s%s)\n",
              (int)st, (unsigned)si.reason, si.detail, si.why[0] ? ", " : "",
              si.why);
      ps_client_stop(&privsep_cl);
      return -1;
    }
    ps_client_release(&privsep_cl, &probe);
  }
  privsep_enabled = true;
  printf("avd: privilege separation on: scans run in workers as uid %u gid "
         "%u (spawner pid %d)\n",
         (unsigned)uid, (unsigned)gid, (int)spawner_pid);
  printf("avd: privsep: worker data limit %llu MiB (inherited %llu MiB + "
         "headroom %d MiB, AVD_PRIVSEP_DATA_HEADROOM_MB)\n",
         privsep_data_limit_mb, vm >> 20, privsep_data_headroom_mb);
  return 0;
}

/* Orderly shutdown, after the scan threads have been joined. */
static void privsep_stop(void) {
  if (!privsep_enabled)
    return;
  privsep_enabled = false;
  ps_client_stop(&privsep_cl);
}

/* The main process's seccomp filter (#103, Stage 2 step 3; see
 * privsep_parent.h). AVD_PRIVSEP_SECCOMP=log makes it log instead of kill. */
static bool privsep_seccomp_log;
/* Created before the filter is installed: the filter allows connect() on
 * this descriptor only, for the shutdown wake-up of the control thread. */
static int control_wake_fd = -1;

/* Called once startup is complete, from the main thread, with every
 * long-lived thread already running. Fails closed. */
static int privsep_install_filter(bool control_started) {
  struct ps_parent_filter f;

  if (control_started) {
    /* Nonblocking: see the shutdown wake-up in main(). */
    control_wake_fd =
        socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (control_wake_fd < 0) {
      fprintf(stderr, "avd: privsep: could not create the control wake-up "
                      "socket: %s\n",
              strerror(errno));
      return -1;
    }
  }
  memset(&f, 0, sizeof(f));
  f.self_pid = getpid();
  f.spawner_pid = privsep_cl.spawner_pid;
  f.wake_fd = control_wake_fd;
  f.fan_fd = fan_fd;
  f.log_only = privsep_seccomp_log;
  if (ps_seccomp_install_parent(&f) != 0) {
    fprintf(stderr, "avd: privsep: could not install the seccomp filter: %s\n",
            strerror(errno));
    return -1;
  }
  printf("avd: privsep: seccomp filter on in the main process (%s)\n",
         privsep_seccomp_log ? "log only, AVD_PRIVSEP_SECCOMP=log"
                             : "enforcing");
  return 0;
}

/* Called by a scan thread as it exits. */
static void privsep_release_thread_worker(void) {
  if (privsep_enabled && privsep_w_init)
    ps_client_release(&privsep_cl, &privsep_w);
}

/* Parent side of analyze_content(): same contract, same `out`, but the
 * parsing happens in this thread's worker. The log lines that analyze_content()
 * writes are re-created here from the validated verdict, where the worker
 * cannot write them. */
static void analyze_in_worker(int fd, const char *path, const char *hash,
                              uint32_t pid, bool on_demand,
                              struct scan_result *out) {
  struct ps_spawn_info si;
  struct ps_verdict v;
  const char *why = "";

  if (!compiled_rules) {
    out->inconclusive = true;
    return;
  }
  printf("avd: %sscan \"%s\" pid=%u sha256=%s\n",
         on_demand ? "on-demand " : "", path, pid, hash[0] ? hash : "(unknown)");

  if (!privsep_w_init) {
    ps_worker_init(&privsep_w);
    privsep_w_init = true;
  }
  if (privsep_w.sock >= 0 && privsep_w_scans >= AVD_PRIVSEP_MAX_SCANS)
    ps_client_release(&privsep_cl, &privsep_w);
  if (privsep_w.sock < 0) {
    enum ps_spawn_status st = ps_client_spawn(
        &privsep_cl, &privsep_w, AVD_PRIVSEP_SPAWN_WAIT_MS, &si);

    if (st != PS_SPAWN_OK) {
      fprintf(stderr,
              "avd: privsep: no worker for \"%s\" (status %d, reason %u, "
              "detail %d%s%s) - result inconclusive\n",
              path, (int)st, (unsigned)si.reason, si.detail,
              si.why[0] ? ", " : "", si.why);
      out->inconclusive = true;
      return;
    }
    privsep_w_scans = 0;
  }
  privsep_w_scans++;

  if (!ps_client_scan(&privsep_cl, &privsep_w, fd, AVD_PRIVSEP_SCAN_WAIT_MS,
                      &v, &why)) {
    /* The worker has been killed and its socket dropped. This is either a
     * bug or an exploit attempt, so it is logged as loudly as a scan error. */
    fprintf(stderr,
            "avd: privsep: scan of \"%s\" failed: %s - worker replaced, "
            "result inconclusive\n",
            path, why);
    out->inconclusive = true;
    return;
  }

  out->score = v.score;
  if (v.inconclusive) {
    struct stat st;

    out->inconclusive = true;
    /* Only the worker knows why the scan was inconclusive. Its reply now
     * carries the deterministic over-limit decision; a native YARA
     * timeout or an IPC failure stays fail-open even on a large file, so
     * the parent must never infer this from file size alone. */
    if (v.over_limit)
      out->over_limit = true;
    /* The worker's own log output is discarded (it cannot write), so name
     * the likeliest cause's inputs here: an operator who finds a large
     * file failing open can tell a memory limit from a timeout. */
    if (fstat(fd, &st) == 0) {
      char as_buf[32];

      if (privsep_as_unlimited)
        snprintf(as_buf, sizeof(as_buf), "unlimited");
      else
        snprintf(as_buf, sizeof(as_buf), "%llu MiB", privsep_as_limit_mb);
      fprintf(stderr,
              "avd: privsep: scan of \"%s\" inconclusive in the worker (file "
              "%llu MiB, data limit %llu MiB, address space %s; a finite "
              "RLIMIT_AS also blocks libyara's whole-file mapping - check "
              "ulimit -v / LimitAS= before changing "
              "AVD_PRIVSEP_DATA_HEADROOM_MB)\n",
              path, (unsigned long long)st.st_size >> 20,
              privsep_data_limit_mb, as_buf);
    }
  }
  if (v.verdict == PS_VERDICT_MALICIOUS) {
    out->verdict = AV_VERDICT_MALICIOUS;
    snprintf(out->rule_name, sizeof(out->rule_name), "%s", v.rule_name);
    if (strncmp(v.rule_name, "Fuzzy:", 6) == 0)
      printf("avd: FUZZY MATCH \"%s\" -> \"%s\"\n", path, v.rule_name);
    else if (strncmp(v.rule_name, "TLSH:", 5) == 0)
      printf("avd: TLSH MATCH \"%s\" -> \"%s\"\n", path, v.rule_name);
    else
      printf("avd: MATCH \"%s\" -> score=%d: \"%s\"\n", path, v.score,
             v.rule_name);
  }
}

/*
 * Analysis half of a scan: SHA-256, exact-signature lookup, then the content
 * detectors (analyze_content(): YARA, ssdeep, TLSH). Everything in here
 * consumes the bytes of the file behind `fd` and produces only a verdict in
 * `out` - it never quarantines, touches verdict history or metrics, or
 * otherwise acts on the machine. That is deliberate (#103): perform_scan()
 * below acts on the result.
 *
 * The split inside is the Stage 1 seam. SHA-256 and the signature lookup stay
 * in the calling (privileged) process: the digest ends up in quarantine
 * metadata so a worker must not supply it, and the signature snapshot is
 * live. analyze_content() is what a worker runs.
 *
 * `fd` must already be open for reading (and, for a kernel-triggered scan,
 * `sha256_hex` is the kernel's precomputed digest). On return `fd`'s
 * offset is wherever the last analysis step left it; a MALICIOUS verdict
 * returns immediately after the step that convicted, which is the state
 * quarantine_file() has always seen.
 */
static void analyze_fd(int fd, const char *path, const char *sha256_hex,
                       uint32_t pid, bool on_demand, struct scan_result *out) {
  char sha256_buf[65] = "";
  const char *hash;

  memset(out, 0, sizeof(*out));
  out->verdict = AV_VERDICT_CLEAN;

  if (sha256_hex && sha256_hex[0])
    hash = sha256_hex;
  else if (sha256_fd(fd, sha256_buf) == 0)
    hash = sha256_buf;
  else {
    hash = ""; /* on-demand scan of a file sha256_fd() couldn't hash -
               * proceed without one rather than failing the scan
               * over it */
    /* The signature lookup below is skipped without a hash, and the
     * failure can be transient (dup() hitting EMFILE, a read error) -
     * a CLEAN from this run must not be cached. */
    out->inconclusive = true;
  }
  /* Recorded here rather than after the scan so the acting half
   * (perform_scan) sees the digest the analysis actually used. */
  snprintf(out->sha256_hex, sizeof(out->sha256_hex), "%s", hash);

  /* Exact-hash signatures first (#176): the kernel's sigtable is
   * normally matched post-exec by the bprm_check kprobe, which can only
   * kill. With the fanotify listener holding the exec, avd matches the
   * same SHA-256 entries here so a known-bad image is refused before it
   * runs. The snapshot is empty unless fanotify enforcement is active
   * (see fan_sigs_refresh()), so this is a no-op otherwise. */
  if (hash[0]) {
    char sig_name[AV_RULE_NAME_MAXLEN + 1];

    if (fan_sig_lookup(hash, sig_name, sizeof(sig_name))) {
      out->verdict = AV_VERDICT_MALICIOUS;
      snprintf(out->rule_name, sizeof(out->rule_name), "Sig:%.58s", sig_name);
      printf("avd: SIGNATURE MATCH \"%s\" -> \"%s\"\n", path, sig_name);
      return;
    }
  }

  if (privsep_enabled)
    analyze_in_worker(fd, path, hash, pid, on_demand, out);
  else
    analyze_content(fd, path, hash, pid, on_demand, out);
}

/*
 * Shared core of file analysis: run analyze_fd(), quarantine on MALICIOUS,
 * and record the verdict history and metrics either way. Used by both
 * handle_scan_request() (kernel-triggered, netlink) and cmd_scan()
 * (on-demand, control socket) - see each caller for how they report `out`
 * over their own transport; this function touches neither.
 *
 * `fd` must already be open for reading - opening is the caller's
 * responsibility, deliberately kept out of this shared core since a
 * failed open means something different to each caller (fail-open and
 * tell the kernel CLEAN for the netlink path, vs. an ERR reply for the
 * interactive on-demand path). `sha256_hex` may be NULL/empty - kernel
 * scans always have one (precomputed via av/sigtable.c), on-demand
 * scans never do, and analyze_fd() fills one in via sha256_fd() either
 * way. `pid` is 0 for on-demand scans (no owning process - see struct
 * verdict_record's own comment).
 */
static void perform_scan(int fd, const char *path, const char *sha256_hex,
                         uint32_t pid, bool on_demand,
                         struct scan_result *out) {
  struct stat owner_st;
  /* (uid_t)-1 (never a real uid) if the fstat() fails - callers treat
   * that as "owner unknown", visible to root only. See struct
   * verdict_record's uid field comment. Taken before the analysis reads
   * the file, as it always was. */
  uid_t owner_uid = fstat(fd, &owner_st) == 0 ? owner_st.st_uid : (uid_t)-1;
  /* Wall-clock for STATUS latency metrics. Monotonic, so NTP steps and
   * the time-of-day clock can't skew it - same clock the recv-deadline
   * code below already uses. Started before anything scan-shaped so the
   * early fail-open path (!compiled_rules) still records a sample. */
  struct timespec scan_t0;
  clock_gettime(CLOCK_MONOTONIC, &scan_t0);

  analyze_fd(fd, path, sha256_hex, pid, on_demand, out);

  /* Deterministic over-limit is not a transient failure. Log it loudly
   * and, under the default policy, deny the exec (without quarantining a
   * file we have no malware verdict for). A worker death or timeout only
   * sets `inconclusive` and still fails open. */
  if (out->over_limit) {
    if (scan_limit_policy == AVD_SCAN_LIMIT_DENY)
      out->deny_exec = true;
    /* `allow` is documented as the old silent behaviour, so it emits no
     * new policy message. The per-detector failure diagnostics above are
     * unchanged for every policy. */
    if (scan_limit_policy != AVD_SCAN_LIMIT_ALLOW) {
      const char *pol = scan_limit_policy == AVD_SCAN_LIMIT_ALERT
                            ? "alert"
                            : "deny";

      fprintf(stderr,
              "avd: scan limit: \"%s\" (%llu MiB) exceeded the %u MiB scan "
              "cap or could not be mapped; policy=%s - %s\n",
              path,
              owner_uid == (uid_t)-1 ? 0ULL
                                     : (unsigned long long)owner_st.st_size >> 20,
              MAX_FUZZY_TLSH_FILE_SIZE >> 20, pol,
              scan_limit_policy == AVD_SCAN_LIMIT_DENY
                  ? "denying execution"
                  : "allowing with an alert");
    }
  }

  /* The one place a scan acts on its verdict. Every MALICIOUS result
   * (signature, YARA, fuzzy, TLSH) used to quarantine inline at the point
   * it was decided; they all converge here now. */
  if (out->verdict == AV_VERDICT_MALICIOUS)
    quarantine_scanned(fd, path, out->rule_name, out->sha256_hex);

  /* Single exit path: counters updated here see every completed scan
   * exactly once. Elapsed in whole ms (truncated, not rounded - a
   * sub-ms scan reports 0, honestly). */
  {
    struct timespec scan_t1;
    /* Borrow one second when tv_nsec wraps: signed division truncates
     * toward zero, so a bare (nsec1 - nsec0) / 1e6 over-reports by up
     * to 1 ms across a second boundary (e.g. 1.9005s -> 2.1000s is
     * 199.5 ms but reported 200 ms). Normalizing first keeps the
     * whole-ms truncation honest. */
    int64_t elapsed_ms;
    clock_gettime(CLOCK_MONOTONIC, &scan_t1);
    elapsed_ms = (int64_t)(scan_t1.tv_sec - scan_t0.tv_sec) * 1000;
    if (scan_t1.tv_nsec < scan_t0.tv_nsec)
      elapsed_ms -= 1000;
    elapsed_ms += (scan_t1.tv_nsec - scan_t0.tv_nsec +
                   (scan_t1.tv_nsec < scan_t0.tv_nsec ? 1000000000L : 0)) /
                  1000000L;
    if (elapsed_ms < 0)
      elapsed_ms = 0;
    pthread_mutex_lock(&metrics_lock);
    scans_total++;
    if (out->verdict == AV_VERDICT_MALICIOUS)
      scans_malicious++;
    scan_time_total_ms += (uint64_t)elapsed_ms;
    if ((uint64_t)elapsed_ms > scan_time_max_ms)
      scan_time_max_ms = (uint64_t)elapsed_ms;
    last_scan_ms = (uint64_t)elapsed_ms;
    pthread_mutex_unlock(&metrics_lock);
  }
  record_verdict_history(pid, owner_uid, path, out->sha256_hex, out->verdict,
                         out->rule_name, out->score, on_demand);
}

/* Opens `p` for scanning: O_NONBLOCK + fstat/S_ISREG + clear-flag, same
 * pattern as cmd_scan() below. Without O_NONBLOCK, opening a FIFO with no
 * writer blocks this worker thread indefinitely - and these workers are
 * the one shared pool every scan funnels through (kernel-triggered and
 * control-socket on-demand alike), so one hung worker is a direct step
 * toward starving the whole pool. The flag is cleared once the file is
 * known-regular, where it has no read() effect anyway. Returns the fd
 * with *st filled, or -1 with *what naming the step that failed (errno
 * is meaningful for "open" and "prepare"). */
static int open_scan_target(const char *p, struct stat *st, const char **what) {
  int fd = open(p, O_RDONLY | O_NONBLOCK);

  if (fd < 0) {
    *what = "open";
    return -1;
  }
  if (fstat(fd, st) != 0 || !S_ISREG(st->st_mode)) {
    *what = "non-regular";
    close(fd);
    return -1;
  }
  if (fcntl(fd, F_SETFL, O_RDONLY) != 0) {
    int saved = errno;

    *what = "prepare";
    close(fd);
    errno = saved;
    return -1;
  }
  return fd;
}

static bool scan_ident_matches(const struct stat *st,
                               const struct scan_ident *id) {
  return major(st->st_dev) == id->dev_major &&
         minor(st->st_dev) == id->dev_minor && (uint64_t)st->st_ino == id->ino;
}

static void handle_scan_request(uint64_t reqid, uint32_t pid,
                                const struct scan_ident *ident,
                                const char *path, const char *sha256_hex) {
  struct scan_result result;
  struct stat st;
  const char *what = "";
  int fd;

  printf("avd: scan request reqid=%llu pid=%u path=\"%s\" sha256=%s\n",
         (unsigned long long)reqid, pid, path, sha256_hex);

  /* Opened exactly once, here, before anything else touches the file.
   * The YARA scan, the fuzzy-hash check, and quarantine on a
   * MALICIOUS verdict all read/act through THIS fd from now on rather
   * than re-resolving `path` at each step - see quarantine_file()'s
   * comment for how the quarantine step itself uses it. An open fd keeps
   * referring to the exact same file for its entire lifetime
   * regardless of what happens to `path` afterward (deleted, renamed,
   * replaced with a symlink to something else - even during the scan
   * itself, which can take up to SCAN_TIMEOUT_SECS), so there's
   * nothing left for an attacker to swap out from under it.
   *
   * What the fd can't do by itself is prove that `path` still named
   * the file the kernel hashed when this open() resolved it: the
   * request is queued and answered asynchronously, so a rename between
   * the exec and here would hand YARA/fuzzy/TLSH a decoy, and an unlink
   * used to make the open fail and be answered CLEAN (issue #227). So
   * the fd is only scanned if its st_dev/st_ino match what the kernel
   * reports for the file it pinned and hashed. */
  fd = open_scan_target(path, &st, &what);

  if (!ident->present) {
    /* Kernel module predates the identity attributes (module/daemon
     * version skew during an upgrade). It would also reject
     * AV_VERDICT_UNAVAILABLE with -EINVAL, leaving every failed open
     * to wait out DAEMON_TIMEOUT_MS, so keep the old by-path
     * behaviour - including CLEAN when the open fails - for it. */
    if (fd < 0) {
      if (strcmp(what, "non-regular") == 0)
        fprintf(stderr, "avd: skipping scan of non-regular file \"%s\"\n",
                path);
      else
        fprintf(stderr, "avd: could not %s \"%s\" for scanning: %s\n",
                what, path, strerror(errno));
      send_verdict(reqid, AV_VERDICT_CLEAN, NULL);
      return;
    }
  } else {
    if (fd >= 0 && !scan_ident_matches(&st, ident)) {
      fprintf(stderr,
              "avd: \"%s\" is now %u:%u ino %llu, not the %u:%u ino %llu "
              "the kernel hashed - replaced since exec\n",
              path, major(st.st_dev), minor(st.st_dev),
              (unsigned long long)st.st_ino, ident->dev_major,
              ident->dev_minor, (unsigned long long)ident->ino);
      close(fd);
      fd = -1;
    } else if (fd < 0 && strcmp(what, "non-regular") == 0) {
      fprintf(stderr, "avd: \"%s\" is not a regular file\n", path);
    } else if (fd < 0) {
      fprintf(stderr, "avd: could not %s \"%s\" for scanning: %s\n", what,
              path, strerror(errno));
    }

    /* Fallback: the exec'ing process's own image. mm->exe_file is the
     * file the kernel exec'd whatever has since happened to its name
     * (renamed, unlinked), so this reaches the hashed inode in the
     * common evasion case of "exec, then immediately swap the path".
     * It is only right once the exec has committed - for a script it
     * names the interpreter, and before commit (or after a failed
     * exec) it names the old image - so it is accepted only on the
     * same identity match, never on trust. ptrace_may_access() gates
     * the open: without CAP_SYS_PTRACE, which the unit and the privsep
     * parent deliberately leave out, it only succeeds for a same-uid
     * target whose capabilities are a subset of ours, so under the
     * shipped unit this usually fails and the swap ends as UNAVAILABLE
     * below (see docs/netlink-protocol.md, "Step 2 and capabilities"). */
    if (fd < 0 && pid != 0) {
      char exe[32];

      snprintf(exe, sizeof(exe), "/proc/%u/exe", pid);
      fd = open_scan_target(exe, &st, &what);
      if (fd >= 0 && !scan_ident_matches(&st, ident)) {
        close(fd);
        fd = -1;
      }
      if (fd >= 0)
        printf("avd: scanning reqid=%llu via %s (path no longer names the "
               "hashed file)\n",
               (unsigned long long)reqid, exe);
    }

    if (fd < 0) {
      /* Not CLEAN: we never saw the bytes the kernel hashed. The kernel
       * applies its fail-open/fail-closed daemon policy to this, and
       * logs it as event=unverified rather than event=clean. */
      fprintf(stderr,
              "avd: reqid=%llu: could not reach the file the kernel hashed "
              "for \"%s\" - answering UNAVAILABLE\n",
              (unsigned long long)reqid, path);
      send_verdict(reqid, AV_VERDICT_UNAVAILABLE, NULL);
      return;
    }
  }

  /* With fanotify enforcement active this exec was already held and
   * judged by fan_run_task() moments ago (FAN_OPEN_EXEC_PERM fires in
   * open_exec(), before security_bprm_check()), so the kernel's
   * fallback request is answered from the verdict cache instead of
   * scanning the same image twice. A miss (cache disabled, the
   * fanotify verdict timed out, an unmarked filesystem) falls
   * through to a normal scan. `st` is the fd that passed the identity
   * check above (or, for an old kernel, the by-path open), so a
   * decoy's cached CLEAN can never answer for the hashed file. */
  if (atomic_load(&fan_active)) {
    uint8_t cached;
    char cached_rule[AV_RULE_NAME_MAXLEN + 1];

    if (fan_cache_lookup(&st, &cached, cached_rule, sizeof(cached_rule))) {
      send_verdict(reqid, cached,
                   cached == AV_VERDICT_MALICIOUS ? cached_rule : NULL);
      close(fd);
      return;
    }
  }

  /* `path` is kept for logging/history even when scanning via
   * /proc/<pid>/exe - it is what the operator knows the exec by.
   * quarantine_file() is safe with that combination: it links the fd's
   * inode into quarantine and only unlinks `path` after an lstat()
   * re-check that its dev/ino still match the fd, which a swapped-in
   * decoy fails, so the decoy is never removed. */
  perform_scan(fd, path, sha256_hex, pid, false, &result);

  if (send_verdict(reqid, result.verdict, result.rule_name) < 0)
    fprintf(stderr,
            "avd: failed to send %s verdict for reqid=%llu \"%s\" - "
            "kernel side will fail open on timeout\n",
            result.verdict == AV_VERDICT_MALICIOUS ? "MALICIOUS" : "CLEAN",
            (unsigned long long)reqid, path);

  close(fd);
}

/* Shared tail of both producers below: blocks while the queue is at
 * avd_scan_queue_max rather than growing unbounded - deliberate
 * backpressure (see the pool-size comment at AVD_SCAN_THREADS_DEFAULT).
 * Returns false only on shutdown or allocation failure, in which case
 * the caller drops the request (matching this codebase's existing
 * fail-open stance). `task` is always consumed here - freed on the
 * failure paths, owned by the queue on success - so callers must not
 * touch it afterwards either way. */
static bool queue_push(struct scan_task *task, bool may_block) {
  if (!task)
    return false;

  task->next = NULL;

  pthread_mutex_lock(&queue_lock);
  while (may_block && queue_len >= (size_t)avd_scan_queue_max &&
         !shutting_down)
    pthread_cond_wait(&queue_not_full, &queue_lock);

  /* !may_block (the fanotify listener): a full queue is a refusal, not
   * a wait - that thread answers every held exec on the system and
   * must never park behind the scan backlog. */
  if (shutting_down || queue_len >= (size_t)avd_scan_queue_max) {
    pthread_mutex_unlock(&queue_lock);
    free(task);
    return false;
  }

  /* Enqueue timestamp for pending latency metrics (issue #105), taken
   * after any wait for capacity so admission delay isn't counted. */
  clock_gettime(CLOCK_MONOTONIC, &task->enqueue_time);
  if (queue_tail)
    queue_tail->next = task;
  else
    queue_head = task;
  queue_tail = task;
  queue_len++;
  pthread_cond_signal(&queue_not_empty);
  pthread_mutex_unlock(&queue_lock);

  return true;
}

/* Producer side (called only from msg_handler(), the netlink recv
 * thread). Copies the request into a heap task and pushes it - see
 * queue_push() for the full-queue behavior. */
static bool enqueue_scan_task(uint64_t reqid, uint32_t pid,
                              const struct scan_ident *ident, const char *path,
                              const char *sha256_hex) {
  struct scan_task *task = malloc(sizeof(*task));

  if (!task)
    return false;

  task->on_demand = false;
  task->reqid = reqid;
  task->pid = pid;
  task->ident = *ident;
  snprintf(task->path, sizeof(task->path), "%s", path ? path : "");
  snprintf(task->sha256_hex, sizeof(task->sha256_hex), "%s",
           sha256_hex ? sha256_hex : "");
  task->fd = -1;
  task->completion = NULL;
  task->fan = NULL;

  return queue_push(task, true);
}

/* Producer side for the control socket's SCAN command (called from
 * cmd_scan(), on that connection's thread). Unlike the netlink path
 * above - which re-opens `path` inside the worker - the validated,
 * already-open fd travels with the task: the worker scans exactly the
 * file cmd_scan() checked (O_NONBLOCK + S_ISREG) rather than
 * re-resolving the path after an unbounded queue wait, during which
 * the original could have been swapped out from under it. `completion`
 * is the waiter's stack-allocated handoff (see its comment); ownership
 * of `fd` passes to the queue here - the worker closes it after the
 * scan, or queue_push()'s failure path frees the task without closing,
 * in which case the caller (cmd_scan()) still owns it. */
static bool enqueue_ondemand_scan(int fd, const char *path,
                                  struct scan_completion *completion) {
  struct scan_task *task = malloc(sizeof(*task));

  if (!task)
    return false;

  task->on_demand = true;
  task->reqid = 0;
  task->pid = 0;
  memset(&task->ident, 0, sizeof(task->ident));
  snprintf(task->path, sizeof(task->path), "%s", path ? path : "");
  task->sha256_hex[0] = '\0';
  task->fd = fd;
  task->completion = completion;
  task->fan = NULL;

  return queue_push(task, true);
}

/* ---- fanotify exec-permission enforcement: listener (#176) ----
 *
 * One dedicated thread (fan_listener_main()) reads FAN_OPEN_EXEC_PERM
 * events. Each event carries an fd for the exact image the kernel is
 * about to exec - the spike (spike/fanotify/, phase 5) showed renaming
 * a decoy over the path mid-event changes neither what that fd reads
 * nor what runs - so the scan goes through that fd and there is no
 * path to re-open or race. Cache hits are answered on the listener
 * thread itself; misses go to the shared worker pool as a scan_task.
 *
 * The kernel has no timeout for permission events: an unanswered one
 * holds that exec forever. So the listener is also the watchdog. Every
 * miss gets a deadline (AVD_FANOTIFY_TIMEOUT_MS); if no worker has
 * answered by then, the listener answers with the operator's daemon
 * policy - FAN_ALLOW under the default fail-open, FAN_DENY only when
 * /proc/kernel_av_daemon_policy says fail-closed - exactly as the
 * kernel does for a netlink request avd never answers. A full scan
 * queue is answered the same way, immediately: this thread must never
 * block behind the backlog, or one slow scan stalls every exec on the
 * system.
 *
 * Re-entrancy: avd never execs anything (enforced by
 * tests/test_avd_no_exec.sh), and FAN_OPEN_EXEC_PERM fires only on
 * exec opens - not on avd's own read-opens of rules, corpora or
 * quarantine files, and not on ld.so's library mmap - so nothing avd
 * does while answering an event can raise another one it would have
 * to answer. Events from avd's own pid are allowed unconditionally
 * anyway, as a belt-and-braces guard. */

/* One held exec. Shared by the listener (which keeps it on its list
 * until answered, for the watchdog) and, on a cache miss, the worker
 * that scans it. `responded` decides who answers: whoever flips it
 * under fan_pending_lock writes the one response, the other side then
 * never writes for this fd. `refs` (also under the lock) frees the
 * record when both sides are done with it.
 *
 * The event fd is owned by the task once it is queued - the worker
 * closes it after answering (or after finding the watchdog already
 * answered). It must stay open until then: a response names the event
 * by fd number, so closing it early would let the number be reused by
 * the next event and a late write could answer the wrong exec. */
struct fan_pending {
  struct fan_pending *next; /* listener's list, listener thread only */
  int fd;
  pid_t pid;
  struct stat st;       /* at event time - the cache key */
  struct timespec seen; /* CLOCK_REALTIME just before that fstat() */
  uint64_t gen;         /* fan_cache_gen at event time */
  struct timespec deadline;
  bool responded;
  int refs;
};
static pthread_mutex_t fan_pending_lock = PTHREAD_MUTEX_INITIALIZER;
static struct fan_pending *fan_pending_head;
static bool fan_stop; /* under fan_pending_lock */

/* Caller holds fan_pending_lock, so exactly one response is ever
 * written per event. A no-op once fan_disable() has closed the group:
 * the kernel has released every event of it, and fan_fd's old number
 * may already belong to an unrelated file. */
static void fan_respond(int event_fd, bool allow) {
  struct fanotify_response r = {.fd = event_fd,
                                .response = allow ? FAN_ALLOW : FAN_DENY};

  if (fan_fd < 0)
    return;
  if (write(fan_fd, &r, sizeof(r)) != (ssize_t)sizeof(r))
    fprintf(stderr, "avd: fanotify response write failed: %s\n",
            strerror(errno));
}

/* The kernel's daemon-unavailable policy (see daemon_policy_proc_write()
 * in av/main.c), re-read each time it is needed so `avctl policy set`
 * applies to the next timeout without restarting avd. Unreadable (module
 * not loaded) means the default: fail-open. */
static bool fan_policy_fail_closed(void) {
  char buf[32] = "";
  int fd = open("/proc/kernel_av_daemon_policy", O_RDONLY | O_CLOEXEC);
  ssize_t n;

  if (fd < 0)
    return false;
  n = read(fd, buf, sizeof(buf) - 1);
  close(fd);
  if (n <= 0)
    return false;
  buf[n] = '\0';
  return strncmp(buf, "fail-closed", 11) == 0;
}

static void fan_fd_path(int fd, char *out, size_t out_len) {
  char link[64];
  ssize_t n;

  snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
  n = readlink(link, out, out_len - 1);
  if (n < 0)
    snprintf(out, out_len, "(fd %d)", fd);
  else
    out[n] = '\0';
}

static void fan_unref(struct fan_pending *p) {
  bool last;

  pthread_mutex_lock(&fan_pending_lock);
  last = --p->refs == 0;
  pthread_mutex_unlock(&fan_pending_lock);
  if (last)
    free(p);
}

static void fan_count(uint64_t *counter) {
  pthread_mutex_lock(&metrics_lock);
  (*counter)++;
  pthread_mutex_unlock(&metrics_lock);
}

/* Worker side of a cache miss. */
static void fan_run_task(struct fan_pending *p) {
  struct scan_result res;
  struct stat after;
  char path[PATH_MAX];
  bool late, released;

  fan_fd_path(p->fd, path, sizeof(path));
  perform_scan(p->fd, path, NULL, (uint32_t)p->pid, false, &res);
  /* Stored before answering: the kernel's own bprm_check request for
   * this exec can only arrive after FAN_ALLOW, and should find it. */
  if (fstat(p->fd, &after) == 0)
    fan_cache_store(&p->st, &after, &p->seen, p->gen, &res);

  pthread_mutex_lock(&fan_pending_lock);
  late = p->responded;
  released = fan_fd < 0;
  if (!late && !released)
    fan_respond(p->fd,
                res.verdict != AV_VERDICT_MALICIOUS && !res.deny_exec);
  p->responded = true;
  pthread_mutex_unlock(&fan_pending_lock);

  /* Released: fan_disable() closed the group and already said so. */
  if (late && !released)
    fprintf(stderr,
            "avd: %s verdict for exec of \"%s\" (pid %d) arrived after the "
            "watchdog had already answered by policy%s\n",
            res.verdict == AV_VERDICT_MALICIOUS ? "MALICIOUS" : "CLEAN", path,
            (int)p->pid,
            res.verdict == AV_VERDICT_MALICIOUS
                ? " - left to the kernel's post-exec check"
                : "");
  else if (!late && !released && res.verdict == AV_VERDICT_MALICIOUS) {
    fan_count(&fan_denied);
    printf("avd: BLOCKED exec of \"%s\" (pid %d): %s\n", path, (int)p->pid,
           res.rule_name);
  }

  close(p->fd);
  fan_unref(p);
}

/* Worker side of a miss queued while startup was still incomplete and avd
 * then stopped instead of serving (see serve_wait()): answered by policy, as
 * the watchdog would, without a scan. */
static void fan_drop_task(struct fan_pending *p) {
  bool fail_closed = fan_policy_fail_closed();
  bool answer;
  char path[PATH_MAX];

  pthread_mutex_lock(&fan_pending_lock);
  answer = !p->responded && fan_fd >= 0;
  if (answer)
    fan_respond(p->fd, !fail_closed);
  p->responded = true;
  pthread_mutex_unlock(&fan_pending_lock);

  if (answer) {
    fan_count(&fan_fallbacks);
    fan_fd_path(p->fd, path, sizeof(path));
    fprintf(stderr,
            "avd: startup did not complete - exec of \"%s\" (pid %d) %s "
            "by daemon policy (%s) without a scan\n",
            path, (int)p->pid, fail_closed ? "DENIED" : "allowed",
            fail_closed ? "fail-closed" : "fail-open");
  }
  close(p->fd);
  fan_unref(p);
}

/* Listener side: answer every pending exec a worker has not answered
 * by its deadline, and drop answered ones from the list. With
 * `force_all`, everything still unanswered is answered now (shutdown).
 * Returns ms until the next unanswered deadline, or -1 if none. */
static long fan_expire(bool force_all) {
  struct fan_pending **pp = &fan_pending_head;
  struct timespec now;
  long next = -1;
  bool fail_closed = false, policy_read = false;

  clock_gettime(CLOCK_MONOTONIC, &now);
  pthread_mutex_lock(&fan_pending_lock);
  while (*pp) {
    struct fan_pending *p = *pp;
    long left = (long)(p->deadline.tv_sec - now.tv_sec) * 1000 +
                (p->deadline.tv_nsec - now.tv_nsec) / 1000000L;

    if (!p->responded && fan_fd < 0) {
      /* Group closed by fan_disable(): the kernel already let it
       * through, there is nothing left to answer or report. */
      p->responded = true;
    } else if (!p->responded && (force_all || left <= 0)) {
      char path[PATH_MAX];

      if (!policy_read) {
        /* A small proc read under the lock - acceptable, since this
         * only runs once per sweep and only when a scan is overdue. */
        fail_closed = fan_policy_fail_closed();
        policy_read = true;
      }
      fan_respond(p->fd, !fail_closed);
      p->responded = true;
      fan_count(&fan_fallbacks);
      fan_fd_path(p->fd, path, sizeof(path));
      fprintf(stderr,
              "avd: no verdict for exec of \"%s\" (pid %d) within %d ms - "
              "%s by daemon policy (%s)\n",
              path, (int)p->pid, avd_fan_timeout_ms,
              fail_closed ? "DENIED" : "allowed",
              fail_closed ? "fail-closed" : "fail-open");
    }
    if (p->responded) {
      *pp = p->next;
      if (--p->refs == 0)
        free(p);
      continue;
    }
    if (next < 0 || left < next)
      next = left;
    pp = &p->next;
  }
  pthread_mutex_unlock(&fan_pending_lock);
  return next;
}

static void fan_handle_event(const struct fanotify_event_metadata *m) {
  struct fan_pending *p;
  struct scan_task *task;
  struct stat st;
  struct timespec seen;
  uint8_t cached;
  char cached_rule[AV_RULE_NAME_MAXLEN + 1];

  if (m->fd < 0) /* FAN_NOFD: queue overflow notice, nothing to answer */
    return;
  if (!(m->mask & FAN_OPEN_EXEC_PERM)) {
    close(m->fd);
    return;
  }
  fan_count(&fan_events_total);

  /* Allowed without a scan: our own pid (see the re-entrancy note
   * above), and anything that is not a regular file (the exec itself
   * refuses those with EACCES regardless). */
  clock_gettime(CLOCK_REALTIME, &seen);
  if (m->pid == getpid() || fstat(m->fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    pthread_mutex_lock(&fan_pending_lock);
    fan_respond(m->fd, true);
    pthread_mutex_unlock(&fan_pending_lock);
    close(m->fd);
    return;
  }

  if (fan_cache_lookup(&st, &cached, cached_rule, sizeof(cached_rule))) {
    pthread_mutex_lock(&fan_pending_lock);
    fan_respond(m->fd, cached != AV_VERDICT_MALICIOUS);
    pthread_mutex_unlock(&fan_pending_lock);
    fan_count(&fan_cache_hits);
    if (cached == AV_VERDICT_MALICIOUS) {
      char path[PATH_MAX];

      fan_count(&fan_denied);
      fan_fd_path(m->fd, path, sizeof(path));
      printf("avd: BLOCKED exec of \"%s\" (pid %d): %s (cached verdict)\n",
             path, (int)m->pid, cached_rule);
    }
    close(m->fd);
    return;
  }
  /* A verdict has to be computed for this exec. Count the lookup miss
   * here (where the pre-exec cache is consulted) rather than in
   * fan_cache_lookup(), which is also used by the post-exec netlink
   * fallback path. Own-pid and non-regular execs allow without a
   * lookup and are therefore neither hits nor misses. */
  fan_count(&fan_cache_misses);

  p = calloc(1, sizeof(*p));
  task = p ? calloc(1, sizeof(*task)) : NULL;
  if (task) {
    p->fd = m->fd;
    p->pid = m->pid;
    p->st = st;
    p->seen = seen;
    p->gen = fan_cache_current_gen();
    p->refs = 2;
    clock_gettime(CLOCK_MONOTONIC, &p->deadline);
    p->deadline.tv_sec += avd_fan_timeout_ms / 1000;
    p->deadline.tv_nsec += (long)(avd_fan_timeout_ms % 1000) * 1000000L;
    if (p->deadline.tv_nsec >= 1000000000L) {
      p->deadline.tv_sec++;
      p->deadline.tv_nsec -= 1000000000L;
    }
    task->fd = -1;
    task->fan = p;
    /* Linked before the push: once queued, a worker may answer and
     * drop its reference at any moment, and the listener's reference
     * has to already be on the list for fan_expire() to reap it. */
    p->next = fan_pending_head;
    fan_pending_head = p;
    if (queue_push(task, false))
      return;
    /* queue_push() freed the task. Unlink and answer here. */
    fan_pending_head = p->next;
  } else {
    free(p);
    p = NULL;
  }

  {
    bool fail_closed = fan_policy_fail_closed();
    char path[PATH_MAX];

    pthread_mutex_lock(&fan_pending_lock);
    fan_respond(m->fd, !fail_closed);
    pthread_mutex_unlock(&fan_pending_lock);
    fan_count(&fan_fallbacks);
    fan_fd_path(m->fd, path, sizeof(path));
    fprintf(stderr,
            "avd: scan queue full or shutting down - exec of \"%s\" (pid %d) "
            "%s by daemon policy (%s)\n",
            path, (int)m->pid, fail_closed ? "DENIED" : "allowed",
            fail_closed ? "fail-closed" : "fail-open");
    close(m->fd);
    free(p);
  }
}

/* Reads a whole /proc file into a NUL-terminated heap buffer (proc
 * files report st_size 0, so read until EOF). From offset 0 via
 * pread(), so the same fd can be re-read (mountinfo). Returns NULL on
 * error or past `cap` bytes. */
static char *fan_read_all(int fd, size_t cap, size_t *len_out) {
  size_t len = 0, size = 16384;
  char *buf = malloc(size);

  if (!buf)
    return NULL;
  for (;;) {
    ssize_t n;

    if (len + 1 >= size) {
      char *nb;

      if (size >= cap) {
        free(buf);
        return NULL;
      }
      size *= 2;
      nb = realloc(buf, size);
      if (!nb) {
        free(buf);
        return NULL;
      }
      buf = nb;
    }
    n = pread(fd, buf + len, size - len - 1, (off_t)len);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      free(buf);
      return NULL;
    }
    if (n == 0)
      break;
    len += (size_t)n;
  }
  buf[len] = '\0';
  if (len_out)
    *len_out = len;
  return buf;
}

/* Filesystems marked as of the last pass - only used to log new ones
 * once, not for dedupe across passes: every pass re-issues
 * FAN_MARK_ADD for every markable mount (idempotent - it ORs the mask
 * into the existing mark), so a filesystem unmounted and remounted
 * between two mountinfo wakeups, which reuses its dev number on a new
 * superblock, is still marked. */
static dev_t *fan_marked_devs;
static size_t fan_marked_count;

static bool fan_dev_in(const dev_t *devs, size_t n, dev_t dev) {
  size_t i;

  for (i = 0; i < n; i++)
    if (devs[i] == dev)
      return true;
  return false;
}

/* (Re-)marks every local, exec-capable filesystem in this mount
 * namespace. Returns the number of filesystems marked, -1 if mountinfo
 * itself could not be read. */
static int fan_mark_mounts(int mi_fd) {
  char *buf = fan_read_all(mi_fd, 16 * 1024 * 1024, NULL);
  char *line, *save = NULL;
  dev_t *seen = NULL;
  size_t seen_count = 0, seen_cap = 0;
  int marked = 0;

  if (!buf) {
    fprintf(stderr, "avd: could not read /proc/self/mountinfo: %s\n",
            strerror(errno));
    return -1;
  }

  for (line = strtok_r(buf, "\n", &save); line;
       line = strtok_r(NULL, "\n", &save)) {
    unsigned maj, min;
    char *mp, *fstype;
    bool noexec;
    dev_t dev;

    if (fan_mountinfo_parse_line(line, &maj, &min, &mp, &fstype, &noexec) != 0)
      continue;
    if (noexec || !fan_fstype_markable(fstype))
      continue;
    dev = makedev(maj, min);
    if (fan_dev_in(seen, seen_count, dev))
      continue;
    if (seen_count == seen_cap) {
      size_t ncap = seen_cap ? seen_cap * 2 : 32;
      dev_t *ns = realloc(seen, ncap * sizeof(*seen));

      if (!ns)
        break;
      seen = ns;
      seen_cap = ncap;
    }
    seen[seen_count++] = dev;

    if (fanotify_mark(fan_fd, FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
                      FAN_OPEN_EXEC_PERM, AT_FDCWD, mp) != 0) {
      if (!fan_dev_in(fan_marked_devs, fan_marked_count, dev))
        fprintf(stderr,
                "avd: fanotify: could not mark %s (%s, %u:%u): %s - execs "
                "there are left to the kernel's post-exec check\n",
                mp, fstype, maj, min, strerror(errno));
      continue;
    }
    marked++;
    if (!fan_dev_in(fan_marked_devs, fan_marked_count, dev))
      printf("avd: fanotify: enforcing pre-exec scans on %s (%s, %u:%u)\n", mp,
             fstype, maj, min);
  }

  free(fan_marked_devs);
  fan_marked_devs = seen;
  fan_marked_count = seen_count;
  free(buf);
  return marked;
}

/* Re-reads /proc/kernel_av_signatures and, only if its content changed,
 * swaps in a new SHA-256 snapshot and invalidates the verdict cache.
 * Listener thread only (plus once in main() before it starts). A
 * missing entry (module not loaded) reads as an empty table. */
static void fan_sigs_refresh(void) {
  static unsigned char last_digest[SHA256_DIGEST_SIZE];
  static bool have_last;
  unsigned char digest[SHA256_DIGEST_SIZE];
  struct sha256_ctx ctx;
  struct fan_sig *sigs = NULL, *old;
  size_t len = 0, count = 0, cap = 0, kernel_only = 0;
  char *buf = NULL, *line, *save = NULL;
  int fd = open("/proc/kernel_av_signatures", O_RDONLY | O_CLOEXEC);

  if (fd >= 0) {
    buf = fan_read_all(fd, 16 * 1024 * 1024, &len);
    close(fd);
    if (!buf) {
      fprintf(stderr, "avd: could not read /proc/kernel_av_signatures - "
                      "keeping the previous signature snapshot\n");
      return;
    }
  } else if (errno != ENOENT) {
    /* Only a missing entry means an empty table. Any other failure
     * (EMFILE, ENOMEM, ...) says nothing about the signatures, and
     * swapping in an empty snapshot would drop pre-exec SHA-256
     * enforcement until a later refresh got through. */
    fprintf(stderr,
            "avd: could not open /proc/kernel_av_signatures: %s - "
            "keeping the previous signature snapshot\n",
            strerror(errno));
    return;
  }

  sha256_init(&ctx);
  if (buf)
    sha256_update(&ctx, (const unsigned char *)buf, len);
  sha256_final(&ctx, digest);
  if (have_last && memcmp(digest, last_digest, sizeof(digest)) == 0) {
    free(buf);
    return;
  }

  for (line = buf ? strtok_r(buf, "\n", &save) : NULL; line;
       line = strtok_r(NULL, "\n", &save)) {
    char *algo, *hex, *name;
    int r = fan_sig_parse_line(line, &algo, &hex, &name);

    if (r == 0) {
      kernel_only++;
      continue;
    }
    if (r < 0)
      continue;
    if (count == cap) {
      size_t ncap = cap ? cap * 2 : 64;
      struct fan_sig *ns = realloc(sigs, ncap * sizeof(*sigs));

      if (!ns) {
        fprintf(stderr, "avd: out of memory loading signature snapshot - "
                        "keeping the previous one\n");
        free(sigs);
        free(buf);
        return;
      }
      sigs = ns;
      cap = ncap;
    }
    snprintf(sigs[count].hex, sizeof(sigs[count].hex), "%s", hex);
    snprintf(sigs[count].name, sizeof(sigs[count].name), "%s", name);
    count++;
  }
  free(buf);
  if (count)
    qsort(sigs, count, sizeof(*sigs), fan_sig_cmp);

  pthread_rwlock_wrlock(&fan_sig_lock);
  old = fan_sigs;
  fan_sigs = sigs;
  fan_sig_count = count;
  pthread_rwlock_unlock(&fan_sig_lock);
  free(old);

  /* After the swap, so any scan that sees the new generation also sees
   * the new signatures. */
  pthread_mutex_lock(&fan_cache_lock);
  fan_cache_gen++;
  pthread_mutex_unlock(&fan_cache_lock);

  memcpy(last_digest, digest, sizeof(digest));
  have_last = true;
  printf("avd: signature snapshot: %zu sha256 entr%s enforced pre-exec",
         count, count == 1 ? "y" : "ies");
  if (kernel_only)
    printf(", %zu md5/sha1 entr%s left to the kernel's post-exec check",
           kernel_only, kernel_only == 1 ? "y" : "ies");
  printf("\n");
}

#define FAN_SIG_REFRESH_MS 2000
/* Reads per pass of the listener loop before it goes back to its
 * deadline checks. Under a steady stream of execs the fd never reports
 * EAGAIN, and draining it to empty would keep fan_expire() and the
 * signature refresh from running - leaving a queued exec held past
 * AVD_FANOTIFY_TIMEOUT_MS. poll() is level-triggered, so whatever is
 * left is picked up on the next pass without waiting. */
#define FAN_READ_BATCH 16
/* One batch can still carry thousands of events (a read returns
 * several hundred), and an event that finds the queue full costs a
 * policy read and a log line. So the deadlines are also swept while a
 * batch is being processed, whenever this much time has gone by since
 * the last sweep - by the clock rather than per event, because
 * fan_expire() walks the whole pending list. */
#define FAN_EXPIRE_SLICE_MS 20

static long fan_ms_since(const struct timespec *then) {
  struct timespec now;

  clock_gettime(CLOCK_MONOTONIC, &now);
  return (long)(now.tv_sec - then->tv_sec) * 1000 +
         (now.tv_nsec - then->tv_nsec) / 1000000L;
}

/* Listener only. Gives up pre-exec enforcement for the rest of this
 * run: closing the group makes the kernel allow every permission event
 * of it still unanswered - read or not - and drops every mark, so no
 * exec is left blocked on a listener that has stopped reading. Under
 * fan_pending_lock so no worker's fan_respond() is mid-write on the fd
 * (or writes to its reused number afterwards). The kernel module's
 * post-exec check stays in place, as when fanotify was never enabled. */
static void fan_disable(void) {
  struct fan_sig *old;

  pthread_mutex_lock(&fan_pending_lock);
  close(fan_fd);
  fan_fd = -1;
  pthread_mutex_unlock(&fan_pending_lock);
  atomic_store(&fan_active, false);

  /* Nothing refreshes the snapshot from here on, and perform_scan()
   * relies on it being empty without enforcement - a stale copy would
   * keep matching signatures since removed from the kernel. */
  pthread_rwlock_wrlock(&fan_sig_lock);
  old = fan_sigs;
  fan_sigs = NULL;
  fan_sig_count = 0;
  pthread_rwlock_unlock(&fan_sig_lock);
  free(old);
}

static void *fan_listener_main(void *arg) {
  int mi_fd = (int)(intptr_t)arg;
  /* Aligned for the metadata struct the buffer is read as. */
  char buf[8192] __attribute__((aligned(__alignof__(
      struct fanotify_event_metadata))));
  struct timespec last_refresh, last_sweep;

  clock_gettime(CLOCK_MONOTONIC, &last_refresh);
  while (fan_fd >= 0) {
    struct pollfd pfd[2] = {{.fd = fan_fd, .events = POLLIN},
                            {.fd = mi_fd, .events = POLLPRI}};
    struct timespec now;
    long timeout, next;
    bool stop;
    int pr;

    pthread_mutex_lock(&fan_pending_lock);
    stop = fan_stop;
    pthread_mutex_unlock(&fan_pending_lock);
    if (stop)
      break;

    next = fan_expire(false);
    clock_gettime(CLOCK_MONOTONIC, &last_sweep);
    /* Capped at 200 ms so fan_stop and the signature refresh are
     * noticed promptly even with nothing pending. */
    timeout = (next >= 0 && next < 200) ? next : 200;
    pr = poll(pfd, mi_fd >= 0 ? 2 : 1, (int)timeout);
    if (pr < 0 && errno != EINTR) {
      fprintf(stderr, "avd: fanotify poll failed: %s\n", strerror(errno));
      nanosleep(&(struct timespec){.tv_sec = 0, .tv_nsec = 100000000L}, NULL);
      continue;
    }

    if (pr > 0 && mi_fd >= 0 && (pfd[1].revents & (POLLPRI | POLLERR)))
      fan_mark_mounts(mi_fd);

    if (pr > 0 && (pfd[0].revents & POLLIN)) {
      int reads;

      for (reads = 0; fan_fd >= 0 && reads < FAN_READ_BATCH; reads++) {
        ssize_t n = read(fan_fd, buf, sizeof(buf));
        struct fanotify_event_metadata *m;

        if (n <= 0) {
          if (n < 0 && errno != EAGAIN && errno != EINTR)
            fprintf(stderr, "avd: fanotify read failed: %s\n",
                    strerror(errno));
          break;
        }
        for (m = (struct fanotify_event_metadata *)buf; FAN_EVENT_OK(m, n);
             m = FAN_EVENT_NEXT(m, n)) {
          if (m->vers != FANOTIFY_METADATA_VERSION) {
            /* Nothing in this record - or past it - can be trusted, so
             * neither its fd nor its event can be answered: the group
             * has to go (fanotify(7)). Any event fds left in the buffer
             * stay open; their execs are released with the group. */
            fprintf(stderr,
                    "avd: fanotify metadata version %u, expected %u - "
                    "pre-exec enforcement disabled, the kernel module's "
                    "post-exec check still applies\n",
                    m->vers, FANOTIFY_METADATA_VERSION);
            fan_disable();
            break;
          }
          fan_handle_event(m);
          if (fan_ms_since(&last_sweep) >= FAN_EXPIRE_SLICE_MS) {
            fan_expire(false);
            clock_gettime(CLOCK_MONOTONIC, &last_sweep);
          }
        }
      }
    }

    clock_gettime(CLOCK_MONOTONIC, &now);
    if ((now.tv_sec - last_refresh.tv_sec) * 1000 +
            (now.tv_nsec - last_refresh.tv_nsec) / 1000000L >=
        FAN_SIG_REFRESH_MS) {
      fan_sigs_refresh();
      last_refresh = now;
    }
  }

  /* main() sets fan_stop only after joining every worker, so every
   * queued exec has been answered; this only sweeps the list (and
   * answers anything that somehow is not, rather than leave it held
   * until the fd closes). */
  fan_expire(true);
  return NULL;
}

/* Called from main() before any worker starts. Returns the mountinfo fd
 * the listener should watch (or -1), with fan_active set on success. */
static int fan_setup(void) {
  int mi_fd, marked;

  fan_fd = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK,
                         O_RDONLY | O_LARGEFILE | O_CLOEXEC);
  if (fan_fd < 0) {
    fprintf(stderr,
            "avd: fanotify_init failed: %s - pre-exec enforcement disabled, "
            "the kernel module's post-exec check still applies\n",
            strerror(errno));
    return -1;
  }

  fan_cache = calloc(FAN_CACHE_SLOTS, sizeof(*fan_cache));
  if (!fan_cache) {
    fprintf(stderr, "avd: could not allocate the fanotify verdict cache - "
                    "pre-exec enforcement disabled\n");
    close(fan_fd);
    fan_fd = -1;
    return -1;
  }

  /* Snapshot before marking: the first held exec should already be
   * judged against the signature table. */
  fan_sigs_refresh();

  mi_fd = open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC);
  marked = mi_fd >= 0 ? fan_mark_mounts(mi_fd) : -1;
  if (marked <= 0) {
    fprintf(stderr, "avd: fanotify: no filesystem could be marked - "
                    "pre-exec enforcement disabled\n");
    if (mi_fd >= 0)
      close(mi_fd);
    close(fan_fd); /* drops any mark that did get placed */
    fan_fd = -1;
    free(fan_cache);
    fan_cache = NULL;
    return -1;
  }

  atomic_store(&fan_active, true);
  printf("avd: fanotify pre-exec enforcement active on %d filesystem(s), "
         "verdict deadline %d ms\n",
         marked, avd_fan_timeout_ms);
  return mi_fd;
}

/* Called from main() after every worker has been joined. */
static void fan_teardown(pthread_t listener, bool listener_started, int mi_fd) {
  if (listener_started) {
    pthread_mutex_lock(&fan_pending_lock);
    fan_stop = true;
    pthread_mutex_unlock(&fan_pending_lock);
    pthread_join(listener, NULL);
  }
  /* Closing the group fd releases every mark; any permission event
   * still unread at this point is allowed by the kernel. */
  if (fan_fd >= 0)
    close(fan_fd);
  fan_fd = -1;
  if (mi_fd >= 0)
    close(mi_fd);
}

/* Test-only hold gate (see avd_test_scan_hold_path's comment), shared
 * by on-demand and fanotify scans - the fanotify watchdog test pins the
 * single worker here so a held exec provably outlives its deadline. */
static void test_scan_hold_gate(void) {
  /* The first scan to arrive sets an "entered" flag and then
   * polls for a "release" flag, holding the single worker so the
   * test's second SCAN provably queues behind it. Flag files, not
   * a FIFO: FIFOs deadlock this exact setup (writer-open blocks
   * for a reader that only appears after scan 1 arrives; a dummy
   * reader of its own defeats the EOF release). No-op when the
   * env var is unset (production). Only the first scan takes the
   * gate - a per-process flag, reset never, so the held scan plus
   * every scan after it proceeds normally once the release file
   * appears. The entered file has a fixed name (hold dir +
   * "/entered") so the test can poll for arrival without parsing
   * the daemon log past its block buffering. */
  if (avd_test_scan_hold_path) {
    static bool hold_taken;
    static pthread_mutex_t hold_lock = PTHREAD_MUTEX_INITIALIZER;
    bool take = false;

    pthread_mutex_lock(&hold_lock);
    if (!hold_taken) {
      hold_taken = true;
      take = true;
    }
    pthread_mutex_unlock(&hold_lock);

    if (take) {
      char entered[PATH_MAX];
      char release[PATH_MAX];
      int n;

      n = snprintf(entered, sizeof(entered), "%s/entered",
                   avd_test_scan_hold_path);
      if (n > 0 && (size_t)n < sizeof(entered)) {
        int efd = open(entered, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (efd >= 0)
          close(efd);
      }
      n = snprintf(release, sizeof(release), "%s/release",
                   avd_test_scan_hold_path);
      if (n > 0 && (size_t)n < sizeof(release)) {
        /* Poll, don't block: a blocking primitive here is what
         * made every earlier revision of this gate hang the
         * suite on a missed wakeup instead of failing loudly.
         * Shutdown-aware: main sets shutting_down and joins
         * this worker, so polling release forever here would
         * hang that join if the test exits without releasing. */
        for (;;) {
          struct stat st;
          struct timespec ts = {.tv_sec = 0, .tv_nsec = 50 * 1000 * 1000};
          bool stop;

          pthread_mutex_lock(&queue_lock);
          stop = shutting_down;
          pthread_mutex_unlock(&queue_lock);
          if (!atomic_load(&running) || stop)
            break;
          if (stat(release, &st) == 0)
            break;
          nanosleep(&ts, NULL);
        }
      }
    }
  }

}

/* Consumer side - runs on each of the avd_scan_threads worker
 * threads. Blocks for work, exits once shutting_down is set AND the
 * queue has drained (rather than abandoning whatever's still queued,
 * since those requests are otherwise silently lost with no verdict
 * sent) - draining (not abandoning) is also what lets a control
 * connection thread blocked in cmd_scan() rely on its on-demand task
 * always being executed and signaled, even across shutdown. */
static void *scan_worker_main(void *arg) {
  /* False: avd stopped before startup completed, so every task is
   * answered unscanned - see serve_wait(). Still drained, not abandoned,
   * for the same reasons as above. */
  bool serve;

  (void)arg;
  serve = serve_wait();
  for (;;) {
    struct scan_task *task;
    struct timespec dequeue_time;

    pthread_mutex_lock(&queue_lock);
    while (!queue_head && !shutting_down)
      pthread_cond_wait(&queue_not_empty, &queue_lock);

    if (!queue_head && shutting_down) {
      pthread_mutex_unlock(&queue_lock);
      break;
    }

    task = queue_head;
    queue_head = task->next;
    if (!queue_head)
      queue_tail = NULL;
    queue_len--;
    scan_in_flight++;
    /* Sample the clock while still holding queue_lock: reading it after
     * unlocking can include time the worker was descheduled, inflating
     * the reported queue latency. */
    clock_gettime(CLOCK_MONOTONIC, &dequeue_time);
    pthread_cond_signal(&queue_not_full);
    pthread_mutex_unlock(&queue_lock);

    /* Record pending latency: time from enqueue to dequeue (issue #105).
     * The clock was sampled at dequeue, under queue_lock; the arithmetic
     * below does not need the lock and can run afterwards. */
    {
      int64_t pending_ms;

      /* Same borrow-one-second logic as scan_time in perform_scan(). */
      pending_ms = (int64_t)(dequeue_time.tv_sec - task->enqueue_time.tv_sec) * 1000;
      if (dequeue_time.tv_nsec < task->enqueue_time.tv_nsec)
        pending_ms -= 1000;
      pending_ms += (dequeue_time.tv_nsec - task->enqueue_time.tv_nsec +
                     (dequeue_time.tv_nsec < task->enqueue_time.tv_nsec ? 1000000000L : 0)) /
                    1000000L;
      if (pending_ms < 0)
        pending_ms = 0;

      pthread_mutex_lock(&metrics_lock);
      pending_count++;
      pending_time_total_ms += (uint64_t)pending_ms;
      if ((uint64_t)pending_ms > pending_time_max_ms)
        pending_time_max_ms = (uint64_t)pending_ms;
      pthread_mutex_unlock(&metrics_lock);
    }

    if (!serve) {
      if (task->fan) {
        fan_drop_task(task->fan);
      } else if (task->on_demand) {
        struct scan_completion *c = task->completion;

        close(task->fd);
        pthread_mutex_lock(&c->lock);
        c->not_scanned = true;
        c->completed = true;
        pthread_cond_signal(&c->done);
        pthread_mutex_unlock(&c->lock);
      }
      /* A kernel request is dropped: the kernel applies its daemon
       * policy when no verdict comes, as for a full queue. */
      pthread_mutex_lock(&queue_lock);
      scan_in_flight--;
      pthread_mutex_unlock(&queue_lock);
      free(task);
      continue;
    }

    if (task->fan) {
      test_scan_hold_gate();
      fan_run_task(task->fan);
      pthread_mutex_lock(&queue_lock);
      scan_in_flight--;
      pthread_mutex_unlock(&queue_lock);
      free(task);
      continue;
    }

    if (task->on_demand) {
      /* Control-socket SCAN: same shared core as the kernel path, but
       * the result goes back to the waiting connection thread rather
       * than over netlink - and the reply formatting stays on that
       * thread, so this side only hands the result over. Signaled
       * under the completion's own lock (predicate + signal together,
       * so the waiter can't miss it), then this thread never touches
       * `completion` again - the waiter owns its stack slot from the
       * wake onwards. */
      struct scan_completion *c;
      struct scan_result result;

      test_scan_hold_gate();
      c = task->completion;
      perform_scan(task->fd, task->path, NULL, 0, true, &result);
      close(task->fd);
      pthread_mutex_lock(&c->lock);
      c->result = result;
      c->completed = true;
      pthread_cond_signal(&c->done);
      pthread_mutex_unlock(&c->lock);
      pthread_mutex_lock(&queue_lock);
      scan_in_flight--;
      pthread_mutex_unlock(&queue_lock);
      free(task);
      continue;
    }

    handle_scan_request(task->reqid, task->pid, &task->ident, task->path,
                        task->sha256_hex);
    pthread_mutex_lock(&queue_lock);
    scan_in_flight--;
    pthread_mutex_unlock(&queue_lock);
    free(task);
  }

  /* Closing this thread's worker socket makes the worker exit; with
   * privilege separation off this does nothing. */
  privsep_release_thread_worker();
  return NULL;
}

/* maxlen bounds are defense-in-depth, not the primary guard - msg_handler()
 * below already rejects anything not from the kernel (nlmsg_get_src()
 * check), and the kernel always sends AV_A_PATH/AV_A_SHA256 well within
 * these sizes (PATH_MAX and a 64-hex-char digest + NUL respectively, see
 * netlink_proto.h). Bounding them anyway means a future kernel-side bug
 * or protocol change can't hand this process an unbounded string to deal
 * with by accident. */
static struct nla_policy av_policy[AV_A_MAX + 1] = {
    [AV_A_REQID] = {.type = NLA_U64},
    [AV_A_PID] = {.type = NLA_U32},
    [AV_A_PATH] = {.type = NLA_STRING, .maxlen = AV_PATH_ATTR_MAXLEN},
    [AV_A_SHA256] = {.type = NLA_STRING, .maxlen = AV_SHA256_ATTR_MAXLEN + 1},
    [AV_A_DEV_MAJOR] = {.type = NLA_U32},
    [AV_A_DEV_MINOR] = {.type = NLA_U32},
    [AV_A_INO] = {.type = NLA_U64},
};

static int msg_handler(struct nl_msg *msg, void *arg) {
  (void)arg;
  struct nlmsghdr *nlh = nlmsg_hdr(msg);
  struct genlmsghdr *gnlh = nlmsg_data(nlh);
  struct nlattr *attrs[AV_A_MAX + 1];

  if (genlmsg_parse(nlh, 0, attrs, AV_A_MAX, av_policy) < 0) {
    fprintf(stderr, "avd: failed to parse incoming message\n");
    return NL_SKIP;
  }

  /* AV_C_SCAN_REQUEST must originate from the kernel (source portid ==
   * 0). Unlike AV_C_VERDICT on the kernel side (see the daemon_portid
   * check in netlink_chan.c's av_nl_verdict_doit()), nothing here
   * restricts who may unicast a message straight to this socket's
   * portid: this process never registers its own genl_family, so
   * GENL_ADMIN_PERM (which only gates access to a *kernel*-registered
   * .doit handler) doesn't apply to it at all. Any local process that
   * knows avd's portid - which defaults to avd's own pid via netlink
   * autobind, so it's as discoverable as `pgrep avd` - could otherwise
   * forge a SCAN_REQUEST with an arbitrary path/reqid directly to this
   * socket, bypassing the kernel (and any CAP_NET_ADMIN requirement)
   * entirely: flooding the bounded scan queue to starve real
   * detection, or directing this (typically root) daemon to
   * scan/quarantine a path of the attacker's choosing.
   *
   * MUST check nlmsg_get_src(msg)->nl_pid, NOT nlh->nlmsg_pid: the
   * latter is part of the message payload itself, written by whoever
   * constructed the message (our own kernel code happens to put 0
   * there via genlmsg_put()'s `port` argument, but nothing stops a
   * forged message from claiming the same value) - checking it
   * defeats the whole point of this guard, since the exact spoofer
   * this is meant to stop would just set that field to 0 themselves.
   * nlmsg_get_src() instead returns the sockaddr_nl the kernel itself
   * populated from the delivering socket's real, kernel-enforced
   * portid (via the recvmsg() call's out-of-band source address, same
   * trust boundary as genl_info->snd_portid on the kernel side) -
   * that's not attacker-writable. */
  if (gnlh->cmd == AV_C_SCAN_REQUEST) {
    struct sockaddr_nl *src = nlmsg_get_src(msg);

    if (!src || src->nl_pid != 0) {
      fprintf(stderr,
              "avd: SCAN_REQUEST from non-kernel portid %u ignored "
              "(possible spoofed request)\n",
              src ? src->nl_pid : (uint32_t)-1);
      return NL_SKIP;
    }
  }

  if (gnlh->cmd == AV_C_SCAN_REQUEST) {
    if (!attrs[AV_A_REQID] || !attrs[AV_A_PATH]) {
      fprintf(stderr, "avd: malformed SCAN_REQUEST (missing attrs)\n");
      return NL_SKIP;
    }
    /* All three or none: a partial set is treated as an old kernel
     * rather than matched against a half-filled identity. */
    struct scan_ident ident = {0};
    if (attrs[AV_A_DEV_MAJOR] && attrs[AV_A_DEV_MINOR] && attrs[AV_A_INO]) {
      ident.present = true;
      ident.dev_major = nla_get_u32(attrs[AV_A_DEV_MAJOR]);
      ident.dev_minor = nla_get_u32(attrs[AV_A_DEV_MINOR]);
      ident.ino = nla_get_u64(attrs[AV_A_INO]);
    }
    if (!enqueue_scan_task(
            nla_get_u64(attrs[AV_A_REQID]),
            attrs[AV_A_PID] ? nla_get_u32(attrs[AV_A_PID]) : 0, &ident,
            nla_get_string(attrs[AV_A_PATH]),
            attrs[AV_A_SHA256] ? nla_get_string(attrs[AV_A_SHA256]) : ""))
      fprintf(stderr,
              "avd: dropped SCAN_REQUEST reqid=%llu (shutting down or "
              "out of memory) - kernel side will fail open on timeout\n",
              (unsigned long long)nla_get_u64(attrs[AV_A_REQID]));
  }

  return NL_OK;
}

static int register_with_kernel(void) {
  struct nl_msg *msg;
  int ret;

  msg = nlmsg_alloc();
  if (!msg)
    return -1;

  if (!genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, family_id, 0, 0,
                   AV_C_REGISTER, AV_GENL_VERSION)) {
    nlmsg_free(msg);
    return -1;
  }

  ret = nl_send_auto(sock, msg);
  nlmsg_free(msg);
  return ret < 0 ? -1 : 0;
}

/* ------------------------------------------------------------------
 * Control socket - avctl/GUI management path. See
 * docs/avd-socket-protocol.md for the full wire protocol; this is the
 * implementation side of that document.
 * ------------------------------------------------------------------ */

static int write_all(int fd, const char *buf, size_t len) {
  size_t off = 0;

  while (off < len) {
    ssize_t n = write(fd, buf + off, len - off);

    if (n < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    /* Same no-progress guard as the new loops above: a zero-byte
     * write would otherwise spin here forever holding a control
     * connection slot. */
    if (n == 0) {
      errno = EIO;
      return -1;
    }
    off += (size_t)n;
  }
  return 0;
}

static void send_err(int fd, const char *msg) {
  char buf[256];

  snprintf(buf, sizeof(buf), "ERR %s\n", msg);
  write_all(fd, buf, strlen(buf));
}

/* read_line(), quarantine_id_valid(), parse_verdicts_count(), and
 * PREFIX_MATCH() live in control_parse.h - shared with the adversarial
 * test (tests/test_parser_robustness.sh) so the suite exercises the
 * production implementation rather than a copy that could drift. */
static void cmd_status(int fd) {
  /* 512: five uint64 metrics (each up to 20 digits) joined the six
   * original fields - 256 still fit but with no headroom worth
   * trusting; snprintf() would silently truncate the tail. */
  char row[512];
  /* Queued + in-service: queue_len alone drops to 0 the moment the
   * single worker picks the second scan up (it then blocks in the
   * hold gate with nothing queued behind it), so a test polling
   * STATUS for "the second scan is inside the daemon" would race.
   * in_flight counts tasks dequeued but not yet completed
   * (incremented under queue_lock at pop, decremented at completion)
   * so queued + in-flight is the stable "scans inside" signal. */
  size_t qlen;
  /* Snapshot under metrics_lock (see the globals' comment): STATUS
   * must never report a torn total/accumulator pair. avg is derived,
   * not stored - total/count with a zero-count guard, so a fresh
   * daemon reports 0 rather than dividing by zero. Appended after
   * scan_threads, so field indices 0-5 are byte-stable for existing
   * parsers (notably tests/test_avd_socket.sh's $5 queueing poll). */
  uint64_t total, malicious, time_total, time_max, last_ms, avg_ms;
  uint64_t pending_total, pending_max, pending_avg_ms, pending_count_snap;
  uint64_t f_events, f_hits, f_misses, f_denied, f_fallbacks;

  pthread_mutex_lock(&queue_lock);
  qlen = queue_len + scan_in_flight;
  pthread_mutex_unlock(&queue_lock);

  pthread_mutex_lock(&metrics_lock);
  total = scans_total;
  malicious = scans_malicious;
  time_total = scan_time_total_ms;
  time_max = scan_time_max_ms;
  last_ms = last_scan_ms;
  pending_total = pending_time_total_ms;
  pending_max = pending_time_max_ms;
  pending_count_snap = pending_count;
  f_events = fan_events_total;
  f_hits = fan_cache_hits;
  f_misses = fan_cache_misses;
  f_denied = fan_denied;
  f_fallbacks = fan_fallbacks;
  pthread_mutex_unlock(&metrics_lock);
  avg_ms = total ? time_total / total : 0;
  pending_avg_ms = pending_count_snap ? pending_total / pending_count_snap : 0;

  write_all(fd, "OK\n", 3);
  write_all(fd, "COUNT 1\n", 8);
  /* fanotify fields (#176) appended after last_scan_ms for the same
   * byte-stability reason as the scan metrics above. Pending latency
   * metrics (issue #105) appended after fan_fallbacks for the same reason,
   * and the cache miss counter (#260) after pending_avg_ms. Existing
   * field positions never move - new counters always go on the end. */
  snprintf(row, sizeof(row),
           "%ld\t%d\t%zu\t%zu\t%zu\t%d\t%llu\t%llu\t%llu\t%llu\t%llu"
           "\t%d\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\n",
           (long)(time(NULL) - start_time), compiled_rules ? 1 : 0,
           fuzzy_corpus_count, tlsh_corpus_count, qlen, avd_scan_threads,
           (unsigned long long)total, (unsigned long long)malicious,
           (unsigned long long)avg_ms, (unsigned long long)time_max,
           (unsigned long long)last_ms, atomic_load(&fan_active) ? 1 : 0,
           (unsigned long long)f_events, (unsigned long long)f_hits,
           (unsigned long long)f_denied, (unsigned long long)f_fallbacks,
           (unsigned long long)pending_total, (unsigned long long)pending_max,
           (unsigned long long)pending_avg_ms,
            (unsigned long long)f_misses);
  write_all(fd, row, strlen(row));
  write_all(fd, "END\n", 4);
}

/* A peer may only see verdict history for files it owns - root sees
 * everything, an entry whose owner couldn't be determined ((uid_t)-1,
 * see perform_scan()) is root-only. Without this, any local user could
 * read every other user's (and root's) scanned paths and SHA-256
 * hashes over the world-writable control socket. */
static bool verdict_visible_to(const struct verdict_record *rec,
                               uid_t peer_uid, bool is_root) {
  return is_root || rec->uid == peer_uid;
}

static void cmd_verdicts_recent(int fd, size_t n, uid_t peer_uid,
                                bool is_root) {
  struct verdict_record *snap;
  char hdr[32];
  size_t avail, take, i;

  pthread_mutex_lock(&verdict_history_lock);
  avail = verdict_history_count;
  snap = avail ? malloc(avail * sizeof(*snap)) : NULL;
  if (avail && !snap) {
    pthread_mutex_unlock(&verdict_history_lock);
    send_err(fd, "out of memory");
    return;
  }
  for (i = 0; i < avail; i++) {
    /* Newest first - see verdict_history_next's own comment for why
     * (verdict_history_next - 1 - i) mod MAX is the i-th most recent
     * entry. */
    size_t idx = (verdict_history_next + AVD_VERDICT_HISTORY_MAX - 1 - i) %
                AVD_VERDICT_HISTORY_MAX;
    snap[i] = verdict_history[idx];
  }
  pthread_mutex_unlock(&verdict_history_lock);

  /* Two passes over the (already newest-first, at most
   * AVD_VERDICT_HISTORY_MAX = 500 rows) snapshot: first count how many
   * this peer may see so COUNT is accurate before any row is sent (the
   * wire format requires COUNT up front - see docs/avd-socket-protocol.md),
   * then emit exactly those, still capped at `n`. */
  take = 0;
  for (i = 0; i < avail && take < n; i++) {
    if (verdict_visible_to(&snap[i], peer_uid, is_root))
      take++;
  }

  write_all(fd, "OK\n", 3);
  snprintf(hdr, sizeof(hdr), "COUNT %zu\n", take);
  write_all(fd, hdr, strlen(hdr));
  for (i = 0, take = 0; i < avail && take < n; i++) {
    /* Escaped on emit (#59): snap[i].path is an attacker-influenced
     * filename and may legally contain '\t'/'\n', which would shift
     * fields or inject rows into this tab/newline-framed response.
     * rule_name is internal (a YARA identifier) but escaped the same
     * way so every variable-text field shares one invariant: no raw
     * tab/newline ever reaches the wire. Buffers are 3x by
     * construction (WIRE_ESCAPE_MAX_EXPANSION), so escape failure is
     * impossible - the "?" fallback below only keeps COUNT/END
     * framing exact if that ever stops being true. */
    char row[AVD_ESCAPED_PATH_MAX + 512];
    char esc_path[AVD_ESCAPED_PATH_MAX];
    char esc_rule[sizeof(snap[i].rule_name) * WIRE_ESCAPE_MAX_EXPANSION + 1];
    int rn;

    if (!verdict_visible_to(&snap[i], peer_uid, is_root))
      continue;
    take++;

    if (wire_escape(snap[i].path, esc_path, sizeof(esc_path)) != 0 ||
        wire_escape(snap[i].rule_name, esc_rule, sizeof(esc_rule)) != 0) {
      snprintf(row, sizeof(row), "%llu\t%ld\t%u\t?\t%s\t?\t?\t%d\t%d\n",
               (unsigned long long)snap[i].id, (long)snap[i].timestamp,
               snap[i].pid, snap[i].sha256_hex,
               snap[i].score, snap[i].on_demand ? 1 : 0);
    } else {
      rn = snprintf(row, sizeof(row),
                    "%llu\t%ld\t%u\t%s\t%s\t%s\t%s\t%d\t%d\n",
                    (unsigned long long)snap[i].id, (long)snap[i].timestamp,
                    snap[i].pid, esc_path, snap[i].sha256_hex,
                    snap[i].verdict == AV_VERDICT_MALICIOUS ? "MALICIOUS" : "CLEAN",
                    esc_rule, snap[i].score, snap[i].on_demand ? 1 : 0);
      if (rn < 0 || (size_t)rn >= sizeof(row))
        snprintf(row, sizeof(row),
                 "%llu\t%ld\t%u\t?\t%s\t?\t?\t%d\t%d\n",
                 (unsigned long long)snap[i].id, (long)snap[i].timestamp,
                 snap[i].pid, snap[i].sha256_hex,
                 snap[i].score, snap[i].on_demand ? 1 : 0);
    }
    /* Stop at the first failed write rather than pressing on through
     * the rest of `take` rows - SO_SNDTIMEO (see control_conn_main())
     * bounds each individual write_all() call, not this whole loop,
     * so a client that stops reading would otherwise make this
     * connection (and its AVD_CONTROL_MAX_CONNS slot) pay a full
     * timeout interval PER REMAINING ROW instead of just one. */
    if (write_all(fd, row, strlen(row)) != 0) {
      free(snap);
      return;
    }
  }
  write_all(fd, "END\n", 4);
  free(snap);
}

static int filter_quarantined(const struct dirent *de) {
  static const char suffix[] = ".quarantined";
  size_t suflen = sizeof(suffix) - 1;
  size_t len = strlen(de->d_name);

  return len > suflen && !strcmp(de->d_name + len - suflen, suffix);
}

static void cmd_quarantine_list(int fd, uid_t peer_uid, bool is_root) {
  struct dirent **namelist;
  char hdr[32];
  int n, i;
  bool *visible = NULL;
  int visible_count = 0;

  n = scandir(quarantine_dir, &namelist, filter_quarantined, alphasort);
  if (n < 0) {
    send_err(fd, "could not read quarantine directory");
    return;
  }

  /* Same owner-only visibility rule as cmd_verdicts_recent() - a
   * quarantined file's path/hash is exactly the kind of information
   * that shouldn't leak to an unrelated local user. An entry with no
   * metadata (or a read failure) has no known owner, so it's
   * root-only - fail closed rather than guess. Precomputed into
   * `visible` (parallel to namelist) so COUNT, sent before any row,
   * matches what actually gets emitted below. */
  visible = n ? malloc((size_t)n * sizeof(*visible)) : NULL;
  if (n && !visible) {
    for (i = 0; i < n; i++)
      free(namelist[i]);
    free(namelist);
    send_err(fd, "out of memory");
    return;
  }
  for (i = 0; i < n; i++) {
    char meta_path[PATH_MAX + 72]; /* see cmd_quarantine_restore()'s comment */
    struct quarantine_meta meta;
    int mret;

    mret = snprintf(meta_path, sizeof(meta_path), "%s/%s", quarantine_dir,
                    namelist[i]->d_name);
    if (mret < 0 || (size_t)mret >= sizeof(meta_path)) {
      /* Fail closed: a truncated path could point at the wrong
       * sidecar, so treat it as missing/unreadable. Non-root peers
       * must not see an entry whose owner cannot be verified safely;
       * root still sees it, but without metadata (see row loop). */
      visible[i] = is_root;
    } else {
      visible[i] = is_root || (read_quarantine_meta_for(meta_path, &meta) == 0 &&
                               meta.original_uid == peer_uid);
    }
    if (visible[i])
      visible_count++;
  }

  write_all(fd, "OK\n", 3);
  snprintf(hdr, sizeof(hdr), "COUNT %d\n", visible_count);
  write_all(fd, hdr, strlen(hdr));

  for (i = 0; i < n; i++) {
    static const char suffix[] = ".quarantined";
    size_t suflen = sizeof(suffix) - 1;
    size_t namelen = strlen(namelist[i]->d_name);
    char id[PATH_MAX];
    char meta_path[PATH_MAX + 72]; /* see cmd_quarantine_restore()'s comment */
    struct quarantine_meta meta;
    char row[AVD_ROW_MAX];

    if (!visible[i]) {
      free(namelist[i]);
      continue;
    }

    snprintf(id, sizeof(id), "%.*s", (int)(namelen - suflen),
             namelist[i]->d_name);
    /* Escaped on emit (#59): `id` pastes the original basename straight
     * into the on-disk quarantine name (see quarantine_file()), and
     * original_path is the full attacker-chosen path - either may
     * legally contain '\t'/'\n'. Same invariant as
     * cmd_verdicts_recent(): no raw tab/newline reaches the wire, so a
     * crafted filename can neither hide its own row from avctl (which
     * skips unparseable rows) nor forge a plausible-looking one after
     * it. Escape failures are impossible by construction (3x buffers),
     * so the "?" fallbacks below only keep COUNT/END framing exact if
     * that ever stops being true. */
    {
      char esc_id[sizeof(id) * WIRE_ESCAPE_MAX_EXPANSION + 1];
      int id_ok = wire_escape(id, esc_id, sizeof(esc_id));
      int mret = snprintf(meta_path, sizeof(meta_path), "%s/%s",
                          quarantine_dir, namelist[i]->d_name);

      if (id_ok != 0) {
        snprintf(row, sizeof(row), "?\t?\t0\t?\t?\n");
      } else if (mret >= 0 && (size_t)mret < sizeof(meta_path) &&
                 read_quarantine_meta_for(meta_path, &meta) == 0) {
        char esc_path[AVD_ESCAPED_PATH_MAX];
        char esc_rule[sizeof(meta.rule_name) * WIRE_ESCAPE_MAX_EXPANSION + 1];
        int rn;

        if (wire_escape(meta.original_path, esc_path, sizeof(esc_path)) != 0 ||
            wire_escape(meta.rule_name, esc_rule, sizeof(esc_rule)) != 0) {
          snprintf(row, sizeof(row), "%s\t?\t0\t?\t?\n", esc_id);
        } else {
          rn = snprintf(row, sizeof(row), "%s\t%s\t%ld\t%s\t%s\n", esc_id,
                        esc_path, (long)meta.timestamp, esc_rule,
                        meta.sha256_hex);
          if (rn < 0 || (size_t)rn >= sizeof(row))
            snprintf(row, sizeof(row), "%s\t?\t0\t?\t?\n", esc_id);
        }
      } else
        /* No metadata - quarantined before this feature existed, the
         * sidecar write/read failed, or the path could not be formed
         * safely (truncation would make a different file's metadata
         * addressable). Still list it (it's a real quarantined file on
         * disk) rather than hiding it, just without the extra fields.
         * Only reachable here when is_root, since a missing/unreadable
         * meta makes visible[i] false for anyone else above. */
        snprintf(row, sizeof(row), "%s\t?\t0\t?\t?\n", esc_id);
    }

    /* Stop at the first failed write, same reasoning as
     * cmd_verdicts_recent()'s identical check - still have to free
     * every remaining scandir() entry (not just the one just used)
     * before returning, unlike a plain "return" would give us. */
    if (write_all(fd, row, strlen(row)) != 0) {
      free(namelist[i]);
      for (i++; i < n; i++)
        free(namelist[i]);
      free(namelist);
      free(visible);
      return;
    }
    free(namelist[i]);
  }
  free(namelist);
  free(visible);
  write_all(fd, "END\n", 4);
}

/* One RESTORE or DELETE at a time per quarantine id. Between a restore's
 * rename and its fchmod() the entry looks like a leftover sidecar, which
 * DELETE cleans up, but the restore still needs that record if the fchmod()
 * fails. The second command is refused, not queued: a DELETE that waited
 * would remove the record right after the failed restore reported it. */
struct quarantine_claim {
  struct quarantine_claim *next;
  const char *id;
};
static struct quarantine_claim *quarantine_claims;
static pthread_mutex_t quarantine_claims_lock = PTHREAD_MUTEX_INITIALIZER;

/* Runs `op` (NULL for success, else the error to send) with `id` claimed.
 * The claim ends before the reply goes out, so a client that has its reply
 * can send the next command for the same id. */
static void quarantine_claimed(int fd, const char *id,
                               const char *(*op)(const char *id)) {
  struct quarantine_claim claim = {.id = id}, *c, **pp;
  const char *err;

  pthread_mutex_lock(&quarantine_claims_lock);
  for (c = quarantine_claims; c && strcmp(c->id, id) != 0; c = c->next)
    ;
  if (!c) {
    claim.next = quarantine_claims;
    quarantine_claims = &claim;
  }
  pthread_mutex_unlock(&quarantine_claims_lock);
  if (c) {
    send_err(fd, "another restore or delete of this entry is in progress");
    return;
  }

  err = op(id);

  pthread_mutex_lock(&quarantine_claims_lock);
  for (pp = &quarantine_claims; *pp != &claim; pp = &(*pp)->next)
    ;
  *pp = claim.next;
  pthread_mutex_unlock(&quarantine_claims_lock);
  if (err)
    send_err(fd, err);
  else
    write_all(fd, "OK\n", 3);
}

/* Whether a read lease on `fd` is refused while a writable mapping of the file
 * exists. overlayfs grants it once the writer has closed its descriptor: the
 * mapping counts as a writer of the underlying file, not of the overlayfs one.
 * FUSE passthrough maps files the same way. So only filesystems known to map
 * the file itself are trusted. Values from <linux/magic.h>, spelled out as not
 * every version of it has them all. */
static bool lease_sees_mappings(int fd) {
  struct statfs sfs;

  if (fstatfs(fd, &sfs) != 0)
    return false;
  switch ((uint32_t)sfs.f_type) {
  case 0x0000ef53u: /* ext2, ext3, ext4 */
  case 0x58465342u: /* XFS */
  case 0x9123683eu: /* Btrfs */
  case 0xf2f52010u: /* F2FS */
  case 0x01021994u: /* tmpfs */
    return true;
  default:
    return false;
  }
}

/* Whether set-uid/set-gid may go back on the quarantined file: only if it
 * still holds the bytes that were scanned and nobody can change them. A
 * hard-linked entry is the original inode, so a process that had it open for
 * writing before it was locked down still can, also through a mapping, which
 * does not clear set-uid the way write() does.
 *
 * The file must be locked down, and both owned and to be owned by avd's own
 * user (root): any other owner could chmod it and write to it again, up to
 * the final fchmod(). It is not chowned here to get around that, as another
 * link to the same inode may be in the middle of its own restore. A read
 * lease is then granted only if no writer is left, on the filesystems that
 * lease_sees_mappings() accepts. It is a probe, dropped again at once.
 *
 * Reads the whole file, so call it without holding the inode. *st gets the
 * state that was checked; if st_ctim differs later, check again. */
static bool restore_setid_ok(int qfd, const struct quarantine_meta *meta,
                             const char *esc_dest, struct stat *st) {
  const char *why = NULL;
  char hex[65];

  if (fstat(qfd, st) != 0 || (st->st_mode & 07333)) /* anything but read */
    why = "it is not locked down";
  else if (st->st_uid != geteuid() || meta->original_uid != geteuid())
    why = "only files owned by avd's own user get them back";
  else if (!lease_sees_mappings(qfd))
    why = "its filesystem may not show whether a process can still write to it";
  else if (fcntl(qfd, F_SETLEASE, F_RDLCK) != 0)
    why = errno == EAGAIN ? "a process still has it open for writing"
                          : "open writers could not be ruled out";
  else {
    fcntl(qfd, F_SETLEASE, F_UNLCK);
    if (!meta->sha256_hex[0])
      why = "the scan recorded no SHA-256";
    else if (sha256_fd(qfd, hex) != 0)
      why = "it could not be hashed";
    else if (strcmp(hex, meta->sha256_hex) != 0)
      why = "its content changed since the scan";
  }
  if (why)
    fprintf(stderr,
            "avd: quarantine restore: \"%s\" is restored without "
            "set-uid/set-gid: %s\n",
            esc_dest, why);
  return !why;
}

/* Opens the directory a quarantined file is to go back to, as an O_PATH fd
 * in *out. Returns NULL, or why it cannot be used.
 *
 * The file may have been quarantined from a directory its owner controls,
 * who can since have replaced any part of the path with a symlink. Following
 * it would have root put that user's file, still theirs to rewrite, into a
 * directory they cannot write to, such as /etc/profile.d. So the path is
 * walked one component at a time and the caller renames into the fd that
 * comes out, whatever happens to the path afterwards. `who` is who could have
 * changed the directories walked so far: 0 for only root, a uid for that user
 * (and root), SHARED for anybody else. A symlink is then
 *   - followed if only root could have put it there (/home -> var/home),
 *   - followed if one user could have, but the walk must then end in a
 *     directory that user owns and could have put the file in without avd,
 *   - refused otherwise, and on any filesystem other than those of / and the
 *     quarantine directory: removable media can claim any owner.
 * ".." counts as a symlink, as it leads elsewhere once a directory is moved.
 * Real directories need no such check: nobody can move one they cannot write
 * to out of the directory it is in. */
static const char *open_restore_dir(const char *dir, int *out) {
  static const char refused[] =
      "original directory is now reached through a symbolic link that is not "
      "trusted - nothing was changed, move the link away first";
  static const char unusable[] =
      "original directory cannot be opened - recreate it first";
  const uid_t shared = (uid_t)-1;
  const int flags = O_PATH | O_NOFOLLOW | O_CLOEXEC;
  char left[PATH_MAX], name[NAME_MAX + 1], target[PATH_MAX], joined[PATH_MAX];
  struct stat st, link_st, root_st, qdir_st;
  const char *err = unusable;
  bool redirected = false;
  uid_t who = 0;
  int links = 0;
  int cur, n;

  if (dir[0] != '/' || strlen(dir) >= sizeof(left))
    return unusable;
  strcpy(left, dir);
  cur = open("/", flags | O_DIRECTORY);
  if (cur < 0)
    return unusable;
  if (fstat(cur, &root_st) != 0 || stat(quarantine_dir, &qdir_st) != 0)
    goto fail;

  for (;;) {
    char *p = left + strspn(left, "/");
    size_t len = strcspn(p, "/");
    int next;

    if (fstat(cur, &st) != 0)
      goto fail;
    if (len == 0)
      break;
    if (len >= sizeof(name))
      goto fail;
    memcpy(name, p, len);
    name[len] = '\0';
    memmove(left, p + len, strlen(p + len) + 1);

    if (st.st_uid != 0)
      who = who == 0 || who == st.st_uid ? st.st_uid : shared;
    if (st.st_mode & (S_IWGRP | S_IWOTH)) {
      /* Same exception as trust_one_component(): group-write for gid 0 on
       * root's own directory. "/." so that lgetxattr() sees the directory
       * and not the link in /proc; without /proc this fails closed. */
      char self[64];

      snprintf(self, sizeof(self), "/proc/self/fd/%d/.", cur);
      if ((st.st_mode & S_IWOTH) || st.st_uid != 0 || st.st_gid != 0 ||
          dir_has_posix_acl(self))
        who = shared;
    }
    if (strcmp(name, "..") == 0 && who != 0)
      redirected = true;

    /* O_DIRECTORY first, so that an automount point is mounted. */
    next = openat(cur, name, flags | O_DIRECTORY);
    if (next < 0 && errno == ENOTDIR) {
      ssize_t got;
      int lfd = openat(cur, name, flags);

      if (lfd < 0)
        goto fail;
      if (fstat(lfd, &link_st) != 0 || !S_ISLNK(link_st.st_mode)) {
        close(lfd);
        goto fail;
      }
      got = readlinkat(lfd, "", target, sizeof(target) - 1);
      close(lfd);
      if (got <= 0 || ++links > 40)
        goto fail;
      target[got] = '\0';
      if (who == shared || (link_st.st_uid != 0 && link_st.st_uid != who) ||
          (st.st_dev != root_st.st_dev && st.st_dev != qdir_st.st_dev)) {
        err = refused;
        goto fail;
      }
      redirected = redirected || who != 0;
      n = snprintf(joined, sizeof(joined), "%s/%s", target, left);
      if (n < 0 || (size_t)n >= sizeof(joined))
        goto fail;
      strcpy(left, joined);
      if (target[0] != '/')
        continue;
      next = open("/", flags | O_DIRECTORY);
    }
    if (next < 0)
      goto fail;
    close(cur);
    cur = next;
  }

  if (redirected && (who == shared || st.st_uid != who)) {
    err = refused;
    goto fail;
  }
  *out = cur;
  return NULL;

fail:
  close(cur);
  return err;
}

/* Whether a restore begun at `start` may no longer start moving the file. */
static bool restore_out_of_time(const struct timespec *start) {
  struct timespec now;

  clock_gettime(CLOCK_MONOTONIC, &now);
  return (now.tv_sec - start->tv_sec) * 1000000000LL +
             (now.tv_nsec - start->tv_nsec) >=
         QUARANTINE_RESTORE_MAX_SECS * 1000000000LL;
}

/* Copies the whole of `in` to `out`. Returns 0, or an errno: ETIMEDOUT if
 * the restore ran out of time first. */
static int restore_copy_data(int in, int out, const struct timespec *start) {
  char buf[65536];
  off_t pos = 0;

  for (;;) {
    ssize_t n, w;

    if (restore_out_of_time(start))
      return ETIMEDOUT;
    n = pread(in, buf, sizeof(buf), pos);
    if (n == 0)
      return 0;
    if (n < 0) {
      if (errno == EINTR)
        continue;
      return errno;
    }
    pos += n;
    for (ssize_t off = 0; off < n; off += w) {
      if (restore_out_of_time(start))
        return ETIMEDOUT;
      w = write(out, buf + off, (size_t)(n - off));
      if (w < 0 && errno == EINTR)
        w = 0;
      else if (w <= 0)
        return w < 0 ? errno : EIO;
    }
  }
}

/* True if `base` in `pfd` is the file open as `fd`. */
static bool restore_name_is(int pfd, const char *base, int fd) {
  struct stat st, cur;

  return fstat(fd, &st) == 0 &&
         fstatat(pfd, base, &cur, AT_SYMLINK_NOFOLLOW) == 0 &&
         st.st_dev == cur.st_dev && st.st_ino == cur.st_ino;
}

/* Makes the copy of a failed restore useless to others: it may have its
 * original owner and mode already, set-uid included. Back to avd's own user
 * first, as any other owner could undo the chmod. Returns 0, or an errno. */
static int restore_lock_down(int fd) {
  int rc = fchown(fd, geteuid(), getegid()) != 0 ? errno : 0;

  if (fchmod(fd, 0) != 0 && rc == 0)
    rc = errno;
  return rc;
}

/* Restores a file whose original directory `pfd` is on another filesystem (or
 * another mount of the same one), where rename() fails with EXDEV, by copying
 * it there. Returns the open copy, in place under the name `base` and with its
 * owner and mode set as far as `out` says, or -1 with the reply in *err and
 * the quarantined file unchanged. The caller removes that file on success.
 *
 * The copy has no name until it is complete and has its owner and mode, so
 * avd dying here leaves nothing behind. Filesystems without O_TMPFILE, such as
 * vfat and NFS, get a file with mode 0600 under its final name. vfat and others
 * that store no modes ignore that: the mount options say who can open it, as
 * they do for the restored file. Neither ever replaces a file that is already
 * there.
 *
 * Called without the inode held, as copying can take long and nothing here
 * changes the quarantined file. `checked` is its state before, for
 * set-uid/set-gid when restore_setid_ok() found them safe to give back: it must
 * still be the same once everything is copied, or the copy may be a mix of old
 * and new content. */
static int restore_by_copy(int qfd, int pfd, const char *base,
                           const struct quarantine_meta *meta,
                           const struct stat *checked,
                           const struct timespec *start, const char *esc_dest,
                           struct restore_outcome *out, const char **err) {
  bool named = false;
  struct stat st;
  int cfd, dfd, rc;

  *err = "the file could not be copied back to its original filesystem - it "
         "is still quarantined, see avd's log";

  /* To sync the directory with: pfd is O_PATH. */
  dfd = openat(pfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0) {
    rc = errno;
    cfd = -1;
    goto fail;
  }
  cfd = openat(pfd, ".", O_TMPFILE | O_WRONLY | O_CLOEXEC, 0600);
  /* The errno for "not supported" depends on the filesystem. */
  if (cfd < 0) {
    cfd = openat(pfd, base,
                 O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    named = cfd >= 0;
  }
  if (cfd < 0) {
    rc = errno;
    goto fail;
  }

  rc = restore_copy_data(qfd, cfd, start);
  if (rc != 0)
    goto fail;
  if (fstat(qfd, &st) != 0 || st.st_ctim.tv_sec != checked->st_ctim.tv_sec ||
      st.st_ctim.tv_nsec != checked->st_ctim.tv_nsec) {
    rc = ESTALE;
    goto fail;
  }

  /* The copy inherits the directory's default ACL, whose entries would count
   * once the mode is set. The original path's own ACL is not recorded, so the
   * file gets none. */
  if (fremovexattr(cfd, "system.posix_acl_access") != 0 && errno != ENODATA &&
      errno != EOPNOTSUPP) {
    rc = errno;
    goto fail;
  }
  restore_owner_and_mode(cfd, meta, out);
  /* On disk before the quarantined file goes. */
  while ((rc = fsync(cfd)) != 0 && errno == EINTR)
    ;
  if (rc != 0) {
    rc = errno;
    goto fail;
  }
  if (restore_out_of_time(start)) {
    rc = ETIMEDOUT;
    goto fail;
  }
  if (!named && linkat(cfd, "", pfd, base, AT_EMPTY_PATH) != 0) {
    rc = errno;
    goto fail;
  }
  named = true;
  /* The name too. Filesystems that cannot sync a directory say so. */
  while ((rc = fsync(dfd)) != 0 && errno == EINTR)
    ;
  if (rc != 0 && errno != EINVAL && errno != ENOSYS && errno != EOPNOTSUPP) {
    rc = errno;
    goto fail;
  }
  /* The directory's owner may have removed or replaced the copy since it got
   * its name. The quarantined file is then the only one left. */
  if (!restore_name_is(pfd, base, cfd)) {
    rc = ENOENT;
    goto fail;
  }
  close(dfd);
  *err = NULL;
  return cfd;

fail:
  if (named) {
    /* Even if it can be removed: a process that has it open could still run
     * it. */
    int lock_rc = restore_lock_down(cfd);

    /* Only our own file: the directory's owner may have put another there. One
     * put there between the check and the unlink would be lost, as no call
     * unlinks a name only if it is still a given inode. */
    if (restore_name_is(pfd, base, cfd))
      unlinkat(pfd, base, 0);
    /* Still somewhere if that owner renamed it or made another link to it. */
    if (fstat(cfd, &st) != 0 || st.st_nlink != 0)
      fprintf(stderr,
              "avd: quarantine restore: a copy of \"%s\" may be left on "
              "its original filesystem, %s%s\n",
              esc_dest,
              lock_rc ? "and could not be locked down: "
                      : "with all its permissions removed",
              lock_rc ? strerror(lock_rc) : "");
  }
  if (cfd >= 0)
    close(cfd);
  if (dfd >= 0)
    close(dfd);
  if (rc == EEXIST)
    *err = "original path is occupied - move or remove it first";
  else if (rc == ESTALE)
    *err = "the quarantined file changed while it was being checked - it "
           "is still quarantined, try again";
  else if (rc == ETIMEDOUT)
    *err = "copying the file back to its original filesystem took too long - "
           "it is still quarantined";
  else
    fprintf(stderr,
            "avd: quarantine restore: copying \"%s\" back to its original "
            "filesystem failed: %s\n",
            esc_dest, strerror(rc));
  return -1;
}

static const char *quarantine_restore(const char *id) {
  /* PATH_MAX*2 headroom: `quarantine_dir` and `id` are each bounded to
   * well under PATH_MAX at runtime (quarantine_id_valid() checked
   * above), but gcc's -Wformat-truncation can't see that dynamic
   * bound, only that both are `const char *` with no static length
   * limit it can prove - same margin used throughout this file's other
   * multi-component path buffers. */
  char dest[PATH_MAX * 2], meta_path[PATH_MAX * 2 + 8];
  char esc_dest[sizeof(dest) * WIRE_ESCAPE_MAX_EXPANSION];
  struct quarantine_meta meta;
  char parent[PATH_MAX];
  const char *base, *err;
  struct stat st, qst;
  struct quarantine_hold hold;
  struct timespec start;
  struct restore_outcome outcome;
  bool setid, copied = false, left_behind = false;
  int rc;

  clock_gettime(CLOCK_MONOTONIC, &start);

  if (!quarantine_id_valid(id)) {
    return "invalid id";
  }

  /* Fail closed on truncation: a silently-truncated dest would open,
   * chmod, or rename the wrong quarantine entry with no error. The
   * PATH_MAX*2 buffer above already gives gcc room to prove this
   * can't happen for valid ids, so any failure here is a real logic
   * error worth refusing rather than proceeding with a wrong path. */
  {
    int dn = snprintf(dest, sizeof(dest), "%s/%s.quarantined", quarantine_dir, id);
    int mn;
    if (dn < 0 || (size_t)dn >= sizeof(dest)) {
      return "internal path error";
    }
    mn = snprintf(meta_path, sizeof(meta_path), "%s" QUARANTINE_META_SUFFIX, dest);
    if (mn < 0 || (size_t)mn >= sizeof(meta_path)) {
      return "internal path error";
    }
  }
  /* For the log only: the id may hold a carriage return. */
  if (wire_escape(dest, esc_dest, sizeof(esc_dest)) != 0)
    snprintf(esc_dest, sizeof(esc_dest), "?");

  if (read_quarantine_meta_for(dest, &meta) != 0) {
    return "no metadata for this id (quarantined before this feature "
           "existed, or corrupt) - cannot determine where to restore it";
  }

  /* Opened once, here, by path only this one time. Owner and mode are
   * applied through this fd (fchown/fchmod, not chown/chmod by path), so
   * once meta.original_path becomes reachable (the rename() below) there
   * is no path-based operation left for anything to race. */
  {
    /* O_NOFOLLOW: dest must be the regular quarantine file this daemon
     * created, never a symlink planted at a predicted id. The fstat() +
     * S_ISREG check below is the second half of the same guard. */
    int qfd = open(dest, O_RDONLY | O_NOFOLLOW);
    int pfd;

    if (qfd < 0) {
      return "quarantined file not found";
    }

    if (fstat(qfd, &qst) != 0 || !S_ISREG(qst.st_mode)) {
      close(qfd);
      return "quarantined file is not a regular file - refusing to restore";
    }

    /* Look the destination directory up now, before the inode is held:
     * this can block for good on an unresponsive mount, and a scan may be
     * waiting for the hold. */
    base = strrchr(meta.original_path, '/');
    base = base ? base + 1 : meta.original_path;
    snprintf(parent, sizeof(parent), "%.*s",
             (int)(base - meta.original_path), meta.original_path);
    err = open_restore_dir(parent, &pfd);
    if (err) {
      close(qfd);
      return err;
    }

    /* No clobbering - if something already occupies the original path,
     * refuse rather than guess. Documented, narrow limitation: extend
     * later with an explicit alternate-destination argument if this
     * turns out to matter in practice. */
    if (fstatat(pfd, base, &st, AT_SYMLINK_NOFOLLOW) == 0) {
      close(pfd);
      close(qfd);
      return "original path is occupied - move or remove it first";
    }

    setid = (meta.original_mode & (S_ISUID | S_ISGID)) != 0;
    if (setid && !restore_setid_ok(qfd, &meta, esc_dest, &qst)) {
      meta.original_mode &= ~(mode_t)(S_ISUID | S_ISGID);
      setid = false;
    }

    /* RENAME_NOREPLACE: close the fstatat()-then-rename() TOCTOU window
     * above. The fstatat() check is only advisory - something can occupy
     * meta.original_path between it and here - and a plain rename()
     * would silently clobber that occupant. renameat2() with
     * RENAME_NOREPLACE makes the kernel refuse (EEXIST) instead, so a
     * concurrent creation can never be overwritten. On failure the file
     * stays at dest (quarantine), its mode untouched, with the entry and
     * its sidecar in place. If the directory is on another filesystem, the
     * file is copied there instead (restore_by_copy()).
     *
     * The inode is held from here until the mode is set. */
    if (!quarantine_inode_lock(&hold, &qst, true)) {
      close(pfd);
      close(qfd);
      return "a scan is still quarantining a file - nothing was changed, "
             "try again";
    }
    /* Touched since restore_setid_ok(), by a scan or restore of another hard
     * link: what was checked may no longer be true. */
    if (setid && (fstat(qfd, &st) != 0 ||
                  st.st_ctim.tv_sec != qst.st_ctim.tv_sec ||
                  st.st_ctim.tv_nsec != qst.st_ctim.tv_nsec)) {
      quarantine_inode_unlock(&hold);
      close(pfd);
      close(qfd);
      return "the quarantined file changed while it was being checked - it "
             "is still quarantined, try again";
    }
    /* Last, so that a slow call above counts too. */
    if (restore_out_of_time(&start)) {
      quarantine_inode_unlock(&hold);
      close(pfd);
      close(qfd);
      return "the restore took too long - nothing was changed, try again";
    }
    if (renameat2(AT_FDCWD, dest, pfd, base, RENAME_NOREPLACE) != 0) {
      int saved_errno = errno;
      int cfd;

      quarantine_inode_unlock(&hold);
      if (saved_errno != EXDEV) {
        close(pfd);
        close(qfd);
        if (saved_errno == EEXIST)
          return "original path is occupied - move or remove it first";
        fprintf(stderr,
                "avd: quarantine restore: moving \"%s\" back failed: %s\n",
                esc_dest, strerror(saved_errno));
        return "the file could not be moved back - it is still quarantined, "
               "see avd's log";
      }
      cfd = restore_by_copy(qfd, pfd, base, &meta, &qst, &start, esc_dest,
                            &outcome, &err);
      close(qfd);
      if (cfd < 0) {
        close(pfd);
        return err;
      }
      qfd = cfd;
      copied = true;
      if (unlink(dest) != 0 && errno != ENOENT) {
        left_behind = true;
        fprintf(stderr,
                "avd: quarantine restore: \"%s\" was copied back, but "
                "removing it from quarantine failed: %s\n",
                esc_dest, strerror(errno));
      }
    }
    close(pfd);

    /* Only now, with the move committed: quarantine may have hard-linked
     * the original, so another link to this inode can still exist, and
     * applying the mode earlier would make the file usable through it
     * while it is still quarantined - for good, if avd died or the rename
     * failed. Dying here instead leaves it at mode 0000.
     *
     * On the open fd, NOT chown()/chmod() of meta.original_path: anything
     * with write access to its parent directory could swap in a symlink
     * after the rename, and those would follow it to a target of the
     * attacker's choosing. The fd always means the inode opened above. */
    if (copied) {
      rc = outcome.chown_errno || outcome.chmod_errno ? -1 : 0;
    } else {
      rc = restore_owner_and_mode(qfd, &meta, &outcome);
      quarantine_inode_unlock(&hold);
    }
    log_restore_outcome(qfd, &meta, esc_dest, &outcome);
    close(qfd);
    if (rc != 0 && left_behind)
      return outcome.chmod_errno
                 ? "file was copied back to its original path, but is also "
                   "still quarantined, and setting its mode failed - set the "
                   "mode given in avd's log, then delete the quarantine entry"
                 : "file was copied back to its original path, but is also "
                   "still quarantined, and setting its owner failed - set the "
                   "owner given in avd's log, then delete the quarantine "
                   "entry";
    if (rc != 0)
      /* The sidecar stays: it is the record of the intended owner for
       * whoever finishes this by hand. */
      return outcome.chmod_errno
                 ? "file was moved back to its original path, but setting "
                   "its mode failed - see avd's log for the mode to set "
                   "manually"
                 : "file was moved back to its original path, but setting "
                   "its owner failed - see avd's log for the owner to set "
                   "manually";
    if (left_behind)
      return "file was copied back to its original path, but is also still "
             "quarantined - delete the quarantine entry";
  }

  unlink_quarantine_meta(dest);
  {
    /* Log-only escaping: original_path may hold CR/LF (legal in a
     * Linux filename), which would render as forged extra lines in a
     * line-oriented collector. The restore destination above used the
     * raw path; only what is printed is escaped. */
    char esc_orig[PATH_MAX * WIRE_ESCAPE_MAX_EXPANSION];
    if (wire_escape(meta.original_path, esc_orig, sizeof(esc_orig)) != 0)
      snprintf(esc_orig, sizeof(esc_orig), "?");
    printf("avd: RESTORED \"%s\" -> \"%s\"\n", esc_dest, esc_orig);
  }
  return NULL;
}

static const char *quarantine_delete(const char *id) {
  char dest[PATH_MAX * 2], meta_path[PATH_MAX * 2 + 8]; /* see quarantine_restore()'s comment */
  char esc_dest[sizeof(dest) * WIRE_ESCAPE_MAX_EXPANSION];

  if (!quarantine_id_valid(id)) {
    return "invalid id";
  }

  /* Same truncation-fail-closed reasoning as quarantine_restore(). */
  {
    int dn = snprintf(dest, sizeof(dest), "%s/%s.quarantined", quarantine_dir, id);
    int mn;
    if (dn < 0 || (size_t)dn >= sizeof(dest)) {
      return "internal path error";
    }
    mn = snprintf(meta_path, sizeof(meta_path), "%s" QUARANTINE_META_SUFFIX, dest);
    if (mn < 0 || (size_t)mn >= sizeof(meta_path)) {
      return "internal path error";
    }
  }
  /* For the log only: the id may hold a carriage return. */
  if (wire_escape(dest, esc_dest, sizeof(esc_dest)) != 0)
    snprintf(esc_dest, sizeof(esc_dest), "?");

  if (unlink(dest) != 0) {
    if (errno != ENOENT) {
      return "delete failed";
    }
    /* Entry already gone. Report success only if a leftover sidecar
     * existed to clean up; an id that names nothing at all must fail,
     * not return OK. Under client/daemon version skew a client can
     * send a mis-decoded id (an escaped spelling taken literally, or a
     * literal "%41" decoded) that is valid but absent; an OK would make
     * the operator believe the selected payload was deleted while it
     * is still quarantined. */
    char mp[PATH_MAX * 2 + 16];
    struct stat mst;
    int have_meta = 0;

    if (snprintf(mp, sizeof(mp), "%s" QUARANTINE_META_SUFFIX, dest) <
            (int)sizeof(mp) &&
        lstat(mp, &mst) == 0)
      have_meta = 1;
    if (!have_meta &&
        snprintf(mp, sizeof(mp), "%s" QUARANTINE_META_LEGACY_SUFFIX, dest) <
            (int)sizeof(mp) &&
        lstat(mp, &mst) == 0)
      have_meta = 1;
    if (!have_meta) {
      return "no such quarantine entry";
    }
  }
  unlink_quarantine_meta(dest); /* best effort */
  printf("avd: DELETED quarantined file \"%s\"\n", esc_dest);
  return NULL;
}

static void cmd_quarantine_restore(int fd, const char *id) {
  quarantine_claimed(fd, id, quarantine_restore);
}

static void cmd_quarantine_delete(int fd, const char *id) {
  quarantine_claimed(fd, id, quarantine_delete);
}

static void cmd_scan(int fd, const char *path) {
  struct scan_completion completion;
  char row[PATH_MAX + 256];
  struct stat st;
  int sfd;

  if (path[0] != '/') {
    send_err(fd, "path must be absolute");
    return;
  }
  /* Reject rather than let the queue handoff silently truncate: the
   * worker scans task->path (char[PATH_MAX]) copied from here, and a
   * truncated copy would scan the wrong file with no error. open()
   * below would fail on an overlong path anyway (ENAMETOOLONG) - this
   * just reports it clearly up front, and gives gcc the bound it
   * needs to prove the enqueue copy can't truncate. */
  if (strlen(path) >= PATH_MAX) {
    send_err(fd, "path too long");
    return;
  }

  /* O_NONBLOCK: without it, opening a FIFO for read-only blocks this
   * connection's own thread until a writer opens the other end -
   * given AVD_CONTROL_MAX_CONNS bounds those threads (see
   * control_accept_main()'s comment), a client repeatedly SCANning a
   * FIFO path could tie up every slot indefinitely. With O_NONBLOCK
   * the open succeeds immediately regardless, and the fstat()+
   * S_ISREG() check right below rejects it before the scan ever runs
   * - along with every other non-regular-file case
   * (character/block devices, sockets, directories). */
  sfd = open(path, O_RDONLY | O_NONBLOCK);
  if (sfd < 0) {
    send_err(fd, "could not open path for scanning");
    return;
  }

  if (fstat(sfd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(sfd);
    send_err(fd, "path is not a regular file");
    return;
  }

  /* Clear O_NONBLOCK now that the file is known-regular (where the
   * flag has no real read() effect anyway) - keeps this fd behaving
   * identically to every other scan path's plain O_RDONLY open from
   * here on, rather than leaving a flag set for a FIFO/device case
   * that's already been ruled out. */
  if (fcntl(sfd, F_SETFL, O_RDONLY) != 0) {
    close(sfd);
    send_err(fd, "could not prepare file for scanning");
    return;
  }

  /* On-demand scans run on the same bounded worker pool as
   * kernel-triggered scans (see enqueue_ondemand_scan()), not
   * synchronously on this connection's thread - so a burst of
   * control-socket SCANs can't oversubscribe the daemon past
   * avd_scan_threads workers on top of whatever the kernel path is
   * already running. This thread blocks below until a worker picks
   * the task up and signals it; the wait is unbounded the same way
   * the old synchronous perform_scan() was (a scan takes as long as
   * it takes), and shutdown can't strand it - workers drain the
   * queue before exiting, so every enqueued task is executed and
   * signaled even across SIGINT/SIGTERM (or, if avd stops before
   * startup completes, signaled as not_scanned - see serve_wait()). `completion` lives on this
   * thread's stack, which is safe because this thread doesn't return
   * until `completed` is set (see struct scan_task's comment). */
  if (pthread_mutex_init(&completion.lock, NULL) != 0) {
    close(sfd);
    send_err(fd, "could not start scan - try again shortly");
    return;
  }
  if (pthread_cond_init(&completion.done, NULL) != 0) {
    pthread_mutex_destroy(&completion.lock);
    close(sfd);
    send_err(fd, "could not start scan - try again shortly");
    return;
  }
  completion.completed = false;
  completion.not_scanned = false;

  if (!enqueue_ondemand_scan(sfd, path, &completion)) {
    pthread_cond_destroy(&completion.done);
    pthread_mutex_destroy(&completion.lock);
    close(sfd);
    send_err(fd, "scan queue unavailable (shutting down?) - try again shortly");
    return;
  }

  pthread_mutex_lock(&completion.lock);
  while (!completion.completed)
    pthread_cond_wait(&completion.done, &completion.lock);
  pthread_mutex_unlock(&completion.lock);

  pthread_cond_destroy(&completion.done);
  pthread_mutex_destroy(&completion.lock);

  if (completion.not_scanned) {
    send_err(fd, "scan not run - avd is shutting down");
    return;
  }
  write_all(fd, "OK\n", 3);
  write_all(fd, "COUNT 1\n", 8);
  snprintf(row, sizeof(row), "%s\t%s\t%d\t%s\n",
           completion.result.verdict == AV_VERDICT_MALICIOUS ? "MALICIOUS"
                                                            : "CLEAN",
           completion.result.rule_name, completion.result.score,
           completion.result.sha256_hex);
  write_all(fd, row, strlen(row));
  write_all(fd, "END\n", 4);
}

/*
 * One control-socket connection, one command. Every state-changing
 * verb (SCAN, QUARANTINE RESTORE/DELETE) requires `is_root` - resolved
 * once by the caller via SO_PEERCRED, NOT re-checked per verb inside
 * here, so this is the single gate all three go through. STATUS
 * answers any peer (aggregate counts only, nothing per-file). VERDICTS
 * and QUARANTINE LIST answer any peer too, but each row is filtered to
 * `peer_uid` (root sees everything) inside cmd_verdicts_recent()/
 * cmd_quarantine_list() - unlike STATUS, these carry other users'
 * paths and SHA-256 hashes, which the world-writable socket must not
 * hand out to an unrelated local user. See docs/avd-socket-protocol.md.
 */
/* PREFIX_MATCH() lives in control_parse.h (shared with the adversarial
 * test) - see that header for the hand-counted-length drift history. */
/* Guards control_scan_conn_count against AVD_CONTROL_MAX_SCAN_CONNS - see
 * that constant's comment. A separate lock from control_conn_count_lock
 * rather than reusing it: this one guards the SCAN-slot reserve/release
 * pair bracketing cmd_scan() below (whose enqueue-and-wait for the scan
 * result runs unlocked between the two), so keeping it distinct keeps
 * that SCAN admission accounting out of control_conn_count_lock's
 * otherwise brief, frequent critical sections. */
static pthread_mutex_t control_scan_conn_lock = PTHREAD_MUTEX_INITIALIZER;
static int control_scan_conn_count;

static void handle_control_line(int fd, const char *line, uid_t peer_uid,
                                bool is_root) {
  unsigned long n;

  if (!strcmp(line, "STATUS")) {
    cmd_status(fd);
  } else if (PREFIX_MATCH(line, "VERDICTS RECENT ")) {
    const char *arg = line + sizeof("VERDICTS RECENT ") - 1;

    /* Strict count parsing lives in control_parse.h so the adversarial
     * test exercises the same check the daemon enforces. */
    if (!parse_verdicts_count(arg, &n)) {
      send_err(fd, "malformed VERDICTS RECENT (expected a count)");
      return;
    }
    cmd_verdicts_recent(fd, (size_t)n, peer_uid, is_root);
  } else if (!strcmp(line, "QUARANTINE LIST")) {
    cmd_quarantine_list(fd, peer_uid, is_root);
  } else if (PREFIX_MATCH(line, "QUARANTINE RESTORE ")) {
    if (!is_root) {
      send_err(fd, "permission denied (use: pkexec avctl quarantine restore "
                   "<id>)");
      return;
    }
    cmd_quarantine_restore(fd, line + sizeof("QUARANTINE RESTORE ") - 1);
  } else if (PREFIX_MATCH(line, "QUARANTINE DELETE ")) {
    if (!is_root) {
      send_err(fd, "permission denied (use: pkexec avctl quarantine delete "
                   "<id>)");
      return;
    }
    cmd_quarantine_delete(fd, line + sizeof("QUARANTINE DELETE ") - 1);
  } else if (PREFIX_MATCH(line, "SCAN ")) {
    bool scan_slot_reserved;

    if (!is_root) {
      send_err(fd, "permission denied (use: pkexec avctl scan <path>)");
      return;
    }

    pthread_mutex_lock(&control_scan_conn_lock);
    scan_slot_reserved = control_scan_conn_count < AVD_CONTROL_MAX_SCAN_CONNS;
    if (scan_slot_reserved)
      control_scan_conn_count++;
    pthread_mutex_unlock(&control_scan_conn_lock);

    if (!scan_slot_reserved) {
      send_err(fd, "too many concurrent SCAN requests - try again shortly");
      return;
    }

    cmd_scan(fd, line + sizeof("SCAN ") - 1);

    pthread_mutex_lock(&control_scan_conn_lock);
    control_scan_conn_count--;
    pthread_mutex_unlock(&control_scan_conn_lock);
  } else {
    send_err(fd, "unknown command");
  }
}

struct control_conn_ctx {
  int fd;
  /* Resolved once in control_accept_main() (before the per-uid slot
   * check below reserves against it) and reused here for both that
   * reservation's matching release and is_root, instead of a second
   * SO_PEERCRED call on the same fd for the same, connection-lifetime-
   * invariant value. */
  uid_t uid;
  bool have_uid;
};

/* Guards control_conn_count, incremented (with the AVD_CONTROL_MAX_CONNS
 * check) in control_accept_main() before a connection thread is
 * spawned, decremented here on every exit from control_conn_main() -
 * there is exactly one exit point below, so one decrement covers it. */
static pthread_mutex_t control_conn_count_lock = PTHREAD_MUTEX_INITIALIZER;
static int control_conn_count;

/* Per-uid connection counts backing AVD_CONTROL_MAX_CONNS_PER_UID - sized
 * to AVD_CONTROL_MAX_CONNS since that's the hard ceiling on how many
 * distinct uids can have a slot open at any one time, so a fixed array
 * scanned linearly is simpler than a hash table and plenty fast at this
 * size. Both helpers below assume control_conn_count_lock is already held
 * by the caller - they're not independently thread-safe. A slot with
 * count == 0 is free regardless of what `uid` last held it. */
struct uid_conn_count {
  uid_t uid;
  int count;
};
static struct uid_conn_count uid_conn_counts[AVD_CONTROL_MAX_CONNS];

/* Returns true and records the reservation if `uid` is under
 * AVD_CONTROL_MAX_CONNS_PER_UID, false (no state change) otherwise. */
static bool uid_conn_reserve(uid_t uid) {
  int free_idx = -1;

  for (int i = 0; i < AVD_CONTROL_MAX_CONNS; i++) {
    if (uid_conn_counts[i].count > 0 && uid_conn_counts[i].uid == uid) {
      if (uid_conn_counts[i].count >= AVD_CONTROL_MAX_CONNS_PER_UID)
        return false;
      uid_conn_counts[i].count++;
      return true;
    }
    if (uid_conn_counts[i].count == 0 && free_idx < 0)
      free_idx = i;
  }
  /* free_idx < 0 cannot happen here: the table has AVD_CONTROL_MAX_CONNS
   * slots and a reservation is only ever made alongside a global
   * control_conn_count increment bounded by that same constant, so at
   * most AVD_CONTROL_MAX_CONNS uids can be reserved at once. */
  uid_conn_counts[free_idx].uid = uid;
  uid_conn_counts[free_idx].count = 1;
  return true;
}

static void uid_conn_release(uid_t uid) {
  for (int i = 0; i < AVD_CONTROL_MAX_CONNS; i++) {
    if (uid_conn_counts[i].count > 0 && uid_conn_counts[i].uid == uid) {
      uid_conn_counts[i].count--;
      return;
    }
  }
}

/* Releases one control_conn_count slot and, if `have_uid`, its matching
 * per-uid reservation - the two are always taken and released together
 * (see control_accept_main()), so every release path shares this instead
 * of repeating the lock/decrement/release pairing at each of the three
 * spots that need it. */
static void control_conn_release_slot(uid_t uid, bool have_uid) {
  pthread_mutex_lock(&control_conn_count_lock);
  control_conn_count--;
  if (have_uid)
    uid_conn_release(uid);
  pthread_mutex_unlock(&control_conn_count_lock);
}

static void *control_conn_main(void *arg) {
  struct control_conn_ctx *ctx = arg;
  char line[AVD_SOCK_LINE_MAX];
  struct timeval tv;
  bool is_root;
  ssize_t len;

  /* Bounds how long this connection's thread (and therefore its
   * AVD_CONTROL_MAX_CONNS slot) can be tied up on a single blocking
   * read()/write() call - read_line() below already treats any
   * read() error other than EINTR as failure, so a timeout
   * (EAGAIN/EWOULDBLOCK once this fires) falls out as the same
   * "malformed request" response as any other read failure, with no
   * separate handling needed there; write_all() (used by every cmd_*
   * response below) already does the same for write() errors. This
   * alone is NOT sufficient against a client trickling one byte just
   * under this interval at a time (SO_RCVTIMEO only bounds each
   * individual call, not the cumulative time to read a whole line) -
   * read_line() additionally enforces its own absolute deadline for
   * exactly that reason; SO_RCVTIMEO stays as a second layer under
   * it. SO_SNDTIMEO has no such second layer today, but write_all()
   * only ever sends a bounded, small response (a handful of KB at
   * most for e.g. VERDICTS RECENT), so a client that stops reading
   * mid-response is the only way to hit it, not a slow-trickle
   * variant of the same problem. Best-effort: a failure to set either
   * is logged but doesn't refuse the connection outright - worst case
   * it behaves like it did before this fix. */
  tv.tv_sec = AVD_CONTROL_RECV_TIMEOUT_SECS;
  tv.tv_usec = 0;
  if (setsockopt(ctx->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0)
    fprintf(stderr, "avd: could not set control connection receive timeout: %s\n",
            strerror(errno));
  if (setsockopt(ctx->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0)
    fprintf(stderr, "avd: could not set control connection send timeout: %s\n",
            strerror(errno));

  /* ctx->uid/ctx->have_uid came from control_accept_main()'s SO_PEERCRED
   * call, which returns credentials the KERNEL captured at connect()
   * time from the connecting process - not attacker-writable, same
   * trust boundary as nlmsg_get_src() in msg_handler() above, and
   * invariant for the life of the connection so resolving it once
   * there and reusing it here is equivalent to a second call. A
   * failure there (should not happen for a genuine AF_UNIX peer) fails
   * closed: is_root stays false, so every privileged verb gets
   * rejected rather than silently trusted. */
  is_root = ctx->have_uid && ctx->uid == 0;

  len = read_line(ctx->fd, line, sizeof(line));
  if (len < 0)
    send_err(ctx->fd,
             "malformed request (missing newline, line too long, or timed out)");
  else if (len > 0)
    handle_control_line(ctx->fd, line, ctx->uid, is_root);
  /* len == 0: peer connected and disconnected without sending
   * anything - nothing to respond to, not an error. */

  close(ctx->fd);
  control_conn_release_slot(ctx->uid, ctx->have_uid);
  free(ctx);

  return NULL;
}

/* Best-effort mkdir of `path`'s parent directory - mirrors
 * open_quarantine_dir()'s stance (not fatal if it already exists,
 * loud if it can't be created for some other reason). Needed for
 * manual/test runs of avd outside systemd; under avd.service,
 * RuntimeDirectory=avd already creates /run/avd before avd starts, so
 * this is a no-op there (mkdir returns EEXIST). dirname() may modify
 * its argument, hence the local scratch copy. */
static int ensure_parent_dir(const char *path, mode_t mode) {
  char buf[PATH_MAX];
  char *dir;
  int sn;

  /* Fail closed on truncation: a truncated parent would mkdir/chmod
   * the wrong directory with no error. */
  sn = snprintf(buf, sizeof(buf), "%s", path);
  if (sn < 0 || (size_t)sn >= sizeof(buf)) {
    fprintf(stderr, "avd: path too long: \"%s\"\n", path);
    return -1;
  }
  dir = dirname(buf);
  if (mkdir(dir, mode) != 0 && errno != EEXIST) {
    fprintf(stderr, "avd: could not create directory \"%s\": %s\n", dir,
            strerror(errno));
    return -1;
  }
  /* Same gate as open_quarantine_dir(), over the whole ancestor
   * chain: a pre-existing parent that an unprivileged user can modify
   * must not be silently accepted as "directory already exists" -
   * they could replace the socket between the bind() below and its
   * chmod(). Checked after a successful mkdir() as well, for the same
   * attacker-owned-ancestor reason. A freshly mkdir()'d parent is ours
   * by construction, so only pre-existing paths needed the old check;
   * the chain check covers both uniformly. Sticky world-writable
   * parents stay supported (safe: only the entry owner can
   * rename/remove entries there). */
  return dir_hierarchy_trusted("socket parent", dir, true);
}

static int start_control_socket(void) {
  struct sockaddr_un addr;
  struct stat st;
  int sn;

  /* Quarantine and socket paths come from argv/env (see main()), so a
   * relative value or a bare filename would silently resolve against
   * avd's cwd - fail closed on anything that isn't an absolute path
   * rather than binding/ writing somewhere the operator didn't mean. */
  if (control_sock_path[0] != '/') {
    fprintf(stderr,
            "avd: control socket path must be absolute, got \"%s\"\n",
            control_sock_path);
    return -1;
  }

  if (ensure_parent_dir(control_sock_path, 0755) != 0)
    return -1;

  if (strlen(control_sock_path) >= sizeof(addr.sun_path)) {
    fprintf(stderr, "avd: control socket path \"%s\" too long\n",
            control_sock_path);
    return -1;
  }

  /* A stale socket file from a previous unclean shutdown (kill -9,
   * crash) would otherwise make bind() fail with EADDRINUSE even
   * though nothing is listening on it any more. lstat() (not stat())
   * first so a planted symlink here is refused rather than unlinked-
   * then-replaced: unlink() on a symlink only removes the link
   * itself, but refusing outright keeps an attacker-planted path from
   * ever becoming the live control socket, and a live symlink points
   * at a target the subsequent bind() must not silently shadow. A
   * stale real socket file (S_ISSOCK) or nothing at all are the only
   * two states that proceed. */
  if (lstat(control_sock_path, &st) == 0) {
    if (S_ISLNK(st.st_mode)) {
      fprintf(stderr,
              "avd: control socket path \"%s\" is a symlink - refusing to replace it\n",
              control_sock_path);
      return -1;
    }
    if (!S_ISSOCK(st.st_mode)) {
      fprintf(stderr,
              "avd: control socket path \"%s\" exists and is not a socket - refusing to replace it\n",
              control_sock_path);
      return -1;
    }
    unlink(control_sock_path);
  } else if (errno != ENOENT) {
    fprintf(stderr, "avd: could not stat control socket path \"%s\": %s\n",
            control_sock_path, strerror(errno));
    return -1;
  }

  control_sock_fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (control_sock_fd < 0) {
    fprintf(stderr, "avd: control socket() failed: %s\n", strerror(errno));
    return -1;
  }

  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  /* Fail closed on truncation: a truncated socket path would bind (and
   * chmod 0666) the wrong path with no error. Length already checked
   * above, so this is defense in depth. */
  sn = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", control_sock_path);
  if (sn < 0 || (size_t)sn >= sizeof(addr.sun_path)) {
    fprintf(stderr, "avd: control socket path \"%s\" too long\n",
            control_sock_path);
    close(control_sock_fd);
    control_sock_fd = -1;
    return -1;
  }

  /* SUN_LEN (used length), not sizeof(addr): AF_UNIX callers must pass
   * the length covering sun_family plus the actual path bytes, and
   * sizeof(struct sockaddr_un) overstates it whenever sun_path is
   * shorter than the buffer. */
  if (bind(control_sock_fd, (struct sockaddr *)&addr, SUN_LEN(&addr)) != 0) {
    fprintf(stderr, "avd: could not bind control socket \"%s\": %s\n",
            control_sock_path, strerror(errno));
    close(control_sock_fd);
    control_sock_fd = -1;
    return -1;
  }

  /* Post-bind identity check: the path must now be the socket just
   * bound, not something swapped in during the lstat/unlink/bind
   * window. lstat() (not stat()) so a symlink swapped in at the last
   * moment is seen as a symlink rather than followed to its target. */
  if (lstat(control_sock_path, &st) != 0 || !S_ISSOCK(st.st_mode)) {
    fprintf(stderr,
            "avd: control socket path \"%s\" is not a socket after bind - refusing to serve it\n",
            control_sock_path);
    close(control_sock_fd);
    control_sock_fd = -1;
    return -1;
  }

  /* World-writable-connect, not world-writable-privileged: every verb
   * that mutates state is separately gated by the SO_PEERCRED check in
   * control_conn_main()/handle_control_line() above, so this mode is
   * what actually lets an unprivileged GUI process reach the read-only
   * verbs at all - same "gate specific commands, not the whole
   * channel" pattern as GENL_ADMIN_PERM in av/netlink_chan.c.
   *
   * Path-based chmod() is the only primitive that works here:
   * fchmod() on an AF_UNIX socket fd returns 0 but silently leaves the
   * mode unchanged (verified empirically), so "fixing" this to fchmod
   * would quietly ship a 0755 socket and lock the GUI out. The
   * check-then-chmod TOCTOU this implies (swap between the post-bind
   * lstat() above and this chmod, redirecting a root chmod onto an
   * attacker target) is closed by the parent-trust gate in
   * ensure_parent_dir(): nobody unprivileged can modify the parent,
   * so there is no one left who could stage the swap. The re-verify
   * below is the backstop - if the path is not our 0666 socket after
   * chmod, refuse to serve it rather than listen on a compromised
   * path. On mismatch nothing is unlinked: the path may now name
   * someone else's entry, and deleting that would be its own
   * vulnerability. */
  if (chmod(control_sock_path, 0666) != 0) {
    fprintf(stderr,
            "avd: chmod of control socket \"%s\" failed: %s - unprivileged "
            "clients (e.g. the GUI) may not be able to connect\n",
            control_sock_path, strerror(errno));
    close(control_sock_fd);
    control_sock_fd = -1;
    return -1;
  }
  if (lstat(control_sock_path, &st) != 0 || !S_ISSOCK(st.st_mode) ||
      (st.st_mode & 0777) != 0666) {
    fprintf(stderr,
            "avd: control socket path \"%s\" is not our 0666 socket after chmod - refusing to serve it\n",
            control_sock_path);
    close(control_sock_fd);
    control_sock_fd = -1;
    return -1;
  }

  if (listen(control_sock_fd, 16) != 0) {
    fprintf(stderr, "avd: control socket listen() failed: %s\n",
            strerror(errno));
    close(control_sock_fd);
    control_sock_fd = -1;
    unlink(control_sock_path);
    return -1;
  }

  return 0;
}

/* Accept loop - one thread, spawns a short-lived detached thread per
 * connection (control_conn_main() above) since each connection handles
 * exactly one command and then closes; a full worker-pool-plus-queue
 * like the scan path's is unwarranted here; these connections are rare
 * (interactive avctl/GUI use, not a hot path) and each one is brief. */
static void *control_accept_main(void *arg) {
  (void)arg;

  /* Connections made meanwhile wait in the listen backlog. */
  if (!serve_wait())
    return NULL;
  while (atomic_load(&running)) {
    struct control_conn_ctx *ctx;
    pthread_t tid;
    uid_t peer_uid = (uid_t)-1;
    bool have_uid;
    bool slot_reserved;
    int cfd = accept(control_sock_fd, NULL, NULL);

    if (cfd < 0) {
      if (errno == EINTR)
        continue;
      /* Expected - see main()'s shutdown sequence, which closes
       * control_sock_fd to unblock this accept(). */
      if (!atomic_load(&running))
        break;
      fprintf(stderr, "avd: control accept() failed: %s\n", strerror(errno));
      continue;
    }

    /* Resolved here, before the slot check, so AVD_CONTROL_MAX_CONNS_PER_UID
     * can be enforced alongside the global cap below - see
     * control_conn_main()'s comment for why this is the connection's one
     * SO_PEERCRED call rather than a second one there. have_uid false
     * (should not happen for a genuine AF_UNIX peer) means this
     * connection is exempt from the per-uid cap but still counts toward
     * the global one. */
    {
      struct ucred cred = {.pid = 0, .uid = (uid_t)-1, .gid = (gid_t)-1};
      socklen_t cred_len = sizeof(cred);

      have_uid = (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) == 0);
      if (have_uid)
        peer_uid = cred.uid;
    }

    pthread_mutex_lock(&control_conn_count_lock);
    slot_reserved = control_conn_count < AVD_CONTROL_MAX_CONNS &&
                    (!have_uid || uid_conn_reserve(peer_uid));
    if (slot_reserved)
      control_conn_count++;
    pthread_mutex_unlock(&control_conn_count_lock);

    if (!slot_reserved) {
      /* Reject outright rather than queueing - see
       * AVD_CONTROL_MAX_CONNS's/AVD_CONTROL_MAX_CONNS_PER_UID's
       * comments. A real client (avctl/GUI) gets a clear error and can
       * just retry shortly; a client trying to exhaust connections gets
       * nothing to hold onto. */
      send_err(cfd, "too many concurrent control connections - try again shortly");
      close(cfd);
      continue;
    }

    ctx = malloc(sizeof(*ctx));
    if (!ctx) {
      close(cfd);
      control_conn_release_slot(peer_uid, have_uid);
      continue;
    }
    ctx->fd = cfd;
    ctx->uid = peer_uid;
    ctx->have_uid = have_uid;

    if (pthread_create(&tid, NULL, control_conn_main, ctx) != 0) {
      close(cfd);
      free(ctx);
      control_conn_release_slot(peer_uid, have_uid);
      continue;
    }
    pthread_detach(tid);
  }

  return NULL;
}

/* Reads `env_name` as a runtime override for one of avd_scan_threads/
 * avd_scan_queue_max, validates it, and returns the value to use.
 * Rejects (falls back to `default_val`, with a loud warning) rather
 * than silently clamping an out-of-range or malformed value into
 * range - same "reject, don't quietly reinterpret" stance avctl's
 * check_field_len()/check_algo() take on oversized/malformed CLI
 * input, for the same reason: a silently-clamped value would leave an
 * operator who typo'd or miscalculated their own config believing
 * it took effect as written. Unset is the normal case (not a
 * warning) and just returns `default_val`. */
static int parse_tunable_env(const char *env_name, int default_val,
                             int min_val, int max_val) {
  const char *val = getenv(env_name);
  char *end;
  long parsed;

  if (!val || val[0] == '\0')
    return default_val;

  errno = 0;
  parsed = strtol(val, &end, 10);
  if (errno != 0 || end == val || *end != '\0' || parsed < min_val ||
      parsed > max_val) {
    fprintf(stderr,
            "avd: %s=\"%s\" is not a valid integer in [%d, %d] - using "
            "default %d\n",
            env_name, val, min_val, max_val, default_val);
    return default_val;
  }

  return (int)parsed;
}

/* The scan pool size when AVD_SCAN_THREADS is unset or invalid - see
 * AVD_SCAN_THREADS_DEFAULT. Uses the affinity mask rather than the number of
 * online CPUs, so a cpuset or CPUAffinity= in the unit is respected. A CPU
 * time quota (CPUQuota=) is not visible here; set AVD_SCAN_THREADS then. */
static int default_scan_threads(void) {
  cpu_set_t set;
  long cpus;

  /* Fails with EINVAL if the kernel's mask is larger than cpu_set_t. */
  if (sched_getaffinity(0, sizeof(set), &set) == 0)
    cpus = CPU_COUNT(&set);
  else
    cpus = sysconf(_SC_NPROCESSORS_ONLN);

  if (cpus < AVD_SCAN_THREADS_DEFAULT_MIN)
    return AVD_SCAN_THREADS_DEFAULT_MIN;
  if (cpus > AVD_SCAN_THREADS_DEFAULT)
    return AVD_SCAN_THREADS_DEFAULT;
  return (int)cpus;
}

int main(int argc, char **argv) {
  int exit_status = 0;
  const char *rules_dir = DEFAULT_RULES_DIR;
  const char *corpus_file = DEFAULT_CORPUS_FILE;
  const char *tlsh_corpus_file = DEFAULT_TLSH_CORPUS_FILE;

  /* Under systemd stdout is a socket, which stdio block-buffers: line-buffer
   * it, so that a log line appears when it is written and is not lost if avd
   * is killed. Here, before any output: once stdout has been written to, glibc
   * goes on filling its old buffer (4 KiB) before the new mode counts. */
  setvbuf(stdout, NULL, _IOLBF, 0);

  if (argc > 1)
    rules_dir = argv[1];
  else if (getenv("AVD_RULES_DIR"))
    rules_dir = getenv("AVD_RULES_DIR");

  if (argc > 2)
    corpus_file = argv[2];
  else if (getenv("AVD_CORPUS_FILE"))
    corpus_file = getenv("AVD_CORPUS_FILE");

  if (argc > 3)
    quarantine_dir = argv[3];
  else if (getenv("AVD_QUARANTINE_DIR"))
    quarantine_dir = getenv("AVD_QUARANTINE_DIR");

  if (argc > 4)
    tlsh_corpus_file = argv[4];
  else if (getenv("AVD_TLSH_CORPUS_FILE"))
    tlsh_corpus_file = getenv("AVD_TLSH_CORPUS_FILE");

  if (argc > 5)
    control_sock_path = argv[5];
  else if (getenv("AVD_SOCK_PATH"))
    control_sock_path = getenv("AVD_SOCK_PATH");

  /* Fail closed on relative/empty daemon paths: both are argv/env
   * controlled, and a relative quarantine/socket path would silently
   * resolve against whatever cwd avd was started from - quarantine
   * writes or the control socket landing in an attacker-influenced
   * directory is a real misdirection risk, not a cosmetic one. No
   * expected-prefix allowlist (e.g. quarantine-must-be-under-/var/lib):
   * argv/env overrides legitimately point outside the production
   * prefixes - the test suite's throwaway dirs live under /tmp - so
   * the trusted-directory gate (ownership + no unprivileged write in
   * open_quarantine_dir()/ensure_parent_dir()) is what constrains
   * attacker influence instead of a prefix list that would break those
   * supported overrides. */
  if (!quarantine_dir[0] || quarantine_dir[0] != '/') {
    fprintf(stderr,
            "avd: quarantine directory must be an absolute path, got \"%s\"\n",
            quarantine_dir);
    return 1;
  }
  if (!control_sock_path[0] || control_sock_path[0] != '/') {
    fprintf(stderr,
            "avd: control socket path must be an absolute path, got \"%s\"\n",
            control_sock_path);
    return 1;
  }

  /* Env vars only, no positional argv slot - unlike rules_dir/
   * corpus_file/etc. above, these two aren't paths a packaging script
   * would want to override positionally, and adding a 6th/7th
   * positional argument here would be a much easier compatibility
   * break for existing callers (systemd unit, scripts) to trip over
   * than an opt-in env var. */
  avd_scan_threads = parse_tunable_env("AVD_SCAN_THREADS",
                                       default_scan_threads(),
                                       AVD_SCAN_THREADS_MIN,
                                       AVD_SCAN_THREADS_MAX);
  avd_scan_queue_max = parse_tunable_env("AVD_SCAN_QUEUE_MAX",
                                         AVD_SCAN_QUEUE_MAX_DEFAULT,
                                         AVD_SCAN_QUEUE_MIN,
                                         AVD_SCAN_QUEUE_MAX_MAX);
  /* Test-only: never set in production (see avd_test_scan_hold_path's
   * comment). getenv() once at startup, not per scan. */
  avd_test_scan_hold_path = getenv("AVD_TEST_SCAN_HOLD_PATH");
  /* Opt-in (#176): holding every exec on the machine behind avd is a
   * different risk class from scanning after the fact, so it stays off
   * unless the operator turns it on - see docs/fanotify-enforcement.md. */
  {
    const char *fan_env = getenv("AVD_FANOTIFY");

    fan_enabled = fan_env && strcmp(fan_env, "1") == 0;
  }
  avd_fan_timeout_ms = parse_tunable_env(
      "AVD_FANOTIFY_TIMEOUT_MS", AVD_FAN_TIMEOUT_MS_DEFAULT,
      AVD_FAN_TIMEOUT_MS_MIN, AVD_FAN_TIMEOUT_MS_MAX);
  /* Opt-in (#103): content parsing moves into unprivileged worker
   * processes - see the privilege-separation block above analyze_fd(). */
  {
    const char *ps_env = getenv("AVD_PRIVSEP");

    privsep_requested = ps_env && strcmp(ps_env, "1") == 0;
  }
  privsep_data_headroom_mb = parse_tunable_env(
      "AVD_PRIVSEP_DATA_HEADROOM_MB", AVD_PRIVSEP_DATA_HEADROOM_MB_DEFAULT,
      AVD_PRIVSEP_DATA_HEADROOM_MB_MIN, AVD_PRIVSEP_DATA_HEADROOM_MB_MAX);
  /* Unset or "kill": enforce. "log": log what the filter would have killed
   * and let it through. Anything else is refused, so a typo cannot quietly
   * leave the filter in a mode nobody asked for. */
  {
    const char *sc_env = getenv("AVD_PRIVSEP_SECCOMP");

    if (sc_env && strcmp(sc_env, "log") == 0) {
      privsep_seccomp_log = true;
    } else if (sc_env && *sc_env && strcmp(sc_env, "kill") != 0) {
      fprintf(stderr,
              "avd: AVD_PRIVSEP_SECCOMP must be \"kill\" or \"log\", not "
              "\"%s\" - aborting\n",
              sc_env);
      return 1;
    }
  }

  /* What to do when a file is at/past the scan cap and the content
   * pipeline cannot cover it. A transient worker death/timeout stays
   * fail-open regardless; this only governs the deterministic case. */
  {
    const char *sl_env = getenv("AVD_SCAN_LIMIT_POLICY");

    if (!sl_env || !*sl_env || strcmp(sl_env, "deny") == 0) {
      scan_limit_policy = AVD_SCAN_LIMIT_DENY;
    } else if (strcmp(sl_env, "alert") == 0) {
      scan_limit_policy = AVD_SCAN_LIMIT_ALERT;
    } else if (strcmp(sl_env, "allow") == 0) {
      scan_limit_policy = AVD_SCAN_LIMIT_ALLOW;
    } else {
      fprintf(stderr,
              "avd: AVD_SCAN_LIMIT_POLICY must be \"deny\", \"alert\" or "
              "\"allow\", not \"%s\" - aborting\n",
              sl_env);
      return 1;
    }
  }

  printf("avd: quarantine directory: %s\n", quarantine_dir);
  printf("avd: control socket: %s\n", control_sock_path);

  start_time = time(NULL);

  /* sigaction(), not signal(): signal()'s semantics vary across libc
   * versions (restart vs EINTR, handler persistence), while sigaction()
   * pins exactly what we need - persistent handler, no SA_RESTART so a
   * blocking accept()/recv() EINTRs out promptly and the shutdown path
   * observes `running == 0` instead of hanging past it. */
  if (pipe2(sig_wake_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
    fprintf(stderr, "avd: failed to create the shutdown wake pipe: %s\n",
            strerror(errno));
    return 1;
  }
  {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sigint;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    if (sigaction(SIGINT, &sa, NULL) != 0 ||
        sigaction(SIGTERM, &sa, NULL) != 0) {
      fprintf(stderr, "avd: failed to install SIGINT/SIGTERM handler: %s\n",
              strerror(errno));
      return 1;
    }
  }
  /* Route SIGINT/SIGTERM to the main thread's netlink receive loop
   * below. All threads inherit their creator's signal mask, so a
   * process-directed SIGINT/SIGTERM arriving with the mask unblocked
   * could run handle_sigint() on a worker or control thread instead:
   * `running` would go to 0 there while the main thread stayed blocked
   * in its poll() with nothing to EINTR it out, hanging shutdown (the
   * handler's sig_wake_pipe write would still wake it, but the main
   * thread is the one place delivery is guaranteed to be observed).
   * Blocking both signals here (before any pthread_create())
   * makes every subsequently spawned thread inherit them blocked; the
   * main thread unblocks them again just before entering the receive
   * loop, so termination is always delivered to the one thread whose
   * blocking call EINTRs out (sa_flags = 0, no SA_RESTART) and drives
   * the shutdown sequence. */
  {
    sigset_t block;
    sigemptyset(&block);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGTERM);
    if (pthread_sigmask(SIG_BLOCK, &block, NULL) != 0) {
      fprintf(stderr, "avd: failed to block SIGINT/SIGTERM: %s\n",
              strerror(errno));
      return 1;
    }
  }
  /* Without this, any write()/send() into a control-socket connection
   * whose peer already closed (a killed avctl, the GUI navigating
   * away mid-request, a network hiccup on a remote mount of the
   * socket path, etc.) raises SIGPIPE - whose default disposition is
   * to terminate the WHOLE PROCESS, not just that connection's
   * thread. Found by testing (a harness closing many client fds while
   * avd was still mid-response killed the entire daemon, not just
   * those connections). write_all()/send_err() already treat a
   * failed write as "give up on this one response" (they check the
   * return value and just stop, no retry-forever loop), so ignoring
   * SIGPIPE here is sufficient - write()/send() then simply return -1
   * with errno EPIPE instead of raising the signal, and existing error
   * handling takes it from there. */
  {
    struct sigaction sa_ign;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigemptyset(&sa_ign.sa_mask);
    sa_ign.sa_flags = 0;
    sigaction(SIGPIPE, &sa_ign, NULL);
    /* Sent, and fatal by default, if a file is opened for writing in the
     * moment restore_setid_ok() has a lease on it. */
    sigaction(SIGIO, &sa_ign, NULL);
  }

  if (av_tlsh_selftest() != 0) {
    fprintf(stderr, "avd: TLSH self-test failed - aborting\n");
    return 1;
  }

  if (load_rules(rules_dir) != 0) {
    fprintf(stderr, "avd: failed to initialize YARA - aborting\n");
    return 1;
  }

  if (load_fuzzy_corpus(corpus_file) != 0) {
    fprintf(stderr, "avd: failed to initialize fuzzy corpus - aborting\n");
    return 1;
  }

  if (load_tlsh_corpus(tlsh_corpus_file) != 0) {
    fprintf(stderr, "avd: failed to initialize TLSH corpus - aborting\n");
    return 1;
  }

  /* The one window where the spawner can be forked safely: the rules and
   * corpora are loaded (workers inherit them), there is still exactly one
   * thread, and no netlink, control or fanotify descriptor exists yet. When
   * the operator asked for privilege separation and it cannot be set up, avd
   * refuses to start rather than quietly scanning as root. */
  if (privsep_requested) {
    struct passwd *pw = getpwnam(AVD_PRIVSEP_USER);

    if (!pw || pw->pw_uid == 0 || pw->pw_gid == 0) {
      fprintf(stderr,
              "avd: AVD_PRIVSEP=1 but the unprivileged user \"%s\" is "
              "missing or is root - install the hyprav sysusers entry "
              "(systemd-sysusers) - aborting\n",
              AVD_PRIVSEP_USER);
      return 1;
    }
    if (privsep_start(pw->pw_uid, pw->pw_gid) != 0) {
      fprintf(stderr, "avd: privilege separation could not be started - "
                      "aborting\n");
      return 1;
    }
  }

  sock = nl_socket_alloc();
  if (!sock) {
    fprintf(stderr, "avd: nl_socket_alloc failed\n");
    return 1;
  }

  /* We receive kernel-INITIATED messages (SCAN_REQUEST), which don't
   * carry a sequence number libnl is expecting a reply to - without
   * this, libnl silently drops them as "sequence mismatch". */
  nl_socket_disable_seq_check(sock);
  nl_socket_modify_cb(sock, NL_CB_VALID, NL_CB_CUSTOM, msg_handler, NULL);

  if (genl_connect(sock) < 0) {
    fprintf(stderr, "avd: genl_connect failed - is the av module loaded?\n");
    nl_socket_free(sock);
    return 1;
  }

  family_id = genl_ctrl_resolve(sock, AV_GENL_FAMILY_NAME);
  if (family_id < 0) {
    fprintf(stderr,
            "avd: could not resolve family \"%s\" - "
            "is the av module loaded? (sudo insmod av/av.ko)\n",
            AV_GENL_FAMILY_NAME);
    nl_socket_free(sock);
    return 1;
  }

  if (register_with_kernel() < 0) {
    fprintf(stderr, "avd: failed to register with kernel module\n");
    nl_socket_free(sock);
    return 1;
  }

  printf("avd: registered with kernel module (family id %d), listening...\n",
         family_id);

  {
    /* Heap-allocated, not a stack VLA/fixed array - avd_scan_threads is
     * an operator-tunable runtime value (see parse_tunable_env()), and
     * this is the one place its size actually drives an allocation. */
    pthread_t *workers = calloc((size_t)avd_scan_threads, sizeof(*workers));
    pthread_t control_thread;
    bool control_started;
    bool served;
    pthread_t fan_thread;
    bool fan_started = false;
    int fan_mi_fd = -1;
    int i, spawned = 0;

    if (!workers) {
      fprintf(stderr, "avd: could not allocate %d scan worker slots\n",
              avd_scan_threads);
      nl_socket_free(sock);
      return 1;
    }

    /* Setup and listener both before the workers, so fan_active is
     * settled - including being cleared again if the listener cannot
     * start - before any thread that reads it exists. Misses the
     * listener queues before a worker is up are answered by its
     * watchdog if no worker takes them in time. */
    if (fan_enabled)
      fan_mi_fd = fan_setup();
    if (atomic_load(&fan_active)) {
      if (pthread_create(&fan_thread, NULL, fan_listener_main,
                         (void *)(intptr_t)fan_mi_fd) == 0) {
        fan_started = true;
      } else {
        /* Closing the group releases the marks and every exec held
         * since fan_setup(). The cache stays allocated but is never
         * written again; fan_active = false keeps status honest and
         * handle_scan_request() off the cache. */
        fprintf(stderr,
                "avd: pthread_create failed for the fanotify listener: %s - "
                "pre-exec enforcement disabled\n",
                strerror(errno));
        fan_teardown(fan_thread, false, fan_mi_fd);
        fan_mi_fd = -1;
        atomic_store(&fan_active, false);
      }
    }

    for (i = 0; i < avd_scan_threads; i++) {
      if (pthread_create(&workers[i], NULL, scan_worker_main, NULL) != 0) {
        fprintf(stderr, "avd: pthread_create failed for worker %d: %s\n", i,
                strerror(errno));
        break;
      }
      spawned++;
    }
    if (spawned == 0) {
      fprintf(stderr, "avd: no scan workers could be started - aborting\n");
      fan_teardown(fan_thread, fan_started, fan_mi_fd);
      privsep_stop();
      free(workers);
      nl_socket_free(sock);
      return 1;
    }
    if (spawned < avd_scan_threads)
      fprintf(stderr,
              "avd: only %d/%d scan workers started - continuing with "
              "reduced concurrency\n",
              spawned, avd_scan_threads);

    /* Not fatal if this fails (permissions, read-only /run, etc.) -
     * the daemon's actual job (kernel-triggered scanning) doesn't
     * depend on it, so avd degrades to "no GUI/avctl management path"
     * rather than refusing to start entirely. */
    control_started = (start_control_socket() == 0);
    if (control_started) {
      if (pthread_create(&control_thread, NULL, control_accept_main, NULL) !=
          0) {
        fprintf(stderr, "avd: pthread_create failed for control socket: %s\n",
                strerror(errno));
        close(control_sock_fd);
        control_sock_fd = -1;
        unlink(control_sock_path);
        control_started = false;
      }
    } else {
      fprintf(stderr,
              "avd: control socket unavailable - avctl/GUI management "
              "commands will not work, kernel-triggered scanning is "
              "unaffected\n");
    }

    /* Main thread only: unblock the termination signals blocked above
     * so they are delivered here - the one thread parked in the
     * EINTR-able poll() of the netlink receive loop - rather than on a
     * worker or control thread that could never wake that loop up. Workers and
     * the control accept thread (plus every per-connection thread it
     * spawns) keep the inherited blocked mask for the life of the
     * process. On the unlikely pthread_sigmask() failure, abort startup
     * rather than run with undeliverable termination signals. */
    {
      sigset_t unblock;
      sigemptyset(&unblock);
      sigaddset(&unblock, SIGINT);
      sigaddset(&unblock, SIGTERM);
      if (pthread_sigmask(SIG_UNBLOCK, &unblock, NULL) != 0) {
        int unblock_err = errno;
        fprintf(stderr, "avd: failed to unblock SIGINT/SIGTERM in main: %s\n",
                strerror(unblock_err));
        serve_decide(false);
        pthread_mutex_lock(&queue_lock);
        shutting_down = true;
        pthread_cond_broadcast(&queue_not_empty);
        pthread_cond_broadcast(&queue_not_full);
        pthread_mutex_unlock(&queue_lock);
        for (i = 0; i < spawned; i++)
          pthread_join(workers[i], NULL);
        fan_teardown(fan_thread, fan_started, fan_mi_fd);
        privsep_stop();
        if (control_started) {
          /* The gate was closed before it ever opened, so the accept
           * thread exits on its own: no wake-up connection (see
           * serve_decide()). */
          pthread_join(control_thread, NULL);
          close(control_sock_fd);
          control_sock_fd = -1;
          unlink(control_sock_path);
        }
        free(workers);
        nl_socket_free(sock);
        return 1;
      }
    }

    /* Last step of startup with privilege separation on: from here the main
     * process only serves, so it gives up every syscall serving does not
     * need (privsep_parent.h). If that fails avd stops, through the normal
     * shutdown below, rather than serve without the filter it was asked to
     * run under. */
    if (privsep_enabled && privsep_install_filter(control_started) != 0) {
      fprintf(stderr, "avd: privilege separation could not be completed - "
                      "shutting down\n");
      exit_status = 1;
      atomic_store(&running, 0);
    } else {
      /* A termination signal may already have arrived: don't open the gate
       * for an accept thread that would only exit (see serve_decide()). A
       * signal landing after this check is covered by the nonblocking
       * wake-up in the shutdown below. */
      serve_decide(atomic_load(&running) != 0);
    }

    /* Wait in poll(), not inside libnl: nl_recvmsgs_default() retries
     * an EINTR'd recvmsg() itself, so it is only entered once the
     * socket is readable. A termination signal both EINTRs the poll()
     * and, via sig_wake_pipe, wakes it if it lands just before the
     * call - no window where `running == 0` goes unobserved.
     *
     * The socket is nonblocking too: a message flagged NLM_F_MULTI
     * keeps libnl reading until NLMSG_DONE, so a peer that never sends
     * one would otherwise park this thread in that EINTR-retrying
     * recvmsg(). Nonblocking, libnl returns -NLE_AGAIN instead, drops
     * the unfinished multipart and we go back to poll(). Set only now:
     * genl_ctrl_resolve() above waits for its reply. */
    if (nl_socket_set_nonblocking(sock) < 0)
      fprintf(stderr, "avd: could not make the netlink socket nonblocking - "
                      "a malformed multipart message can delay shutdown\n");
    {
      struct pollfd pfds[2] = {
          {.fd = nl_socket_get_fd(sock), .events = POLLIN},
          {.fd = sig_wake_pipe[0], .events = POLLIN},
      };

      while (atomic_load(&running)) {
        int ret;

        if (poll(pfds, 2, -1) < 0) {
          if (errno == EINTR)
            continue;
          fprintf(stderr, "avd: poll on the netlink socket failed: %s\n",
                  strerror(errno));
          break;
        }
        if (!pfds[0].revents)
          continue;
        ret = nl_recvmsgs_default(sock);
        if (ret < 0 && ret != -NLE_INTR && ret != -NLE_AGAIN) {
          fprintf(stderr, "avd: nl_recvmsgs_default error: %s\n",
                  nl_geterror(ret));
          break;
        }
      }
    }
    /* Leaving on an error rather than a signal: clear `running` too,
     * or control_accept_main() takes the shutdown wake-up connection
     * below as a real one, parks in accept() again and the join hangs
     * (seen when a second avd lost the REGISTER race - NLE_BUSY). */
    atomic_store(&running, 0);

    printf("avd: shutting down, draining %zu queued scan(s)...\n", queue_len);
    /* No-op unless startup never completed: see serve_wait(). */
    served = serve_decide(false);
    pthread_mutex_lock(&queue_lock);
    shutting_down = true;
    pthread_cond_broadcast(&queue_not_empty);
    pthread_cond_broadcast(&queue_not_full);
    pthread_mutex_unlock(&queue_lock);

    for (i = 0; i < spawned; i++)
      pthread_join(workers[i], NULL);

    /* After the workers: every held exec they were scanning has been
     * answered, so stopping the listener and closing the group now
     * cannot strand one - see fan_listener_main()'s exit comment. */
    fan_teardown(fan_thread, fan_started, fan_mi_fd);
    /* Workers are joined, so no scan can still be using a worker. */
    privsep_stop();

    if (control_started) {
      /* Closing control_sock_fd out from under control_accept_main()'s
       * blocked accept() call does NOT reliably unblock it - verified
       * empirically while testing this (see
       * tests/test_avd_socket.sh's comment): unlike a blocking read()
       * on a pipe, another thread closing an fd out from under a
       * thread already parked in accept() on it is not guaranteed by
       * POSIX to interrupt that call, and in practice it just hangs.
       * The reliable fix is the classic self-pipe trick adapted to a
       * listening socket: connect to our own control socket to hand
       * accept() a real (if pointless) connection, which wakes the
       * loop up so it can observe `running == 0` and exit on its own.
       * That dummy connection gets a short-lived handler thread
       * spawned for it like any other (control_conn_main() below,
       * reading an empty line from a peer that's already gone -
       * harmless), which is fine since this only happens once, at
       * shutdown.
       *
       * Only if the gate opened, though: otherwise the accept thread never
       * reaches accept() and exits by itself (see serve_decide()).
       *
       * The wake-up socket is nonblocking. A blocking connect() waits for
       * room in the listen backlog, and the accept thread may already have
       * left (it checks `running` between connections) while clients fill
       * it, so nothing would ever make room. A full backlog fails with
       * EAGAIN instead, and needs no wake-up: with connections pending the
       * thread cannot be parked in accept(), so it has either left or will
       * get one at once and then see `running == 0`. */
      if (!served) {
        if (control_wake_fd >= 0)
          close(control_wake_fd);
        control_wake_fd = -1;
      } else {
        /* Under the seccomp filter socket() is gone and connect() works only
         * on the descriptor privsep_install_filter() made in advance. */
        int wake_fd =
            control_wake_fd >= 0
                ? control_wake_fd
                : socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

        control_wake_fd = -1;
        if (wake_fd >= 0) {
          struct sockaddr_un wake_addr;

          memset(&wake_addr, 0, sizeof(wake_addr));
          wake_addr.sun_family = AF_UNIX;
          snprintf(wake_addr.sun_path, sizeof(wake_addr.sun_path), "%s",
                   control_sock_path);
          connect(wake_fd, (struct sockaddr *)&wake_addr, sizeof(wake_addr));
          close(wake_fd);
        }
      }
      pthread_join(control_thread, NULL);
      close(control_sock_fd);
      control_sock_fd = -1;
      unlink(control_sock_path);
    }
    free(workers);
  }

  nl_socket_free(sock);
  if (compiled_rules)
    yr_rules_destroy(compiled_rules);
  yr_finalize();
  free(fuzzy_corpus);
  free(tlsh_corpus);
  free(fan_cache);
  free(fan_sigs);
  free(fan_marked_devs);
  return exit_status;
}
