#!/usr/bin/env bash
#
# tests/test_privsep_fuse.sh - a file the scan worker may not stat is scanned
# from a copy in memory (analyze_in_worker() in userspace/avd/avd.c).
#
# On a FUSE mount without allow_other the kernel refuses fstat() to every user
# but the one who mounted it, also on a descriptor that was passed in. libyara
# needs fstat(), so the worker failed and the file passed as CLEAN. avd now
# retries such a file with a sealed memfd copy.
#
# Builds the real functions from avd.c into a harness that stands in for the
# worker and for the filesystem check. No root, no FUSE, no module:
#   tests/test_privsep_fuse.sh
#
set -u
# shellcheck disable=SC1091 # sourced at runtime; lint it on its own
. "$(dirname "${BASH_SOURCE[0]}")/color.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AVD="$REPO_ROOT/userspace/avd/avd.c"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/av_test_pfuse.XXXXXX")" || exit 1
# shellcheck disable=SC2317,SC2329
cleanup() { rm -rf "$BUILD_DIR"; }
trap cleanup EXIT

for fn in fuse_copy_begin fuse_copy_end copy_to_memfd rescan_fuse_copy \
    analyze_in_worker; do
    awk -v fn="$fn" '$0 ~ "^static [a-z]+ " fn "\\(" {b=1} b{print}
        b && /^}/{exit}' "$AVD" > "$BUILD_DIR/one.inc"
    if ! [ -s "$BUILD_DIR/one.inc" ]; then
        echo "FAIL: could not extract $fn() from $AVD"
        exit 1
    fi
    cat "$BUILD_DIR/one.inc" >> "$BUILD_DIR/funcs.inc"
done

cat > "$BUILD_DIR/harness.c" <<'EOF'
/* Built and run by tests/test_privsep_fuse.sh only. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "privsep_proto.h"

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif
#define AVD_FUSE_COPIES 2
#define AVD_FUSE_COPY_WAIT_SECS 1
#define AVD_PRIVSEP_SCAN_WAIT_MS 15000
#define SCAN_TIMEOUT_SECS 10
#define MAX_FUZZY_TLSH_FILE_SIZE (1024 * 1024)
enum { AV_VERDICT_CLEAN, AV_VERDICT_MALICIOUS };
struct scan_result {
  int verdict, score;
  bool inconclusive, over_limit;
  char rule_name[256];
};

static void *compiled_rules = &compiled_rules;
static bool privsep_as_unlimited = true;
static unsigned long long privsep_as_limit_mb, privsep_data_limit_mb;
static pthread_mutex_t fuse_copy_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t fuse_copy_cond = PTHREAD_COND_INITIALIZER;
static int fuse_copies;

/* The stand-in worker. It cannot read `orig`, as on FUSE, and convicts
 * anything else that holds the marker. */
static int orig, calls;
static bool on_fuse, readable, over, dies_on_copy;
static int copy_seals, copy_ok;
static off_t want_size;

static bool fd_on_fuse(int fd) {
  (void)fd;
  return on_fuse;
}

static bool scan_in_worker(int fd, const char *path, struct ps_verdict *v) {
  char buf[8] = "";
  struct stat st;

  (void)path;
  calls++;
  memset(v, 0, sizeof(*v));
  if (fd == orig && !readable) {
    v->inconclusive = 1;
    v->over_limit = over;
    return true;
  }
  if (fd != orig) {
    if (dies_on_copy)
      return false;
    copy_seals = fcntl(fd, F_GET_SEALS);
    copy_ok = fstat(fd, &st) == 0 && st.st_size == want_size &&
              write(fd, "x", 1) < 0 && errno == EPERM;
  }
  if (pread(fd, buf, 6, 3) == 6 && memcmp(buf, "MARKER", 6) == 0) {
    v->verdict = PS_VERDICT_MALICIOUS;
    v->score = 100;
    snprintf(v->rule_name, sizeof(v->rule_name), "T");
  }
  return true;
}

#include "funcs.inc"

static int fails;
static void check(bool ok, const char *what) {
  printf("  %s: %s\n", ok ? "PASS" : "FAIL", what);
  fails += !ok;
}

static struct scan_result run(off_t size) {
  struct scan_result r;

  memset(&r, 0, sizeof(r));
  calls = copy_ok = copy_seals = 0;
  want_size = size;
  if (ftruncate(orig, 0) || pwrite(orig, "abcMARKER", 9, 0) != 9 ||
      ftruncate(orig, size) || lseek(orig, 5, SEEK_SET) != 5)
    exit(2);
  analyze_in_worker(orig, "f", "", 1, false, &r);
  return r;
}

int main(int argc, char **argv) {
  struct scan_result r;
  int p[2];

  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc != 2 || (orig = open(argv[1], O_RDWR | O_CREAT, 0600)) < 0)
    return 2;

  on_fuse = true;
  r = run(200001);
  check(calls == 2 && r.verdict == AV_VERDICT_MALICIOUS && !r.inconclusive,
        "unreadable file on FUSE: convicted from the copy");
  check(copy_ok && (copy_seals & F_SEAL_WRITE) && (copy_seals & F_SEAL_GROW) &&
            (copy_seals & F_SEAL_SHRINK) && (copy_seals & F_SEAL_SEAL),
        "the copy is complete and sealed");
  check(lseek(orig, 0, SEEK_CUR) == 5, "the file's offset is untouched");
  r = run(MAX_FUZZY_TLSH_FILE_SIZE);
  check(r.verdict == AV_VERDICT_MALICIOUS, "a file of exactly the limit is copied");
  r = run(MAX_FUZZY_TLSH_FILE_SIZE + 1);
  check(calls == 1 && r.verdict == AV_VERDICT_CLEAN && r.inconclusive &&
            r.over_limit,
        "one byte more: not copied, inconclusive and over the limit");

  dies_on_copy = true;
  r = run(100);
  check(calls == 2 && r.inconclusive && !r.over_limit,
        "worker lost on the copy: inconclusive");
  dies_on_copy = false;

  over = true;
  r = run(100);
  check(calls == 1 && r.over_limit, "already over the limit: no second scan");
  over = false;

  readable = true;
  r = run(100);
  check(calls == 1 && r.verdict == AV_VERDICT_MALICIOUS,
        "readable file on FUSE: no copy");
  readable = false;

  on_fuse = false;
  r = run(100);
  check(calls == 1 && r.inconclusive && !r.over_limit,
        "other filesystem: no copy, inconclusive as before");
  on_fuse = true;

  fuse_copies = AVD_FUSE_COPIES;
  r = run(100);
  check(calls == 1 && r.inconclusive && fuse_copies == AVD_FUSE_COPIES,
        "no place for another copy: inconclusive after a bounded wait");
  fuse_copies = 0;
  r = run(100);
  check(r.verdict == AV_VERDICT_MALICIOUS && fuse_copies == 0,
        "places are given back");

  if (pipe(p) != 0)
    return 2;
  check(copy_to_memfd(p[0], 100, 1) == -1 && errno == ESPIPE,
        "a read error is reported");
  return fails != 0;
}
EOF

if ! gcc -Wall -Wextra -Werror -g -fsanitize=address,undefined -pthread \
    -I"$REPO_ROOT/userspace/avd" -I"$BUILD_DIR" \
    -o "$BUILD_DIR/harness" "$BUILD_DIR/harness.c"; then
    echo "FAIL: the harness does not build"
    exit 1
fi
if "$BUILD_DIR/harness" "$BUILD_DIR/file" 2>"$BUILD_DIR/err"; then
    echo "all checks passed"
    exit 0
fi
cat "$BUILD_DIR/err"
echo "FAILED"
exit 1
