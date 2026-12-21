#!/usr/bin/env bash
#
# tests/test_quarantine_restore_mode.sh - quarantine RESTORE gives a file
# back its owner and mode without losing set-uid/set-gid, and never leaves
# those bits on a file it could not give back (restore_owner_and_mode() in
# userspace/avd/avd.c).
#
# chown() clears set-uid on a regular file (and set-gid when group-exec is
# set) whoever calls it, so restore must chown first and chmod second. If
# the chown fails the file stays avd's (root's), and keeping the bits would
# make a set-uid-root copy of a file quarantined as malicious.
#
# Builds the real helper from avd.c into a harness and runs it on files this
# user owns. No root, no module, no VM. As root the failed-chown case is
# skipped (root's chown to uid 0 cannot fail); test_avd_socket.sh covers
# restore of a foreign set-uid file end to end.
#   tests/test_quarantine_restore_mode.sh
#
set -u

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AVD="$REPO_ROOT/userspace/avd/avd.c"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/av_test_qrestore.XXXXXX")" || exit 1
# shellcheck disable=SC2317,SC2329
cleanup() { rm -rf "$BUILD_DIR"; }
trap cleanup EXIT

: > "$BUILD_DIR/func.inc"
for sym in 'struct quarantine_meta {' 'static int restore_owner_and_mode('; do
    case "$sym" in
        'struct quarantine_meta {') end='^};' ;;
        *) end='^}' ;;
    esac
    awk -v pat="$sym" -v end="$end" \
        'index($0, pat)==1 {b=1} b{print} b && $0 ~ end {exit}' \
        "$AVD" >> "$BUILD_DIR/func.inc"
    echo >> "$BUILD_DIR/func.inc"
    if ! grep -qF "$sym" "$BUILD_DIR/func.inc"; then
        echo "FAIL: could not extract '$sym' from $AVD"
        exit 1
    fi
done

cat > "$BUILD_DIR/harness.c" <<'EOF'
/* Built and run by tests/test_quarantine_restore_mode.sh only. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define AV_RULE_NAME_MAXLEN 63
#include "func.inc"

static int fails;
static void check(int ok, const char *what) {
  printf("  %s: %s\n", ok ? "PASS" : "FAIL", what);
  if (!ok)
    fails++;
}

/* A fresh mode-0000 file, as quarantine leaves it. */
static int fresh(const char *dir, const char *name) {
  char p[PATH_MAX];
  int fd;

  snprintf(p, sizeof(p), "%s/%s", dir, name);
  fd = open(p, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0 || fchmod(fd, 0) != 0) {
    perror(p);
    exit(2);
  }
  return fd;
}

static mode_t mode_of(int fd) {
  struct stat st;

  return fstat(fd, &st) == 0 ? st.st_mode & 07777 : (mode_t)-1;
}

static mode_t restored(const char *dir, const char *name, mode_t want,
                       uid_t uid, gid_t gid, int *rc) {
  struct quarantine_meta m;
  int fd = fresh(dir, name);
  mode_t got;

  memset(&m, 0, sizeof(m));
  snprintf(m.original_path, sizeof(m.original_path), "%s/%s", dir, name);
  m.original_mode = want;
  m.original_uid = uid;
  m.original_gid = gid;
  *rc = restore_owner_and_mode(fd, &m, name);
  got = mode_of(fd);
  close(fd);
  return got;
}

int main(int argc, char **argv) {
  const char *dir = argv[1];
  uid_t me = getuid();
  gid_t mygid = getgid();
  static const mode_t keep[] = {04755, 02755, 06755, 0640};
  char what[160];
  int rc, fd;
  mode_t got;

  if (argc < 2)
    return 2;

  /* Why the order matters: mode first, then chown (even to the same
   * owner), loses set-uid. If this kernel ever stops doing that, the
   * order is moot but the checks below still hold. */
  fd = fresh(dir, "baseline");
  if (fchmod(fd, 04755) != 0 || fchown(fd, me, mygid) != 0)
    return 2;
  got = mode_of(fd);
  close(fd);
  snprintf(what, sizeof(what),
           "baseline: chmod 4755 then chown leaves %04o (set-uid lost)",
           (unsigned)got);
  check(!(got & S_ISUID), what);

  for (size_t i = 0; i < sizeof(keep) / sizeof(keep[0]); i++) {
    got = restored(dir, "keep", keep[i], me, mygid, &rc);
    snprintf(what, sizeof(what), "mode %04o restored intact (got %04o)",
             (unsigned)keep[i], (unsigned)got);
    check(rc == 0 && got == keep[i], what);
  }

  if (me != 0) {
    /* chown to root fails for this user: the file stays ours, so it
     * must not get set-uid/set-gid back. */
    got = restored(dir, "nochown", 06755, 0, 0, &rc);
    snprintf(what, sizeof(what),
             "failed chown: 6755 is restored as 0755 (got %04o)",
             (unsigned)got);
    check(rc == 0 && got == 0755, what);
  } else {
    printf("  SKIP: failed-chown case (root's chown to uid 0 cannot fail)\n");
  }

  printf("quarantine restore mode: %s\n", fails ? "FAILED" : "all passed");
  return fails ? 1 : 0;
}
EOF

if ! gcc -std=gnu11 -Wall -Wextra -Werror -O1 -I"$BUILD_DIR" \
        -o "$BUILD_DIR/harness" "$BUILD_DIR/harness.c" 2> "$BUILD_DIR/cc.log"; then
    echo "FAIL: harness did not compile"
    cat "$BUILD_DIR/cc.log"
    exit 1
fi
mkdir -p "$BUILD_DIR/q"
"$BUILD_DIR/harness" "$BUILD_DIR/q" 2> "$BUILD_DIR/harness.err" || {
    cat "$BUILD_DIR/harness.err"
    exit 1
}
