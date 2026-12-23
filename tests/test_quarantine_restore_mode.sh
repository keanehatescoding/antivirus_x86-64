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
# The mode must also wait until the file has left quarantine: another hard
# link to the inode may survive, and would expose it while still quarantined.
# And a hostile filename must not forge lines in the mode-mismatch warning.
#
# Builds the real functions from avd.c into a harness and runs it on files this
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
for sym in 'struct quarantine_meta {' 'static int restore_owner_and_mode(' \
           'static void cmd_quarantine_restore('; do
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
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "wire_escape.h"
#define AV_RULE_NAME_MAXLEN 63
#define QUARANTINE_META_SUFFIX ".meta2"

struct quarantine_meta;
static const char *quarantine_dir;
static char reply[256];
static bool quarantine_id_valid(const char *id) { return id[0] != '\0'; }
static int read_quarantine_meta_for(const char *, struct quarantine_meta *);
static void unlink_quarantine_meta(const char *entry) { (void)entry; }
static void send_err(int fd, const char *msg) {
  (void)fd;
  snprintf(reply, sizeof(reply), "ERR %s", msg);
}
static int write_all(int fd, const char *buf, size_t len) {
  (void)fd;
  snprintf(reply, sizeof(reply), "%.*s", (int)len, buf);
  return 0;
}

/* Records the file's mode as the rename is issued; can also fail it. */
static mode_t mode_at_rename;
static int rename_errno;
static int spy_renameat2(int ofd, const char *from, int nfd, const char *to,
                         unsigned flags) {
  struct stat st;

  mode_at_rename = stat(from, &st) == 0 ? st.st_mode & 07777 : (mode_t)-1;
  if (rename_errno) {
    errno = rename_errno;
    return -1;
  }
  return renameat2(ofd, from, nfd, to, flags);
}
/* Optionally drops set-gid, as the kernel does without CAP_FSETID. */
static bool drop_setgid;
static int spy_fchmod(int fd, mode_t mode) {
  return fchmod(fd, drop_setgid ? mode & ~(mode_t)S_ISGID : mode);
}
#define renameat2 spy_renameat2
#define fchmod spy_fchmod
#include "func.inc"
#undef renameat2
#undef fchmod

static struct quarantine_meta cur_meta;
static int read_quarantine_meta_for(const char *entry,
                                    struct quarantine_meta *m) {
  (void)entry;
  *m = cur_meta;
  return 0;
}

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

  /* The whole command: still 0000 when the rename is issued, seen through
   * a surviving hard link, and still 0000 if the rename fails. */
  for (int fail = 1; fail >= 0; fail--) {
    char entry[PATH_MAX], alias[PATH_MAX];
    struct stat st;

    snprintf(entry, sizeof(entry), "%s/e.quarantined", dir);
    snprintf(alias, sizeof(alias), "%s/alias%d", dir, fail);
    close(fresh(dir, "e.quarantined"));
    if (chmod(entry, 0400) != 0 || link(entry, alias) != 0)
      return 2;
    /* Root opens a 0000 file; anyone else needs the owner-read bit. */
    if (me == 0 && chmod(entry, 0) != 0)
      return 2;
    memset(&cur_meta, 0, sizeof(cur_meta));
    snprintf(cur_meta.original_path, sizeof(cur_meta.original_path),
             "%s/orig", dir);
    cur_meta.original_mode = 04755;
    cur_meta.original_uid = me;
    cur_meta.original_gid = mygid;
    quarantine_dir = dir;
    rename_errno = fail ? EXDEV : 0;
    cmd_quarantine_restore(-1, "e");
    got = stat(alias, &st) == 0 ? st.st_mode & 07777 : (mode_t)-1;
    snprintf(what, sizeof(what),
             "%s rename: alias still locked before it (%04o), %04o after",
             fail ? "failed" : "good", (unsigned)mode_at_rename,
             (unsigned)got);
    check(mode_at_rename == (me == 0 ? 0 : 0400) &&
              got == (fail ? mode_at_rename : 04755) &&
              strncmp(reply, fail ? "ERR" : "OK", 2) == 0,
          what);
    if (fail && unlink(entry) != 0)
      return 2;
  }

  /* The mismatch warning is one line whatever the filename holds. */
  {
    char log[PATH_MAX], buf[4096];
    int saved = dup(STDERR_FILENO), lfd;
    ssize_t n;

    snprintf(log, sizeof(log), "%s/log", dir);
    lfd = open(log, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (saved < 0 || lfd < 0 || dup2(lfd, STDERR_FILENO) < 0)
      return 2;
    drop_setgid = true;
    got = restored(dir, "x\navd: FORGED", 02755, me, mygid, &rc);
    drop_setgid = false;
    fflush(stderr);
    dup2(saved, STDERR_FILENO);
    n = pread(lfd, buf, sizeof(buf) - 1, 0);
    buf[n > 0 ? n : 0] = '\0';
    check(rc == 0 && got == 0755 && strstr(buf, "x%0Aavd: FORGED") &&
              strchr(buf, '\n') == buf + strlen(buf) - 1,
          "mode-mismatch warning escapes a newline in the filename");
  }

  printf("quarantine restore mode: %s\n", fails ? "FAILED" : "all passed");
  return fails ? 1 : 0;
}
EOF

if ! gcc -std=gnu11 -Wall -Wextra -Werror -O1 -I"$BUILD_DIR" \
        -I"$REPO_ROOT/userspace/avd" \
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
