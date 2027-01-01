#!/usr/bin/env bash
#
# tests/test_quarantine_restore_dest.sh - quarantine RESTORE must not be
# redirected by a symlink (open_restore_dir() in userspace/avd/avd.c).
#
# A user whose file was quarantined from their own directory can replace that
# directory with a symlink to one only root can write to. Restore runs as root
# and used to follow it, leaving the user's file, still theirs, in there.
# Links that only root could have placed must keep working, and so must a
# user's link to a directory of their own.
#
# Builds the real function from avd.c into a harness that runs it on a scratch
# tree standing in for /, with made-up owners. No root, no module, no VM.
# test_avd_socket.sh covers the attack end to end with real ones.
#   tests/test_quarantine_restore_dest.sh
#
set -u
# shellcheck disable=SC1091 # sourced at runtime; lint it on its own
. "$(dirname "${BASH_SOURCE[0]}")/color.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AVD="$REPO_ROOT/userspace/avd/avd.c"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/av_test_qdest.XXXXXX")" || exit 1
# shellcheck disable=SC2317,SC2329
cleanup() { rm -rf "$BUILD_DIR"; }
trap cleanup EXIT

awk '/^static const char \*open_restore_dir\(/ {b=1} b{print} b && /^}/{exit}' \
    "$AVD" > "$BUILD_DIR/func.inc"
if ! grep -q readlinkat "$BUILD_DIR/func.inc"; then
    echo "FAIL: could not extract open_restore_dir() from $AVD"
    exit 1
fi

cat > "$BUILD_DIR/harness.c" <<'EOF'
/* Built and run by tests/test_quarantine_restore_dest.sh only. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define ALICE 1000
#define BOB 1001

static const char *root, *quarantine_dir;

/* Made-up owners and devices by inode. Anything not listed is root's. */
static struct {
  ino_t ino;
  uid_t uid;
  gid_t gid;
  bool other_dev;
} owners[64];
static int n_owners;

static int spy_fstat(int fd, struct stat *st) {
  if (fstat(fd, st) != 0)
    return -1;
  st->st_uid = 0;
  st->st_gid = 0;
  for (int i = 0; i < n_owners; i++)
    if (owners[i].ino == st->st_ino) {
      st->st_uid = owners[i].uid;
      st->st_gid = owners[i].gid;
      st->st_dev += owners[i].other_dev;
    }
  return 0;
}
static int spy_open(const char *path, int flags) {
  return open(strcmp(path, "/") == 0 ? root : path, flags);
}
/* Swaps /home/alice/race for a link to /etc once the walk has opened it. */
static bool race;
static int spy_openat(int dfd, const char *name, int flags) {
  int fd = openat(dfd, name, flags);

  if (race && strcmp(name, "race") == 0) {
    race = false;
    if (rename("home/alice/race", "home/alice/raced") != 0 ||
        symlink("/etc", "home/alice/race") != 0)
      exit(2);
  }
  return fd;
}
static bool has_acl;
static bool dir_has_posix_acl(const char *path) {
  struct stat st;

  /* The path must name the directory itself. */
  return has_acl || lstat(path, &st) != 0 || !S_ISDIR(st.st_mode);
}
#define fstat spy_fstat
#define open spy_open
#define openat spy_openat
#include "func.inc"
#undef fstat
#undef open
#undef openat

static void own(const char *path, uid_t uid, gid_t gid, bool other_dev) {
  struct stat st;

  if (lstat(path, &st) != 0 || n_owners == 64)
    exit(2);
  owners[n_owners].ino = st.st_ino;
  owners[n_owners].uid = uid;
  owners[n_owners].gid = gid;
  owners[n_owners++].other_dev = other_dev;
}
static void dir(const char *path, uid_t uid, mode_t mode) {
  if (mkdir(path, 0700) != 0 || chmod(path, mode) != 0)
    exit(2);
  own(path, uid, uid, false);
}
static void lnk(const char *path, const char *target, uid_t uid) {
  if (symlink(target, path) != 0)
    exit(2);
  own(path, uid, uid, false);
}

/* Every one, since a leak can sit above the lowest free descriptor. "." and
 * ".." and the one reading the directory count too, the same each time. */
static int open_fds(void) {
  DIR *d = opendir("/proc/self/fd");
  int n = 0;

  if (!d)
    exit(2);
  while (readdir(d))
    n++;
  closedir(d);
  return n;
}

static int fails;
/* want: the directory it must end in, "refused" or "unusable". */
static void check(const char *path, const char *want, const char *what) {
  struct stat got, exp;
  int fd = -1;
  const char *err = open_restore_dir(path, &fd);
  bool ok;

  if (strcmp(want, "refused") == 0)
    ok = err && strstr(err, "not trusted");
  else if (strcmp(want, "unusable") == 0)
    ok = err && strstr(err, "cannot be opened");
  else
    ok = !err && fstat(fd, &got) == 0 && stat(want, &exp) == 0 &&
         got.st_ino == exp.st_ino;
  printf("  %s: %s%s%s\n", ok ? "PASS" : "FAIL", what, ok ? "" : " - got: ",
         ok ? "" : err ? err : "another directory");
  fails += !ok;
  if (fd >= 0)
    close(fd);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  char longpath[PATH_MAX + 8];
  int before, after;

  if (argc != 2 || chdir(argv[1]) != 0)
    return 2;
  root = quarantine_dir = argv[1];
  umask(0);
  dir("etc", 0, 0755);
  dir("tmp", 0, 01777);
  dir("tmp/d", ALICE, 0755);
  dir("var", 0, 0755);
  dir("var/home", 0, 0755);
  dir("var/home/alice", ALICE, 0755);
  dir("home", 0, 0755);
  dir("home/alice", ALICE, 0755);
  dir("home/alice/d", ALICE, 0755);
  dir("home/alice/race", ALICE, 0755);
  dir("home/alice/shared", ALICE, 0775);
  dir("home/alice/bobs", BOB, 0755);
  dir("home/bob", BOB, 0755);
  dir("data", 0, 0755);
  dir("data/alice", ALICE, 0755);
  dir("staff", 0, 0775);
  own("staff", 0, 50, false);
  dir("wheel", 0, 0775);
  dir("usb", 0, 0755);
  own("usb", 0, 0, true);
  if (close(creat("home/alice/file", 0600)) != 0)
    return 2;

  before = open_fds();

  check("/etc/", "etc", "root's directory");
  check("/", ".", "/ itself");
  check("//home/./alice//d/", "home/alice/d", "user's directory");
  check("/tmp/d/", "tmp/d", "user's directory in /tmp");
  check("/home/alice/shared/", "home/alice/shared", "group-writable directory");
  check("/usb/", "usb", "directory on another filesystem");

  lnk("rel", "var/home", 0);
  lnk("abs", "/var/home", 0);
  lnk("chain", "abs/../home/", 0);
  check("/rel/alice/", "var/home/alice", "root's relative link followed");
  check("/abs/alice/", "var/home/alice", "root's absolute link followed");
  check("/chain/alice/", "var/home/alice", "root's chained link followed");

  lnk("home/alice/evil", "/etc", ALICE);
  lnk("var/home/alice/evil", "/etc", ALICE);
  lnk("home/alice/evilrel", "../../etc", ALICE);
  lnk("home/alice/up", "../..", ALICE);
  lnk("home/alice/tobob", "/home/bob", ALICE);
  lnk("home/alice/rootlink", "/etc", 0);
  lnk("home/alice/hop", "own", ALICE);
  lnk("home/alice/own", "/data/alice", ALICE);
  lnk("home/alice/bobs/toalice", "/data/alice", BOB);
  dir("data/bob", BOB, 0755);
  lnk("home/alice/bobs/tobob", "/data/bob", BOB);
  lnk("home/alice/shared/own", "/data/alice", ALICE);
  lnk("home/alice/boblink", "/home/bob", BOB);
  lnk("tmp/evil", "/etc", ALICE);
  lnk("tmp/own", "/data/alice", ALICE);
  lnk("tmp/rootlink", "/etc", 0);
  check("/home/alice/evil/", "refused", "user's link to root's directory");
  check("/home/alice/evilrel/", "refused", "the same with a relative link");
  check("/home/alice/up/etc/", "refused", "the same with a link higher up");
  check("/rel/alice/evil/", "refused", "the same after root's link");
  check("/home/alice/tobob/", "refused", "user's link to another user's");
  check("/home/alice/rootlink/", "refused", "root's link in a user's directory");
  check("/home/alice/boblink/", "refused", "another user's link");
  check("/home/alice/bobs/toalice/", "refused", "link below two users");
  check("/home/alice/bobs/tobob/", "refused", "the same to its owner's");
  check("/home/alice/shared/own/", "refused", "link in a group's directory");
  check("/tmp/evil/", "refused", "link in /tmp");
  check("/tmp/own/", "refused", "link in /tmp to its owner's directory");
  check("/tmp/rootlink/", "refused", "root's link in /tmp");
  check("/home/alice/own/", "data/alice", "user's link to their own directory");
  check("/home/alice/hop/", "data/alice", "the same over two links");
  check("/home/alice/d/../../../etc/", "refused", "\"..\" out of a user's");
  check("/home/alice/d/../", "home/alice", "\"..\" within a user's");

  lnk("staff/l", "/etc", 0);
  lnk("wheel/l", "/etc", 0);
  lnk("wheel/alices", "/etc", ALICE);
  lnk("usb/l", "/etc", 0);
  check("/staff/l/", "refused", "link where a group can write");
  check("/wheel/l/", "etc", "root's link where only gid 0 can write");
  check("/wheel/alices/", "refused", "user's link there");
  has_acl = true;
  check("/wheel/l/", "refused", "root's link there, with an ACL");
  has_acl = false;
  check("/usb/l/", "refused", "link on another filesystem");

  race = true;
  check("/home/alice/race/", "home/alice/raced",
        "swapped during the walk: stays in the directory it opened");
  check("/home/alice/race/", "refused", "swapped before the walk: refused");

  lnk("loop", "loop", 0);
  check("/loop/", "unusable", "link loop");
  check("/missing/", "unusable", "missing directory");
  check("/home/alice/file/", "unusable", "a file in the way");
  check("etc/", "unusable", "relative path");
  check("", "unusable", "empty path");
  memset(longpath, 'a', sizeof(longpath) - 1);
  longpath[0] = '/';
  longpath[sizeof(longpath) - 1] = '\0';
  check(longpath, "unusable", "path too long");
  longpath[NAME_MAX + 2] = '\0';
  check(longpath, "unusable", "name too long");

  after = open_fds();
  printf("  %s: no descriptor leaked\n", after == before ? "PASS" : "FAIL");
  return fails || after != before;
}
EOF

if ! "${CC:-cc}" -std=gnu11 -Wall -Wextra -Werror -g -fsanitize=address,undefined \
        -I "$BUILD_DIR" -o "$BUILD_DIR/harness" "$BUILD_DIR/harness.c"; then
    echo "FAIL: harness did not build"
    exit 1
fi
mkdir "$BUILD_DIR/root"
if "$BUILD_DIR/harness" "$BUILD_DIR/root"; then
    echo "quarantine restore destination: all passed"
else
    echo "quarantine restore destination: FAILED"
    exit 1
fi
