#!/usr/bin/env bash
#
# tests/test_path_class.sh - which paths av/behavior.c kills for, which it
# only logs, and which it ignores (av_behavior_classify_path(),
# av_behavior_classify_unrooted_path() and av_behavior_path_is_credential(),
# #334).
#
# Extracts the path lists and the classifier verbatim from av/behavior.c into
# a userspace harness. Needs only a C compiler; no root, no kernel headers.
set -uo pipefail
# shellcheck disable=SC1091 # sourced at runtime; lint it on its own
. "$(dirname "${BASH_SOURCE[0]}")/color.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="${PC_SRC:-$ROOT/av/behavior.c}"
# Fixed /tmp, not TMPDIR: run_all.sh runs this as root.
WORK="$(mktemp -d -- /tmp/av_path_class.XXXXXX)" || exit 1
trap 'rm -rf "$WORK"' EXIT

awk '
  /^static const char \*const (sensitive_etc_files|account_tools|account_tool_dirs|sensitive_path_substrings|sensitive_path_prefixes|log_only_path_prefixes)\[\]/ {p=1}
  /^static bool (path_has_bounded_substring|path_has_prefix_in|path_is_account_file|only_account_files|name_is_account_tool|path_is_account_tool)\(/ {p=1}
  /^static const char \*path_basename\(/ {p=1}
  /^bool av_behavior_path_is_credential\(/ {p=1}
  /^enum av_path_class av_behavior_classify_(unrooted_)?path\(/ {p=1}
  p {print}
  p && /^}/ {p=0}
' "$SRC" >"$WORK/fn.inc"
awk '/^enum av_path_class \{/{p=1} p{print} p&&/^}/{exit}' \
  "$ROOT/av/behavior.h" >"$WORK/enum.inc"
if [ "$(grep -c '^}' "$WORK/fn.inc")" -ne 16 ] || ! [ -s "$WORK/enum.inc" ]; then
  echo "FAIL: could not extract the path classifier from $SRC"
  exit 1
fi

cat >"$WORK/t.c" <<'CEOF'
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#include "enum.inc"
#include "fn.inc"

static const struct {
  const char *path;
  enum av_path_class want;
} cases[] = {
    /* the real account databases, sudo policy and user credentials */
    {"/etc/passwd", AV_PATH_KILL},
    {"/etc/passwd-", AV_PATH_KILL},
    {"/etc/shadow", AV_PATH_KILL},
    {"/etc/shadow-", AV_PATH_KILL},
    {"/etc/gshadow", AV_PATH_KILL},
    {"/etc/gshadow-", AV_PATH_KILL},
    {"/etc/sudoers", AV_PATH_KILL},
    {"/etc/sudoers.d/99-x", AV_PATH_KILL},
    {"/root/.ssh/authorized_keys", AV_PATH_KILL},
    {"/home/u/.gnupg/private-keys-v1.d/k", AV_PATH_KILL},
    {"/home/u/.aws/credentials", AV_PATH_KILL},
    {"/home/u/.kube/config", AV_PATH_KILL},
    {"/home/u/.config/gcloud/x", AV_PATH_KILL},
    /* a kill rule wins over a log-only location */
    {"/boot/x/.ssh/id", AV_PATH_KILL},
    /* what package updates touch */
    {"/boot/vmlinuz-linux", AV_PATH_LOG},
    {"/boot/grub/grub.cfg", AV_PATH_LOG},
    {"/etc/ssh/sshd_config", AV_PATH_LOG},
    {"/etc/ssh/ssh_host_ed25519_key", AV_PATH_LOG},
    {"/tmp/mkinitcpio.u6OkG0/root/etc/passwd", AV_PATH_LOG},
    {"/tmp/mkinitcpio.u6OkG0/root/etc/shadow", AV_PATH_LOG},
    /* neither */
    {"/etc/passwd.bak", AV_PATH_NORMAL},
    {"/etc/shadow.new", AV_PATH_NORMAL},
    {"/etc/hosts", AV_PATH_NORMAL},
    {"/home/u/src/boot/app.js", AV_PATH_NORMAL},
    {"/bootstrap/x", AV_PATH_NORMAL},
    {"/etc/ssh.bak/x", AV_PATH_NORMAL},
    {"", AV_PATH_NORMAL},
};

/* The open hook could not render the path in the opener's root, so a copy of
 * an account file may be a chrooted task's real one. Nothing else changes. */
static const struct {
  const char *path;
  enum av_path_class want;
} unrooted_cases[] = {
    {"/tmp/rootfs/etc/passwd", AV_PATH_KILL},
    {"/tmp/rootfs/etc/shadow-", AV_PATH_KILL},
    {"/tmp/rootfs/etc/sudoers", AV_PATH_KILL},
    {"/etc/passwd", AV_PATH_KILL},
    {"/etc/sudoers.d/99-x", AV_PATH_KILL},
    {"/home/u/.ssh/id", AV_PATH_KILL},
    {"/boot/vmlinuz-linux", AV_PATH_LOG},
    {"/etc/ssh/sshd_config", AV_PATH_LOG},
    {"/tmp/rootfs/etc/passwd.bak", AV_PATH_NORMAL},
    {"/etc/hosts", AV_PATH_NORMAL},
};

/* Seen from the root of some filesystem: only the rules that hold wherever it
 * is mounted. */
static const struct {
  const char *path;
  bool want;
} credential_cases[] = {
    {"/.ssh/id", true},
    {"/home/u/.ssh/boot/x", true},
    {"/u/.config/gcloud/x", true},
    {"/etc/passwd", false},
    {"/etc/sudoers.d/99-x", false},
    {"/boot/vmlinuz-linux", false},
};

/* Whether account files are all there is to kill for. NULLs are names that a
 * rename does not have. */
static const struct {
  const char *names[3];
  bool want;
} account_cases[] = {
    {{"/etc/passwd"}, true},
    {{"/etc/gshadow-"}, true},
    {{"/etc/passwd+", "/etc/passwd"}, true},
    {{"/etc/.#gshadow-Xy", "/etc/gshadow-"}, true},
    {{"/etc/shadow", "/etc/shadow-", "/tmp/rootfs/etc/shadow-"}, true},
    {{"/etc/sudoers"}, false},
    {{"/etc/passwd", "/etc/sudoers"}, false},
    {{"/etc/passwd", "/etc/sudoers.d/99-x"}, false},
    {{"/root/.ssh/key", "/etc/passwd"}, false},
    {{"/etc/passwd", NULL, "/root/.ssh/etc/passwd"}, false},
    {{"/root/.ssh/etc/passwd"}, false},
    {{"/etc/sudoers.d/etc/passwd"}, false},
    {{"/etc/hosts"}, false},
};

static const struct {
  const char *path;
  bool want;
} tool_cases[] = {
    {"/usr/bin/systemd-sysusers", true},
    {"/usr/sbin/useradd", true},
    {"/sbin/groupadd", true},
    {"/usr/bin/passwd", true},
    {"/usr/bin/passwd2", false},
    {"/usr/bin/pass", false},
    {"/usr/local/bin/passwd", false},
    {"/tmp/usr/bin/passwd", false},
    {"/usr/bin/x/passwd", false},
    {"/usr/bin/", false},
    {"/usr/bin/passwd (deleted)", false},
    {"passwd", false},
    {"/usr/bin/tee", false},
};

int main(void) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  static const char *const names[] = {"normal", "log", "kill"};
  unsigned int i, total, fails = 0;

  for (i = 0; i < ARRAY_SIZE(cases); i++) {
    enum av_path_class got = av_behavior_classify_path(cases[i].path);

    if (got == cases[i].want) {
      printf("  PASS: \"%s\" is %s\n", cases[i].path, names[got]);
    } else {
      printf("  FAIL: \"%s\" is %s, want %s\n", cases[i].path, names[got],
             names[cases[i].want]);
      fails++;
    }
  }
  for (i = 0; i < ARRAY_SIZE(unrooted_cases); i++) {
    const char *path = unrooted_cases[i].path;
    enum av_path_class got = av_behavior_classify_unrooted_path(path);

    if (got == unrooted_cases[i].want) {
      printf("  PASS: unrooted \"%s\" is %s\n", path, names[got]);
    } else {
      printf("  FAIL: unrooted \"%s\" is %s, want %s\n", path, names[got],
             names[unrooted_cases[i].want]);
      fails++;
    }
  }
  i += ARRAY_SIZE(cases);
  total = i + ARRAY_SIZE(credential_cases);
  for (i = 0; i < ARRAY_SIZE(credential_cases); i++) {
    const char *path = credential_cases[i].path;
    bool got = av_behavior_path_is_credential(path);

    printf("  %s: \"%s\" is %sa credential path on any mount\n",
           got == credential_cases[i].want ? "PASS" : "FAIL", path,
           got ? "" : "not ");
    fails += got != credential_cases[i].want;
  }
  total += ARRAY_SIZE(account_cases) + ARRAY_SIZE(tool_cases);
  for (i = 0; i < ARRAY_SIZE(account_cases); i++) {
    const char *const *n = account_cases[i].names;
    bool got = only_account_files(n, 3);

    printf("  %s: \"%s\" + \"%s\" + \"%s\": %s\n",
           got == account_cases[i].want ? "PASS" : "FAIL", n[0],
           n[1] ? n[1] : "", n[2] ? n[2] : "",
           got ? "only account files" : "not only account files");
    fails += got != account_cases[i].want;
  }
  for (i = 0; i < ARRAY_SIZE(tool_cases); i++) {
    bool got = path_is_account_tool(tool_cases[i].path);

    printf("  %s: \"%s\" is %san account tool\n",
           got == tool_cases[i].want ? "PASS" : "FAIL", tool_cases[i].path,
           got ? "" : "not ");
    fails += got != tool_cases[i].want;
  }
  printf("path class tests: %u passed, %u failed\n", total - fails,
         fails);
  return fails != 0;
}
CEOF

cc -std=gnu11 -Wall -Wextra -I"$WORK" -o "$WORK/t" "$WORK/t.c" || {
  echo "FAIL: compile"
  exit 1
}
"$WORK/t"
