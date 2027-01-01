#!/usr/bin/env bash
#
# tests/test_privsep_worker_inherit.sh - ps_harden_cfg.creds_inherited
# (#103 question 7, PR 1 of 3). With the flag set, ps_worker_harden() must
# VERIFY the credential and capability state it inherited instead of changing
# it, and must fail at the same step number when that state is wrong.
#
#   - state fully dropped beforehand + creds_inherited  -> hardened (0)
#   - nothing dropped + creds_inherited                 -> PS_H_BOUNDING_SET
#   - bounding set dropped, still root                  -> PS_H_CREDENTIALS
#   - credentials dropped, bounding set not emptied     -> PS_H_BOUNDING_SET
#     (the set must be emptied first: a non-root process cannot do it)
#   - default mode (flag clear) still hardens a root process as before
#
# Needs root; prints SKIP and exits 0 otherwise. Usage: sudo tests/test_privsep_worker_inherit.sh
#
set -u
# shellcheck disable=SC1091 # sourced at runtime; lint it on its own
. "$(dirname "${BASH_SOURCE[0]}")/color.sh"

if [ "$(id -u)" -ne 0 ]; then
    echo "  SKIP: needs root (credential change, capabilities)"
    exit 0
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="${PS_SRC_DIR:-$REPO_ROOT/userspace/avd}"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/av_test_privsep_inherit.XXXXXX")" || exit 1
# shellcheck disable=SC2317,SC2329
cleanup() { rm -rf "$BUILD_DIR"; }
trap cleanup EXIT

cat > "$BUILD_DIR/inh.c" <<'CEOF'
#define _GNU_SOURCE
#define PS_WORKER_TEST_HOOKS 1
#include <stdio.h>
#include <sys/wait.h>
#include "privsep_worker.h"

#define UID_W 65534

static int PASS, FAIL;
#define CHECK(c, l) do { if (c) { printf("  PASS: %s\n", l); PASS++; } \
    else { printf("  FAIL: %s\n", l); FAIL++; } } while (0)

enum pre { PRE_NONE, PRE_BOUNDING, PRE_CREDS_ONLY, PRE_ALL,
           PRE_ALL_BUT_INHERITABLE };

/* Fork a child, bring it to state `pre`, run ps_worker_harden() with the
 * given flag and return its result (step number) through the exit status. */
static int run(enum pre pre, bool inherited) {
    int sv[2], st;
    pid_t pid, me = getpid();

    socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv);
    pid = fork();
    if (pid == 0) {
        struct ps_harden_cfg c = {.uid = UID_W, .gid = UID_W, .ipc_fd = sv[1],
            .log_fd = -1, .expect_ppid = me, .data_bytes = 1ull << 30,
            .cpu_seconds = 60, .nofile = 16, .creds_inherited = inherited};

        if (pre == PRE_ALL_BUT_INHERITABLE) {
            /* CAP_CHOWN (0) inheritable: survives the uid change below. */
            struct __user_cap_header_struct h = {
                .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0};
            struct __user_cap_data_struct d[2];

            if (syscall(SYS_capget, &h, d) < 0) _exit(103);
            d[0].inheritable |= 1u;
            if (syscall(SYS_capset, &h, d) < 0) _exit(104);
        }
        if (pre == PRE_BOUNDING || pre == PRE_ALL || pre == PRE_ALL_BUT_INHERITABLE)
            if (ps_drop_bounding_set() < 0) _exit(100);
        if (pre == PRE_CREDS_ONLY || pre == PRE_ALL ||
            pre == PRE_ALL_BUT_INHERITABLE)
            if (ps_drop_credentials(UID_W, UID_W) < 0) _exit(101);
        if (pre == PRE_ALL)
            if (ps_clear_capabilities() < 0) _exit(102);
        _exit(ps_worker_harden(&c));
    }
    close(sv[0]);
    close(sv[1]);
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 255;
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("privsep worker: creds_inherited\n");
    CHECK(run(PRE_ALL, true) == 0, "dropped beforehand + inherited: hardened");
    CHECK(run(PRE_NONE, true) == PS_H_BOUNDING_SET,
          "nothing dropped + inherited: fails at the bounding set step");
    CHECK(run(PRE_BOUNDING, true) == PS_H_CREDENTIALS,
          "bounding set dropped but still root: fails at the credentials step");
    CHECK(run(PRE_CREDS_ONLY, true) == PS_H_BOUNDING_SET,
          "credentials dropped, bounding set full: fails at the bounding set step");
    CHECK(run(PRE_ALL_BUT_INHERITABLE, true) == PS_H_CAPABILITIES,
          "an inheritable capability left behind: fails at the capabilities step");
    CHECK(run(PRE_NONE, false) == 0, "default mode still hardens a root process");
    CHECK(run(PRE_ALL, false) != 0,
          "default mode on an already-dropped process fails (unchanged)");
    printf("privsep worker inherit: %d passed, %d failed\n", PASS, FAIL);
    return FAIL ? 1 : 0;
}
CEOF

"${CC:-gcc}" -std=gnu11 -Wall -Wextra -Werror -O2 -I"$SRC_DIR" -o "$BUILD_DIR/inh" "$BUILD_DIR/inh.c" || exit 1
"$BUILD_DIR/inh"
