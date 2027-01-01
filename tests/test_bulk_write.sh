#!/usr/bin/env bash
#
# tests/test_bulk_write.sh - #256: distinguish bulk file creation from
# in-place modification in the rapid-write heuristic.
#
#   - extracting a few hundred files must NOT be killed
#   - overwriting existing files in place must still be killed
#   - a creation-heavy burst must log (event=bulk-create), not kill
#   - temp-file replacements must log (event=bulk-replace), never kill;
#     plain moves that replace nothing must not log it
#   - #266: unlink-then-recreate at the SAME path must be killed, while
#     unlinking many files and creating many DIFFERENT ones (rsync
#     --delete shape) must survive
#   - #266: unlink-then-recreate with O_EXCL (the git checkout shape,
#     one process replacing 50+ tracked files) must survive
#
# All fixtures are built BEFORE loading av.ko: generating hundreds of
# files with the module loaded would itself trip the heuristic and kill
# this test script.
#
# Usage: sudo tests/test_bulk_write.sh
#
set -u
# shellcheck disable=SC1091 # sourced at runtime; lint it on its own
. "$(dirname "${BASH_SOURCE[0]}")/color.sh"

if [ "$(id -u)" -ne 0 ]; then
    echo "This script needs root (insmod/rmmod). Re-run with sudo."
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091 # sourced at runtime; lint it on its own
. "$REPO_ROOT/tests/avd_guard.sh"
avd_guard || exit 1

PASS=0
FAIL=0
pass() { PASS=$((PASS + 1)); echo "  PASS: $*"; }
fail() { FAIL=$((FAIL + 1)); echo "  FAIL: $*"; }
section() { echo; echo "== $* =="; }
# The kernel ring buffer is bounded and wraps. `dmesg | wc -l` can be a
# LARGER number than the current number of lines after it fills up, so
# `tail -n +$MARK` silently returns nothing and a hook that DID fire
# looks like a SKIP (observed on the Ubuntu 26.04 VM: a bulk-create line
# was present in dmesg while the canary reported no events). This test
# already owns the module and the daemon for its run, so clear the
# buffer at each mark instead of trusting a line count.
dmesg_mark() { dmesg -c >/dev/null 2>&1; echo 1; }
dmesg_since() { dmesg; }
# If the buffer cannot be cleared, every assertion below could match an
# old line from a previous run. Refuse to run instead of reporting a
# misleading PASS or SKIP.
if ! dmesg -c >/dev/null 2>&1; then
    echo "FAIL: cannot clear the kernel log buffer (root required)" >&2
    exit 1
fi

WORK="$(mktemp -d /tmp/av_bulk_write.XXXXXX)" || exit 1
# Physical path: stable absolute names for the log/dmesg assertions and the
# sensitive-path checks. #266 correlation itself is by resolved directory
# entry identity, so it no longer depends on the two sides rendering the
# same spelling.
WORK="$(cd "$WORK" && pwd -P)" || exit 1
AVD_PID=""
AV_LOADED=0
BIND_MOUNTS=()
cleanup() {
    [ -n "$AVD_PID" ] && kill "$AVD_PID" 2>/dev/null || true
    wait "$AVD_PID" 2>/dev/null || true
    # Only unload a module THIS run loaded. avd_guard does not require the
    # module to be absent, so a build/insmod failure on a host with a
    # loaded av.ko must not silently remove someone else's protection.
    if [ "$AV_LOADED" -eq 1 ]; then
        rmmod av 2>/dev/null || true
    fi
    if [ "${#BIND_MOUNTS[@]}" -gt 0 ]; then
        UNMOUNT_FAILED=0
        for m in "${BIND_MOUNTS[@]}"; do
            if ! umount "$m" 2>/dev/null; then
                echo "cleanup: failed to unmount $m" >&2
                UNMOUNT_FAILED=1
            fi
        done
        # Keep the workspace while an alias is still mounted: removing it
        # would leave the mount behind and hide which one failed.
        if [ "$UNMOUNT_FAILED" -ne 0 ]; then
            echo "cleanup: keeping $WORK (bind mount still active)" >&2
            return
        fi
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT

section "build"
MAKE_ARGS=()
if grep -q "clang version" /proc/version 2>/dev/null; then
    MAKE_ARGS=(CC=clang LLVM=1)
fi
make -C "$REPO_ROOT/av" "${MAKE_ARGS[@]}" >/dev/null || {
    fail "module build"; exit 1;
}
make -C "$REPO_ROOT/userspace/avd" >/dev/null || {
    fail "avd build"; exit 1;
}
pass "module and avd built"

section "fixtures (before loading the module)"
SRC="$WORK/src"
OVERWRITE="$WORK/overwrite"
REPLACE="$WORK/replace"
MOVE="$WORK/move"
# #266 fixtures: same-path unlink/recreate, unlink many + create different,
# and a handful of same-path recreates below the threshold.
RECREATE="$WORK/recreate"
RECREATE_MIX="$WORK/recreate_mix"
RECREATE_FEW="$WORK/recreate_few"
CHECKOUT="$WORK/checkout"
mkdir -p "$SRC" "$OVERWRITE" "$REPLACE" "$MOVE" \
         "$RECREATE" "$RECREATE_MIX" "$RECREATE_FEW" "$CHECKOUT"
for i in $(seq 1 240); do printf 'file %s\n' "$i" > "$SRC/file_$i.txt"; done
for i in $(seq 1 120); do printf 'old\n' > "$OVERWRITE/f$i"; done
# Targets for the bulk-replace (write temp, rename over existing) case.
for i in $(seq 0 119); do printf 'old\n' > "$REPLACE/f$i"; done
for i in $(seq 0 119); do printf 'old\n' > "$RECREATE/f$i"; done
for i in $(seq 0 119); do printf 'old\n' > "$RECREATE_MIX/f$i"; done
for i in $(seq 0 19); do printf 'old\n' > "$RECREATE_FEW/f$i"; done
for i in $(seq 0 119); do printf 'old\n' > "$CHECKOUT/f$i"; done
# 50 bind-mount aliases of ONE directory: the same entry spelled 50 ways.
# A recreate through a different alias each time must count once, because
# the ring is keyed by resolved entry identity, not by rendered pathname.
BIND="$WORK/bind"
BIND_OK=1
mkdir -p "$BIND/real"
printf 'old\n' > "$BIND/real/f"
for i in $(seq 0 49); do
    mkdir -p "$BIND/alias/$i"
    if mount --bind "$BIND/real" "$BIND/alias/$i" 2>/dev/null; then
        BIND_MOUNTS+=("$BIND/alias/$i")
    else
        BIND_OK=0
        break
    fi
done
tar -czf "$WORK/archive.tgz" -C "$SRC" . || { fail "tar archive"; exit 1; }
cat > "$WORK/writer.c" <<'CEOF'
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
/* Stay alive across the whole 2s window without exec'ing anything:
 * shell sleep/read timeouts perturb the probe budget in this test.
 * mode 0: overwrite fN in place; 1: create nN;
 * mode 2: write fN.tmp and rename it OVER existing fN (replacement);
 * mode 3: write fN.tmp and rename it to a fresh mN (plain move);
 * mode 4: unlink fN then recreate fN (same path, 120x, #266);
 * mode 5: unlink fN then create unrelated xN (different paths, #266);
 * mode 6: unlink/recreate fN only 20x (below threshold, #266);
 * mode 7: unlink fN then recreate it with O_EXCL (git checkout shape);
 * mode 8: unlink/recreate ONE entry through 50 bind-mount aliases. */
int main(int argc, char **argv) {
  int i, mode = (argc > 2) ? atoi(argv[2]) : 0;
  int create = (mode == 1);
  if (argc < 2) return 2;
  if (mode == 4 || mode == 6) {
    int n = (mode == 6) ? 20 : 120;
    for (i = 0; i < n; i++) {
      char p[4096];
      int fd;
      snprintf(p, sizeof(p), "%s/f%d", argv[1], i);
      if (unlink(p) != 0) return 4;
      fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
      if (fd < 0) return 6; /* required creation failed: not a completed workload */
      (void)!write(fd, "x", 1);
      close(fd);
      usleep(10000);
    }
    return 0;
  }
  if (mode == 7) {
    /* git's checkout_entry_ca(): unlink a tracked path, then
     * write_entry() reopens it with O_CREAT|O_EXCL. One process doing
     * this to 50+ files in a window is a legitimate checkout. */
    for (i = 0; i < 120; i++) {
      char p[4096];
      int fd;
      snprintf(p, sizeof(p), "%s/f%d", argv[1], i);
      if (unlink(p) != 0) return 4;
      fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0644);
      if (fd < 0) return 6; /* required creation failed: not a completed workload */
      (void)!write(fd, "x", 1);
      close(fd);
      usleep(10000);
    }
    return 0;
  }
  if (mode == 8) {
    /* One directory entry, 50 different mount-point spellings. Each
     * unlink/open pair goes through alias i, so a pathname-keyed ring
     * sees 50 distinct paths while the resolved entry is always the
     * same one. */
    for (i = 0; i < 50; i++) {
      char p[4096];
      int fd;
      snprintf(p, sizeof(p), "%s/alias/%d/f", argv[1], i);
      if (unlink(p) != 0) return 4;
      fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
      if (fd < 0) return 6; /* required creation failed: not a completed workload */
      (void)!write(fd, "x", 1);
      close(fd);
      usleep(10000);
    }
    return 0;
  }
  if (mode == 5) {
    for (i = 0; i < 120; i++) {
      char p[4096];
      snprintf(p, sizeof(p), "%s/f%d", argv[1], i);
      if (unlink(p) != 0) return 5;
    }
    usleep(200000); /* let the unlink work items drain */
    for (i = 0; i < 120; i++) {
      char p[4096];
      int fd;
      snprintf(p, sizeof(p), "%s/x%d", argv[1], i);
      fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
      if (fd < 0) return 6; /* required creation failed: not a completed workload */
      (void)!write(fd, "x", 1);
      close(fd);
      usleep(10000);
    }
    return 0;
  }
  if (mode == 2 || mode == 3) {
    for (i = 0; i < 120; i++) {
      char tmp[4096], dest[4096];
      int fd;
      snprintf(tmp, sizeof(tmp), "%s/f%d.tmp", argv[1], i);
      fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
      if (fd >= 0) { (void)!write(fd, "new", 3); close(fd); }
      snprintf(dest, sizeof(dest), "%s/%s%d", argv[1],
               mode == 2 ? "f" : "m", i);
      if (rename(tmp, dest) != 0) return 3;
      usleep(10000);
    }
    return 0;
  }
  for (i = 0; i < 120; i++) {
    char p[4096];
    int fd;
    snprintf(p, sizeof(p), "%s/%s%d", argv[1], create ? "n" : "f", i);
    fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { (void)!write(fd, "x", 1); close(fd); }
    usleep(10000);
  }
  return 0;
}
CEOF
gcc -O2 -o "$WORK/writer" "$WORK/writer.c" || { fail "writer build"; exit 1; }
pass "240-file archive, overwrite/replace fixtures and writer harness"

section "load module and start avd"
# Extra module parameters for CI and forced-hook runs, e.g.
#   AV_INSMOD_ARGS="av_open_hook=2" sudo tests/test_bulk_write.sh
# forces the vfs_open fallback so the creation split can be verified there.
read -r -a INSMOD_ARGS <<< "${AV_INSMOD_ARGS:-}"
insmod "$REPO_ROOT/av/av.ko" "${INSMOD_ARGS[@]}" || { fail "insmod"; exit 1; }
AV_LOADED=1
mkdir -p "$WORK/rules" "$WORK/quarantine"
cp "$REPO_ROOT"/rules/*.yar "$WORK/rules"/
cp "$REPO_ROOT/tests/fixtures/test.yar" "$WORK/rules/"
(
    cd "$REPO_ROOT" || exit 1
    exec "$REPO_ROOT/userspace/avd/avd" "$WORK/rules" \
        corpus/fuzzy_hashes.txt "$WORK/quarantine" corpus/tlsh_hashes.txt \
        "$WORK/control.sock" >"$WORK/avd.log" 2>&1
) &
AVD_PID=$!
for _ in $(seq 1 20); do
    [ -S "$WORK/control.sock" ] && break
    sleep 0.5
done
if [ -S "$WORK/control.sock" ]; then
    pass "avd started"
else
    fail "avd did not start"
    cat "$WORK/avd.log"
    exit 1
fi

# The security_inode_rename probe can be inlined away on thin-LTO kernels
# (#265). These two sections depend on THAT probe, not on the file-open
# hook, so they run before the early SKIP below and still get coverage on
# kernels where the write hook is dead. A missing bulk-replace line is a
# truthful SKIP with a reason, never a silent pass: the liveness signal is
# the read-only hit counter, independent of classification and of the new
# ring.
RENAME_HITS="/sys/module/av/parameters/av_inode_rename_hits"
rename_hits() { cat "$RENAME_HITS" 2>/dev/null || echo 0; }

section "1: temp-file replacement logs bulk-replace, does not kill"
HITS_BEFORE="$(rename_hits)"
MARK="$(dmesg_mark)"
"$WORK/writer" "$REPLACE" 2 >/dev/null 2>&1
rc=$?
HITS_AFTER="$(rename_hits)"
if [ "$rc" -eq 0 ]; then
    pass "replacement writer survived"
else
    fail "replacement writer exited $rc (expected 0; this signal never kills)"
fi
if [ "$HITS_AFTER" -le "$HITS_BEFORE" ]; then
    echo "  SKIP: reason=security_inode_rename-probe-inactive on $(uname -r) (hits $HITS_BEFORE -> $HITS_AFTER); see docs/evasion-findings.md"
else
    if dmesg_since "$MARK" | grep -q 'event=bulk-replace'; then
        pass "bulk-replace was logged"
    else
        fail "no event=bulk-replace log line despite an active rename probe"
    fi
fi

section "2: a plain move (no replaced target) does not log bulk-replace"
HITS_BEFORE="$(rename_hits)"
MARK="$(dmesg_mark)"
"$WORK/writer" "$MOVE" 3 >/dev/null 2>&1
rc=$?
HITS_AFTER="$(rename_hits)"
if [ "$rc" -eq 0 ]; then
    pass "plain-move writer survived"
else
    fail "plain-move writer exited $rc"
fi
if [ "$HITS_AFTER" -le "$HITS_BEFORE" ]; then
    echo "  SKIP: reason=security_inode_rename-probe-inactive on $(uname -r) (hits $HITS_BEFORE -> $HITS_AFTER); see docs/evasion-findings.md"
else
    if dmesg_since "$MARK" | grep -q 'event=bulk-replace'; then
        fail "bulk-replace logged for renames that replaced nothing"
    else
        pass "no bulk-replace line for plain moves"
    fi
fi

# The security_file_open kretprobe does not fire on some newer kernels
# (seen on 7.3.x - see docs/evasion-findings.md). Without it none of the
# behavioral assertions below can pass, so skip rather than fail the
# whole suite on an unsupported stack.
#
# IMPORTANT: the expected bulk-create line is NOT a valid hook-activity
# probe. If creation classification regresses and the writer is SIGKILLed,
# no line is emitted and the old code reported a successful SKIP. Use #265's
# read-only hit counter instead: it is incremented at the active open
# hook's entry, before work admission, so it is non-destructive and
# independent of the created-vs-existing classification under test.
OPEN_HITS="/sys/module/av/parameters/av_open_hook_hits"
open_hits() { cat "$OPEN_HITS" 2>/dev/null || echo 0; }
section "canary: is the write-intent open hook active on this kernel?"
mkdir -p "$WORK/canary"
MARK="$(dmesg_mark)"
HITS_BEFORE="$(open_hits)"
"$WORK/writer" "$WORK/canary" 1 >/dev/null 2>&1
create_rc=$?
HITS_AFTER="$(open_hits)"
create_logged=0
if dmesg_since "$MARK" | grep -q 'event=bulk-create'; then
    create_logged=1
fi
hook_active=0
if [ "$HITS_AFTER" -gt "$HITS_BEFORE" ]; then
    hook_active=1
fi

if [ "$hook_active" -eq 0 ]; then
    # No independent evidence the hook ran: a truthful skip is allowed,
    # but never when the creation canary was killed.
    if [ "$create_rc" -eq 137 ]; then
        fail "creation canary was killed (rc=137) but the open hook recorded no hits; refusing to skip"
        echo "bulk-write tests: $PASS passed, $FAIL failed"
        exit 1
    fi
    echo "  SKIP: reason=no-write-intent-open-hook-hits on $(uname -r); write-hook sections 3-5 skipped, rename sections 1-2 ran; see docs/evasion-findings.md"
    echo "bulk-write tests: rename sections complete; write-hook sections skipped"
    # A skip is only valid when the rename assertions all passed. Do not
    # let a failed earlier section be reported as success because this
    # kernel's write hook is inactive.
    if [ "$FAIL" -gt 0 ]; then
        echo "bulk-write tests: $PASS passed, $FAIL failed"
        exit 1
    fi
    exit 0
fi
pass "write-intent open hook is active (hits $HITS_BEFORE -> $HITS_AFTER)"
if [ "$create_rc" -eq 137 ] || [ "$create_logged" -eq 0 ]; then
    fail "creation canary rc=$create_rc, event=bulk-create logged=$create_logged (a killed canary is a failure, never a skip)"
fi
if [ "$create_rc" -eq 0 ] && [ "$create_logged" -eq 1 ]; then
    pass "write hook is active and creation classification is correct"
fi

section "3: tar extraction creates files and must not be killed"
mkdir -p "$WORK/dst"
MARK="$(dmesg_mark)"
tar -xzf "$WORK/archive.tgz" -C "$WORK/dst" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 0 ]; then
    pass "tar xzf of 240 files survived"
else
    fail "tar xzf exited $rc (killed by the behavior engine?)"
fi
if dmesg_since "$MARK" | grep -q 'reason="rapid file modification'; then
    fail "extraction triggered the rapid-write kill"
else
    pass "no rapid-write kill for extraction"
fi
if [ "$(find "$WORK/dst" -type f | wc -l)" -ge 240 ]; then
    pass "all files were extracted"
else
    fail "extraction was incomplete"
fi

section "4: in-place overwrites are still killed"
MARK="$(dmesg_mark)"
"$WORK/writer" "$OVERWRITE" 0 >/dev/null 2>&1 &
writer=$!
wait "$writer" 2>/dev/null
rc=$?
if [ "$rc" -eq 137 ]; then
    pass "in-place overwrite writer was SIGKILLed"
else
    fail "in-place overwrite writer exited $rc, expected 137"
fi
if dmesg_since "$MARK" | grep -q 'reason="rapid file modification'; then
    pass "rapid-write kill reason present for in-place writes"
else
    fail "no rapid-write kill logged for in-place writes"
fi

section "5: creation-heavy burst logs, does not kill"
mkdir -p "$WORK/create"
MARK="$(dmesg_mark)"
"$WORK/writer" "$WORK/create" 1 >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 0 ]; then
    pass "creation-heavy writer survived"
else
    fail "creation-heavy writer exited $rc"
fi
if dmesg_since "$MARK" | grep -q 'event=bulk-create'; then
    pass "bulk-create was logged"
else
    fail "no event=bulk-create log line"
fi

section "6: unlink-then-recreate at the same path is killed (#266)"
MARK="$(dmesg_mark)"
"$WORK/writer" "$RECREATE" 4 >/dev/null 2>&1 &
writer=$!
wait "$writer" 2>/dev/null
rc=$?
if [ "$rc" -eq 137 ]; then
    pass "same-path unlink/recreate writer was SIGKILLed"
else
    fail "same-path unlink/recreate writer exited $rc, expected 137"
fi
if dmesg_since "$MARK" | grep -q 'reason="rapid unlink-and-recreate'; then
    pass "unlink-and-recreate kill reason present"
else
    fail "no unlink-and-recreate kill logged"
fi

section "7: unlink many and create DIFFERENT paths is not killed (#266)"
MARK="$(dmesg_mark)"
"$WORK/writer" "$RECREATE_MIX" 5 >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 0 ]; then
    pass "unlink-many/create-different writer survived"
else
    fail "unlink-many/create-different writer exited $rc (expected 0)"
fi
if dmesg_since "$MARK" | grep -q 'reason="rapid unlink-and-recreate'; then
    fail "same-path correlation fired for different paths"
else
    pass "no unlink-and-recreate kill for different paths"
fi

section "8: a few same-path recreates stay below the threshold (#266)"
MARK="$(dmesg_mark)"
"$WORK/writer" "$RECREATE_FEW" 6 >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 0 ]; then
    pass "20 same-path recreates survived"
else
    fail "20 same-path recreates writer exited $rc (expected 0)"
fi
if dmesg_since "$MARK" | grep -q 'reason="rapid unlink-and-recreate'; then
    fail "unlink-and-recreate kill fired below the threshold"
else
    pass "no unlink-and-recreate kill below the threshold"
fi

section "9: O_EXCL unlink/recreate (git checkout shape) is not killed (#266)"
MARK="$(dmesg_mark)"
"$WORK/writer" "$CHECKOUT" 7 >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 0 ]; then
    pass "O_EXCL unlink/recreate writer survived (checkout shape)"
else
    fail "O_EXCL unlink/recreate writer exited $rc (expected 0)"
fi
if dmesg_since "$MARK" | grep -q 'reason="rapid unlink-and-recreate'; then
    fail "unlink-and-recreate kill fired for the O_EXCL checkout shape"
else
    pass "no unlink-and-recreate kill for the O_EXCL checkout shape"
fi

section "10: bind-mount aliases of one entry count once (#266)"
if [ "$BIND_OK" -eq 1 ]; then
    MARK="$(dmesg_mark)"
    "$WORK/writer" "$BIND" 8 >/dev/null 2>&1
    rc=$?
    if [ "$rc" -eq 0 ]; then
        pass "alias writer survived (one entry, 50 spellings)"
    else
        fail "alias writer exited $rc (expected 0)"
    fi
    if dmesg_since "$MARK" | grep -q 'reason="rapid unlink-and-recreate'; then
        fail "unlink-and-recreate kill fired for aliases of one entry"
    else
        pass "no unlink-and-recreate kill for aliases of one entry"
    fi
else
    echo "  SKIP: reason=cannot-bind-mount-aliases (needs mount privileges)"
fi

echo
echo "bulk-write tests: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
