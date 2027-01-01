#!/usr/bin/env bash
#
# tests/test_atomic_open_create.sh - #270/#275: creation classification for
# opens that complete through ->atomic_open() -> finish_open() on the
# vfs_open fallback (av_open_hook=2 + the finish_open() complement).
#
# Some filesystems (9p dotl/legacy, vboxsf as of Linux 6.17) set
# FMODE_CREATED only AFTER finish_open() returns, so the kretprobe exit
# handler cannot see it. A burst of creations there must still be classed
# as creation (log-only, event=bulk-create), never as in-place modification
# (SIGKILL). NFS sets the flag before finish_open() and must be unchanged.
#
# The script needs a writable directory on the filesystem under test; it
# cannot create a 9p/NFS mount itself:
#   pkexec env AV_9P_DIR=/mnt/9p/work bash tests/test_atomic_open_create.sh
#   pkexec env AV_NFS_DIR=/mnt/nfs/work bash tests/test_atomic_open_create.sh
# Either or both may be given. With neither set the test SKIPs.
#
# Fixtures that must pre-exist (the overwrite targets) are made BEFORE
# loading av.ko, as in tests/test_bulk_write.sh.
set -u
# shellcheck disable=SC1091 # sourced at runtime; lint it on its own
. "$(dirname "${BASH_SOURCE[0]}")/color.sh"

if [ "$(id -u)" -ne 0 ]; then
    echo "This script needs root (insmod/rmmod). Re-run with pkexec env ... bash $0"
    exit 1
fi
if [ -z "${AV_9P_DIR:-}" ] && [ -z "${AV_NFS_DIR:-}" ]; then
    echo "SKIP: set AV_9P_DIR and/or AV_NFS_DIR to a writable dir on that mount"
    exit 0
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
if ! dmesg -c >/dev/null 2>&1; then
    echo "FAIL: cannot clear the kernel log buffer (root required)" >&2
    exit 1
fi

WORK="$(mktemp -d /tmp/av_atomic_open.XXXXXX)" || exit 1
AVD_PID=""
AV_LOADED=0
cleanup() {
    [ -n "$AVD_PID" ] && kill "$AVD_PID" 2>/dev/null || true
    wait "$AVD_PID" 2>/dev/null || true
    [ "$AV_LOADED" -eq 1 ] && { rmmod av 2>/dev/null || true; }
    for d in "${TARGETS[@]:-}"; do [ -n "$d" ] && rm -rf "$d"; done
    rm -rf "$WORK"
}
TARGETS=()
trap cleanup EXIT

# name:dir:expected fstype regex
CASES=()
[ -n "${AV_9P_DIR:-}" ] && CASES+=("9p:$AV_9P_DIR:^(9p|v9fs)$")
[ -n "${AV_NFS_DIR:-}" ] && CASES+=("nfs:$AV_NFS_DIR:^nfs")

section "build"
MAKE_ARGS=()
grep -q "clang version" /proc/version 2>/dev/null && MAKE_ARGS=(CC=clang LLVM=1)
make -C "$REPO_ROOT/av" "${MAKE_ARGS[@]}" >/dev/null || { fail "module build"; exit 1; }
make -C "$REPO_ROOT/userspace/avd" >/dev/null || { fail "avd build"; exit 1; }
cat > "$WORK/writer.c" <<'CEOF'
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
/* mode 0: O_CREAT|O_TRUNC existing fN in place (O_CREAT on an existing
 * file must NOT be classed as a creation); mode 1: create nN;
 * mode 2: plain O_WRONLY|O_TRUNC existing fN (no O_CREAT at all).
 * 120 opens at 10 ms spacing: well past the 50-in-2s rapid-write limit
 * -- but only if the mount keeps up. The 10 ms usleep is a floor, not a
 * bound: each iteration also waits for open()/write()/close(), so a slow
 * mount can fall below the threshold. Report how many opens actually
 * completed within the first 2 s (OPENS_2S=) so the caller can SKIP the
 * classification assertions instead of blaming the module when the
 * workload never reached 50-in-2s. */
static long long now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  int i, mode = (argc > 2) ? atoi(argv[2]) : 0, create = (mode == 1);
  long long start;
  int opens_2s = 0;
  if (argc < 2) return 2;
  start = now_ms();
  for (i = 0; i < 120; i++) {
    char p[4096];
    int fd;
    snprintf(p, sizeof(p), "%s/%s%d", argv[1], create ? "n" : "f", i);
    fd = open(p, mode == 2 ? (O_WRONLY | O_TRUNC)
                           : (O_WRONLY | O_CREAT | O_TRUNC), 0644);
    if (fd >= 0) {
      (void)!write(fd, "x", 1);
      close(fd);
      if (now_ms() - start <= 2000)
        opens_2s++;
    }
    usleep(10000);
  }
  printf("OPENS_2S=%d\n", opens_2s);
  return 0;
}
CEOF
gcc -O2 -o "$WORK/writer" "$WORK/writer.c" || { fail "writer build"; exit 1; }

section "fixtures (before loading the module)"
DIRS=()
for c in "${CASES[@]}"; do
    IFS=: read -r name dir re <<<"$c"
    # findmnt --target is authoritative; stat -f can disagree on 9p
    # (e.g. prints the underlying fs type). Fall back to stat.
    fstype="$(findmnt -n -o FSTYPE --target "$dir" 2>/dev/null || true)"
    [ -n "$fstype" ] || fstype="$(stat -f -c %T "$dir" 2>/dev/null || echo missing)"
    if ! [[ "$fstype" =~ $re ]]; then
        fail "$name: $dir is on '$fstype', expected $re"
        exit 1
    fi
    # The no-kill-on-creation claim relies on ->atomic_open() ->
    # finish_open(), which only NFSv4 provides. NFSv3 creates go through
    # vfs_create + a separate open (no finish_open kretprobe), so require
    # vers=4* on the mount; SKIP this case otherwise rather than testing a
    # different path. fstype alone says 'nfs', so read the mount options.
    # Use findmnt --target (the containing mount), not an exact /proc/mounts
    # match: for AV_NFS_DIR=/mnt/nfs/work the mount is /mnt/nfs, and an
    # exact match would leave nfs_vers empty and silently skip a valid
    # NFSv4 case. --target also handles a directory that is itself a
    # mountpoint.
    if [ "$name" = "nfs" ]; then
        nfs_opts="$(findmnt -n -o OPTIONS --target "$dir" 2>/dev/null || true)"
        nfs_vers="$(tr ',' '\n' <<<"$nfs_opts" | sed -n 's/^vers=//p' | head -1)"
        case "${nfs_vers:-}" in
            4|4.*)
                ;;
            *)
                echo "  SKIP: $name: NFS version '${nfs_vers:-unknown}', need NFSv4+ (atomic-open/finish_open); not testing $dir"
                continue
                ;;
        esac
    fi
    sub="$(mktemp -d "$dir/av_atomic.XXXXXX")" || { fail "$name: mktemp"; exit 1; }
    TARGETS+=("$sub")
    mkdir -p "$sub/create" "$sub/overwrite" "$sub/overwrite_plain"
    for i in $(seq 0 119); do
        printf 'old\n' > "$sub/overwrite/f$i"
        printf 'old\n' > "$sub/overwrite_plain/f$i"
    done
    DIRS+=("$name:$sub")
    pass "$name fixtures on $fstype"
done

section "load module on the vfs_open fallback"
insmod "$REPO_ROOT/av/av.ko" av_open_hook=2 || { fail "insmod"; exit 1; }
AV_LOADED=1
FINISH="/sys/module/av/parameters/av_open_hook_finish"
if [ "$(cat "$FINISH" 2>/dev/null)" != "yes" ]; then
    echo "  SKIP: reason=finish_open-complement-not-registered on $(uname -r)"
    exit 0
fi
pass "finish_open() complement registered"
mkdir -p "$WORK/rules" "$WORK/quarantine"
cp "$REPO_ROOT"/rules/*.yar "$WORK/rules"/
cp "$REPO_ROOT/tests/fixtures/test.yar" "$WORK/rules/"
(
    cd "$REPO_ROOT" || exit 1
    exec "$REPO_ROOT/userspace/avd/avd" "$WORK/rules" corpus/fuzzy_hashes.txt \
        "$WORK/quarantine" corpus/tlsh_hashes.txt "$WORK/control.sock" \
        >"$WORK/avd.log" 2>&1
) &
AVD_PID=$!
for _ in $(seq 1 20); do [ -S "$WORK/control.sock" ] && break; sleep 0.5; done
[ -S "$WORK/control.sock" ] || { fail "avd did not start"; exit 1; }
HITS="/sys/module/av/parameters/av_open_hook_hits"

for c in "${DIRS[@]}"; do
    name="${c%%:*}"; sub="${c#*:}"

    section "$name: ~120 atomic creations in ~1.2s are created, not killed"
    dmesg -c >/dev/null
    before="$(cat "$HITS" 2>/dev/null || echo 0)"
    out="$("$WORK/writer" "$sub/create" 1 2>/dev/null)"
    rc=$?
    if [ "$rc" -eq 0 ]; then
        pass "creating writer survived"
    else
        fail "creating writer exited $rc (137 = SIGKILL: creations counted as in-place)"
    fi
    # The writer reports how many opens actually completed within 2 s; the
    # 10 ms usleep is only a floor, so a high-latency mount can fall below
    # the 50-in-2s rapid-write threshold. In that case the classification
    # assertions below cannot hold for a correct module, so SKIP them
    # explicitly rather than reporting a false failure. Only skip a writer
    # that completed: a killed writer prints no OPENS_2S, and the zero
    # substituted below must not hide its failure.
    opens_2s="$(sed -n 's/^OPENS_2S=//p' <<<"$out")"
    opens_2s="${opens_2s:-0}"
    after="$(cat "$HITS" 2>/dev/null || echo 0)"
    log="$(dmesg)"
    if [ "$after" -gt "$before" ]; then
        pass "open hook saw the opens ($before -> $after)"
    else
        fail "open hook recorded no hits; cannot assert anything"
    fi
    if [ "$rc" -eq 0 ] && [ "$opens_2s" -lt 50 ]; then
        echo "  SKIP: $name: writer completed only ${opens_2s} opens in 2s (<50 needed for the rapid-write threshold); mount too slow to exercise classification on $sub"
        continue
    fi
    if grep -q 'reason="rapid file modification' <<<"$log"; then
        fail "creations hit the in-place rapid-write counter"
    else
        pass "no rapid-write kill for creations"
    fi
    if grep -q 'event=bulk-create' <<<"$log"; then
        pass "event=bulk-create logged (creation window)"
    else
        fail "no event=bulk-create line"
    fi

    section "$name: O_CREAT on EXISTING files is still in-place (killed)"
    dmesg -c >/dev/null
    "$WORK/writer" "$sub/overwrite" 0 >/dev/null 2>&1
    rc=$?
    if [ "$rc" -eq 137 ]; then
        pass "O_CREAT|O_TRUNC overwrite SIGKILLed (no false creation)"
    else
        fail "O_CREAT overwrite of existing files exited $rc (expected 137)"
    fi

    section "$name: plain O_WRONLY|O_TRUNC overwrite is killed"
    dmesg -c >/dev/null
    "$WORK/writer" "$sub/overwrite_plain" 2 >/dev/null 2>&1
    rc=$?
    if [ "$rc" -eq 137 ]; then
        pass "plain overwrite SIGKILLed"
    else
        fail "plain overwrite exited $rc (expected 137)"
    fi
done

echo
echo "atomic-open creation tests: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
