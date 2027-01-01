#!/usr/bin/env bash
#
# tests/test_avd_socket.sh - exercises avd's control socket protocol
# (see docs/avd-socket-protocol.md): STATUS, VERDICTS RECENT, SCAN,
# and QUARANTINE LIST/RESTORE/DELETE. Runs everything as root (this
# script requires root anyway, for insmod/rmmod), but the SO_PEERCRED
# permission gate that rejects SCAN/QUARANTINE RESTORE/DELETE from a
# non-root peer is still covered: the "unprivileged peer rejected"
# section below makes a second connection with setpriv-dropped
# credentials (uid "nobody", never 0) alongside the root one the rest
# of this script uses.
#
# Unlike test_sigtable.sh (which expects the module already loaded and
# never touches avd), this script builds and loads the module AND
# starts avd itself, against a throwaway quarantine dir and control
# socket path - it does not touch your real /var/lib/av-quarantine or
# /run/avd/control.sock.
#
# RUN THIS ONLY IN YOUR VM, ideally from a fresh snapshot - it loads a
# kernel module, same caveat as test_detection.sh.
#
# With --privsep (or AV_TEST_PRIVSEP=1) every avd start also gets
# AVD_PRIVSEP=1 (#103, docs/privilege-separation.md): scans run in
# unprivileged workers and the main process runs with its capabilities
# cut to the six in privsep_parent.h. The script then creates the
# hyprav-scan user if it is missing and adds a quarantine/restore round
# trip on a file owned by another uid, which is what needs the parent's
# CAP_FOWNER, CAP_DAC_OVERRIDE and CAP_CHOWN. The round trip also runs
# without --privsep, as a baseline.
#
# Usage: sudo tests/test_avd_socket.sh [--privsep]
#   or, in a throwaway virtme-ng guest (no root on the host):
#   vng --run --user root -- tests/test_avd_socket.sh [--privsep]
#
set -u
# shellcheck disable=SC1091 # sourced at runtime; lint it on its own
. "$(dirname "${BASH_SOURCE[0]}")/color.sh"

PRIVSEP="${AV_TEST_PRIVSEP:-0}"
# AV_TEST_PRIVSEP_SECCOMP=log runs avd's main-process filter in log mode.
PRIVSEP_SECCOMP="${AV_TEST_PRIVSEP_SECCOMP:-}"
SECCOMP_WANT=enforcing
[ "$PRIVSEP_SECCOMP" = log ] && SECCOMP_WANT="log only, AVD_PRIVSEP_SECCOMP=log"
for arg in "$@"; do
    case "$arg" in
        --privsep) PRIVSEP=1 ;;
        *) echo "unknown argument: $arg (only --privsep is accepted)"; exit 2 ;;
    esac
done
# Environment for every avd start below. AVD_PRIVSEP=1 is passed
# explicitly in privsep mode and left unset otherwise, so the default
# run keeps testing the default configuration. Unset any inherited
# value first: `env` passes the caller's environment through, so an
# exported AVD_PRIVSEP=1 would otherwise turn the baseline run into a
# privsep run (or make avd exit when hyprav-scan does not exist).
unset AVD_PRIVSEP
AVD_ENV=()
[ "$PRIVSEP" = 1 ] && AVD_ENV=(AVD_PRIVSEP=1 ${PRIVSEP_SECCOMP:+AVD_PRIVSEP_SECCOMP=$PRIVSEP_SECCOMP})

if [ "$(id -u)" -ne 0 ]; then
    echo "This script needs root (insmod/rmmod, and to exercise avd's"
    echo "root-only SCAN/QUARANTINE RESTORE/QUARANTINE DELETE verbs as root)."
    echo "Re-run with sudo."
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091 # sourced at runtime; lint it on its own
. "$REPO_ROOT/tests/avd_guard.sh"
avd_guard || exit 1
# Every avd below starts under the shipped unit's CapabilityBoundingSet=
# and NoNewPrivileges=, the way systemd starts it.
# shellcheck disable=SC1091 # sourced at runtime; lint it on its own
. "$REPO_ROOT/tests/avd_unit_caps.sh"
avd_unit_wrap "$REPO_ROOT/packaging/avd.service" || exit 1
AV_DIR="$REPO_ROOT/av"
AVD_DIR="$REPO_ROOT/userspace/avd"
AVCTL_DIR="$REPO_ROOT/userspace/avctl"
AVCTL="$AVCTL_DIR/avctl"

# One private mktemp -d holding quarantine dir, socket, and sample file -
# not PID-derived /tmp/av_test_*_$$ paths: $$ is guessable and reusable,
# so a local attacker could pre-create any of these as a symlink and have
# the root-run test write through it (classic /tmp race). A random-suffix
# 0700 directory closes that off - same pattern as TEST_RULES_DIR below
# and tests/test_netlink.sh. The socket path stays under 108 bytes for
# AF_UNIX sun_path either way (mktemp suffix is only 6 random chars).
TEST_TMP_DIR="$(mktemp -d -- /tmp/av_test_socket.XXXXXX)" || exit 1
# 0711, not mktemp's default 0700: the unprivileged-peer section below
# connects as "nobody" to exercise avd's SO_PEERCRED gate, and a 0700
# root-owned dir would block that connect at path traversal (empty
# response, not the expected ERR permission denied). 0711 lets nobody
# traverse to the socket without listing the dir, and the random mktemp
# suffix keeps the full paths unguessable to anyone else.
chmod 0711 "$TEST_TMP_DIR"
TEST_QUARANTINE_DIR="$TEST_TMP_DIR/quarantine"
TEST_SOCK_PATH="$TEST_TMP_DIR/control.sock"
TEST_FILE="$TEST_TMP_DIR/sample.bin"
# Staged rules dir: production rules plus the tests/fixtures/test.yar
# fixture (EICAR_Test_String, needed by the SCAN-malicious section
# below). The fixture is deliberately NOT part of rules/ anymore (it
# never ships to production - see tests/fixtures/test.yar), so stage
# it here rather than pointing avd at rules/ directly.
TEST_RULES_DIR="$(mktemp -d "${TMPDIR:-/tmp}/av_test_rules.XXXXXX")" || exit 1
AVD_PID=""

# mktemp, not a fixed /tmp/av_socket_*.log path - this script runs as
# root, and a fixed world-writable-directory path is a classic
# symlink-planting target: another local user could pre-create a
# symlink there pointing anywhere, and a root redirect into it would
# truncate/overwrite whatever it points to. Same reasoning as
# userspace/avd/Makefile's checkdeps target.
BUILD_LOG="$(mktemp "${TMPDIR:-/tmp}/av_socket_build.XXXXXX")" || exit 1
INSMOD_LOG="$(mktemp "${TMPDIR:-/tmp}/av_socket_insmod.XXXXXX")" || exit 1
AVD_LOG="$(mktemp "${TMPDIR:-/tmp}/av_socket_avd.XXXXXX")" || exit 1
SOCAT_LOG="$(mktemp "${TMPDIR:-/tmp}/av_socket_socat.XXXXXX")" || exit 1
AVCTL_LOG="$(mktemp "${TMPDIR:-/tmp}/av_socket_avctl.XXXXXX")" || exit 1
RMMOD_LOG="$(mktemp "${TMPDIR:-/tmp}/av_socket_rmmod.XXXXXX")" || exit 1

PASS=0
FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS+1)); }
fail() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }
section() { echo; echo "== $1 =="; }

# Same toolchain-detection rationale as test_detection.sh - sudo
# strips any CC=clang LLVM=1 the caller's shell had exported, so
# detect the running kernel's actual build toolchain directly instead
# of trusting inherited environment variables.
MAKE_ARGS=()
if grep -q "clang version" /proc/version 2>/dev/null; then
    echo "Detected a Clang-built running kernel ($(uname -r)) - building with CC=clang LLVM=1"
    MAKE_ARGS=(CC=clang LLVM=1)
fi

cleanup() {
    section "cleanup"
    if [ -n "$AVD_PID" ] && kill -0 "$AVD_PID" 2>/dev/null; then
        kill "$AVD_PID" 2>/dev/null
        wait "$AVD_PID" 2>/dev/null
        echo "  avd stopped"
    fi
    rmmod av 2>/dev/null && echo "  module unloaded" || echo "  module already unloaded"
    rm -rf "$TEST_TMP_DIR" "$TEST_RULES_DIR" "$AVD_UNIT_BUILD_DIR"
    rm -f "$BUILD_LOG" "$INSMOD_LOG" "$AVD_LOG" "$SOCAT_LOG" "$AVCTL_LOG" "$RMMOD_LOG"
}
trap cleanup EXIT

section "build"
if make -C "$AV_DIR" "${MAKE_ARGS[@]}" clean >"$BUILD_LOG" 2>&1 && \
   make -C "$AV_DIR" "${MAKE_ARGS[@]}" >>"$BUILD_LOG" 2>&1 && \
   make -C "$AVD_DIR" >>"$BUILD_LOG" 2>&1 && \
   make -C "$AVCTL_DIR" >>"$BUILD_LOG" 2>&1; then
    pass "av.ko, avd, and avctl built"
else
    fail "build failed - see $BUILD_LOG"
    cat "$BUILD_LOG"
    exit 1
fi

section "load module"
if insmod "$AV_DIR/av.ko" 2>"$INSMOD_LOG"; then
    pass "module loaded"
else
    fail "insmod failed: $(cat "$INSMOD_LOG")"
    exit 1
fi
sleep 1

if [ "$PRIVSEP" = 1 ]; then
    section "privilege separation: worker user"
    if getent passwd hyprav-scan >/dev/null; then
        pass "hyprav-scan already exists"
    elif command -v useradd >/dev/null 2>&1 && \
         useradd --system --user-group --no-create-home \
                 --shell /usr/sbin/nologin hyprav-scan 2>"$AVCTL_LOG"; then
        pass "hyprav-scan created"
    else
        fail "cannot create hyprav-scan: $(cat "$AVCTL_LOG" 2>/dev/null)"
        exit 1
    fi
fi

section "start avd (throwaway quarantine dir + control socket)"
mkdir -p "$TEST_QUARANTINE_DIR"
cp "$REPO_ROOT"/rules/*.yar "$TEST_RULES_DIR"/
cp "$REPO_ROOT"/tests/fixtures/test.yar "$TEST_RULES_DIR"/
(
    cd "$REPO_ROOT" || exit 1
    exec env ${AVD_ENV[@]+"${AVD_ENV[@]}"} "${AVD_UNIT_WRAP[@]}" stdbuf -oL "$AVD_DIR/avd" "$TEST_RULES_DIR" corpus/fuzzy_hashes.txt "$TEST_QUARANTINE_DIR" \
        corpus/tlsh_hashes.txt "$TEST_SOCK_PATH" >"$AVD_LOG" 2>&1
) &
AVD_PID=$!

for _ in $(seq 1 20); do
    [ -S "$TEST_SOCK_PATH" ] && break
    sleep 0.5
done
if [ -S "$TEST_SOCK_PATH" ]; then
    pass "avd started and control socket exists"
else
    fail "avd did not create the control socket in time - see $AVD_LOG"
    cat "$AVD_LOG"
    exit 1
fi
if [ "$PRIVSEP" = 1 ]; then
    if grep -qF "privilege separation on" "$AVD_LOG"; then
        pass "avd reports privilege separation on"
    else
        fail "avd did not report privilege separation on"
        cat "$AVD_LOG"
        exit 1
    fi
    # The control socket exists before the filter goes on (it is the last
    # step of startup), so wait for the outcome rather than read it early.
    for _ in $(seq 1 50); do
        grep -qE "seccomp filter on in the main process|could not install the seccomp filter" "$AVD_LOG" && break
        kill -0 "$AVD_PID" 2>/dev/null || break
        sleep 0.2
    done
    if grep -qF "avd: privsep: seccomp filter on in the main process ($SECCOMP_WANT)" "$AVD_LOG"; then
        pass "avd reports its seccomp filter on ($SECCOMP_WANT)"
    else
        fail "avd did not report its seccomp filter on ($SECCOMP_WANT)"
        cat "$AVD_LOG"
    fi
fi
# Every thread runs under the unit's SystemCallFilter= (tests/avd_unit_caps.sh
# installs it as systemd would); with privilege separation the main process's
# own filter is stacked on top, installed with TSYNC so no thread misses it.
WANT_FILTERS=1
[ "$PRIVSEP" = 1 ] && WANT_FILTERS=2
if avd_unit_seccomp_threads "$AVD_PID" "$WANT_FILTERS" && [ "$AVD_UNIT_THREADS" -ge 2 ]; then
    pass "all $AVD_UNIT_THREADS avd threads are under $WANT_FILTERS seccomp filter(s), the unit's $AVD_UNIT_SYSCALLS syscalls outermost"
else
    fail "avd threads not under the expected $WANT_FILTERS seccomp filter(s) ($AVD_UNIT_THREADS threads)"
fi
# Proves the unit's restrictions reached avd. With privilege separation
# on, the main thread has since cut its bounding set to the six parent
# capabilities (0x20100f, privsep_parent.h), a subset of the unit's.
WANT_BND="$AVD_UNIT_CAPBND"
[ "$PRIVSEP" = 1 ] && WANT_BND=000000000020100f
GOT_BND="$(sed -n 's/^CapBnd:[[:space:]]*//p' "/proc/$AVD_PID/status" 2>/dev/null)"
GOT_NNP="$(sed -n 's/^NoNewPrivs:[[:space:]]*//p' "/proc/$AVD_PID/status" 2>/dev/null)"
if [ "$GOT_BND" = "$WANT_BND" ] && [ "$GOT_NNP" = 1 ]; then
    pass "avd runs under the unit's bounding set and NoNewPrivileges (CapBnd $GOT_BND)"
else
    fail "avd CapBnd='$GOT_BND' NoNewPrivs='$GOT_NNP', expected '$WANT_BND' and 1"
fi

export AVD_SOCK_PATH="$TEST_SOCK_PATH"

# STATUS/VERDICTS RECENT have no avctl subcommand (the GUI talks to
# them directly - see docs/avd-socket-protocol.md), so exercise the
# raw wire protocol with socat if it's available. Not a hard
# dependency: skip gracefully rather than failing the whole suite over
# a missing optional tool, since avctl already covers the
# security-relevant verbs (SCAN, QUARANTINE *) below either way.
section "STATUS / VERDICTS RECENT (raw protocol via socat)"
if command -v socat >/dev/null 2>&1; then
    STATUS_RESP="$(printf 'STATUS\n' | socat - "UNIX-CONNECT:$TEST_SOCK_PATH" 2>"$SOCAT_LOG")"
    if echo "$STATUS_RESP" | grep -q '^OK$' && echo "$STATUS_RESP" | grep -q '^COUNT 1$'; then
        pass "STATUS returns OK/COUNT 1"
    else
        fail "STATUS response malformed: $STATUS_RESP"
    fi

    VERDICTS_RESP="$(printf 'VERDICTS RECENT 5\n' | socat - "UNIX-CONNECT:$TEST_SOCK_PATH" 2>>"$SOCAT_LOG")"
    if echo "$VERDICTS_RESP" | grep -q '^OK$'; then
        pass "VERDICTS RECENT 5 returns OK"
    else
        fail "VERDICTS RECENT response malformed: $VERDICTS_RESP"
    fi

    BOGUS_RESP="$(printf 'NOT A REAL COMMAND\n' | socat - "UNIX-CONNECT:$TEST_SOCK_PATH" 2>>"$SOCAT_LOG")"
    if echo "$BOGUS_RESP" | grep -q '^ERR '; then
        pass "unknown command rejected with ERR"
    else
        fail "unknown command not rejected as expected: $BOGUS_RESP"
    fi
else
    echo "  SKIP: socat not installed - skipping raw-protocol STATUS/VERDICTS checks"
    echo "  (Arch/CachyOS: sudo pacman -S socat / Debian/Ubuntu: sudo apt install socat)"
fi

section "unprivileged peer rejected on SCAN/QUARANTINE RESTORE/QUARANTINE DELETE"
# Connects as an actual non-root peer (not just "pass a fake uid
# somewhere") so the daemon's real SO_PEERCRED gate - which reads the
# kernel-captured credentials of whoever connect()'d, not anything the
# client itself can claim - is what's under test. setpriv drops this
# root test script's privileges just for the socat child; the "nobody"
# user is used as a UID guaranteed to exist and never be 0 on any
# Linux system. Its primary GID is resolved numerically via `id -g`
# rather than passed to --regid as the literal name "nobody" - that
# name resolves fine on Arch/CachyOS (whose nobody user's own group is
# also named "nobody"), but Debian/Ubuntu's nobody user's primary
# group is "nogroup", not "nobody", so --regid=nobody would fail
# there with no group by that name to resolve, silently breaking this
# whole section. Unlike the STATUS/VERDICTS raw-protocol checks above
# (which are best-effort coverage for GUI convenience verbs), this section
# covers the SO_PEERCRED auth gate on security-relevant verbs - silently
# skipping it when socat/setpriv/nobody is missing would let a real
# auth-gate regression pass CI unnoticed, so missing tooling is a hard
# failure here, not a SKIP.
if command -v socat >/dev/null 2>&1 && command -v setpriv >/dev/null 2>&1 && \
   NOBODY_UID="$(id -u nobody 2>/dev/null)" && NOBODY_GID="$(id -g nobody 2>/dev/null)"; then
    unpriv_send() {
        # $1 = command line to send
        setpriv --reuid="$NOBODY_UID" --regid="$NOBODY_GID" --clear-groups \
            socat -t2 - "UNIX-CONNECT:$TEST_SOCK_PATH" <<<"$1" 2>>"$SOCAT_LOG"
    }

    UNPRIV_SCAN_RESP="$(unpriv_send "SCAN $TEST_FILE")"
    if echo "$UNPRIV_SCAN_RESP" | grep -q '^ERR permission denied'; then
        pass "unprivileged SCAN rejected"
    else
        fail "unprivileged SCAN not rejected as expected: $UNPRIV_SCAN_RESP"
    fi

    UNPRIV_RESTORE_RESP="$(unpriv_send "QUARANTINE RESTORE bogus-id")"
    if echo "$UNPRIV_RESTORE_RESP" | grep -q '^ERR permission denied'; then
        pass "unprivileged QUARANTINE RESTORE rejected"
    else
        fail "unprivileged QUARANTINE RESTORE not rejected as expected: $UNPRIV_RESTORE_RESP"
    fi

    UNPRIV_DELETE_RESP="$(unpriv_send "QUARANTINE DELETE bogus-id")"
    if echo "$UNPRIV_DELETE_RESP" | grep -q '^ERR permission denied'; then
        pass "unprivileged QUARANTINE DELETE rejected"
    else
        fail "unprivileged QUARANTINE DELETE not rejected as expected: $UNPRIV_DELETE_RESP"
    fi
else
    fail "socat/setpriv missing or \"nobody\" user/group unresolvable - cannot exercise unprivileged-peer auth gate"
    echo "  (Arch/CachyOS: sudo pacman -S socat util-linux / Debian/Ubuntu: sudo apt install socat util-linux)"
fi

section "SCAN a clean file"
printf 'just some harmless test bytes\n' > "$TEST_FILE"
if "$AVCTL" scan "$TEST_FILE" 2>"$AVCTL_LOG" | grep -q '^CLEAN:'; then
    pass "scan of a harmless file reports CLEAN"
else
    fail "expected CLEAN, got: $(cat "$AVCTL_LOG")"
fi
section "STATUS reports scan metrics after a completed scan"
# Issue #105 (observability): STATUS appends scans_total,
# scans_malicious, scan_avg_ms, scan_max_ms, last_scan_ms after the
# original six fields, #176 adds fanotify_active, fan_events,
# fan_cache_hits, fan_denied, fan_fallbacks after those, #105 adds
# pending_total, pending_max, pending_avg_ms after fan_fallbacks, and
# #260 appends fan_cache_misses at the end (all fanotify fields are 0
# here - AVD_FANOTIFY is unset, and pending
# fields are 0 because there was no queue contention in this test). The
# clean SCAN above already completed, so scans_total must be >= 1 and
# scans_malicious <= scans_total; every field must parse as a
# non-negative integer. Same best-effort socat stance as the
# STATUS/VERDICTS section above.
if command -v socat >/dev/null 2>&1; then
    METRICS_RESP="$(printf 'STATUS\n' | socat - "UNIX-CONNECT:$TEST_SOCK_PATH" 2>>"$SOCAT_LOG")"
    # NR==3 is the data row (OK/COUNT 1/row/END). n==0 default when the
    # response is short/empty keeps a wedged-daemon empty reply from
    # passing vacuously (awk exits 0 when a bare NR==3 pattern never
    # fires - END must re-check).
    if echo "$METRICS_RESP" | awk -F'\t' 'NR==3{n=NF} END{exit (n==20?0:1)}'; then
        pass "STATUS reports 20 fields (6 base + 5 scan metrics + 5 fanotify + 3 pending + 1 cache-miss)"
    else
        fail "STATUS row does not carry the expected 20 fields: $METRICS_RESP"
    fi
    if echo "$METRICS_RESP" | awk -F'\t' 'NR==3{for(i=1;i<=NF;i++) if($i !~ /^[0-9]+$/) bad=1; t=$7; m=$8; n=NR} END{exit (n==3 && !bad && t>=1 && m<=t ? 0 : 1)}'; then
        pass "scan metrics parse and scans_total >= 1 with malicious <= total"
    else
        fail "scan metrics malformed or inconsistent: $METRICS_RESP"
    fi
else
    echo "  SKIP: socat not installed - skipping STATUS metrics checks"
fi
section "SCAN queueing (second SCAN waits on the shared worker pool)"
# Runs avd with AVD_SCAN_THREADS=1 plus a test-only hold gate
# (AVD_TEST_SCAN_HOLD_PATH, see avd.c): the first on-demand scan
# creates "$dir/entered" and polls for "$dir/release", pinning the
# single worker while the second SCAN must sit queued behind it.
# Under the old synchronous design both connection threads would scan
# inline and the second client would complete before the release - so
# "second client still pending at release time, then both CLEAN" is
# the assertion that actually observes queueing rather than mere
# parallelism. Flag files, not a FIFO: a FIFO writer-open blocks for
# a reader that only appears after scan 1 arrives (hang), and a dummy
# reader of its own defeats the EOF release (hang the other way).
# Restart avd specially for this section (single worker + hold gate),
# then restore the normal instance afterwards - the rest of the suite
# keeps the default pool.
kill "$AVD_PID" 2>/dev/null
# wait alone is not enough: this script runs as root under pkexec and
# avd's shutdown path joins its worker pool first, so a waved-off kill
# without a reap can leave the old daemon still bound to the socket
# when the new one starts below (bind fails, section hangs on a -S
# that never appears). Reap, then poll until the pid is really gone.
wait "$AVD_PID" 2>/dev/null
for _ in $(seq 1 50); do
    kill -0 "$AVD_PID" 2>/dev/null || break
    sleep 0.1
done
# Fresh socket path: the old avd unlinks its control socket on shutdown,
# and a stale -S test would otherwise pass instantly against the dead
# instance's file while the new one never got to bind it.
TEST_HOLD_DIR="$TEST_TMP_DIR/scan_hold"
mkdir -p "$TEST_HOLD_DIR"
(
    cd "$REPO_ROOT" || exit 1
    exec env ${AVD_ENV[@]+"${AVD_ENV[@]}"} AVD_SCAN_THREADS=1 AVD_TEST_SCAN_HOLD_PATH="$TEST_HOLD_DIR" \
        "${AVD_UNIT_WRAP[@]}" stdbuf -oL \
        "$AVD_DIR/avd" "$TEST_RULES_DIR" corpus/fuzzy_hashes.txt "$TEST_QUARANTINE_DIR" \
        corpus/tlsh_hashes.txt "$TEST_SOCK_PATH" >"$AVD_LOG" 2>&1
) &
AVD_PID=$!
# If the new avd dies at startup (e.g. bind fails because the old
# daemon hasn't released the socket), -S never appears and this loop
# would burn 10s before failing. Break early once the pid is gone so
# the log below shows the real error immediately.
for _ in $(seq 1 20); do
    [ -S "$TEST_SOCK_PATH" ] && break
    kill -0 "$AVD_PID" 2>/dev/null || break
    sleep 0.5
done
printf 'queueing fixture one, harmless bytes\n' > "$TEST_TMP_DIR/qscan_1.bin"
printf 'queueing fixture two, harmless bytes\n' > "$TEST_TMP_DIR/qscan_2.bin"
"$AVCTL" scan "$TEST_TMP_DIR/qscan_1.bin" >"$TEST_TMP_DIR/qscan_1.out" 2>&1 &
QSCAN1_PID=$!
QSCAN_STARTED=0
# Let scan 1 reach the hold gate before starting scan 2: poll for the
# entered flag rather than sleeping a fixed amount.
for _ in $(seq 1 100); do
    if [ -e "$TEST_HOLD_DIR/entered" ]; then
        QSCAN_STARTED=1
        break
    fi
    sleep 0.1
done
"$AVCTL" scan "$TEST_TMP_DIR/qscan_2.bin" >"$TEST_TMP_DIR/qscan_2.out" 2>&1 &
QSCAN2_PID=$!
# Give scan 2 time to arrive and enqueue behind the held worker - then
# assert it is still pending. A synchronous design would have finished
# it on its own connection thread by now. kill -0 alone only proves
# the avctl client process still exists, not that avd admitted the
# request - so also poll STATUS (field 5 = queued + in-service scans,
# which also counts unrelated kernel-triggered scans of suite
# binaries) until the server reports at least our two scans inside.
# A synchronous design never enqueues, so the count stays 0 and this
# fails loudly instead of passing on a delayed client.
sleep 2
QSCAN_QUEUED=0
# Bounded by `timeout` (socat has no dial timeout here): without it a
# wedged daemon turns this poll into the same hang the pre-fix suite
# showed. `timeout` is coreutils, always present where this suite runs.
for _ in $(seq 1 50); do
    QSTATUS="$(timeout 5 socat - "UNIX-CONNECT:$TEST_SOCK_PATH" 2>/dev/null < <(printf 'STATUS\n'))"
    if echo "$QSTATUS" | awk -F'\t' 'NR==3 { exit ($5 >= 2 ? 0 : 1) }'; then
        QSCAN_QUEUED=1
        break
    fi
    sleep 0.1
done
QSCAN_FAIL=0
if [ "$QSCAN_STARTED" -eq 0 ]; then
    echo "  note: scan 1 never reached the hold gate - queueing not exercised"
    QSCAN_FAIL=1
fi
if [ "$QSCAN_QUEUED" -eq 0 ]; then
    echo "  note: server never reported 2 scans inside - second SCAN not queued"
    QSCAN_FAIL=1
fi
if ! kill -0 "$QSCAN2_PID" 2>/dev/null; then
    echo "  note: second SCAN completed before the release - not queued"
    QSCAN_FAIL=1
fi
# Release: touch the release flag; the held worker's poll sees it and
# both scans proceed to CLEAN.
: > "$TEST_HOLD_DIR/release"
if ! wait "$QSCAN1_PID"; then
    QSCAN_FAIL=1
fi
if ! wait "$QSCAN2_PID"; then
    QSCAN_FAIL=1
fi
for i in 1 2; do
    if ! grep -q '^CLEAN:' "$TEST_TMP_DIR/qscan_$i.out" 2>/dev/null; then
        QSCAN_FAIL=1
    fi
    rm -f "$TEST_TMP_DIR/qscan_$i.bin" "$TEST_TMP_DIR/qscan_$i.out"
done
rm -rf "$TEST_HOLD_DIR"
# Restore the normal multi-worker avd for the rest of the suite.
kill "$AVD_PID" 2>/dev/null
wait "$AVD_PID" 2>/dev/null
for _ in $(seq 1 50); do
    kill -0 "$AVD_PID" 2>/dev/null || break
    sleep 0.1
done
rm -f "$TEST_SOCK_PATH"
(
    cd "$REPO_ROOT" || exit 1
    exec env ${AVD_ENV[@]+"${AVD_ENV[@]}"} "${AVD_UNIT_WRAP[@]}" stdbuf -oL "$AVD_DIR/avd" "$TEST_RULES_DIR" corpus/fuzzy_hashes.txt "$TEST_QUARANTINE_DIR" \
        corpus/tlsh_hashes.txt "$TEST_SOCK_PATH" >"$AVD_LOG" 2>&1
) &
AVD_PID=$!
for _ in $(seq 1 20); do
    [ -S "$TEST_SOCK_PATH" ] && break
    kill -0 "$AVD_PID" 2>/dev/null || break
    sleep 0.5
done
if [ ! -S "$TEST_SOCK_PATH" ]; then
    fail "avd did not restart after the queueing section - see $AVD_LOG"
    cat "$AVD_LOG"
    exit 1
fi
if [ "$QSCAN_FAIL" -eq 0 ]; then
    pass "second SCAN queued behind held worker, both report CLEAN"
else
    fail "queueing not observed (second SCAN finished before release, errored, or misreported)"
fi

section "SCAN the EICAR test string (should convict via YARA)"
# shellcheck disable=SC2016
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$TEST_FILE"
SCAN_OUT="$("$AVCTL" scan "$TEST_FILE" 2>"$AVCTL_LOG")"
if echo "$SCAN_OUT" | grep -q '^MALICIOUS:'; then
    pass "EICAR scan reports MALICIOUS"
else
    fail "expected MALICIOUS, got: $SCAN_OUT ($(cat "$AVCTL_LOG"))"
fi
if [ ! -e "$TEST_FILE" ]; then
    pass "EICAR file was quarantined (original path gone)"
else
    fail "EICAR file still present at original path after a MALICIOUS scan"
fi

section "QUARANTINE LIST shows the quarantined EICAR file"
LIST_OUT="$("$AVCTL" quarantine list 2>"$AVCTL_LOG")"
if echo "$LIST_OUT" | grep -q "$TEST_FILE"; then
    pass "quarantine list shows the original path"
else
    fail "quarantine list missing expected entry: $LIST_OUT"
fi
QID="$(echo "$LIST_OUT" | tail -n +2 | awk -v f="$TEST_FILE" '$0 ~ f {print $1}' | head -1)"

section "QUARANTINE RESTORE puts it back"
if [ -n "$QID" ] && "$AVCTL" quarantine restore "$QID" >"$AVCTL_LOG" 2>&1; then
    pass "restore command succeeded"
else
    fail "restore command failed: $(cat "$AVCTL_LOG" 2>/dev/null) (id=$QID)"
fi
if [ -e "$TEST_FILE" ]; then
    pass "file exists at original path after restore"
else
    fail "file missing at original path after restore"
fi

section "re-scan + QUARANTINE DELETE removes it for good"
"$AVCTL" scan "$TEST_FILE" >/dev/null 2>&1  # re-quarantine (still the EICAR content)
LIST_OUT="$("$AVCTL" quarantine list 2>/dev/null)"
QID="$(echo "$LIST_OUT" | tail -n +2 | awk -v f="$TEST_FILE" '$0 ~ f {print $1}' | head -1)"
if [ -n "$QID" ] && "$AVCTL" quarantine delete "$QID" >"$AVCTL_LOG" 2>&1; then
    pass "delete command succeeded"
else
    fail "delete command failed: $(cat "$AVCTL_LOG" 2>/dev/null) (id=$QID)"
fi
if "$AVCTL" quarantine list 2>/dev/null | grep -q "$TEST_FILE"; then
    fail "quarantine list still shows the deleted entry"
else
    pass "quarantine list no longer shows the deleted entry"
fi
# Deleting an id that names nothing must fail, not report success (a
# client with a mismatched id encoding would otherwise be told a payload
# was deleted while it is still quarantined).
if [ -z "$QID" ]; then
    fail "no quarantine id available to test deleting it twice"
elif "$AVCTL" quarantine delete "$QID" >"$AVCTL_LOG" 2>&1; then
    fail "deleting an already-deleted id reported success"
else
    pass "deleting a missing quarantine id is an error, not OK"
fi
rm -f "$TEST_FILE"

section "quarantine and restore a file owned by another uid"
# The EICAR round trip above uses a root-owned file. A real detection is
# usually someone else's file, and restoring one is where the main
# process needs CAP_FOWNER (chmod/unlink of a file it does not own),
# CAP_DAC_OVERRIDE (opening the mode-0000 quarantined file) and
# CAP_CHOWN (giving it back to its owner). restore only logs a failed
# fchown and still answers OK, so check owner and mode from stat, and
# check the log for the fchown failure line too. Quarantine normally
# links the original inode, so the quarantined file is still owned by
# nobody; it is chowned to root before restore so that the stat check
# only passes if restore actually gives it back (a failed or skipped
# fchown would leave it root-owned). On the copy fallback the
# quarantined file is root-owned already and the chown changes nothing.
if FOREIGN_UID="$(id -u nobody 2>/dev/null)" && FOREIGN_GID="$(id -g nobody 2>/dev/null)" && \
   [ "$FOREIGN_UID" != 0 ]; then
    FOREIGN_FILE="$TEST_TMP_DIR/foreign.bin"
    # shellcheck disable=SC2016
    printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$FOREIGN_FILE"
    chown "$FOREIGN_UID:$FOREIGN_GID" "$FOREIGN_FILE"
    chmod 0640 "$FOREIGN_FILE"
    SCAN_OUT="$("$AVCTL" scan "$FOREIGN_FILE" 2>"$AVCTL_LOG")"
    if echo "$SCAN_OUT" | grep -q '^MALICIOUS:' && [ ! -e "$FOREIGN_FILE" ]; then
        pass "file owned by uid $FOREIGN_UID convicted and quarantined"
    else
        fail "expected MALICIOUS and the file gone, got: $SCAN_OUT ($(cat "$AVCTL_LOG"))"
    fi
    QID="$("$AVCTL" quarantine list 2>/dev/null | tail -n +2 | \
           awk -v f="$FOREIGN_FILE" '$0 ~ f {print $1}' | head -1)"
    if [ -n "$QID" ] && ! chown 0:0 "$TEST_QUARANTINE_DIR/$QID.quarantined"; then
        fail "could not chown quarantined file $TEST_QUARANTINE_DIR/$QID.quarantined to root"
    fi
    if [ -n "$QID" ] && "$AVCTL" quarantine restore "$QID" >"$AVCTL_LOG" 2>&1; then
        pass "restore command succeeded"
    else
        fail "restore failed: $(cat "$AVCTL_LOG" 2>/dev/null) (id=$QID)"
    fi
    GOT="$(stat -c '%u:%g %a' "$FOREIGN_FILE" 2>/dev/null)"
    if [ "$GOT" = "$FOREIGN_UID:$FOREIGN_GID 640" ]; then
        pass "restored with its owner and mode ($GOT)"
    else
        fail "restored as '$GOT', expected '$FOREIGN_UID:$FOREIGN_GID 640'"
    fi
    if grep -q 'quarantine restore: fchown' "$AVD_LOG"; then
        fail "avd logged a failed fchown on restore: $(grep 'quarantine restore: fchown' "$AVD_LOG")"
    else
        pass "no fchown failure logged"
    fi
    # Root's set-uid file keeps set-uid. Restore used to chmod before chown,
    # and chown always clears set-uid on a regular file, so it came back as
    # 750. Anyone else's comes back without it on purpose: its owner could
    # change it while it is being restored. (Set-gid is not checked: for a
    # group avd is not in, keeping it needs CAP_FSETID, which the shipped
    # unit does not grant.)
    SUID_FILE="$TEST_TMP_DIR/suid.bin"
    # On a filesystem where avd cannot rule out a writable mapping (overlayfs),
    # root's file loses it too: lease_sees_mappings().
    case "$(stat -f -c %t "$TEST_QUARANTINE_DIR")" in
        ef53|58465342|9123683e|f2f52010|1021994) SUID_ROOT_MODE=4750 ;;
        *) SUID_ROOT_MODE=750 ;;
    esac
    for SUID_CASE in "0:0 $SUID_ROOT_MODE" "$FOREIGN_UID:$FOREIGN_GID 750"; do
        SUID_OWNER="${SUID_CASE% *}"
        # shellcheck disable=SC2016
        printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$SUID_FILE"
        chown "$SUID_OWNER" "$SUID_FILE"
        chmod 4750 "$SUID_FILE"
        "$AVCTL" scan "$SUID_FILE" >/dev/null 2>&1
        QID="$("$AVCTL" quarantine list 2>/dev/null | tail -n +2 | \
               awk -v f="$SUID_FILE" '$0 ~ f {print $1}' | head -1)"
        if [ ! -e "$SUID_FILE" ] && [ -n "$QID" ] && \
           "$AVCTL" quarantine restore "$QID" >"$AVCTL_LOG" 2>&1; then
            GOT="$(stat -c '%u:%g %a' "$SUID_FILE" 2>/dev/null)"
            if [ "$GOT" = "$SUID_CASE" ]; then
                pass "set-uid file of $SUID_OWNER restored as expected ($GOT)"
            else
                fail "set-uid file restored as '$GOT', expected '$SUID_CASE'"
            fi
        else
            fail "set-uid file: quarantine or restore failed: $(cat "$AVCTL_LOG" 2>/dev/null) (id=$QID)"
        fi
        rm -f "$SUID_FILE"
    done
    # Delete path for the same file: quarantine again, then delete.
    "$AVCTL" scan "$FOREIGN_FILE" >/dev/null 2>&1
    QID="$("$AVCTL" quarantine list 2>/dev/null | tail -n +2 | \
           awk -v f="$FOREIGN_FILE" '$0 ~ f {print $1}' | head -1)"
    if [ ! -e "$FOREIGN_FILE" ] && [ -n "$QID" ] && \
       "$AVCTL" quarantine delete "$QID" >"$AVCTL_LOG" 2>&1; then
        pass "re-quarantined and deleted"
    else
        fail "re-quarantine or delete failed: $(cat "$AVCTL_LOG" 2>/dev/null) (id=$QID)"
    fi
    rm -f "$FOREIGN_FILE"

    # The owner of the directory a file was quarantined from swaps it for a
    # symlink to a directory only root can write to. The restore must not
    # follow it, and must work once the directory is back.
    AS_USER=(setpriv "--reuid=$FOREIGN_UID" "--regid=$FOREIGN_GID" --clear-groups)
    USER_HOME="$TEST_TMP_DIR/home"
    ROOT_ONLY="$TEST_TMP_DIR/root-only"
    mkdir -m 0755 "$USER_HOME" "$ROOT_ONLY"
    chown "$FOREIGN_UID:$FOREIGN_GID" "$USER_HOME"
    "${AS_USER[@]}" mkdir "$USER_HOME/d"
    # shellcheck disable=SC2016
    printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' | \
        "${AS_USER[@]}" tee "$USER_HOME/d/swapped.bin" >/dev/null
    "$AVCTL" scan "$USER_HOME/d/swapped.bin" >/dev/null 2>&1
    QID="$("$AVCTL" quarantine list 2>/dev/null | tail -n +2 | \
           awk '/swapped[.]bin/ {print $1}' | head -1)"
    if "${AS_USER[@]}" rmdir "$USER_HOME/d" && \
       "${AS_USER[@]}" ln -s "$ROOT_ONLY" "$USER_HOME/d" && [ -n "$QID" ]; then
        if "$AVCTL" quarantine restore "$QID" >"$AVCTL_LOG" 2>&1; then
            fail "restore followed a user's symlink"
        elif grep -q 'symbolic link that is not trusted' "$AVCTL_LOG"; then
            pass "restore through a user's symlink refused"
        else
            fail "restore through a user's symlink failed for another reason: $(cat "$AVCTL_LOG")"
        fi
        if [ -z "$(ls -A "$ROOT_ONLY")" ] && \
           [ "$(stat -c %a "$TEST_QUARANTINE_DIR/$QID.quarantined")" = 0 ]; then
            pass "nothing in the root-only directory, file still locked in quarantine"
        else
            fail "root-only directory holds '$(ls -A "$ROOT_ONLY")', or the entry is not locked"
        fi
        "${AS_USER[@]}" rm "$USER_HOME/d"
        "${AS_USER[@]}" mkdir "$USER_HOME/d"
        if "$AVCTL" quarantine restore "$QID" >"$AVCTL_LOG" 2>&1 && \
           [ "$(stat -c %u "$USER_HOME/d/swapped.bin")" = "$FOREIGN_UID" ]; then
            pass "restored once the directory is back"
        else
            fail "restore into the recreated directory failed: $(cat "$AVCTL_LOG")"
        fi
    else
        fail "could not set up the symlink swap (id=$QID)"
    fi
    rm -rf "$USER_HOME" "$ROOT_ONLY"
else
    fail "\"nobody\" user/group unresolvable - cannot test a foreign-owned file"
fi

section "unload"
if kill "$AVD_PID" 2>/dev/null; then
    wait "$AVD_PID" 2>/dev/null
    AVD_RC=$?
    AVD_PID=""
    # 0 from main(), so the whole shutdown path ran - with privilege
    # separation that includes the wake-up connect() and the spawner kill
    # under the seccomp filter, where a stray syscall would be SIGSYS (159).
    if [ "$AVD_RC" -eq 0 ]; then
        pass "avd stopped (exit status 0)"
    else
        fail "avd stopped with exit status $AVD_RC"
        tail -20 "$AVD_LOG"
    fi
else
    fail "could not stop avd"
fi
if rmmod av 2>"$RMMOD_LOG"; then
    pass "module unloaded cleanly"
else
    fail "rmmod failed: $(cat "$RMMOD_LOG")"
fi

echo
echo "==================================="
echo "avd socket tests: $PASS passed, $FAIL failed"
echo "==================================="
[ "$FAIL" -eq 0 ]
