#!/usr/bin/env bash
#
# test_fifo_open_hook.sh - regression test for the #265 review finding that
# blocked FIFO writers could exhaust the open-probe budget.
#
# An O_WRONLY open of a FIFO with no reader blocks in fifo_open(). With the
# vfs_open kretprobe that wait sits between the entry and return handlers.
# The old entry handler admitted work and pinned a path before the wait, so
# enough blocked writers starved regular-file opens and unlink/rename work.
# entry_file_open() now drops FIFOs before counting/admission/allocation,
# and all work admission moved to the return handler.
#
# Signal: write-intent opens of a path containing /.ssh/ are killed in
# kernel (rc 137) by the behavior engine. A filtered FIFO open queues no
# event, so its helper survives. The concurrency section keeps a batch of
# blocked writers alive and requires a fresh regular-file control to still
# be detected, so survival alone cannot hide exhausted tracking resources.
#
# The FIFO filter lives in the kretprobe entry handler, so this test is
# only meaningful when one of the two write-intent kretprobes is active.
#
# NEEDS THE LIVE KERNEL MODULE with security_file_open or vfs_open active.
# Usage: sudo tests/evasion/test_fifo_open_hook.sh
# Exit: 0 all checks passed, 1 a check failed, 2 prerequisites/inconclusive.
#
set -u
# shellcheck disable=SC1091 # sourced at runtime; lint it on its own
. "$(dirname "${BASH_SOURCE[0]}")/../color.sh"

if ! lsmod 2>/dev/null | grep -q '^av '; then
    echo "The av kernel module is not loaded (lsmod shows no 'av')."
    exit 2
fi
HOOK="$(cat /sys/module/av/parameters/av_active_open_hook 2>/dev/null || echo unavailable)"
echo "active open hook: $HOOK"
case "$HOOK" in
    security_file_open|vfs_open|vfs_open_consume) ;;
    *)
        echo "SKIP: the FIFO filter lives in the kretprobes; active hook is '$HOOK'."
        exit 2
        ;;
esac

TESTDIR="$(mktemp -d -- /tmp/fifo_open_hook.XXXXXX)" || exit 2
writers=()
# shellcheck disable=SC2329 # invoked indirectly via the EXIT trap
cleanup() {
    trap - INT TERM EXIT
    if [ "${#writers[@]}" -gt 0 ]; then
        for w in "${writers[@]}"; do kill "$w" 2>/dev/null || true; done
        for w in "${writers[@]}"; do wait "$w" 2>/dev/null || true; done
    fi
    rm -rf "$TESTDIR"
}
# A signal trap does not terminate bash by itself: an INT/TERM handler that
# only cleans up would return and the test would continue against a deleted
# helper directory. Exit with the conventional signal statuses instead; the
# EXIT trap still runs cleanup on either path.
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

HELPER="$TESTDIR/openprobe"
cat > "$TESTDIR/openprobe.c" <<'EOF'
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Exit codes: 0 opened and survived, 2 open failed. A kill is 137. */
int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	int fd;

	if (argc != 3)
		return 2;
	if (!strcmp(argv[1], "regular"))
		fd = open(argv[2], O_WRONLY | O_CREAT, 0600);
	else if (!strcmp(argv[1], "fifo-rw"))
		fd = open(argv[2], O_RDWR | O_NONBLOCK);
	else if (!strcmp(argv[1], "fifo-block"))
		fd = open(argv[2], O_WRONLY); /* no reader: blocks in fifo_open() */
	else
		return 2;
	if (fd < 0)
		return 2;
	/* The verdict is asynchronous (workqueue), so give the kill time. */
	sleep(3);
	puts("SURVIVED");
	return 0;
}
EOF

if ! "${CC:-cc}" -O1 -Wall -o "$HELPER" "$TESTDIR/openprobe.c"; then
    echo "Could not build the helper with ${CC:-cc}."
    exit 2
fi

SENS="$TESTDIR/.ssh"
mkdir -p "$SENS"
CONTROL="$SENS/control"
CONTROL2="$SENS/control_concurrent"
FIFO="$SENS/fifo"
mkfifo "$FIFO" || exit 2

fail=0
pass() { echo "PASS: $*"; }
bad() { echo "FAIL: $*"; fail=1; }

# Never open a sensitive path from this coordinator: the async kill would
# take out the script itself. Each helper opens its own target.
"$HELPER" regular "$CONTROL" >/dev/null 2>&1
rc=$?
if [ "$rc" -ne 137 ]; then
    echo "INCONCLUSIVE: control sensitive-path write was not killed (rc=$rc);"
    echo "check that the module is healthy and the helper is not trusted."
    exit 2
fi
pass "control sensitive-path write was detected (rc=137)"

# 1. A FIFO open that does not block (O_RDWR) must be filtered.
"$HELPER" fifo-rw "$FIFO" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 0 ]; then
    pass "FIFO open excluded from write-intent tracking (helper survived)"
elif [ "$rc" -eq 137 ]; then
    bad "FIFO open was counted and killed the helper (rc=137)"
else
    bad "FIFO open helper failed unexpectedly (rc=$rc)"
fi

# 2. Keep a batch of writers blocked in fifo_open() (no reader). Each must
#    survive, and a fresh regular-file control must still be detected while
#    they are blocked: that is the signal that neither probe instances nor
#    admission slots were consumed by the stalled opens.
N=64
for ((i = 0; i < N; i++)); do
    "$HELPER" fifo-block "$FIFO" 2>/dev/null &
    writers+=("$!")
done
sleep 3
alive=0
for w in "${writers[@]}"; do
    kill -0 "$w" 2>/dev/null && alive=$((alive + 1))
done
if [ "$alive" -eq "$N" ]; then
    pass "$N blocked FIFO writers were not counted (all still alive)"
else
    bad "only $alive/$N blocked FIFO writers still alive"
fi

"$HELPER" regular "$CONTROL2" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 137 ]; then
    pass "regular-file control still detected while $N opens were blocked"
else
    bad "regular-file control not detected while FIFO writers blocked (rc=$rc)"
fi

# Reap normally so the EXIT trap does not act on already-waited pids.
for w in "${writers[@]}"; do
    kill "$w" 2>/dev/null || true
    wait "$w" 2>/dev/null || true
done
writers=()

exit "$fail"
