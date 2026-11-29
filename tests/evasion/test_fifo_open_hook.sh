#!/usr/bin/env bash
#
# test_fifo_open_hook.sh - regression test for the #265 review finding that
# blocked FIFO writers could exhaust the open-probe budget.
#
# An O_WRONLY open of a FIFO with no reader blocks in fifo_open(). With the
# vfs_open kretprobe that wait sits between the entry and return handlers,
# so each blocked writer used to pin a probe instance from the maxactive
# pool and a shared non-exec work slot until a reader appeared. Enough of
# them starved later regular-file opens of instances and made unlink/rename
# work fail admission. entry_file_open() now drops FIFOs before counting,
# admission and allocation.
#
# Signal: write-intent opens of a path containing /.ssh/ are killed in
# kernel (rc 137) by the behavior engine. A FIFO open that is filtered
# queues no event, so the helper survives. That is deterministic, unlike
# reading av_open_hook_hits from a busy host where unrelated opens move
# the counter too.
#
# NEEDS THE LIVE KERNEL MODULE with a write-intent open hook active.
# Usage: sudo tests/evasion/test_fifo_open_hook.sh
# Exit: 0 all checks passed, 1 a check failed, 2 prerequisites/inconclusive.
#
set -u

if ! lsmod 2>/dev/null | grep -q '^av '; then
    echo "The av kernel module is not loaded (lsmod shows no 'av')."
    exit 2
fi
echo "active open hook: $(cat /sys/module/av/parameters/av_active_open_hook 2>/dev/null || echo unknown)"

TESTDIR="$(mktemp -d -- /tmp/fifo_open_hook.XXXXXX)" || exit 2
trap 'rm -rf "$TESTDIR"' EXIT

HELPER="$TESTDIR/openprobe"
cat > "$TESTDIR/openprobe.c" <<'EOF'
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Exit codes: 0 opened and survived, 2 open failed. A kill is 137. */
int main(int argc, char **argv)
{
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

# 1. A FIFO open that does not block (O_RDWR) must be filtered: no event,
#    so the helper survives instead of being killed.
"$HELPER" fifo-rw "$FIFO" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 0 ]; then
    pass "FIFO open excluded from write-intent tracking (helper survived)"
elif [ "$rc" -eq 137 ]; then
    bad "FIFO open was counted and killed the helper (rc=137)"
else
    bad "FIFO open helper failed unexpectedly (rc=$rc)"
fi

# 2. A writer blocked in fifo_open() (no reader) must not be counted or
#    hold a probe instance / work slot while it waits: no event means no
#    kill, so it is still alive after the verdict window.
"$HELPER" fifo-block "$FIFO" 2>/dev/null &
writer=$!
sleep 3
if kill -0 "$writer" 2>/dev/null; then
    pass "writer blocked in fifo_open() was not counted (still alive)"
else
    wait "$writer"
    rc=$?
    bad "blocked FIFO writer was counted and killed (rc=$rc)"
fi
kill "$writer" 2>/dev/null || true
wait "$writer" 2>/dev/null || true

exit "$fail"
