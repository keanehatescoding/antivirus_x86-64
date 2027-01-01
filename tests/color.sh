#!/usr/bin/env bash
#
# tests/color.sh - PASS in green, FAIL in red. Source it near the top of a
# test script, before it does any work.
#
# Results come from shell functions and from many small C harnesses, so
# rather than teach each one about color this reruns the calling script
# with its output going through sed. Only when stdout is a terminal: CI
# logs and redirected output stay plain. NO_COLOR=1 turns it off.
#
# The filter is a pipe, so a C harness has to make stdout line buffered
# (setvbuf) or a crash loses the results it already printed.
#
# AV_TEST_COLOR marks the rerun, and keeps scripts started by run_all.sh
# from adding a second filter. It names the script and its filter: sudo drops
# what the filter prints after the script has ended, so the script waits for
# it. One that sets an EXIT trap of its own (to clean up) does not.

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ -z "${AV_TEST_COLOR:-}" ] &&
   [ "${TERM:-dumb}" != dumb ] &&
   env --ignore-signal=INT true 2>/dev/null; then
    _g=$'\033[32m' _r=$'\033[31m' _n=$'\033[0m'
    # The rerun keeps this process, so kill, ^C and the exit status work as
    # without color. sed ignores the signals that end the script: its
    # cleanup still prints. (A trap '' in here does not last until sed runs.)
    exec > >(
        exec env --ignore-signal=INT,QUIT,TERM,HUP sed -u -E \
            -e "s/^([[:space:]]*)(PASS)\\b/\\1$_g\\2$_n/" \
            -e "s/^([[:space:]]*)(FAIL(ED)?)\\b/\\1$_r\\2$_n/" \
            -e "s/\\b([1-9][0-9]* passed)\\b/$_g\\1$_n/" \
            -e "s/\\b([1-9][0-9]* failed)\\b/$_r\\1$_n/" \
            -e "s/(all test suites passed)\$/$_g\\1$_n/" \
            -e "s/(one or more test suites FAILED)\$/$_r\\1$_n/"
    )
    export AV_TEST_COLOR="$$:$!"
    # Keeps errors in order, but 2>file still gets them.
    if [ -t 2 ]; then exec 2>&1; fi
    exec bash "$0" "$@"
elif [[ ${AV_TEST_COLOR:-} == "$$":* ]]; then
    # Not for long: something left running may still hold the pipe open.
    # shellcheck disable=SC2317,SC2329
    _drain() {
        local i stat
        exec >&- 2>&-
        for ((i = 0; i < 100; i++)); do
            read -r stat < "/proc/${AV_TEST_COLOR#*:}/stat" || break
            case "$stat" in *") Z "*) break ;; esac
            sleep 0.02
        done
    }
    trap _drain EXIT
fi
