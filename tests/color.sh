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
# AV_TEST_COLOR marks the rerun, and keeps scripts started by run_all.sh
# from adding a second filter.

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ -z "${AV_TEST_COLOR:-}" ] &&
   [ "${TERM:-dumb}" != dumb ] &&
   env --default-signal=INT true 2>/dev/null; then
    export AV_TEST_COLOR=1
    _g=$'\033[32m' _r=$'\033[31m' _n=$'\033[0m'
    # The caller may or may not have set -e.
    set +e
    # sed ignores ^C so that the script's cleanup can still print. (bash
    # resets a trap '' INT in here before it runs sed.)
    exec 3> >(
        exec env --ignore-signal=INT,QUIT sed -u -E \
            -e "s/^([[:space:]]*)(PASS)\\b/\\1$_g\\2$_n/" \
            -e "s/^([[:space:]]*)(FAIL(ED)?)\\b/\\1$_r\\2$_n/" \
            -e "s/\\b([1-9][0-9]* passed)\\b/$_g\\1$_n/" \
            -e "s/\\b([1-9][0-9]* failed)\\b/$_r\\1$_n/" \
            -e "s/(all test suites passed)\$/$_g\\1$_n/" \
            -e "s/(one or more test suites FAILED)\$/$_r\\1$_n/"
    )
    _sed=$!
    # In the background, because bash runs no trap while it waits for a
    # foreground command. Background commands ignore ^C and read from
    # /dev/null unless told otherwise.
    env --default-signal=INT,QUIT bash "$0" "$@" <&0 >&3 2>&1 3>&- &
    _test=$!
    exec 3>&-
    # kill reaches only this process, so pass the signal on. ^C reaches the
    # script by itself: just keep waiting for its cleanup.
    trap '_sig=1; kill -TERM "$_test" 2>/dev/null' TERM
    trap '_sig=1; kill -HUP "$_test" 2>/dev/null' HUP
    trap '_sig=1' INT QUIT
    _sig=1
    while [ -n "$_sig" ]; do # a trap ends wait early
        _sig=
        wait "$_test" 2>/dev/null # no "Killed" message
        _rc=$?
    done
    # Let sed print the last lines before the prompt returns.
    wait "$_sed"
    exit "$_rc"
fi
