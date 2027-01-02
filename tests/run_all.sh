#!/usr/bin/env bash
#
# tests/run_all.sh - builds everything and runs both test scripts.
# Used by .githooks/pre-push, and safe to run manually any time:
#   sudo tests/run_all.sh
#
set -euo pipefail
# shellcheck disable=SC1091 # sourced at runtime; lint it on its own
. "$(dirname "${BASH_SOURCE[0]}")/color.sh"

if [ "$(id -u)" -ne 0 ]; then
    echo "run_all.sh needs root (insmod/rmmod). Re-run with sudo."
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091 # sourced at runtime; lint it on its own
. "$REPO_ROOT/tests/avd_guard.sh"
avd_guard || exit 1
FAIL=0

echo "### building avctl ###"
make -C "$REPO_ROOT/userspace/avctl" || FAIL=1

echo
echo "### test_sha256.sh (known-answer tests for userspace/avd/sha256.c) ###"
# No kernel module/root needed for this one, unlike everything else
# here - it just doesn't hurt to run it under the same sudo invocation.
"$REPO_ROOT/tests/test_sha256.sh" || FAIL=1

echo
echo "### test_tlsh_core.sh (known-answer tests for userspace/avd/tlsh_core.c) ###"
# Same no-root-needed reasoning as test_sha256.sh above.
"$REPO_ROOT/tests/test_tlsh_core.sh" || FAIL=1

echo
echo "### test_quarantine_unlink.sh (quarantine's removal of the original, #231) ###"
# Same no-root-needed reasoning as test_sha256.sh above - builds
# avd's unlink_original_pinned() into a harness, no module, no VM.
"$REPO_ROOT/tests/test_quarantine_unlink.sh" || FAIL=1

echo
echo "### test_dir_trust.sh (avd's per-directory trust gate, group-write on root:root ancestors) ###"
# Builds avd's trust_one_component() into a harness; needs root to chown
# fixtures and skips itself otherwise. No module, no VM.
"$REPO_ROOT/tests/test_dir_trust.sh" || FAIL=1

echo
echo "### test_wire_escape.sh (control-protocol percent-escaping, #59) ###"
# Pure userspace, no root, no module, no VM: builds a small C harness
# around userspace/avd/wire_escape.h and pins the GUI's Python mirror
# decoder (avd_client.unescape_field) against the same vectors, so the
# two implementations cannot drift apart silently.
"$REPO_ROOT/tests/test_wire_escape.sh" || FAIL=1

echo
echo "### test_quarantine_meta_escape.sh (hostile filenames survive the quarantine sidecar, #59) ###"
# Builds avd's read/write_quarantine_meta() into a harness; no root, no
# module, no VM.
"$REPO_ROOT/tests/test_quarantine_meta_escape.sh" || FAIL=1

echo
echo "### test_quarantine_restore_mode.sh (restore keeps set-uid, never on a file it could not chown) ###"
# Builds avd's restore functions into a harness; no root, no module, no VM.
"$REPO_ROOT/tests/test_quarantine_restore_mode.sh" || FAIL=1

echo
echo "### test_quarantine_restore_dest.sh (restore is not redirected by a user's symlink) ###"
# Builds avd's open_restore_dir() into a harness; no root, no module, no VM.
"$REPO_ROOT/tests/test_quarantine_restore_dest.sh" || FAIL=1

echo
echo "### test_sliding_window.sh (recreate window is arrival-order independent, #286) ###"
# Extracts sliding_window_note() from av/behavior.c into a userspace
# harness; no module, no VM, no root.
"$REPO_ROOT/tests/test_sliding_window.sh" || FAIL=1

echo ""
echo "### test_path_class.sh (which paths are killed for, logged or ignored, #334) ###"
# Extracts av_behavior_classify_path() and its lists from av/behavior.c into
# a userspace harness, same as test_sliding_window.sh. No root needed.
"$REPO_ROOT/tests/test_path_class.sh" || FAIL=1

echo
echo "### test_quarantine_dirfd.sh (quarantine created through the pinned dirfd, #231) ###"
# Same no-root-needed reasoning as test_sha256.sh above - pure
# source-level greps, no module, no VM.
"$REPO_ROOT/tests/test_quarantine_dirfd.sh" || FAIL=1

echo
echo "### test_corpus_format.sh (load-time corpus validation in userspace/avd/avd.c) ###"
# Same no-root-needed reasoning as test_sha256.sh above - avd loads
# both corpora before resolving the netlink family, so the expected
# genl fail-fast proves the run reached past the loaders.
"$REPO_ROOT/tests/test_corpus_format.sh" || FAIL=1

echo
echo "### test_rule_errors.sh (a broken rule file costs avd only that file) ###"
# Same no-root-needed reasoning as test_corpus_format.sh above.
"$REPO_ROOT/tests/test_rule_errors.sh" || FAIL=1

echo
echo "### test_perform_scan.sh (scan pipeline outcomes in userspace/avd/avd.c) ###"
# Same no-root-needed reasoning as test_sha256.sh above - drives
# perform_scan() directly against generated fixtures, no netlink involved.
"$REPO_ROOT/tests/test_perform_scan.sh" || FAIL=1

echo
echo "### test_privsep_fuse.sh (a file the worker may not stat is scanned from a copy) ###"
# Builds avd's worker hand-off into a harness; no root, no FUSE, no VM.
"$REPO_ROOT/tests/test_privsep_fuse.sh" || FAIL=1

echo
echo "### test_avd_sigroute.sh (SIGINT/SIGTERM routing to avd main thread) ###"
# Same no-root-needed reasoning as test_sha256.sh above.
"$REPO_ROOT/tests/test_avd_sigroute.sh" || FAIL=1

echo
echo "### test_parser_robustness.sh (adversarial parser coverage for #105) ###"
# Same no-root-needed reasoning as test_sha256.sh above - pure
# userspace harness, no daemon or kernel module involved.
"$REPO_ROOT/tests/test_parser_robustness.sh" || FAIL=1

echo
echo "### test_fan_parse.sh (fanotify mountinfo/signature parsers, #176) ###"
# Same no-root-needed reasoning as test_parser_robustness.sh above.
"$REPO_ROOT/tests/test_fan_parse.sh" || FAIL=1

echo
echo "### test_privsep_proto.sh (worker IPC reply validation, #103) ###"
# Same no-root-needed reasoning as test_fan_parse.sh above.
"$REPO_ROOT/tests/test_privsep_proto.sh" || FAIL=1

echo
echo "### test_privsep_worker.sh (worker hardening, seccomp and IPC loop, #103) ###"
# Runs unprivileged too: the steps that need root (credentials, capabilities)
# print SKIP, never PASS, when it is not available.
"$REPO_ROOT/tests/test_privsep_worker.sh" || FAIL=1

echo
echo "### test_privsep_worker_inherit.sh (creds_inherited hardening mode, #103 q7) ###"
"$REPO_ROOT/tests/test_privsep_worker_inherit.sh" || FAIL=1

echo
echo "### test_privsep_spawner.sh (spawner, control channel and reaping, #103) ###"
# Same root handling as test_privsep_worker.sh: the real-kernel tests print
# SKIP, never PASS, without root.
"$REPO_ROOT/tests/test_privsep_spawner.sh" || FAIL=1

echo
echo "### test_privsep_lockdown.sh (the spawner's own lockdown and seccomp filter, #103) ###"
# Same root handling again: the filter itself is tested unprivileged, the
# capability drop and the real spawner's /proc state need root and print SKIP.
"$REPO_ROOT/tests/test_privsep_lockdown.sh" || FAIL=1

echo
echo "### test_privsep_parent.sh (the main process dropping capabilities after the spawner, #103) ###"
# Needs root for the capability drop; prints SKIP, never PASS, without it.
"$REPO_ROOT/tests/test_privsep_parent.sh" || FAIL=1

echo
echo "### test_privsep_parent_seccomp.sh (the main process's own seccomp filter, #103) ###"
# Unprivileged: the program in a BPF interpreter, then installed for real in
# forked children (a filter needs only NO_NEW_PRIVS).
"$REPO_ROOT/tests/test_privsep_parent_seccomp.sh" || FAIL=1

echo
echo "### test_privsep_client.sh (main-process dispatch client, #103) ###"
"$REPO_ROOT/tests/test_privsep_client.sh" || FAIL=1

echo
echo "### test_avd_no_exec.sh (avd never execs - fanotify re-entrancy guard) ###"
# No root needed: inspects the built binary's dynamic imports.
"$REPO_ROOT/tests/test_avd_no_exec.sh" || FAIL=1

echo
echo "### test_fuzz_replay.sh (libFuzzer corpus replay for the avd parsers, #105) ###"
# No root needed. Skips (exit 0) when clang's libFuzzer runtime is not
# installed; CI sets AV_FUZZ_REQUIRED=1 so it cannot skip there.
"$REPO_ROOT/tests/test_fuzz_replay.sh" || FAIL=1

echo
echo "### test_detection.sh (build av/, load, exercise clean+EICAR, unload) ###"
"$REPO_ROOT/tests/test_detection.sh" || FAIL=1

echo
echo "### test_bulk_write.sh (creation vs in-place write, #256) ###"
"$REPO_ROOT/tests/test_bulk_write.sh" || FAIL=1

echo
echo "### test_atomic_open_create.sh (atomic-open creation classification, #270/#275) ###"
# SKIPs unless AV_9P_DIR / AV_NFS_DIR point at a writable dir on a real
# 9p/NFS mount; verifies FMODE_CREATED-set-late atomic creations are not
# counted as in-place (no kill) while O_CREAT/O_TRUNC overwrites still are.
"$REPO_ROOT/tests/test_atomic_open_create.sh" || FAIL=1

echo
echo "### test_sigtable.sh (avctl/proc protocol) ###"
# test_detection.sh unloads the module as part of its own cleanup, so
# reload it here for the sigtable protocol tests.
insmod "$REPO_ROOT/av/av.ko" 2>/dev/null || true
# Apply the hyprav trusted-reader group to the fresh IOC entries
# (#143): a bare insmod bypasses the packaged modprobe.d hook, which
# would leave the group assertions in the protocol tests below with
# nothing to assert. Best-effort - no hyprav group on this machine
# just means those assertions skip (the mode checks still run).
"$REPO_ROOT/packaging/apply-ioc-group.sh" || true
"$REPO_ROOT/tests/test_sigtable.sh" || FAIL=1
echo
echo "### test_trust_protect.sh (avctl trust/protect protocol) ###"
# Same reasoning as test_sigtable.sh above - the module is still loaded
# here for the sigtable protocol tests.
"$REPO_ROOT/tests/test_trust_protect.sh" || FAIL=1
rmmod av 2>/dev/null || true

echo
echo "### test_avd_socket.sh (avd control socket / avctl scan+quarantine) ###"
# Builds+loads/unloads the module and starts/stops avd itself - no
# reload dance needed here, unlike test_sigtable.sh above.
"$REPO_ROOT/tests/test_avd_socket.sh" || FAIL=1

echo
echo "### test_netlink.sh (kernel<->avd Generic Netlink channel) ###"
# Builds+loads/unloads the module and starts/stops avd itself, same
# shape as test_avd_socket.sh above.
"$REPO_ROOT/tests/test_netlink.sh" || FAIL=1

echo
if [ "$FAIL" -ne 0 ]; then
    echo "run_all.sh: one or more test suites FAILED"
    exit 1
fi

echo "run_all.sh: all test suites passed"
exit 0
