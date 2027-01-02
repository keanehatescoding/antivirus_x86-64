#!/usr/bin/env bash
#
# tests/test_avctl_scan.sh - how "avctl scan" reads the reply of avd.
#
# avd sends no SHA-256 for a file it did not hash, such as any file over
# 256 MiB. avctl used to call that reply malformed, so the verdict was lost,
# even MALICIOUS. A reply that really is malformed must still be an error.
#
# Runs the real avctl against a stand-in control socket. No root, no module.
#
set -u
# shellcheck disable=SC1091 # sourced at runtime; lint it on its own
. "$(dirname "${BASH_SOURCE[0]}")/color.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/av_avctl_scan.XXXXXX")" || exit 1
trap 'rm -rf "$TMP"' EXIT

make -C "$REPO_ROOT/userspace/avctl" > "$TMP/make.log" 2>&1 || {
    echo "FAIL: avctl did not build"
    cat "$TMP/make.log"
    exit 1
}

python3 -I - "$REPO_ROOT/userspace/avctl/avctl" "$TMP/sock" <<'PY'
import os
import socket
import subprocess
import sys

avctl, path = sys.argv[1:]
SHA = "ab" * 32
NONE = "sha256: none (avd could not hash the file; files over 256 MiB are " \
       "checked with the YARA rules only)\n"
BAD = "avctl: malformed scan response from avd\n"
# what, row sent, exit status, stdout, stderr
CASES = [
    ("clean", f"CLEAN\t\t0\t{SHA}", 0, f"CLEAN: /f\nsha256: {SHA}\n", ""),
    ("malicious", f"MALICIOUS\tr\t90\t{SHA}", 0,
     f"MALICIOUS: /f - r (score=90)\nsha256: {SHA}\n", ""),
    ("clean, not hashed", "CLEAN\t\t0\t", 0, "CLEAN: /f\n" + NONE, ""),
    ("malicious, not hashed", "MALICIOUS\tr\t90\t", 0,
     "MALICIOUS: /f - r (score=90)\n" + NONE, ""),
    ("no hash field: refused", "CLEAN\t\t0", 1, "", BAD),
    ("extra field: refused", "CLEAN\t\t0\t\t", 1, "", BAD),
    ("no verdict: refused", f"\t\t0\t{SHA}", 1, "", BAD),
    ("unknown verdict: refused", "MAYBE\t\t0\t", 1, "", BAD),
    ("no score: refused", "CLEAN\t\t\t", 1, "", BAD),
    ("overlong hash: refused", "CLEAN\t\t0\t" + "a" * 200, 1, "", BAD),
]
srv = socket.socket(socket.AF_UNIX)
srv.bind(path)
srv.listen()
srv.settimeout(20)
fails = 0
for what, row, status, out, err in CASES:
    p = subprocess.Popen([avctl, "scan", "/f"], text=True,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         env={**os.environ, "AVD_SOCK_PATH": path})
    conn, _ = srv.accept()
    with conn, conn.makefile("rb") as f:
        request = f.readline()
        conn.sendall(f"OK\nCOUNT 1\n{row}\nEND\n".encode())
    got = (*p.communicate(timeout=20), p.returncode)
    ok = request == b"SCAN /f\n" and got == (out, err, status)
    print(f"  {'PASS' if ok else 'FAIL'}: {what}" + ("" if ok else f": {got}"))
    fails += not ok
print("avctl scan:", "FAILED" if fails else "all passed")
sys.exit(1 if fails else 0)
PY
