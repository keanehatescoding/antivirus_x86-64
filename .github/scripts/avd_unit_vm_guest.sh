#!/usr/bin/env bash
# shellcheck disable=SC1091 # /etc/os-release is a guest file, not in this checkout
# avd_unit_vm_guest.sh - runs inside a throwaway Ubuntu or Fedora cloud VM
# booted by .github/workflows/avd-unit-systemd.yml.
#
# Builds avd from this checkout, installs it through the real `make install`
# (which renders packaging/avd.service), loads av.ko, starts avd.service and
# checks that it really scans under the shipped unit. This is the check the
# privilege-separation default needed before #252: the end-to-end tests run
# avd outside systemd under setpriv, which cannot reproduce what systemd
# 258/259/262 do to a root service's capability sets (see #254).
#
# Usage: sudo bash avd_unit_vm_guest.sh ubuntu|fedora [checkout-dir]
set -euo pipefail

DISTRO=${1:?ubuntu|fedora}
REPO=${2:-/tmp/avtest}
SINCE=$(date +%s)

log() { printf '\n=== %s ===\n' "$*"; }
fail() {
    echo "FAIL: $*" >&2
    journalctl -u avd.service --no-pager -n 80 2>/dev/null || true
    exit 1
}

log "environment"
. /etc/os-release
echo "distro=$PRETTY_NAME kernel=$(uname -r) systemd=$(systemctl --version | head -1)"
[ "$(id -u)" -eq 0 ] || fail "must run as root"

log "build dependencies"
case "$DISTRO" in
    ubuntu)
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq build-essential "linux-headers-$(uname -r)" \
            git pkg-config libseccomp-dev libnl-genl-3-dev libyara-dev \
            libfuzzy-dev auditd >/dev/null
        ;;
    fedora)
        dnf install -y -q --skip-unavailable gcc make \
            "kernel-devel-$(uname -r)" git pkgconf-pkg-config \
            libseccomp-devel libnl3-devel yara-devel ssdeep-devel audit >/dev/null
        ;;
    *) fail "unknown distro: $DISTRO" ;;
esac

log "build from the checkout"
cd "$REPO"
make -C av >/dev/null
make -C userspace/avctl >/dev/null
make -C userspace/avd >/dev/null

log "install avd and its unit, then check what was installed"
make -C userspace/avd install PREFIX=/usr >/dev/null
UNIT=/usr/lib/systemd/system/avd.service
grep -q '^Environment=AVD_PRIVSEP=1' "$UNIT" || fail "unit does not enable AVD_PRIVSEP=1"
grep -q '^NoNewPrivileges=yes' "$UNIT" || fail "unit lost NoNewPrivileges=yes"
if grep -q '^AmbientCapabilities=' "$UNIT"; then
    echo "unit: $(grep -E '^(Environment=AVD_PRIVSEP|AmbientCapabilities|NoNewPrivileges)' "$UNIT" | tr '\n' ' ')"
fi

log "add a CI-only YARA rule so a detection has to come out of a worker"
# Nothing else in this job proves the worker can still convict. The kernel
# module seeds an EICAR SHA-256 signature that the parent matches before any
# worker runs, and the shipped rules need a real ELF to reach a verdict. A
# worker that returned CLEAN for everything would pass every other check here.
# Rules load once at startup, so this has to be in place before avd starts.
# The marker is a hex string, and the test file below is built with printf
# escapes, so neither this script nor the rule file contains it literally
# and nothing that scans them can trip on it.
RULES_DIR=$(awk '/^ExecStart=/{print $2; exit}' "$UNIT")
[ -d "$RULES_DIR" ] || fail "cannot find the rules directory from ExecStart= in $UNIT (got '$RULES_DIR')"
cat > "$RULES_DIR/ci_privsep_worker.yar" <<'EOF'
rule Ci_Privsep_Worker_Marker
{
    meta:
        description = "CI only: proves an unprivileged worker can still convict"
        weight = 100
        override = true

    strings:
        $m = { 41 56 44 2d 43 49 2d 57 4f 52 4b 45 52 2d 4d 41 52 4b 45 52 }

    condition:
        $m
}
EOF
chmod 0644 "$RULES_DIR/ci_privsep_worker.yar"

log "create the unprivileged worker user before loading the module"
getent passwd hyprav-scan >/dev/null || useradd -r -s /usr/sbin/nologin -d / hyprav-scan
getent group hyprav >/dev/null || groupadd -r hyprav
id hyprav-scan

log "require an active audit collector for the SECCOMP assertion"
# The check below treats "no type=SECCOMP records" as success. That is only
# meaningful if an audit collector was actually running for the whole test;
# a missing/unreadable log must not be read as zero violations.
(systemctl enable --now auditd || service auditd start) >/dev/null 2>&1 || true
for _ in $(seq 1 10); do
    systemctl is-active --quiet auditd && break
    pgrep -x auditd >/dev/null && break
    sleep 1
done
systemctl is-active --quiet auditd || pgrep -x auditd >/dev/null || \
    fail "auditd is not active; cannot assert SECCOMP audit records"
[ -r /var/log/audit/audit.log ] || \
    fail "/var/log/audit/audit.log is not readable; cannot assert SECCOMP audit records"

log "prepare a bulk-extraction archive (before the module is loaded)"
# #256: with av.ko loaded and avd registered, `tar xzf` of a source tree was
# SIGKILLed by the "rapid file modification" heuristic. The archive is built
# now because generating hundreds of files with the module loaded would trip
# the same heuristic on the setup itself; it is extracted after the daemon is
# up, further down.
BULK_TGZ=$(mktemp /var/tmp/avd-ci-bulk.XXXXXX.tgz)
tar -C "$REPO" --exclude=./.git -czf "$BULK_TGZ" .
BULK_ENTRIES=$(tar -tzf "$BULK_TGZ" | wc -l)
echo "bulk archive: $BULK_ENTRIES entries"
[ "$BULK_ENTRIES" -ge 200 ] || fail "bulk archive has only $BULK_ENTRIES entries; too few to exercise the heuristic"

log "load module, start the shipped unit"
cd "$REPO/av"
rmmod av 2>/dev/null || true
insmod av.ko
lsmod | grep -E '^av[[:space:]]' || fail "av.ko is not loaded"
systemctl daemon-reload
systemctl enable avd.service >/dev/null 2>&1 || true
systemctl restart avd.service
for _ in $(seq 1 30); do
    systemctl is-active --quiet avd.service && break
    sleep 1
done
state=$(systemctl is-active avd.service)
[ "$state" = active ] || fail "avd.service is $state, not active"
pid=$(systemctl show -p MainPID --value avd.service)
[ -n "$pid" ] && [ "$pid" != 0 ] || fail "no avd MainPID"
# The unit is Type=simple, so systemd calls it active as soon as it has forked,
# before the child has exec'd avd. Until then /proc/$pid describes systemd's
# own executor, without the unit's Environment= (#321).
exe=""
for _ in $(seq 1 100); do
    exe=$(readlink "/proc/$pid/exe" || true)
    [ "${exe##*/}" = avd ] && break
    sleep 0.1
done
[ "${exe##*/}" = avd ] || fail "MainPID $pid is '$exe', not avd, after 10s"

JOURNAL="journalctl -u avd.service --since @$SINCE --no-pager"
log "assert the daemon is under the unit"
# Do not assert on journal startup lines: with av.ko loaded, the scan flood
# can make journald rate-limit them away. The live process state below is
# the evidence that privsep actually came up.
# grep -q reads from < <(...), not a pipe: it exits at the first match, and under
# pipefail the writer's SIGPIPE would then turn that match into a failure.
if grep -q 'lockdown step [0-9]* failed' < <(journalctl -u avd.service --no-pager); then
    fail "spawner lockdown failed (see the journal)"
fi
grep -qx 'AVD_PRIVSEP=1' < <(tr '\0' '\n' <"/proc/$pid/environ") || fail "AVD_PRIVSEP=1 not in avd's environment"
nnp=$(awk '/^NoNewPrivs/{print $2}' "/proc/$pid/status")
[ "$nnp" = 1 ] || fail "NoNewPrivs=$nnp, expected 1"
# The spawner is a child of avd that dropped to the scan user with no
# capabilities (#103 q7), so its /proc state is what proves the drop worked.
spawner=""
for _ in $(seq 1 10); do
    spawner=$(pgrep -P "$pid" -x avd | head -1 || true)
    [ -n "$spawner" ] && break
    sleep 1
done
[ -n "$spawner" ] || fail "no spawner child of avd pid $pid"
scan_uid=$(id -u hyprav-scan)
suid=$(awk '/^Uid:/{print $2 " " $3 " " $4 " " $5}' "/proc/$spawner/status")
[ "$suid" = "$scan_uid $scan_uid $scan_uid $scan_uid" ] || fail "spawner Uid='$suid', expected hyprav-scan ($scan_uid)"
for f in CapPrm CapEff CapBnd CapInh CapAmb; do
    v=$(awk -v k="$f:" '$1==k{print $2}' "/proc/$spawner/status")
    [ "$v" = 0000000000000000 ] || fail "spawner $f=$v, expected empty"
done
sprm=$(awk '/^CapPrm/{print $2}' "/proc/$spawner/status")
snnp=$(awk '/^NoNewPrivs/{print $2}' "/proc/$spawner/status")
[ "$snnp" = 1 ] || fail "spawner NoNewPrivs=$snnp, expected 1"
echo "pid=$pid NNP=$nnp CapPrm=$(awk '/^CapPrm/{print $2}' "/proc/$pid/status")"
echo "spawner=$spawner NNP=$snnp CapPrm=$sprm"

log "real scan workload (module loaded, worker user present)"
# Paced on purpose. The module reports every exec without waiting for the
# verdict, so a tight loop of 180 execs puts 180 scan requests in front of the
# worker pool at once. On the software-emulated (TCG) two-vCPU runners one scan
# of Ubuntu's Rust coreutils multicall binaries (/usr/lib/cargo/bin/coreutils/*)
# can take over ten seconds of CPU time, so the backlog would take very long to
# clear. About one scan per second keeps it bounded. The pause uses a shell
# builtin (read -t) because a `sleep` would be one more exec to scan.
exec 9<> <(:)
for _ in $(seq 1 30); do
    /usr/bin/ls /usr/bin >/dev/null 2>&1
    read -r -t 1 -u 9 _ || true
    /usr/bin/cat /etc/os-release >/dev/null
    read -r -t 1 -u 9 _ || true
    /usr/bin/id >/dev/null
    read -r -t 1 -u 9 _ || true
done

log "wait for avd's control socket"
# avd treats a control socket it cannot create as non-fatal ("control socket
# unavailable", scanning carries on), and it binds the socket after it has
# registered with the module and started its workers, so avctl can reach
# neither an avd that is only just up nor one that quietly went without. The
# first run of the detection check below failed on Fedora with "No such file
# or directory" for /run/avd/control.sock while scans were working. Poll for
# the socket so a slow start is not a failure, and if it never appears say why:
# that is then a real finding (avctl and the GUI do not work under the shipped
# unit on this distribution), not a flake.
CTL_SOCK=/run/avd/control.sock

# Everything worth knowing when avd's control path misbehaves. The journal tail
# that the workflow prints after a failure is the last 200 lines, which the
# per-scan flood fills, so the startup lines (where "control socket
# unavailable" is explained) are gone by then; ask for them here, minus the
# per-scan lines.
avd_diag() {
    echo "--- avd diagnostics ($1)"
    echo "--- every avd message except per-scan lines:"
    journalctl -u avd.service --no-pager -b -o cat 2>&1 | \
        grep -E '^avd: ' | grep -v -E '^avd: (scan request|scan ")' | head -80 || true
    echo "--- path trust chain (avd refuses a parent others can write):"
    stat -c '%A %U:%G %n' / /run /run/avd 2>&1 || true
    namei -l "$CTL_SOCK" 2>&1 || true
    ls -laZ /run/avd 2>&1 || ls -la /run/avd 2>&1 || true
    echo "--- load and avd processes (a worker that is spinning, not just"
    echo "--- starved, shows CPU time growing between two diagnostics):"
    cat /proc/loadavg 2>&1 || true
    ps -eo pid,ppid,stat,user:14,pcpu,time,comm 2>&1 | \
        awk 'NR == 1 || $7 ~ /avd|avctl/' | head -40 || true
    echo "--- avd and avctl threads (state, wait channel):"
    ps -eLo pid,tid,stat,wchan:32,comm 2>&1 | \
        awk 'NR == 1 || $5 ~ /avd|avctl|scan/' | head -40 || true
    echo "--- selinux: $(getenforce 2>&1 || true); recent AVC denials:"
    ausearch -m avc,user_avc -ts recent 2>&1 | tail -20 || true
}

for _ in $(seq 1 60); do
    [ -S "$CTL_SOCK" ] && break
    sleep 1
done
if [ ! -S "$CTL_SOCK" ]; then
    avd_diag "control socket $CTL_SOCK never appeared"
    fail "avd's control socket was never created under the shipped unit"
fi
echo "control socket present: $(ls -l "$CTL_SOCK")"

log "let the scan workload drain before the detection check"
# The VM is software-emulated (TCG, two vCPUs) on the hosted runners, and avd
# rescans every exec the module reports (its verdict cache only serves the
# fanotify path), so the scan workload above leaves a backlog in the worker
# pool. An avctl scan issued behind that backlog has been seen to hit avctl's
# fixed 30 second reply timeout with avd having logged nothing (the
# intermittent "timed out waiting for avd response" failures, worst on
# Ubuntu). Wait until no worker is runnable for three samples in a row.
#
# This loop must not exec anything: every exec is itself a scan request, so a
# `ps | awk | sleep` probe keeps the pool busy and never sees it drain. It
# uses shell builtins and /proc reads only. It is not a retry: workers that
# never go idle fail the step with their CPU time in the diagnostics.
#
# The limit is generous because a slow runner can be busy without being stuck:
# about 75 scans left at 12 s of CPU time each, on two CPUs, is 7 to 8 minutes
# of useful work (#327).
DRAIN_LIMIT_S=900
count_runnable_workers() {
    local d line comm state n=0 p
    for d in /proc/[0-9]*; do
        p=${d#/proc/}
        [ "$p" = "$pid" ] && continue
        [ "$p" = "$spawner" ] && continue
        read -r line < "$d/stat" 2>/dev/null || continue
        comm=${line#*(}
        comm=${comm%%)*}
        [ "$comm" = avd ] || continue
        state=${line##*) }
        state=${state%% *}
        [ "$state" = R ] && n=$((n + 1))
    done
    echo "$n"
}
quiet=0
drain_s=0
drain_start=$SECONDS
busy=0
while [ "$drain_s" -lt "$DRAIN_LIMIT_S" ]; do
    busy=$(count_runnable_workers)
    if [ "$busy" -eq 0 ]; then
        quiet=$((quiet + 1))
        [ "$quiet" -ge 3 ] && break
    else
        quiet=0
    fi
    read -r -t 1 -u 9 _ || true
    drain_s=$((SECONDS - drain_start))
done
read -r l1 l2 l3 _ < /proc/loadavg
echo "drain wait: ${drain_s}s, runnable workers=$busy, loadavg=$l1 $l2 $l3"
if [ "$quiet" -lt 3 ]; then
    avd_diag "avd workers still runnable after ${drain_s}s"
    sleep 5
    avd_diag "same, five seconds later"
    fail "avd workers never went idle after the scan workload (spinning, not draining)"
fi
exec 9<&-

log "detection through the worker: a marker file must convict, a benign file must not"
# Placed before the counters below so the inconclusive, SECCOMP and SIGSYS
# assertions also cover these two scans. The random nonce keeps the SHA-256
# unique, so a hit cannot come from the parent's exact-signature lookup, and
# the verdict has to name the CI rule, which only a worker's YARA scan can
# produce. The CLEAN control catches a worker that convicts everything.
AVCTL="$REPO/userspace/avctl/avctl"
[ -x "$AVCTL" ] || fail "avctl was not built at $AVCTL"
DETDIR=$(mktemp -d /var/tmp/avd-ci-det.XXXXXX)
chmod 0755 "$DETDIR"
nonce=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
printf '\x41\x56\x44\x2d\x43\x49\x2d\x57\x4f\x52\x4b\x45\x52\x2d\x4d\x41\x52\x4b\x45\x52 %s\n' \
    "$nonce" > "$DETDIR/marker.bin"
printf 'benign file %s\n' "$nonce" > "$DETDIR/benign.txt"

out=$("$AVCTL" scan "$DETDIR/marker.bin" 2>&1) || {
    avd_diag "marker scan failed"
    fail "avctl scan of the marker file failed: $out"
}
echo "$out"
grep -q '^MALICIOUS: .* - .*Ci_Privsep_Worker_Marker' <<<"$out" || \
    fail "marker file was not convicted by the CI rule through the worker: $out"
[ ! -e "$DETDIR/marker.bin" ] || fail "marker file was convicted but not quarantined"

out=$("$AVCTL" scan "$DETDIR/benign.txt" 2>&1) || {
    avd_diag "benign scan failed"
    fail "avctl scan of the benign file failed: $out"
}
echo "$out"
grep -q '^CLEAN: ' <<<"$out" || fail "benign file was not reported CLEAN: $out"
[ -e "$DETDIR/benign.txt" ] || fail "benign file disappeared after a CLEAN scan"
rm -rf "$DETDIR"

log "bulk extraction with the module loaded and avd registered (#256)"
# The exact shape of #256: one tar process creating hundreds of files while
# the module's behavioral engine and the daemon are both live. It must finish,
# extract everything, and leave no "rapid file modification" kill in the log.
rapid_before=$(dmesg | grep -c 'reason="rapid file modification' || true)
BULK_DST=$(mktemp -d /tmp/avd-ci-bulk.XXXXXX)
bulk_rc=0
tar -xzf "$BULK_TGZ" -C "$BULK_DST" || bulk_rc=$?
rapid_after=$(dmesg | grep -c 'reason="rapid file modification' || true)
bulk_files=$(find "$BULK_DST" -mindepth 1 | wc -l)
echo "tar rc=$bulk_rc extracted=$bulk_files of $BULK_ENTRIES entries rapid_kills=$((rapid_after - rapid_before))"
if [ "$bulk_rc" -ne 0 ] || [ "$rapid_after" -ne "$rapid_before" ]; then
    dmesg | grep -E 'kernel-av: event=(detected|bulk-create)' | tail -10 || true
    fail "tar extraction was killed or failed with the module loaded (rc=$bulk_rc, rapid kills $((rapid_after - rapid_before)))"
fi
# tar -t counts the "." root entry, which find -mindepth 1 does not.
[ "$bulk_files" -ge $((BULK_ENTRIES - 1)) ] || \
    fail "extraction incomplete: $bulk_files files for $BULK_ENTRIES archive entries"
rm -rf "$BULK_DST" "$BULK_TGZ"

sleep 3
scans=$($JOURNAL | grep -c 'scan request' || true)
# analyze_in_worker() logs "inconclusive in the worker" when the worker
# itself returns an inconclusive verdict, and "result inconclusive" when no
# worker can be spawned or its socket drops. Match both, or a worker-side
# inconclusive is silently counted as zero and the scan flood passes.
inconclusive=$($JOURNAL | grep -Eci 'result inconclusive|inconclusive in the worker' || true)
workers=$(ps -eo user:20,comm | awk '$1 == "hyprav-scan" && $2 == "avd" {n++} END {print n+0}')
sigsys=$(dmesg | grep -ic SIGSYS || true)
# The audit collector and a readable log were verified above; zero records
# here is a real assertion, not an artefact of a missing log file.
seccomp=0
if [ -r /var/log/audit/audit.log ]; then
    seccomp=$(grep -c type=SECCOMP /var/log/audit/audit.log || true)
fi
echo "scans=$scans inconclusive=$inconclusive workers=$workers audit_seccomp=$seccomp sigsys=$sigsys"
[ "$scans" -gt 0 ] || fail "no scan requests reached avd"
[ "$inconclusive" -eq 0 ] || fail "scans were inconclusive"
[ "$workers" -gt 0 ] || fail "no hyprav-scan workers"
[ "$seccomp" -eq 0 ] || fail "SECCOMP audit records appeared"
[ "$sigsys" -eq 0 ] || fail "SIGSYS appeared in dmesg"

log "PASS: avd ran real scans under the shipped unit on $(. /etc/os-release; echo "$PRETTY_NAME")"
systemctl stop avd.service
rmmod av 2>/dev/null || true
