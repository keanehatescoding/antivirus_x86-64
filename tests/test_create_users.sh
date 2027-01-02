#!/usr/bin/env bash
#
# tests/test_create_users.sh - packaging/create-users.sh, the helper the
# packages run to create the hyprav accounts although an older av.ko would
# kill systemd-sysusers (#359).
#
# Runs a copy of the script with its /proc and /run paths moved into a
# temporary directory and every system command replaced by a stub that writes
# down its call. No root, nothing on the host is touched.
set -uo pipefail
# shellcheck disable=SC1091 # sourced at runtime; lint it on its own
. "$(dirname "${BASH_SOURCE[0]}")/color.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="${CU_SRC:-$ROOT/packaging/create-users.sh}"
WORK="$(mktemp -d -- /tmp/av_create_users.XXXXXX)" || exit 1
trap 'rm -rf "$WORK"' EXIT

sed -e "s,/run/hyprav-upgrade,$WORK/pending," \
  -e "s,/proc/kernel_av_signatures,$WORK/loaded," \
  -e "s,/run/systemd/system,$WORK/systemd," \
  -e "s,/proc/1/root/\\.,$WORK/root1," "$SRC" >"$WORK/create-users"
if grep -nE '/(proc|run)/' "$WORK/create-users" | grep -v '^[0-9]*:#'; then
  echo "FAIL: the script uses a path this test does not redirect"
  exit 1
fi

# One stub for everything, run under different names.
mkdir "$WORK/bin"
cat >"$WORK/bin/stub" <<'S'
#!/bin/sh
W=$(dirname "$(dirname "$0")")
n=$(basename "$0")
case "$n" in
getent) [ -e "$W/accounts" ] ; exit ;;
systemctl)
  if [ "$1" = is-active ]; then [ -e "$W/active" ]; exit; fi
  [ "$1" = stop ] && rm -f "$W/active"
  [ "$1" = start ] && : >"$W/active" ;;
systemd-sysusers) # killed by an old module
  if [ -e "$W/loaded" ] && [ ! -e "$W/new" ]; then
    echo "$n killed" >>"$W/calls"; exit 137
  fi
  : >"$W/accounts" ;;
rmmod) [ -e "$W/busy" ] && { echo "$n failed" >>"$W/calls"; exit 1; }
  rm "$W/loaded" ;;
modinfo) [ ! -e "$W/nomodule" ] ; exit ;;
modprobe) [ -e "$W/broken" ] && { echo "$n failed" >>"$W/calls"; exit 1; }
  : >"$W/loaded"; : >"$W/new" ;;
avctl)
  [ "$1" = save ] && { [ -e "$W/nosave" ] && { echo "$n save failed" >>"$W/calls"; exit 1; }; echo s >"$2"; }
  echo "$n $1" >>"$W/calls"; exit 0 ;;
esac
echo "$n${1:+ $1}" >>"$W/calls"
S
chmod +x "$WORK/bin/stub"
for c in getent systemctl systemd-sysusers rmmod modinfo modprobe avctl; do
  ln -s stub "$WORK/bin/$c"
done

PASS=0
FAIL=0
# expect <what> <calls, comma-separated> <files that must exist> -- <files that
# must not>; run after the script.
check() {
  local what="$1" want="$2" got f bad=""

  shift 2
  got="$(paste -sd, "$WORK/calls")"
  [ "$got" = "$want" ] || bad=" calls were: $got;"
  while [ "$1" != -- ]; do
    [ -e "$WORK/$1" ] || bad="$bad $1 is missing;"
    shift
  done
  shift
  for f in "$@"; do
    [ ! -e "$WORK/$f" ] || bad="$bad $f is there;"
  done
  [ "$RC" -eq 0 ] || bad="$bad exit status $RC;"
  if [ -z "$bad" ]; then
    echo "  PASS: $what"
    PASS=$((PASS + 1))
  else
    echo "  FAIL: $what:$bad"
    FAIL=$((FAIL + 1))
  fi
}
# setup <state files>: a running system with these
setup() {
  rm -rf "$WORK"/{accounts,active,broken,busy,calls,loaded,new,nomodule,nosave,pending,root1,systemd}
  ln -s / "$WORK/root1"
  mkdir "$WORK/systemd"
  : >"$WORK/calls"
  local f
  for f in "$@"; do : >"$WORK/$f"; done
}
run() {
  PATH="$WORK/bin:$PATH" sh "$WORK/create-users" 2>"$WORK/err"
  RC=$?
}

FULL="systemctl stop,avctl save,rmmod av,systemd-sysusers hyprav.conf"
setup accounts loaded active
run
check "nothing to do when the accounts exist" "" loaded active -- pending
setup
run
check "no module: only systemd-sysusers" "systemd-sysusers hyprav.conf" \
  accounts -- pending loaded
setup loaded active
run
check "old module: unloaded, and everything put back" \
  "$FULL,modprobe av,avctl load,systemctl start" accounts loaded active -- pending
setup loaded
run
check "avd was not running: not started" \
  "avctl save,rmmod av,systemd-sysusers hyprav.conf,modprobe av,avctl load" \
  accounts loaded -- pending active
setup loaded active nosave
run
check "settings cannot be saved: goes on without them" \
  "systemctl stop,avctl save failed,rmmod av,systemd-sysusers hyprav.conf,modprobe av,systemctl start" \
  accounts loaded active -- pending
setup loaded active busy
run
check "module cannot be unloaded: avd runs again" \
  "systemctl stop,avctl save,rmmod failed,systemctl start" \
  loaded active -- pending accounts
if grep -q "accounts are missing" "$WORK/err"; then
  echo "  PASS: ... and the user is told"
  PASS=$((PASS + 1))
else
  echo "  FAIL: no message about the missing accounts"
  FAIL=$((FAIL + 1))
fi
setup loaded active nomodule
run
check "new module not built yet: the rest is left for later" \
  "$FULL" accounts pending/state pending/avd -- loaded active
rm "$WORK/nomodule"
: >"$WORK/calls"
run
check "... and done by the second run" "modprobe av,avctl load,systemctl start" \
  accounts loaded active -- pending
setup loaded active broken
run
check "new module does not load: what is left is kept" \
  "$FULL,modprobe failed" accounts pending/state pending/avd -- loaded active
setup loaded active
rm "$WORK/root1"
ln -s /usr "$WORK/root1"
run
check "chroot: the module and avd are left alone" "systemd-sysusers killed" \
  loaded active -- pending
setup loaded active
rmdir "$WORK/systemd"
run
check "image build: the module and avd are left alone" \
  "systemd-sysusers killed" loaded active -- pending

echo "create-users tests: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
