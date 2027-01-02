#!/bin/sh
# Installed as /usr/lib/hyprav/create-users and run by the packages of every
# distribution. Makes sure the accounts declared in sysusers.d/hyprav.conf
# exist, also when an av.ko from before #359 is loaded: that module kills
# systemd-sysusers when it replaces the account files, so the upgrade that
# introduced hyprav-scan left the system without it.
#
# If an account is missing and the module is loaded, this stops avd, saves the
# module's settings, unloads it, creates the accounts, and puts everything back
# with the module that is installed by then. Otherwise it only runs
# systemd-sysusers, or nothing at all.
#
# On Debian the new module may not be built yet at that point. The rest is then
# left in $PENDING and hyprav-dkms.postinst runs this script again.
#
# Never fails: a package manager must not stop half-way because of it.
set -u

PENDING=/run/hyprav-upgrade
LOADED=/proc/kernel_av_signatures # exists while av.ko is loaded

say() { echo "hyprav: $*" >&2; }

have_accounts() {
    getent passwd hyprav-scan >/dev/null && getent group hyprav >/dev/null
}

# False in a chroot or an image build: there /proc and /run/systemd can be the
# host's, and its module and its avd are not ours to touch.
on_running_system() {
    [ -d /run/systemd/system ] &&
        [ "$(stat -Lc %d:%i /)" = "$(stat -Lc %d:%i /proc/1/root/. 2>/dev/null)" ]
}

unload() {
    mkdir -m 0700 "$PENDING" || return 1
    say "unloading the av module for a moment to create the hyprav accounts"
    if systemctl is-active --quiet avd.service; then
        : >"$PENDING/avd"
        systemctl stop avd.service
    fi
    if ! avctl save "$PENDING/state"; then
        rm -f "$PENDING/state"
        say "could not save the module's settings; load them again with" \
            "'avctl load <file>' if you changed any"
    fi
    rmmod av && return 0
    say "could not unload the av module. Reboot without it, then run" \
        "'systemd-sysusers' as root"
    return 1
}

restore() {
    if [ ! -e "$LOADED" ]; then
        # Asked first, because modprobe prints several errors for this.
        if ! modinfo av >/dev/null 2>&1; then
            say "the new av module is not installed for this kernel yet"
            return
        fi
        if ! modprobe av; then
            say "could not load the av module, so this system is not protected"
            return
        fi
    fi
    if [ -e "$PENDING/state" ] && ! avctl load "$PENDING/state"; then
        say "could not restore the module's settings"
    fi
    if [ -e "$PENDING/avd" ]; then
        systemctl start avd.service || say "could not start avd"
    fi
    rm -rf "$PENDING"
}

if ! on_running_system; then
    have_accounts || systemd-sysusers hyprav.conf || :
    exit 0
fi

if ! have_accounts; then
    if [ -e "$LOADED" ] && [ ! -e "$PENDING" ] && ! unload; then
        # Still loaded: nothing to load again, only avd to start.
        rm -f "$PENDING/state"
    else
        systemd-sysusers hyprav.conf || :
    fi
    have_accounts || say "the hyprav accounts are missing; avd's scan workers" \
        "cannot start without them"
fi
if [ -d "$PENDING" ]; then
    restore
fi
exit 0
