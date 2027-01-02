# avd Control Socket Protocol (Unix Domain Socket)

Management channel between `avd` and its clients (`avctl`, and the
planned GTK4 GUI) - status, recent verdict history, quarantine
list/restore/delete, and on-demand scanning. Separate from the
kernel↔daemon Generic Netlink channel described in
[`netlink-protocol.md`](netlink-protocol.md): that channel is
kernel-initiated only, requires `CAP_NET_ADMIN`, and supports exactly
one registered daemon - none of which fits an interactive management
client. See `userspace/avd/avd.c`'s control-socket section for the
implementation and `userspace/avctl/avctl.c`'s `control_request()` for
the reference client.

## Why a second channel instead of extending netlink

Netlink's `AV_C_*` commands exist to let the *kernel* ask *avd* to
analyze a file it just intercepted, correlated by a kernel-generated
`REQID` - fundamentally kernel-initiated request/response. A
management client asking "what got quarantined recently?" or "scan
this file right now" is the opposite direction and has no kernel
involvement at all; forcing it through the netlink family would mean
either a second daemon "registering" (the kernel only tracks one
`daemon_portid` - see `netlink-protocol.md`'s known limitations) or
loosening `GENL_ADMIN_PERM`, both worse than a purpose-built socket.

## Transport

- `AF_UNIX`, `SOCK_STREAM`, path `/run/avd/control.sock` by default
  (systemd's `RuntimeDirectory=avd` in `packaging/avd.service` owns
  `/run/avd`'s lifecycle; `avd` also creates the directory itself as a
  fallback for manual/test runs - see `ensure_parent_dir()` in
  `avd.c`). Override with the `AVD_SOCK_PATH` environment variable
  (both `avd` and `avctl` read it) or, for `avd`, the 5th positional
  argument.
- `avd` `chmod`s the socket file `0666` after `bind()` - every client
  can connect. What a connection is allowed to *do* is gated per
  command, not per connection (see Authorization below).
- **One command per connection.** A client connects, sends exactly one
  request line, reads the response until the server closes the
  connection (EOF - there is no length prefix), then disconnects.
  There is no session/keepalive concept.
- At most `AVD_CONTROL_MAX_CONNS` (32) connections open at once - a
  connection beyond that gets `ERR too many concurrent control
  connections - try again shortly` and is closed immediately. Each
  connection also has an `AVD_CONTROL_RECV_TIMEOUT_SECS` (5s) idle
  timeout on receiving its request line, so a client that connects and
  never sends anything can't hold a slot open indefinitely.
- Of those 32, at most `AVD_CONTROL_MAX_CONNS_PER_UID` (8) may belong to
  any single uid at once - resolved via `SO_PEERCRED` at accept time. On
  a `0666` socket the global cap alone doesn't stop one unprivileged
  local user from opening all 32 connections and sitting on each for the
  5s idle timeout, repeating indefinitely - the per-uid cap leaves room
  for every other user regardless. A connection beyond a uid's own cap
  gets the same `ERR too many concurrent control connections` response.

## Wire format

Request: one line, `\n`-terminated:

```
VERB [ARG ...]\n
```

Bounded by `AVD_SOCK_LINE_MAX` (`PATH_MAX + 256`) in `avd.c` - a
request that doesn't fit, or never sends a newline, is rejected as
malformed rather than silently truncated.

Response, always starting with one of:

```
OK\n
```
```
ERR <message>\n
```

`OK` responses that carry data continue with a row count and the rows
themselves, terminated by `END` - deliberately explicit on both ends
(`COUNT`, then `END`) rather than trusting the count alone, so a
client that mis-parses one row can still resynchronize by scanning
for `END`:

```
OK\n
COUNT <n>\n
<row 1>\n
...
<row n>\n
END\n
```

Row fields are **tab-separated**, and every free-text field (paths,
quarantine ids, rule names) of `VERDICTS RECENT` and `QUARANTINE LIST`
is **percent-escaped** on emit (issue #59): `%` encodes as `%25`, and
every byte below `0x20` (covers `\t`/`\n`/`\r`) plus `0x7F` encodes as
`%XX` (uppercase hex). Everything else - including `/`, UTF-8, and
non-UTF-8 high bytes - passes through literally, so ordinary rows are
byte-identical to before. Without this, a Linux filename containing a
tab or newline could shift fields or inject whole forged rows.
Clients must split rows on `\n` and fields on `\t` FIRST, then
percent-decode each field; decoding before splitting would reintroduce
the raw tabs/newlines the split relies on not seeing. A `%` not
followed by two hex digits decodes to a literal `%` (lenient by
design: a malformed field degrades to display text rather than failing
the whole listing). Sidecars written by this version are named `<entry>.meta2` (not `.meta`),
start with an `ENCODING=pct1` line, and store `ORIGINAL_PATH`/`RULE_NAME`
in the same escaped form; only marked sidecars are decoded, and legacy
`<entry>.meta` files are still read literally, so an older sidecar whose
path holds a literal `%41` still restores to exactly that path. The new
name is deliberate rollback protection: an older avd started on a store
holding new-format records finds no `.meta`, treats those entries as having
no metadata (root-only in listings, restore refused) and so cannot misread
escaped text as a destination or owner.

**Upgrade order:** the control protocol carries no version marker, so
close any running av-gui, restart avd, then install the new avctl/av-gui
builds and reopen the GUI (an old client against a new daemon, or the
reverse, can misread a quarantine id that contains a `%`). A GUI left
open across the upgrade keeps running the old client code: after a
quarantine refresh it holds escaped ids such as `report%2541` instead of
decoding them to `report%41`, so Restore and DELETE fail because the
escaped id names no entry. A quarantine entry from before this change whose basename
contains a newline is listed but cannot be named in a restore/delete
request (request lines are newline-framed); it needs manual cleanup. The quarantine id
embeds the file's basename with control bytes replaced by `_`, so every
listed id can be sent back in `QUARANTINE RESTORE`/`DELETE`.
Canonical encoder/decoder: `wire_escape()`/`wire_unescape()` in
`userspace/avd/wire_escape.h` (C, shared by avd and avctl); the GUI
mirrors the decode side in `av_gui/avd_client.py:unescape_field()`.
A file whose name holds a newline therefore stays restorable instead of
losing its metadata.

## Commands

| Command | Auth | Response |
|---|---|---|
| `STATUS` | any | 1 row: `uptime_secs\trules_loaded(0/1)\tfuzzy_corpus_count\ttlsh_corpus_count\tscan_queue_len\tscan_threads\tscans_total\tscans_malicious\tscan_avg_ms\tscan_max_ms\tlast_scan_ms\tfanotify_active(0/1)\tfan_events\tfan_cache_hits\tfan_denied\tfan_fallbacks\tpending_total_ms\tpending_max_ms\tpending_avg_ms\tfan_cache_misses` (`scan_queue_len` = queued + in-service scans, not just waiting — see below; `scans_total`/`scans_malicious` = completed scans since daemon start, `scan_avg_ms`/`scan_max_ms`/`last_scan_ms` = mean/max/last completed-scan latency in whole ms, monotonic clock; the six `fan_*` fields are pre-exec enforcement counters since daemon start, all 0 unless `AVD_FANOTIFY=1` - see [fanotify-enforcement.md](fanotify-enforcement.md); `fan_cache_hits` = execs answered from the verdict cache, `fan_cache_misses` = pre-exec cache lookups that needed a scan (so `fan_cache_hits / (fan_cache_hits + fan_cache_misses)` is the hit rate); `fan_fallbacks` = execs answered by daemon policy rather than a verdict; `pending_total_ms`/`pending_max_ms`/`pending_avg_ms` = aggregate, max and mean whole-ms time from admission (enqueue) to dequeue, updated for every task the workers pick up - a task still queued is not counted until it is dequeued) |
| `VERDICTS RECENT <n>` | any, filtered | up to `n` most-recent rows *the caller owns* (newest first): `id\ttimestamp\tpid\tpath\tsha256\tverdict(CLEAN/MALICIOUS)\trule_name\tscore\ton_demand(0/1)` |
| `QUARANTINE LIST` | any, filtered | one row per quarantined file *the caller owns*: `id\toriginal_path\ttimestamp\trule_name\tsha256` |
| `SCAN <absolute-path>` | **root** | 1 row: `verdict(CLEAN/MALICIOUS)\trule_name\tscore\tsha256` |
| `QUARANTINE RESTORE <id>` | **root** | `OK` only, no rows; `ERR another restore or delete of this entry is in progress` while one is; `ERR a scan is still quarantining a file - nothing was changed, try again` after waiting 10 s for one; `ERR the restore took too long - nothing was changed, try again` if 25 s pass before the move starts |
| `QUARANTINE DELETE <id>` | **root** | `OK` only, no rows; `ERR no such quarantine entry` if the id names nothing (neither the entry nor a leftover sidecar); refused like `RESTORE` while another is in progress |

`<id>` is a quarantined file's basename with the `.quarantined` suffix
stripped (exactly what `QUARANTINE LIST` returns in its first field) -
not a path, must not contain `/`.

`QUARANTINE RESTORE` does not follow a symbolic link that somebody may have put
in the original path to redirect the file. It follows one that only root could
have placed, or one that a single user could have placed if it leads to a
directory that user owns. Any other link, and any on a filesystem other than
those of `/` and the quarantine directory, gets `ERR original directory is now
reached through a symbolic link that is not trusted - nothing was changed, move
the link away first`. This includes a file that was scanned through such a link:
to restore it, put a real directory at the original path.

`OK` to `QUARANTINE RESTORE` means the file is back in its original directory,
as looked up when the restore started. If someone moves or replaces that
directory before the restore is done, the file is in the moved one, not at the
original path. A move that has started is not called off, so on a stalled
filesystem it can still finish after the client gave up waiting.
Meanwhile a scan that finds the same file malicious still reports it, but waits
only briefly for the restore and then leaves the file unquarantined, and avd
logs that.

If the original directory is on another filesystem than the quarantine directory
(or another mount of the same one), the file is copied back and then removed
from quarantine. The copy gets its name only once it is complete and has its
owner and mode, except on filesystems without `O_TMPFILE`, such as vfat and NFS:
there, if avd is killed while copying, a partial file stays at the original
path. Only root can open it, except on filesystems that store no modes, such as
vfat: there the mount options decide, so others may be able to read and run it,
also while it is being copied. The entry is still quarantined, so delete the
partial file promptly and restore again. Copying has to finish within the same 25 s, or
the reply is `ERR copying the file back to its original filesystem took too long
- it is still quarantined`. `ERR file was copied back to its original path, but
is also still quarantined ...` means that the file is back and only the entry is
left to delete. If the reply adds that setting its mode or owner failed, set that
by hand first, as below: deleting the entry deletes the record of it. The copy
does not get the directory's default ACL. If copying fails after the directory's
owner has renamed the copy, avd cannot remove it: it then belongs to avd's user,
without any permissions, and avd logs that.

If the reply is `ERR file was moved back to its original path, but setting its
mode failed ...`, set the mode by hand to the one in avd's log. Do not take it
from the metadata file, which may have set-uid/set-gid bits that avd withheld.
First check that the file at that path is the restored one (its directory may
have been moved, as above) and that no newer quarantine entry is a hard link to
it: setting the mode would unlock that entry too. Check avd's log as well: if
another hard link to the file was restored after this one, that restore has set
the owner and mode for both, so leave them. Look again afterwards: if a
scan quarantined the file in the meantime (there is a newer entry, or the file
is gone from that path), set that entry's file back to mode 0000.

If the reply is `ERR file was moved back to its original path, but setting its
owner failed ...`, the file is back with its mode but not its owner, and without
any set-uid/set-gid bits. After the same first checks, set the owner by hand to
the one in avd's log. If both failed, the reply names the mode and the log gives
both: set the owner first, as changing it can clear mode bits.

If avd is killed or the machine goes down during a restore, the file can be back
at its original path but still at mode 0000, and avd does not finish the restore
when it starts again. `QUARANTINE LIST` no longer shows the entry and a second
`RESTORE` cannot find it, but its metadata file, `<id>.quarantined.meta2` (or
`.meta` from an older version), is still in the quarantine directory. To finish
by hand, do the same first checks, and compare the file's SHA-256 with the one
in that metadata file, if it has one. Then set the owner and mode recorded
there, owner first. Leave out any set-uid/set-gid bits (the leading digit of a
four-digit mode), because avd may have withheld them, unless you trust the file
with them. `QUARANTINE DELETE <id>` then removes the leftover metadata.

After an `OK`, check the owner and mode in these cases:

- **Set-uid/set-gid.** These bits come back only on a file owned by root
  (avd's own user) that is unchanged since the scan (same SHA-256) and that no
  process still has open for writing. The quarantine directory must also be on
  ext2/3/4, XFS, Btrfs, F2FS or tmpfs: others, such as overlayfs, may not show
  that a process can still write to the file through a mapping. Otherwise, or if
  the scan recorded no SHA-256 (as for files over 256 MiB), the file is restored
  without them and avd logs why. If it passes that check but is touched before it is moved, the
  reply is `ERR the quarantined file changed while it was being checked - it is
  still quarantined, try again`.
- **Files with several hard links.** Links to one file share its owner and
  mode. If two of them are quarantined, each has its own entry, but the later
  scan finds the file already locked down and records mode 0000. Restoring
  either entry sets the owner and mode for both, so restoring the later one
  leaves the file at 0000, even if the other was restored before. Until the
  mode is set, right after the move, the file is at the second path with the mode
  it already has at the first. avd does not
  guess the earlier mode, because the owner may have set 0000 on purpose: set
  it by hand with `chmod`.

## Authorization

Gated **per command, not per connection** - matches this codebase's
existing precedent of group-readable `/proc` state (e.g.
`/proc/kernel_av_signatures` is `0640 root:hyprav`, with group
ownership applied at module load - see #143 and
`packaging/apply-ioc-group.sh`) with writes checked
separately, rather than two sockets with two different modes. Right
after `accept()`, `avd` reads the connecting process's credentials via
`SO_PEERCRED` (kernel-populated at `connect()` time from the actual
peer process - not attacker-writable, same trust boundary as
`nlmsg_get_src()` in `msg_handler()` on the netlink side). `SCAN`,
`QUARANTINE RESTORE`, and `QUARANTINE DELETE` require `uid == 0`,
returning `ERR permission denied ...` otherwise.

`STATUS` answers any peer with aggregate counts only - nothing
per-file. `VERDICTS RECENT` and `QUARANTINE LIST` also answer any
peer, but unlike `/proc/kernel_av_signatures` (which holds no
per-user data), each row is a specific file's path and SHA-256 hash -
worth protecting the same way file contents themselves are. Both
filter their rows to ones the connecting peer's uid owns (the
scanned/quarantined file's original owner, not the triggering
process's pid) before sending `COUNT`; `uid == 0` sees every row
unfiltered. A row whose owner can't be determined (missing/unreadable
quarantine metadata, or a failed `fstat()` at scan time) is treated as
root-only rather than shown to everyone.

Callers that need one of the three privileged verbs use `pkexec avctl
scan|quarantine restore|quarantine delete ...` (see
`packaging/org.hyprav.avctl.policy`) rather than talking to the socket
directly as root themselves - this gives two independent checks in
practice: polkit's authorization prompt gates whether `pkexec` runs
`avctl` as root at all, and `avd`'s own `SO_PEERCRED` check
independently verifies the connecting process actually is root once
it gets there.

## Known limitations

- **Verdict history is in-memory only**, a bounded ring buffer
  (`AVD_VERDICT_HISTORY_MAX`, 500 entries) - lost on every `avd`
  restart. Deliberate, matching this codebase's existing convention
  that kernel/avd runtime state is memory-only unless a save/load
  mechanism was added as its own explicit feature (see `avctl
  save`/`load` for the kernel-state equivalent). Not addressed here;
  a future on-disk log is a reasonable follow-up if this turns out to
  matter in practice.
- **`scan_queue_len` counts in-service scans too**, not just waiting
  ones (queued + dequeued-but-incomplete). Rationale: with a single
  worker, the moment it picks a task up the queue depth drops to 0
  even though the scan is still running - reporting waiting-only
  would make "is anything in the daemon" unobservable exactly when
  it matters. No wire change (same field, same position).
- **Tab/newline in a field value misparses** - see Wire format above.
- **No path-traversal protection needed on `SCAN`'s argument** beyond
  requiring it to be absolute - unlike quarantine `<id>`, an arbitrary
  absolute path is exactly what `SCAN` is *for* (scan any file the
  daemon's own privileges can read), so there's nothing to restrict
  there beyond the existing root-only gate.
- **A `CLEAN` from `SCAN` can be inconclusive.** Some checks can fail to
  run: the rules aren't loaded, a YARA scan errors or times out, a
  fuzzy or TLSH hash fails, or (with `AVD_PRIVSEP=1`) no worker is
  available or the worker fails. avd then fails open and the scan is
  marked inconclusive internally. That marker isn't sent: the reply row
  says `CLEAN`, and `VERDICTS RECENT` records it as `CLEAN` too. avd's
  log shows some of these failures, not all of them. A line for the
  path naming a failed check (for example `yr_rules_scan_fd(...) failed`
  or `result inconclusive`) means that `CLEAN` is inconclusive. A
  missing line doesn't mean the scan was conclusive: with
  `AVD_PRIVSEP=1`, a check that fails inside the worker (a YARA error
  or timeout, a fuzzy or TLSH hash failure) reaches avd only as the
  internal marker and is never logged, and in either mode a scan with
  no rules loaded logs nothing for the path. So the log can show that a
  `CLEAN` is unreliable, but it can't show that a `CLEAN` is reliable.
- **`SCAN /proc/<pid>/exe` fails for another user's process.** Opening
  that link is a ptrace access check (`PTRACE_MODE_READ_FSCREDS`), and
  across uids it needs `CAP_SYS_PTRACE`, which `avd` doesn't have under
  the shipped unit (`packaging/avd.service` leaves it out of
  `CapabilityBoundingSet=`) or with `AVD_PRIVSEP=1` (the main process
  drops it, see `docs/privilege-separation.md`), so the command answers
  `ERR could not open path for scanning`. This is deliberate: ptrace
  over every process is too much to give a long-running daemon for this
  one case, and the kernel-triggered and fanotify scans never go through
  `/proc`. Don't work around it by resolving the link
  (`readlink /proc/<pid>/exe`) and scanning that path: avd opens the
  path later, and if the file was replaced in between (a package
  upgrade, a rename over it) the verdict is for a different file than
  the one running. A `CLEAN` there says nothing about the process. To
  scan the image a process is running, copy `/proc/<pid>/exe` into a
  root-only temporary directory and `SCAN` the copy. Reading the link
  reads the running inode, even if its file was deleted. The client
  needs `CAP_SYS_PTRACE` in the target's user namespace. A root shell
  normally has it, but root under a reduced bounding set or in a
  container may not, and the copy then fails the same way. What this
  does and doesn't tell you:
  - The verdict is for a snapshot. If the process `exec()`s something
    else afterwards, the verdict says nothing about the new image.
  - It covers the executable image only. For a script, `/proc/<pid>/exe`
    is the interpreter (`python3`, `bash`), so a `CLEAN` says nothing
    about the script, its modules or anything loaded at run time.
  - A `MALICIOUS` verdict quarantines the copy, not the original
    executable, and does nothing to the process. The reply doesn't say
    whether quarantine succeeded. If it failed (see `avd`'s log), the
    copy is still in the temporary directory, so remove that directory
    afterwards whatever the verdict.
- **`SCAN` shares the kernel-triggered scan queue.** A control-socket
  `SCAN` command enqueues an on-demand task on the same bounded worker
  pool `AV_C_SCAN_REQUEST` uses (size/queue depth runtime-tunable via
  the `AVD_SCAN_THREADS`/`AVD_SCAN_QUEUE_MAX` environment variables -
  see `docs/netlink-protocol.md`; by default the pool has one thread per
  CPU `avd` may run on, at least 2 and at most 8); the connection thread blocks until
  a worker completes the scan and hands the result back, then formats
  the `OK`/`COUNT` reply itself. On-demand scans carry their
  already-open, regularity-checked fd into the queue rather than a
  bare path, so the worker scans exactly the file the connection
  thread validated. It still has its own admission cap,
  `AVD_CONTROL_MAX_SCAN_CONNS` (4, well under `AVD_CONTROL_MAX_CONNS`)
  in front of that queue - a root-authenticated client issuing more
  concurrent `SCAN`s than that gets
  `ERR too many concurrent SCAN requests - try again shortly`
  rather than tying up every control connection slot (each held for up
  to `SCAN_TIMEOUT_SECS`, not the much shorter
  `AVD_CONTROL_RECV_TIMEOUT_SECS`) and starving ordinary
  STATUS/VERDICTS/QUARANTINE LIST use by every other local user.
- **`avd` must already be registered with the kernel module for the
  control socket to exist at all** - `main()` in `avd.c` still exits
  before starting the control socket if `genl_connect()`/
  `genl_ctrl_resolve()` fail (see that function). This means
  `av.ko` must be `insmod`'d before `avd` (and therefore before
  `avctl scan`/`quarantine`/any GUI use) will work at all, even though
  none of this protocol itself touches netlink. Making `avd` tolerate
  a missing module (retry registration in the background) would be a
  real behavior change to existing, tested startup logic - explicitly
  out of scope here.
