# Evasion Resistance Findings

## 1. Dynamic symbol resolution vs. API import heuristics

`rules/heuristics.yar`'s `Imports_Ptrace` rule checks YARA's `elf.dynsym`
table — the binary's static dynamic-symbol imports. Resolving `ptrace`
at runtime via `dlopen("libc.so.6")` + `dlsym(handle, "ptrace")` instead
of linking it directly means there's no direct import entry to find.

Verified: `objdump -T` on the evasion binary shows no `ptrace` entry;
`yara rules/heuristics.yar` produces no `Imports_Ptrace` match.

**Interesting nuance**: the evasion technique itself isn't free —
`Imports_Dlopen` (a rule explicitly marked "very low confidence, do not
alert on this alone" since `dlopen` is ubiquitous in legitimate
software) still fires. This doesn't mean the evasion failed — `dlopen`
alone is far too common to act on — but it's a reminder that evasion
techniques can leave their own fingerprints, and a more sophisticated
engine could build a meta-heuristic specifically for "uses dynamic
symbol resolution instead of static linking for a small number of
specific functions" as its own (still weak, but non-zero) signal.

**Mitigation directions** (not implemented, discussion only): scanning
`.rodata`/string sections for the literal string `"ptrace"` alongside
the import check would catch this specific case (the string still has
to appear somewhere for `dlsym` to look it up) — though that's
defeatable too (string obfuscation, building the name character-by-
character at runtime). This is a genuine cat-and-mouse dynamic, worth
stating plainly rather than implying any static analysis is airtight.

## 2. Substantial modification vs. fuzzy hashing

Fuzzy hashing (CTPH/ssdeep) is explicitly designed to tolerate *minor*
changes — the v0.7.0 testing already showed a few appended bytes
scoring 100/100 similarity. This test checked the boundary: how much
change breaks it?

Verified: appending 50KB of random data to a ~16KB binary (roughly
tripling its size with unrelated content) dropped the similarity score
to 0/100 — full evasion, using the exact `fuzzy_compare()` call `avd.c`
uses.

**This is expected, not a bug.** CTPH is a rolling-hash, block-based
similarity measure — it's designed to detect "this is basically the
same file with small edits," not "this file shares some heritage with
that one." A well-known, honest limitation of the technique, not
specific to this implementation. Real-world malware families that get
substantially repacked/recompiled between variants will evade a
fuzzy-hash corpus check the same way, which is exactly why this project
treats fuzzy hashing as one signal among several rather than a
standalone detector.

## 3. Entropy dilution vs. entropy analysis — testing defense-in-depth

This is the most important finding of the four, because it tests the
project's core design premise directly: **does evading one layer mean
evading the engine?** The answer changed twice as the project evolved,
and the full sequence is worth documenting rather than just the final
state.

**Original result (any-match-convicts era)**: padding a UPX-packed
binary with 500KB of zero bytes dilutes the *whole-file* Shannon
entropy average below the 7.0 threshold — `entropy.yar`'s
`High_Overall_Entropy` no longer fires on the padded file. But the
same padded file was still caught by `elf_analysis.yar`
(`No_Section_Headers` + `Entry_Point_Outside_Text`), since padding with
zero bytes doesn't restore the section headers UPX stripped. **Evading
the entropy check did not evade the engine.**

**Regression (v0.9.1 weighted-scoring era)**: after real testing killed
`zsh`/`sh`/`uwsm` on single weak matches and the detection logic moved
to summed rule weights against a 100-point threshold, the same
evasion sample was re-scored: `No_Section_Headers`(55) +
`Entry_Point_Outside_Text`(30) = **85**, below the new threshold. The
fix for one real problem (false positives from single weak matches)
silently broke this finding — evading entropy analysis now evaded the
*whole pipeline*, not just one layer. This is a direct, mechanical
tradeoff, not a coincidence: making conviction harder in general makes
every individual evasion easier by the same amount.

**Fix (override tier)**: rather than choosing between "some false
positives" and "some false negatives" as a global setting, a small,
deliberately narrow set of rules — verified against both real positive
and negative samples, with no known false-positive history —
now carry `override = true` and convict on their own regardless of
aggregate score. `No_Section_Headers` and `Executable_Stack` qualify;
`Entry_Point_Outside_Text` (the rule that actually false-positived on
`uwsm`) and `Has_RWX_Segment` (never verified against a real sample)
deliberately do not. Re-scored: `No_Section_Headers` alone now
convicts via override, restoring the original conclusion — the
numeric score is still 85/100 (override doesn't change the weight
sum), but `override=1` means it convicts regardless of the number.

The real lesson here isn't "the engine is robust" — it's that a fix
for one failure mode (false positives) can silently reintroduce a
different one (false negatives) if you don't re-run your adversarial
tests after every change to the scoring logic. Evasion testing is not
a one-time checkbox; it needs to be re-run whenever detection logic
changes, and this finding is the concrete proof of why.

## 4. Slow-drip modification vs. rapid-write behavioral heuristic

**Update (post-`v0.8.1`/`sliding_window_note()`): re-verified live
against the current module. The specific discrete-reset bug described
below is fixed. A related but distinct evasion — deliberately pacing
bursts with gaps beyond the window size — still succeeds in the tested
configuration, and, unlike the bug, is not fixable by any finite
windowed counter. Both results below are from real `dmesg` captures,
not code-path inference.**

`behavior.c`'s rapid-write counter originally used a **fixed window**,
not a true sliding window:

```c
if (e->window_start_jiffies == 0 || window_ms > WRITE_OPEN_WINDOW_MS) {
    e->window_start_jiffies = jiffies;  /* window resets ENTIRELY */
    e->write_open_count = 1;
} else {
    e->write_open_count++;
    ...
}
```

Once more than 2 seconds had passed since the window started, the
counter reset to 1 regardless of how many writes happened, discarding
even genuinely recent activity the instant a reset landed. This wasn't
only an adversarial-pacing problem: a steady, non-adversarial write
stream that happened to straddle a reset boundary could lose its own
accumulated progress with no deliberate evasion involved.

**This part is now fixed.** `sliding_window_note()` replaced the
discrete reset with a real trailing window — each tracked write now
carries its own timestamp and individually ages out after
`WRITE_OPEN_WINDOW_MS`, rather than the whole window being wiped in
bulk on a boundary crossing. Verified live (see the fix's own PR): a
steady ~66 files/sec stream (150 distinct files, ~15ms apart, spanning
past the old 2000ms reset point with no pauses) now correctly trips at
exactly the 51st distinct file — the old implementation could not have
caught this, since it would have reset mid-stream and needed 50 fresh
events after the reset within the little time remaining.

**What's still not fixed — and can't be, by a windowed counter alone**:
re-running `tests/evasion/test_slow_drip_evasion.sh` (40-file bursts,
5 bursts, paced 2.1s apart — 100ms *beyond* the 2-second window, not
merely at it) against the current sliding-window implementation still
produces **no** `rapid file modification` kill in `dmesg`, despite 200
files modified in total. This is not the discrete-reset bug
reappearing: `sliding_window_note()` retains an entry while
`age <= window_ms` (inclusive - see its comment/implementation in
`behavior.c`), so it legitimately forgets a write only once that
write's age strictly exceeds `WRITE_OPEN_WINDOW_MS`. That's what makes
it a rate counter instead of a lifetime counter, and it means this
specific finding is narrower than "pacing at or above the window
evades" - it's specifically pacing *beyond* the window that does, in
this tested configuration (this 2.1s gap, `WRITE_OPEN_THRESHOLD`'s
current value); an adversary pacing exactly at the boundary would
still land inside the inclusive `<=` and get counted. The generalizable
point isn't about this exact configuration, though: it's that *any*
positive, finite window/threshold pair - sliding or fixed, whatever
their specific values - remains evadable by pacing slowly enough
relative to *that* configuration. No amount of window-size or
threshold tuning closes this off entirely, only shifts where the
evasion threshold sits; doing so would require a different class of
mechanism (e.g. tracking total volume over a much longer horizon, or a
behavioral signal beyond simple event counting). Worth stating
precisely: the implementation bug is gone; the inherent limitation of
finite counting-based rate limiting is not, and isn't something this
design can fully close.

## 5. Write-intent hook coverage depends on the kernel

Write-intent opens feed both the rapid-write and the sensitive-path-write
heuristics; if the hook never fires, neither heuristic runs, while the
rest of avd keeps working and nothing in the logs says why. This is not
hypothetical. On the host's Clang/thin-LTO 7.3.6-3-cachyos build,
`security_file_open()` has **zero call sites** — `do_dentry_open()` calls
the `__SCT__lsm_static_call_file_open_*` trampolines directly. The former
`__x64_sys_openat()` escape hatch had zero call sites there too (syscalls
dispatch through `x64_sys_call()`), which is why it was removed. Live
tracefs probes recorded zero hits while `security_bprm_check` recorded
six, so kprobes in general still work. GCC-built kernels are fine:
Fedora 6.17.1 and Ubuntu 7.0.0 both fire the write-intent kretprobe
(16/16 in `test_bulk_write.sh`; an earlier Ubuntu SKIP was a wrapped-
`dmesg` harness bug, now fixed).
This is a property of the **build**, not the version number — and Clang
LTO is the normal configuration for Android GKI kernels, which is
relevant to the arm64 direction in #261.

The fix chooses **one** write-intent kretprobe at load. It prefers the
old `security_file_open()` and falls back to `vfs_open()` when either
`register_kretprobe()` fails or the load-time `/dev/null` self-test shows
the security probe never fires (Clang thin-LTO inlines it into the LSM
static-call trampolines). A registration failure skips the self-test for
that probe entirely, so the fallback warning does not by itself say which
of the two conditions fired. On the
thin-LTO 7.3 host `vfs_open()` has live call sites while
`security_file_open()` has none. Only one hook is ever registered, so an
open is never counted twice and no dedup ring is needed. `av_open_hook`
forces either probe (`1` = security_file_open, `2` = vfs_open) for
debugging (values outside 0..2 are rejected), and the read-only
`av_active_open_hook` reports which one won. There is no last-resort
escape hatch: if neither probe can be used the module still loads (the
exec, unlink and rename probes stay live), but write-intent heuristics
are off and `avctl hook` reports `COVERAGE: NONE`.

**Linux 7.4 moved ordinary opens to `vfs_open_consume()`.** `do_open()`
calls it where it used to call `vfs_open()`, so on the Clang thin-LTO
7.4.0-6-cachyos build neither probe fired and write-intent heuristics were
off. The module now tries `security_file_open()`, then
`vfs_open_consume()`, then `vfs_open()`; `av_open_hook=2` means either of
the last two. The arguments are the same, and so is everything said about
the `vfs_open()` fallback below, including the `finish_open()` complement.
In the v7.4 sources the remaining `vfs_open()` callers are `O_PATH`, nfsd
and kernel-internal opens such as `dentry_open()`.

`security_file_open()` sees both normal opens (`vfs_open()` →
`do_dentry_open()`) and atomic opens (`->atomic_open()` → `finish_open()`
→ `do_dentry_open()`). The work item freezes `f_flags`, `FMODE_CREATED`
and the entry-rendered verdicts, so behavior.c can apply the
created-vs-existing split from #256. Either hook can still be denied
later by `security_file_post_open()`, so a zero return is not a final
guarantee. `av_file_open_nmissed` cannot detect a never-entered probe;
it counts only missed return instances.

A file without a name (`O_TMPFILE`, or a deleted file reopened through
`/proc`) counts as a new file, so a burst of them is logged and not
killed. POSIX message queues, which the kernel implements as files, are
not counted. The remaining gap is the one new files already have: a
program that writes its output to unnamed files, gives them names with
`linkat()` and deletes the originals is only logged.

The entry handler deliberately takes **no** path, pid or work-slot
reference: it stores only a borrowed `struct file` pointer in `ri->data`,
and the return handler pins the path and admits work once the open is
known to have succeeded. `unregister_kretprobe()` disables outstanding
return handlers rather than calling them, so on `rmmod` while a FUSE or
FIFO opener is blocked there is no reference of ours to leak (a leaked
vfsmount would prevent unmounting that filesystem). Work admission and
allocation are likewise deferred to the return handler, so a stalled
filesystem callback cannot consume the shared work budget.

**Known limit on the `vfs_open()` fallback: atomic opens are invisible.**
`do_open()` calls `vfs_open()` only when `FMODE_OPENED` is not set
(verified in the v6.12, v6.18 and v7.3 sources). A filesystem that
finishes an open itself via `->atomic_open()` → `finish_open()` →
`do_dentry_open()` sets `FMODE_OPENED`, so `vfs_open()` is skipped — an
uncached NFSv4 `O_WRONLY|O_TRUNC` open on v6.17 is the documented case,
and FUSE can behave the same way. The preferred `security_file_open()`
probe sees both paths. On thin-LTO hosts, where that probe is dead, this
is a fallback-only limit: the old probe had no coverage there either, so
no capability is lost.

The limit is closed by #270: when `av_active_open_hook == vfs_open`, the
module now also registers a `finish_open()` kretprobe.
`finish_open()` is exported and is reached exactly when the filesystem
finishes the open itself, so the two probes are disjoint by construction
and need no dedup, and both feed the same `av_fileopen_work` path.
`finish_open()` sets `file->__f_path.dentry` before `do_dentry_open()`,
so the path is available. `FMODE_CREATED` is **not** reliably visible
when the `finish_open()` kretprobe returns: NFS, ceph and gfs2 set
it before calling `finish_open()` (so `tar` onto an NFS mount is
classified as creation), but 9p (dotl and legacy) and vboxsf set it only
after `finish_open()` returns (verified in the v6.17 sources), and the
work item copies the bit by value, so a later update cannot correct it.
cifs is a special case: since v6.17 `cifs_atomic_open()` sets
`FMODE_CREATED` only for `O_CREAT|O_EXCL`, so a nonexclusive
`O_CREAT|O_TRUNC` create reaches `finish_open()` without the bit, yet
cifs also reaches `finish_open()` for an existing file. O_CREAT alone
cannot tell those apart, so for cifs the exit handler also requires the
dentry to have been negative at entry (not found by lookup).
The 9p and vboxsf filesystems reach `finish_open()` solely on their create
path (`O_CREAT` and a negative dentry; otherwise `finish_no_open()`), so the
exit handler treats a successful `finish_open()` with `O_CREAT` on a
9p/vboxsf superblock as a creation (`av_finish_open_creates_late()`).
Without this, a bulk extraction into such a mount would feed the
existing-file rapid-write counter and could be SIGKILLed. The superblock
list is explicit: a new filesystem with the same late-set ordering must be
added to it.

A negative dentry does **not** guarantee that this open creates the file:
another client can create it after the lookup, and QEMU's 9p dotl server
will then open that now-existing file without `O_EXCL`. The same lookup
race applies to the cifs entry-negative check. In that case the heuristic
misclassifies an existing-file write as a creation, so it does not enter
the rapid-write kill counter (a log-only `bulk-create` instead of a
SIGKILL). This is a deliberate, narrow detection gap taken to avoid the
worse failure of SIGKILLing a legitimate creation burst; it is not the
case that every such `O_CREAT` open creates a file.

If `finish_open()` cannot be registered on a given kernel (not exported,
or `register_kretprobe()` fails), the limit stands: atomic opens are NOT
observed, `av_active_open_hook=vfs_open` with `av_open_hook_finish=no`,
and `avctl hook` reports PARTIAL coverage for the fallback. The
complement's registration is logged at load (and is visible via
`/sys/module/av/parameters/av_open_hook_finish`).

The split was verified on the fallback as well: running the full
`tests/test_bulk_write.sh` with `AV_INSMOD_ARGS="av_open_hook=2"` on
Ubuntu 7.0, Fedora 6.17 and the Clang thin-LTO 7.3.6 host (where the
fallback is the auto-selected production path), with
`av_active_open_hook=vfs_open` (and `av_open_hook_finish=yes` there),
passed 16/16 on all three — tar extraction survived, in-place
overwrites were still killed, and bulk-create was logged. The host run
used `pkexec` because the local sudoers file does not allow that script
directly; the production module and `avd.service` were restored
afterwards.

**FIFO opens are excluded before admission.** A FIFO opened for writing
with no reader blocks in `fifo_open()` until one appears. From the
`vfs_open()` kretprobe that wait sits between the entry and return
handlers, so a blocked writer would otherwise pin a probe instance from
the `maxactive` pool and a shared non-exec work slot for the whole wait.
Enough of them would starve later regular-file opens of instances
entirely and make unlink/rename work fail admission. FIFOs are IPC, not
file modifications, so `entry_file_open()` drops them before counting,
admission and allocation; regular-file write tracking is unchanged. This
exclusion applies to every write-intent kretprobe. (The preferred `security_file_open()` probe returns before
the blocking `->open()` callback, so it never held the instance across
that wait anyway.)

Three observability signals exist:

- `av_active_open_hook` (read-only) reports the winner:
  `security_file_open`, `vfs_open_consume`, `vfs_open`, or `none`.
  Check this before attributing any result to a particular probe.
- `av_open_hook_hits` (read-only) counts write-intent opens seen by the
  **currently active** hook's entry handler, before work admission. Hits
  seen while a candidate is still being self-tested go to a separate
  counter, so a candidate that fails and is unregistered cannot leave
  hits attributed to the hook `avctl hook` reports. Zero after real
  write activity means the hook is not firing. `avctl hook` prints this,
  `OPEN PROBE MISSED` and `SELF-TEST`; the module logs once when the
  missed count first becomes nonzero so instance exhaustion is not
  silent.
- At load time the module opens `/dev/null` for writing and checks that
  the self-test counter moved. It verifies first that the pinned target
  resolves to a character device, and opens with `O_NONBLOCK`, so a
  stray FIFO at `/dev/null` in the loader's root cannot hang module
  load. `security_file_open` is tried first; if it registers but never
  fires, it is unregistered and `vfs_open_consume` (Linux 7.4+), then
  `vfs_open`, is tried. If none works,
  the module loads with `av_active_open_hook=none`, logs an error, and
  leaves write-intent heuristics off. If the test target itself is
  unavailable, **that is not a probe failure**: the candidate stays
  registered, coverage is reported as **UNCONFIRMED** (not INACTIVE)
  via `av_open_hook_selftest` and `avctl hook`, and no probe miss is
  counted. Only a firing probe can be confirmed, with real write
  activity and `av_open_hook_hits`; unregistering a candidate discards
  its hits so they cannot be attributed to the active hook.

The probe instance pool is sized by the load-time-only
`av_open_probe_maxactive` parameter (default `8192`, clamped to
`256..32768`). Linux allocates a pointer ring of
`roundup_pow_of_two(maxactive)` entries **per possible CPU** for each
kretprobe: at the default that is 64 KiB/CPU, or 16 MiB on a 256-CPU
host, allocated even with no opens in flight. Raise it only when
`OPEN PROBE MISSED` shows that stalled filesystem callbacks exhausted
the pool; the counter is the signal, and raising the cap costs memory
on every CPU.

The removed syscall-entry fallback was not guaranteed either: on the same
7.3 host it registered the `__x64_sys_openat` kprobe (visible in
`/sys/kernel/debug/kprobes/list`) but still saw zero hits after 80
write-intent `open()` calls. That is why there is no fallback now: the
observable signal is the hit counter plus the CI assertion, never the
module's load success. A kernel with no usable write-intent probe leaves
`av_active_open_hook=none` and the heuristics off, loudly.

A test that SKIPs because the hook does not fire is only safe if something
else is loud. The nightly systemd job asserts a nonzero hit count on its
kernel legs; a bare SKIP from `test_bulk_write.sh` must never be read as
"the heuristic was validated on this kernel".

### Known limit: created files, unlink, and temp-file rename-over

The rapid-write counter distinguishes files that an open **created** from
opens that modify pre-existing files (#256): bulk extraction (tar, unzip,
rpm, git checkout) creates hundreds of new files, so those opens are
counted in a separate ring that logs (`event=bulk-create`) instead of
killing. The standalone kill is preserved for writes to existing files.

Two evasion shapes follow from that split:

1. **Create then unlink the original.** A process writes **new** files and
   unlinks the originals, without an extension-append rename. It is not
   caught by the rapid-write kill (new files only log) and not caught by
   the rename heuristic (no rename of that shape).
2. **Write a temp file then rename it over the original.** This is a real
   regression against the merge base: before #263 the `.tmp` creations
   fed the rapid-write kill counter, so this shape was caught. Now they
   only log, and `is_extension_append_rename()` deliberately rejects
   `.tmp -> fN` because the new basename is shorter. No unlink is needed.

The reversed order of shape 1 - **unlink then recreate at the same
path** - is detected since #266. The inode-level unlink probe records
the resolved directory entry's identity (superblock plus every
component name from the dentry up to its filesystem root) together with
the observation timestamp, synchronously at unlink time; a created open
whose identity matches, for the same process incarnation, is counted as
a recreate instead of a fresh file, and `RECREATE_THRESHOLD` distinct
same-entry recreates inside the window kill with
`reason="rapid unlink-and-recreate (possible ransomware pattern)"`.
Plain creation bursts never match the unlink evidence, so extraction
keeps the #256 log-only treatment, and unlinking many files while
creating many **different** ones (rsync --delete, git checkout) does not
kill because the correlation is per directory entry. Because the
identity is the entry the kernel resolved - not a lexical rendering of
the name - a symlinked directory, `..`, or a bind mount correlates on
what was actually removed, and a later creation of a merely
similar-looking path does not. The open is also required to have been
observed after the unlink and within the window, so workers draining a
stale backlog together cannot correlate old unlinks with new opens.
The evidence table is bounded and a hash collision is possible, so a
correlation can be missed (or, with vanishing probability, spurious):
this is volume evidence, not proof - the probe runs before the
filesystem's `->unlink()` and an unlink that later fails is recorded
too. The table holds `MAX_UNLINK_OBSERVATIONS` entries; a flood of
unrelated unlinks can evict evidence before its recreate is seen, which
is a false negative.

Two policy details keep that signal from turning into false positives:

- **O_EXCL recreates are log-only.** Git's checkout unlinks a tracked
  file and immediately recreates it with `O_CREAT|O_EXCL`
  (`write_entry()`), one process changing any number of files when
  switching commits. Those opens stay in the creation ring (still
  reported by `event=bulk-create`) instead of feeding the kill ring.
  In-place replacement by ransomware does not need exclusivity, so it
  keeps feeding the kill ring; an attacker who deliberately adds
  `O_EXCL` trades the kill-worthy shape for the log-only one.
- **The recreate ring is keyed by resolved entry identity**, not by a
  rendered pathname, so bind-mount aliases of one entry count as one
  recreate rather than as many. Counting anchors on event time, not
  worker completion order: a work item may run before an earlier one,
  and a trailing window anchored only at `now` would treat the later
  event as infinitely old and never reach the threshold. Events older
  than the window around the newest observation are still rejected.

Create-then-unlink remains an accepted gap for the kill path: it still
needs a signal beyond simple event counting.
The second shape now has **visibility instead of detection**: the
`security_inode_rename` kprobe counts renames that replace an existing
regular file and emits one `event=bulk-replace` line per process
incarnation, with **no kill path**. Killing here would reproduce #256 for
rsync, rpm/dpkg and git, which replace thousands of files this way; the
hash-keyed trust list ships empty and offers no default protection. The
tested `tar -xzf` extraction mode and unzip do not rename existing files
and are unaffected; GNU tar's `--backup` mode does rename them before
extraction and is not covered by this claim.

`cp -r` over an existing tree still overwrites pre-existing files and can
trip the in-place counter; that is deliberate, since it is the same
shape as an in-place encryption pass.

**Write-intent coverage can be absent.** If neither kretprobe can be
used, the module still loads but `av_active_open_hook=none` and
`avctl hook` reports `COVERAGE: NONE`: no open-driven rapid-write or
sensitive-path-write heuristic runs, so neither the creation-only ring
nor `event=bulk-create` exists on that load. The exec, unlink and rename
probes remain active. Load-time dmesg says so explicitly; CI must assert
a nonzero hit count rather than inferring coverage from a successful
`insmod`.

**Probe dependency on thin-LTO kernels.** `event=bulk-replace` logging
and the rename-based self-delete correlation (#233) both depend on the
`security_inode_rename` kprobe firing. The extension-append rename kill
does **not** — it runs off the syscall rename hooks. On Clang thin-LTO
builds `security_inode_rename` may be inlined into `vfs_rename`, in which
case the probe never fires and both this logging and the
self-delete-by-rename check are silently dead there. The module exposes
`/sys/module/av/parameters/av_inode_rename_hits` so this can be checked
honestly rather than assumed: on the tested 7.3.6-3-cachyos host the
rename probe **did** fire (a 120-rename burst advanced the counter by
120 and produced one `bulk-replace` line), even though the *file-open*
probe on that same host was dead before #265. If a kernel does show a
dead rename probe, the #265 approach (probe `vfs_rename` instead) is the
likely remedy.

## 6. The system's own account tools are logged, not killed

Writing, replacing or deleting `/etc/passwd`, `/etc/shadow`, `/etc/gshadow` or
their backups is killed, whoever does it. That also killed
`systemd-sysusers`, `useradd` and `passwd`, so a package that needed a user
was installed without it (#359). These tools are now logged instead
(`event=detected action=log`). The list is `account_tools[]` in
`av/behavior.c`. A process counts as one of them only if all of this holds:

- it runs the file that the system's own root has at that path, so a
  container or a private mount namespace cannot supply its own `useradd`;
- that file belongs to root, and neither its group nor others can write it;
- account files are the only reason for the kill. `/etc/sudoers` is not one.

**What this gives up.** An attacker who is already root can have `useradd` or
`passwd` make the change, or overwrite one of these files first and run it.
Only the log line remains. Without root, the account files are not writable in
the first place.

**What is still killed.** A program outside the list that changes a password
itself, for example a login program through PAM when a password has expired.

## Overall takeaways for the report

- Every individual detection layer has a known, demonstrable evasion.
  This is expected and honest — no single technique here is claimed to
  be unbeatable, and presenting them as if they were would be the
  wrong takeaway.
- The one deliberately-designed defense (layering independent checks)
  held up under direct testing (finding #3) — evading entropy analysis
  did not evade the structural analysis running alongside it.
- Finding #4 is the one case where re-testing after a fix actually
  changed the picture, and it changed it in an instructive way: the
  *implementation* half (discrete-reset window) had a known, named
  structural fix (true sliding window) and re-verification confirmed
  it closed - but doing so exposed the *inherent* half underneath
  (deliberate pacing at or under the rate limit) as the same category
  of unfixable-by-this-technique-alone limitation as #1 and #2, not
  something the sliding-window fix was ever going to reach. Worth
  distinguishing "we ran out of scope" from "this is as good as this
  approach gets" when discussing each finding - and, per #4, worth
  re-checking that distinction after a fix lands rather than assuming
  it once and leaving it stated.
