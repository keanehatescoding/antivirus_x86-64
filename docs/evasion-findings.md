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
the `__SCT__lsm_static_call_file_open_*` trampolines directly — and the
legacy `__x64_sys_openat()` symbol also has zero call sites because
syscalls dispatch through `x64_sys_call()`. Live tracefs probes on both
recorded zero hits while `security_bprm_check` recorded six, so kprobes
in general still work. GCC-built kernels are fine: Fedora 6.17.1 and
Ubuntu 7.0.0 both fired the old hook (11/11 in `test_bulk_write.sh`;
an earlier Ubuntu SKIP was a wrapped-`dmesg` harness bug, now fixed).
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
`av_active_open_hook` reports which one won; `av_legacy_openat_hook=1`
remains the last-resort escape hatch.

`security_file_open()` sees both normal opens (`vfs_open()` →
`do_dentry_open()`) and atomic opens (`->atomic_open()` → `finish_open()`
→ `do_dentry_open()`). The work item freezes `f_flags` and the
entry-rendered verdicts. It does carry `FMODE_CREATED` from `av_fileopen_obs`
into the work item, but **#265 has no consumer for it**: the field exists
only so #263's created-vs-existing split survives the rebase. #263 is the
consumer and applies the split from #256. Either hook can still be denied
later by `security_file_post_open()`, so a zero return is not a final
guarantee. `av_file_open_nmissed` cannot detect a never-entered probe;
it counts only missed return instances.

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
no capability is lost. A follow-up issue tracks a complementary
`finish_open()` kprobe: `finish_open()` is exported and is reached
exactly when the filesystem finishes the open itself, so the two probes
are disjoint by construction and need no dedup. On the atomic-open path
`FMODE_CREATED` is set by the VFS/`->atomic_open()` before
`security_file_open()`, so `tar` onto an NFS mount is still classified as
creation once #263 consumes that bit. The split was verified on the
fallback as well: running the full `tests/test_bulk_write.sh` with
`AV_INSMOD_ARGS="av_open_hook=2"` on Ubuntu 7.0, Fedora 6.17 and the
Clang thin-LTO 7.3.6 host (where the fallback is the auto-selected
production path), with `av_active_open_hook=vfs_open`, passed 16/16 on
all three — tar extraction survived, in-place overwrites were still
killed, and bulk-create was logged. The host run used `pkexec` because
the local sudoers file does not allow that script directly; the
production module and `avd.service` were restored afterwards.

**FIFO opens are excluded before admission.** A FIFO opened for writing
with no reader blocks in `fifo_open()` until one appears. From the
`vfs_open()` kretprobe that wait sits between the entry and return
handlers, so a blocked writer would otherwise pin a probe instance from
the `maxactive` pool and a shared non-exec work slot for the whole wait.
Enough of them would starve later regular-file opens of instances
entirely and make unlink/rename work fail admission. FIFOs are IPC, not
file modifications, so `entry_file_open()` drops them before counting,
admission and allocation; regular-file write tracking is unchanged. This
exclusion applies to the `security_file_open` and `vfs_open` kretprobes
only: if the legacy `__x64_sys_openat` hook is selected, its
`handler_pre_openat()` has no VFS inode to inspect and still counts and
queues write-intent FIFO opens. (The preferred `security_file_open()`
probe returns before the blocking `->open()` callback, so it never held
the instance across that wait anyway.)

Three observability signals exist:

- `av_active_open_hook` (read-only) reports the winner:
  `security_file_open`, `vfs_open`, `__x64_sys_openat`, or `none`.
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
  fires, it is unregistered and `vfs_open` is tried; if neither works,
  the module falls back to the legacy `__x64_sys_openat` kprobe. If the
  test target itself is unavailable, **that is not a probe failure**:
  the candidate stays registered, coverage is reported as **UNCONFIRMED**
  (not INACTIVE) via `av_open_hook_selftest` and `avctl hook`, and no
  probe miss is counted. The legacy hook's coverage is likewise
  **UNCONFIRMED**: no `filp_open()` is attempted for it at all, because
  that call never enters the openat syscall wrapper and can confirm
  neither coverage nor failure. Confirm it instead with real write
  activity and `av_open_hook_hits`. The legacy hook is a
  syscall-entry hook
  with no access to the VFS-layer `FMODE_CREATED` bit, so newly created
  files cannot be distinguished from modifications of existing ones
  there. That fallback reintroduces the bulk-extraction false positive
  described in #256 — operators should check `av_active_open_hook` and
  `dmesg` for the fallback warning before attributing a false positive
  to the creation/modification split.

The probe instance pool is sized by the load-time-only
`av_open_probe_maxactive` parameter (default `8192`, clamped to
`256..32768`). Linux allocates a pointer ring of
`roundup_pow_of_two(maxactive)` entries **per possible CPU** for each
kretprobe: at the default that is 64 KiB/CPU, or 16 MiB on a 256-CPU
host, allocated even with no opens in flight. Raise it only when
`OPEN PROBE MISSED` shows that stalled filesystem callbacks exhausted
the pool; the counter is the signal, and raising the cap costs memory
on every CPU.

The legacy workaround is not guaranteed either: on the same 7.3 host,
loading with `av_legacy_openat_hook=1` registered the `__x64_sys_openat`
kprobe (visible in `/sys/kernel/debug/kprobes/list`) but still saw zero
hits after 80 write-intent `open()` calls. The fallback is therefore
best-effort coverage, not a promise; the observable signal is the hit
counter plus the CI assertion, not the module's load success.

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

Both gaps are accepted for the kill path. Closing either needs a signal
beyond simple event counting — for example correlating creation with a
later unlink or replacement — and neither is claimed to be solved here.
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

**The legacy openat fallback does not get the #256 split.** When the
module falls back to `av_legacy_openat_hook=1`,
`av_behavior_check_openat()` has no `struct file *` and therefore no
`FMODE_CREATED`; it passes `created=false`, so every write-intent open,
including one that just created its file, is counted in the existing-file
kill ring and a bulk extraction can still be killed. The creation-only
ring and `event=bulk-create` belong to the `security_file_open`/
`vfs_open` path only. This preserves the fallback's pre-#263 behavior
rather than introducing a new regression, and is another reason the
fallback is not a remedy for a dead write-intent probe.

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
