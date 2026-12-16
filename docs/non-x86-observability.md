# Observability on non-x86_64 kernels (design note for #261)

Status: proposal, no code. Refs #261, #94, #105, #177.

## Summary

#261 proposes an eBPF alternative to kprobes so the module can run on
non-x86_64 systems. Reading `av/main.c` shows the x86_64 pin is much
narrower than that framing suggests, and a smaller change removes it
without a new subsystem. This note records the finding and recommends
the order of work. eBPF stays an option for the remaining gap, not the
starting point.

## What is actually architecture-specific today

Every kprobe on a kernel function that takes ordinary C arguments reads
them with `regs_get_kernel_argument()`, which is arch-neutral:
`security_bprm_check`, `security_bprm_committing_creds`,
`security_inode_unlink`, `security_inode_rename`, and the
`security_file_open` / `vfs_open` / `finish_open` open probes.

Only five hooks are x86_64-bound. They sit at syscall entry and use both
the `__x64_sys_*` symbol names and raw register access
(`real_regs->di`, `->si`, `->dx`, `->r10`):

| Hook | Used for |
| --- | --- |
| `__x64_sys_unlink`, `__x64_sys_unlinkat` | sensitive-path deletion (`av_behavior_check_unlink`) |
| `__x64_sys_rename`, `__x64_sys_renameat`, `__x64_sys_renameat2` | extension-append bursts and sensitive-path rename (`av_behavior_check_rename`) |

Exec identity, write-intent opens and self-delete detection are already
on arch-neutral hooks. The `#error` at the top of `main.c` guards these
five handlers, not the module as a whole.

## Recommendation

1. **Replace the five syscall-entry probes with kprobes on
   `security_path_unlink()` and `security_path_rename()`.** These are
   arch-neutral and read through `regs_get_kernel_argument()` like the
   other probes. They receive a `struct path` and dentries, so the
   user-pointer copy (`strncpy_from_user()`) and the `dfd` resolution
   (`resolve_dfd_path()`) go away. The `dfd`-ignored evasion fix the
   current code carries stops being needed.
2. **Then lift the `CONFIG_X86_64` guard**, keeping the
   `CONFIG_SECURITY=y` guard and adding one for `CONFIG_SECURITY_PATH=y`
   (see risks). Add an arm64 job to the build matrix so the pin cannot
   return unnoticed.
3. **Only then decide whether eBPF is needed**, for kernels where
   kprobes are unavailable or unwanted (`CONFIG_KPROBES=n`, lockdown, or
   a policy against out-of-tree modules). That is a separate, larger
   decision and overlaps #177, which has the same BTF and `lsm=`
   prerequisites.

## Expected gain beyond portability

The syscall-entry probes only see the syscall path. `io_uring`
`IORING_OP_UNLINKAT` and `IORING_OP_RENAMEAT` reach the VFS without going
through those entry points, so the current hooks can miss them. The LSM
path hooks sit below both routes. This needs confirming in the QEMU boot
test before it is claimed as a fix: add an io_uring unlink and rename
case that fails against the current probes and passes against the new
ones.

## Risks and open questions

- **`CONFIG_SECURITY_PATH`.** Without it, `security_path_unlink()` and
  `security_path_rename()` are inline stubs with no symbol to probe, the
  same failure mode the exec hook already guards against. Mainstream
  distro kernels set it (AppArmor, TOMOYO, Landlock select it), but
  minimal and CI tinyconfig kernels may not. The build-time `#error`
  should name this explicitly, and CI's kernel configs need it enabled.
- **Semantics change.** The syscall probes fire before lookup and even
  when the call later fails (`EPERM`, `ENOENT`). The path hooks fire
  after the dentry is resolved and permission checks begin, so a
  failing unlink may no longer count. The rename-burst and
  sensitive-path heuristics need rechecking against that, with the
  existing evasion tests (`tests/evasion/`) as the guide.
- **Atomic context.** The probe handler is still atomic. It must take
  `path_get()` references and defer path resolution to the workqueue,
  as the current handlers already do for the resolved `dfd` base.
- **Inlining.** As with `security_file_open()` on Clang thin-LTO kernels
  (see the comment above `kr_file_open`), these functions can be
  inlined into the LSM stack. Each new probe needs a load-time self-test
  and a stated fallback, and an unavailable hook must report
  known-unsupported rather than a clean verdict, as #261 requires.
- **Other arches.** `av/main.c` still has x86 specifics elsewhere in
  comments only (the kretprobe return-value note); no code outside the
  five handlers was found, but only a real arm64 build proves it.

## Validation plan

1. Build the module for arm64 in `build-matrix.yml` (compile only).
2. Extend the QEMU boot test with unlink and rename cases through both
   the syscalls and io_uring, on x86_64 first.
3. Run `tests/evasion/` against the new probes before removing the old
   ones, then remove them in the same change.

## Out of scope

The eBPF probe path itself and the BPF LSM fast path (#177). Revisit
both once the arch-neutral kprobe path is in and the remaining gap is
measured.
