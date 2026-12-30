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
   `security_path_unlink()`, `security_path_rename()` and
   `security_path_rmdir()`.** The third is needed because `unlinkat()`
   with `AT_REMOVEDIR` never reaches the unlink hook (see below). These are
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

## Coverage gaps in the current probes

The syscall-entry probes see only one way into the VFS. This was measured
in throwaway VMs on two kernels: CachyOS 7.4.0-6 (Clang 23, thin LTO) and
zen 7.3.11 (GCC 16, no LTO). The real module was loaded and a file under
`.ssh/` was unlinked or renamed, three rounds per case. "Caught" means the
process was killed and the event logged.

| Route | CachyOS (Clang) | zen (GCC) |
| --- | --- | --- |
| `unlinkat()`, `rename()` | caught | caught |
| `unlink()` | **missed** | caught |
| io_uring `IORING_OP_UNLINKAT`, `IORING_OP_RENAMEAT` | **missed** | **missed** |
| 32-bit (`int 0x80`) `unlink`, `rename` | **missed** | **missed** |

- **io_uring** calls the kernel's unlink and rename code directly, not
  the `__x64_sys_*` wrappers.
- **32-bit calls** do not go through the `__x64_sys_*` wrappers either.
- **`unlink()` on the Clang kernel**: the probe on `__x64_sys_unlink`
  registers but never fires, and nothing reports it. `rm` is still caught
  because it uses `unlinkat()`; `os.unlink()` in Python and coreutils
  `unlink` are not. The likely cause is that thin LTO bypasses the wrapper;
  that was not confirmed.

Kprobes on `security_path_unlink()` and `security_path_rename()` fired for
every successful unlink and rename in the table on both kernels, and on the
Clang kernel the parent directory and file names could be read from their
arguments. That was tested with tracefs probes, not yet with handlers in
the module.

**Directories.** `unlinkat(AT_REMOVEDIR)` on a sensitive path is caught
today, but it reaches `security_path_rmdir()`, not
`security_path_unlink()`. Without a probe there, the change would lose it.
That probe would also cover `rmdir()` and io_uring directory removal, which
are missed today. The directory cases were run against the module on the
Clang kernel only.

## Risks and open questions

- **`CONFIG_SECURITY_PATH`.** Without it, `security_path_unlink()` and
  `security_path_rename()` are inline stubs with no symbol to probe, the
  same failure mode the exec hook already guards against. Mainstream
  distro kernels set it (AppArmor, TOMOYO, Landlock select it), but
  minimal and CI tinyconfig kernels may not. The build-time `#error`
  should name this explicitly, and CI's kernel configs need it enabled.
- **Semantics change.** The syscall probes fire before lookup, so a call
  that fails (`ENOENT`, `EACCES`) still gets the process killed today. The
  path hooks run after lookup but before the kernel's own permission check
  on the directory. Measured for unlink on the Clang kernel:

  | Failing unlink | Path hook fires |
  | --- | --- |
  | no write permission on the directory (`EACCES`) | yes |
  | sticky directory or immutable file (`EPERM`) | yes |
  | target is a directory (`EISDIR`) | yes |
  | file or parent directory missing (`ENOENT`) | no |
  | no search permission on the directory (`EACCES`) | no |
  | read-only filesystem (`EROFS`) | no |

  Rename matched for the two cases tried: it fires without write permission
  on the directory and does not for a missing source. The rename-burst and
  sensitive-path heuristics need rechecking against this, with the existing
  evasion tests (`tests/evasion/`) as the guide.
- **Atomic context.** The probe handler is still atomic. It must take
  `path_get()` references and defer path resolution to the workqueue,
  as the current handlers already do for the resolved `dfd` base.
- **Inlining.** As with `security_file_open()` on Clang thin-LTO kernels
  (see the comment above `kr_file_open`), these functions can be
  inlined into the LSM stack. Both unlink and rename hooks fired on the
  thin-LTO kernel tested, but another build may differ, as the silent
  `__x64_sys_unlink` probe shows. Each new probe needs a load-time self-test
  and a stated fallback, and an unavailable hook must report
  known-unsupported rather than a clean verdict, as #261 requires.
- **Other arches.** `av/main.c` still has x86 specifics elsewhere in
  comments only (the kretprobe return-value note). With the `#error`
  disabled and the five handlers stubbed out, the module compiles for arm64
  against Linux 6.12 (defconfig, GCC). Symbols were not resolved against a
  full kernel build, and it has not been loaded on arm64.

## Validation plan

1. Build the module for arm64 in `build-matrix.yml` (compile only).
2. Extend the QEMU boot test with unlink, rename and directory-removal
   cases through the 64-bit syscalls (`unlink()` as well as `unlinkat()`),
   io_uring and 32-bit calls, on x86_64 first. The missed cases above
   should fail against the current probes and pass against the new ones.
3. Run `tests/evasion/` against the new probes before removing the old
   ones, then remove them in the same change.

## Out of scope

The eBPF probe path itself and the BPF LSM fast path (#177). Revisit
both once the arch-neutral kprobe path is in and the remaining gap is
measured.
