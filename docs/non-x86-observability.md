# Observability on non-x86_64 kernels (design note for #261)

Status: step 1 below is done (#333). Steps 2 and 3 are open. Refs #261, #94,
#105, #177.

## Summary

#261 proposes an eBPF alternative to kprobes so the module can run on
non-x86_64 systems. The x86_64 pin turned out to be much narrower than that
framing suggests: it came from five hooks, and those have been replaced. This
note records the finding, what is left, and the order of work. eBPF stays an
option for the remaining gap, not the starting point.

## What is architecture-specific

Every hook now probes a kernel function that takes ordinary C arguments and
reads them with `regs_get_kernel_argument()`, which is arch-neutral.

Until #333, five hooks were bound to x86_64. They sat at syscall entry
(`__x64_sys_unlink`, `__x64_sys_unlinkat`, `__x64_sys_rename`,
`__x64_sys_renameat`, `__x64_sys_renameat2`) and read raw registers.

One x86_64 dependency is left in the code. `av_in_unlink_syscall()` and
`av_in_rename_syscall()` in `av/main.c`, which help to notice a path hook that
never fires, read the syscall number from `regs->orig_ax`, use `regs->dx` and
call `in_ia32_syscall()`. They need an arm64 version, or an arch-neutral
helper such as `syscall_get_nr()`, before the module compiles elsewhere.

The `#error` at the top of `main.c` stays because CI does not build this
module for another architecture, and it has not been loaded on one.

## Recommendation

1. **Done in #333: replace the five syscall-entry probes with kprobes on
   `security_path_unlink()`, `security_path_rename()` and
   `security_path_rmdir()`.** The third is needed because `unlinkat()` with
   `AT_REMOVEDIR` never reaches the unlink hook (see below). The build now
   requires `CONFIG_SECURITY_PATH=y`.
2. **Next: port the two syscall checks above and lift the `CONFIG_X86_64`
   guard.** Add an arm64 job to the build matrix so the pin cannot return
   unnoticed, and boot the module on arm64 in CI before calling it supported.
   The separate arm64 port (`keanehatescoding/antivirus_arm64`) already does
   both and can serve as the reference.
3. **Only then decide whether eBPF is needed**, for kernels where
   kprobes are unavailable or unwanted (`CONFIG_KPROBES=n`, lockdown, or
   a policy against out-of-tree modules). That is a separate, larger
   decision and overlaps #177, which has the same BTF and `lsm=`
   prerequisites.

## Coverage gaps of the old probes

This is why step 1 was worth doing on x86_64 too. The syscall-entry probes
saw only one way into the VFS. This was measured before #333 in throwaway VMs
on two kernels: CachyOS 7.4.0-6 (Clang 23, thin LTO) and zen 7.3.11 (GCC 16,
no LTO). The real module was loaded and a file under `.ssh/` was unlinked or
renamed, three rounds per case. "Caught" means the process was killed and the
event logged.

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
  registered but never fired, and nothing reported it. `rm` was still caught
  because it uses `unlinkat()`; `os.unlink()` in Python and coreutils
  `unlink` were not. The likely cause is that thin LTO bypasses the wrapper;
  that was not confirmed.

Kprobes on `security_path_unlink()` and `security_path_rename()` fired for
every successful unlink and rename in the table on both kernels, and on the
Clang kernel the parent directory and file names could be read from their
arguments. The QEMU boot test now runs the unlink and rename routes against
the module.

**Directories.** `unlinkat(AT_REMOVEDIR)` on a sensitive path was
caught by the old probes, but it reaches `security_path_rmdir()`, not
`security_path_unlink()`, hence the third probe. It also covers `rmdir()` and
io_uring directory removal, which were missed before.

## Risks and open questions

- **`CONFIG_SECURITY_PATH`.** Without it, `security_path_unlink()` and
  `security_path_rename()` are inline stubs with no symbol to probe, the
  same failure mode the exec hook already guards against. Mainstream
  distro kernels set it (AppArmor, TOMOYO, Landlock select it), but
  minimal kernels may not, so the build stops with an `#error` that names it.
- **Failing calls.** The syscall probes fired before lookup, so a call that
  failed (`ENOENT`, `EACCES`) still got the process killed. The path hooks
  run after lookup but before the kernel's own permission check on the
  directory. Measured for unlink on the Clang kernel:

  | Failing unlink | Path hook fires |
  | --- | --- |
  | no write permission on the directory (`EACCES`) | yes |
  | sticky directory or immutable file (`EPERM`) | yes |
  | target is a directory (`EISDIR`) | yes |
  | file or parent directory missing (`ENOENT`) | no |
  | no search permission on the directory (`EACCES`) | no |
  | read-only filesystem (`EROFS`) | no |

  Rename matched for the two cases tried: it fires without write permission
  on the directory and does not for a missing source.
- **Atomic context.** The probe handlers are atomic and must not sleep. They
  still build the path of a removed or renamed entry on the spot
  (`av_render_entry()`), because a later rename could change it. The removal
  hooks queue work only if that path is sensitive or the process is in a
  chroot; the rest, including a second look at the path for a chroot, happens
  in the workqueue. A port has to keep that split.
- **Inlining.** As with `security_file_open()` on Clang thin-LTO kernels
  (see the comment above `kr_file_open`), these functions can be
  inlined into the LSM stack. Both unlink and rename hooks fired on the
  thin-LTO kernel tested, but another build may differ, as the silent
  `__x64_sys_unlink` probe showed. That is what the two syscall checks above
  are for: they let the module report a path hook that never fires. A port
  without them would lose that warning, and #261 requires a gap to be
  explicit. The warning has limits: it covers the unlink and rename hooks but
  not `security_path_rmdir()`, it needs the matching `security_inode_*()` probe
  to fire, and it appears only after 16 native (not 32-bit or io_uring) calls
  have gone unseen. Otherwise the only sign of a dead probe is a hit counter
  that stays at zero. The three path hooks and the inode rename probe have one
  (`av_path_unlink_hits`, `av_path_rmdir_hits`, `av_path_rename_hits`,
  `av_inode_rename_hits`, readable as module parameters); the inode unlink
  probe has none.
- **Other arches.** With the `#error` disabled and the two syscall checks
  stubbed out, the module at `aadb24d` builds for arm64 against a full Linux
  6.12.123 build (GCC). Without the stubs, those two functions are the only
  compile errors. That build has not been loaded.

## Validation plan

1. Done: the QEMU boot test covers unlink, rename and directory removal
   through the 64-bit syscalls, io_uring and 32-bit calls on x86_64.
2. Build the module for arm64 in `build-matrix.yml`.
3. Run the same boot test on arm64. There `unlink()`, `rename()` and `rmdir()`
   have no syscall of their own and go through the `*at()` calls, and the
   32-bit route needs an AArch32 binary instead of `int 0x80`.

## Out of scope

The eBPF probe path itself and the BPF LSM fast path (#177). Revisit
both once the module runs on arm64 and the remaining gap is measured.
