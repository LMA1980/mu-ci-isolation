use serde::Serialize;

use crate::error::IsolationError;

/// Linux `AUDIT_ARCH_X86_64` constant (`EM_X86_64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
/// Linux `AUDIT_ARCH_AARCH64` constant (`EM_AARCH64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
/// Linux `AUDIT_ARCH_RISCV64` constant (`EM_RISCV | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_RISCV64: u32 = 0xC000_00F3;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

#[cfg(target_os = "linux")]
const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;

/// Classic BPF (`struct sock_filter`) instruction compatible with `SYS_seccomp`.
#[repr(C)]
#[derive(Serialize, Debug, PartialEq, Eq, Clone, Copy)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl SockFilter {
    #[inline]
    const fn stmt(code: u16, k: u32) -> Self {
        Self {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    #[inline]
    const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        Self { code, jt, jf, k }
    }
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockFprog {
    len: libc::c_ushort,
    filter: *const SockFilter,
}

/// A dangerous Linux kernel-surface syscall blocked by `seccomp-bpf` with `-EPERM`.
#[derive(Serialize, Debug, PartialEq, Eq, Clone, Copy)]
pub struct DeniedSyscallEntry {
    pub name: &'static str,
    pub x86_64_nr: i64,
    pub aarch64_nr: i64,
    pub riscv64_nr: i64,
    pub errno: i32,
}

impl DeniedSyscallEntry {
    /// Return the architecture-specific syscall number for `x86_64`, `aarch64`, or `riscv64`/`riscv64gc`.
    pub fn nr_for_arch(&self, arch: &str) -> Option<i64> {
        match normalize_seccomp_arch(arch)? {
            "x86_64" => Some(self.x86_64_nr),
            "aarch64" => Some(self.aarch64_nr),
            "riscv64" => Some(self.riscv64_nr),
            _ => None,
        }
    }
}

/// Complete `seccomp-bpf` and `PR_SET_NO_NEW_PRIVS` enforcement plan for a sandboxed task.
#[derive(Serialize, Debug, PartialEq, Eq, Clone)]
pub struct SeccompFilterPlan {
    pub enforce_no_new_privs: bool,
    pub target_arch: String,
    pub denied_syscalls: Vec<DeniedSyscallEntry>,
}

pub const DENIED_KERNEL_SURFACE_SYSCALLS: [DeniedSyscallEntry; 34] = [
    DeniedSyscallEntry {
        name: "kexec_load",
        x86_64_nr: 246,
        aarch64_nr: 104,
        riscv64_nr: 104,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "kexec_file_load",
        x86_64_nr: 320,
        aarch64_nr: 294,
        riscv64_nr: 294,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "reboot",
        x86_64_nr: 169,
        aarch64_nr: 142,
        riscv64_nr: 142,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "swapon",
        x86_64_nr: 167,
        aarch64_nr: 224,
        riscv64_nr: 224,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "swapoff",
        x86_64_nr: 168,
        aarch64_nr: 225,
        riscv64_nr: 225,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "init_module",
        x86_64_nr: 175,
        aarch64_nr: 105,
        riscv64_nr: 105,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "finit_module",
        x86_64_nr: 313,
        aarch64_nr: 273,
        riscv64_nr: 273,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "delete_module",
        x86_64_nr: 176,
        aarch64_nr: 106,
        riscv64_nr: 106,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "acct",
        x86_64_nr: 163,
        aarch64_nr: 89,
        riscv64_nr: 89,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "bpf",
        x86_64_nr: 321,
        aarch64_nr: 280,
        riscv64_nr: 280,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "perf_event_open",
        x86_64_nr: 298,
        aarch64_nr: 241,
        riscv64_nr: 241,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "ptrace",
        x86_64_nr: 101,
        aarch64_nr: 117,
        riscv64_nr: 117,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "userfaultfd",
        x86_64_nr: 323,
        aarch64_nr: 282,
        riscv64_nr: 282,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "mount",
        x86_64_nr: 165,
        aarch64_nr: 40,
        riscv64_nr: 40,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "umount2",
        x86_64_nr: 166,
        aarch64_nr: 39,
        riscv64_nr: 39,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "pivot_root",
        x86_64_nr: 155,
        aarch64_nr: 41,
        riscv64_nr: 41,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "fsopen",
        x86_64_nr: 430,
        aarch64_nr: 430,
        riscv64_nr: 430,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "fsconfig",
        x86_64_nr: 431,
        aarch64_nr: 431,
        riscv64_nr: 431,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "fsmount",
        x86_64_nr: 432,
        aarch64_nr: 432,
        riscv64_nr: 432,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "move_mount",
        x86_64_nr: 429,
        aarch64_nr: 429,
        riscv64_nr: 429,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "open_tree",
        x86_64_nr: 428,
        aarch64_nr: 428,
        riscv64_nr: 428,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "fspick",
        x86_64_nr: 433,
        aarch64_nr: 433,
        riscv64_nr: 433,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "mount_setattr",
        x86_64_nr: 442,
        aarch64_nr: 442,
        riscv64_nr: 442,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "io_uring_setup",
        x86_64_nr: 425,
        aarch64_nr: 425,
        riscv64_nr: 425,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "io_uring_enter",
        x86_64_nr: 426,
        aarch64_nr: 426,
        riscv64_nr: 426,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "io_uring_register",
        x86_64_nr: 427,
        aarch64_nr: 427,
        riscv64_nr: 427,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "open_by_handle_at",
        x86_64_nr: 304,
        aarch64_nr: 265,
        riscv64_nr: 265,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "keyctl",
        x86_64_nr: 250,
        aarch64_nr: 219,
        riscv64_nr: 219,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "add_key",
        x86_64_nr: 248,
        aarch64_nr: 217,
        riscv64_nr: 217,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "request_key",
        x86_64_nr: 249,
        aarch64_nr: 218,
        riscv64_nr: 218,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "process_vm_readv",
        x86_64_nr: 310,
        aarch64_nr: 270,
        riscv64_nr: 270,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "process_vm_writev",
        x86_64_nr: 311,
        aarch64_nr: 271,
        riscv64_nr: 271,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "unshare",
        x86_64_nr: 272,
        aarch64_nr: 97,
        riscv64_nr: 97,
        errno: libc::EPERM,
    },
    DeniedSyscallEntry {
        name: "setns",
        x86_64_nr: 308,
        aarch64_nr: 268,
        riscv64_nr: 268,
        errno: libc::EPERM,
    },
];

fn normalize_seccomp_arch(arch: &str) -> Option<&'static str> {
    match arch.trim() {
        "x86_64" | "amd64" => Some("x86_64"),
        "aarch64" | "arm64" => Some("aarch64"),
        "riscv64" | "riscv64gc" => Some("riscv64"),
        _ => None,
    }
}

fn audit_arch_for(arch: &str) -> Option<u32> {
    match normalize_seccomp_arch(arch)? {
        "x86_64" => Some(AUDIT_ARCH_X86_64),
        "aarch64" => Some(AUDIT_ARCH_AARCH64),
        "riscv64" => Some(AUDIT_ARCH_RISCV64),
        _ => None,
    }
}

/// Compile a `SeccompFilterPlan` into a Linux classic-BPF (`sock_filter`) program.
///
/// The compiled program:
/// 1. Loads `seccomp_data.arch` (offset `4`) and terminates the process with
///    `SECCOMP_RET_KILL_PROCESS` if it does not match `AUDIT_ARCH_{X86_64,AARCH64,RISCV64}`.
/// 2. Loads `seccomp_data.nr` (offset `0`) and returns `SECCOMP_RET_ERRNO | (errno & 0xFFFF)`
///    for each denied syscall in `plan.denied_syscalls`.
/// 3. Defaults to `SECCOMP_RET_ALLOW`.
pub fn compile_cbpf(plan: &SeccompFilterPlan) -> Result<Vec<SockFilter>, IsolationError> {
    let expected_audit_arch = audit_arch_for(&plan.target_arch).ok_or_else(|| {
        IsolationError::HardwareConstraintViolation {
            field: "arch".to_string(),
            reason: format!(
                "unsupported architecture '{}' for seccomp-bpf filter",
                plan.target_arch
            ),
        }
    })?;

    let mut prog = Vec::with_capacity(5 + plan.denied_syscalls.len() * 2);
    // 0: load seccomp_data.arch (offset 4)
    prog.push(SockFilter::stmt(BPF_LD_W_ABS, 4));
    // 1: if arch == expected, jump over KILL to syscall nr check
    prog.push(SockFilter::jump(BPF_JMP_JEQ_K, expected_audit_arch, 1, 0));
    // 2: kill process on architecture mismatch
    prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));
    // 3: load seccomp_data.nr (offset 0)
    prog.push(SockFilter::stmt(BPF_LD_W_ABS, 0));

    for entry in &plan.denied_syscalls {
        let nr = entry.nr_for_arch(&plan.target_arch).ok_or_else(|| {
            IsolationError::HardwareConstraintViolation {
                field: "arch".to_string(),
                reason: format!(
                    "missing syscall number for '{}' on arch '{}'",
                    entry.name, plan.target_arch
                ),
            }
        })?;
        let nr_u32 = u32::try_from(nr).map_err(|_| {
            IsolationError::SandboxExecutionFailed(format!(
                "invalid negative/overflowing syscall number {nr} for '{}'",
                entry.name
            ))
        })?;
        let errno_u32 = u32::try_from(entry.errno).unwrap_or(libc::EPERM as u32) & 0xFFFF;
        prog.push(SockFilter::jump(BPF_JMP_JEQ_K, nr_u32, 0, 1));
        prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_ERRNO | errno_u32));
    }

    prog.push(SockFilter::stmt(BPF_RET_K, SECCOMP_RET_ALLOW));

    if prog.len() > usize::from(u16::MAX) {
        return Err(IsolationError::SandboxExecutionFailed(
            "compiled seccomp-bpf program exceeds u16 instruction count".to_string(),
        ));
    }

    Ok(prog)
}

/// Enforce `PR_SET_NO_NEW_PRIVS` (when enabled) and install the compiled `seccomp-bpf` filter
/// via `SYS_seccomp(SECCOMP_SET_MODE_FILTER, 0, &fprog)` on Linux.
pub fn apply_plan(plan: &SeccompFilterPlan) -> Result<(), IsolationError> {
    let prog = compile_cbpf(plan)?;
    apply_compiled_cbpf(plan.enforce_no_new_privs, &prog)
}

pub(crate) fn apply_compiled_cbpf(
    enforce_no_new_privs: bool,
    prog: &[SockFilter],
) -> Result<(), IsolationError> {
    if enforce_no_new_privs {
        SeccompFilterBuilder::enforce_no_new_privs()?;
    }

    #[cfg(target_os = "linux")]
    {
        let len = libc::c_ushort::try_from(prog.len()).map_err(|_| {
            IsolationError::SandboxExecutionFailed(
                "seccomp filter length exceeds c_ushort".to_string(),
            )
        })?;
        let fprog = SockFprog {
            len,
            filter: prog.as_ptr(),
        };
        // SAFETY: `SYS_seccomp(SECCOMP_SET_MODE_FILTER, 0, &fprog)` is invoked with a valid
        // stack `SockFprog` pointing to a static/caller-owned slice of `SockFilter`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                0 as libc::c_ulong,
                (&raw const fprog).cast::<libc::c_void>(),
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(IsolationError::SandboxExecutionFailed(format!(
                "seccomp(SECCOMP_SET_MODE_FILTER) failed: {err}"
            )));
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = prog;
    }

    Ok(())
}

/// Builder and enforcer for `PR_SET_NO_NEW_PRIVS` and `seccomp-bpf` system call filtering.
pub struct SeccompFilterBuilder;

impl SeccompFilterBuilder {
    /// Build the canonical 34-syscall kernel-surface denylist plan for `x86_64`, `aarch64`, or `riscv64`.
    pub fn build_plan(arch: &str) -> Result<SeccompFilterPlan, IsolationError> {
        let Some(canonical_arch) = normalize_seccomp_arch(arch) else {
            return Err(IsolationError::HardwareConstraintViolation {
                field: "arch".to_string(),
                reason: format!(
                    "unsupported architecture '{arch}' for seccomp-bpf filter; expected 'x86_64', 'aarch64'/'arm64', or 'riscv64'/'riscv64gc'"
                ),
            });
        };

        Ok(SeccompFilterPlan {
            enforce_no_new_privs: true,
            target_arch: canonical_arch.to_string(),
            denied_syscalls: DENIED_KERNEL_SURFACE_SYSCALLS.to_vec(),
        })
    }

    /// Enforce `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` on the calling thread on Linux.
    /// On non-Linux hosts, returns `Ok(())`.
    pub fn enforce_no_new_privs() -> Result<(), IsolationError> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` is memory-safe and takes only integer arguments.
            let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err(IsolationError::SandboxExecutionFailed(format!(
                    "prctl(PR_SET_NO_NEW_PRIVS, 1) failed: {err}"
                )));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_seccomp_build_plan_for_x86_64_aarch64_and_riscv64() {
        for (input, expected) in [
            ("x86_64", "x86_64"),
            ("amd64", "x86_64"),
            ("aarch64", "aarch64"),
            ("arm64", "aarch64"),
            ("riscv64", "riscv64"),
            ("riscv64gc", "riscv64"),
        ] {
            let plan = SeccompFilterBuilder::build_plan(input).expect("supported arch");
            assert!(plan.enforce_no_new_privs);
            assert_eq!(plan.target_arch, expected);
            assert_eq!(plan.denied_syscalls.len(), 34);

            for entry in &plan.denied_syscalls {
                assert_eq!(entry.errno, libc::EPERM);
                assert!(entry.nr_for_arch(expected).unwrap() > 0);
            }
        }
    }

    #[test]
    fn test_compile_cbpf_verifies_arch_check_errno_and_allow() {
        for (arch, audit) in [
            ("x86_64", AUDIT_ARCH_X86_64),
            ("aarch64", AUDIT_ARCH_AARCH64),
            ("riscv64gc", AUDIT_ARCH_RISCV64),
        ] {
            let plan = SeccompFilterBuilder::build_plan(arch).unwrap();
            let prog = compile_cbpf(&plan).expect("compile cBPF");
            assert_eq!(prog.len(), 4 + 34 * 2 + 1);
            assert_eq!(prog[0], SockFilter::stmt(BPF_LD_W_ABS, 4));
            assert_eq!(prog[1], SockFilter::jump(BPF_JMP_JEQ_K, audit, 1, 0));
            assert_eq!(
                prog[2],
                SockFilter::stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS)
            );
            assert_eq!(prog[3], SockFilter::stmt(BPF_LD_W_ABS, 0));
            assert_eq!(
                *prog.last().unwrap(),
                SockFilter::stmt(BPF_RET_K, SECCOMP_RET_ALLOW)
            );
        }
    }

    #[test]
    fn test_seccomp_rejects_unknown_arch() {
        let err = SeccompFilterBuilder::build_plan("mips64").unwrap_err();
        assert!(matches!(
            err,
            IsolationError::HardwareConstraintViolation { ref field, .. } if field == "arch"
        ));
    }
}
