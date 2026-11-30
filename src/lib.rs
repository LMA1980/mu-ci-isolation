//! 3-layer monotonic privilege attenuation and dual-backend KernelSandbox/HypervisorSandbox engine.

pub mod backend;
pub mod error;
pub mod kernel;
pub mod kvm;
pub mod policy;

pub use backend::{IsolatedChildHandle, IsolationBackend, SandboxExecutionPlan};
pub use error::IsolationError;
pub use kernel::{
    apply_cpu_affinity, apply_daemon_self_sandbox, apply_rlimit_memlock, apply_rlimit_nproc,
    apply_seccomp_plan, compile_cbpf, detect_host_mac_posture, format_cpuset_cpus,
    register_ai_thread_if_present, validate_memlock_limit, CgroupEnforcementMode, CgroupLease,
    CgroupLimits, CgroupV2Isolator, DaemonSandboxReport, DaemonSandboxSpec, DeniedSyscallEntry,
    HostMacPosture, IsolatedChildProcess, KernelSandbox, LandlockApplyOptions,
    LandlockEnforcementStatus, LandlockPathRule, LandlockRuleBuilder, NamespaceCloneFlags,
    NamespaceIsolator, SandboxStdioConfig, SandboxStdioMode, SeccompFilterBuilder,
    SeccompFilterPlan, SelinuxEnforcer, SockFilter, TmpfsMountSpec, ACCESS_EXECUTE,
    ACCESS_IOCTL_DEV, ACCESS_MAKE_DIR, ACCESS_MAKE_FIFO, ACCESS_MAKE_REG, ACCESS_MAKE_SOCK,
    ACCESS_MAKE_SYM, ACCESS_READ_DIR, ACCESS_READ_FILE, ACCESS_REFER, ACCESS_REMOVE_DIR,
    ACCESS_REMOVE_FILE, ACCESS_TRUNCATE, ACCESS_WRITE_FILE, AUDIT_ARCH_AARCH64, AUDIT_ARCH_RISCV64,
    AUDIT_ARCH_X86_64, CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID,
    CLONE_NEWUSER, CLONE_NEWUTS, DEFAULT_CGROUP_V2_ROOT, DEFAULT_ISOLATION_SLICE,
    DEFAULT_PROC_SELF_CGROUP_PATH, DEFAULT_SET_AI_THREAD_PATH, DENIED_KERNEL_SURFACE_SYSCALLS,
    EXEC_ACCESS, K3_CLUSTER0_X100_MASK, K3_CLUSTER1_A100_MASK, READ_ACCESS, WRITE_ACCESS,
};
pub use kvm::{
    probe_kvm_device, HypervisorSandbox, MicroVmConfig, VirtioFsMount, DEFAULT_KVM_DEVICE_PATH,
};
pub use policy::{
    cidr_contains, host_core_mask, ipv4_prefix_mask, ipv6_prefix_mask, normalize_clean_path,
    parse_cidr, parse_ipv4_cidr, parse_ipv6_cidr, resolve_canonical_or_ancestor,
    resolve_effective_policy, DesiredProfileConfig, DesiredSecurityFile, EffectiveSandboxPolicy,
    HostCeilingConfig, NetworkEgressMode, ParsedCidr, SandboxBackendKind, TaskSandboxConfig,
    MAX_K3_MEMLOCK_KB,
};

pub mod prelude {
    pub use crate::backend::{IsolatedChildHandle, IsolationBackend, SandboxExecutionPlan};
    pub use crate::error::IsolationError;
    pub use crate::kernel::{
        apply_cpu_affinity, apply_daemon_self_sandbox, apply_rlimit_memlock, apply_rlimit_nproc,
        apply_seccomp_plan, detect_host_mac_posture, register_ai_thread_if_present,
        validate_memlock_limit, CgroupEnforcementMode, CgroupLease, CgroupLimits, CgroupV2Isolator,
        DaemonSandboxReport, DaemonSandboxSpec, DeniedSyscallEntry, HostMacPosture,
        IsolatedChildProcess, KernelSandbox, LandlockApplyOptions, LandlockEnforcementStatus,
        LandlockPathRule, LandlockRuleBuilder, NamespaceCloneFlags, NamespaceIsolator,
        SandboxStdioConfig, SandboxStdioMode, SeccompFilterBuilder, SeccompFilterPlan,
        SelinuxEnforcer, TmpfsMountSpec, DEFAULT_SET_AI_THREAD_PATH, EXEC_ACCESS,
        K3_CLUSTER0_X100_MASK, K3_CLUSTER1_A100_MASK, READ_ACCESS, WRITE_ACCESS,
    };
    pub use crate::kvm::{
        probe_kvm_device, HypervisorSandbox, MicroVmConfig, VirtioFsMount, DEFAULT_KVM_DEVICE_PATH,
    };
    pub use crate::policy::{
        resolve_effective_policy, DesiredProfileConfig, DesiredSecurityFile,
        EffectiveSandboxPolicy, HostCeilingConfig, NetworkEgressMode, ParsedCidr,
        SandboxBackendKind, TaskSandboxConfig, MAX_K3_MEMLOCK_KB,
    };
}
