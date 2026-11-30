use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::IsolationError;
use crate::kernel::cgroup::CgroupLimits;
use crate::kernel::landlock_rules::LandlockPathRule;
use crate::kernel::namespaces::NamespaceCloneFlags;
use crate::kernel::seccomp::SeccompFilterPlan;
use crate::kvm::vmm::MicroVmConfig;
use crate::policy::{EffectiveSandboxPolicy, NetworkEgressMode, SandboxBackendKind};

/// Lowered, deterministic execution plan produced by an `IsolationBackend` from an
/// `EffectiveSandboxPolicy` and command argument vector.
#[derive(Serialize, Debug, PartialEq, Eq, Clone)]
pub struct SandboxExecutionPlan {
    pub backend: SandboxBackendKind,
    pub argv: Vec<OsString>,
    pub landlock_rules: Vec<LandlockPathRule>,
    pub namespace_flags: Option<NamespaceCloneFlags>,
    pub seccomp_plan: Option<SeccompFilterPlan>,
    pub memlock_bytes: u64,
    pub microvm_config: Option<MicroVmConfig>,
    pub cgroup_limits: Option<CgroupLimits>,
    pub cpu_affinity_mask: Option<u32>,
    pub require_set_ai_thread: bool,
    pub selinux_exec_context: Option<String>,
    pub drop_uid_gid: Option<(u32, u32)>,
    pub working_dir: Option<PathBuf>,
    pub env_overrides: BTreeMap<String, String>,
    pub clear_env: bool,
    pub bind_tcp_ports: Vec<u16>,
    pub connect_tcp_ports: Vec<u16>,
    pub network_mode: NetworkEgressMode,
    pub strict_write_paths: bool,
}

/// Handle to a spawned sandboxed child process or microVM instance.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub struct IsolatedChildHandle {
    pub pid: u32,
    pub backend: SandboxBackendKind,
}

/// Unified trait implemented by both `KernelSandbox` (Landlock, namespaces, cgroupv2, seccomp-BPF)
/// and `HypervisorSandbox` (KVM hardware-virtualized microVM).
pub trait IsolationBackend: Send + Sync {
    /// Return the backend kind (`SandboxBackendKind::Kernel` or `SandboxBackendKind::Hypervisor`).
    fn backend_kind(&self) -> SandboxBackendKind;

    /// Validate that the host architecture, hardware constraints, and policy settings
    /// are compatible with this isolation backend.
    fn validate_host_support(&self, policy: &EffectiveSandboxPolicy) -> Result<(), IsolationError>;

    /// Lower an `EffectiveSandboxPolicy` and command `argv` into a concrete `SandboxExecutionPlan`.
    fn build_execution_plan(
        &self,
        policy: &EffectiveSandboxPolicy,
        argv: &[OsString],
    ) -> Result<SandboxExecutionPlan, IsolationError>;

    /// Execute or instantiate the sandboxed task from a verified `SandboxExecutionPlan`.
    fn spawn_isolated(
        &self,
        plan: &SandboxExecutionPlan,
    ) -> Result<IsolatedChildHandle, IsolationError>;
}
