use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::backend::{IsolatedChildHandle, IsolationBackend, SandboxExecutionPlan};
use crate::error::IsolationError;
use crate::kernel::cgroup::CgroupLimits;
use crate::kernel::k3_hw::{validate_memlock_limit, K3_CLUSTER0_X100_MASK, K3_CLUSTER1_A100_MASK};
use crate::kernel::landlock_rules::LandlockRuleBuilder;
use crate::kernel::seccomp::SeccompFilterBuilder;
use crate::policy::{normalize_clean_path, EffectiveSandboxPolicy, SandboxBackendKind};

/// Default character device path for the Linux KVM hypervisor (`/dev/kvm`).
pub const DEFAULT_KVM_DEVICE_PATH: &str = "/dev/kvm";

#[cfg(target_os = "linux")]
const KVM_GET_API_VERSION: libc::c_ulong = 0xAE00;
#[cfg(target_os = "linux")]
const KVM_API_VERSION: libc::c_int = 12;

/// A virtio-fs directory share attached to a `HypervisorSandbox` microVM.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub struct VirtioFsMount {
    pub tag: String,
    pub host_path: PathBuf,
    pub read_only: bool,
}

/// Default `virtiofsd` binary name/path for KVM microVM directory shares.
pub const DEFAULT_VIRTIOFSD_BIN: &str = "virtiofsd";

/// Multi-architecture (`x86_64` VT-x, `aarch64` virtualization, and RISC-V `H`-extension)
/// KVM microVM configuration.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub struct MicroVmConfig {
    pub arch: String,
    pub kvm_device_path: PathBuf,
    pub vcpu_count: u32,
    pub vcpu_affinity_mask: Option<u32>,
    pub memory_size_mb: u64,
    pub memlock_bytes: u64,
    pub virtio_fs_mounts: Vec<VirtioFsMount>,
}

/// Probe whether the KVM device node (`/dev/kvm` or a custom path) is usable on Linux
/// by opening it with `O_RDWR | O_CLOEXEC` and verifying `ioctl(KVM_GET_API_VERSION) == 12`
/// (`0xAE00`). Always returns `false` on non-Linux hosts or regular files.
pub fn probe_kvm_device(kvm_path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::fs::OpenOptions;
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;

        let Ok(file) = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(kvm_path)
        else {
            return false;
        };
        // SAFETY: `ioctl(fd, KVM_GET_API_VERSION, 0)` takes no pointer argument and returns the KVM API version.
        let version = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                KVM_GET_API_VERSION as _,
                0 as libc::c_ulong,
            )
        };
        version == KVM_API_VERSION
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = kvm_path;
        false
    }
}

/// Return the canonical QEMU system emulator binary name for `arch`.
pub fn qemu_binary_for_arch(arch: &str) -> Result<&'static str, IsolationError> {
    match arch.trim() {
        "x86_64" | "amd64" => Ok("qemu-system-x86_64"),
        "riscv64" | "riscv64gc" => Ok("qemu-system-riscv64"),
        "aarch64" | "arm64" => Ok("qemu-system-aarch64"),
        other => Err(IsolationError::HardwareConstraintViolation {
            field: "arch".to_string(),
            reason: format!(
                "unsupported QEMU KVM architecture '{other}'; expected 'x86_64', 'aarch64'/'arm64', or 'riscv64'/'riscv64gc'"
            ),
        }),
    }
}

/// Build `virtiofsd` CLI arguments enforcing `--sandbox namespace` for a [`VirtioFsMount`].
pub fn build_virtiofsd_args(mount: &VirtioFsMount, socket_path: &Path) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("--socket-path"),
        socket_path.as_os_str().to_os_string(),
        OsString::from("--shared-dir"),
        mount.host_path.as_os_str().to_os_string(),
        OsString::from("--sandbox"),
        OsString::from("namespace"),
    ];
    if mount.read_only {
        args.push(OsString::from("--readonly"));
    }
    args
}

/// Build `qemu-system-{x86_64,riscv64,aarch64}` arguments for a [`MicroVmConfig`].
///
/// - `x86_64`: `-M microvm,accel=kvm`
/// - `aarch64`: `-M virt,accel=kvm,gic-version=2`
/// - `riscv64`: `-M virt,accel=kvm` (pinned to Cluster 0 `X100` `0x00FF` in `pre_exec`)
pub fn build_qemu_args(
    cfg: &MicroVmConfig,
    virtiofs_sockets: &[(VirtioFsMount, PathBuf)],
) -> Result<Vec<OsString>, IsolationError> {
    let machine_arg = match cfg.arch.trim() {
        "x86_64" | "amd64" => "microvm,accel=kvm",
        "aarch64" | "arm64" => "virt,accel=kvm,gic-version=2",
        "riscv64" | "riscv64gc" => "virt,accel=kvm",
        other => {
            return Err(IsolationError::HardwareConstraintViolation {
                field: "arch".to_string(),
                reason: format!("unsupported QEMU machine architecture '{other}'"),
            });
        }
    };

    let mut args: Vec<OsString> = vec![
        OsString::from("-M"),
        OsString::from(machine_arg),
        OsString::from("-smp"),
        OsString::from(cfg.vcpu_count.max(1).to_string()),
        OsString::from("-m"),
        OsString::from(format!("{}M", cfg.memory_size_mb.max(1))),
        OsString::from("-nographic"),
        OsString::from("-nodefaults"),
        OsString::from("-no-reboot"),
    ];

    if !virtiofs_sockets.is_empty() {
        args.push(OsString::from("-object"));
        args.push(OsString::from(format!(
            "memory-backend-memfd,id=mem,size={}M,share=on",
            cfg.memory_size_mb.max(1)
        )));
        args.push(OsString::from("-numa"));
        args.push(OsString::from("node,memdev=mem"));

        let is_microvm = matches!(cfg.arch.trim(), "x86_64" | "amd64");
        let fs_dev = if is_microvm {
            "vhost-user-fs-device"
        } else {
            "vhost-user-fs-pci"
        };

        for (mount, sock_path) in virtiofs_sockets {
            let chardev_id = format!("char{}", mount.tag);
            args.push(OsString::from("-chardev"));
            args.push(OsString::from(format!(
                "socket,id={chardev_id},path={}",
                sock_path.display()
            )));
            args.push(OsString::from("-device"));
            args.push(OsString::from(format!(
                "{fs_dev},queue-size=1024,chardev={chardev_id},tag={}",
                mount.tag
            )));
        }
    }

    Ok(args)
}

/// Hardware-virtualized KVM microVM isolation backend (`x86_64` Intel VT-x / AMD-V and
/// SpacemiT K3 RISC-V `H`-extension on Cluster 0 `X100` cores `0–7`).
#[derive(Debug, Clone)]
pub struct HypervisorSandbox {
    pub kvm_device_path: PathBuf,
    pub vmm_binary: Option<PathBuf>,
}

impl Default for HypervisorSandbox {
    fn default() -> Self {
        Self::new()
    }
}

impl HypervisorSandbox {
    /// Construct a `HypervisorSandbox` using `/dev/kvm` with no VMM runtime binary configured.
    pub fn new() -> Self {
        Self {
            kvm_device_path: PathBuf::from(DEFAULT_KVM_DEVICE_PATH),
            vmm_binary: None,
        }
    }

    /// Construct a `HypervisorSandbox` with a custom KVM device path (for testing).
    pub fn with_kvm_path(path: impl Into<PathBuf>) -> Self {
        Self {
            kvm_device_path: path.into(),
            vmm_binary: None,
        }
    }

    /// Configure an external microVM VMM runtime binary (e.g. `cloud-hypervisor` or `qemu-system-*`).
    pub fn with_vmm_binary(mut self, vmm_binary: impl Into<PathBuf>) -> Self {
        self.vmm_binary = Some(vmm_binary.into());
        self
    }

    /// Build virtio-fs mounts from `policy`, keeping parent directories read-only when only
    /// child subdirectories are granted write access (never elevating a parent RO share to RW).
    pub fn build_virtio_fs_mounts(
        policy: &EffectiveSandboxPolicy,
    ) -> Result<Vec<VirtioFsMount>, IsolationError> {
        let mut ro_paths: BTreeSet<PathBuf> = BTreeSet::new();
        let mut rw_paths: BTreeSet<PathBuf> = BTreeSet::new();

        for read_path in &policy.read_paths {
            let clean = normalize_clean_path(read_path).ok_or_else(|| {
                IsolationError::SandboxExecutionFailed(format!(
                    "invalid virtio-fs read_path '{}'",
                    read_path.display()
                ))
            })?;
            ro_paths.insert(clean);
        }

        for exec_path in &policy.exec_paths {
            let clean = normalize_clean_path(exec_path).ok_or_else(|| {
                IsolationError::SandboxExecutionFailed(format!(
                    "invalid virtio-fs exec_path '{}'",
                    exec_path.display()
                ))
            })?;
            ro_paths.insert(clean);
        }

        for write_path in &policy.write_paths {
            let clean = normalize_clean_path(write_path).ok_or_else(|| {
                IsolationError::SandboxExecutionFailed(format!(
                    "invalid virtio-fs write_path '{}'",
                    write_path.display()
                ))
            })?;
            rw_paths.insert(clean);
        }

        // Preserve parent RO entries whenever a child subdir is RW; only mark an exact path RW
        // if that exact path is requested in `write_paths` and does not share an exact RO path
        // that has distinct RW children? Wait: if exact same path is in both `read_paths` and
        // `write_paths`, that exact path must be writable (`read_only = false`), whereas if a
        // parent `/ws` is in `read_paths` and only child `/ws/target` is in `write_paths`, `/ws`
        // stays `read_only = true` and `/ws/target` is mounted separately with `read_only = false`.
        let mut mounts_map: BTreeMap<PathBuf, bool> = BTreeMap::new();
        for p in &ro_paths {
            mounts_map.insert(p.clone(), true);
        }
        for p in &rw_paths {
            mounts_map.insert(p.clone(), false);
        }

        // Ensure no parent RO mount was accidentally promoted to RW unless explicitly in `rw_paths`.
        for (path, read_only) in &mut mounts_map {
            if !rw_paths.contains(path) {
                *read_only = true;
            }
        }

        let mounts = mounts_map
            .into_iter()
            .enumerate()
            .map(|(idx, (host_path, read_only))| VirtioFsMount {
                tag: format!("virtiofs{idx}"),
                host_path,
                read_only,
            })
            .collect();

        Ok(mounts)
    }
}

impl IsolationBackend for HypervisorSandbox {
    fn backend_kind(&self) -> SandboxBackendKind {
        SandboxBackendKind::Hypervisor
    }

    fn validate_host_support(&self, policy: &EffectiveSandboxPolicy) -> Result<(), IsolationError> {
        if policy.backend != SandboxBackendKind::Hypervisor {
            return Err(IsolationError::UnsupportedBackend {
                requested: format!("{:?}", policy.backend),
                reason: "HypervisorSandbox only supports SandboxBackendKind::Hypervisor"
                    .to_string(),
            });
        }

        validate_memlock_limit(policy.memlock_limit_kb)?;

        if policy.max_cpu_cores == 0 {
            return Err(IsolationError::HardwareConstraintViolation {
                field: "max_cpu_cores".to_string(),
                reason: "max_cpu_cores must be greater than 0 for KVM microVM".to_string(),
            });
        }

        if policy.max_memory_mb == 0 {
            return Err(IsolationError::HardwareConstraintViolation {
                field: "max_memory_mb".to_string(),
                reason: "max_memory_mb must be greater than 0 for KVM microVM".to_string(),
            });
        }

        if policy.require_set_ai_thread {
            return Err(IsolationError::HardwareConstraintViolation {
                field: "require_set_ai_thread".to_string(),
                reason: "SpacemiT K3 /proc/set_ai_thread and Cluster 1 (A100) matrix threads require bare-metal KernelSandbox and cannot be used inside a HypervisorSandbox microVM".to_string(),
            });
        }

        match policy.arch.trim() {
            "riscv64" | "riscv64gc" => {
                if let Some(mask) = policy.cpu_affinity_mask {
                    if mask == 0 {
                        return Err(IsolationError::HardwareConstraintViolation {
                            field: "cpu_affinity_mask".to_string(),
                            reason: "cpu_affinity_mask must not be 0".to_string(),
                        });
                    }
                    if (mask & K3_CLUSTER1_A100_MASK) != 0 || (mask & !K3_CLUSTER0_X100_MASK) != 0 {
                        return Err(IsolationError::HardwareConstraintViolation {
                            field: "cpu_affinity_mask".to_string(),
                            reason: format!(
                                "RISC-V Hypervisor (H) extension on SpacemiT K3 is only supported on Cluster 0 (X100, cores 0-7, mask 0x00FF); requested mask {mask:#06x} includes non-X100 cores"
                            ),
                        });
                    }
                }
            }
            "x86_64" | "amd64" | "aarch64" | "arm64" => {
                if policy.cpu_affinity_mask == Some(0) {
                    return Err(IsolationError::HardwareConstraintViolation {
                        field: "cpu_affinity_mask".to_string(),
                        reason: "cpu_affinity_mask must not be 0".to_string(),
                    });
                }
            }
            other => {
                return Err(IsolationError::HardwareConstraintViolation {
                    field: "arch".to_string(),
                    reason: format!(
                        "unsupported KVM microVM architecture '{other}'; expected 'x86_64', 'aarch64'/'arm64', or 'riscv64'/'riscv64gc'"
                    ),
                });
            }
        }

        Ok(())
    }

    fn build_execution_plan(
        &self,
        policy: &EffectiveSandboxPolicy,
        argv: &[OsString],
    ) -> Result<SandboxExecutionPlan, IsolationError> {
        self.validate_host_support(policy)?;

        if argv.is_empty() || argv[0].is_empty() {
            return Err(IsolationError::SandboxExecutionFailed(
                "cannot build HypervisorSandbox execution plan for empty command argv".to_string(),
            ));
        }

        let memlock_bytes = validate_memlock_limit(policy.memlock_limit_kb)?;
        let landlock_rules = LandlockRuleBuilder::build_rules(policy)?;
        let seccomp_plan = SeccompFilterBuilder::build_plan(&policy.arch)?;
        let virtio_fs_mounts = Self::build_virtio_fs_mounts(policy)?;

        let arch_trimmed = policy.arch.trim();
        let is_riscv = matches!(arch_trimmed, "riscv64" | "riscv64gc");
        let is_aarch64 = matches!(arch_trimmed, "aarch64" | "arm64");
        let vcpu_affinity_mask = if is_riscv {
            Some(policy.cpu_affinity_mask.unwrap_or(K3_CLUSTER0_X100_MASK))
        } else {
            policy.cpu_affinity_mask
        };

        let vcpu_count = match vcpu_affinity_mask {
            Some(mask) => mask.count_ones().min(policy.max_cpu_cores).max(1),
            None => policy.max_cpu_cores.max(1),
        };

        let canonical_arch = if is_riscv {
            "riscv64"
        } else if is_aarch64 {
            "aarch64"
        } else {
            "x86_64"
        }
        .to_string();

        let microvm_config = MicroVmConfig {
            arch: canonical_arch,
            kvm_device_path: self.kvm_device_path.clone(),
            vcpu_count,
            vcpu_affinity_mask,
            memory_size_mb: policy.max_memory_mb,
            memlock_bytes,
            virtio_fs_mounts,
        };

        let cgroup_limits = Some(CgroupLimits {
            max_pids: policy.max_pids,
            max_memory_bytes: policy.max_memory_mb.saturating_mul(1024 * 1024),
            memory_swap_max_bytes: Some(0),
            max_cpu_cores: policy.max_cpu_cores,
            cpuset_mask: vcpu_affinity_mask,
            kill_on_drop: true,
        });

        Ok(SandboxExecutionPlan {
            backend: SandboxBackendKind::Hypervisor,
            argv: argv.to_vec(),
            landlock_rules,
            namespace_flags: None,
            seccomp_plan: Some(seccomp_plan),
            memlock_bytes,
            microvm_config: Some(microvm_config),
            cgroup_limits,
            cpu_affinity_mask: vcpu_affinity_mask,
            require_set_ai_thread: false,
            selinux_exec_context: policy.selinux_exec_context.clone(),
            drop_uid_gid: None,
            working_dir: None,
            env_overrides: BTreeMap::new(),
            clear_env: false,
            bind_tcp_ports: policy.bind_tcp_ports.clone(),
            connect_tcp_ports: policy.connect_tcp_ports.clone(),
            network_mode: policy.network_mode.clone(),
            strict_write_paths: policy.strict_write_paths,
        })
    }

    fn spawn_isolated(
        &self,
        plan: &SandboxExecutionPlan,
    ) -> Result<IsolatedChildHandle, IsolationError> {
        if plan.backend != SandboxBackendKind::Hypervisor {
            return Err(IsolationError::UnsupportedBackend {
                requested: format!("{:?}", plan.backend),
                reason: "HypervisorSandbox cannot spawn a non-Hypervisor execution plan"
                    .to_string(),
            });
        }

        if plan.argv.is_empty() || plan.argv[0].is_empty() {
            return Err(IsolationError::SandboxExecutionFailed(
                "HypervisorSandbox cannot spawn empty argv".to_string(),
            ));
        }

        let Some(ref vm_cfg) = plan.microvm_config else {
            return Err(IsolationError::SandboxExecutionFailed(
                "HypervisorSandbox execution plan is missing microvm_config".to_string(),
            ));
        };

        validate_memlock_limit(plan.memlock_bytes / 1024)?;

        if !probe_kvm_device(&vm_cfg.kvm_device_path) {
            return Err(IsolationError::UnsupportedBackend {
                requested: "Hypervisor".to_string(),
                reason: format!(
                    "KVM device '{}' is not available or KVM_GET_API_VERSION failed on this host",
                    vm_cfg.kvm_device_path.display()
                ),
            });
        }

        let Some(ref vmm_bin) = self.vmm_binary else {
            return Err(IsolationError::UnsupportedBackend {
                requested: "Hypervisor".to_string(),
                reason: "no KVM microVM VMM runtime binary is configured on HypervisorSandbox"
                    .to_string(),
            });
        };

        if !vmm_bin.exists() {
            return Err(IsolationError::UnsupportedBackend {
                requested: "Hypervisor".to_string(),
                reason: format!(
                    "configured VMM runtime binary '{}' does not exist",
                    vmm_bin.display()
                ),
            });
        }

        let is_qemu_bin = vmm_bin
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.starts_with("qemu-system-"))
            .unwrap_or(false);

        let child = if is_qemu_bin {
            let mut virtiofs_children: Vec<std::process::Child> = Vec::new();
            let mut virtiofs_sockets: Vec<(VirtioFsMount, PathBuf)> = Vec::new();
            let run_id = std::process::id();
            let sock_dir = std::env::temp_dir().join(format!("mu-kvm-{run_id}"));
            if !vm_cfg.virtio_fs_mounts.is_empty() {
                std::fs::create_dir_all(&sock_dir)?;
            }

            for mount in &vm_cfg.virtio_fs_mounts {
                let sock_path = sock_dir.join(format!("{}.sock", mount.tag));
                let _ = std::fs::remove_file(&sock_path);
                let args = build_virtiofsd_args(mount, &sock_path);
                match Command::new(DEFAULT_VIRTIOFSD_BIN).args(&args).spawn() {
                    Ok(fs_child) => {
                        virtiofs_children.push(fs_child);
                        virtiofs_sockets.push((mount.clone(), sock_path));
                    }
                    Err(err) => {
                        for mut ch in virtiofs_children {
                            let _ = ch.kill();
                            let _ = ch.wait();
                        }
                        return Err(IsolationError::SandboxExecutionFailed(format!(
                            "failed to spawn virtiofsd for mount '{}': {err}",
                            mount.tag
                        )));
                    }
                }
            }

            let qemu_args = match build_qemu_args(vm_cfg, &virtiofs_sockets) {
                Ok(args) => args,
                Err(err) => {
                    for mut ch in virtiofs_children {
                        let _ = ch.kill();
                        let _ = ch.wait();
                    }
                    return Err(err);
                }
            };

            let mut cmd = Command::new(vmm_bin);
            cmd.args(&qemu_args);

            #[cfg(target_os = "linux")]
            {
                use std::os::unix::process::CommandExt;
                let memlock_kb = plan.memlock_bytes / 1024;
                let affinity = if matches!(vm_cfg.arch.as_str(), "riscv64" | "riscv64gc") {
                    Some(vm_cfg.vcpu_affinity_mask.unwrap_or(K3_CLUSTER0_X100_MASK))
                } else {
                    vm_cfg.vcpu_affinity_mask
                };
                // SAFETY: pre_exec applies bounded RLIMIT_MEMLOCK and optional CPU affinity (X100 0x00FF on riscv64).
                unsafe {
                    cmd.pre_exec(move || {
                        crate::kernel::k3_hw::apply_rlimit_memlock(memlock_kb)
                            .map_err(std::io::Error::other)?;
                        if let Some(mask) = affinity {
                            crate::kernel::k3_hw::apply_cpu_affinity(mask)
                                .map_err(std::io::Error::other)?;
                        }
                        Ok(())
                    });
                }
            }

            match cmd.spawn() {
                Ok(child) => child,
                Err(err) => {
                    for mut ch in virtiofs_children {
                        let _ = ch.kill();
                        let _ = ch.wait();
                    }
                    return Err(IsolationError::Io(err));
                }
            }
        } else {
            let cfg_json = serde_json::to_string(vm_cfg).map_err(|e| {
                IsolationError::SandboxExecutionFailed(format!(
                    "failed to serialize MicroVmConfig: {e}"
                ))
            })?;

            Command::new(vmm_bin)
                .env("MU_CI_ISOLATION_MICROVM_CONFIG", cfg_json)
                .args(&plan.argv)
                .spawn()?
        };

        Ok(IsolatedChildHandle {
            pid: child.id(),
            backend: SandboxBackendKind::Hypervisor,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{NetworkEgressMode, MAX_K3_MEMLOCK_KB};
    use tempfile::NamedTempFile;

    fn sample_hypervisor_policy(arch: &str) -> EffectiveSandboxPolicy {
        EffectiveSandboxPolicy {
            node_id: if arch.starts_with("riscv64") {
                "worker-riscv64".to_string()
            } else {
                "node-a".to_string()
            },
            arch: arch.to_string(),
            backend: SandboxBackendKind::Hypervisor,
            read_paths: vec![PathBuf::from("/usr"), PathBuf::from("/lib")],
            write_paths: vec![PathBuf::from("/var/lib/action-runner/workspaces/job1")],
            exec_paths: vec![PathBuf::from("/usr/bin")],
            network_mode: NetworkEgressMode::Offline,
            memlock_limit_kb: 2_097_152,
            max_pids: 128,
            max_memory_mb: 4096,
            max_cpu_cores: 8,
            cpu_affinity_mask: None,
            require_set_ai_thread: false,
            bind_tcp_ports: vec![],
            connect_tcp_ports: vec![],
            selinux_exec_context: None,
            strict_write_paths: false,
        }
    }

    #[test]
    fn test_riscv64_hypervisor_defaults_to_cluster0_x100_and_rejects_cluster1_a100() {
        let sandbox = HypervisorSandbox::new();
        let policy = sample_hypervisor_policy("riscv64gc");
        let argv = vec![OsString::from("/usr/bin/cargo"), OsString::from("test")];

        let plan = sandbox
            .build_execution_plan(&policy, &argv)
            .expect("riscv64 hypervisor plan should succeed on Cluster 0");
        let vm = plan.microvm_config.expect("microvm_config present");
        assert_eq!(vm.arch, "riscv64");
        assert_eq!(vm.vcpu_affinity_mask, Some(K3_CLUSTER0_X100_MASK));
        assert_eq!(vm.vcpu_count, 8);
        assert_eq!(vm.memory_size_mb, 4096);

        // Reject Cluster 1 (A100, 0xFF00) affinity on riscv64 HypervisorSandbox
        let mut bad_cluster = policy.clone();
        bad_cluster.cpu_affinity_mask = Some(0x0100);
        let err = sandbox.validate_host_support(&bad_cluster).unwrap_err();
        assert!(matches!(
            err,
            IsolationError::HardwareConstraintViolation { ref field, .. } if field == "cpu_affinity_mask"
        ));

        // Reject require_set_ai_thread = true on HypervisorSandbox
        let mut bad_ai = policy;
        bad_ai.require_set_ai_thread = true;
        let err = sandbox.validate_host_support(&bad_ai).unwrap_err();
        assert!(matches!(
            err,
            IsolationError::HardwareConstraintViolation { ref field, .. } if field == "require_set_ai_thread"
        ));
    }

    #[test]
    fn test_virtio_fs_mounts_keep_parent_ro_when_child_is_rw() {
        let mut policy = sample_hypervisor_policy("x86_64");
        policy.read_paths = vec![PathBuf::from("/var/lib/ws")];
        policy.write_paths = vec![PathBuf::from("/var/lib/ws/target")];
        policy.exec_paths = vec![];

        let mounts = HypervisorSandbox::build_virtio_fs_mounts(&policy).unwrap();
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0].host_path, PathBuf::from("/var/lib/ws"));
        assert!(mounts[0].read_only);
        assert_eq!(mounts[1].host_path, PathBuf::from("/var/lib/ws/target"));
        assert!(!mounts[1].read_only);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_x86_64_hypervisor_plan_and_fail_closed_spawn_without_vmm_or_kvm() {
        let regular_file = NamedTempFile::new().expect("create regular file");
        // A regular file is not a /dev/kvm char device, so KVM_GET_API_VERSION probe fails cleanly
        assert!(!probe_kvm_device(regular_file.path()));

        let sandbox = HypervisorSandbox::with_kvm_path(regular_file.path());
        let mut policy = sample_hypervisor_policy("x86_64");
        policy.max_cpu_cores = 4;
        policy.max_memory_mb = 8192;
        policy.memlock_limit_kb = MAX_K3_MEMLOCK_KB;

        let argv = vec![OsString::from("/usr/bin/env")];
        let plan = sandbox
            .build_execution_plan(&policy, &argv)
            .expect("x86_64 hypervisor plan");
        let vm = plan.microvm_config.as_ref().unwrap();
        assert_eq!(vm.arch, "x86_64");
        assert_eq!(vm.vcpu_count, 4);
        assert_eq!(vm.memory_size_mb, 8192);
        assert_eq!(vm.virtio_fs_mounts.len(), 4);

        let err = sandbox.spawn_isolated(&plan).unwrap_err();
        assert!(matches!(err, IsolationError::UnsupportedBackend { .. }));
    }

    #[test]
    fn test_aarch64_hypervisor_plan_and_qemu_virtiofsd_args() {
        let sandbox = HypervisorSandbox::new();
        let mut policy = sample_hypervisor_policy("arm64");
        policy.max_cpu_cores = 2;
        policy.max_memory_mb = 2048;

        let argv = vec![OsString::from("/usr/bin/env")];
        let plan = sandbox
            .build_execution_plan(&policy, &argv)
            .expect("aarch64 hypervisor plan");
        let vm = plan.microvm_config.expect("microvm_config");
        assert_eq!(vm.arch, "aarch64");
        assert_eq!(
            qemu_binary_for_arch("aarch64").unwrap(),
            "qemu-system-aarch64"
        );
        assert_eq!(
            qemu_binary_for_arch("arm64").unwrap(),
            "qemu-system-aarch64"
        );
        assert_eq!(
            qemu_binary_for_arch("x86_64").unwrap(),
            "qemu-system-x86_64"
        );
        assert_eq!(
            qemu_binary_for_arch("riscv64gc").unwrap(),
            "qemu-system-riscv64"
        );

        let socks: Vec<(VirtioFsMount, PathBuf)> = vm
            .virtio_fs_mounts
            .iter()
            .map(|m| {
                (
                    m.clone(),
                    PathBuf::from(format!("/run/mu-kvm/{}.sock", m.tag)),
                )
            })
            .collect();
        let qemu_args: Vec<String> = build_qemu_args(&vm, &socks)
            .unwrap()
            .into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert!(qemu_args.contains(&"virt,accel=kvm,gic-version=2".to_string()));
        assert!(qemu_args.iter().any(|a| a.contains("vhost-user-fs-pci")));

        let fs_args: Vec<String> = build_virtiofsd_args(
            &vm.virtio_fs_mounts[0],
            Path::new("/run/mu-kvm/virtiofs0.sock"),
        )
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
        assert!(fs_args.contains(&"--sandbox".to_string()));
        assert!(fs_args.contains(&"namespace".to_string()));

        // Verify x86_64 uses microvm and riscv64 uses virt,accel=kvm
        let x86_vm = MicroVmConfig {
            arch: "x86_64".to_string(),
            ..vm.clone()
        };
        let x86_args: Vec<String> = build_qemu_args(&x86_vm, &socks)
            .unwrap()
            .into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert!(x86_args.contains(&"microvm,accel=kvm".to_string()));
        assert!(x86_args.iter().any(|a| a.contains("vhost-user-fs-device")));

        let rv_vm = MicroVmConfig {
            arch: "riscv64".to_string(),
            vcpu_affinity_mask: Some(K3_CLUSTER0_X100_MASK),
            ..vm
        };
        let rv_args: Vec<String> = build_qemu_args(&rv_vm, &[])
            .unwrap()
            .into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert!(rv_args.contains(&"virt,accel=kvm".to_string()));
    }
}
