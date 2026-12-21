pub mod cgroup;
pub mod k3_hw;
pub mod landlock_rules;
pub mod launcher;
pub mod namespaces;
pub mod seccomp;
pub mod selinux;
pub mod transient;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::process::Stdio;
use std::process::{Command, ExitStatus, Output};

use crate::backend::{IsolatedChildHandle, IsolationBackend, SandboxExecutionPlan};
use crate::error::IsolationError;
#[cfg(target_os = "linux")]
use crate::policy::NetworkEgressMode;
use crate::policy::{EffectiveSandboxPolicy, HostCeilingConfig, SandboxBackendKind};

pub use cgroup::{
    apply_rlimit_nproc, format_cpuset_cpus, CgroupEnforcementMode, CgroupLease, CgroupLimits,
    CgroupV2Isolator, DEFAULT_CGROUP_V2_ROOT, DEFAULT_ISOLATION_SLICE,
    DEFAULT_PROC_SELF_CGROUP_PATH,
};
pub use k3_hw::{
    apply_cpu_affinity, apply_rlimit_memlock, register_ai_thread_if_present,
    validate_memlock_limit, DEFAULT_SET_AI_THREAD_PATH, K3_CLUSTER0_X100_MASK,
    K3_CLUSTER1_A100_MASK,
};
pub use landlock_rules::{
    apply_daemon_self_sandbox, detect_landlock_abi, DaemonSandboxReport, DaemonSandboxSpec,
    LandlockApplyOptions, LandlockEnforcementStatus, LandlockPathRule, LandlockRuleBuilder,
    ACCESS_EXECUTE, ACCESS_IOCTL_DEV, ACCESS_MAKE_DIR, ACCESS_MAKE_FIFO, ACCESS_MAKE_REG,
    ACCESS_MAKE_SOCK, ACCESS_MAKE_SYM, ACCESS_READ_DIR, ACCESS_READ_FILE, ACCESS_REFER,
    ACCESS_REMOVE_DIR, ACCESS_REMOVE_FILE, ACCESS_TRUNCATE, ACCESS_WRITE_FILE, EXEC_ACCESS,
    READ_ACCESS, WRITE_ACCESS,
};
pub use launcher::{
    build_clone3_flags, build_clone_args, build_open_how_beneath_no_symlinks,
    canonicalize_trusted_os_root, format_single_id_map, resolve_mu_sandbox_exec_bin, CloneArgs,
    OpenHow, SandboxLaunchRequest, CLONE_PIDFD, MU_SANDBOX_EXEC_BIN_ENV, RESOLVE_BENEATH,
    RESOLVE_NO_SYMLINKS, SYS_CLONE3, SYS_OPENAT2,
};
pub use namespaces::{
    NamespaceCloneFlags, NamespaceIsolator, TmpfsMountSpec, CLONE_NEWCGROUP, CLONE_NEWIPC,
    CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER, CLONE_NEWUTS,
};
pub use seccomp::{
    apply_plan as apply_seccomp_plan, compile_cbpf, DeniedSyscallEntry, SeccompFilterBuilder,
    SeccompFilterPlan, SockFilter, AUDIT_ARCH_AARCH64, AUDIT_ARCH_RISCV64, AUDIT_ARCH_X86_64,
    DENIED_KERNEL_SURFACE_SYSCALLS,
};
pub use selinux::{detect_host_mac_posture, HostMacPosture, SelinuxEnforcer};
pub use transient::{
    build_kill_unit_args, build_stop_unit_args, should_use_transient_egress,
    StartTransientUnitRequest, TransientUnitHandle, TransientUnitSpec, DEFAULT_BUSCTL_BIN,
    DEFAULT_SYSTEMCTL_BIN, DEFAULT_SYSTEMD_RUN_BIN,
};

/// Standard I/O wiring for `KernelSandbox::spawn_isolated_with_io`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SandboxStdioMode {
    #[default]
    Inherit,
    Null,
    Piped,
}

/// Process launch I/O and cgroup enforcement options for [`KernelSandbox::spawn_isolated_with_io`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SandboxStdioConfig {
    pub stdin: SandboxStdioMode,
    pub stdout: SandboxStdioMode,
    pub stderr: SandboxStdioMode,
    pub cgroup_mode: CgroupEnforcementMode,
}

/// Running sandboxed child process spawned by [`KernelSandbox::spawn_isolated_with_io`].
#[derive(Debug)]
pub struct IsolatedChildProcess {
    pub pid: u32,
    pub backend: SandboxBackendKind,
    pub cgroup_lease: Option<CgroupLease>,
    pub stdin: Option<File>,
    pub stdout: Option<File>,
    pub stderr: Option<File>,
    managed_child: Option<std::process::Child>,
    waited: bool,
}

impl IsolatedChildProcess {
    /// Return the OS process ID of the sandboxed child (or PID-namespace supervisor).
    pub fn id(&self) -> u32 {
        self.pid
    }

    /// Wait for the sandboxed child to exit, cleaning up its cgroup lease afterward.
    pub fn wait(&mut self) -> Result<ExitStatus, IsolationError> {
        let status = if let Some(mut child) = self.managed_child.take() {
            let st = child.wait()?;
            self.waited = true;
            st
        } else {
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::process::ExitStatusExt;
                let mut raw_status: libc::c_int = 0;
                loop {
                    // SAFETY: `waitpid` with a valid stack `raw_status` pointer.
                    let rc = unsafe { libc::waitpid(self.pid as libc::pid_t, &mut raw_status, 0) };
                    if rc < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(IsolationError::Io(err));
                    }
                    break;
                }
                self.waited = true;
                ExitStatus::from_raw(raw_status)
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(IsolationError::SandboxExecutionFailed(
                    "child process already waited on".to_string(),
                ));
            }
        };

        if let Some(ref mut lease) = self.cgroup_lease {
            let _ = lease.kill_and_cleanup();
        }
        Ok(status)
    }

    /// Non-blocking poll for child completion.
    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>, IsolationError> {
        if let Some(ref mut child) = self.managed_child {
            return match child.try_wait()? {
                Some(st) => {
                    self.waited = true;
                    let _ = self.managed_child.take();
                    if let Some(ref mut lease) = self.cgroup_lease {
                        let _ = lease.kill_and_cleanup();
                    }
                    Ok(Some(st))
                }
                None => Ok(None),
            };
        }

        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::ExitStatusExt;
            if self.waited {
                return Err(IsolationError::SandboxExecutionFailed(
                    "child process already waited on".to_string(),
                ));
            }
            let mut raw_status: libc::c_int = 0;
            // SAFETY: `waitpid` with `WNOHANG` and valid `raw_status` pointer.
            let rc =
                unsafe { libc::waitpid(self.pid as libc::pid_t, &mut raw_status, libc::WNOHANG) };
            if rc < 0 {
                return Err(IsolationError::Io(std::io::Error::last_os_error()));
            }
            if rc == 0 {
                return Ok(None);
            }
            self.waited = true;
            if let Some(ref mut lease) = self.cgroup_lease {
                let _ = lease.kill_and_cleanup();
            }
            Ok(Some(ExitStatus::from_raw(raw_status)))
        }

        #[cfg(not(target_os = "linux"))]
        {
            Err(IsolationError::SandboxExecutionFailed(
                "child process already waited on".to_string(),
            ))
        }
    }

    /// Drain stdout and stderr pipes concurrently, wait for exit, and return `Output`.
    pub fn wait_with_output(mut self) -> Result<Output, IsolationError> {
        drop(self.stdin.take());
        let stdout_file = self.stdout.take();
        let stderr_file = self.stderr.take();

        let stdout_handle = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            if let Some(mut f) = stdout_file {
                f.read_to_end(&mut buf)?;
            }
            Ok(buf)
        });

        let stderr_handle = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            if let Some(mut f) = stderr_file {
                f.read_to_end(&mut buf)?;
            }
            Ok(buf)
        });

        let status = self.wait()?;
        let stdout = stdout_handle.join().map_err(|_| {
            IsolationError::SandboxExecutionFailed("stdout reader panicked".into())
        })??;
        let stderr = stderr_handle.join().map_err(|_| {
            IsolationError::SandboxExecutionFailed("stderr reader panicked".into())
        })??;

        Ok(Output {
            status,
            stdout,
            stderr,
        })
    }

    /// Forcefully terminate the sandboxed child and any processes in its cgroup.
    pub fn kill(&mut self) -> Result<(), IsolationError> {
        if let Some(ref mut child) = self.managed_child {
            let _ = child.kill();
        } else {
            #[cfg(target_os = "linux")]
            {
                if !self.waited && self.pid > 0 {
                    // SAFETY: `kill(pid, SIGKILL)` on valid positive PID.
                    unsafe {
                        libc::kill(self.pid as libc::pid_t, libc::SIGKILL);
                    }
                }
            }
        }
        if let Some(ref mut lease) = self.cgroup_lease {
            lease.kill_and_cleanup()?;
        }
        Ok(())
    }
}

impl Drop for IsolatedChildProcess {
    fn drop(&mut self) {
        if !self.waited {
            #[cfg(target_os = "linux")]
            {
                let mut status: libc::c_int = 0;
                // SAFETY: non-blocking reap on Drop to avoid zombies if already exited.
                unsafe {
                    libc::waitpid(self.pid as libc::pid_t, &mut status, libc::WNOHANG);
                }
            }
        }
        if let Some(ref mut lease) = self.cgroup_lease {
            let _ = lease.kill_and_cleanup();
        }
    }
}

/// Containerless Linux kernel sandbox backend (`Landlock` ABI V1-V6, cgroupv2, namespaces,
/// `seccomp-bpf`, conditional SELinux/AppArmor MAC, bounded `RLIMIT_MEMLOCK`, and conditional
/// SpacemiT K3 `/proc/set_ai_thread` registration).
#[derive(Debug, Clone)]
pub struct KernelSandbox {
    pub proc_ai_thread_path: PathBuf,
    pub cgroup_isolator: CgroupV2Isolator,
    pub host_ceiling: Option<HostCeilingConfig>,
}

impl Default for KernelSandbox {
    fn default() -> Self {
        Self::new()
    }
}

impl KernelSandbox {
    /// Construct a `KernelSandbox` with default `/proc/set_ai_thread` and cgroup v2 paths.
    pub fn new() -> Self {
        Self {
            proc_ai_thread_path: PathBuf::from(DEFAULT_SET_AI_THREAD_PATH),
            cgroup_isolator: CgroupV2Isolator::new(),
            host_ceiling: None,
        }
    }

    /// Construct a `KernelSandbox` with a custom procfs AI thread path (for testing).
    pub fn with_proc_ai_thread_path(path: impl Into<PathBuf>) -> Self {
        Self {
            proc_ai_thread_path: path.into(),
            cgroup_isolator: CgroupV2Isolator::new(),
            host_ceiling: None,
        }
    }

    /// Attach a custom [`CgroupV2Isolator`] (e.g. for testing or custom slice paths).
    pub fn with_cgroup_isolator(mut self, isolator: CgroupV2Isolator) -> Self {
        self.cgroup_isolator = isolator;
        self
    }

    /// Attach a Layer 1 [`HostCeilingConfig`] for conditional SELinux/AppArmor MAC enforcement.
    pub fn with_host_ceiling(mut self, ceiling: HostCeilingConfig) -> Self {
        self.host_ceiling = Some(ceiling);
        self
    }

    /// Prepare a `std::process::Command` with cgroup v2 isolation and a `pre_exec` hook
    /// enforcing `RLIMIT_MEMLOCK`, `RLIMIT_NPROC` fallback, SpacemiT K3 `/proc/set_ai_thread`,
    /// CPU affinity, Linux namespaces (`CLONE_NEWNS|NEWIPC|NEWUTS|NEWUSER|NEWCGROUP|NEWNET`),
    /// conditional SELinux context, Landlock ABI V1-V6, and `seccomp-bpf`.
    ///
    /// Note: Because `std::process::Command::spawn` holds an internal `O_CLOEXEC` error pipe,
    /// `CLONE_NEWPID` is omitted in `prepare_std_command` (use [`Self::spawn_isolated_with_io`]
    /// when fresh PID namespace + `/proc` remount is required).
    pub fn prepare_std_command(
        &self,
        cmd: &mut Command,
        plan: &SandboxExecutionPlan,
        cgroup_mode: CgroupEnforcementMode,
    ) -> Result<Option<CgroupLease>, IsolationError> {
        validate_kernel_plan(plan)?;

        if let Some(ref wd) = plan.working_dir {
            cmd.current_dir(wd);
        }
        if plan.clear_env {
            cmd.env_clear();
        }
        for (k, v) in &plan.env_overrides {
            cmd.env(k, v);
        }

        let lease = if let Some(ref limits) = plan.cgroup_limits {
            Some(
                self.cgroup_isolator
                    .create_sandbox_cgroup("cmd", limits, cgroup_mode)?,
            )
        } else {
            None
        };

        validate_selinux_for_plan(plan, self.host_ceiling.as_ref())?;

        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::process::CommandExt;
            use std::sync::Arc;

            let seccomp_plan = plan.seccomp_plan.as_ref().ok_or_else(|| {
                IsolationError::SandboxExecutionFailed(
                    "KernelSandbox execution plan is missing seccomp_plan".to_string(),
                )
            })?;
            let compiled_cbpf = Arc::new(compile_cbpf(seccomp_plan)?);
            let enforce_nnp = seccomp_plan.enforce_no_new_privs;

            let ll_opts = landlock_options_from_plan(plan, enforce_nnp);
            let prepared_ll = LandlockRuleBuilder::prepare_ruleset(&plan.landlock_rules, &ll_opts)?;
            let ll_fd = Arc::new(prepared_ll.fd);

            let cgroup_procs_fd = match lease.as_ref() {
                Some(l) => Arc::new(l.open_procs_fd()?),
                None => Arc::new(None),
            };
            let rlimit_nproc = lease.as_ref().and_then(|l| l.rlimit_nproc_fallback());

            let ai_thread_fd = open_ai_thread_fd_if_needed(
                &self.proc_ai_thread_path,
                plan.cpu_affinity_mask,
                plan.require_set_ai_thread,
            )?;

            let selinux_ctx_cstr = prepare_selinux_ctx_cstring(plan)?;

            let ns_flags = plan.namespace_flags.ok_or_else(|| {
                IsolationError::SandboxExecutionFailed(
                    "KernelSandbox execution plan is missing namespace_flags".to_string(),
                )
            })?;
            // Strip CLONE_NEWPID because std::process::Command uses an internal CLOEXEC pipe.
            let ns_flags_no_pid = NamespaceCloneFlags(ns_flags.bits() & !CLONE_NEWPID);
            let drop_uid_gid = plan.drop_uid_gid;
            let memlock_kb = plan.memlock_bytes / 1024;
            let cpu_mask = plan.cpu_affinity_mask;

            // SAFETY: The `pre_exec` closure runs post-fork in a single-threaded child context and
            // performs only async-signal-safe syscalls on pre-allocated data before `execve`.
            unsafe {
                cmd.pre_exec(move || {
                    if let Some(ref procs_fd) = *cgroup_procs_fd {
                        // SAFETY: `getpid()` is async-signal-safe.
                        let pid = libc::getpid() as u32;
                        k3_hw::write_u32_line_to_fd_no_alloc(procs_fd.as_raw_fd(), pid)
                            .map_err(std::io::Error::other)?;
                    } else if let Some(max_pids) = rlimit_nproc {
                        apply_rlimit_nproc(max_pids as u32).map_err(std::io::Error::other)?;
                    }

                    apply_rlimit_memlock(memlock_kb).map_err(std::io::Error::other)?;

                    if let Some(ref ai_fd) = ai_thread_fd {
                        // SAFETY: `SYS_gettid` returns the current thread ID safely.
                        let tid = libc::syscall(libc::SYS_gettid) as u32;
                        k3_hw::write_u32_line_to_fd_no_alloc(ai_fd.as_raw_fd(), tid)
                            .map_err(std::io::Error::other)?;
                    }

                    if let Some(mask) = cpu_mask {
                        apply_cpu_affinity(mask).map_err(std::io::Error::other)?;
                    }

                    if ns_flags_no_pid.bits() != 0 {
                        NamespaceIsolator::enter_sandbox_namespaces(
                            ns_flags_no_pid,
                            drop_uid_gid,
                            false,
                        )
                        .map_err(std::io::Error::other)?;
                    }

                    if let Some(ref ctx) = selinux_ctx_cstr {
                        write_selinux_attr_exec_no_alloc(ctx).map_err(std::io::Error::other)?;
                    }

                    apply_prepared_landlock_no_alloc(
                        ll_fd.as_ref().as_ref().map(|f| f.as_raw_fd()),
                        enforce_nnp,
                    )
                    .map_err(std::io::Error::other)?;

                    seccomp::apply_compiled_cbpf(enforce_nnp, &compiled_cbpf)
                        .map_err(std::io::Error::other)?;

                    Ok(())
                });
            }
        }

        Ok(lease)
    }

    /// Spawn a fully isolated child process from `plan`, including fresh PID namespace (`CLONE_NEWPID`)
    /// with `/proc` remount when enabled, cgroup v2 lease, Landlock ABI V1-V6, and `seccomp-bpf`.
    pub fn spawn_isolated_with_io(
        &self,
        plan: &SandboxExecutionPlan,
        stdio: SandboxStdioConfig,
    ) -> Result<IsolatedChildProcess, IsolationError> {
        validate_kernel_plan(plan)?;
        validate_selinux_for_plan(plan, self.host_ceiling.as_ref())?;

        let lease = if let Some(ref limits) = plan.cgroup_limits {
            Some(
                self.cgroup_isolator
                    .create_sandbox_cgroup("proc", limits, stdio.cgroup_mode)?,
            )
        } else {
            None
        };

        #[cfg(not(target_os = "linux"))]
        {
            let mut cmd = Command::new(&plan.argv[0]);
            cmd.args(&plan.argv[1..]);
            if let Some(ref wd) = plan.working_dir {
                cmd.current_dir(wd);
            }
            if plan.clear_env {
                cmd.env_clear();
            }
            for (k, v) in &plan.env_overrides {
                cmd.env(k, v);
            }
            cmd.stdin(to_std_stdio(stdio.stdin));
            cmd.stdout(to_std_stdio(stdio.stdout));
            cmd.stderr(to_std_stdio(stdio.stderr));

            let mut child = cmd.spawn()?;
            let pid = child.id();
            #[cfg(unix)]
            let (stdin, stdout, stderr) = {
                use std::os::fd::OwnedFd;
                (
                    child.stdin.take().map(|s| File::from(OwnedFd::from(s))),
                    child.stdout.take().map(|s| File::from(OwnedFd::from(s))),
                    child.stderr.take().map(|s| File::from(OwnedFd::from(s))),
                )
            };
            #[cfg(not(unix))]
            let (stdin, stdout, stderr) = (None, None, None);

            Ok(IsolatedChildProcess {
                pid,
                backend: SandboxBackendKind::Kernel,
                cgroup_lease: lease,
                stdin,
                stdout,
                stderr,
                managed_child: Some(child),
                waited: false,
            })
        }

        #[cfg(target_os = "linux")]
        {
            if let Some(launcher_bin) = resolve_mu_sandbox_exec_bin() {
                return spawn_via_mu_sandbox_exec(self, &launcher_bin, plan, stdio, lease);
            }
            spawn_linux_isolated_process(self, plan, stdio, lease)
        }
    }
}

impl IsolationBackend for KernelSandbox {
    fn backend_kind(&self) -> SandboxBackendKind {
        SandboxBackendKind::Kernel
    }

    fn validate_host_support(&self, policy: &EffectiveSandboxPolicy) -> Result<(), IsolationError> {
        if policy.backend != SandboxBackendKind::Kernel {
            return Err(IsolationError::UnsupportedBackend {
                requested: format!("{:?}", policy.backend),
                reason: "KernelSandbox only supports SandboxBackendKind::Kernel".to_string(),
            });
        }

        validate_memlock_limit(policy.memlock_limit_kb)?;
        SeccompFilterBuilder::build_plan(&policy.arch)?;

        if policy.max_pids == 0 {
            return Err(IsolationError::HardwareConstraintViolation {
                field: "max_pids".to_string(),
                reason: "max_pids must be greater than 0".to_string(),
            });
        }

        if policy.max_memory_mb == 0 {
            return Err(IsolationError::HardwareConstraintViolation {
                field: "max_memory_mb".to_string(),
                reason: "max_memory_mb must be greater than 0".to_string(),
            });
        }

        if policy.max_cpu_cores == 0 {
            return Err(IsolationError::HardwareConstraintViolation {
                field: "max_cpu_cores".to_string(),
                reason: "max_cpu_cores must be greater than 0".to_string(),
            });
        }

        if policy.cpu_affinity_mask == Some(0) {
            return Err(IsolationError::HardwareConstraintViolation {
                field: "cpu_affinity_mask".to_string(),
                reason: "cpu_affinity_mask must not be 0".to_string(),
            });
        }

        if policy.require_set_ai_thread {
            let is_riscv = matches!(policy.arch.trim(), "riscv64" | "riscv64gc");
            if !is_riscv {
                return Err(IsolationError::HardwareConstraintViolation {
                    field: "require_set_ai_thread".to_string(),
                    reason: format!(
                        "SpacemiT K3 /proc/set_ai_thread registration is only valid on riscv64/riscv64gc, got '{}'",
                        policy.arch
                    ),
                });
            }

            let mask = policy.cpu_affinity_mask.unwrap_or(0);
            if (mask & K3_CLUSTER1_A100_MASK) == 0 {
                return Err(IsolationError::HardwareConstraintViolation {
                    field: "cpu_affinity_mask".to_string(),
                    reason: format!(
                        "require_set_ai_thread is true, but cpu_affinity_mask ({mask:#06x}) does not include any SpacemiT K3 Cluster 1 (A100, 0xFF00) cores"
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
                "cannot build execution plan for empty command argv".to_string(),
            ));
        }

        let memlock_bytes = validate_memlock_limit(policy.memlock_limit_kb)?;
        let landlock_rules = LandlockRuleBuilder::build_rules(policy)?;
        let namespace_flags = NamespaceIsolator::derive_clone_flags(policy);
        let seccomp_plan = SeccompFilterBuilder::build_plan(&policy.arch)?;

        let cgroup_limits = Some(CgroupLimits {
            max_pids: policy.max_pids,
            max_memory_bytes: policy.max_memory_mb.saturating_mul(1024 * 1024),
            memory_swap_max_bytes: Some(0),
            max_cpu_cores: policy.max_cpu_cores,
            cpuset_mask: policy.cpu_affinity_mask,
            kill_on_drop: true,
        });

        Ok(SandboxExecutionPlan {
            backend: SandboxBackendKind::Kernel,
            argv: argv.to_vec(),
            landlock_rules,
            namespace_flags: Some(namespace_flags),
            seccomp_plan: Some(seccomp_plan),
            memlock_bytes,
            microvm_config: None,
            cgroup_limits,
            cpu_affinity_mask: policy.cpu_affinity_mask,
            require_set_ai_thread: policy.require_set_ai_thread,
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
        let mut child = self.spawn_isolated_with_io(
            plan,
            SandboxStdioConfig {
                stdin: SandboxStdioMode::Null,
                stdout: SandboxStdioMode::Inherit,
                stderr: SandboxStdioMode::Inherit,
                cgroup_mode: CgroupEnforcementMode::BestEffortWithRlimitFallback,
            },
        )?;
        // IsolatedChildHandle carries only PID + backend; disarm cgroup kill_on_drop
        // so the spawned child keeps running after spawn_isolated returns.
        if let Some(ref mut lease) = child.cgroup_lease {
            lease.disarm_drop();
        }
        child.waited = true;
        Ok(IsolatedChildHandle {
            pid: child.pid,
            backend: SandboxBackendKind::Kernel,
        })
    }
}

fn validate_kernel_plan(plan: &SandboxExecutionPlan) -> Result<(), IsolationError> {
    if plan.backend != SandboxBackendKind::Kernel {
        return Err(IsolationError::UnsupportedBackend {
            requested: format!("{:?}", plan.backend),
            reason: "KernelSandbox cannot spawn a non-Kernel execution plan".to_string(),
        });
    }

    if plan.argv.is_empty() || plan.argv[0].is_empty() {
        return Err(IsolationError::SandboxExecutionFailed(
            "KernelSandbox cannot spawn empty argv".to_string(),
        ));
    }

    if plan.namespace_flags.is_none() {
        return Err(IsolationError::SandboxExecutionFailed(
            "KernelSandbox execution plan is missing namespace_flags".to_string(),
        ));
    }

    if plan.seccomp_plan.is_none() {
        return Err(IsolationError::SandboxExecutionFailed(
            "KernelSandbox execution plan is missing seccomp_plan".to_string(),
        ));
    }

    validate_memlock_limit(plan.memlock_bytes / 1024)?;
    Ok(())
}

fn validate_selinux_for_plan(
    plan: &SandboxExecutionPlan,
    host_ceiling: Option<&HostCeilingConfig>,
) -> Result<(), IsolationError> {
    let posture = detect_host_mac_posture();
    if let Some(ceiling) = host_ceiling {
        if ceiling.require_selinux && !posture.selinux_enforcing {
            return Err(IsolationError::SandboxExecutionFailed(
                "SELinux is required in enforcing mode by HostCeiling, but is not enforcing"
                    .to_string(),
            ));
        }
        if ceiling.require_apparmor && !posture.apparmor_active {
            return Err(IsolationError::SandboxExecutionFailed(
                "AppArmor is required by HostCeiling, but AppArmor LSM is not active".to_string(),
            ));
        }
        if let Some(ref ctx) = plan.selinux_exec_context {
            if posture.selinux_mounted && !ceiling.allowed_selinux_contexts.iter().any(|c| c == ctx)
            {
                return Err(IsolationError::SecurityGrantDenied {
                    violated_layer: "HostCeiling".to_string(),
                    offending_field: "selinux_exec_context".to_string(),
                    requested_value: ctx.clone(),
                    ceiling_value: format!("{:?}", ceiling.allowed_selinux_contexts),
                });
            }
        }
    } else if posture.selinux_mounted && plan.selinux_exec_context.is_some() {
        return Err(IsolationError::SecurityGrantDenied {
            violated_layer: "HostCeiling".to_string(),
            offending_field: "selinux_exec_context".to_string(),
            requested_value: plan.selinux_exec_context.clone().unwrap_or_default(),
            ceiling_value: "[] (no HostCeilingConfig attached to KernelSandbox)".to_string(),
        });
    }
    Ok(())
}

fn to_std_stdio(mode: SandboxStdioMode) -> Stdio {
    match mode {
        SandboxStdioMode::Inherit => Stdio::inherit(),
        SandboxStdioMode::Null => Stdio::null(),
        SandboxStdioMode::Piped => Stdio::piped(),
    }
}

#[cfg(target_os = "linux")]
fn spawn_via_mu_sandbox_exec(
    sandbox: &KernelSandbox,
    launcher_bin: &std::path::Path,
    plan: &SandboxExecutionPlan,
    stdio: SandboxStdioConfig,
    mut lease: Option<CgroupLease>,
) -> Result<IsolatedChildProcess, IsolationError> {
    use std::os::fd::{AsRawFd, OwnedFd};

    let rlimit_nproc = lease
        .as_ref()
        .and_then(|l| l.rlimit_nproc_fallback())
        .map(|n| n as u32);
    let req = SandboxLaunchRequest::from_plan(
        plan,
        sandbox.proc_ai_thread_path.clone(),
        None,
        true,
        rlimit_nproc,
    )?;

    let req_file = launcher::write_request_to_inheritable_fd(&req)?;
    let req_fd = req_file.as_raw_fd();

    let mut cmd = Command::new(launcher_bin);
    cmd.arg("--request-fd")
        .arg(req_fd.to_string())
        .stdin(to_std_stdio(stdio.stdin))
        .stdout(to_std_stdio(stdio.stdout))
        .stderr(to_std_stdio(stdio.stderr));

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            if let Some(ref mut l) = lease {
                let _ = l.kill_and_cleanup();
            }
            return Err(IsolationError::Io(err));
        }
    };
    drop(req_file);

    let pid = child.id();
    if let Some(ref l) = lease {
        let _ = l.attach_pid(pid);
    }

    let stdin = child.stdin.take().map(|s| File::from(OwnedFd::from(s)));
    let stdout = child.stdout.take().map(|s| File::from(OwnedFd::from(s)));
    let stderr = child.stderr.take().map(|s| File::from(OwnedFd::from(s)));

    Ok(IsolatedChildProcess {
        pid,
        backend: SandboxBackendKind::Kernel,
        cgroup_lease: lease,
        stdin,
        stdout,
        stderr,
        managed_child: Some(child),
        waited: false,
    })
}

#[cfg(target_os = "linux")]
fn landlock_options_from_plan(
    plan: &SandboxExecutionPlan,
    set_no_new_privs: bool,
) -> LandlockApplyOptions {
    let is_offline = plan.network_mode == NetworkEgressMode::Offline;
    LandlockApplyOptions {
        bind_tcp_ports: plan.bind_tcp_ports.clone(),
        connect_tcp_ports: plan.connect_tcp_ports.clone(),
        scope_abstract_unix: is_offline,
        scope_signal: is_offline,
        strict_write_paths: plan.strict_write_paths,
        set_no_new_privs,
    }
}

#[cfg(target_os = "linux")]
fn open_ai_thread_fd_if_needed(
    proc_path: &std::path::Path,
    cpu_affinity_mask: Option<u32>,
    require_set_ai_thread: bool,
) -> Result<Option<std::sync::Arc<std::os::fd::OwnedFd>>, IsolationError> {
    if !require_set_ai_thread {
        return Ok(None);
    }
    let mask = cpu_affinity_mask.unwrap_or(0);
    if (mask & K3_CLUSTER1_A100_MASK) == 0 {
        return Ok(None);
    }
    if !proc_path.exists() {
        return Ok(None);
    }
    let file = std::fs::OpenOptions::new().write(true).open(proc_path)?;
    Ok(Some(std::sync::Arc::new(file.into())))
}

#[cfg(target_os = "linux")]
fn prepare_selinux_ctx_cstring(
    plan: &SandboxExecutionPlan,
) -> Result<Option<std::ffi::CString>, IsolationError> {
    let Some(ref ctx) = plan.selinux_exec_context else {
        return Ok(None);
    };
    if !std::path::Path::new(selinux::DEFAULT_SELINUX_ENFORCE_PATH).exists() {
        return Ok(None);
    }
    let cstr =
        std::ffi::CString::new(ctx.as_str()).map_err(|_| IsolationError::InvalidProfileConfig {
            reason: "selinux_exec_context must not contain interior NUL bytes".to_string(),
        })?;
    Ok(Some(cstr))
}

#[cfg(target_os = "linux")]
fn write_selinux_attr_exec_no_alloc(ctx: &std::ffi::CStr) -> Result<(), IsolationError> {
    // SAFETY: static C string path with `O_WRONLY | O_CLOEXEC`.
    let fd = unsafe {
        libc::open(
            c"/proc/thread-self/attr/exec".as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "open('/proc/thread-self/attr/exec') failed: {err}"
        )));
    }
    let bytes = ctx.to_bytes_with_nul();
    // SAFETY: writing validated context to open `fd`.
    let rc = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
    let write_err = if rc < 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    // SAFETY: closing `fd`.
    unsafe {
        libc::close(fd);
    }
    if let Some(err) = write_err {
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "write('/proc/thread-self/attr/exec') failed: {err}"
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_prepared_landlock_no_alloc(
    raw_fd: Option<std::os::fd::RawFd>,
    enforce_nnp: bool,
) -> Result<(), IsolationError> {
    if enforce_nnp {
        SeccompFilterBuilder::enforce_no_new_privs()?;
    }
    let Some(fd) = raw_fd else {
        return Err(IsolationError::SandboxExecutionFailed(
            "Landlock ruleset fd is missing; failing closed".to_string(),
        ));
    };
    // SAFETY: `SYS_landlock_restrict_self(fd, 0)` takes integer arguments only.
    let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, fd, 0 as libc::c_ulong) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "landlock_restrict_self({fd}) failed: {err}"
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn resolve_executable_path(
    program: &std::ffi::OsStr,
    env_overrides: &BTreeMap<String, String>,
    clear_env: bool,
) -> Result<PathBuf, IsolationError> {
    use std::os::unix::ffi::OsStrExt;
    let raw = program.as_bytes();
    if raw.contains(&b'/') {
        return Ok(PathBuf::from(program));
    }

    let path_var = if let Some(p) = env_overrides.get("PATH") {
        p.clone()
    } else if !clear_env {
        std::env::var("PATH").unwrap_or_default()
    } else {
        String::new()
    };

    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    Err(IsolationError::SandboxExecutionFailed(format!(
        "executable '{}' not found in PATH",
        program.to_string_lossy()
    )))
}

#[cfg(target_os = "linux")]
fn create_cloexec_pipe() -> Result<(File, File), IsolationError> {
    use std::os::fd::FromRawFd;
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `pipe2(&mut fds, O_CLOEXEC)` initializes two valid file descriptors.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(IsolationError::Io(std::io::Error::last_os_error()));
    }
    // SAFETY: taking ownership of both freshly created pipe fds.
    let reader = unsafe { File::from_raw_fd(fds[0]) };
    // SAFETY: taking ownership of write end.
    let writer = unsafe { File::from_raw_fd(fds[1]) };
    Ok((reader, writer))
}

#[cfg(target_os = "linux")]
fn spawn_linux_isolated_process(
    sandbox: &KernelSandbox,
    plan: &SandboxExecutionPlan,
    stdio: SandboxStdioConfig,
    mut lease: Option<CgroupLease>,
) -> Result<IsolatedChildProcess, IsolationError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let exe_path = resolve_executable_path(&plan.argv[0], &plan.env_overrides, plan.clear_env)?;
    let exe_cstr = CString::new(exe_path.as_os_str().as_bytes()).map_err(|_| {
        IsolationError::SandboxExecutionFailed("executable path contains NUL".to_string())
    })?;

    let mut argv_cstrs = Vec::with_capacity(plan.argv.len());
    for arg in &plan.argv {
        argv_cstrs.push(CString::new(arg.as_bytes()).map_err(|_| {
            IsolationError::SandboxExecutionFailed("argv contains NUL".to_string())
        })?);
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = argv_cstrs.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    let mut env_map: BTreeMap<String, String> = if plan.clear_env {
        BTreeMap::new()
    } else {
        std::env::vars().collect()
    };
    for (k, v) in &plan.env_overrides {
        env_map.insert(k.clone(), v.clone());
    }
    let mut env_cstrs = Vec::with_capacity(env_map.len());
    for (k, v) in &env_map {
        env_cstrs.push(CString::new(format!("{k}={v}")).map_err(|_| {
            IsolationError::SandboxExecutionFailed("env entry contains NUL".to_string())
        })?);
    }
    let mut env_ptrs: Vec<*const libc::c_char> = env_cstrs.iter().map(|s| s.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());

    let cwd_cstr = match plan.working_dir {
        Some(ref wd) => Some(CString::new(wd.as_os_str().as_bytes()).map_err(|_| {
            IsolationError::SandboxExecutionFailed("working_dir contains NUL".to_string())
        })?),
        None => None,
    };

    let seccomp_plan = plan.seccomp_plan.as_ref().ok_or_else(|| {
        IsolationError::SandboxExecutionFailed(
            "KernelSandbox execution plan is missing seccomp_plan".to_string(),
        )
    })?;
    let compiled_cbpf = compile_cbpf(seccomp_plan)?;
    let enforce_nnp = seccomp_plan.enforce_no_new_privs;

    let ll_opts = landlock_options_from_plan(plan, enforce_nnp);
    let prepared_ll = LandlockRuleBuilder::prepare_ruleset(&plan.landlock_rules, &ll_opts)?;

    let cgroup_procs_fd = match lease.as_ref() {
        Some(l) => l.open_procs_fd()?,
        None => None,
    };
    let rlimit_nproc = lease.as_ref().and_then(|l| l.rlimit_nproc_fallback());
    let ai_thread_fd = open_ai_thread_fd_if_needed(
        &sandbox.proc_ai_thread_path,
        plan.cpu_affinity_mask,
        plan.require_set_ai_thread,
    )?;
    let selinux_ctx_cstr = prepare_selinux_ctx_cstring(plan)?;

    let ns_flags = plan.namespace_flags.ok_or_else(|| {
        IsolationError::SandboxExecutionFailed(
            "KernelSandbox execution plan is missing namespace_flags".to_string(),
        )
    })?;

    let (mut err_read, err_write) = create_cloexec_pipe()?;

    let (stdin_parent, stdin_child) = match stdio.stdin {
        SandboxStdioMode::Piped => {
            let (r, w) = create_cloexec_pipe()?;
            (Some(w), Some(OwnedFd::from(r)))
        }
        SandboxStdioMode::Null => {
            let devnull = std::fs::OpenOptions::new().read(true).open("/dev/null")?;
            (None, Some(OwnedFd::from(devnull)))
        }
        SandboxStdioMode::Inherit => (None, None),
    };
    let (stdout_parent, stdout_child) = match stdio.stdout {
        SandboxStdioMode::Piped => {
            let (r, w) = create_cloexec_pipe()?;
            (Some(r), Some(OwnedFd::from(w)))
        }
        SandboxStdioMode::Null => {
            let devnull = std::fs::OpenOptions::new().write(true).open("/dev/null")?;
            (None, Some(OwnedFd::from(devnull)))
        }
        SandboxStdioMode::Inherit => (None, None),
    };
    let (stderr_parent, stderr_child) = match stdio.stderr {
        SandboxStdioMode::Piped => {
            let (r, w) = create_cloexec_pipe()?;
            (Some(r), Some(OwnedFd::from(w)))
        }
        SandboxStdioMode::Null => {
            let devnull = std::fs::OpenOptions::new().write(true).open("/dev/null")?;
            (None, Some(OwnedFd::from(devnull)))
        }
        SandboxStdioMode::Inherit => (None, None),
    };

    let memlock_kb = plan.memlock_bytes / 1024;
    let cpu_mask = plan.cpu_affinity_mask;
    let drop_uid_gid = plan.drop_uid_gid;
    let need_pid_ns = ns_flags.contains(CLONE_NEWPID);

    // SAFETY: `fork()` creates a single-threaded child process; child only uses async-signal-safe
    // operations on pre-built buffers and raw file descriptors before `execve` or `_exit`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let err = std::io::Error::last_os_error();
        if let Some(ref mut l) = lease {
            let _ = l.kill_and_cleanup();
        }
        return Err(IsolationError::Io(err));
    }

    if pid == 0 {
        // Child A
        drop(err_read);
        drop(stdin_parent);
        drop(stdout_parent);
        drop(stderr_parent);

        let err_fd = err_write.as_raw_fd();

        if let Some(ref fd) = stdin_child {
            // SAFETY: `dup2` to STDIN_FILENO.
            if unsafe { libc::dup2(fd.as_raw_fd(), libc::STDIN_FILENO) } < 0 {
                report_child_err_and_exit(err_fd, 1, last_errno());
            }
        }
        if let Some(ref fd) = stdout_child {
            // SAFETY: `dup2` to STDOUT_FILENO.
            if unsafe { libc::dup2(fd.as_raw_fd(), libc::STDOUT_FILENO) } < 0 {
                report_child_err_and_exit(err_fd, 1, last_errno());
            }
        }
        if let Some(ref fd) = stderr_child {
            // SAFETY: `dup2` to STDERR_FILENO.
            if unsafe { libc::dup2(fd.as_raw_fd(), libc::STDERR_FILENO) } < 0 {
                report_child_err_and_exit(err_fd, 1, last_errno());
            }
        }
        drop(stdin_child);
        drop(stdout_child);
        drop(stderr_child);

        if let Some(ref procs_fd) = cgroup_procs_fd {
            // SAFETY: `getpid()` is async-signal-safe.
            let my_pid = unsafe { libc::getpid() as u32 };
            if k3_hw::write_u32_line_to_fd_no_alloc(procs_fd.as_raw_fd(), my_pid).is_err() {
                report_child_err_and_exit(err_fd, 2, last_errno());
            }
        } else if let Some(max_pids) = rlimit_nproc {
            if apply_rlimit_nproc(max_pids as u32).is_err() {
                report_child_err_and_exit(err_fd, 2, last_errno());
            }
        }

        if apply_rlimit_memlock(memlock_kb).is_err() {
            report_child_err_and_exit(err_fd, 3, last_errno());
        }

        if let Some(ref ai_fd) = ai_thread_fd {
            // SAFETY: `SYS_gettid` is async-signal-safe.
            let tid = unsafe { libc::syscall(libc::SYS_gettid) as u32 };
            if k3_hw::write_u32_line_to_fd_no_alloc(ai_fd.as_raw_fd(), tid).is_err() {
                report_child_err_and_exit(err_fd, 4, last_errno());
            }
        }

        if let Some(mask) = cpu_mask {
            if apply_cpu_affinity(mask).is_err() {
                report_child_err_and_exit(err_fd, 5, last_errno());
            }
        }

        if let Some(ref wd) = cwd_cstr {
            // SAFETY: `chdir` with validated C string.
            if unsafe { libc::chdir(wd.as_ptr()) } != 0 {
                report_child_err_and_exit(err_fd, 6, last_errno());
            }
        }

        if need_pid_ns {
            if NamespaceIsolator::enter_sandbox_namespaces(ns_flags, None, false).is_err() {
                report_child_err_and_exit(err_fd, 7, last_errno());
            }

            // Fork Child B to become PID 1 inside the newly unshared PID namespace.
            // SAFETY: single-threaded Child A forks Child B.
            let pid_b = unsafe { libc::fork() };
            if pid_b < 0 {
                report_child_err_and_exit(err_fd, 8, last_errno());
            }
            if pid_b > 0 {
                // Child A becomes minimal PID-ns reaper; close err_write immediately so parent
                // sees EOF as soon as Child B completes execve.
                drop(err_write);
                let mut st: libc::c_int = 0;
                loop {
                    // SAFETY: waiting on Child B.
                    let rc = unsafe { libc::waitpid(pid_b, &mut st, 0) };
                    if rc < 0 && last_errno() == libc::EINTR {
                        continue;
                    }
                    break;
                }
                let code = if libc::WIFEXITED(st) {
                    libc::WEXITSTATUS(st)
                } else if libc::WIFSIGNALED(st) {
                    128 + libc::WTERMSIG(st)
                } else {
                    1
                };
                // SAFETY: `_exit` terminates Child A without running parent destructors.
                unsafe { libc::_exit(code) };
            }

            // Child B (PID 1 inside new PID namespace)
            // SAFETY: `geteuid()` check for privilege drop.
            let euid = unsafe { libc::geteuid() };
            if ns_flags.contains(CLONE_NEWNS) {
                // SAFETY: mount fresh procfs inside PID namespace.
                let proc_rc = unsafe {
                    libc::mount(
                        c"proc".as_ptr(),
                        c"/proc".as_ptr(),
                        c"proc".as_ptr(),
                        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                        std::ptr::null(),
                    )
                };
                if proc_rc != 0 {
                    let err = last_errno();
                    // If an outer systemd ProtectKernelTunables / container overmount locks /proc
                    // against unprivileged proc mounts (EPERM), continue with existing /proc view
                    // rather than failing unprivileged tasks; otherwise fail closed.
                    if !(euid != 0 && err == libc::EPERM) {
                        report_child_err_and_exit(err_fd, 9, err);
                    }
                }
            }
            if euid == 0 {
                if let Some((uid, gid)) = drop_uid_gid {
                    // SAFETY: dropping supplementary groups + uid/gid.
                    if unsafe { libc::setgroups(0, std::ptr::null()) } != 0
                        || unsafe { libc::setresgid(gid, gid, gid) } != 0
                        || unsafe { libc::setresuid(uid, uid, uid) } != 0
                    {
                        report_child_err_and_exit(err_fd, 10, last_errno());
                    }
                }
            }
        } else if ns_flags.bits() != 0
            && NamespaceIsolator::enter_sandbox_namespaces(ns_flags, drop_uid_gid, false).is_err()
        {
            report_child_err_and_exit(err_fd, 7, last_errno());
        }

        if let Some(ref ctx) = selinux_ctx_cstr {
            if write_selinux_attr_exec_no_alloc(ctx).is_err() {
                report_child_err_and_exit(err_fd, 11, last_errno());
            }
        }

        if apply_prepared_landlock_no_alloc(
            prepared_ll.fd.as_ref().map(|f| f.as_raw_fd()),
            enforce_nnp,
        )
        .is_err()
        {
            report_child_err_and_exit(err_fd, 12, last_errno());
        }

        if seccomp::apply_compiled_cbpf(enforce_nnp, &compiled_cbpf).is_err() {
            report_child_err_and_exit(err_fd, 13, last_errno());
        }

        // SAFETY: `execve` with NUL-terminated C strings and null-terminated pointer arrays.
        unsafe {
            libc::execve(exe_cstr.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
        }
        report_child_err_and_exit(err_fd, 14, last_errno());
    }

    // Parent
    drop(err_write);
    drop(stdin_child);
    drop(stdout_child);
    drop(stderr_child);

    let mut err_buf = [0u8; 5];
    let mut read_total = 0usize;
    while read_total < err_buf.len() {
        match err_read.read(&mut err_buf[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                // SAFETY: reap child on pipe read failure.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                    let mut st = 0;
                    libc::waitpid(pid, &mut st, 0);
                }
                if let Some(ref mut l) = lease {
                    let _ = l.kill_and_cleanup();
                }
                return Err(IsolationError::Io(e));
            }
        }
    }

    if read_total > 0 {
        let stage = err_buf[0];
        let errno_val = if read_total >= 5 {
            i32::from_ne_bytes([err_buf[1], err_buf[2], err_buf[3], err_buf[4]])
        } else {
            libc::EIO
        };
        let mut st: libc::c_int = 0;
        // SAFETY: reap failed child.
        unsafe {
            libc::waitpid(pid, &mut st, 0);
        }
        if let Some(ref mut l) = lease {
            let _ = l.kill_and_cleanup();
        }
        let os_err = std::io::Error::from_raw_os_error(errno_val);
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "KernelSandbox child setup failed at stage {}: {os_err}",
            child_stage_name(stage)
        )));
    }

    // `err_read` closed cleanly via O_CLOEXEC on execve().
    let _ = unsafe { OwnedFd::from_raw_fd(err_read.into_raw_fd_safe()) };

    Ok(IsolatedChildProcess {
        pid: pid as u32,
        backend: SandboxBackendKind::Kernel,
        cgroup_lease: lease,
        stdin: stdin_parent,
        stdout: stdout_parent,
        stderr: stderr_parent,
        managed_child: None,
        waited: false,
    })
}

#[cfg(target_os = "linux")]
trait IntoRawFdSafe {
    fn into_raw_fd_safe(self) -> std::os::fd::RawFd;
}

#[cfg(target_os = "linux")]
impl IntoRawFdSafe for File {
    fn into_raw_fd_safe(self) -> std::os::fd::RawFd {
        use std::os::fd::IntoRawFd;
        self.into_raw_fd()
    }
}

#[cfg(target_os = "linux")]
#[inline]
fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

#[cfg(target_os = "linux")]
fn report_child_err_and_exit(err_fd: std::os::fd::RawFd, stage: u8, errno: i32) -> ! {
    let errno_bytes = errno.to_ne_bytes();
    let payload = [
        stage,
        errno_bytes[0],
        errno_bytes[1],
        errno_bytes[2],
        errno_bytes[3],
    ];
    // SAFETY: writing 5-byte error report to `err_fd` before `_exit`.
    unsafe {
        libc::write(err_fd, payload.as_ptr().cast(), payload.len());
        libc::_exit(126);
    }
}

#[cfg(target_os = "linux")]
fn child_stage_name(stage: u8) -> &'static str {
    match stage {
        1 => "stdio_dup2",
        2 => "cgroup_attach",
        3 => "rlimit_memlock",
        4 => "set_ai_thread",
        5 => "cpu_affinity",
        6 => "chdir",
        7 => "enter_namespaces",
        8 => "pid_ns_fork",
        9 => "mount_proc",
        10 => "drop_uid_gid",
        11 => "selinux_exec_context",
        12 => "landlock_restrict_self",
        13 => "seccomp_filter",
        14 => "execve",
        _ => "unknown",
    }
}
