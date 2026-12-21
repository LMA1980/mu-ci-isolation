use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::IsolationError;
use crate::kernel::k3_hw::apply_rlimit_memlock;
use crate::kernel::seccomp::SeccompFilterBuilder;
use crate::kernel::selinux::{detect_host_mac_posture, HostMacPosture};
use crate::policy::{normalize_clean_path, resolve_canonical_or_ancestor, EffectiveSandboxPolicy};

pub const ACCESS_READ_FILE: u32 = 1 << 0;
pub const ACCESS_READ_DIR: u32 = 1 << 1;
pub const ACCESS_WRITE_FILE: u32 = 1 << 2;
pub const ACCESS_REMOVE_FILE: u32 = 1 << 3;
pub const ACCESS_REMOVE_DIR: u32 = 1 << 4;
pub const ACCESS_MAKE_REG: u32 = 1 << 5;
pub const ACCESS_MAKE_DIR: u32 = 1 << 6;
pub const ACCESS_TRUNCATE: u32 = 1 << 7;
pub const ACCESS_EXECUTE: u32 = 1 << 8;
pub const ACCESS_MAKE_SYM: u32 = 1 << 9;
pub const ACCESS_MAKE_FIFO: u32 = 1 << 10;
pub const ACCESS_MAKE_SOCK: u32 = 1 << 11;
pub const ACCESS_REFER: u32 = 1 << 12;
pub const ACCESS_IOCTL_DEV: u32 = 1 << 13;

/// Read-only filesystem access bitmask (`read_file | read_dir`).
pub const READ_ACCESS: u32 = ACCESS_READ_FILE | ACCESS_READ_DIR;

/// Read-write filesystem access bitmask (`read + write + create + remove + symlink + fifo + sock + refer + truncate`).
pub const WRITE_ACCESS: u32 = ACCESS_READ_FILE
    | ACCESS_READ_DIR
    | ACCESS_WRITE_FILE
    | ACCESS_REMOVE_FILE
    | ACCESS_REMOVE_DIR
    | ACCESS_MAKE_REG
    | ACCESS_MAKE_DIR
    | ACCESS_TRUNCATE
    | ACCESS_MAKE_SYM
    | ACCESS_MAKE_FIFO
    | ACCESS_MAKE_SOCK
    | ACCESS_REFER;

/// Execute filesystem access bitmask (`read_file | read_dir | execute`).
pub const EXEC_ACCESS: u32 = ACCESS_READ_FILE | ACCESS_READ_DIR | ACCESS_EXECUTE;

/// File-compatible subset of `ACCESS_*` rights (excluding directory-only rights rejected by
/// `landlock::PathBeneath` under `CompatLevel::HardRequirement`).
#[cfg(any(target_os = "linux", test))]
const FILE_COMPATIBLE_ACCESS_MASK: u32 =
    ACCESS_READ_FILE | ACCESS_WRITE_FILE | ACCESS_TRUNCATE | ACCESS_EXECUTE | ACCESS_IOCTL_DEV;

/// Restrict a raw `ACCESS_*` bitmask to file-compatible rights when the target path is not a
/// directory (e.g. regular files like `/etc/hosts` or device nodes like `/dev/null`).
#[cfg(any(target_os = "linux", test))]
#[inline]
pub(crate) fn filter_access_mask_for_entry(access_mask: u32, is_dir: bool) -> u32 {
    if is_dir {
        access_mask
    } else {
        access_mask & FILE_COMPATIBLE_ACCESS_MASK
    }
}

#[cfg(target_os = "linux")]
const WRITE_BIT_MASK: u32 = ACCESS_WRITE_FILE
    | ACCESS_REMOVE_FILE
    | ACCESS_REMOVE_DIR
    | ACCESS_MAKE_REG
    | ACCESS_MAKE_DIR
    | ACCESS_TRUNCATE
    | ACCESS_MAKE_SYM
    | ACCESS_MAKE_FIFO
    | ACCESS_MAKE_SOCK
    | ACCESS_REFER
    | ACCESS_IOCTL_DEV;

#[cfg(target_os = "linux")]
const READ_OR_EXEC_BIT_MASK: u32 = ACCESS_READ_FILE | ACCESS_READ_DIR | ACCESS_EXECUTE;

/// A deterministic Landlock filesystem path rule with merged access bitflags.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub struct LandlockPathRule {
    pub path: PathBuf,
    pub access_mask: u32,
}

/// Network and Scope options for Landlock ABI V4-V6 ruleset enforcement.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub struct LandlockApplyOptions {
    #[serde(default)]
    pub bind_tcp_ports: Vec<u16>,
    #[serde(default)]
    pub connect_tcp_ports: Vec<u16>,
    #[serde(default)]
    pub scope_abstract_unix: bool,
    #[serde(default)]
    pub scope_signal: bool,
    #[serde(default)]
    pub strict_write_paths: bool,
    #[serde(default = "default_true")]
    pub set_no_new_privs: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for LandlockApplyOptions {
    fn default() -> Self {
        Self {
            bind_tcp_ports: Vec::new(),
            connect_tcp_ports: Vec::new(),
            scope_abstract_unix: false,
            scope_signal: false,
            strict_write_paths: false,
            set_no_new_privs: true,
        }
    }
}

/// Structured Landlock enforcement telemetry returned by `apply_rules_with_options`.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub struct LandlockEnforcementStatus {
    pub enforced: bool,
    pub status: String,
    pub effective_abi: Option<u32>,
    pub no_new_privs: bool,
    pub applied_fs_rules: usize,
    pub skipped_missing_rules: usize,
    pub applied_net_rules: usize,
}

/// Reusable startup self-confinement specification for platform daemons.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub struct DaemonSandboxSpec {
    pub service_name: String,
    pub memlock_limit_kb: u64,
    pub enforce_landlock: bool,
    pub set_no_new_privs: bool,
    pub require_selinux: bool,
    pub require_apparmor: bool,
    pub read_paths: Vec<PathBuf>,
    pub write_paths: Vec<PathBuf>,
    pub exec_paths: Vec<PathBuf>,
    pub bind_tcp_ports: Vec<u16>,
    pub connect_tcp_ports: Vec<u16>,
    pub scope_abstract_unix: bool,
    pub scope_signal: bool,
}

impl Default for DaemonSandboxSpec {
    fn default() -> Self {
        Self {
            service_name: String::new(),
            memlock_limit_kb: 65_536,
            enforce_landlock: true,
            set_no_new_privs: true,
            require_selinux: false,
            require_apparmor: false,
            read_paths: Vec::new(),
            write_paths: Vec::new(),
            exec_paths: Vec::new(),
            bind_tcp_ports: Vec::new(),
            connect_tcp_ports: Vec::new(),
            scope_abstract_unix: false,
            scope_signal: false,
        }
    }
}

/// Kernel enforcement proof returned by [`apply_daemon_self_sandbox`].
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub struct DaemonSandboxReport {
    pub service_name: String,
    pub memlock_bytes: u64,
    pub no_new_privs: bool,
    pub landlock: Option<LandlockEnforcementStatus>,
    pub mac_posture: HostMacPosture,
}

/// Pre-constructed Landlock ruleset FD ready for async-signal-safe `landlock_restrict_self`
/// inside a child `pre_exec` hook.
#[cfg(target_os = "linux")]
pub(crate) struct PreparedLandlockRuleset {
    pub(crate) fd: Option<std::os::fd::OwnedFd>,
}

/// Builder for converting an `EffectiveSandboxPolicy` into deterministic Landlock LSM path rules.
pub struct LandlockRuleBuilder;

impl LandlockRuleBuilder {
    /// Convert `policy.read_paths`, `policy.write_paths`, and `policy.exec_paths` into a
    /// deterministic, sorted, deduplicated list of `LandlockPathRule` entries, merging
    /// bitmasks when a path is granted multiple access modes.
    pub fn build_rules(
        policy: &EffectiveSandboxPolicy,
    ) -> Result<Vec<LandlockPathRule>, IsolationError> {
        Self::build_rules_from_paths(&policy.read_paths, &policy.write_paths, &policy.exec_paths)
    }

    /// Build deterministic merged Landlock rules from raw read, write, and exec path lists.
    pub fn build_rules_from_paths(
        read_paths: &[PathBuf],
        write_paths: &[PathBuf],
        exec_paths: &[PathBuf],
    ) -> Result<Vec<LandlockPathRule>, IsolationError> {
        let mut merged: BTreeMap<PathBuf, u32> = BTreeMap::new();

        for (paths, mask) in [
            (read_paths, READ_ACCESS),
            (write_paths, WRITE_ACCESS),
            (exec_paths, EXEC_ACCESS),
        ] {
            for raw_path in paths {
                let clean = normalize_clean_path(raw_path).ok_or_else(|| {
                    IsolationError::SandboxExecutionFailed(format!(
                        "invalid Landlock path rule '{}': must be a normalized absolute path without '..'",
                        raw_path.display()
                    ))
                })?;
                let _ = resolve_canonical_or_ancestor(&clean)?;
                *merged.entry(clean).or_insert(0) |= mask;
            }
        }

        let rules = merged
            .into_iter()
            .map(|(path, access_mask)| LandlockPathRule { path, access_mask })
            .collect();

        Ok(rules)
    }

    /// Apply the Landlock ruleset (requiring ABI V1-V3 core FS rights and layering V4-V6 best-effort)
    /// to restrict the calling thread on Linux. On non-Linux hosts, validates all rule invariants
    /// and returns `Ok(())`.
    pub fn apply_rules(rules: &[LandlockPathRule]) -> Result<(), IsolationError> {
        let _ = Self::apply_rules_with_options(rules, &LandlockApplyOptions::default())?;
        Ok(())
    }

    /// Apply Landlock FS + optional V4 NetPort + V5 IoctlDev + V6 Scope rules and return
    /// structured enforcement telemetry.
    pub fn apply_rules_with_options(
        rules: &[LandlockPathRule],
        opts: &LandlockApplyOptions,
    ) -> Result<LandlockEnforcementStatus, IsolationError> {
        validate_rule_list(rules)?;

        #[cfg(target_os = "linux")]
        {
            let (ruleset, applied_fs_rules, skipped_missing_rules, applied_net_rules) =
                build_linux_ruleset(rules, opts)?;

            let status = ruleset.restrict_self().map_err(|e| {
                IsolationError::SandboxExecutionFailed(format!(
                    "Landlock restrict_self() failed: {e}"
                ))
            })?;

            if status.ruleset == landlock::RulesetStatus::NotEnforced {
                return Err(IsolationError::SandboxExecutionFailed(
                    "Landlock restrict_self() returned RulesetStatus::NotEnforced; failing closed"
                        .to_string(),
                ));
            }

            let effective_abi = match status.landlock {
                landlock::LandlockStatus::Available { effective_abi, .. } => {
                    Some((effective_abi as i32).max(0) as u32)
                }
                _ => None,
            };

            let status_str = match status.ruleset {
                landlock::RulesetStatus::FullyEnforced => "FullyEnforced",
                landlock::RulesetStatus::PartiallyEnforced => "PartiallyEnforced",
                landlock::RulesetStatus::NotEnforced => "NotEnforced",
            }
            .to_string();

            Ok(LandlockEnforcementStatus {
                enforced: true,
                status: status_str,
                effective_abi,
                no_new_privs: status.no_new_privs,
                applied_fs_rules,
                skipped_missing_rules,
                applied_net_rules,
            })
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = opts;
            Ok(LandlockEnforcementStatus {
                enforced: false,
                status: "NonLinux".to_string(),
                effective_abi: None,
                no_new_privs: opts.set_no_new_privs,
                applied_fs_rules: rules.len(),
                skipped_missing_rules: 0,
                applied_net_rules: opts.bind_tcp_ports.len() + opts.connect_tcp_ports.len(),
            })
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn prepare_ruleset(
        rules: &[LandlockPathRule],
        opts: &LandlockApplyOptions,
    ) -> Result<PreparedLandlockRuleset, IsolationError> {
        validate_rule_list(rules)?;
        let (ruleset, _, _, _) = build_linux_ruleset(rules, opts)?;
        let fd: Option<std::os::fd::OwnedFd> = ruleset.into();
        if fd.is_none() {
            return Err(IsolationError::SandboxExecutionFailed(
                "Landlock ruleset creation produced no kernel ruleset fd; failing closed"
                    .to_string(),
            ));
        }
        Ok(PreparedLandlockRuleset { fd })
    }
}

/// Apply bounded `RLIMIT_MEMLOCK`, verify host MAC posture, set `PR_SET_NO_NEW_PRIVS`, and
/// enforce Landlock self-sandboxing for a long-running platform daemon at startup.
pub fn apply_daemon_self_sandbox(
    spec: &DaemonSandboxSpec,
) -> Result<DaemonSandboxReport, IsolationError> {
    if spec.service_name.trim().is_empty() {
        return Err(IsolationError::InvalidProfileConfig {
            reason: "DaemonSandboxSpec::service_name must not be empty".to_string(),
        });
    }

    let memlock_bytes = apply_rlimit_memlock(spec.memlock_limit_kb)?;
    let mac_posture = detect_host_mac_posture();

    if spec.require_selinux && !mac_posture.selinux_enforcing {
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "daemon '{}' requires enforcing SELinux, but SELinux is not enforcing on this host",
            spec.service_name
        )));
    }

    if spec.require_apparmor && !mac_posture.apparmor_active {
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "daemon '{}' requires AppArmor MAC confinement, but AppArmor is not active on this host",
            spec.service_name
        )));
    }

    if spec.set_no_new_privs {
        SeccompFilterBuilder::enforce_no_new_privs()?;
    }

    let rules = LandlockRuleBuilder::build_rules_from_paths(
        &spec.read_paths,
        &spec.write_paths,
        &spec.exec_paths,
    )?;

    let landlock = if spec.enforce_landlock {
        let opts = LandlockApplyOptions {
            bind_tcp_ports: spec.bind_tcp_ports.clone(),
            connect_tcp_ports: spec.connect_tcp_ports.clone(),
            scope_abstract_unix: spec.scope_abstract_unix,
            scope_signal: spec.scope_signal,
            strict_write_paths: false,
            set_no_new_privs: spec.set_no_new_privs,
        };
        Some(LandlockRuleBuilder::apply_rules_with_options(
            &rules, &opts,
        )?)
    } else {
        None
    };

    let no_new_privs = read_proc_no_new_privs().unwrap_or(spec.set_no_new_privs);

    Ok(DaemonSandboxReport {
        service_name: spec.service_name.clone(),
        memlock_bytes,
        no_new_privs,
        landlock,
        mac_posture,
    })
}

fn read_proc_no_new_privs() -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(val) = line.strip_prefix("NoNewPrivs:") {
                return Some(val.trim() == "1");
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn validate_rule_list(rules: &[LandlockPathRule]) -> Result<(), IsolationError> {
    for rule in rules {
        if rule.access_mask == 0 {
            return Err(IsolationError::SandboxExecutionFailed(format!(
                "Landlock rule for '{}' has an empty access_mask (0)",
                rule.path.display()
            )));
        }
        if normalize_clean_path(&rule.path).is_none() {
            return Err(IsolationError::SandboxExecutionFailed(format!(
                "Landlock rule path '{}' is not a normalized absolute path",
                rule.path.display()
            )));
        }
    }
    Ok(())
}

#[allow(dead_code)]
fn is_tmp_path(path: &Path) -> bool {
    path == Path::new("/tmp")
        || path.starts_with("/tmp/")
        || path == Path::new("/private/tmp")
        || path.starts_with("/private/tmp/")
}

/// Probe the running Linux kernel's Landlock ABI version via
/// `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`.
/// Returns `None` on non-Linux hosts or when Landlock is unsupported/disabled.
pub fn detect_landlock_abi() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1 << 0;
        // SAFETY: Passing NULL attr and 0 size with `LANDLOCK_CREATE_RULESET_VERSION` queries the ABI version.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<libc::c_void>(),
                0 as libc::size_t,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if rc >= 1 {
            Some(rc as u32)
        } else {
            None
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
fn build_linux_ruleset(
    rules: &[LandlockPathRule],
    opts: &LandlockApplyOptions,
) -> Result<(landlock::RulesetCreated, usize, usize, usize), IsolationError> {
    use landlock::{
        Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, NetPort, PathBeneath,
        PathFd, PathFdError, Ruleset, RulesetAttr, RulesetCreatedAttr, Scope, ABI,
    };
    use std::io::ErrorKind;

    let kernel_abi = detect_landlock_abi().unwrap_or(0);
    let require_v6 = kernel_abi >= 6;

    // On kernels with Landlock ABI >= 6, enforce ABI::V6 (AccessFs including IoctlDev,
    // AccessNet::{BindTcp, ConnectTcp}, and Scope::{AbstractUnixSocket, Signal}) as a
    // HardRequirement. On older ABI < 6 test kernels, require ABI::V3 core FS rights and
    // layer V4/V5/V6 best-effort.
    let mut builder = if require_v6 {
        Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(ABI::V6))
            .map_err(|e| {
                IsolationError::SandboxExecutionFailed(format!(
                    "failed to require Landlock ABI::V6 AccessFs rights: {e}"
                ))
            })?
    } else {
        Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(ABI::V3))
            .map_err(|e| {
                IsolationError::SandboxExecutionFailed(format!(
                    "failed to require Landlock ABI::V3 core FS rights: {e}"
                ))
            })?
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::IoctlDev)
            .map_err(|e| {
                IsolationError::SandboxExecutionFailed(format!(
                    "failed to configure Landlock ABI::V5 IoctlDev: {e}"
                ))
            })?
    };

    if !opts.bind_tcp_ports.is_empty() {
        builder = builder.handle_access(AccessNet::BindTcp).map_err(|e| {
            IsolationError::SandboxExecutionFailed(format!(
                "failed to configure Landlock ABI::V4 BindTcp: {e}"
            ))
        })?;
    }

    if !opts.connect_tcp_ports.is_empty() {
        builder = builder.handle_access(AccessNet::ConnectTcp).map_err(|e| {
            IsolationError::SandboxExecutionFailed(format!(
                "failed to configure Landlock ABI::V4 ConnectTcp: {e}"
            ))
        })?;
    }

    if opts.scope_abstract_unix {
        builder = builder.scope(Scope::AbstractUnixSocket).map_err(|e| {
            IsolationError::SandboxExecutionFailed(format!(
                "failed to configure Landlock ABI::V6 Scope::AbstractUnixSocket: {e}"
            ))
        })?;
    }

    if opts.scope_signal {
        builder = builder.scope(Scope::Signal).map_err(|e| {
            IsolationError::SandboxExecutionFailed(format!(
                "failed to configure Landlock ABI::V6 Scope::Signal: {e}"
            ))
        })?;
    }

    let mut ruleset = builder
        .create()
        .map_err(|e| {
            IsolationError::SandboxExecutionFailed(format!(
                "failed to create Landlock ruleset: {e}"
            ))
        })?
        .no_new_privs(opts.set_no_new_privs);

    // Optional ABI::V7 audit flag: log denied accesses after execve when supported.
    if kernel_abi >= 7 {
        match ruleset.log_new_exec(true) {
            Ok(updated) => {
                ruleset = updated;
            }
            Err(err) => {
                tracing::debug!(
                    "Landlock ABI {kernel_abi} declined RestrictSelfFlag::LogNewExec: {err}"
                );
                // Re-create is unnecessary; landlock-0.4 returns Err without mutating on unsupported flag.
                return Err(IsolationError::SandboxExecutionFailed(format!(
                    "failed to configure Landlock ABI::V7 LogNewExec audit flag: {err}"
                )));
            }
        }
    }

    let mut applied_fs_rules = 0usize;
    let mut applied_read_exec_rules = 0usize;
    let mut skipped_missing_rules = 0usize;
    let mut requested_read_exec_rules = 0usize;

    for rule in rules {
        let is_dir = std::fs::metadata(&rule.path)
            .map(|m| m.is_dir())
            .unwrap_or(true);
        let effective_mask = filter_access_mask_for_entry(rule.access_mask, is_dir);
        if effective_mask == 0 {
            continue;
        }

        let mut access = BitFlags::<AccessFs>::empty();
        if (effective_mask & ACCESS_READ_FILE) != 0 {
            access |= AccessFs::ReadFile;
        }
        if (effective_mask & ACCESS_READ_DIR) != 0 {
            access |= AccessFs::ReadDir;
        }
        if (effective_mask & ACCESS_WRITE_FILE) != 0 {
            access |= AccessFs::WriteFile;
        }
        if (effective_mask & ACCESS_REMOVE_FILE) != 0 {
            access |= AccessFs::RemoveFile;
        }
        if (effective_mask & ACCESS_REMOVE_DIR) != 0 {
            access |= AccessFs::RemoveDir;
        }
        if (effective_mask & ACCESS_MAKE_REG) != 0 {
            access |= AccessFs::MakeReg;
        }
        if (effective_mask & ACCESS_MAKE_DIR) != 0 {
            access |= AccessFs::MakeDir;
        }
        if (effective_mask & ACCESS_TRUNCATE) != 0 {
            access |= AccessFs::Truncate;
        }
        if (effective_mask & ACCESS_EXECUTE) != 0 {
            access |= AccessFs::Execute;
        }
        if (effective_mask & ACCESS_MAKE_SYM) != 0 {
            access |= AccessFs::MakeSym;
        }
        if (effective_mask & ACCESS_MAKE_FIFO) != 0 {
            access |= AccessFs::MakeFifo;
        }
        if (effective_mask & ACCESS_MAKE_SOCK) != 0 {
            access |= AccessFs::MakeSock;
        }
        if (effective_mask & ACCESS_REFER) != 0 {
            access |= AccessFs::Refer;
        }
        if (effective_mask & ACCESS_IOCTL_DEV) != 0 {
            access |= AccessFs::IoctlDev;
        }

        let has_read_exec = (effective_mask & READ_OR_EXEC_BIT_MASK) != 0;
        let has_write = (effective_mask & WRITE_BIT_MASK) != 0;
        if has_read_exec {
            requested_read_exec_rules += 1;
        }

        let path_fd = match PathFd::new(&rule.path) {
            Ok(fd) => fd,
            Err(PathFdError::OpenCall { source, .. }) if source.kind() == ErrorKind::NotFound => {
                if opts.strict_write_paths && has_write && !is_tmp_path(&rule.path) {
                    return Err(IsolationError::SandboxExecutionFailed(format!(
                        "strict_write_paths enabled: required write_path '{}' does not exist",
                        rule.path.display()
                    )));
                }
                skipped_missing_rules += 1;
                continue;
            }
            Err(e) => {
                return Err(IsolationError::SandboxExecutionFailed(format!(
                    "failed to open Landlock PathFd for '{}': {e}",
                    rule.path.display()
                )));
            }
        };

        ruleset = ruleset
            .add_rule(PathBeneath::new(path_fd, access))
            .map_err(|e| {
                IsolationError::SandboxExecutionFailed(format!(
                    "failed to add Landlock PathBeneath rule for '{}': {e}",
                    rule.path.display()
                ))
            })?;
        applied_fs_rules += 1;
        if has_read_exec {
            applied_read_exec_rules += 1;
        }
    }

    if requested_read_exec_rules > 0 && applied_read_exec_rules == 0 {
        return Err(IsolationError::SandboxExecutionFailed(
            "zero readable/executable Landlock path rules exist on host; failing closed"
                .to_string(),
        ));
    }

    let mut applied_net_rules = 0usize;
    for &port in &opts.bind_tcp_ports {
        ruleset = ruleset
            .add_rule(NetPort::new(port, AccessNet::BindTcp))
            .map_err(|e| {
                IsolationError::SandboxExecutionFailed(format!(
                    "failed to add Landlock BindTcp rule for port {port}: {e}"
                ))
            })?;
        applied_net_rules += 1;
    }

    for &port in &opts.connect_tcp_ports {
        ruleset = ruleset
            .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
            .map_err(|e| {
                IsolationError::SandboxExecutionFailed(format!(
                    "failed to add Landlock ConnectTcp rule for port {port}: {e}"
                ))
            })?;
        applied_net_rules += 1;
    }

    Ok((
        ruleset,
        applied_fs_rules,
        skipped_missing_rules,
        applied_net_rules,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{NetworkEgressMode, SandboxBackendKind};

    fn sample_effective_policy() -> EffectiveSandboxPolicy {
        EffectiveSandboxPolicy {
            node_id: "worker-riscv64".to_string(),
            arch: "riscv64gc".to_string(),
            backend: SandboxBackendKind::Kernel,
            read_paths: vec![
                PathBuf::from("/usr"),
                PathBuf::from("/var/lib/action-runner/workspaces/repo"),
            ],
            write_paths: vec![
                PathBuf::from("/tmp"),
                PathBuf::from("/var/lib/action-runner/workspaces/repo"),
            ],
            exec_paths: vec![PathBuf::from("/usr"), PathBuf::from("/usr/bin")],
            network_mode: NetworkEgressMode::Offline,
            memlock_limit_kb: 65536,
            max_pids: 64,
            max_memory_mb: 4096,
            max_cpu_cores: 8,
            cpu_affinity_mask: Some(0x00FF),
            require_set_ai_thread: false,
            bind_tcp_ports: vec![],
            connect_tcp_ports: vec![],
            selinux_exec_context: None,
            strict_write_paths: false,
        }
    }

    #[test]
    fn test_landlock_rule_builder_merges_and_sorts_deterministically() {
        let policy = sample_effective_policy();
        let rules = LandlockRuleBuilder::build_rules(&policy).expect("build Landlock rules");

        assert_eq!(rules.len(), 4);
        assert_eq!(rules[0].path, PathBuf::from("/tmp"));
        assert_eq!(rules[0].access_mask, WRITE_ACCESS);
        assert_ne!(WRITE_ACCESS & ACCESS_MAKE_SYM, 0);
        assert_ne!(WRITE_ACCESS & ACCESS_MAKE_FIFO, 0);
        assert_ne!(WRITE_ACCESS & ACCESS_MAKE_SOCK, 0);
        assert_ne!(WRITE_ACCESS & ACCESS_REFER, 0);

        // /usr appears in both read_paths and exec_paths
        assert_eq!(rules[1].path, PathBuf::from("/usr"));
        assert_eq!(rules[1].access_mask, READ_ACCESS | EXEC_ACCESS);

        assert_eq!(rules[2].path, PathBuf::from("/usr/bin"));
        assert_eq!(rules[2].access_mask, EXEC_ACCESS);

        // /var/lib/action-runner/workspaces/repo appears in both read_paths and write_paths
        assert_eq!(
            rules[3].path,
            PathBuf::from("/var/lib/action-runner/workspaces/repo")
        );
        assert_eq!(rules[3].access_mask, READ_ACCESS | WRITE_ACCESS);
    }

    #[test]
    fn test_filter_access_mask_strips_dir_only_bits_for_files() {
        let dir_mask = READ_ACCESS | WRITE_ACCESS | EXEC_ACCESS | ACCESS_IOCTL_DEV;
        assert_eq!(filter_access_mask_for_entry(dir_mask, true), dir_mask);

        let file_mask = filter_access_mask_for_entry(dir_mask, false);
        assert_ne!(file_mask & ACCESS_READ_FILE, 0);
        assert_ne!(file_mask & ACCESS_WRITE_FILE, 0);
        assert_ne!(file_mask & ACCESS_TRUNCATE, 0);
        assert_ne!(file_mask & ACCESS_EXECUTE, 0);
        assert_ne!(file_mask & ACCESS_IOCTL_DEV, 0);
        assert_eq!(file_mask & ACCESS_READ_DIR, 0);
        assert_eq!(file_mask & ACCESS_REMOVE_DIR, 0);
        assert_eq!(file_mask & ACCESS_REMOVE_FILE, 0);
        assert_eq!(file_mask & ACCESS_MAKE_DIR, 0);
        assert_eq!(file_mask & ACCESS_MAKE_REG, 0);
        assert_eq!(file_mask & ACCESS_MAKE_SYM, 0);
        assert_eq!(file_mask & ACCESS_MAKE_FIFO, 0);
        assert_eq!(file_mask & ACCESS_MAKE_SOCK, 0);
        assert_eq!(file_mask & ACCESS_REFER, 0);
    }

    #[test]
    fn test_landlock_rule_builder_rejects_relative_or_traversal_path() {
        let mut policy = sample_effective_policy();
        policy.read_paths.push(PathBuf::from("/usr/../etc/shadow"));
        let err = LandlockRuleBuilder::build_rules(&policy).unwrap_err();
        assert!(matches!(err, IsolationError::SandboxExecutionFailed(_)));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_daemon_self_sandbox_validation_and_non_linux_or_linux_behavior() {
        let mut bad_spec = DaemonSandboxSpec::default();
        assert!(apply_daemon_self_sandbox(&bad_spec).is_err());

        bad_spec.service_name = "mu-ci-test-daemon".to_string();
        bad_spec.require_selinux = true;
        // Unless running on an enforcing SELinux host, this must fail closed
        if !detect_host_mac_posture().selinux_enforcing {
            assert!(apply_daemon_self_sandbox(&bad_spec).is_err());
        }

        // On non-Linux (macOS), enforce_landlock validates and returns report cleanly.
        // On Linux, skip actually confining the shared unit-test process; subprocess tests verify enforcement.
        #[cfg(not(target_os = "linux"))]
        {
            let spec = DaemonSandboxSpec {
                service_name: "mu-ci-test-daemon".to_string(),
                memlock_limit_kb: 65_536,
                enforce_landlock: true,
                set_no_new_privs: true,
                require_selinux: false,
                require_apparmor: false,
                read_paths: vec![PathBuf::from("/usr")],
                write_paths: vec![PathBuf::from("/tmp")],
                exec_paths: vec![PathBuf::from("/usr/bin")],
                bind_tcp_ports: vec![8443],
                connect_tcp_ports: vec![8444],
                scope_abstract_unix: true,
                scope_signal: true,
            };
            let report = apply_daemon_self_sandbox(&spec).expect("daemon self sandbox report");
            assert_eq!(report.service_name, "mu-ci-test-daemon");
            assert_eq!(report.memlock_bytes, 65_536 * 1024);
            assert!(report.landlock.is_some());
        }
    }
}
