use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::IsolationError;
use crate::policy::HostCeilingConfig;

pub const DEFAULT_SECURITY_LSM_PATH: &str = "/sys/kernel/security/lsm";
pub const DEFAULT_SELINUX_ENFORCE_PATH: &str = "/sys/fs/selinux/enforce";
pub const DEFAULT_APPARMOR_ATTR_PATH: &str = "/proc/self/attr/apparmor/current";
pub const DEFAULT_PROC_ATTR_CURRENT_PATH: &str = "/proc/self/attr/current";
pub const DEFAULT_PROC_THREAD_ATTR_EXEC_PATH: &str = "/proc/thread-self/attr/exec";

/// Observed Linux kernel Mandatory Access Control (MAC) LSM posture on the host.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone, Default)]
pub struct HostMacPosture {
    pub active_lsms: Vec<String>,
    pub landlock_lsm_active: bool,
    pub selinux_mounted: bool,
    pub selinux_enforcing: bool,
    pub apparmor_active: bool,
    pub apparmor_profile: Option<String>,
}

/// Detect active kernel LSMs, SELinux enforce state, and AppArmor confinement posture.
pub fn detect_host_mac_posture() -> HostMacPosture {
    detect_host_mac_posture_from_paths(
        Path::new(DEFAULT_SECURITY_LSM_PATH),
        Path::new(DEFAULT_SELINUX_ENFORCE_PATH),
        Path::new(DEFAULT_APPARMOR_ATTR_PATH),
        Path::new(DEFAULT_PROC_ATTR_CURRENT_PATH),
    )
}

/// Testable implementation of [`detect_host_mac_posture`] parameterized by procfs/sysfs paths.
pub fn detect_host_mac_posture_from_paths(
    lsm_path: &Path,
    selinux_enforce_path: &Path,
    apparmor_attr_path: &Path,
    proc_attr_current_path: &Path,
) -> HostMacPosture {
    let active_lsms: Vec<String> = fs::read_to_string(lsm_path)
        .ok()
        .map(|s| {
            s.trim()
                .split(',')
                .map(|part| part.trim().to_string())
                .filter(|part| !part.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let landlock_lsm_active = active_lsms.iter().any(|lsm| lsm == "landlock");
    let apparmor_in_lsm = active_lsms.iter().any(|lsm| lsm == "apparmor");

    let (selinux_mounted, selinux_enforcing) = match fs::read_to_string(selinux_enforce_path) {
        Ok(content) => (true, content.trim() == "1"),
        Err(_) => (false, false),
    };

    let apparmor_profile = read_trimmed_attr(apparmor_attr_path).or_else(|| {
        if apparmor_in_lsm && !selinux_mounted {
            read_trimmed_attr(proc_attr_current_path)
        } else {
            None
        }
    });

    let apparmor_active = apparmor_in_lsm || apparmor_profile.is_some();

    HostMacPosture {
        active_lsms,
        landlock_lsm_active,
        selinux_mounted,
        selinux_enforcing,
        apparmor_active,
        apparmor_profile,
    }
}

fn read_trimmed_attr(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Conditional SELinux / AppArmor MAC enforcer.
pub struct SelinuxEnforcer;

impl SelinuxEnforcer {
    /// Apply an SELinux exec context when SELinux is mounted, or enforce host MAC requirements
    /// when SELinux is unmounted (failing closed if `ceiling.require_selinux` or
    /// `ceiling.require_apparmor` is unsatisfied).
    pub fn apply_exec_context(
        context: Option<&str>,
        ceiling: &HostCeilingConfig,
    ) -> Result<(), IsolationError> {
        Self::apply_exec_context_with_paths(
            context,
            ceiling,
            Path::new(DEFAULT_SECURITY_LSM_PATH),
            Path::new(DEFAULT_SELINUX_ENFORCE_PATH),
            Path::new(DEFAULT_PROC_THREAD_ATTR_EXEC_PATH),
            Path::new(DEFAULT_APPARMOR_ATTR_PATH),
            Path::new(DEFAULT_PROC_ATTR_CURRENT_PATH),
        )
    }

    /// Testable SELinux / host MAC enforcement parameterized by sysfs/procfs paths.
    pub fn apply_exec_context_with_paths(
        context: Option<&str>,
        ceiling: &HostCeilingConfig,
        lsm_path: &Path,
        selinux_enforce_path: &Path,
        proc_thread_attr_exec_path: &Path,
        apparmor_attr_path: &Path,
        proc_attr_current_path: &Path,
    ) -> Result<(), IsolationError> {
        let posture = detect_host_mac_posture_from_paths(
            lsm_path,
            selinux_enforce_path,
            apparmor_attr_path,
            proc_attr_current_path,
        );

        if posture.selinux_mounted {
            if ceiling.require_selinux && !posture.selinux_enforcing {
                return Err(IsolationError::SandboxExecutionFailed(
                    "SELinux is required in enforcing mode by HostCeiling, but /sys/fs/selinux/enforce is not '1'"
                        .to_string(),
                ));
            }

            if let Some(ctx) = context {
                if ctx.trim().is_empty() {
                    return Err(IsolationError::InvalidProfileConfig {
                        reason: "selinux_exec_context must not be empty".to_string(),
                    });
                }
                if !ceiling.allowed_selinux_contexts.iter().any(|c| c == ctx) {
                    return Err(IsolationError::SecurityGrantDenied {
                        violated_layer: "HostCeiling".to_string(),
                        offending_field: "selinux_exec_context".to_string(),
                        requested_value: ctx.to_string(),
                        ceiling_value: format!("{:?}", ceiling.allowed_selinux_contexts),
                    });
                }
                fs::write(proc_thread_attr_exec_path, format!("{ctx}\0")).map_err(|e| {
                    IsolationError::SandboxExecutionFailed(format!(
                        "failed to write SELinux exec context '{ctx}' to '{}': {e}",
                        proc_thread_attr_exec_path.display()
                    ))
                })?;
            }
            return Ok(());
        }

        if ceiling.require_selinux {
            return Err(IsolationError::SandboxExecutionFailed(
                "SELinux is required by HostCeiling, but /sys/fs/selinux/enforce is not mounted"
                    .to_string(),
            ));
        }

        if ceiling.require_apparmor && !posture.apparmor_active {
            return Err(IsolationError::SandboxExecutionFailed(
                "AppArmor is required by HostCeiling, but AppArmor LSM is not active".to_string(),
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{SandboxBackendKind, MAX_K3_MEMLOCK_KB};
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn base_ceiling() -> HostCeilingConfig {
        HostCeilingConfig {
            node_id: "node-a".to_string(),
            arch: "x86_64".to_string(),
            allowed_backends: vec![SandboxBackendKind::Kernel],
            allowed_read_prefixes: vec![PathBuf::from("/usr")],
            allowed_write_prefixes: vec![PathBuf::from("/tmp")],
            allowed_exec_prefixes: vec![PathBuf::from("/usr/bin")],
            allowed_egress_cidrs: vec![],
            max_memlock_kb: MAX_K3_MEMLOCK_KB,
            max_cpu_cores: 4,
            max_memory_mb: 8192,
            max_pids: 256,
            allow_spacemit_ai_thread: false,
            allowed_selinux_contexts: vec!["system_u:system_r:mu_ci_sandbox_t:s0".to_string()],
            require_selinux: false,
            require_apparmor: false,
            allowed_bind_tcp_ports: vec![],
            allowed_connect_tcp_ports: vec![],
        }
    }

    #[test]
    fn test_detect_mac_posture_apparmor_and_landlock() {
        let dir = TempDir::new().unwrap();
        let lsm = dir.path().join("lsm");
        let selinux = dir.path().join("enforce");
        let aa_attr = dir.path().join("aa_current");
        let attr = dir.path().join("attr_current");

        fs::write(&lsm, "lockdown,capability,landlock,yama,apparmor\n").unwrap();
        fs::write(&aa_attr, "usr.local.bin.mu-ci-worker (complain)\n").unwrap();

        let posture = detect_host_mac_posture_from_paths(&lsm, &selinux, &aa_attr, &attr);
        assert!(posture.landlock_lsm_active);
        assert!(!posture.selinux_mounted);
        assert!(!posture.selinux_enforcing);
        assert!(posture.apparmor_active);
        assert_eq!(
            posture.apparmor_profile.as_deref(),
            Some("usr.local.bin.mu-ci-worker (complain)")
        );
    }

    #[test]
    fn test_selinux_enforcer_conditional_and_fail_closed() {
        let dir = TempDir::new().unwrap();
        let lsm = dir.path().join("lsm");
        let selinux = dir.path().join("enforce");
        let exec_attr = dir.path().join("exec");
        let aa_attr = dir.path().join("aa_current");
        let attr = dir.path().join("attr_current");

        fs::write(&lsm, "lockdown,capability,landlock,apparmor\n").unwrap();
        fs::write(&aa_attr, "unconfined\n").unwrap();

        // 1. Unmounted SELinux + require_selinux=false -> clean verification
        let mut ceiling = base_ceiling();
        SelinuxEnforcer::apply_exec_context_with_paths(
            None, &ceiling, &lsm, &selinux, &exec_attr, &aa_attr, &attr,
        )
        .expect("unmounted SELinux passes when require_selinux=false");

        // 2. Unmounted SELinux + require_selinux=true -> fail closed
        ceiling.require_selinux = true;
        assert!(SelinuxEnforcer::apply_exec_context_with_paths(
            None, &ceiling, &lsm, &selinux, &exec_attr, &aa_attr, &attr,
        )
        .is_err());

        // 3. Mounted enforcing SELinux writes valid context and rejects unapproved context
        fs::write(&selinux, "1\n").unwrap();
        fs::write(&exec_attr, "").unwrap();
        SelinuxEnforcer::apply_exec_context_with_paths(
            Some("system_u:system_r:mu_ci_sandbox_t:s0"),
            &ceiling,
            &lsm,
            &selinux,
            &exec_attr,
            &aa_attr,
            &attr,
        )
        .expect("approved SELinux context writes cleanly");
        assert_eq!(
            fs::read_to_string(&exec_attr).unwrap(),
            "system_u:system_r:mu_ci_sandbox_t:s0\0"
        );

        let err = SelinuxEnforcer::apply_exec_context_with_paths(
            Some("unconfined_u:unconfined_r:unconfined_t:s0"),
            &ceiling,
            &lsm,
            &selinux,
            &exec_attr,
            &aa_attr,
            &attr,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            IsolationError::SecurityGrantDenied {
                ref offending_field,
                ..
            } if offending_field == "selinux_exec_context"
        ));
    }
}
