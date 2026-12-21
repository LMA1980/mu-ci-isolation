//! Polkit-scoped transient system systemd unit builder for `RestrictedCidrs` egress containment.
//!
//! Systemd `IPAddressDeny=` / `IPAddressAllow=` cgroup-bpf enforcement operates exclusively in the
//! **system** manager scope (`--system` / `org.freedesktop.systemd1.Manager.StartTransientUnit`).
//! User-scope (`--user`) units do not reliably enforce cgroup-bpf egress filtering across fleet
//! kernels, so this module strictly targets system-scope transient units under
//! `mu-ci-isolation.slice`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde::{Deserialize, Serialize};

use crate::error::IsolationError;
use crate::kernel::cgroup::DEFAULT_ISOLATION_SLICE;
use crate::policy::{parse_cidr, NetworkEgressMode};

/// Default systemd-run executable path.
pub const DEFAULT_SYSTEMD_RUN_BIN: &str = "systemd-run";
/// Default systemctl executable path for `StopUnit` / `KillUnit` operations.
pub const DEFAULT_SYSTEMCTL_BIN: &str = "systemctl";
/// Default busctl executable path for direct system D-Bus `StartTransientUnit` calls.
pub const DEFAULT_BUSCTL_BIN: &str = "busctl";

/// Returns `true` when `network_mode` requires cgroup-bpf IP egress filtering via a system
/// transient systemd unit (`NetworkEgressMode::RestrictedCidrs`).
#[inline]
pub fn should_use_transient_egress(network_mode: &NetworkEgressMode) -> bool {
    matches!(network_mode, NetworkEgressMode::RestrictedCidrs(_))
}

/// Declarative specification for a system-scope transient systemd unit enforcing cgroup-bpf
/// IP egress containment, memory/swap/PID ceilings, and `NoNewPrivileges`.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub struct TransientUnitSpec {
    pub unit_name: String,
    pub slice: String,
    pub allow_cidrs: Vec<String>,
    pub memory_max_bytes: u64,
    pub memory_swap_max_bytes: u64,
    pub tasks_max: u32,
    pub no_new_privs: bool,
    pub user: Option<String>,
    pub group: Option<String>,
    pub working_dir: Option<PathBuf>,
    pub env_overrides: BTreeMap<String, String>,
    pub argv: Vec<OsString>,
    pub wait: bool,
    pub pipe_stdio: bool,
}

impl TransientUnitSpec {
    /// Construct a validated system-scope transient unit spec from policy ceilings and `argv`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        unit_name: impl Into<String>,
        allow_cidrs: Vec<String>,
        memory_max_bytes: u64,
        memory_swap_max_bytes: u64,
        tasks_max: u32,
        argv: Vec<OsString>,
    ) -> Result<Self, IsolationError> {
        let spec = Self {
            unit_name: unit_name.into(),
            slice: DEFAULT_ISOLATION_SLICE.to_string(),
            allow_cidrs,
            memory_max_bytes,
            memory_swap_max_bytes,
            tasks_max,
            no_new_privs: true,
            user: None,
            group: None,
            working_dir: None,
            env_overrides: BTreeMap::new(),
            argv,
            wait: true,
            pipe_stdio: true,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Validate all unit identifiers, slice names, CIDR allowlist entries, and resource bounds.
    pub fn validate(&self) -> Result<(), IsolationError> {
        validate_systemd_unit_name(&self.unit_name)?;

        let slice = self.slice.trim();
        if slice.is_empty()
            || !slice.ends_with(".slice")
            || slice.contains('/')
            || slice.contains("..")
            || slice.starts_with('-')
        {
            return Err(IsolationError::InvalidProfileConfig {
                reason: format!(
                    "invalid transient unit slice '{}': must be a valid *.slice name",
                    self.slice
                ),
            });
        }

        if self.memory_max_bytes == 0 {
            return Err(IsolationError::HardwareConstraintViolation {
                field: "memory_max_bytes".to_string(),
                reason: "transient unit MemoryMax must be greater than 0".to_string(),
            });
        }

        if self.tasks_max == 0 {
            return Err(IsolationError::HardwareConstraintViolation {
                field: "tasks_max".to_string(),
                reason: "transient unit TasksMax must be greater than 0".to_string(),
            });
        }

        for cidr in &self.allow_cidrs {
            if let Err(err) = parse_cidr(cidr) {
                return Err(IsolationError::InvalidProfileConfig {
                    reason: format!(
                        "invalid IPAddressAllow CIDR '{cidr}' in transient unit '{}': {err}",
                        self.unit_name
                    ),
                });
            }
        }

        if self.argv.is_empty() || self.argv[0].is_empty() {
            return Err(IsolationError::SandboxExecutionFailed(
                "transient unit argv must not be empty".to_string(),
            ));
        }

        for k in self.env_overrides.keys() {
            if k.is_empty() || k.contains('=') || k.contains('\0') {
                return Err(IsolationError::InvalidProfileConfig {
                    reason: format!("invalid environment variable name '{k}' in transient unit"),
                });
            }
        }

        if let Some(ref user) = self.user {
            validate_account_name(user, "user")?;
        }
        if let Some(ref group) = self.group {
            validate_account_name(group, "group")?;
        }

        Ok(())
    }

    /// Build `systemd-run --system` arguments enforcing `Slice=`, `IPAddressDeny=any`,
    /// `IPAddressAllow=<cidrs>`, `MemoryMax=`, `MemorySwapMax=`, `TasksMax=`, and
    /// `NoNewPrivileges=yes`.
    ///
    /// Never emits `--user` because user-scope units do not guarantee cgroup-bpf IP egress
    /// enforcement.
    pub fn build_systemd_run_args(&self) -> Result<Vec<OsString>, IsolationError> {
        self.validate()?;

        let mut args: Vec<OsString> = vec![
            OsString::from("--system"),
            OsString::from("--no-ask-password"),
            OsString::from("--collect"),
            OsString::from(format!("--unit={}", normalize_unit_name(&self.unit_name))),
            OsString::from(format!("--slice={}", self.slice.trim())),
        ];

        if self.wait {
            args.push(OsString::from("--wait"));
        }
        if self.pipe_stdio {
            args.push(OsString::from("--pipe"));
        }

        for (prop, val) in self.systemd_properties() {
            args.push(OsString::from("-p"));
            args.push(OsString::from(format!("{prop}={val}")));
        }

        if let Some(ref wd) = self.working_dir {
            args.push(OsString::from("-p"));
            args.push(OsString::from(format!("WorkingDirectory={}", wd.display())));
        }

        for (k, v) in &self.env_overrides {
            args.push(OsString::from("-E"));
            args.push(OsString::from(format!("{k}={v}")));
        }

        args.push(OsString::from("--"));
        args.extend(self.argv.iter().cloned());

        Ok(args)
    }

    /// Return ordered key/value unit properties for `StartTransientUnit` / `systemd-run -p`.
    pub fn systemd_properties(&self) -> Vec<(String, String)> {
        let mut props = vec![
            ("IPAddressDeny".to_string(), "any".to_string()),
            ("MemoryMax".to_string(), self.memory_max_bytes.to_string()),
            (
                "MemorySwapMax".to_string(),
                self.memory_swap_max_bytes.to_string(),
            ),
            ("TasksMax".to_string(), self.tasks_max.to_string()),
            (
                "NoNewPrivileges".to_string(),
                if self.no_new_privs { "yes" } else { "no" }.to_string(),
            ),
            ("KillMode".to_string(), "control-group".to_string()),
        ];

        for cidr in &self.allow_cidrs {
            props.push(("IPAddressAllow".to_string(), cidr.trim().to_string()));
        }

        if let Some(ref user) = self.user {
            props.push(("User".to_string(), user.clone()));
        }
        if let Some(ref group) = self.group {
            props.push(("Group".to_string(), group.clone()));
        }

        props
    }

    /// Build a structured `org.freedesktop.systemd1.Manager.StartTransientUnit` request payload.
    pub fn build_start_transient_unit_request(
        &self,
    ) -> Result<StartTransientUnitRequest, IsolationError> {
        self.validate()?;
        Ok(StartTransientUnitRequest {
            bus_scope: "system".to_string(),
            destination: "org.freedesktop.systemd1".to_string(),
            object_path: "/org/freedesktop/systemd1".to_string(),
            interface: "org.freedesktop.systemd1.Manager".to_string(),
            method: "StartTransientUnit".to_string(),
            unit_name: normalize_unit_name(&self.unit_name),
            mode: "fail".to_string(),
            slice: self.slice.trim().to_string(),
            properties: self.systemd_properties(),
            argv: self
                .argv
                .iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect(),
        })
    }

    /// Build a `std::process::Command` invoking `systemd-run --system` with this spec.
    pub fn build_systemd_run_command(&self) -> Result<Command, IsolationError> {
        let args = self.build_systemd_run_args()?;
        let mut cmd = Command::new(DEFAULT_SYSTEMD_RUN_BIN);
        cmd.args(args);
        Ok(cmd)
    }
}

/// Serializable representation of a system D-Bus `StartTransientUnit` call.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub struct StartTransientUnitRequest {
    pub bus_scope: String,
    pub destination: String,
    pub object_path: String,
    pub interface: String,
    pub method: String,
    pub unit_name: String,
    pub mode: String,
    pub slice: String,
    pub properties: Vec<(String, String)>,
    pub argv: Vec<String>,
}

/// Build `systemctl --system --no-ask-password stop <unit>` arguments (`StopUnit`).
pub fn build_stop_unit_args(unit_name: &str) -> Result<Vec<String>, IsolationError> {
    validate_systemd_unit_name(unit_name)?;
    Ok(vec![
        "--system".to_string(),
        "--no-ask-password".to_string(),
        "stop".to_string(),
        normalize_unit_name(unit_name),
    ])
}

/// Build `systemctl --system --no-ask-password kill --signal=<sig> <unit>` arguments (`KillUnit`).
pub fn build_kill_unit_args(unit_name: &str, signal: &str) -> Result<Vec<String>, IsolationError> {
    validate_systemd_unit_name(unit_name)?;
    let sig = signal.trim();
    if sig.is_empty()
        || !sig
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        return Err(IsolationError::InvalidProfileConfig {
            reason: format!("invalid signal name '{signal}' for KillUnit"),
        });
    }
    Ok(vec![
        "--system".to_string(),
        "--no-ask-password".to_string(),
        "kill".to_string(),
        format!("--signal={sig}"),
        normalize_unit_name(unit_name),
    ])
}

/// Lifecycle handle for managing a system-scope transient unit via `StopUnit` / `KillUnit`.
#[derive(Debug, Clone)]
pub struct TransientUnitHandle {
    pub unit_name: String,
}

impl TransientUnitHandle {
    /// Create a handle for an already-validated transient unit name.
    pub fn new(unit_name: impl Into<String>) -> Result<Self, IsolationError> {
        let raw = unit_name.into();
        validate_systemd_unit_name(&raw)?;
        Ok(Self {
            unit_name: normalize_unit_name(&raw),
        })
    }

    /// Invoke `systemctl --system --no-ask-password stop <unit>` (`StopUnit`).
    pub fn stop(&self) -> Result<Output, IsolationError> {
        let args = build_stop_unit_args(&self.unit_name)?;
        Command::new(DEFAULT_SYSTEMCTL_BIN)
            .args(args)
            .output()
            .map_err(IsolationError::Io)
    }

    /// Invoke `systemctl --system --no-ask-password kill --signal=<sig> <unit>` (`KillUnit`).
    pub fn kill(&self, signal: &str) -> Result<Output, IsolationError> {
        let args = build_kill_unit_args(&self.unit_name, signal)?;
        Command::new(DEFAULT_SYSTEMCTL_BIN)
            .args(args)
            .output()
            .map_err(IsolationError::Io)
    }
}

fn normalize_unit_name(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.ends_with(".service") || trimmed.ends_with(".scope") {
        trimmed.to_string()
    } else {
        format!("{trimmed}.service")
    }
}

fn validate_systemd_unit_name(name: &str) -> Result<(), IsolationError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.contains('/')
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | ':'))
    {
        return Err(IsolationError::InvalidProfileConfig {
            reason: format!(
                "invalid systemd transient unit name '{name}': contains disallowed characters"
            ),
        });
    }
    Ok(())
}

fn validate_account_name(name: &str, field: &str) -> Result<(), IsolationError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(IsolationError::InvalidProfileConfig {
            reason: format!("invalid {field} name '{name}' for transient unit"),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_transient_unit_emits_system_scope_and_never_user_scope() {
        let mut spec = TransientUnitSpec::new(
            "mu-sandbox-job-42",
            vec!["192.0.2.0/24".to_string(), "2001:db8::/32".to_string()],
            2 * 1024 * 1024 * 1024,
            0,
            256,
            vec![
                OsString::from("/usr/local/bin/mu-sandbox-exec"),
                OsString::from("--request-fd"),
                OsString::from("3"),
            ],
        )
        .expect("valid transient spec");
        spec.user = Some("mu-ci-worker".to_string());
        spec.group = Some("mu-ci-worker".to_string());

        let args = spec.build_systemd_run_args().expect("systemd-run args");
        let rendered: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        assert_eq!(rendered[0], "--system");
        assert!(!rendered.iter().any(|a| a == "--user"));
        assert!(rendered.contains(&"--unit=mu-sandbox-job-42.service".to_string()));
        assert!(rendered.contains(&"--slice=mu-ci-isolation.slice".to_string()));
        assert!(rendered.contains(&"IPAddressDeny=any".to_string()));
        assert!(rendered.contains(&"IPAddressAllow=192.0.2.0/24".to_string()));
        assert!(rendered.contains(&"IPAddressAllow=2001:db8::/32".to_string()));
        assert!(rendered.contains(&"MemoryMax=2147483648".to_string()));
        assert!(rendered.contains(&"MemorySwapMax=0".to_string()));
        assert!(rendered.contains(&"TasksMax=256".to_string()));
        assert!(rendered.contains(&"NoNewPrivileges=yes".to_string()));
        assert!(rendered.contains(&"User=mu-ci-worker".to_string()));
        assert!(rendered.contains(&"Group=mu-ci-worker".to_string()));

        let req = spec
            .build_start_transient_unit_request()
            .expect("StartTransientUnit request");
        assert_eq!(req.bus_scope, "system");
        assert_eq!(req.method, "StartTransientUnit");
        assert_eq!(req.unit_name, "mu-sandbox-job-42.service");
    }

    #[test]
    fn test_transient_unit_rejects_bad_cidr_slice_and_unit_names() {
        let err = TransientUnitSpec::new(
            "bad/unit",
            vec![],
            1024,
            0,
            64,
            vec![OsString::from("/bin/true")],
        )
        .unwrap_err();
        assert!(matches!(err, IsolationError::InvalidProfileConfig { .. }));

        let err = TransientUnitSpec::new(
            "mu-bad-cidr",
            vec!["not-a-cidr".to_string()],
            1024,
            0,
            64,
            vec![OsString::from("/bin/true")],
        )
        .unwrap_err();
        assert!(matches!(err, IsolationError::InvalidProfileConfig { .. }));

        let mut bad_slice = TransientUnitSpec::new(
            "mu-ok-name",
            vec![],
            1024,
            0,
            64,
            vec![OsString::from("/bin/true")],
        )
        .unwrap();
        bad_slice.slice = "not-a-slice.service".to_string();
        assert!(bad_slice.validate().is_err());

        let stop = build_stop_unit_args("mu-job-9").unwrap();
        assert_eq!(
            stop,
            vec!["--system", "--no-ask-password", "stop", "mu-job-9.service"]
        );

        let kill = build_kill_unit_args("mu-job-9", "SIGKILL").unwrap();
        assert_eq!(
            kill,
            vec![
                "--system",
                "--no-ask-password",
                "kill",
                "--signal=SIGKILL",
                "mu-job-9.service"
            ]
        );
        assert!(build_kill_unit_args("mu-job-9", "sigkill;rm").is_err());
    }

    #[test]
    fn test_should_use_transient_egress() {
        assert!(!should_use_transient_egress(&NetworkEgressMode::Offline));
        assert!(should_use_transient_egress(
            &NetworkEgressMode::RestrictedCidrs(vec!["192.0.2.0/24".to_string()])
        ));
    }
}
