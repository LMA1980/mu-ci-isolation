use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::IsolationError;

pub const DEFAULT_PROC_SELF_CGROUP_PATH: &str = "/proc/self/cgroup";
pub const DEFAULT_CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";
pub const DEFAULT_ISOLATION_SLICE: &str = "mu-ci-isolation.slice";

static CGROUP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Resource enforcement limits for a cgroup v2 sandbox lease.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub struct CgroupLimits {
    pub max_pids: u32,
    pub max_memory_bytes: u64,
    pub memory_swap_max_bytes: Option<u64>,
    pub max_cpu_cores: u32,
    pub cpuset_mask: Option<u32>,
    pub kill_on_drop: bool,
}

/// CGroup V2 enforcement behavior when creating a sandbox lease.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone, Copy, Default)]
pub enum CgroupEnforcementMode {
    /// Fail closed if a delegated cgroup v2 hierarchy cannot be created and configured.
    Required,
    /// Attempt full cgroup v2 isolation, falling back to `RLIMIT_NPROC` on unprivileged hosts
    /// lacking delegated cgroup write access.
    #[default]
    BestEffortWithRlimitFallback,
}

/// Active cgroup v2 sandbox lease (or `RLIMIT_NPROC` fallback metadata).
#[derive(Debug)]
pub struct CgroupLease {
    cgroup_dir: Option<PathBuf>,
    kill_on_drop: bool,
    rlimit_nproc_fallback: Option<u64>,
    cleaned_up: bool,
}

impl CgroupLease {
    /// Return the path to the created cgroup v2 sandbox directory, if cgroup v2 was enforced.
    pub fn cgroup_path(&self) -> Option<&Path> {
        self.cgroup_dir.as_deref()
    }

    /// Return `true` when backed by a real cgroup v2 directory (rather than RLIMIT fallback).
    pub fn is_cgroup_enforced(&self) -> bool {
        self.cgroup_dir.is_some()
    }

    /// Return the `RLIMIT_NPROC` fallback limit when cgroup v2 was unavailable in best-effort mode.
    pub fn rlimit_nproc_fallback(&self) -> Option<u64> {
        self.rlimit_nproc_fallback
    }

    /// Disarm automatic `kill_and_cleanup` on drop (used when handing off only a raw PID handle).
    pub fn disarm_drop(&mut self) {
        self.kill_on_drop = false;
    }

    /// Attach a running child PID to this cgroup by writing it to `cgroup.procs`.
    pub fn attach_pid(&self, pid: u32) -> Result<(), IsolationError> {
        let Some(ref dir) = self.cgroup_dir else {
            return Ok(());
        };
        if pid == 0 {
            return Err(IsolationError::SandboxExecutionFailed(
                "cannot attach PID 0 to cgroup.procs".to_string(),
            ));
        }
        let procs_path = dir.join("cgroup.procs");
        fs::write(&procs_path, format!("{pid}\n")).map_err(|e| {
            IsolationError::SandboxExecutionFailed(format!(
                "failed to attach PID {pid} to '{}': {e}",
                procs_path.display()
            ))
        })?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn open_procs_fd(&self) -> Result<Option<std::os::fd::OwnedFd>, IsolationError> {
        let Some(ref dir) = self.cgroup_dir else {
            return Ok(None);
        };
        let procs_path = dir.join("cgroup.procs");
        let file = OpenOptions::new()
            .write(true)
            .open(&procs_path)
            .map_err(|e| {
                IsolationError::SandboxExecutionFailed(format!(
                    "failed to open '{}' for pre_exec attachment: {e}",
                    procs_path.display()
                ))
            })?;
        Ok(Some(file.into()))
    }

    /// Terminate all processes in the sandbox cgroup (`cgroup.kill` + `SIGKILL` fallback)
    /// and remove the sandbox cgroup directory (`rmdir`).
    pub fn kill_and_cleanup(&mut self) -> Result<(), IsolationError> {
        if self.cleaned_up {
            return Ok(());
        }
        let Some(ref dir) = self.cgroup_dir else {
            self.cleaned_up = true;
            return Ok(());
        };

        let kill_file = dir.join("cgroup.kill");
        if kill_file.exists() {
            let _ = fs::write(&kill_file, "1\n");
        }

        #[cfg(target_os = "linux")]
        {
            if let Ok(procs) = fs::read_to_string(dir.join("cgroup.procs")) {
                for line in procs.lines() {
                    if let Ok(pid) = line.trim().parse::<libc::pid_t>() {
                        if pid > 0 {
                            // SAFETY: `kill(pid, SIGKILL)` with a valid positive PID.
                            unsafe {
                                libc::kill(pid, libc::SIGKILL);
                            }
                        }
                    }
                }
            }
        }

        let mut last_err = None;
        for _ in 0..10 {
            match fs::remove_dir(dir) {
                Ok(()) => {
                    self.cleaned_up = true;
                    return Ok(());
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    self.cleaned_up = true;
                    return Ok(());
                }
                Err(e) => {
                    last_err = Some(e);
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
        }

        self.cleaned_up = true;
        if let Some(e) = last_err {
            return Err(IsolationError::SandboxExecutionFailed(format!(
                "failed to remove cgroup directory '{}': {e}",
                dir.display()
            )));
        }
        Ok(())
    }
}

impl Drop for CgroupLease {
    fn drop(&mut self) {
        if self.kill_on_drop && !self.cleaned_up {
            let _ = self.kill_and_cleanup();
        }
    }
}

/// Format a 32-bit CPU affinity bitmask into a Linux `cpuset.cpus` list (e.g. `0-7`, `0,2-3`).
pub fn format_cpuset_cpus(mask: u32) -> String {
    let mut ranges: Vec<String> = Vec::new();
    let mut idx = 0u32;
    while idx < 32 {
        if (mask & (1u32 << idx)) != 0 {
            let start = idx;
            while idx + 1 < 32 && (mask & (1u32 << (idx + 1))) != 0 {
                idx += 1;
            }
            if start == idx {
                ranges.push(start.to_string());
            } else {
                ranges.push(format!("{start}-{idx}"));
            }
        }
        idx += 1;
    }
    ranges.join(",")
}

/// Apply `RLIMIT_NPROC` on Linux as a fallback when cgroup v2 `pids.max` is unavailable.
pub fn apply_rlimit_nproc(max_pids: u32) -> Result<(), IsolationError> {
    if max_pids == 0 {
        return Err(IsolationError::HardwareConstraintViolation {
            field: "max_pids".to_string(),
            reason: "max_pids must be greater than 0".to_string(),
        });
    }

    #[cfg(target_os = "linux")]
    {
        let limit = max_pids as libc::rlim_t;
        let rlim = libc::rlimit {
            rlim_cur: limit,
            rlim_max: limit,
        };
        // SAFETY: `setrlimit` is called with a valid pointer to a stack-allocated `libc::rlimit`.
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &rlim) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(IsolationError::SandboxExecutionFailed(format!(
                "setrlimit(RLIMIT_NPROC, {max_pids}) failed: {err}"
            )));
        }
    }

    Ok(())
}

/// CGroup V2 hierarchy discoverer, controller delegator, and sandbox lease creator.
#[derive(Debug, Clone)]
pub struct CgroupV2Isolator {
    pub proc_self_cgroup_path: PathBuf,
    pub cgroup_root: PathBuf,
}

impl Default for CgroupV2Isolator {
    fn default() -> Self {
        Self::new()
    }
}

impl CgroupV2Isolator {
    /// Construct a `CgroupV2Isolator` using `/proc/self/cgroup` and `/sys/fs/cgroup`.
    pub fn new() -> Self {
        Self {
            proc_self_cgroup_path: PathBuf::from(DEFAULT_PROC_SELF_CGROUP_PATH),
            cgroup_root: PathBuf::from(DEFAULT_CGROUP_V2_ROOT),
        }
    }

    /// Construct a `CgroupV2Isolator` with custom procfs/cgroupfs paths (for testing).
    pub fn with_paths(
        proc_self_cgroup_path: impl Into<PathBuf>,
        cgroup_root: impl Into<PathBuf>,
    ) -> Self {
        Self {
            proc_self_cgroup_path: proc_self_cgroup_path.into(),
            cgroup_root: cgroup_root.into(),
        }
    }

    /// Discover a writable delegated cgroup v2 directory from `/proc/self/cgroup` or
    /// `mu-ci-isolation.slice`, migrate any supervisor processes into a `supervisor` leaf,
    /// enable controllers (`+pids +memory +cpu +cpuset`), create `<base>/sandbox-<id>`,
    /// and apply `CgroupLimits`.
    pub fn create_sandbox_cgroup(
        &self,
        sandbox_id: &str,
        limits: &CgroupLimits,
        mode: CgroupEnforcementMode,
    ) -> Result<CgroupLease, IsolationError> {
        if limits.max_pids == 0 {
            return Err(IsolationError::HardwareConstraintViolation {
                field: "max_pids".to_string(),
                reason: "CgroupLimits::max_pids must be greater than 0".to_string(),
            });
        }
        if limits.max_memory_bytes == 0 {
            return Err(IsolationError::HardwareConstraintViolation {
                field: "max_memory_bytes".to_string(),
                reason: "CgroupLimits::max_memory_bytes must be greater than 0".to_string(),
            });
        }
        if limits.max_cpu_cores == 0 {
            return Err(IsolationError::HardwareConstraintViolation {
                field: "max_cpu_cores".to_string(),
                reason: "CgroupLimits::max_cpu_cores must be greater than 0".to_string(),
            });
        }

        match self.try_create_cgroup_dir(sandbox_id, limits) {
            Ok(dir) => Ok(CgroupLease {
                cgroup_dir: Some(dir),
                kill_on_drop: limits.kill_on_drop,
                rlimit_nproc_fallback: None,
                cleaned_up: false,
            }),
            Err(err) => match mode {
                CgroupEnforcementMode::Required => Err(err),
                CgroupEnforcementMode::BestEffortWithRlimitFallback => Ok(CgroupLease {
                    cgroup_dir: None,
                    kill_on_drop: false,
                    rlimit_nproc_fallback: Some(u64::from(limits.max_pids)),
                    cleaned_up: false,
                }),
            },
        }
    }

    fn discover_writable_base_cgroup(&self) -> Result<PathBuf, IsolationError> {
        let mut candidates: Vec<PathBuf> = Vec::new();

        if let Ok(content) = fs::read_to_string(&self.proc_self_cgroup_path) {
            for line in content.lines() {
                if let Some(rel) = line.strip_prefix("0::") {
                    let trimmed = rel.trim().trim_start_matches('/');
                    if !trimmed.is_empty() {
                        let mut cand = self.cgroup_root.join(trimmed);
                        while cand != self.cgroup_root
                            && cand.file_name() == Some(std::ffi::OsStr::new("supervisor"))
                        {
                            if !cand.pop() {
                                break;
                            }
                        }
                        if cand != self.cgroup_root && !candidates.contains(&cand) {
                            candidates.push(cand);
                        }
                    }
                }
            }
        }

        let slice_candidate = self.cgroup_root.join(DEFAULT_ISOLATION_SLICE);
        if !candidates.contains(&slice_candidate) {
            candidates.push(slice_candidate);
        }

        for cand in &candidates {
            if is_delegated_cgroup_writable(cand) {
                return Ok(cand.clone());
            }
        }

        Err(IsolationError::SandboxExecutionFailed(format!(
            "no writable delegated cgroup v2 directory found (checked {:?})",
            candidates
        )))
    }

    fn try_create_cgroup_dir(
        &self,
        sandbox_id: &str,
        limits: &CgroupLimits,
    ) -> Result<PathBuf, IsolationError> {
        let base = self.discover_writable_base_cgroup()?;

        // Satisfy cgroup v2 no-internal-processes rule before enabling subtree_control.
        let base_procs_path = base.join("cgroup.procs");
        if let Ok(procs) = fs::read_to_string(&base_procs_path) {
            let pids: Vec<&str> = procs
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            if !pids.is_empty() {
                let supervisor_dir = base.join("supervisor");
                fs::create_dir_all(&supervisor_dir).map_err(|e| {
                    IsolationError::SandboxExecutionFailed(format!(
                        "failed to create cgroup supervisor leaf '{}': {e}",
                        supervisor_dir.display()
                    ))
                })?;
                let sup_procs = supervisor_dir.join("cgroup.procs");
                for pid in pids {
                    fs::write(&sup_procs, format!("{pid}\n")).map_err(|e| {
                        IsolationError::SandboxExecutionFailed(format!(
                            "failed to migrate supervisor PID {pid} into '{}': {e}",
                            sup_procs.display()
                        ))
                    })?;
                }
            }
        }

        // Enable available controllers in base subtree_control.
        let available_controllers = fs::read_to_string(base.join("cgroup.controllers"))
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_string)
            .collect::<Vec<_>>();

        let subtree_path = base.join("cgroup.subtree_control");
        let core_enable: Vec<&str> = ["pids", "memory", "cpu"]
            .into_iter()
            .filter(|c| {
                available_controllers.is_empty() || available_controllers.iter().any(|a| a == c)
            })
            .map(|c| match c {
                "pids" => "+pids",
                "memory" => "+memory",
                "cpu" => "+cpu",
                _ => "",
            })
            .collect();

        let has_cpuset = available_controllers.iter().any(|a| a == "cpuset");
        if has_cpuset {
            let mut with_cpuset = core_enable.clone();
            with_cpuset.push("+cpuset");
            if write_subtree_control(&subtree_path, &with_cpuset.join(" ")).is_err()
                && !core_enable.is_empty()
            {
                write_subtree_control(&subtree_path, &core_enable.join(" "))?;
            }
        } else if !core_enable.is_empty() {
            write_subtree_control(&subtree_path, &core_enable.join(" "))?;
        }

        let seq = CGROUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let sanitized: String = sandbox_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let leaf_name = if sanitized.is_empty() {
            format!("sandbox-{}-{seq}", std::process::id())
        } else {
            format!("sandbox-{sanitized}-{}-{seq}", std::process::id())
        };
        let sandbox_dir = base.join(leaf_name);
        fs::create_dir(&sandbox_dir).map_err(|e| {
            IsolationError::SandboxExecutionFailed(format!(
                "failed to create sandbox cgroup '{}': {e}",
                sandbox_dir.display()
            ))
        })?;

        if let Err(err) = apply_limits_to_cgroup_dir(&base, &sandbox_dir, limits) {
            let _ = fs::remove_dir(&sandbox_dir);
            return Err(err);
        }

        Ok(sandbox_dir)
    }
}

fn is_delegated_cgroup_writable(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let subtree = dir.join("cgroup.subtree_control");
    OpenOptions::new().write(true).open(&subtree).is_ok()
}

fn write_subtree_control(path: &Path, spec: &str) -> Result<(), IsolationError> {
    if spec.trim().is_empty() {
        return Ok(());
    }
    let mut f = OpenOptions::new().write(true).open(path).map_err(|e| {
        IsolationError::SandboxExecutionFailed(format!("failed to open '{}': {e}", path.display()))
    })?;
    f.write_all(format!("{spec}\n").as_bytes()).map_err(|e| {
        IsolationError::SandboxExecutionFailed(format!(
            "failed to write '{spec}' to '{}': {e}",
            path.display()
        ))
    })
}

fn apply_limits_to_cgroup_dir(
    base_dir: &Path,
    sandbox_dir: &Path,
    limits: &CgroupLimits,
) -> Result<(), IsolationError> {
    let pids_max_path = sandbox_dir.join("pids.max");
    fs::write(&pids_max_path, format!("{}\n", limits.max_pids)).map_err(|e| {
        IsolationError::SandboxExecutionFailed(format!(
            "failed to write '{}': {e}",
            pids_max_path.display()
        ))
    })?;

    let mem_max_path = sandbox_dir.join("memory.max");
    fs::write(&mem_max_path, format!("{}\n", limits.max_memory_bytes)).map_err(|e| {
        IsolationError::SandboxExecutionFailed(format!(
            "failed to write '{}': {e}",
            mem_max_path.display()
        ))
    })?;

    let swap_max_path = sandbox_dir.join("memory.swap.max");
    if swap_max_path.exists() {
        let swap_bytes = limits.memory_swap_max_bytes.unwrap_or(0);
        fs::write(&swap_max_path, format!("{swap_bytes}\n")).map_err(|e| {
            IsolationError::SandboxExecutionFailed(format!(
                "failed to write '{}': {e}",
                swap_max_path.display()
            ))
        })?;
    }

    let cpu_max_path = sandbox_dir.join("cpu.max");
    if cpu_max_path.exists() {
        let quota_us = u64::from(limits.max_cpu_cores).saturating_mul(100_000);
        fs::write(&cpu_max_path, format!("{quota_us} 100000\n")).map_err(|e| {
            IsolationError::SandboxExecutionFailed(format!(
                "failed to write '{}': {e}",
                cpu_max_path.display()
            ))
        })?;
    }

    if let Some(mask) = limits.cpuset_mask {
        if mask != 0 {
            let cpuset_cpus_path = sandbox_dir.join("cpuset.cpus");
            let controllers =
                fs::read_to_string(sandbox_dir.join("cgroup.controllers")).unwrap_or_default();
            let cpuset_enabled =
                controllers.is_empty() || controllers.split_whitespace().any(|c| c == "cpuset");
            if cpuset_cpus_path.exists() && cpuset_enabled {
                let mems_path = sandbox_dir.join("cpuset.mems");
                if mems_path.exists()
                    && fs::read_to_string(&mems_path)
                        .map(|s| s.trim().is_empty())
                        .unwrap_or(false)
                {
                    if let Ok(eff_mems) = fs::read_to_string(base_dir.join("cpuset.mems.effective"))
                    {
                        let trimmed = eff_mems.trim();
                        if !trimmed.is_empty() {
                            let _ = fs::write(&mems_path, format!("{trimmed}\n"));
                        }
                    }
                }
                let cpu_list = format_cpuset_cpus(mask);
                fs::write(&cpuset_cpus_path, format!("{cpu_list}\n")).map_err(|e| {
                    IsolationError::SandboxExecutionFailed(format!(
                        "failed to write '{cpu_list}' to '{}': {e}",
                        cpuset_cpus_path.display()
                    ))
                })?;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_format_cpuset_cpus() {
        assert_eq!(format_cpuset_cpus(0x00FF), "0-7");
        assert_eq!(format_cpuset_cpus(0xFF00), "8-15");
        assert_eq!(format_cpuset_cpus(0x0005), "0,2");
        assert_eq!(format_cpuset_cpus(0x0F03), "0-1,8-11");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_cgroup_v2_isolator_supervisor_migration_and_cleanup() {
        let dir = TempDir::new().unwrap();
        let proc_cgroup = dir.path().join("self_cgroup");
        let cgroup_root = dir.path().join("cgroup");
        let service_cg = cgroup_root.join("system.slice/mu-ci-worker.service");
        fs::create_dir_all(&service_cg).unwrap();

        fs::write(&proc_cgroup, "0::/system.slice/mu-ci-worker.service\n").unwrap();
        fs::write(
            service_cg.join("cgroup.controllers"),
            "cpuset cpu memory pids\n",
        )
        .unwrap();
        fs::write(service_cg.join("cgroup.subtree_control"), "").unwrap();
        fs::write(service_cg.join("cgroup.procs"), "1234\n").unwrap();

        let isolator = CgroupV2Isolator::with_paths(&proc_cgroup, &cgroup_root);
        let limits = CgroupLimits {
            max_pids: 64,
            max_memory_bytes: 512 * 1024 * 1024,
            memory_swap_max_bytes: Some(0),
            max_cpu_cores: 4,
            cpuset_mask: Some(0x000F),
            kill_on_drop: true,
        };

        // Pre-seed control files when create_sandbox_cgroup runs? Since `sandbox-*` dir is created
        // dynamically, `pids.max` and `memory.max` are created directly by `fs::write` in the mock dir.
        let mut lease = isolator
            .create_sandbox_cgroup("job1", &limits, CgroupEnforcementMode::Required)
            .expect("mock delegated cgroup creation should succeed");

        assert!(lease.is_cgroup_enforced());
        assert_eq!(
            fs::read_to_string(service_cg.join("supervisor/cgroup.procs")).unwrap(),
            "1234\n"
        );
        assert_eq!(
            fs::read_to_string(service_cg.join("cgroup.subtree_control")).unwrap(),
            "+pids +memory +cpu +cpuset\n"
        );

        let sb_dir = lease.cgroup_path().unwrap().to_path_buf();
        assert_eq!(fs::read_to_string(sb_dir.join("pids.max")).unwrap(), "64\n");
        assert_eq!(
            fs::read_to_string(sb_dir.join("memory.max")).unwrap(),
            format!("{}\n", 512 * 1024 * 1024)
        );

        lease.attach_pid(5678).unwrap();
        assert_eq!(
            fs::read_to_string(sb_dir.join("cgroup.procs")).unwrap(),
            "5678\n"
        );

        // Remove mock files inside sb_dir so rmdir succeeds cleanly
        for f in ["pids.max", "memory.max", "cgroup.procs"] {
            let _ = fs::remove_file(sb_dir.join(f));
        }
        lease.kill_and_cleanup().unwrap();
        assert!(!sb_dir.exists());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_cgroup_best_effort_fallback_when_unwritable() {
        let dir = TempDir::new().unwrap();
        let proc_cgroup = dir.path().join("missing_proc_cgroup");
        let cgroup_root = dir.path().join("missing_cgroup_root");
        let isolator = CgroupV2Isolator::with_paths(&proc_cgroup, &cgroup_root);
        let limits = CgroupLimits {
            max_pids: 128,
            max_memory_bytes: 1024 * 1024 * 1024,
            memory_swap_max_bytes: Some(0),
            max_cpu_cores: 2,
            cpuset_mask: None,
            kill_on_drop: true,
        };

        assert!(isolator
            .create_sandbox_cgroup("job2", &limits, CgroupEnforcementMode::Required)
            .is_err());

        let lease = isolator
            .create_sandbox_cgroup(
                "job2",
                &limits,
                CgroupEnforcementMode::BestEffortWithRlimitFallback,
            )
            .expect("best effort should fall back cleanly");
        assert!(!lease.is_cgroup_enforced());
        assert_eq!(lease.rlimit_nproc_fallback(), Some(128));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_cgroup_v2_isolator_repeated_calls_from_supervisor_do_not_nest() {
        let dir = TempDir::new().unwrap();
        let proc_cgroup = dir.path().join("self_cgroup");
        let cgroup_root = dir.path().join("cgroup");
        let service_cg = cgroup_root.join("system.slice/mu-ci-worker.service");
        let supervisor_cg = service_cg.join("supervisor");
        fs::create_dir_all(&supervisor_cg).unwrap();

        fs::write(&proc_cgroup, "0::/system.slice/mu-ci-worker.service\n").unwrap();
        fs::write(
            service_cg.join("cgroup.controllers"),
            "cpuset cpu memory pids\n",
        )
        .unwrap();
        fs::write(service_cg.join("cgroup.subtree_control"), "").unwrap();
        fs::write(service_cg.join("cgroup.procs"), "1234\n").unwrap();

        let isolator = CgroupV2Isolator::with_paths(&proc_cgroup, &cgroup_root);
        let limits = CgroupLimits {
            max_pids: 64,
            max_memory_bytes: 512 * 1024 * 1024,
            memory_swap_max_bytes: Some(0),
            max_cpu_cores: 4,
            cpuset_mask: Some(0x000F),
            kill_on_drop: false,
        };

        // First call migrates daemon PID into <service_cg>/supervisor.
        let lease1 = isolator
            .create_sandbox_cgroup("job-1", &limits, CgroupEnforcementMode::Required)
            .expect("first sandbox cgroup creation should succeed");
        let sb1 = lease1.cgroup_path().unwrap().to_path_buf();
        assert_eq!(sb1.parent(), Some(service_cg.as_path()));
        assert_eq!(
            fs::read_to_string(supervisor_cg.join("cgroup.procs")).unwrap(),
            "1234\n"
        );

        // Simulate real cgroupfs behavior after migration: base/cgroup.procs is now empty
        // and /proc/self/cgroup now reports the daemon inside .../supervisor.
        fs::write(service_cg.join("cgroup.procs"), "").unwrap();
        fs::write(
            &proc_cgroup,
            "0::/system.slice/mu-ci-worker.service/supervisor\n",
        )
        .unwrap();
        // Even if supervisor/cgroup.subtree_control were writable, base must still resolve to service_cg.
        fs::write(supervisor_cg.join("cgroup.subtree_control"), "").unwrap();

        let lease2 = isolator
            .create_sandbox_cgroup("job-2", &limits, CgroupEnforcementMode::Required)
            .expect("second sandbox cgroup creation from supervisor should succeed");
        let sb2 = lease2.cgroup_path().unwrap().to_path_buf();
        assert_eq!(sb2.parent(), Some(service_cg.as_path()));

        let lease3 = isolator
            .create_sandbox_cgroup("job-3", &limits, CgroupEnforcementMode::Required)
            .expect("third sandbox cgroup creation from supervisor should succeed");
        let sb3 = lease3.cgroup_path().unwrap().to_path_buf();
        assert_eq!(sb3.parent(), Some(service_cg.as_path()));

        assert!(!supervisor_cg.join("supervisor").exists());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_cgroup_v2_isolator_strips_deeply_nested_supervisor_paths() {
        let dir = TempDir::new().unwrap();
        let proc_cgroup = dir.path().join("self_cgroup");
        let cgroup_root = dir.path().join("cgroup");
        let service_cg = cgroup_root.join("system.slice/mu-cd-agent.service");
        let nested_sup = service_cg.join("supervisor/supervisor");
        fs::create_dir_all(&nested_sup).unwrap();

        fs::write(
            &proc_cgroup,
            "0::/system.slice/mu-cd-agent.service/supervisor/supervisor\n",
        )
        .unwrap();
        fs::write(
            service_cg.join("cgroup.controllers"),
            "cpuset cpu memory pids\n",
        )
        .unwrap();
        fs::write(service_cg.join("cgroup.subtree_control"), "").unwrap();
        fs::write(service_cg.join("cgroup.procs"), "").unwrap();
        // Make nested supervisor/supervisor look writable to verify stripping happens first.
        fs::write(nested_sup.join("cgroup.subtree_control"), "").unwrap();

        let isolator = CgroupV2Isolator::with_paths(&proc_cgroup, &cgroup_root);
        let limits = CgroupLimits {
            max_pids: 32,
            max_memory_bytes: 256 * 1024 * 1024,
            memory_swap_max_bytes: Some(0),
            max_cpu_cores: 2,
            cpuset_mask: None,
            kill_on_drop: false,
        };

        let lease = isolator
            .create_sandbox_cgroup("job-nested", &limits, CgroupEnforcementMode::Required)
            .expect("nested supervisor path should strip back to service cgroup");
        let sb_dir = lease.cgroup_path().unwrap().to_path_buf();
        assert_eq!(sb_dir.parent(), Some(service_cg.as_path()));
        assert!(!nested_sup.join("supervisor").exists());
    }
}
