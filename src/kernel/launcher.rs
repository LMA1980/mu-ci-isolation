//! Single-threaded `mu-sandbox-exec` launcher protocol and Linux syscall helpers.
//!
//! Isolates raw Linux `SYS_clone3` (`435`), `SYS_openat2` (`437`), namespace mount setup
//! (`MS_REC | MS_PRIVATE`, `pivot_root`, `umount2(MNT_DETACH)`, fresh `/proc`, hardened `/tmp`
//! tmpfs, conditional `/proc/set_ai_thread` masking, loopback `IFF_UP`), bounded `RLIMIT_MEMLOCK`,
//! Landlock ABI V6/V7 enforcement, and post-mount `AUDIT_ARCH_*` cBPF seccomp installation inside
//! a dedicated single-threaded helper executable (`mu-sandbox-exec`).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::backend::SandboxExecutionPlan;
use crate::error::IsolationError;
use crate::kernel::landlock_rules::LandlockPathRule;
use crate::kernel::namespaces::{
    CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER, CLONE_NEWUTS,
};
use crate::policy::NetworkEgressMode;

/// Environment variable overriding the path to the `mu-sandbox-exec` launcher binary.
pub const MU_SANDBOX_EXEC_BIN_ENV: &str = "MU_SANDBOX_EXEC_BIN";

/// Linux `SYS_clone3` syscall number (`435` uniformly across `x86_64`, `aarch64`, and `riscv64`).
pub const SYS_CLONE3: i64 = 435;
/// Linux `SYS_openat2` syscall number (`437` uniformly across `x86_64`, `aarch64`, and `riscv64`).
pub const SYS_OPENAT2: i64 = 437;

/// `clone3(2)` flag requesting a `pidfd` descriptor in `CloneArgs::pidfd`.
pub const CLONE_PIDFD: u64 = 0x0000_1000;

/// `openat2(2)` resolve flag disallowing symlink resolution anywhere in path traversal.
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
/// `openat2(2)` resolve flag preventing resolution from escaping `dirfd`.
pub const RESOLVE_BENEATH: u64 = 0x08;

/// ABI-compatible `struct clone_args` layout for raw `SYS_clone3` (`435`).
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CloneArgs {
    pub flags: u64,
    pub pidfd: u64,
    pub child_tid: u64,
    pub parent_tid: u64,
    pub exit_signal: u64,
    pub stack: u64,
    pub stack_size: u64,
    pub tls: u64,
    pub set_tid: u64,
    pub set_tid_size: u64,
    pub cgroup: u64,
}

/// ABI-compatible `struct open_how` layout for raw `SYS_openat2` (`437`).
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OpenHow {
    pub flags: u64,
    pub mode: u64,
    pub resolve: u64,
}

/// Serializable launch request handed to `mu-sandbox-exec` over an unlinked `--request-fd` descriptor.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub struct SandboxLaunchRequest {
    pub argv: Vec<String>,
    pub landlock_rules: Vec<LandlockPathRule>,
    pub namespace_flags: u32,
    pub seccomp_arch: String,
    pub enforce_no_new_privs: bool,
    pub memlock_bytes: u64,
    pub cpu_affinity_mask: Option<u32>,
    pub require_set_ai_thread: bool,
    pub proc_ai_thread_path: PathBuf,
    pub drop_uid_gid: Option<(u32, u32)>,
    pub working_dir: Option<PathBuf>,
    pub rootfs_stage_dir: Option<PathBuf>,
    pub mount_tmpfs: bool,
    pub env_overrides: BTreeMap<String, String>,
    pub clear_env: bool,
    pub bind_tcp_ports: Vec<u16>,
    pub connect_tcp_ports: Vec<u16>,
    pub network_mode: NetworkEgressMode,
    pub strict_write_paths: bool,
    pub max_pids_rlimit: Option<u32>,
}

impl SandboxLaunchRequest {
    /// Convert a [`SandboxExecutionPlan`] into a serializable `SandboxLaunchRequest`.
    pub fn from_plan(
        plan: &SandboxExecutionPlan,
        proc_ai_thread_path: PathBuf,
        rootfs_stage_dir: Option<PathBuf>,
        mount_tmpfs: bool,
        max_pids_rlimit: Option<u32>,
    ) -> Result<Self, IsolationError> {
        let ns_flags = plan.namespace_flags.ok_or_else(|| {
            IsolationError::SandboxExecutionFailed(
                "SandboxExecutionPlan is missing namespace_flags".to_string(),
            )
        })?;
        let seccomp = plan.seccomp_plan.as_ref().ok_or_else(|| {
            IsolationError::SandboxExecutionFailed(
                "SandboxExecutionPlan is missing seccomp_plan".to_string(),
            )
        })?;
        if plan.argv.is_empty() || plan.argv[0].is_empty() {
            return Err(IsolationError::SandboxExecutionFailed(
                "SandboxExecutionPlan argv must not be empty".to_string(),
            ));
        }

        Ok(Self {
            argv: plan
                .argv
                .iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect(),
            landlock_rules: plan.landlock_rules.clone(),
            namespace_flags: ns_flags.bits(),
            seccomp_arch: seccomp.target_arch.clone(),
            enforce_no_new_privs: seccomp.enforce_no_new_privs,
            memlock_bytes: plan.memlock_bytes,
            cpu_affinity_mask: plan.cpu_affinity_mask,
            require_set_ai_thread: plan.require_set_ai_thread,
            proc_ai_thread_path,
            drop_uid_gid: plan.drop_uid_gid,
            working_dir: plan.working_dir.clone(),
            rootfs_stage_dir,
            mount_tmpfs,
            env_overrides: plan.env_overrides.clone(),
            clear_env: plan.clear_env,
            bind_tcp_ports: plan.bind_tcp_ports.clone(),
            connect_tcp_ports: plan.connect_tcp_ports.clone(),
            network_mode: plan.network_mode.clone(),
            strict_write_paths: plan.strict_write_paths,
            max_pids_rlimit,
        })
    }

    /// Return `argv` as `Vec<OsString>`.
    pub fn argv_os(&self) -> Vec<OsString> {
        self.argv.iter().map(OsString::from).collect()
    }
}

/// Compute `clone3` flags from a [`SandboxLaunchRequest`]:
/// always includes `CLONE_PIDFD | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS`,
/// includes `CLONE_NEWUSER` when `use_user_ns` is true (`NoNewPrivileges=yes` compatible),
/// and adds `CLONE_NEWNET` when `network_mode == NetworkEgressMode::Offline`.
pub fn build_clone3_flags(req: &SandboxLaunchRequest, use_user_ns: bool) -> u64 {
    let mut flags = CLONE_PIDFD
        | u64::from(CLONE_NEWNS)
        | u64::from(CLONE_NEWPID)
        | u64::from(CLONE_NEWIPC)
        | u64::from(CLONE_NEWUTS);
    if use_user_ns || (req.namespace_flags & CLONE_NEWUSER) != 0 {
        flags |= u64::from(CLONE_NEWUSER);
    }
    if req.network_mode == NetworkEgressMode::Offline || (req.namespace_flags & CLONE_NEWNET) != 0 {
        flags |= u64::from(CLONE_NEWNET);
    }
    flags
}

/// Build a canonical [`CloneArgs`] struct for `SYS_clone3`.
pub fn build_clone_args(flags: u64, pidfd_ptr: u64, exit_signal: u64) -> CloneArgs {
    CloneArgs {
        flags,
        pidfd: pidfd_ptr,
        exit_signal,
        ..CloneArgs::default()
    }
}

/// Build an [`OpenHow`] enforcing `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` and `O_NOFOLLOW`.
pub fn build_open_how_beneath_no_symlinks(open_flags: u64, mode: u64) -> OpenHow {
    OpenHow {
        flags: open_flags | (libc::O_NOFOLLOW as u64) | (libc::O_CLOEXEC as u64),
        mode,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    }
}

/// Canonicalize trusted OS symlinked root prefixes (`/bin -> /usr/bin`, `/lib -> /usr/lib`,
/// `/lib64 -> /usr/lib64`, `/sbin -> /usr/sbin`) so `openat2(..., RESOLVE_NO_SYMLINKS)` can
/// safely open leaf entries without tripping on merged-usr distribution symlinks.
pub fn canonicalize_trusted_os_root(path: &Path) -> PathBuf {
    const TRUSTED_ROOTS: &[&str] = &["/bin", "/lib", "/lib64", "/sbin"];
    for root in TRUSTED_ROOTS {
        let root_path = Path::new(root);
        if path == root_path || path.starts_with(root_path) {
            if let Ok(real_root) = std::fs::canonicalize(root_path) {
                if let Ok(rel) = path.strip_prefix(root_path) {
                    return if rel.as_os_str().is_empty() {
                        real_root
                    } else {
                        real_root.join(rel)
                    };
                }
            }
        }
    }
    path.to_path_buf()
}

/// Locate the `mu-sandbox-exec` launcher binary using precedence:
/// 1. `MU_SANDBOX_EXEC_BIN` environment variable
/// 2. Sibling of `std::env::current_exe()`
/// 3. `PATH` search
pub fn resolve_mu_sandbox_exec_bin() -> Option<PathBuf> {
    if let Ok(override_path) = std::env::var(MU_SANDBOX_EXEC_BIN_ENV) {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("mu-sandbox-exec");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("mu-sandbox-exec");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

/// Open `rel_path` strictly beneath `dir_fd` using raw `SYS_openat2` (`437`) with
/// `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` and `O_NOFOLLOW | O_CLOEXEC`.
#[cfg(target_os = "linux")]
pub fn openat2_beneath_no_symlinks(
    dir_fd: std::os::fd::RawFd,
    rel_path: &Path,
    open_flags: i32,
    mode: u32,
) -> Result<std::os::fd::OwnedFd, IsolationError> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    if rel_path.is_absolute() {
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "openat2_beneath_no_symlinks requires a relative path, got '{}'",
            rel_path.display()
        )));
    }

    let c_rel = CString::new(rel_path.as_os_str().as_bytes()).map_err(|_| {
        IsolationError::SandboxExecutionFailed("openat2 path contains interior NUL".to_string())
    })?;
    let how = build_open_how_beneath_no_symlinks(open_flags as u64, u64::from(mode));
    // SAFETY: `SYS_openat2` receives valid `dir_fd`, NUL-terminated path pointer, `OpenHow` pointer, and exact struct size.
    let fd = unsafe {
        libc::syscall(
            SYS_OPENAT2 as libc::c_long,
            dir_fd,
            c_rel.as_ptr(),
            (&raw const how).cast::<libc::c_void>(),
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOSYS) {
            return openat_beneath_no_symlinks_fallback(dir_fd, rel_path, open_flags, mode);
        }
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "openat2('{}', RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS) failed: {err}",
            rel_path.display()
        )));
    }
    // SAFETY: `fd` is a valid newly opened file descriptor returned by `SYS_openat2`.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as std::os::fd::RawFd) })
}

/// Userspace `openat` fallback for environments where `SYS_openat2` returns `ENOSYS`
/// (for example under systemd `RestrictSUIDSGID=yes` cBPF filters).
///
/// Enforces `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` semantics by rejecting absolute or `..`
/// components, walking intermediate directories with `O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`,
/// and verifying both intermediate directories and the opened leaf via `fstat` (rejecting
/// `S_IFLNK` with `ELOOP`, since Linux `openat(..., O_PATH | O_NOFOLLOW)` returns a symlink fd).
#[cfg(target_os = "linux")]
pub fn openat_beneath_no_symlinks_fallback(
    dir_fd: std::os::fd::RawFd,
    rel_path: &Path,
    open_flags: i32,
    mode: u32,
) -> Result<std::os::fd::OwnedFd, IsolationError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    if rel_path.is_absolute() {
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "openat fallback requires a relative path, got '{}'",
            rel_path.display()
        )));
    }

    let mut segments = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => segments.push(seg),
            Component::Prefix(_) | Component::RootDir | Component::ParentDir => {
                return Err(IsolationError::SandboxExecutionFailed(format!(
                    "openat fallback rejected path escaping dirfd ('{}'): {}",
                    rel_path.display(),
                    std::io::Error::from_raw_os_error(libc::EXDEV)
                )));
            }
        }
    }

    let mut current_owned: Option<OwnedFd> = None;
    let leaf_bytes: &[u8] = if segments.is_empty() {
        b"."
    } else {
        for seg in &segments[..segments.len() - 1] {
            let c_seg = CString::new(seg.as_bytes()).map_err(|_| {
                IsolationError::SandboxExecutionFailed(
                    "openat fallback path contains interior NUL".to_string(),
                )
            })?;
            let parent_fd = current_owned.as_ref().map_or(dir_fd, AsRawFd::as_raw_fd);
            // SAFETY: valid `parent_fd` and NUL-terminated single path segment.
            let next_fd = unsafe {
                libc::openat(
                    parent_fd,
                    c_seg.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0,
                )
            };
            if next_fd < 0 {
                let err = std::io::Error::last_os_error();
                return Err(IsolationError::SandboxExecutionFailed(format!(
                    "openat fallback intermediate segment '{}' failed: {err}",
                    rel_path.display()
                )));
            }
            // SAFETY: `next_fd` is a valid newly opened descriptor.
            let owned = unsafe { OwnedFd::from_raw_fd(next_fd) };
            let st = fstat_fd(owned.as_raw_fd())?;
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype == libc::S_IFLNK {
                return Err(IsolationError::SandboxExecutionFailed(format!(
                    "openat fallback rejected symlink component in '{}': {}",
                    rel_path.display(),
                    std::io::Error::from_raw_os_error(libc::ELOOP)
                )));
            }
            if ftype != libc::S_IFDIR {
                return Err(IsolationError::SandboxExecutionFailed(format!(
                    "openat fallback expected directory component in '{}': {}",
                    rel_path.display(),
                    std::io::Error::from_raw_os_error(libc::ENOTDIR)
                )));
            }
            current_owned = Some(owned);
        }
        segments[segments.len() - 1].as_bytes()
    };

    let c_leaf = CString::new(leaf_bytes).map_err(|_| {
        IsolationError::SandboxExecutionFailed(
            "openat fallback leaf contains interior NUL".to_string(),
        )
    })?;
    let parent_fd = current_owned.as_ref().map_or(dir_fd, AsRawFd::as_raw_fd);
    // SAFETY: valid `parent_fd` and NUL-terminated leaf segment.
    let leaf_fd = unsafe {
        libc::openat(
            parent_fd,
            c_leaf.as_ptr(),
            open_flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    };
    if leaf_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "openat fallback leaf '{}' failed: {err}",
            rel_path.display()
        )));
    }
    // SAFETY: `leaf_fd` is a valid newly opened descriptor.
    let owned_leaf = unsafe { OwnedFd::from_raw_fd(leaf_fd) };
    let st = fstat_fd(owned_leaf.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "openat fallback rejected leaf symlink '{}': {}",
            rel_path.display(),
            std::io::Error::from_raw_os_error(libc::ELOOP)
        )));
    }
    Ok(owned_leaf)
}

#[cfg(target_os = "linux")]
fn open_dir_opath(path: &Path) -> Result<std::os::fd::OwnedFd, IsolationError> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        IsolationError::SandboxExecutionFailed(format!(
            "openat('{}', O_PATH|O_DIRECTORY) failed: path contains interior NUL",
            path.display()
        ))
    })?;
    // SAFETY: `AT_FDCWD` and NUL-terminated `c_path` with `O_PATH | O_DIRECTORY | O_CLOEXEC`
    // request zero Landlock `AccessFs` rights on directory anchors such as `/`.
    let fd = unsafe {
        libc::openat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "openat('{}', O_PATH|O_DIRECTORY) failed: {err}",
            path.display()
        )));
    }
    // SAFETY: `fd` is a valid newly opened descriptor returned by `openat`.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
fn fstat_fd(fd: std::os::fd::RawFd) -> Result<libc::stat, IsolationError> {
    // SAFETY: `libc::stat` is plain C data valid when zero-initialized.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is an open descriptor and `st` is a valid mutable pointer.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "fstat failed during openat fallback: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(st)
}

/// Format a single-entry `/proc/<pid>/{uid_map,gid_map}` line (`"<id> <id> 1\n"`).
pub fn format_single_id_map(id: u32) -> String {
    format!("{id} {id} 1\n")
}

/// Execute a [`SandboxLaunchRequest`] inside the current single-threaded `mu-sandbox-exec`
/// process using raw `SYS_clone3` (`435`), parent sync pipe for `/proc/<pid>/{setgroups,uid_map,gid_map}`,
/// mount/PID/IPC/UTS/(NET) setup, `pivot_root` (when `rootfs_stage_dir` is provided),
/// fresh `/proc`, hardened `/tmp` tmpfs, conditional `/proc/set_ai_thread` masking,
/// bounded `RLIMIT_MEMLOCK`, Landlock ABI V6/V7, post-mount `AUDIT_ARCH_*` cBPF seccomp,
/// and `execve`.
#[cfg(target_os = "linux")]
pub fn run_sandbox_launcher(req: &SandboxLaunchRequest) -> Result<i32, IsolationError> {
    use std::ffi::CString;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use crate::kernel::k3_hw::K3_CLUSTER1_A100_MASK;
    use crate::kernel::seccomp::SeccompFilterBuilder;

    if req.argv.is_empty() || req.argv[0].is_empty() {
        return Err(IsolationError::SandboxExecutionFailed(
            "mu-sandbox-exec received empty argv".to_string(),
        ));
    }

    // Validate seccomp plan and Landlock rules upfront before clone3.
    let seccomp_plan = SeccompFilterBuilder::build_plan(&req.seccomp_arch)?;
    let _ = crate::kernel::seccomp::compile_cbpf(&seccomp_plan)?;

    // Resolve host OS paths outside `working_dir` (which may traverse distro symlinks in `/etc`,
    // `/usr`, `/var`, `/bin`, `/lib`) while preserving workspace-relative rules un-canonicalized
    // so symlinks inside an untrusted stage workspace fail closed during `openat2` verification.
    let wd_pair = req.working_dir.as_deref().map(|raw_wd| {
        let real_wd = match (raw_wd.parent(), raw_wd.file_name()) {
            (Some(parent), Some(name)) => std::fs::canonicalize(parent)
                .map(|p| p.join(name))
                .unwrap_or_else(|_| canonicalize_trusted_os_root(raw_wd)),
            _ => canonicalize_trusted_os_root(raw_wd),
        };
        (raw_wd.to_path_buf(), real_wd)
    });
    let normalized_rules: Vec<LandlockPathRule> = req
        .landlock_rules
        .iter()
        .map(|r| {
            let path = if let Some((ref raw_wd, ref real_wd)) = wd_pair {
                if let Ok(rel) = r.path.strip_prefix(raw_wd) {
                    if rel.as_os_str().is_empty() {
                        real_wd.clone()
                    } else {
                        real_wd.join(rel)
                    }
                } else if r.path.starts_with(real_wd) {
                    r.path.clone()
                } else {
                    std::fs::canonicalize(&r.path)
                        .unwrap_or_else(|_| canonicalize_trusted_os_root(&r.path))
                }
            } else {
                std::fs::canonicalize(&r.path)
                    .unwrap_or_else(|_| canonicalize_trusted_os_root(&r.path))
            };
            LandlockPathRule {
                path,
                access_mask: r.access_mask,
            }
        })
        .collect();

    // SAFETY: `geteuid()` and `getegid()` are always safe.
    let orig_euid = unsafe { libc::geteuid() };
    // SAFETY: `getegid()` is always safe.
    let orig_egid = unsafe { libc::getegid() };
    let use_user_ns = orig_euid != 0;
    let clone_flags = build_clone3_flags(req, use_user_ns);

    // Pre-build CStrings before clone3 to avoid heap allocations in the child setup window.
    let exe_cstr = CString::new(req.argv[0].as_str()).map_err(|_| {
        IsolationError::SandboxExecutionFailed("executable path contains NUL".to_string())
    })?;
    let mut argv_cstrs = Vec::with_capacity(req.argv.len());
    for a in &req.argv {
        argv_cstrs.push(CString::new(a.as_str()).map_err(|_| {
            IsolationError::SandboxExecutionFailed("argv entry contains NUL".to_string())
        })?);
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = argv_cstrs.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    let mut env_map: BTreeMap<String, String> = if req.clear_env {
        BTreeMap::new()
    } else {
        std::env::vars().collect()
    };
    for (k, v) in &req.env_overrides {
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

    let ai_fd_opt = if req.require_set_ai_thread
        && (req.cpu_affinity_mask.unwrap_or(0) & K3_CLUSTER1_A100_MASK) != 0
        && req.proc_ai_thread_path.exists()
    {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&req.proc_ai_thread_path)?;
        Some(OwnedFd::from(f))
    } else {
        None
    };

    // Parent -> child sync pipe (so child waits until parent writes setgroups/uid_map/gid_map).
    let (mut sync_read, mut sync_write) = create_pipe_cloexec()?;
    // Child -> parent error pipe.
    let (mut err_read, mut err_write) = create_pipe_cloexec()?;

    let mut pidfd: libc::c_int = -1;
    let clone_args = build_clone_args(
        clone_flags,
        (&raw mut pidfd) as usize as u64,
        libc::SIGCHLD as u64,
    );

    // SAFETY: `mu-sandbox-exec` is strictly single-threaded. `SYS_clone3` creates a child in
    // fresh namespaces returning a `pidfd` in `pidfd` and child PID to the parent.
    let child_pid = unsafe {
        libc::syscall(
            SYS_CLONE3 as libc::c_long,
            (&raw const clone_args).cast::<libc::c_void>(),
            std::mem::size_of::<CloneArgs>(),
        )
    };
    if child_pid < 0 {
        let err = std::io::Error::last_os_error();
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "SYS_clone3({clone_flags:#x}) failed: {err}"
        )));
    }

    if child_pid == 0 {
        drop(sync_write);
        drop(err_read);

        let setup_res = child_setup_and_exec(
            req,
            &normalized_rules,
            orig_euid,
            clone_flags,
            &mut sync_read,
            ai_fd_opt.as_ref().map(|f| f.as_raw_fd()),
            &exe_cstr,
            &argv_ptrs,
            &env_ptrs,
        );
        if let Err(err) = setup_res {
            let msg = format!("mu-sandbox-exec child setup failed: {err}\n");
            let _ = err_write.write_all(msg.as_bytes());
        }
        // SAFETY: terminate child directly without unwinding across clone3 boundary.
        unsafe { libc::_exit(126) };
    }

    // Parent: wrap pidfd for safe cleanup.
    let _pidfd_guard = if pidfd >= 0 {
        // SAFETY: `SYS_clone3` with `CLONE_PIDFD` populated a valid owned fd.
        Some(unsafe { OwnedFd::from_raw_fd(pidfd) })
    } else {
        None
    };

    drop(sync_read);
    drop(err_write);

    let pid = child_pid as u32;
    if (clone_flags & u64::from(CLONE_NEWUSER)) != 0 {
        if let Err(err) = write_user_ns_maps(pid, orig_euid, orig_egid) {
            let _ = sync_write.write_all(&[0u8]);
            drop(sync_write);
            let _ = wait_child(child_pid as libc::pid_t);
            return Err(err);
        }
    }

    // Signal child that uid_map/gid_map setup is complete (1 = proceed).
    let _ = sync_write.write_all(&[1u8]);
    drop(sync_write);

    let mut err_msg = String::new();
    let _ = err_read.read_to_string(&mut err_msg);
    let status = wait_child(child_pid as libc::pid_t)?;

    if !err_msg.is_empty() {
        return Err(IsolationError::SandboxExecutionFailed(
            err_msg.trim().to_string(),
        ));
    }

    Ok(status)
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn child_setup_and_exec(
    req: &SandboxLaunchRequest,
    normalized_rules: &[LandlockPathRule],
    orig_euid: u32,
    clone_flags: u64,
    sync_read: &mut std::fs::File,
    ai_thread_fd: Option<std::os::fd::RawFd>,
    exe_cstr: &std::ffi::CStr,
    argv_ptrs: &[*const libc::c_char],
    env_ptrs: &[*const libc::c_char],
) -> Result<(), IsolationError> {
    use std::io::Read;

    use crate::kernel::cgroup::apply_rlimit_nproc;
    use crate::kernel::k3_hw::{
        apply_cpu_affinity, apply_rlimit_memlock, write_u32_line_to_fd_no_alloc,
    };
    use crate::kernel::landlock_rules::{LandlockApplyOptions, LandlockRuleBuilder};
    use crate::kernel::seccomp::{apply_plan as apply_seccomp_plan, SeccompFilterBuilder};

    let mut go = [0u8; 1];
    sync_read.read_exact(&mut go).map_err(IsolationError::Io)?;
    if go[0] != 1 {
        return Err(IsolationError::SandboxExecutionFailed(
            "parent aborted clone3 user namespace mapping".to_string(),
        ));
    }

    // 1. Mount propagation private.
    // SAFETY: static C string path with MS_REC | MS_PRIVATE.
    let priv_rc = unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    };
    if priv_rc != 0 {
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "mount('/', MS_REC | MS_PRIVATE) failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    // 2. Optional pivot_root + umount2(MNT_DETACH) when rootfs staging is configured.
    if let Some(ref rootfs_dir) = req.rootfs_stage_dir {
        perform_pivot_root(rootfs_dir)?;
    }

    // 3. Fresh procfs at /proc inside the new PID namespace.
    // SAFETY: static C strings mounting proc with MS_NOSUID | MS_NODEV | MS_NOEXEC.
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
        let err = std::io::Error::last_os_error();
        if !(orig_euid != 0 && err.raw_os_error() == Some(libc::EPERM)) {
            return Err(IsolationError::SandboxExecutionFailed(format!(
                "mount('proc', '/proc') failed: {err}"
            )));
        }
    }

    // 4. Hardened tmpfs /tmp (nodev, nosuid, noexec).
    if req.mount_tmpfs {
        // SAFETY: static C strings mounting tmpfs at /tmp.
        let tmp_rc = unsafe {
            libc::mount(
                c"tmpfs".as_ptr(),
                c"/tmp".as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                c"mode=1777".as_ptr().cast(),
            )
        };
        if tmp_rc != 0 {
            let err = std::io::Error::last_os_error();
            if !(orig_euid != 0 && err.raw_os_error() == Some(libc::EPERM)) {
                return Err(IsolationError::SandboxExecutionFailed(format!(
                    "mount('tmpfs', '/tmp', nodev,nosuid,noexec) failed: {err}"
                )));
            }
        }
    }

    // 5. Conditional /proc/set_ai_thread masking when present and !require_set_ai_thread.
    if !req.require_set_ai_thread && Path::new("/proc/set_ai_thread").exists() {
        // SAFETY: bind-mounting /dev/null over /proc/set_ai_thread with static C strings.
        let mask_rc = unsafe {
            libc::mount(
                c"/dev/null".as_ptr(),
                c"/proc/set_ai_thread".as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        };
        if mask_rc != 0 {
            let err = std::io::Error::last_os_error();
            if !(orig_euid != 0
                && matches!(err.raw_os_error(), Some(libc::EPERM) | Some(libc::EROFS)))
            {
                return Err(IsolationError::SandboxExecutionFailed(format!(
                    "bind-mount /dev/null onto /proc/set_ai_thread failed: {err}"
                )));
            }
        }
    }

    // 6. Loopback IFF_UP under CLONE_NEWNET.
    if (clone_flags & u64::from(CLONE_NEWNET)) != 0 {
        bring_loopback_up_launcher()?;
    }

    // 7. Bounded RLIMIT_MEMLOCK + optional RLIMIT_NPROC fallback.
    if let Some(max_pids) = req.max_pids_rlimit {
        apply_rlimit_nproc(max_pids)?;
    }
    apply_rlimit_memlock(req.memlock_bytes / 1024)?;

    // 8. Conditional AI TID registration on child TID prior to sched_setaffinity / Landlock / seccomp.
    if let Some(ai_fd) = ai_thread_fd {
        // SAFETY: `SYS_gettid` returns current thread ID safely.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) as u32 };
        write_u32_line_to_fd_no_alloc(ai_fd, tid)?;
    }

    if let Some(mask) = req.cpu_affinity_mask {
        apply_cpu_affinity(mask)?;
    }

    let mut verified_wd: Option<(PathBuf, std::os::fd::OwnedFd)> = None;
    if let Some(ref wd) = req.working_dir {
        // Canonicalize the parent (trusted host path) and verify the `working_dir` leaf using
        // `openat2` (or its `ENOSYS` `openat` fallback).
        let real_wd = match (wd.parent(), wd.file_name()) {
            (Some(parent), Some(name)) => std::fs::canonicalize(parent)
                .map(|p| p.join(name))
                .unwrap_or_else(|_| canonicalize_trusted_os_root(wd)),
            _ => canonicalize_trusted_os_root(wd),
        };
        if let (Some(parent), Some(name)) = (real_wd.parent(), real_wd.file_name()) {
            if let Ok(parent_f) = open_dir_opath(parent) {
                use std::os::fd::AsRawFd;
                let wd_fd = openat2_beneath_no_symlinks(
                    parent_f.as_raw_fd(),
                    Path::new(name),
                    libc::O_PATH | libc::O_DIRECTORY,
                    0,
                )?;
                verified_wd = Some((real_wd.clone(), wd_fd));
            }
        }
        std::env::set_current_dir(&real_wd).map_err(|err| {
            IsolationError::SandboxExecutionFailed(format!(
                "chdir('{}') failed: {err}",
                real_wd.display()
            ))
        })?;
    }

    if orig_euid == 0 {
        if let Some((uid, gid)) = req.drop_uid_gid {
            // SAFETY: dropping supplementary groups and uid/gid inside child namespace.
            if unsafe { libc::setgroups(0, std::ptr::null()) } != 0
                || unsafe { libc::setresgid(gid, gid, gid) } != 0
                || unsafe { libc::setresuid(uid, uid, uid) } != 0
            {
                return Err(IsolationError::SandboxExecutionFailed(format!(
                    "privilege drop to {uid}:{gid} failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
        }
    }

    // 9. Verify Landlock leaf rules via openat2 (RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS, or ENOSYS
    //    openat fallback). Rules inside `working_dir` are verified relative to `working_dir_fd`
    //    without canonicalizing symlinks so workspace symlink escapes fail closed with ELOOP.
    let root_dir_file = open_dir_opath(Path::new("/"))?;
    {
        use std::os::fd::AsRawFd;
        for rule in normalized_rules {
            if !rule.path.exists() {
                continue;
            }
            if let Some((ref real_wd, ref wd_fd)) = verified_wd {
                if let Ok(rel) = rule.path.strip_prefix(real_wd) {
                    if !rel.as_os_str().is_empty() {
                        let _leaf_fd =
                            openat2_beneath_no_symlinks(wd_fd.as_raw_fd(), rel, libc::O_PATH, 0)?;
                    }
                    continue;
                }
            }
            if let Ok(rel) = rule.path.strip_prefix("/") {
                if !rel.as_os_str().is_empty() {
                    let _leaf_fd = openat2_beneath_no_symlinks(
                        root_dir_file.as_raw_fd(),
                        rel,
                        libc::O_PATH,
                        0,
                    )?;
                }
            }
        }
    }
    let is_offline = req.network_mode == NetworkEgressMode::Offline;
    let ll_opts = LandlockApplyOptions {
        bind_tcp_ports: req.bind_tcp_ports.clone(),
        connect_tcp_ports: req.connect_tcp_ports.clone(),
        scope_abstract_unix: is_offline,
        scope_signal: is_offline,
        strict_write_paths: req.strict_write_paths,
        set_no_new_privs: req.enforce_no_new_privs,
    };
    let _ll_status = LandlockRuleBuilder::apply_rules_with_options(normalized_rules, &ll_opts)?;

    // 10. Install AUDIT_ARCH_* cBPF seccomp AFTER pivot_root, mount, and umount2.
    let seccomp_plan = SeccompFilterBuilder::build_plan(&req.seccomp_arch)?;
    apply_seccomp_plan(&seccomp_plan)?;

    // 11. Replace image with target binary.
    // SAFETY: `exe_cstr`, `argv_ptrs`, and `env_ptrs` are valid NUL-terminated arrays.
    unsafe {
        libc::execve(exe_cstr.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
    }
    Err(IsolationError::SandboxExecutionFailed(format!(
        "execve({exe_cstr:?}) failed: {}",
        std::io::Error::last_os_error()
    )))
}

#[cfg(target_os = "linux")]
fn perform_pivot_root(rootfs_dir: &Path) -> Result<(), IsolationError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let put_old = rootfs_dir.join(".pivot_old");
    std::fs::create_dir_all(&put_old)?;

    let root_c = CString::new(rootfs_dir.as_os_str().as_bytes()).map_err(|_| {
        IsolationError::SandboxExecutionFailed("rootfs_stage_dir contains NUL".to_string())
    })?;
    let put_old_c = CString::new(put_old.as_os_str().as_bytes()).map_err(|_| {
        IsolationError::SandboxExecutionFailed("pivot_root put_old path contains NUL".to_string())
    })?;

    // Ensure target rootfs is a mount point for pivot_root(2).
    // SAFETY: bind-mounting rootfs onto itself with valid C strings.
    let bind_rc = unsafe {
        libc::mount(
            root_c.as_ptr(),
            root_c.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REC,
            std::ptr::null(),
        )
    };
    if bind_rc != 0 {
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "bind-mount rootfs '{}' failed: {}",
            rootfs_dir.display(),
            std::io::Error::last_os_error()
        )));
    }

    // SAFETY: `SYS_pivot_root` with valid NUL-terminated paths.
    let pv_rc = unsafe { libc::syscall(libc::SYS_pivot_root, root_c.as_ptr(), put_old_c.as_ptr()) };
    if pv_rc != 0 {
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "pivot_root('{}') failed: {}",
            rootfs_dir.display(),
            std::io::Error::last_os_error()
        )));
    }

    std::env::set_current_dir("/")?;

    // SAFETY: detach old root mount tree.
    let um_rc = unsafe { libc::umount2(c"/.pivot_old".as_ptr(), libc::MNT_DETACH) };
    if um_rc != 0 {
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "umount2('/.pivot_old', MNT_DETACH) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let _ = std::fs::remove_dir("/.pivot_old");
    Ok(())
}

#[cfg(target_os = "linux")]
fn write_user_ns_maps(pid: u32, uid: u32, gid: u32) -> Result<(), IsolationError> {
    let setgroups_path = format!("/proc/{pid}/setgroups");
    match std::fs::write(&setgroups_path, b"deny") {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(IsolationError::SandboxExecutionFailed(format!(
                "failed to write 'deny' to {setgroups_path}: {err}"
            )));
        }
    }

    let uid_map_path = format!("/proc/{pid}/uid_map");
    std::fs::write(&uid_map_path, format_single_id_map(uid)).map_err(|err| {
        IsolationError::SandboxExecutionFailed(format!("failed to write {uid_map_path}: {err}"))
    })?;

    let gid_map_path = format!("/proc/{pid}/gid_map");
    std::fs::write(&gid_map_path, format_single_id_map(gid)).map_err(|err| {
        IsolationError::SandboxExecutionFailed(format!("failed to write {gid_map_path}: {err}"))
    })?;

    Ok(())
}

#[cfg(target_os = "linux")]
fn bring_loopback_up_launcher() -> Result<(), IsolationError> {
    // SAFETY: AF_INET SOCK_DGRAM socket creation with O_CLOEXEC.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "socket(AF_INET, SOCK_DGRAM) for lo setup failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    // SAFETY: zero-initialized ifreq is valid for SIOCGIFFLAGS/SIOCSIFFLAGS.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    ifr.ifr_name[0] = b'l' as libc::c_char;
    ifr.ifr_name[1] = b'o' as libc::c_char;

    // SAFETY: reading interface flags for `lo`.
    if unsafe { libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr) } != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: closing socket fd.
        unsafe { libc::close(sock) };
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "ioctl(SIOCGIFFLAGS, lo) failed: {err}"
        )));
    }

    // SAFETY: setting IFF_UP | IFF_RUNNING flags on `lo`.
    unsafe {
        ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    }
    // SAFETY: applying flags to `lo`.
    let rc = unsafe { libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &ifr) };
    let err = if rc != 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    // SAFETY: closing socket fd.
    unsafe { libc::close(sock) };

    if let Some(err) = err {
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "ioctl(SIOCSIFFLAGS, lo, IFF_UP) failed: {err}"
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn create_pipe_cloexec() -> Result<(std::fs::File, std::fs::File), IsolationError> {
    use std::os::fd::FromRawFd;
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `pipe2` initializes two valid pipe descriptors.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(IsolationError::Io(std::io::Error::last_os_error()));
    }
    // SAFETY: taking ownership of both fresh pipe fds.
    Ok(unsafe {
        (
            std::fs::File::from_raw_fd(fds[0]),
            std::fs::File::from_raw_fd(fds[1]),
        )
    })
}

#[cfg(target_os = "linux")]
fn wait_child(pid: libc::pid_t) -> Result<i32, IsolationError> {
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `waitpid` with valid stack pointer.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(IsolationError::Io(err));
        }
        break;
    }
    if libc::WIFEXITED(status) {
        Ok(libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        Ok(128 + libc::WTERMSIG(status))
    } else {
        Ok(1)
    }
}

/// Create an unlinked temporary file descriptor containing serialized JSON `SandboxLaunchRequest`,
/// rewound to offset 0 and cleared of `FD_CLOEXEC` so the spawned `mu-sandbox-exec` can read it.
#[cfg(target_os = "linux")]
pub(crate) fn write_request_to_inheritable_fd(
    req: &SandboxLaunchRequest,
) -> Result<std::fs::File, IsolationError> {
    use std::io::{Seek, SeekFrom, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static REQ_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path =
        std::env::temp_dir().join(format!("mu-sandbox-req-{}-{seq}.json", std::process::id()));

    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)?;
    // Unlink immediately so no path lingers on disk regardless of child exit.
    let _ = std::fs::remove_file(&tmp_path);

    let json = serde_json::to_vec(req).map_err(|e| {
        IsolationError::SandboxExecutionFailed(format!(
            "failed to serialize SandboxLaunchRequest: {e}"
        ))
    })?;
    file.write_all(&json)?;
    file.seek(SeekFrom::Start(0))?;

    let fd = file.as_raw_fd();
    // SAFETY: clear FD_CLOEXEC so `mu-sandbox-exec` inherits the request descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } != 0 {
        return Err(IsolationError::Io(std::io::Error::last_os_error()));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::namespaces::NamespaceCloneFlags;

    fn sample_req(network_mode: NetworkEgressMode) -> SandboxLaunchRequest {
        SandboxLaunchRequest {
            argv: vec!["/bin/true".to_string()],
            landlock_rules: vec![],
            namespace_flags: NamespaceCloneFlags(
                CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWUSER,
            )
            .bits(),
            seccomp_arch: "x86_64".to_string(),
            enforce_no_new_privs: true,
            memlock_bytes: 64 * 1024 * 1024,
            cpu_affinity_mask: Some(0x00FF),
            require_set_ai_thread: false,
            proc_ai_thread_path: PathBuf::from("/proc/set_ai_thread"),
            drop_uid_gid: None,
            working_dir: None,
            rootfs_stage_dir: None,
            mount_tmpfs: true,
            env_overrides: BTreeMap::new(),
            clear_env: false,
            bind_tcp_ports: vec![],
            connect_tcp_ports: vec![],
            network_mode,
            strict_write_paths: false,
            max_pids_rlimit: None,
        }
    }

    #[test]
    fn test_clone3_flags_and_syscall_constants() {
        assert_eq!(SYS_CLONE3, 435);
        assert_eq!(SYS_OPENAT2, 437);

        let offline = build_clone3_flags(&sample_req(NetworkEgressMode::Offline), true);
        assert_ne!(offline & CLONE_PIDFD, 0);
        assert_ne!(offline & u64::from(CLONE_NEWUSER), 0);
        assert_ne!(offline & u64::from(CLONE_NEWNS), 0);
        assert_ne!(offline & u64::from(CLONE_NEWPID), 0);
        assert_ne!(offline & u64::from(CLONE_NEWIPC), 0);
        assert_ne!(offline & u64::from(CLONE_NEWUTS), 0);
        assert_ne!(offline & u64::from(CLONE_NEWNET), 0);

        let restricted = build_clone3_flags(
            &sample_req(NetworkEgressMode::RestrictedCidrs(vec![
                "192.0.2.0/24".to_string()
            ])),
            true,
        );
        assert_eq!(restricted & u64::from(CLONE_NEWNET), 0);

        let how = build_open_how_beneath_no_symlinks(libc::O_RDONLY as u64, 0);
        assert_ne!(how.resolve & RESOLVE_BENEATH, 0);
        assert_ne!(how.resolve & RESOLVE_NO_SYMLINKS, 0);
        assert_ne!(how.flags & (libc::O_NOFOLLOW as u64), 0);
    }

    #[test]
    fn test_single_id_map_and_request_serde_roundtrip() {
        assert_eq!(format_single_id_map(1000), "1000 1000 1\n");
        let req = sample_req(NetworkEgressMode::Offline);
        let json = serde_json::to_string(&req).expect("serialize request");
        let decoded: SandboxLaunchRequest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(req, decoded);
    }

    #[test]
    fn test_resolve_mu_sandbox_exec_bin_env_override() {
        let dir = tempfile::TempDir::new().unwrap();
        let fake = dir.path().join("mu-sandbox-exec");
        std::fs::write(&fake, b"#!/bin/sh\n").unwrap();
        // SAFETY: isolated unit test checks env lookup.
        std::env::set_var(MU_SANDBOX_EXEC_BIN_ENV, &fake);
        let found = resolve_mu_sandbox_exec_bin();
        std::env::remove_var(MU_SANDBOX_EXEC_BIN_ENV);
        assert_eq!(found, Some(fake));
    }

    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore)]
    #[test]
    fn test_openat_beneath_no_symlinks_fallback_enforces_beneath_and_no_symlinks() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::symlink;

        let dir = tempfile::TempDir::new().unwrap();
        let nested = dir.path().join("a/b");
        std::fs::create_dir_all(&nested).unwrap();
        let leaf = nested.join("file.txt");
        std::fs::write(&leaf, b"ok").unwrap();

        let outside_dir = tempfile::TempDir::new().unwrap();
        let outside_file = outside_dir.path().join("secret.txt");
        std::fs::write(&outside_file, b"secret").unwrap();

        symlink(outside_dir.path(), dir.path().join("symdir")).unwrap();
        symlink(&outside_file, dir.path().join("symleaf")).unwrap();

        let root_f = std::fs::File::open(dir.path()).unwrap();
        let root_fd = root_f.as_raw_fd();

        // 1. Valid nested directory and file succeed.
        let _dir_fd = openat_beneath_no_symlinks_fallback(
            root_fd,
            Path::new("a/b"),
            libc::O_PATH | libc::O_DIRECTORY,
            0,
        )
        .expect("valid nested dir should open");
        let _file_fd = openat_beneath_no_symlinks_fallback(
            root_fd,
            Path::new("a/b/file.txt"),
            libc::O_PATH,
            0,
        )
        .expect("valid nested file should open");

        // 2. Parent traversal `..` is rejected (EXDEV).
        let err_escape = openat_beneath_no_symlinks_fallback(
            root_fd,
            Path::new("a/../../etc/passwd"),
            libc::O_PATH,
            0,
        )
        .expect_err("parent traversal must fail");
        assert!(
            err_escape.to_string().contains("escaping")
                || err_escape.to_string().contains("cross-device"),
            "unexpected escape error: {err_escape}"
        );

        // 3. Intermediate symlink directory is rejected (ELOOP/ENOTDIR).
        let err_symdir = openat_beneath_no_symlinks_fallback(
            root_fd,
            Path::new("symdir/secret.txt"),
            libc::O_PATH,
            0,
        )
        .expect_err("intermediate symlink dir must fail");
        assert!(
            err_symdir.to_string().contains("symlink")
                || err_symdir.to_string().contains("Not a directory")
                || err_symdir.to_string().contains("Too many levels"),
            "unexpected symdir error: {err_symdir}"
        );

        // 4. Final leaf symlink with O_PATH is rejected (ELOOP via fstat).
        let err_symleaf =
            openat_beneath_no_symlinks_fallback(root_fd, Path::new("symleaf"), libc::O_PATH, 0)
                .expect_err("leaf symlink with O_PATH must fail");
        assert!(
            err_symleaf.to_string().contains("symlink")
                || err_symleaf.to_string().contains("Too many levels"),
            "unexpected symleaf error: {err_symleaf}"
        );
    }
}
