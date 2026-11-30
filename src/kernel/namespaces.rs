use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::IsolationError;
use crate::policy::{EffectiveSandboxPolicy, NetworkEgressMode};

pub const CLONE_NEWNS: u32 = 0x0002_0000;
pub const CLONE_NEWCGROUP: u32 = 0x0200_0000;
pub const CLONE_NEWUTS: u32 = 0x0400_0000;
pub const CLONE_NEWIPC: u32 = 0x0800_0000;
pub const CLONE_NEWUSER: u32 = 0x1000_0000;
pub const CLONE_NEWPID: u32 = 0x2000_0000;
pub const CLONE_NEWNET: u32 = 0x4000_0000;

/// Bitmask of Linux namespace clone/unshare flags (`CLONE_NEW*`).
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone, Copy, Default)]
pub struct NamespaceCloneFlags(pub u32);

impl NamespaceCloneFlags {
    /// Return the raw 32-bit namespace clone bitmask.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Check whether all bits in `flag` are set in `self`.
    #[inline]
    pub const fn contains(self, flag: u32) -> bool {
        (self.0 & flag) == flag
    }
}

/// Specification for an ephemeral `/tmp` tmpfs mount inside an unshared mount namespace.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub struct TmpfsMountSpec {
    pub target: PathBuf,
    pub options: Vec<String>,
}

/// Linux namespace isolation planner and executor (`CLONE_NEWNS`, `CLONE_NEWPID`,
/// `CLONE_NEWIPC`, `CLONE_NEWUTS`, `CLONE_NEWUSER`, `CLONE_NEWCGROUP`, and conditional `CLONE_NEWNET`).
pub struct NamespaceIsolator;

impl NamespaceIsolator {
    /// Derive the `NamespaceCloneFlags` bitmask for an `EffectiveSandboxPolicy`.
    ///
    /// Always unshares mount (`CLONE_NEWNS`), PID (`CLONE_NEWPID`), IPC (`CLONE_NEWIPC`),
    /// UTS (`CLONE_NEWUTS`), user (`CLONE_NEWUSER`), and cgroup (`CLONE_NEWCGROUP`) namespaces.
    /// Additionally unshares the network namespace (`CLONE_NEWNET`) when
    /// `policy.network_mode == NetworkEgressMode::Offline`.
    pub fn derive_clone_flags(policy: &EffectiveSandboxPolicy) -> NamespaceCloneFlags {
        let mut bits = CLONE_NEWNS
            | CLONE_NEWPID
            | CLONE_NEWIPC
            | CLONE_NEWUTS
            | CLONE_NEWUSER
            | CLONE_NEWCGROUP;
        if policy.network_mode == NetworkEgressMode::Offline {
            bits |= CLONE_NEWNET;
        }
        NamespaceCloneFlags(bits)
    }

    /// Return the canonical hardened tmpfs mount specification for `/tmp` (`nodev`, `nosuid`, `noexec`).
    pub fn tmpfs_mount_spec() -> TmpfsMountSpec {
        TmpfsMountSpec {
            target: PathBuf::from("/tmp"),
            options: vec![
                "nodev".to_string(),
                "nosuid".to_string(),
                "noexec".to_string(),
            ],
        }
    }

    /// Execute `unshare(2)` with the specified `NamespaceCloneFlags` on Linux.
    /// On non-Linux hosts, validates that `flags` is non-zero and returns `Ok(())`.
    pub fn apply_unshare(flags: NamespaceCloneFlags) -> Result<(), IsolationError> {
        if flags.bits() == 0 {
            return Err(IsolationError::SandboxExecutionFailed(
                "cannot apply unshare with empty NamespaceCloneFlags (0)".to_string(),
            ));
        }

        #[cfg(target_os = "linux")]
        {
            let nix_flags = to_nix_clone_flags(flags);
            nix::sched::unshare(nix_flags).map_err(|e| {
                IsolationError::SandboxExecutionFailed(format!(
                    "Linux namespace unshare({:#x}) failed: {e}",
                    flags.bits()
                ))
            })?;
        }

        Ok(())
    }

    /// Enter sandbox namespaces safely from a single-threaded child process (such as inside `pre_exec`):
    ///
    /// - When `euid != 0`: unshares `CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWCGROUP`
    ///   (plus `CLONE_NEWNET` if set, and `CLONE_NEWPID` if present in `flags`), writes `"deny"` to
    ///   `/proc/self/setgroups`, and writes 1:1 `uid_map` / `gid_map` entries.
    /// - When `euid == 0`: unshares without `CLONE_NEWUSER` first so private mounts, `/proc` mount,
    ///   and loopback interface `lo` setup succeed, then drops supplementary groups and applies
    ///   `setresgid`/`setresuid` when `drop_uid_gid` is specified.
    /// - Sets root mount propagation `MS_REC | MS_PRIVATE`, remounts `/proc` when `mount_proc` is true,
    ///   and brings loopback `lo` interface `IFF_UP` when `CLONE_NEWNET` is set.
    pub fn enter_sandbox_namespaces(
        flags: NamespaceCloneFlags,
        drop_uid_gid: Option<(u32, u32)>,
        mount_proc: bool,
    ) -> Result<(), IsolationError> {
        if flags.bits() == 0 {
            return Err(IsolationError::SandboxExecutionFailed(
                "cannot enter namespaces with empty NamespaceCloneFlags (0)".to_string(),
            ));
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (drop_uid_gid, mount_proc);
            Ok(())
        }

        #[cfg(target_os = "linux")]
        {
            enter_linux_namespaces(flags, drop_uid_gid, mount_proc)
        }
    }
}

#[cfg(target_os = "linux")]
fn to_nix_clone_flags(flags: NamespaceCloneFlags) -> nix::sched::CloneFlags {
    use nix::sched::CloneFlags;

    let mut nix_flags = CloneFlags::empty();
    if flags.contains(CLONE_NEWNS) {
        nix_flags |= CloneFlags::CLONE_NEWNS;
    }
    if flags.contains(CLONE_NEWUTS) {
        nix_flags |= CloneFlags::CLONE_NEWUTS;
    }
    if flags.contains(CLONE_NEWIPC) {
        nix_flags |= CloneFlags::CLONE_NEWIPC;
    }
    if flags.contains(CLONE_NEWUSER) {
        nix_flags |= CloneFlags::CLONE_NEWUSER;
    }
    if flags.contains(CLONE_NEWPID) {
        nix_flags |= CloneFlags::CLONE_NEWPID;
    }
    if flags.contains(CLONE_NEWNET) {
        nix_flags |= CloneFlags::CLONE_NEWNET;
    }
    if flags.contains(CLONE_NEWCGROUP) {
        nix_flags |= CloneFlags::CLONE_NEWCGROUP;
    }
    nix_flags
}

#[cfg(target_os = "linux")]
fn enter_linux_namespaces(
    flags: NamespaceCloneFlags,
    drop_uid_gid: Option<(u32, u32)>,
    mount_proc: bool,
) -> Result<(), IsolationError> {
    use nix::sched::CloneFlags;

    // SAFETY: `geteuid()` and `getegid()` are async-signal-safe and take no arguments.
    let orig_euid = unsafe { libc::geteuid() };
    // SAFETY: `getegid()` is async-signal-safe.
    let orig_egid = unsafe { libc::getegid() };

    if orig_euid != 0 {
        let mut unshare_flags = to_nix_clone_flags(flags);
        unshare_flags |= CloneFlags::CLONE_NEWUSER;
        if let Err(err) = nix::sched::unshare(unshare_flags) {
            return Err(IsolationError::SandboxExecutionFailed(format!(
                "unprivileged unshare({:#x}) failed: {err}",
                unshare_flags.bits()
            )));
        }

        write_proc_bytes_no_alloc(c"/proc/self/setgroups", b"deny", true)?;
        write_id_map_no_alloc(c"/proc/self/uid_map", orig_euid)?;
        write_id_map_no_alloc(c"/proc/self/gid_map", orig_egid)?;
    } else {
        let mut unshare_flags = to_nix_clone_flags(flags);
        unshare_flags.remove(CloneFlags::CLONE_NEWUSER);
        if !unshare_flags.is_empty() {
            if let Err(err) = nix::sched::unshare(unshare_flags) {
                return Err(IsolationError::SandboxExecutionFailed(format!(
                    "privileged unshare({:#x}) failed: {err}",
                    unshare_flags.bits()
                )));
            }
        }
    }

    if flags.contains(CLONE_NEWNS) {
        // SAFETY: `mount` with static C string pointers is async-signal-safe.
        let rc = unsafe {
            libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(IsolationError::SandboxExecutionFailed(format!(
                "mount('/', MS_REC | MS_PRIVATE) failed: {err}"
            )));
        }

        if mount_proc {
            // SAFETY: `mount("proc", "/proc", "proc", ...)` with static C strings.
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
                return Err(IsolationError::SandboxExecutionFailed(format!(
                    "mount('proc', '/proc') failed: {err}"
                )));
            }
        }
    }

    if flags.contains(CLONE_NEWNET) {
        bring_loopback_up()?;
    }

    if orig_euid == 0 {
        if let Some((uid, gid)) = drop_uid_gid {
            // SAFETY: `setgroups(0, null)`, `setresgid`, and `setresuid` drop privileges safely.
            let sg_rc = unsafe { libc::setgroups(0, std::ptr::null()) };
            if sg_rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err(IsolationError::SandboxExecutionFailed(format!(
                    "setgroups(0, null) failed: {err}"
                )));
            }
            // SAFETY: dropping gid to unprivileged target.
            let gid_rc = unsafe { libc::setresgid(gid, gid, gid) };
            if gid_rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err(IsolationError::SandboxExecutionFailed(format!(
                    "setresgid({gid}) failed: {err}"
                )));
            }
            // SAFETY: dropping uid to unprivileged target.
            let uid_rc = unsafe { libc::setresuid(uid, uid, uid) };
            if uid_rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err(IsolationError::SandboxExecutionFailed(format!(
                    "setresuid({uid}) failed: {err}"
                )));
            }
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn write_proc_bytes_no_alloc(
    path: &std::ffi::CStr,
    data: &[u8],
    ignore_enoent: bool,
) -> Result<(), IsolationError> {
    // SAFETY: `open` with a valid static C string and `O_WRONLY | O_CLOEXEC`.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if ignore_enoent && err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "failed to open {:?}: {err}",
            path
        )));
    }

    // SAFETY: `write` and `close` on the validly opened `fd`.
    let written = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
    let write_err = if written < 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    // SAFETY: closing `fd` opened above.
    unsafe {
        libc::close(fd);
    }

    if let Some(err) = write_err {
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "failed to write {:?}: {err}",
            path
        )));
    }
    if written as usize != data.len() {
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "short write to {:?}: wrote {written} of {} bytes",
            path,
            data.len()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn write_id_map_no_alloc(path: &std::ffi::CStr, id: u32) -> Result<(), IsolationError> {
    let mut buf = [0u8; 64];
    let len = format_id_map_line(id, &mut buf);
    write_proc_bytes_no_alloc(path, &buf[..len], false)
}

#[cfg(any(target_os = "linux", test))]
fn format_id_map_line(id: u32, buf: &mut [u8; 64]) -> usize {
    let mut digits = [0u8; 16];
    let mut dlen = 0usize;
    let mut n = id;
    if n == 0 {
        digits[0] = b'0';
        dlen = 1;
    } else {
        while n > 0 {
            digits[dlen] = b'0' + (n % 10) as u8;
            dlen += 1;
            n /= 10;
        }
        digits[..dlen].reverse();
    }

    let mut pos = 0usize;
    buf[pos..pos + dlen].copy_from_slice(&digits[..dlen]);
    pos += dlen;
    buf[pos] = b' ';
    pos += 1;
    buf[pos..pos + dlen].copy_from_slice(&digits[..dlen]);
    pos += dlen;
    buf[pos..pos + 3].copy_from_slice(b" 1\n");
    pos + 3
}

#[cfg(target_os = "linux")]
fn bring_loopback_up() -> Result<(), IsolationError> {
    // SAFETY: creating an AF_INET SOCK_DGRAM socket with O_CLOEXEC.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        let err = std::io::Error::last_os_error();
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "socket(AF_INET, SOCK_DGRAM) for loopback setup failed: {err}"
        )));
    }

    // SAFETY: zeroed `ifreq` is valid for `SIOCGIFFLAGS` / `SIOCSIFFLAGS`.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    ifr.ifr_name[0] = b'l' as libc::c_char;
    ifr.ifr_name[1] = b'o' as libc::c_char;
    ifr.ifr_name[2] = 0;

    // SAFETY: `ioctl(SIOCGIFFLAGS)` reads flags into `ifr`.
    let get_rc = unsafe { libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr) };
    if get_rc != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: closing socket fd.
        unsafe { libc::close(sock) };
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "ioctl(SIOCGIFFLAGS, lo) failed: {err}"
        )));
    }

    // SAFETY: accessing `ifru_flags` after `SIOCGIFFLAGS`.
    unsafe {
        ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    }

    // SAFETY: `ioctl(SIOCSIFFLAGS)` brings loopback interface up.
    let set_rc = unsafe { libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &ifr) };
    let set_err = if set_rc != 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };

    // SAFETY: closing socket fd.
    unsafe { libc::close(sock) };

    if let Some(err) = set_err {
        return Err(IsolationError::SandboxExecutionFailed(format!(
            "ioctl(SIOCSIFFLAGS, lo, IFF_UP) failed: {err}"
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::SandboxBackendKind;

    fn sample_policy(network_mode: NetworkEgressMode) -> EffectiveSandboxPolicy {
        EffectiveSandboxPolicy {
            node_id: "worker-riscv64".to_string(),
            arch: "riscv64gc".to_string(),
            backend: SandboxBackendKind::Kernel,
            read_paths: vec![PathBuf::from("/usr")],
            write_paths: vec![PathBuf::from("/tmp")],
            exec_paths: vec![PathBuf::from("/usr/bin")],
            network_mode,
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
    fn test_derive_clone_flags_offline_includes_clone_newnet_and_newcgroup() {
        let policy = sample_policy(NetworkEgressMode::Offline);
        let flags = NamespaceIsolator::derive_clone_flags(&policy);

        assert!(flags.contains(CLONE_NEWNS));
        assert!(flags.contains(CLONE_NEWPID));
        assert!(flags.contains(CLONE_NEWIPC));
        assert!(flags.contains(CLONE_NEWUTS));
        assert!(flags.contains(CLONE_NEWUSER));
        assert!(flags.contains(CLONE_NEWCGROUP));
        assert!(flags.contains(CLONE_NEWNET));
    }

    #[test]
    fn test_derive_clone_flags_restricted_cidrs_omits_clone_newnet() {
        let policy = sample_policy(NetworkEgressMode::RestrictedCidrs(vec![
            "192.0.2.0/24".to_string()
        ]));
        let flags = NamespaceIsolator::derive_clone_flags(&policy);

        assert!(flags.contains(CLONE_NEWNS));
        assert!(flags.contains(CLONE_NEWPID));
        assert!(flags.contains(CLONE_NEWIPC));
        assert!(flags.contains(CLONE_NEWUTS));
        assert!(flags.contains(CLONE_NEWUSER));
        assert!(flags.contains(CLONE_NEWCGROUP));
        assert!(!flags.contains(CLONE_NEWNET));
    }

    #[test]
    fn test_tmpfs_mount_spec_hardened_options() {
        let spec = NamespaceIsolator::tmpfs_mount_spec();
        assert_eq!(spec.target, PathBuf::from("/tmp"));
        assert_eq!(spec.options, vec!["nodev", "nosuid", "noexec"]);
    }

    #[test]
    fn test_format_id_map_line_no_alloc() {
        let mut buf = [0u8; 64];
        let n0 = format_id_map_line(0, &mut buf);
        assert_eq!(&buf[..n0], b"0 0 1\n");
        let n1000 = format_id_map_line(1000, &mut buf);
        assert_eq!(&buf[..n1000], b"1000 1000 1\n");
    }
}
