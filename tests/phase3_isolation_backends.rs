use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use mu_ci_isolation::{
    apply_daemon_self_sandbox, apply_rlimit_memlock, compile_cbpf, detect_host_mac_posture,
    probe_kvm_device, register_ai_thread_if_present, resolve_effective_policy,
    validate_memlock_limit, CgroupEnforcementMode, DaemonSandboxSpec, DesiredSecurityFile,
    HostCeilingConfig, HypervisorSandbox, IsolationBackend, IsolationError, KernelSandbox,
    LandlockRuleBuilder, NamespaceIsolator, NetworkEgressMode, SandboxBackendKind,
    SandboxStdioConfig, SandboxStdioMode, SeccompFilterBuilder, TaskSandboxConfig, CLONE_NEWCGROUP,
    CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER, CLONE_NEWUTS,
    EXEC_ACCESS, K3_CLUSTER0_X100_MASK, K3_CLUSTER1_A100_MASK, MAX_K3_MEMLOCK_KB, READ_ACCESS,
    WRITE_ACCESS,
};
use tempfile::{NamedTempFile, TempDir};

fn riscv64_ceiling_yaml() -> &'static str {
    r#"
node_id: "worker-riscv64"
arch: "riscv64gc"
allowed_backends:
  - Kernel
  - Hypervisor
allowed_read_prefixes:
  - /usr
  - /lib
  - /bin
  - /etc
  - /var/lib/action-runner
allowed_write_prefixes:
  - /var/lib/action-runner/workspaces
  - /tmp
allowed_exec_prefixes:
  - /usr/bin
  - /bin
  - /var/lib/action-runner/.cargo/bin
allowed_egress_cidrs:
  - "192.0.2.0/24"
  - "2001:db8::/32"
max_memlock_kb: 29360128
max_cpu_cores: 16
max_memory_mb: 28672
max_pids: 512
allow_spacemit_ai_thread: true
"#
}

fn security_profiles_yaml() -> &'static str {
    r#"
default_profile: "pure-offline"
profiles:
  pure-offline:
    backend: Kernel
    read_paths:
      - /usr
      - /lib
      - /bin
      - /etc
      - /var/lib/action-runner/workspaces/repo
    write_paths:
      - /var/lib/action-runner/workspaces/repo
      - /tmp
    exec_paths:
      - /usr/bin
      - /bin
    network_egress_cidrs: []
    memlock_limit_kb: 65536
    max_pids: 128
    max_memory_mb: 8192
    cpu_affinity_mask: 0x00FF
    require_set_ai_thread: false
  k3-matrix-bench:
    backend: Kernel
    read_paths:
      - /usr
      - /var/lib/action-runner/workspaces/repo
    write_paths:
      - /tmp
    exec_paths:
      - /usr/bin
    network_egress_cidrs:
      - "192.0.2.128/25"
      - "2001:db8:1::/48"
    memlock_limit_kb: 4194304
    max_pids: 64
    max_memory_mb: 16384
    cpu_affinity_mask: 0xFF00
    require_set_ai_thread: true
  kvm-isolated-ci:
    backend: Hypervisor
    read_paths:
      - /usr
      - /lib
    write_paths:
      - /var/lib/action-runner/workspaces/repo
      - /tmp
    exec_paths:
      - /usr/bin
    network_egress_cidrs: []
    memlock_limit_kb: 2097152
    max_pids: 128
    max_memory_mb: 4096
    cpu_affinity_mask: 0x003F
    require_set_ai_thread: false
"#
}

fn running_inside_confined_sandbox() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            let nnp = status
                .lines()
                .find_map(|l| l.strip_prefix("NoNewPrivs:"))
                .map(|v| v.trim() == "1")
                .unwrap_or(false);
            let seccomp = status
                .lines()
                .find_map(|l| l.strip_prefix("Seccomp:"))
                .map(|v| v.trim() != "0")
                .unwrap_or(false);
            return nnp || seccomp;
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[test]
fn test_end_to_end_kernel_sandbox_landlock_namespaces_seccomp_and_k3_hw() {
    let ceiling = HostCeilingConfig::from_yaml_str(riscv64_ceiling_yaml()).unwrap();
    let sec_file = DesiredSecurityFile::from_yaml_str(security_profiles_yaml()).unwrap();
    let (_, bench_profile) = sec_file.get_profile(Some("k3-matrix-bench")).unwrap();

    // Task override: narrow egress to 192.0.2.192/26 and affinity to 4 A100 cores (0x0F00)
    let task = TaskSandboxConfig {
        network_mode: NetworkEgressMode::RestrictedCidrs(vec!["192.0.2.192/26".to_string()]),
        cpu_affinity_mask: Some(0x0F00),
        ..Default::default()
    };

    let policy = resolve_effective_policy(&ceiling, bench_profile, &task).unwrap();

    // 1. Landlock rules
    let rules = LandlockRuleBuilder::build_rules(&policy).unwrap();
    assert_eq!(rules.len(), 4);
    assert_eq!(rules[0].path, PathBuf::from("/tmp"));
    assert_eq!(rules[0].access_mask, WRITE_ACCESS);
    assert_eq!(rules[1].path, PathBuf::from("/usr"));
    assert_eq!(rules[1].access_mask, READ_ACCESS);
    assert_eq!(rules[2].path, PathBuf::from("/usr/bin"));
    assert_eq!(rules[2].access_mask, EXEC_ACCESS);
    assert_eq!(
        rules[3].path,
        PathBuf::from("/var/lib/action-runner/workspaces/repo")
    );
    assert_eq!(rules[3].access_mask, READ_ACCESS);

    // 2. Namespace unshare flags: RestrictedCidrs -> omits CLONE_NEWNET; Offline -> includes CLONE_NEWNET
    let ns_restricted = NamespaceIsolator::derive_clone_flags(&policy);
    assert!(ns_restricted.contains(
        CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWUSER | CLONE_NEWCGROUP
    ));
    assert!(!ns_restricted.contains(CLONE_NEWNET));

    let (_, offline_profile) = sec_file.get_profile(None).unwrap();
    let offline_policy =
        resolve_effective_policy(&ceiling, offline_profile, &TaskSandboxConfig::default()).unwrap();
    let ns_offline = NamespaceIsolator::derive_clone_flags(&offline_policy);
    assert!(ns_offline.contains(CLONE_NEWNET));

    // 3. Seccomp-BPF 34-syscall kernel-surface denylist + cBPF compilation
    let seccomp = SeccompFilterBuilder::build_plan(&policy.arch).unwrap();
    assert!(seccomp.enforce_no_new_privs);
    assert_eq!(seccomp.target_arch, "riscv64");
    assert_eq!(seccomp.denied_syscalls.len(), 34);
    assert!(!compile_cbpf(&seccomp).unwrap().is_empty());

    // 4. Conditional /proc/set_ai_thread & bounded RLIMIT_MEMLOCK
    let mock_proc = NamedTempFile::new().unwrap();
    let wrote_ai = register_ai_thread_if_present(
        mock_proc.path(),
        9001,
        policy.cpu_affinity_mask,
        policy.require_set_ai_thread,
    )
    .unwrap();
    assert!(wrote_ai);
    assert_eq!(fs::read_to_string(mock_proc.path()).unwrap(), "9001\n");

    let missing_proc = mock_proc
        .path()
        .with_file_name("missing_set_ai_thread_node");
    let skipped_vanilla = register_ai_thread_if_present(
        &missing_proc,
        9001,
        policy.cpu_affinity_mask,
        policy.require_set_ai_thread,
    )
    .unwrap();
    assert!(!skipped_vanilla);

    assert!(validate_memlock_limit(MAX_K3_MEMLOCK_KB + 1).is_err());
    assert_eq!(apply_rlimit_memlock(64).unwrap(), 65_536);

    // 5. KernelSandbox execution plan & spawn_isolated_with_io / prepare_std_command
    let host_arch = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "riscv64gc"
    };
    let mut local_ceiling = ceiling.clone();
    local_ceiling.arch = host_arch.to_string();
    local_ceiling.max_cpu_cores = 1;
    let tmp_ws = TempDir::new().unwrap();
    local_ceiling
        .allowed_read_prefixes
        .push(tmp_ws.path().to_path_buf());
    local_ceiling
        .allowed_write_prefixes
        .push(tmp_ws.path().to_path_buf());

    let mut run_profile = offline_profile.clone();
    run_profile.cpu_affinity_mask = Some(0x0001);
    run_profile.read_paths.push(PathBuf::from("/etc/hosts"));
    run_profile.write_paths = vec![tmp_ws.path().to_path_buf(), PathBuf::from("/tmp")];
    if cfg!(target_os = "linux") {
        local_ceiling
            .allowed_write_prefixes
            .push(PathBuf::from("/dev/null"));
        run_profile.write_paths.push(PathBuf::from("/dev/null"));
    }
    let run_policy = resolve_effective_policy(
        &local_ceiling,
        &run_profile,
        &TaskSandboxConfig {
            cpu_affinity_mask: Some(0x0001),
            ..Default::default()
        },
    )
    .unwrap();

    let kernel_sb = KernelSandbox::with_proc_ai_thread_path(mock_proc.path());
    assert_eq!(kernel_sb.backend_kind(), SandboxBackendKind::Kernel);
    let argv = vec![
        OsString::from("/bin/sh"),
        OsString::from("-c"),
        OsString::from("echo isolated-ok"),
    ];
    let plan = kernel_sb.build_execution_plan(&run_policy, &argv).unwrap();
    assert_eq!(plan.backend, SandboxBackendKind::Kernel);
    assert!(plan.microvm_config.is_none());
    assert!(plan.cgroup_limits.is_some());

    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "echo prepared-ok"]);
    let lease = kernel_sb
        .prepare_std_command(
            &mut cmd,
            &plan,
            CgroupEnforcementMode::BestEffortWithRlimitFallback,
        )
        .unwrap();
    drop(lease);

    match kernel_sb.spawn_isolated_with_io(
        &plan,
        SandboxStdioConfig {
            stdin: SandboxStdioMode::Null,
            stdout: SandboxStdioMode::Piped,
            stderr: SandboxStdioMode::Piped,
            cgroup_mode: CgroupEnforcementMode::BestEffortWithRlimitFallback,
        },
    ) {
        Ok(proc_handle) => {
            let output = proc_handle.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !output.status.success()
                && running_inside_confined_sandbox()
                && output.status.code() == Some(126)
                && stderr.contains("mu-sandbox-exec:")
            {
                // Nested `mu-sandbox-exec` inside an already-confined sandbox fails closed with 126.
                return;
            }
            assert!(
                output.status.success(),
                "sandboxed child exited non-zero: {:?}, stderr={stderr}",
                output.status
            );
            assert_eq!(
                String::from_utf8_lossy(&output.stdout).trim(),
                "isolated-ok"
            );
        }
        Err(IsolationError::SandboxExecutionFailed(_)) if running_inside_confined_sandbox() => {
            // Nested unprivileged userns inside an already-confined sandbox fails closed cleanly.
        }
        Err(err) => panic!("unexpected KernelSandbox spawn error: {err:?}"),
    }
}

#[test]
fn test_end_to_end_hypervisor_sandbox_riscv64_h_extension_and_x86_64_vtx() {
    let ceiling = HostCeilingConfig::from_yaml_str(riscv64_ceiling_yaml()).unwrap();
    let sec_file = DesiredSecurityFile::from_yaml_str(security_profiles_yaml()).unwrap();
    let (_, kvm_profile) = sec_file.get_profile(Some("kvm-isolated-ci")).unwrap();

    let policy =
        resolve_effective_policy(&ceiling, kvm_profile, &TaskSandboxConfig::default()).unwrap();

    // Regular file is not a /dev/kvm char device -> probe_kvm_device returns false
    let regular_file = NamedTempFile::new().unwrap();
    assert!(!probe_kvm_device(regular_file.path()));

    let hypervisor = HypervisorSandbox::with_kvm_path(regular_file.path());
    assert_eq!(hypervisor.backend_kind(), SandboxBackendKind::Hypervisor);

    let argv = vec![OsString::from("/usr/bin/cargo"), OsString::from("test")];
    let plan = hypervisor.build_execution_plan(&policy, &argv).unwrap();
    let vm = plan.microvm_config.as_ref().unwrap();
    assert_eq!(vm.arch, "riscv64");
    assert_eq!(vm.vcpu_affinity_mask, Some(0x003F));
    assert_eq!(vm.vcpu_count, 6);
    assert_eq!(vm.memory_size_mb, 4096);
    assert_eq!((vm.vcpu_affinity_mask.unwrap() & K3_CLUSTER1_A100_MASK), 0);
    assert_eq!(
        (vm.vcpu_affinity_mask.unwrap() & K3_CLUSTER0_X100_MASK),
        0x003F
    );

    // Fails closed with UnsupportedBackend when KVM device/VMM runtime is unavailable
    assert!(matches!(
        hypervisor.spawn_isolated(&plan),
        Err(IsolationError::UnsupportedBackend { .. })
    ));

    let missing_kvm_sb =
        HypervisorSandbox::with_kvm_path(regular_file.path().with_file_name("missing_dev_kvm"));
    let bad_plan = missing_kvm_sb.build_execution_plan(&policy, &argv).unwrap();
    assert!(matches!(
        missing_kvm_sb.spawn_isolated(&bad_plan),
        Err(IsolationError::UnsupportedBackend { .. })
    ));
}

#[test]
fn test_mac_posture_and_daemon_sandbox_spec_smoke() {
    let posture = detect_host_mac_posture();
    let bad_spec = DaemonSandboxSpec::default();
    assert!(apply_daemon_self_sandbox(&bad_spec).is_err());

    #[cfg(not(target_os = "linux"))]
    {
        assert!(!posture.selinux_mounted);
        let spec = DaemonSandboxSpec {
            service_name: "mu-smoke-daemon".to_string(),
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
        let report = apply_daemon_self_sandbox(&spec).unwrap();
        assert_eq!(report.memlock_bytes, 65_536 * 1024);
    }
    #[cfg(target_os = "linux")]
    {
        let _ = posture;
    }
}
