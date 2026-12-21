//! Single-threaded `mu-sandbox-exec` launcher binary for `mu-ci-isolation`.
//!
//! Reads a JSON-encoded [`mu_ci_isolation::kernel::launcher::SandboxLaunchRequest`] from
//! `--request-fd <fd>` or `--request-file <path>`, then spawns and supervises the sandboxed
//! child via raw `SYS_clone3` (`435`), `openat2` (`437`), namespace setup, Landlock ABI V6/V7,
//! and post-mount `AUDIT_ARCH_*` cBPF seccomp.

use std::env;
use std::process::ExitCode;

#[cfg(target_os = "linux")]
use std::io::Read;

#[cfg(target_os = "linux")]
use mu_ci_isolation::kernel::launcher::{run_sandbox_launcher, SandboxLaunchRequest};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        eprintln!("usage: mu-sandbox-exec (--request-fd <fd> | --request-file <path> | --version)");
        return if args.is_empty() {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    }

    if args[0] == "--version" {
        println!("mu-sandbox-exec {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    #[cfg(not(target_os = "linux"))]
    {
        eprintln!(
            "mu-sandbox-exec requires Linux (clone3, openat2, namespaces, Landlock, seccomp)"
        );
        ExitCode::from(126)
    }

    #[cfg(target_os = "linux")]
    {
        let req = match load_request(&args) {
            Ok(req) => req,
            Err(msg) => {
                eprintln!("mu-sandbox-exec: {msg}");
                return ExitCode::from(2);
            }
        };

        match run_sandbox_launcher(&req) {
            Ok(code) => ExitCode::from((code.clamp(0, 255)) as u8),
            Err(err) => {
                eprintln!("mu-sandbox-exec: {err}");
                ExitCode::from(126)
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn load_request(args: &[String]) -> Result<SandboxLaunchRequest, String> {
    if args.len() != 2 {
        return Err(
            "expected exactly 2 arguments: --request-fd <fd> or --request-file <path>".to_string(),
        );
    }

    let raw = match args[0].as_str() {
        "--request-fd" => {
            let fd: i32 = args[1]
                .parse()
                .map_err(|e| format!("invalid --request-fd '{}': {e}", args[1]))?;
            if fd < 0 {
                return Err(format!("invalid negative --request-fd {fd}"));
            }
            use std::os::fd::FromRawFd;
            // SAFETY: caller passed an open inheritable descriptor via `--request-fd`.
            let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)
                .map_err(|e| format!("failed to read --request-fd {fd}: {e}"))?;
            buf
        }
        "--request-file" => std::fs::read(&args[1])
            .map_err(|e| format!("failed to read --request-file '{}': {e}", args[1]))?,
        other => return Err(format!("unknown flag '{other}'")),
    };

    serde_json::from_slice(&raw).map_err(|e| format!("invalid SandboxLaunchRequest JSON: {e}"))
}
