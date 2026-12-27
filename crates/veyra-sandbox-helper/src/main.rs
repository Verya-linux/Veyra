//! `veyra-sandbox-helper` — apply a Landlock filesystem ruleset and exec a
//! command.
//!
//! Bubblewrap does not expose Landlock, so Veyra runs this helper inside the
//! sandbox to add a Landlock domain before executing the application.
//!
//! Usage:
//!
//! ```text
//! veyra-sandbox-helper --ro /app --ro /bin --ro /lib --rw /data -- /app/bin/hello
//! ```
//!
//! Paths that are not listed are denied for filesystem access. If Landlock is
//! unavailable, the helper reports it on stderr and still execs the command
//! (the caller has already inspected the host and reported the security state).

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::CString;
    use std::path::PathBuf;

    use landlock::{
        Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, ABI,
    };

    pub struct Rules {
        pub ro: Vec<PathBuf>,
        pub rw: Vec<PathBuf>,
        pub command: Vec<String>,
    }

    pub fn parse_args() -> Result<Rules, String> {
        let mut ro = Vec::new();
        let mut rw = Vec::new();
        let mut command = Vec::new();
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--ro" => {
                    let path = args.next().ok_or("--ro requires a path")?;
                    ro.push(PathBuf::from(path));
                }
                "--rw" => {
                    let path = args.next().ok_or("--rw requires a path")?;
                    rw.push(PathBuf::from(path));
                }
                "--" => {
                    command.extend(args);
                    break;
                }
                other => return Err(format!("unknown argument '{other}'")),
            }
        }
        if command.is_empty() {
            return Err("no command given after --".to_string());
        }
        Ok(Rules { ro, rw, command })
    }

    /// Apply the Landlock ruleset. Returns true if a ruleset was enforced.
    pub fn apply(rules: &Rules) -> bool {
        let abi = ABI::V1;
        let access_all = AccessFs::from_all(abi);
        let access_read = AccessFs::from_read(abi);

        let builder = match Ruleset::default().handle_access(access_all) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("veyra-sandbox-helper: landlock handle_access failed: {e}");
                return false;
            }
        };
        let created = match builder.create() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("veyra-sandbox-helper: landlock create failed: {e}");
                return false;
            }
        };

        let mut rule_list: Vec<Result<PathBeneath<PathFd>, landlock::RulesetError>> = Vec::new();
        for path in &rules.ro {
            if let Ok(fd) = PathFd::new(path) {
                rule_list.push(Ok(PathBeneath::new(fd, access_read)));
            }
        }
        for path in &rules.rw {
            if let Ok(fd) = PathFd::new(path) {
                rule_list.push(Ok(PathBeneath::new(fd, access_all)));
            }
        }
        let created = match created.add_rules(rule_list) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("veyra-sandbox-helper: landlock add_rules failed: {e}");
                return false;
            }
        };

        match created.restrict_self() {
            Ok(status) => {
                use landlock::RulesetStatus;
                matches!(
                    status.ruleset,
                    RulesetStatus::FullyEnforced | RulesetStatus::PartiallyEnforced
                )
            }
            Err(e) => {
                eprintln!("veyra-sandbox-helper: landlock restrict_self failed: {e}");
                false
            }
        }
    }

    /// Replace the current process with the command.
    pub fn exec(command: &[String]) -> ! {
        let program = CString::new(command[0].as_bytes()).expect("program contains NUL");
        let mut args: Vec<CString> = command
            .iter()
            .map(|a| CString::new(a.as_bytes()).expect("argument contains NUL"))
            .collect();
        let mut argv: Vec<*const libc::c_char> = args
            .iter_mut()
            .map(|a| a.as_ptr())
            .collect();
        argv.push(std::ptr::null());

        unsafe {
            libc::execvp(program.as_ptr(), argv.as_ptr());
            let err = std::io::Error::last_os_error();
            eprintln!("veyra-sandbox-helper: execvp failed: {err}");
            libc::_exit(127);
        }
    }
}

#[cfg(target_os = "linux")]
fn main() {
    let rules = match linux::parse_args() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("veyra-sandbox-helper: {e}");
            std::process::exit(2);
        }
    };
    let _ = linux::apply(&rules);
    linux::exec(&rules.command);
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("veyra-sandbox-helper is only available on Linux");
    std::process::exit(1);
}
