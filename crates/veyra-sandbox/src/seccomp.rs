//! Seccomp BPF filter generation (`execution.md` Section 3.1).
//!
//! Bubblewrap accepts a classic BPF program via `--seccomp FD`. This module
//! builds a small filter that blocks syscalls which are never needed by a
//! sandboxed application and which are common sandbox-escape primitives.

use veyra_core::error::{Result, VeyraError};

// Classic BPF instruction codes.
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;

// seccomp_data offsets.
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;

// Return values.
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;

// Audit architectures.
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
#[allow(dead_code)]
const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;

// errno values.
const EPERM: u32 = 1;

/// Syscalls blocked on x86_64.
const BLOCKED_X86_64: &[u32] = &[
    101, // ptrace
    103, // syslog
    135, // personality
    153, // vhangup
    155, // pivot_root
    159, // adjtimex
    161, // chroot
    163, // acct
    164, // settimeofday
    165, // mount
    166, // umount2
    167, // swapon
    168, // swapoff
    169, // reboot
    170, // sethostname
    171, // setdomainname
    172, // iopl
    173, // ioperm
    174, // create_module
    175, // init_module
    176, // delete_module
    177, // get_kernel_syms
    178, // query_module
    179, // quotactl
    180, // nfsservctl
    212, // lookup_dcookie
    227, // clock_settime
    246, // kexec_load
    248, // add_key
    249, // request_key
    250, // keyctl
    272, // unshare
    298, // perf_event_open
    300, // fanotify_init
    303, // name_to_handle_at
    304, // open_by_handle_at
    305, // clock_adjtime
    308, // setns
    310, // process_vm_readv
    311, // process_vm_writev
    312, // kcmp
    313, // finit_module
    320, // kexec_file_load
    321, // bpf
    323, // userfaultfd
    425, // io_uring_setup
    426, // io_uring_enter
    427, // io_uring_register
];

/// Syscalls blocked on aarch64.
#[allow(dead_code)]
const BLOCKED_AARCH64: &[u32] = &[
    39,  // umount2
    40,  // mount
    41,  // pivot_root
    42,  // nfsservctl
    51,  // chroot
    58,  // vhangup
    60,  // quotactl
    89,  // acct
    92,  // personality
    97,  // unshare
    104, // kexec_load
    105, // init_module
    106, // delete_module
    116, // syslog
    117, // ptrace
    142, // reboot
    161, // sethostname
    162, // setdomainname
    170, // settimeofday
    171, // adjtimex
    217, // add_key
    218, // request_key
    219, // keyctl
    224, // swapon
    225, // swapoff
    241, // perf_event_open
    262, // fanotify_init
    264, // name_to_handle_at
    265, // open_by_handle_at
    266, // clock_adjtime
    268, // setns
    270, // process_vm_readv
    271, // process_vm_writev
    272, // kcmp
    273, // finit_module
    280, // bpf
    282, // userfaultfd
    294, // kexec_file_load
    425, // io_uring_setup
    426, // io_uring_enter
    427, // io_uring_register
    428, // open_tree
    429, // move_mount
    430, // fsopen
    431, // fsconfig
    432, // fsmount
    433, // fspick
    442, // mount_setattr
    447, // memfd_secret
];

/// A compiled seccomp BPF program.
#[derive(Debug, Clone)]
pub struct SeccompFilter {
    bytes: Vec<u8>,
}

impl SeccompFilter {
    /// Build the default filter for the current architecture.
    pub fn default_filter() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            Self::for_arch(AUDIT_ARCH_X86_64, BLOCKED_X86_64)
        }
        #[cfg(target_arch = "aarch64")]
        {
            Self::for_arch(AUDIT_ARCH_AARCH64, BLOCKED_AARCH64)
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            // Unknown architecture: allow everything.
            SeccompFilter {
                bytes: encode(&[insn(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW)]),
            }
        }
    }

    /// Build a filter for an explicit architecture and blocked syscall list.
    pub fn for_arch(arch: u32, blocked: &[u32]) -> Self {
        let mut program = Vec::new();

        // Load the architecture and reject foreign architectures.
        program.push(insn(BPF_LD_W_ABS, 0, 0, OFFSET_ARCH));
        program.push(insn(BPF_JMP_JEQ_K, 1, 0, arch));
        program.push(insn(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS));

        // Load the syscall number.
        program.push(insn(BPF_LD_W_ABS, 0, 0, OFFSET_NR));

        // For each blocked syscall: if equal, return EPERM; otherwise skip.
        for nr in blocked {
            program.push(insn(BPF_JMP_JEQ_K, 0, 1, *nr));
            program.push(insn(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | EPERM));
        }

        // Default: allow.
        program.push(insn(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW));

        SeccompFilter {
            bytes: encode(&program),
        }
    }

    /// Raw BPF program bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Number of BPF instructions.
    pub fn instruction_count(&self) -> usize {
        self.bytes.len() / 8
    }

    /// Write the filter to a file so it can be passed to `bwrap --seccomp FD`.
    pub fn write_to_file(&self, path: &std::path::Path) -> Result<()> {
        std::fs::write(path, &self.bytes).map_err(|source| VeyraError::Io {
            path: path.to_path_buf(),
            source,
        })
    }
}

fn insn(code: u16, jt: u8, jf: u8, k: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..2].copy_from_slice(&code.to_le_bytes());
    out[2] = jt;
    out[3] = jf;
    out[4..8].copy_from_slice(&k.to_le_bytes());
    out
}

fn encode(program: &[[u8; 8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(program.len() * 8);
    for insn in program {
        out.extend_from_slice(insn);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_has_expected_shape() {
        let filter = SeccompFilter::for_arch(AUDIT_ARCH_X86_64, &[101, 165]);
        // 3 (arch check) + 1 (load nr) + 2*2 (blocked) + 1 (allow) = 9
        assert_eq!(filter.instruction_count(), 9);
        assert_eq!(filter.bytes().len(), 9 * 8);
    }

    #[test]
    fn default_filter_is_non_empty() {
        let filter = SeccompFilter::default_filter();
        assert!(filter.instruction_count() > 10);
    }
}
