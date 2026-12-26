#include "safebox/seccomp.hpp"

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/prctl.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>

namespace safebox {
namespace {

// Classic BPF filter layout (evaluated on every syscall by the Linux kernel):
//
//  1. Architecture validation:
//     Reject any syscall where seccomp_data.arch != AUDIT_ARCH_X86_64 with
//     SECCOMP_RET_KILL_PROCESS (blocks 32-bit int 0x80 / compat ABI evasion).
//  2. x32 ABI check:
//     Reject any syscall with the x32 bit (0x40000000) set in seccomp_data.nr
//     with SECCOMP_RET_KILL_PROCESS.
//  3. Argument-checked special cases:
//     - clone(2): allow unless any CLONE_NEW* namespace flag is set in args[0]
//       (or high 32 bits of args[0] are non-zero); otherwise EPERM.
//     - clone3(2): return ENOSYS so glibc falls back cleanly to clone(2),
//       where flags live in-register instead of behind a user pointer.
//     - prctl(2): allow only non-security-weakening options (name, get_seccomp,
//       get_no_new_privs, pdeathsig, dumpable, capbset_read); deny all others
//       including PR_SET_SECCOMP with EPERM.
//  4. Explicit default-deny allowlist of x86_64 syscalls required for Python,
//     pytest, subprocesses, and safebox-run's own post-install write/close/execve.
//  5. Default action: SECCOMP_RET_ERRNO | EPERM.
//     This blocks unshare, setns, mount, umount2, pivot_root, open_tree,
//     move_mount, fsopen, fsconfig, fsmount, fspick, mount_setattr, init_module,
//     finit_module, delete_module, kexec_load, kexec_file_load, reboot, swapon,
//     swapoff, ptrace, process_vm_readv/writev, bpf, add_key, request_key,
//     keyctl, perf_event_open, io_uring_*, userfaultfd, seccomp, chroot,
//     sethostname, setdomainname, settimeofday, clock_settime, adjtimex,
//     clock_adjtime, acct, quotactl, syslog, name_to_handle_at, open_by_handle_at,
//     vhangup, modify_ldt, ioperm, iopl, and every other unlisted syscall.

#if !defined(__x86_64__)
#error "safebox seccomp BPF filter currently supports x86_64 only"
#endif

constexpr std::uint32_t kX32SyscallBit = 0x40000000U;

constexpr std::uint32_t kCloneNamespaceFlags =
    CLONE_NEWNS |
    CLONE_NEWCGROUP |
    CLONE_NEWUTS |
    CLONE_NEWIPC |
    CLONE_NEWUSER |
    CLONE_NEWPID |
    CLONE_NEWNET |
    CLONE_NEWTIME;

constexpr std::uint32_t kRetAllow = SECCOMP_RET_ALLOW;
constexpr std::uint32_t kRetEperm = SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA);
constexpr std::uint32_t kRetEnosys = SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA);
constexpr std::uint32_t kRetKill = SECCOMP_RET_KILL_PROCESS;

// Standard, non-privileged syscalls allowed for candidate Python/pytest workloads.
constexpr std::array<std::uint32_t, 127> kAllowedSyscalls = {
    // File & descriptor I/O
    __NR_read,
    __NR_write,
    __NR_open,
    __NR_close,
    __NR_stat,
    __NR_fstat,
    __NR_lstat,
    __NR_poll,
    __NR_ppoll,
    __NR_lseek,
    __NR_pread64,
    __NR_pwrite64,
    __NR_readv,
    __NR_writev,
    __NR_preadv,
    __NR_pwritev,
    __NR_access,
    __NR_faccessat,
    __NR_faccessat2,
    __NR_pipe,
    __NR_pipe2,
    __NR_select,
    __NR_pselect6,
    __NR_dup,
    __NR_dup2,
    __NR_dup3,
    __NR_fcntl,
    __NR_flock,
    __NR_fsync,
    __NR_fdatasync,
    __NR_truncate,
    __NR_ftruncate,
    __NR_getdents,
    __NR_getdents64,
    __NR_getcwd,
    __NR_chdir,
    __NR_fchdir,
    __NR_rename,
    __NR_renameat,
    __NR_renameat2,
    __NR_mkdir,
    __NR_mkdirat,
    __NR_rmdir,
    __NR_creat,
    __NR_link,
    __NR_linkat,
    __NR_unlink,
    __NR_unlinkat,
    __NR_symlink,
    __NR_symlinkat,
    __NR_readlink,
    __NR_readlinkat,
    __NR_chmod,
    __NR_fchmod,
    __NR_fchmodat,
    __NR_umask,
    __NR_statfs,
    __NR_fstatfs,
    __NR_openat,
    __NR_newfstatat,
    __NR_statx,
    __NR_utime,
    __NR_utimes,
    __NR_utimensat,
    __NR_futimesat,
    __NR_fadvise64,
    __NR_fallocate,
    __NR_sendfile,
    __NR_copy_file_range,
    __NR_ioctl,
    __NR_close_range,
    __NR_memfd_create,
    __NR_eventfd,
    __NR_eventfd2,
    __NR_epoll_create,
    __NR_epoll_create1,
    __NR_epoll_ctl,
    __NR_epoll_wait,
    __NR_epoll_pwait,

    // Memory management
    __NR_mmap,
    __NR_mprotect,
    __NR_munmap,
    __NR_brk,
    __NR_mremap,
    __NR_madvise,
    __NR_mincore,

    // Signals
    __NR_rt_sigaction,
    __NR_rt_sigprocmask,
    __NR_rt_sigreturn,
    __NR_rt_sigsuspend,
    __NR_rt_sigpending,
    __NR_rt_sigtimedwait,
    __NR_sigaltstack,
    __NR_kill,
    __NR_tkill,
    __NR_tgkill,

    // Process lifecycle & identity
    __NR_fork,
    __NR_vfork,
    __NR_execve,
    __NR_execveat,
    __NR_exit,
    __NR_exit_group,
    __NR_wait4,
    __NR_waitid,
    __NR_getpid,
    __NR_getppid,
    __NR_gettid,
    __NR_getpgid,
    __NR_setpgid,
    __NR_getpgrp,
    __NR_getsid,
    __NR_setsid,
    __NR_getuid,
    __NR_geteuid,
    __NR_getgid,
    __NR_getegid,
    __NR_getgroups,
    __NR_getresuid,
    __NR_getresgid,

    // Scheduling, time, sync, runtime startup & IPC
    __NR_sched_yield,
    __NR_sched_getaffinity,
    __NR_getrlimit,
    __NR_prlimit64,
    __NR_getrusage,
    __NR_sysinfo,
    __NR_uname,
    __NR_getrandom,
};

constexpr std::array<std::uint32_t, 28> kAllowedSyscallsExt = {
    __NR_times,
    __NR_clock_gettime,
    __NR_clock_getres,
    __NR_clock_nanosleep,
    __NR_gettimeofday,
    __NR_nanosleep,
    __NR_alarm,
    __NR_setitimer,
    __NR_getitimer,
    __NR_futex,
    __NR_set_tid_address,
    __NR_set_robust_list,
    __NR_get_robust_list,
    __NR_arch_prctl,
    __NR_rseq,
    __NR_restart_syscall,
    __NR_socket,
    __NR_socketpair,
    __NR_connect,
    __NR_accept,
    __NR_accept4,
    __NR_bind,
    __NR_listen,
    __NR_getsockname,
    __NR_getpeername,
    __NR_sendto,
    __NR_recvfrom,
    __NR_setsockopt,
};

constexpr std::array<std::uint32_t, 9> kAllowedSyscallsSocketMisc = {
    __NR_getsockopt,
    __NR_shutdown,
    __NR_sendmsg,
    __NR_recvmsg,
    __NR_sched_getattr,
    __NR_sched_get_priority_max,
    __NR_sched_get_priority_min,
    __NR_capget,
    __NR_pidfd_open,
};

constexpr std::array<std::uint32_t, 6> kAllowedPrctlOps = {
    PR_SET_PDEATHSIG,
    PR_SET_NAME,
    PR_GET_NAME,
    PR_GET_SECCOMP,
    PR_CAPBSET_READ,
    PR_GET_NO_NEW_PRIVS,
};

constexpr std::size_t kMaxFilterInsns = 512;

void emit(std::array<struct sock_filter, kMaxFilterInsns>& prog,
          std::size_t& count,
          struct sock_filter insn) noexcept {
    if (count < prog.size()) {
        prog[count++] = insn;
    } else {
        ++count;  // Force overflow detection before installing.
    }
}

std::size_t build_default_filter(std::array<struct sock_filter, kMaxFilterInsns>& prog) noexcept {
    std::size_t n = 0;

    // 1. Verify syscall architecture == AUDIT_ARCH_X86_64.
    emit(prog, n, BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)));
    emit(prog, n, BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0));
    emit(prog, n, BPF_STMT(BPF_RET | BPF_K, kRetKill));

    // 2. Load syscall number and reject x32 ABI bit (0x40000000).
    emit(prog, n, BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));
    emit(prog, n, BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, kX32SyscallBit, 0, 1));
    emit(prog, n, BPF_STMT(BPF_RET | BPF_K, kRetKill));

    // 3. clone3(2): return ENOSYS so glibc falls back to clone(2) where flags
    //    can be inspected safely in-register (clone3 uses a user pointer).
    emit(prog, n, BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone3, 0, 1));
    emit(prog, n, BPF_STMT(BPF_RET | BPF_K, kRetEnosys));

    // 4. clone(2): allow process/thread creation, but block any CLONE_NEW* flag
    //    (including non-zero upper 32 bits of args[0]).
    //    Layout when nr == __NR_clone (else jump +6 past block):
    //      +0: LD args[0] high 32 bits
    //      +1: JEQ 0 -> +2 (continue), else -> +3 (EPERM)
    //      +2: LD args[0] low 32 bits
    //      +3: JSET kCloneNamespaceFlags -> EPERM, else -> ALLOW
    //      +4: RET ALLOW
    //      +5: RET EPERM
    emit(prog, n, BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 6));
    emit(prog, n, BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4));
    emit(prog, n, BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3));
    emit(prog, n, BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])));
    emit(prog, n, BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, kCloneNamespaceFlags, 1, 0));
    emit(prog, n, BPF_STMT(BPF_RET | BPF_K, kRetAllow));
    emit(prog, n, BPF_STMT(BPF_RET | BPF_K, kRetEperm));

    // 5. prctl(2): allow only safe inspection/metadata options; block
    //    PR_SET_SECCOMP and all other privileged/security-modifying ops.
    //    Backpatch jf from the actual emitted count so the offset cannot drift.
    const std::size_t prctl_jmp_idx = n;
    emit(prog, n, BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_prctl, 0, 0));
    // Reject non-zero high 32 bits in args[0].
    emit(prog, n, BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4));
    emit(prog, n, BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
    emit(prog, n, BPF_STMT(BPF_RET | BPF_K, kRetEperm));
    emit(prog, n, BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])));
    for (std::uint32_t op : kAllowedPrctlOps) {
        emit(prog, n, BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, op, 0, 1));
        emit(prog, n, BPF_STMT(BPF_RET | BPF_K, kRetAllow));
    }
    emit(prog, n, BPF_STMT(BPF_RET | BPF_K, kRetEperm));
    if (prctl_jmp_idx < prog.size() && (n - prctl_jmp_idx - 1) <= 255) {
        prog[prctl_jmp_idx].jf = static_cast<unsigned char>(n - prctl_jmp_idx - 1);
    } else {
        return prog.size() + 1;  // Force fail-closed E2BIG on offset overflow.
    }

    // 6. Standard allowlist (nr is still in A because none of the jumps above
    //    fell through after reloading A).
    for (std::uint32_t nr : kAllowedSyscalls) {
        emit(prog, n, BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
        emit(prog, n, BPF_STMT(BPF_RET | BPF_K, kRetAllow));
    }
    for (std::uint32_t nr : kAllowedSyscallsExt) {
        emit(prog, n, BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
        emit(prog, n, BPF_STMT(BPF_RET | BPF_K, kRetAllow));
    }
    for (std::uint32_t nr : kAllowedSyscallsSocketMisc) {
        emit(prog, n, BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
        emit(prog, n, BPF_STMT(BPF_RET | BPF_K, kRetAllow));
    }

    // 7. Default-deny everything else with EPERM.
    emit(prog, n, BPF_STMT(BPF_RET | BPF_K, kRetEperm));
    return n;
}

}  // namespace

bool validate_seccomp_policy(const SeccompPolicy& policy, std::string& error) {
    switch (policy.profile) {
        case SeccompProfile::Disabled:
        case SeccompProfile::Default:
            return true;
        default:
            error = "unknown seccomp policy profile";
            return false;
    }
}

bool apply_seccomp_policy(SeccompProfile profile, int& errno_out) noexcept {
    errno_out = 0;
    if (profile != SeccompProfile::Default) {
        errno_out = EINVAL;
        return false;
    }

    std::array<struct sock_filter, kMaxFilterInsns> insns{};
    const std::size_t count = build_default_filter(insns);
    if (count == 0 || count > insns.size()) {
        errno_out = E2BIG;
        return false;
    }

    // PR_SET_NO_NEW_PRIVS is mandatory for unprivileged seccomp filters and
    // prevents execve(2) of setuid/file-cap binaries from gaining privileges.
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        errno_out = errno;
        return false;
    }

    struct sock_fprog prog{};
    prog.len = static_cast<unsigned short>(count);
    prog.filter = insns.data();

    if (::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
        errno_out = errno;
        return false;
    }
    return true;
}

}  // namespace safebox
