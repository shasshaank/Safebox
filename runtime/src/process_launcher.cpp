#include "safebox/process_launcher.hpp"

#include "safebox/unique_fd.hpp"

#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <string>
#include <vector>

namespace safebox {
namespace {

constexpr std::size_t kChildStackSize = 1024 * 1024;
constexpr std::size_t kGuardPageSize = 4096;

constexpr char kByteReady = 'R';
constexpr char kByteGo = 'G';
constexpr char kByteUserNsConfirmed = 'U';
constexpr char kByteMountNsConfirmed = 'M';
constexpr char kBytePidNsConfirmed = 'P';
constexpr char kByteNetNsConfirmed = 'N';
constexpr char kByteRootfsConfirmed = 'F';
constexpr char kByteLandlockConfirmed = 'L';
constexpr char kByteRlimitsConfirmed = 'r';
constexpr char kByteSeccompConfirmed = 'S';
constexpr char kByteConfirmed = 'C';

std::string format_errno(const std::string& context, int err) {
    return context + ": " + std::strerror(err) + " (errno=" + std::to_string(err) + ")";
}

bool create_cloexec_pipe(UniqueFd& read_end, UniqueFd& write_end, std::string& error) {
    int fds[2]{-1, -1};
    if (::pipe2(fds, O_CLOEXEC) != 0) {
        error = format_errno("pipe2", errno);
        return false;
    }
    read_end.reset(fds[0]);
    write_end.reset(fds[1]);
    return true;
}

bool set_nonblocking(int fd, std::string& error) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        error = format_errno("fcntl(F_GETFL)", errno);
        return false;
    }
    if (::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        error = format_errno("fcntl(F_SETFL)", errno);
        return false;
    }
    return true;
}

bool write_all_exact(int fd, const char* data, std::size_t len, int& err_out) noexcept {
    std::size_t offset = 0;
    while (offset < len) {
        ssize_t n = ::write(fd, data + offset, len - offset);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            err_out = errno;
            return false;
        }
        offset += static_cast<std::size_t>(n);
    }
    return true;
}

bool read_all_exact_no_timeout(int fd, char* data, std::size_t len) noexcept {
    std::size_t offset = 0;
    while (offset < len) {
        ssize_t n = ::read(fd, data + offset, len - offset);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        offset += static_cast<std::size_t>(n);
    }
    return true;
}

bool write_proc_file(const std::string& path, const std::string& content, std::string& error) {
    UniqueFd fd(::open(path.c_str(), O_WRONLY | O_CLOEXEC));
    if (!fd) {
        error = format_errno("open(" + path + ")", errno);
        return false;
    }
    int write_err = 0;
    if (!write_all_exact(fd.get(), content.data(), content.size(), write_err)) {
        error = format_errno("write(" + path + ")", write_err);
        return false;
    }
    return true;
}

bool get_namespace_id(const char* path, dev_t& dev_out, ino_t& ino_out, int& err_out) noexcept {
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        err_out = errno;
        return false;
    }
    struct stat st{};
    const int rc = ::fstat(fd, &st);
    const int stat_err = errno;
    ::close(fd);
    if (rc != 0) {
        err_out = stat_err;
        return false;
    }
    dev_out = st.st_dev;
    ino_out = st.st_ino;
    return true;
}

void write_child_error_and_exit(int err_fd, int err_code) noexcept {
    // Best-effort single write of errno before _exit(127).
    // Uses _exit(2) (not exit(3)) so parent stdio buffers and atexit handlers
    // are never invoked in the child.
    ssize_t ignored = ::write(err_fd, &err_code, sizeof(err_code));
    (void)ignored;
    ::_exit(127);
}

// Move-only RAII wrapper for an mmap(2) allocation used as a clone(2) stack.
class UniqueMmap {
public:
    UniqueMmap() noexcept = default;
    UniqueMmap(void* ptr, std::size_t size) noexcept : ptr_(ptr), size_(size) {}

    ~UniqueMmap() noexcept { reset(); }

    UniqueMmap(const UniqueMmap&) = delete;
    UniqueMmap& operator=(const UniqueMmap&) = delete;

    UniqueMmap(UniqueMmap&& other) noexcept
        : ptr_(std::exchange(other.ptr_, nullptr)),
          size_(std::exchange(other.size_, 0)) {}

    UniqueMmap& operator=(UniqueMmap&& other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = std::exchange(other.ptr_, nullptr);
            size_ = std::exchange(other.size_, 0);
        }
        return *this;
    }

    void reset() noexcept {
        if (ptr_ != nullptr && ptr_ != MAP_FAILED) {
            ::munmap(ptr_, size_);
        }
        ptr_ = nullptr;
        size_ = 0;
    }

    [[nodiscard]] void* get() const noexcept { return ptr_; }
    [[nodiscard]] std::size_t size() const noexcept { return size_; }

private:
    void* ptr_{nullptr};
    std::size_t size_{0};
};

// Ensures the child process group is killed and reaped on any exit path.
class ChildProcessGuard {
public:
    explicit ChildProcessGuard(pid_t pid) noexcept : pid_(pid) {}

    ~ChildProcessGuard() noexcept {
        if (pid_ > 0 && !reaped_) {
            ::kill(-pid_, SIGKILL);
            int status = 0;
            while (::waitpid(pid_, &status, 0) < 0 && errno == EINTR) {
            }
        }
    }

    ChildProcessGuard(const ChildProcessGuard&) = delete;
    ChildProcessGuard& operator=(const ChildProcessGuard&) = delete;

    void mark_reaped() noexcept { reaped_ = true; }
    [[nodiscard]] pid_t pid() const noexcept { return pid_; }

private:
    pid_t pid_{-1};
    bool reaped_{false};
};

// Plain-data context shared across fork(2)/clone(2). No heap allocations occur
// inside child_entry().
struct ChildContext {
    const char* executable{nullptr};
    char* const* argv{nullptr};
    char* const* envp{nullptr};
    const char* working_directory{nullptr};

    int stdout_read{-1};
    int stdout_write{-1};
    int stderr_read{-1};
    int stderr_write{-1};
    int err_read{-1};
    int err_write{-1};

    bool use_user_ns{false};
    bool use_mount_ns{false};
    bool use_pid_ns{false};
    bool use_net_ns{false};
    bool use_rootfs{false};
    bool use_landlock{false};
    bool use_rlimits{false};
    bool use_seccomp{false};
    bool use_sync_pipe{false};
    bool use_go_pipe{false};
    RootfsSpecRaw rootfs;
    const LandlockRuleRaw* landlock_rules{nullptr};
    std::size_t landlock_rule_count{0};
    int landlock_min_abi{1};
    RlimitSpecRaw rlimits;
    SeccompProfile seccomp_profile{SeccompProfile::Disabled};
    dev_t parent_net_dev{0};
    ino_t parent_net_ino{0};
    const char* mount_tmpfs_target{nullptr};
    int ready_read{-1};
    int ready_write{-1};
    int go_read{-1};
    int go_write{-1};
    uid_t expected_uid{0};
    gid_t expected_gid{0};
};

int child_entry(void* raw_ctx) noexcept {
    const auto* ctx = static_cast<const ChildContext*>(raw_ctx);

    // Place child in its own process group so timeouts/cleanup can signal
    // the entire process tree (child + any descendants).
    ::setpgid(0, 0);

    // Close unused pipe ends (O_CLOEXEC also closes them on execve).
    if (ctx->stdout_read >= 0) ::close(ctx->stdout_read);
    if (ctx->stderr_read >= 0) ::close(ctx->stderr_read);
    if (ctx->err_read >= 0) ::close(ctx->err_read);
    if (ctx->use_sync_pipe && ctx->ready_read >= 0) ::close(ctx->ready_read);

    if (ctx->use_go_pipe) {
        if (ctx->go_write >= 0) ::close(ctx->go_write);

        // Phase 1: signal parent that the child is alive inside requested
        // namespaces and paused before cgroup attach / UID-GID mapping / execve.
        int write_err = 0;
        if (!write_all_exact(ctx->ready_write, &kByteReady, 1, write_err)) {
            write_child_error_and_exit(ctx->err_write, write_err);
        }

        // Phase 2: wait for parent to finish cgroup attachment and (if enabled)
        // writing uid_map, setgroups="deny", and gid_map. EOF or any byte other
        // than 'G' aborts immediately.
        char go_byte = '\0';
        if (!read_all_exact_no_timeout(ctx->go_read, &go_byte, 1) || go_byte != kByteGo) {
            ::close(ctx->go_read);
            ::close(ctx->ready_write);
            ::_exit(126);
        }
        ::close(ctx->go_read);
    }

    if (ctx->use_user_ns) {
        int write_err = 0;
        // Confirm the kernel applied the expected UID/GID mapping inside this
        // user namespace before proceeding.
        if (::getuid() != ctx->expected_uid || ::geteuid() != ctx->expected_uid ||
            ::getgid() != ctx->expected_gid || ::getegid() != ctx->expected_gid) {
            ::close(ctx->ready_write);
            write_child_error_and_exit(ctx->err_write, EPERM);
        }

        if (ctx->use_mount_ns || ctx->use_pid_ns || ctx->use_net_ns ||
            ctx->use_rootfs || ctx->use_landlock || ctx->use_rlimits || ctx->use_seccomp) {
            // Confirm user namespace setup succeeded before attempting subsequent
            // isolation layers, so partial failures report each layer accurately.
            if (!write_all_exact(ctx->ready_write, &kByteUserNsConfirmed, 1, write_err)) {
                write_child_error_and_exit(ctx->err_write, write_err);
            }
        }

        if (ctx->use_mount_ns) {
            // Recursively make all mounts in this namespace private so no mount
            // or unmount events propagate back to the host mount namespace.
            if (::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) {
                int err = errno;
                ::close(ctx->ready_write);
                write_child_error_and_exit(ctx->err_write, err);
            }

            if (ctx->mount_tmpfs_target != nullptr && ctx->mount_tmpfs_target[0] != '\0') {
                if (::mount("tmpfs", ctx->mount_tmpfs_target, "tmpfs",
                            MS_NOSUID | MS_NODEV, "size=16m,mode=0700") != 0) {
                    int err = errno;
                    ::close(ctx->ready_write);
                    write_child_error_and_exit(ctx->err_write, err);
                }
            }

            if (!write_all_exact(ctx->ready_write, &kByteMountNsConfirmed, 1, write_err)) {
                write_child_error_and_exit(ctx->err_write, write_err);
            }
        }

        if (ctx->use_pid_ns) {
            // Verify the child actually entered a new PID namespace as PID 1.
            // (On Linux, glibc getpid(2) does not cache PIDs since 2.25.)
            if (::getpid() != 1) {
                ::close(ctx->ready_write);
                write_child_error_and_exit(ctx->err_write, EINVAL);
            }
            if (!write_all_exact(ctx->ready_write, &kBytePidNsConfirmed, 1, write_err)) {
                write_child_error_and_exit(ctx->err_write, write_err);
            }
        }

        if (ctx->use_net_ns) {
            // Verify the child's /proc/self/ns/net identity (st_dev, st_ino)
            // actually differs from the parent's network namespace.
            dev_t child_net_dev = 0;
            ino_t child_net_ino = 0;
            int ns_err = 0;
            if (!get_namespace_id("/proc/self/ns/net", child_net_dev, child_net_ino, ns_err)) {
                ::close(ctx->ready_write);
                write_child_error_and_exit(ctx->err_write, ns_err);
            }
            if (child_net_dev == ctx->parent_net_dev && child_net_ino == ctx->parent_net_ino) {
                ::close(ctx->ready_write);
                write_child_error_and_exit(ctx->err_write, EPERM);
            }
            if (!write_all_exact(ctx->ready_write, &kByteNetNsConfirmed, 1, write_err)) {
                write_child_error_and_exit(ctx->err_write, write_err);
            }
        }
    }

    // If rootfs omits minimal /dev, capture /dev/null before pivot_root(2).
    int pre_pivot_devnull = -1;
    if (ctx->use_rootfs && !ctx->rootfs.mount_dev) {
        pre_pivot_devnull = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (pre_pivot_devnull < 0) {
            write_child_error_and_exit(ctx->err_write, errno);
        }
    }

    if (ctx->use_rootfs) {
        int rf_err = 0;
        if (!apply_rootfs(ctx->rootfs, rf_err)) {
            if (pre_pivot_devnull >= 0) ::close(pre_pivot_devnull);
            if (ctx->ready_write >= 0) ::close(ctx->ready_write);
            write_child_error_and_exit(ctx->err_write, rf_err);
        }
        int write_err = 0;
        if (!write_all_exact(ctx->ready_write, &kByteRootfsConfirmed, 1, write_err)) {
            if (pre_pivot_devnull >= 0) ::close(pre_pivot_devnull);
            write_child_error_and_exit(ctx->err_write, write_err);
        }
    }

    // Redirect stdin to /dev/null so the child cannot read controller input.
    int devnull = pre_pivot_devnull;
    if (devnull < 0) {
        devnull = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (devnull < 0) {
            write_child_error_and_exit(ctx->err_write, errno);
        }
    }
    if (::dup2(devnull, STDIN_FILENO) < 0) {
        int err = errno;
        ::close(devnull);
        write_child_error_and_exit(ctx->err_write, err);
    }
    ::close(devnull);

    if (::dup2(ctx->stdout_write, STDOUT_FILENO) < 0 ||
        ::dup2(ctx->stderr_write, STDERR_FILENO) < 0) {
        write_child_error_and_exit(ctx->err_write, errno);
    }
    ::close(ctx->stdout_write);
    ::close(ctx->stderr_write);

    if (ctx->working_directory != nullptr && ctx->working_directory[0] != '\0') {
        if (::chdir(ctx->working_directory) != 0) {
            write_child_error_and_exit(ctx->err_write, errno);
        }
    }

    if (ctx->use_landlock) {
        int abi = 0;
        int ll_err = 0;
        if (!apply_landlock_policy(ctx->landlock_rules, ctx->landlock_rule_count,
                                   ctx->landlock_min_abi, abi, ll_err)) {
            if (ctx->ready_write >= 0) ::close(ctx->ready_write);
            write_child_error_and_exit(ctx->err_write, ll_err);
        }
        int write_err = 0;
        if (!write_all_exact(ctx->ready_write, &kByteLandlockConfirmed, 1, write_err)) {
            write_child_error_and_exit(ctx->err_write, write_err);
        }
    }

    if (ctx->use_rlimits) {
        std::uint8_t applied_mask = 0;
        int rl_err = 0;
        if (!apply_rlimits(ctx->rlimits, applied_mask, rl_err)) {
            if (ctx->ready_write >= 0) ::close(ctx->ready_write);
            write_child_error_and_exit(ctx->err_write, rl_err);
        }
        const char msg[2]{kByteRlimitsConfirmed, static_cast<char>(applied_mask)};
        int write_err = 0;
        if (!write_all_exact(ctx->ready_write, msg, sizeof(msg), write_err)) {
            write_child_error_and_exit(ctx->err_write, write_err);
        }
    }

    if (ctx->use_seccomp) {
        int sc_err = 0;
        if (!apply_seccomp_policy(ctx->seccomp_profile, sc_err)) {
            if (ctx->ready_write >= 0) ::close(ctx->ready_write);
            write_child_error_and_exit(ctx->err_write, sc_err);
        }
        int write_err = 0;
        if (!write_all_exact(ctx->ready_write, &kByteSeccompConfirmed, 1, write_err)) {
            write_child_error_and_exit(ctx->err_write, write_err);
        }
    }

    if (ctx->use_sync_pipe) {
        // Phase 3: confirm all pre-exec setup completed before execve(2).
        int write_err = 0;
        if (!write_all_exact(ctx->ready_write, &kByteConfirmed, 1, write_err)) {
            write_child_error_and_exit(ctx->err_write, write_err);
        }
        ::close(ctx->ready_write);
    }

    // execve(2) replaces the process image directly with the explicit
    // environment. On success, err_write is automatically closed because
    // it carries O_CLOEXEC.
    ::execve(ctx->executable, ctx->argv, ctx->envp);
    write_child_error_and_exit(ctx->err_write, errno);
    return 127;
}

bool read_byte_with_deadline(int fd,
                             std::chrono::steady_clock::time_point deadline,
                             char& out,
                             bool& eof,
                             bool& timed_out,
                             std::string& error) {
    eof = false;
    timed_out = false;
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            timed_out = true;
            return false;
        }
        const auto remaining_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        int poll_ms = static_cast<int>(std::clamp<std::int64_t>(remaining_ms.count(), 1, 50));

        pollfd pfd{fd, POLLIN, 0};
        int ready = ::poll(&pfd, 1, poll_ms);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            error = format_errno("poll(sync)", errno);
            return false;
        }
        if (ready == 0) {
            continue;
        }
        ssize_t n = ::read(fd, &out, 1);
        if (n == 1) {
            return true;
        }
        if (n == 0) {
            eof = true;
            return false;
        }
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            continue;
        }
        error = format_errno("read(sync)", errno);
        return false;
    }
}

void drain_stream(int fd, std::string& out, bool& truncated, std::size_t limit, bool& closed) {
    std::array<char, 4096> buf{};
    for (;;) {
        ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n > 0) {
            const auto count = static_cast<std::size_t>(n);
            if (out.size() < limit) {
                const std::size_t keep = std::min(count, limit - out.size());
                out.append(buf.data(), keep);
                if (keep < count) {
                    truncated = true;
                }
            } else {
                truncated = true;
            }
            continue;
        }
        if (n == 0) {
            closed = true;
            return;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return;
        }
        closed = true;
        return;
    }
}

void decode_wait_status(int status, LaunchResult& result) noexcept {
    if (WIFEXITED(status)) {
        result.exited = true;
        result.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        result.signaled = true;
        result.term_signal = WTERMSIG(status);
    }
}

// Reaps the child after killing its entire process group before PID reuse can occur.
void kill_group_and_reap(ChildProcessGuard& guard, int signal_to_send, LaunchResult& result) noexcept {
    ::kill(-guard.pid(), signal_to_send);
    int status = 0;
    while (::waitpid(guard.pid(), &status, 0) < 0) {
        if (errno == EINTR) {
            continue;
        }
        break;
    }
    guard.mark_reaped();
    decode_wait_status(status, result);
}

}  // namespace

LaunchResult run_process(const LaunchConfig& config) {
    LaunchResult result;

    if (config.executable.empty()) {
        result.error_message = "executable path must not be empty";
        return result;
    }
    if (config.timeout.count() <= 0) {
        result.error_message = "timeout must be positive";
        return result;
    }
    for (const auto& entry : config.env) {
        if (entry.find('=') == std::string::npos || entry.front() == '=') {
            result.error_message = "invalid environment entry (expected KEY=VALUE): " + entry;
            return result;
        }
    }

    // Build argv and envp arrays BEFORE fork(2) so the child performs zero
    // heap allocations between fork(2) and execve(2).
    std::vector<char*> argv;
    argv.reserve(config.args.size() + 2);
    argv.push_back(const_cast<char*>(config.executable.c_str()));
    for (const auto& arg : config.args) {
        argv.push_back(const_cast<char*>(arg.c_str()));
    }
    argv.push_back(nullptr);

    std::vector<char*> envp;
    envp.reserve(config.env.size() + 1);
    for (const auto& entry : config.env) {
        envp.push_back(const_cast<char*>(entry.c_str()));
    }
    envp.push_back(nullptr);

    if (config.enable_mount_ns && !config.enable_user_ns) {
        result.error_message =
            "mount namespace isolation requires enable_user_ns for rootless operation";
        return result;
    }
    if (config.enable_pid_ns && !config.enable_user_ns) {
        result.error_message =
            "PID namespace isolation requires enable_user_ns for rootless operation";
        return result;
    }
    if (config.enable_net_ns && !config.enable_user_ns) {
        result.error_message =
            "network namespace isolation requires enable_user_ns for rootless operation";
        return result;
    }
    if (!config.mount_tmpfs_target.empty()) {
        if (!config.enable_mount_ns) {
            result.error_message = "mount_tmpfs_target requires enable_mount_ns";
            return result;
        }
        const bool is_abs = config.mount_tmpfs_target.front() == '/';
        const bool has_non_slash =
            config.mount_tmpfs_target.find_first_not_of('/') != std::string::npos;
        if (!is_abs || !has_non_slash) {
            result.error_message =
                "mount_tmpfs_target must be a non-root absolute directory path";
            return result;
        }
    }

    if (!validate_rootfs_policy(config.rootfs, config.enable_user_ns, config.enable_mount_ns,
                                config.enable_pid_ns, result.error_message)) {
        return result;
    }
    if (!validate_landlock_policy(config.landlock, result.error_message,
                                  /*check_host_exists=*/!config.rootfs.enabled)) {
        return result;
    }
    if (!validate_seccomp_policy(config.seccomp, result.error_message)) {
        return result;
    }
    if (!validate_resource_policy(config.resources, result.error_message)) {
        return result;
    }

    // Declared before ChildProcessGuard so reverse destruction kills/reaps the
    // child before removing staging/cgroup directories.
    RootfsStagingDir staging;
    std::vector<RootfsBindMountRaw> rootfs_mounts_raw;
    std::vector<RootfsSymlinkRaw> rootfs_symlinks_raw;
    if (config.rootfs.enabled) {
        if (!staging.create(config.rootfs.staging_parent, result.error_message)) {
            return result;
        }
        result.rootfs_staging_dir = staging.path();
        rootfs_mounts_raw.reserve(config.rootfs.mounts.size());
        for (const auto& m : config.rootfs.mounts) {
            rootfs_mounts_raw.push_back(RootfsBindMountRaw{
                m.source.c_str(), m.destination.c_str(), m.writable, m.allow_exec, m.recursive});
        }
        rootfs_symlinks_raw.reserve(config.rootfs.symlinks.size());
        for (const auto& s : config.rootfs.symlinks) {
            rootfs_symlinks_raw.push_back(RootfsSymlinkRaw{s.link_path.c_str(), s.target.c_str()});
        }
    }

    const bool want_cgroups =
        config.resources.enable_cgroups || config.resources.require_cgroups ||
        config.resources.has_any_cgroup_limit();
    const bool want_rlimits =
        config.resources.enable_rlimits || config.resources.require_rlimits ||
        config.resources.has_any_rlimit();

    // Declared before ChildProcessGuard so reverse destruction kills/reaps the
    // child before cleaning up the cgroup directory.
    CgroupScope cgroup;
    bool cgroup_active = false;
    if (want_cgroups) {
        std::string cg_err;
        cgroup_active = cgroup.setup(config.resources, result.resources, cg_err);
        if (!cgroup_active && config.resources.require_cgroups) {
            result.error_message = cg_err;
            return result;
        }
    }

    RlimitSpecRaw rlimit_spec;
    if (want_rlimits) {
        rlimit_spec.require_all = config.resources.require_rlimits;
        if (config.resources.cpu_seconds.has_value()) {
            rlimit_spec.set_cpu = true;
            rlimit_spec.cpu_seconds = *config.resources.cpu_seconds;
        }
        if (config.resources.address_space_bytes.has_value()) {
            rlimit_spec.set_as = true;
            rlimit_spec.as_bytes = *config.resources.address_space_bytes;
        }
        if (config.resources.max_open_files.has_value()) {
            rlimit_spec.set_nofile = true;
            rlimit_spec.nofile = *config.resources.max_open_files;
        }
        if (config.resources.max_file_size_bytes.has_value()) {
            rlimit_spec.set_fsize = true;
            rlimit_spec.fsize_bytes = *config.resources.max_file_size_bytes;
        }
        if (config.resources.max_core_bytes.has_value()) {
            rlimit_spec.set_core = true;
            rlimit_spec.core_bytes = *config.resources.max_core_bytes;
        }
        if (config.resources.rlimit_nproc.has_value()) {
            rlimit_spec.set_nproc = true;
            rlimit_spec.nproc = *config.resources.rlimit_nproc;
        }
    }
    const bool use_rlimits = want_rlimits && config.resources.has_any_rlimit();

    // Pre-build raw Landlock rule pointers before fork(2)/clone(2) so
    // child_entry() performs zero heap allocations.
    std::vector<LandlockRuleRaw> landlock_rules_raw;
    if (config.landlock.enabled) {
        int probe_err = 0;
        const int abi = probe_landlock_abi(probe_err);
        if (abi > 0) {
            result.landlock_abi = abi;
        }
        landlock_rules_raw.reserve(config.landlock.rules.size());
        for (const auto& rule : config.landlock.rules) {
            landlock_rules_raw.push_back(
                LandlockRuleRaw{rule.path.c_str(), rule.read, rule.write, rule.exec});
        }
    }

    // Capture invoking UID/GID for rootless user namespace mapping.
    const uid_t host_euid = ::geteuid();
    const gid_t host_egid = ::getegid();
    const uid_t map_host_uid = config.user_ns_host_uid.value_or(host_euid);
    const gid_t map_host_gid = config.user_ns_host_gid.value_or(host_egid);
    const uid_t inside_uid = config.user_ns_uid.value_or(host_euid);
    const gid_t inside_gid = config.user_ns_gid.value_or(host_egid);

    if (config.enable_user_ns && host_euid == 0) {
        result.error_message =
            "refusing to enable rootless user namespace while running as root (euid=0)";
        return result;
    }

    UniqueFd stdout_read, stdout_write;
    UniqueFd stderr_read, stderr_write;
    UniqueFd err_read, err_write;
    UniqueFd ready_read, ready_write;
    UniqueFd go_read, go_write;
    if (!create_cloexec_pipe(stdout_read, stdout_write, result.error_message) ||
        !create_cloexec_pipe(stderr_read, stderr_write, result.error_message) ||
        !create_cloexec_pipe(err_read, err_write, result.error_message)) {
        return result;
    }

    const bool use_go_pipe = config.enable_user_ns || cgroup_active;
    const bool use_sync_pipe =
        use_go_pipe || config.landlock.enabled || use_rlimits || config.seccomp.enabled();

    if (use_sync_pipe) {
        if (!create_cloexec_pipe(ready_read, ready_write, result.error_message)) {
            return result;
        }
        if (!set_nonblocking(ready_read.get(), result.error_message)) {
            return result;
        }
    }
    if (use_go_pipe) {
        if (!create_cloexec_pipe(go_read, go_write, result.error_message)) {
            return result;
        }
    }

    if (!set_nonblocking(stdout_read.get(), result.error_message) ||
        !set_nonblocking(stderr_read.get(), result.error_message) ||
        !set_nonblocking(err_read.get(), result.error_message)) {
        return result;
    }

    ChildContext ctx;
    ctx.executable = config.executable.c_str();
    ctx.argv = argv.data();
    ctx.envp = envp.data();
    ctx.working_directory =
        config.working_directory.empty() ? nullptr : config.working_directory.c_str();
    ctx.stdout_read = stdout_read.get();
    ctx.stdout_write = stdout_write.get();
    ctx.stderr_read = stderr_read.get();
    ctx.stderr_write = stderr_write.get();
    ctx.err_read = err_read.get();
    ctx.err_write = err_write.get();
    dev_t parent_net_dev = 0;
    ino_t parent_net_ino = 0;
    if (config.enable_net_ns) {
        int ns_err = 0;
        if (!get_namespace_id("/proc/self/ns/net", parent_net_dev, parent_net_ino, ns_err)) {
            result.error_message = format_errno("stat(/proc/self/ns/net)", ns_err);
            return result;
        }
    }

    ctx.use_user_ns = config.enable_user_ns;
    ctx.use_mount_ns = config.enable_mount_ns;
    ctx.use_pid_ns = config.enable_pid_ns;
    ctx.use_net_ns = config.enable_net_ns;
    ctx.use_rootfs = config.rootfs.enabled;
    ctx.use_landlock = config.landlock.enabled;
    ctx.use_rlimits = use_rlimits;
    ctx.use_seccomp = config.seccomp.enabled();
    ctx.use_sync_pipe = use_sync_pipe;
    ctx.use_go_pipe = use_go_pipe;
    if (config.rootfs.enabled) {
        ctx.rootfs.staging_dir = staging.path().c_str();
        ctx.rootfs.root_size_mb = config.rootfs.root_size_mb;
        ctx.rootfs.tmp_size_mb = config.rootfs.tmp_size_mb;
        ctx.rootfs.mount_tmp = config.rootfs.mount_tmp;
        ctx.rootfs.mount_proc = config.rootfs.mount_proc;
        ctx.rootfs.mount_dev = config.rootfs.mount_dev;
        ctx.rootfs.mount_run = config.rootfs.mount_run;
        ctx.rootfs.mounts = rootfs_mounts_raw.empty() ? nullptr : rootfs_mounts_raw.data();
        ctx.rootfs.mount_count = rootfs_mounts_raw.size();
        ctx.rootfs.symlinks = rootfs_symlinks_raw.empty() ? nullptr : rootfs_symlinks_raw.data();
        ctx.rootfs.symlink_count = rootfs_symlinks_raw.size();
    }
    ctx.landlock_rules = landlock_rules_raw.empty() ? nullptr : landlock_rules_raw.data();
    ctx.landlock_rule_count = landlock_rules_raw.size();
    ctx.landlock_min_abi = config.landlock.min_abi_version;
    ctx.rlimits = rlimit_spec;
    ctx.seccomp_profile = config.seccomp.profile;
    ctx.parent_net_dev = parent_net_dev;
    ctx.parent_net_ino = parent_net_ino;
    ctx.mount_tmpfs_target =
        config.mount_tmpfs_target.empty() ? nullptr : config.mount_tmpfs_target.c_str();
    ctx.ready_read = ready_read.get();
    ctx.ready_write = ready_write.get();
    ctx.go_read = go_read.get();
    ctx.go_write = go_write.get();
    ctx.expected_uid = inside_uid;
    ctx.expected_gid = inside_gid;

    const auto start = std::chrono::steady_clock::now();
    const auto deadline = start + config.timeout;

    UniqueMmap child_stack;
    pid_t pid = -1;
    if (config.enable_user_ns) {
        void* mem = ::mmap(nullptr, kChildStackSize, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
        if (mem == MAP_FAILED) {
            result.error_message = format_errno("mmap(child stack)", errno);
            return result;
        }
        child_stack = UniqueMmap(mem, kChildStackSize);
        if (::mprotect(child_stack.get(), kGuardPageSize, PROT_NONE) != 0) {
            result.error_message = format_errno("mprotect(guard page)", errno);
            return result;
        }
        char* stack_top = static_cast<char*>(child_stack.get()) + child_stack.size();

        // Fail closed: never fall back to fork(2) outside requested namespaces.
        // Without CLONE_VM the child runs in a separate address space.
        // When CLONE_NEWUSER is combined with CLONE_NEWNS / CLONE_NEWPID, Linux
        // creates the user namespace first so it owns the other new namespaces.
        int clone_flags = CLONE_NEWUSER | SIGCHLD;
        std::string label = "clone(CLONE_NEWUSER";
        if (config.enable_mount_ns) {
            clone_flags |= CLONE_NEWNS;
            label += "|CLONE_NEWNS";
        }
        if (config.enable_pid_ns) {
            clone_flags |= CLONE_NEWPID;
            label += "|CLONE_NEWPID";
        }
        if (config.enable_net_ns) {
            clone_flags |= CLONE_NEWNET;
            label += "|CLONE_NEWNET";
        }
        label += ")";
        pid = ::clone(&child_entry, stack_top, clone_flags, &ctx);
        if (pid < 0) {
            result.error_message = format_errno(label, errno);
            return result;
        }
    } else {
        pid = ::fork();
        if (pid < 0) {
            result.error_message = format_errno("fork", errno);
            return result;
        }
        if (pid == 0) {
            child_entry(&ctx);
        }
    }

    // --- Parent process ---
    result.child_pid = pid;
    ChildProcessGuard guard(pid);
    // Eliminate the fork/clone race with setpgid(0, 0) in the child.
    if (::setpgid(pid, pid) != 0 && errno != EACCES && errno != ESRCH) {
        result.error_message = format_errno("setpgid", errno);
        return result;
    }

    stdout_write.reset();
    stderr_write.reset();
    err_write.reset();
    ready_write.reset();
    go_read.reset();

    auto read_child_errno_if_any = [&](const std::string& fallback_msg) {
        std::string err_buf;
        bool ignored_trunc = false;
        bool ignored_closed = false;
        drain_stream(err_read.get(), err_buf, ignored_trunc, 64, ignored_closed);
        if (err_buf.size() >= sizeof(int)) {
            int child_err = 0;
            std::memcpy(&child_err, err_buf.data(), sizeof(child_err));
            result.error_message = format_errno(fallback_msg, child_err);
        } else {
            result.error_message = fallback_msg;
        }
    };

    if (use_sync_pipe) {
        char sync_byte = '\0';
        bool eof = false;
        bool timed_out = false;
        std::string sync_err;

        if (use_go_pipe) {
            // Phase 1: wait for child to report it is paused before cgroup
            // attachment, UID/GID mapping, and execve(2).
            if (!read_byte_with_deadline(ready_read.get(), deadline, sync_byte, eof, timed_out,
                                         sync_err)) {
                if (timed_out) {
                    result.timed_out = true;
                    result.error_message = "timed out waiting for child readiness handshake";
                } else if (eof) {
                    read_child_errno_if_any("child exited before ready handshake");
                } else {
                    result.error_message = sync_err;
                }
                go_write.reset();
                result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start);
                return result;
            }
            if (sync_byte != kByteReady) {
                result.error_message = "unexpected child ready handshake byte";
                go_write.reset();
                result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start);
                return result;
            }

            // Phase 2a: attach paused child to per-execution cgroup before it
            // can exec or spawn descendants.
            if (cgroup_active) {
                std::string attach_err;
                if (!cgroup.attach_pid(pid, attach_err)) {
                    go_write.reset();
                    result.error_message = "failed to attach child to cgroup: " + attach_err;
                    result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - start);
                    return result;
                }
                if (result.resources.any_cgroup_applied()) {
                    result.isolation.cgroups = true;
                }
            }

            // Phase 2b: configure UID map, disable setgroups(2), and configure GID map.
            // Order matters on Linux >= 3.19: unprivileged callers must write "deny"
            // to /proc/<pid>/setgroups before writing /proc/<pid>/gid_map.
            if (config.enable_user_ns) {
                const std::string proc_base = "/proc/" + std::to_string(pid);
                const std::string uid_map =
                    std::to_string(inside_uid) + " " + std::to_string(map_host_uid) + " 1\n";
                const std::string gid_map =
                    std::to_string(inside_gid) + " " + std::to_string(map_host_gid) + " 1\n";

                if (!write_proc_file(proc_base + "/uid_map", uid_map, result.error_message) ||
                    !write_proc_file(proc_base + "/setgroups", "deny", result.error_message) ||
                    !write_proc_file(proc_base + "/gid_map", gid_map, result.error_message)) {
                    // Closing go_write without sending 'G' ensures the child aborts
                    // immediately if still blocked on read(2); ChildProcessGuard then
                    // kills and reaps it.
                    go_write.reset();
                    result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - start);
                    return result;
                }
            }

            int write_err = 0;
            if (!write_all_exact(go_write.get(), &kByteGo, 1, write_err)) {
                result.error_message = format_errno("write(go pipe)", write_err);
                go_write.reset();
                result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start);
                return result;
            }
            go_write.reset();
        }

        if (config.enable_user_ns) {
            if (config.enable_mount_ns || config.enable_pid_ns || config.enable_net_ns ||
                config.rootfs.enabled || config.landlock.enabled || use_rlimits ||
                config.seccomp.enabled()) {
                // Confirm user namespace UID/GID verification completed first so a
                // subsequent layer failure reports user_ns=true accurately.
                if (!read_byte_with_deadline(ready_read.get(), deadline, sync_byte, eof, timed_out,
                                             sync_err)) {
                    if (timed_out) {
                        result.timed_out = true;
                        result.error_message = "timed out waiting for user namespace verification";
                    } else if (eof) {
                        read_child_errno_if_any("user namespace verification failed");
                    } else {
                        result.error_message = sync_err;
                    }
                    result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - start);
                    return result;
                }
                if (sync_byte != kByteUserNsConfirmed) {
                    result.error_message = "unexpected user namespace verification byte";
                    result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - start);
                    return result;
                }
                result.isolation.user_ns = true;
            }

            if (config.enable_mount_ns) {
                if (!read_byte_with_deadline(ready_read.get(), deadline, sync_byte, eof, timed_out,
                                             sync_err)) {
                    if (timed_out) {
                        result.timed_out = true;
                        result.error_message = "timed out waiting for mount namespace setup";
                    } else if (eof) {
                        read_child_errno_if_any("mount namespace setup failed");
                    } else {
                        result.error_message = sync_err;
                    }
                    result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - start);
                    return result;
                }
                if (sync_byte != kByteMountNsConfirmed) {
                    result.error_message = "unexpected mount namespace confirmation byte";
                    result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - start);
                    return result;
                }
                result.isolation.mount_ns = true;
            }

            if (config.enable_pid_ns) {
                if (!read_byte_with_deadline(ready_read.get(), deadline, sync_byte, eof, timed_out,
                                             sync_err)) {
                    if (timed_out) {
                        result.timed_out = true;
                        result.error_message = "timed out waiting for PID namespace confirmation";
                    } else if (eof) {
                        read_child_errno_if_any("PID namespace setup failed");
                    } else {
                        result.error_message = sync_err;
                    }
                    result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - start);
                    return result;
                }
                if (sync_byte != kBytePidNsConfirmed) {
                    result.error_message = "unexpected PID namespace confirmation byte";
                    result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - start);
                    return result;
                }
                result.isolation.pid_ns = true;
            }

            if (config.enable_net_ns) {
                if (!read_byte_with_deadline(ready_read.get(), deadline, sync_byte, eof, timed_out,
                                             sync_err)) {
                    if (timed_out) {
                        result.timed_out = true;
                        result.error_message = "timed out waiting for network namespace confirmation";
                    } else if (eof) {
                        read_child_errno_if_any("network namespace setup failed");
                    } else {
                        result.error_message = sync_err;
                    }
                    result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - start);
                    return result;
                }
                if (sync_byte != kByteNetNsConfirmed) {
                    result.error_message = "unexpected network namespace confirmation byte";
                    result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - start);
                    return result;
                }
                result.isolation.net_ns = true;
            }
        }

        if (config.rootfs.enabled) {
            if (!read_byte_with_deadline(ready_read.get(), deadline, sync_byte, eof, timed_out,
                                         sync_err)) {
                if (timed_out) {
                    result.timed_out = true;
                    result.error_message = "timed out waiting for rootfs construction";
                } else if (eof) {
                    read_child_errno_if_any("rootfs construction failed");
                } else {
                    result.error_message = sync_err;
                }
                result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start);
                return result;
            }
            if (sync_byte != kByteRootfsConfirmed) {
                result.error_message = "unexpected rootfs confirmation byte";
                result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start);
                return result;
            }
            result.isolation.rootfs = true;
        }

        if (config.landlock.enabled) {
            if (!read_byte_with_deadline(ready_read.get(), deadline, sync_byte, eof, timed_out,
                                         sync_err)) {
                if (timed_out) {
                    result.timed_out = true;
                    result.error_message = "timed out waiting for Landlock setup";
                } else if (eof) {
                    read_child_errno_if_any("Landlock setup failed");
                } else {
                    result.error_message = sync_err;
                }
                result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start);
                return result;
            }
            if (sync_byte != kByteLandlockConfirmed) {
                result.error_message = "unexpected Landlock confirmation byte";
                result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start);
                return result;
            }
            result.isolation.landlock = true;
        }

        if (use_rlimits) {
            if (!read_byte_with_deadline(ready_read.get(), deadline, sync_byte, eof, timed_out,
                                         sync_err)) {
                if (timed_out) {
                    result.timed_out = true;
                    result.error_message = "timed out waiting for rlimit setup";
                } else if (eof) {
                    read_child_errno_if_any("rlimit setup failed");
                } else {
                    result.error_message = sync_err;
                }
                result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start);
                return result;
            }
            if (sync_byte != kByteRlimitsConfirmed) {
                result.error_message = "unexpected rlimit confirmation byte";
                result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start);
                return result;
            }
            char mask_byte = 0;
            if (!read_byte_with_deadline(ready_read.get(), deadline, mask_byte, eof, timed_out,
                                         sync_err)) {
                result.error_message = timed_out ? "timed out reading rlimit status mask" : sync_err;
                result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start);
                return result;
            }
            const auto mask = static_cast<std::uint8_t>(mask_byte);
            auto decode = [&](bool requested, std::uint8_t bit, LimitState& out) {
                if (requested) {
                    out = (mask & bit) ? LimitState::Applied : LimitState::Failed;
                }
            };
            decode(rlimit_spec.set_cpu, kRlimitBitCpu, result.resources.rlimit_cpu);
            decode(rlimit_spec.set_as, kRlimitBitAs, result.resources.rlimit_as);
            decode(rlimit_spec.set_nofile, kRlimitBitNofile, result.resources.rlimit_nofile);
            decode(rlimit_spec.set_fsize, kRlimitBitFsize, result.resources.rlimit_fsize);
            decode(rlimit_spec.set_core, kRlimitBitCore, result.resources.rlimit_core);
            decode(rlimit_spec.set_nproc, kRlimitBitNproc, result.resources.rlimit_nproc);
            result.isolation.rlimits = result.resources.any_rlimit_applied();
        }

        if (config.seccomp.enabled()) {
            if (!read_byte_with_deadline(ready_read.get(), deadline, sync_byte, eof, timed_out,
                                         sync_err)) {
                if (timed_out) {
                    result.timed_out = true;
                    result.error_message = "timed out waiting for seccomp setup";
                } else if (eof) {
                    read_child_errno_if_any("seccomp setup failed");
                } else {
                    result.error_message = sync_err;
                }
                result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start);
                return result;
            }
            if (sync_byte != kByteSeccompConfirmed) {
                result.error_message = "unexpected seccomp confirmation byte";
                result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start);
                return result;
            }
            result.isolation.seccomp = true;
        }

        // Phase 3: wait for final pre-exec child setup confirmation.
        if (!read_byte_with_deadline(ready_read.get(), deadline, sync_byte, eof, timed_out,
                                     sync_err)) {
            if (timed_out) {
                result.timed_out = true;
                result.error_message = config.enable_user_ns
                    ? "timed out waiting for user namespace setup confirmation"
                    : "timed out waiting for child setup confirmation";
            } else if (eof) {
                read_child_errno_if_any(config.enable_user_ns
                    ? "child setup failed inside user namespace"
                    : "child setup failed");
            } else {
                result.error_message = sync_err;
            }
            result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start);
            return result;
        }
        if (sync_byte != kByteConfirmed) {
            result.error_message = "unexpected child setup confirmation byte";
            result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start);
            return result;
        }

        ready_read.reset();
        if (config.enable_user_ns) {
            result.isolation.user_ns = true;
        }
    }

    bool stdout_closed = false;
    bool stderr_closed = false;
    bool err_closed = false;
    bool child_exited = false;
    int child_exec_errno = 0;
    std::string exec_err_buf;

    // Wait for streams to close and the child to exit, bounded by timeout.
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            result.timed_out = true;
            // Send SIGTERM with a short grace window, then SIGKILL the group.
            // Kill while unreaped so PID cannot be reused before signaling.
            ::kill(-guard.pid(), SIGTERM);
            const auto grace_deadline =
                std::chrono::steady_clock::now() + std::chrono::milliseconds(100);
            while (std::chrono::steady_clock::now() < grace_deadline) {
                siginfo_t info{};
                int rc = ::waitid(P_PID, static_cast<id_t>(guard.pid()), &info,
                                  WEXITED | WNOWAIT | WNOHANG);
                if (rc == 0 && info.si_pid == guard.pid()) {
                    break;
                }
                ::poll(nullptr, 0, 10);
            }
            if (cgroup_active) {
                cgroup.kill_all(result.resources);
            }
            kill_group_and_reap(guard, SIGKILL, result);
            child_exited = true;
            break;
        }

        if (!child_exited) {
            siginfo_t info{};
            int rc = ::waitid(P_PID, static_cast<id_t>(guard.pid()), &info,
                              WEXITED | WNOWAIT | WNOHANG);
            if (rc == 0 && info.si_pid == guard.pid()) {
                // Leader has exited, still unreaped: terminate entire cgroup
                // (if active) and process group before reaping PID.
                if (cgroup_active) {
                    cgroup.kill_all(result.resources);
                }
                kill_group_and_reap(guard, SIGKILL, result);
                child_exited = true;
            }
        }

        if (child_exited && stdout_closed && stderr_closed && err_closed) {
            break;
        }

        std::array<pollfd, 3> pfds{};
        nfds_t nfds = 0;
        const int stdout_idx = stdout_closed ? -1 : static_cast<int>(nfds);
        if (!stdout_closed) {
            pfds[nfds++] = pollfd{stdout_read.get(), POLLIN, 0};
        }
        const int stderr_idx = stderr_closed ? -1 : static_cast<int>(nfds);
        if (!stderr_closed) {
            pfds[nfds++] = pollfd{stderr_read.get(), POLLIN, 0};
        }
        const int err_idx = err_closed ? -1 : static_cast<int>(nfds);
        if (!err_closed) {
            pfds[nfds++] = pollfd{err_read.get(), POLLIN, 0};
        }

        const auto remaining_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        // Wake periodically (up to 50 ms) so child exit is detected promptly even
        // if a pipe remains open.
        int poll_ms = static_cast<int>(
            std::clamp<std::int64_t>(remaining_ms.count(), 1, 50));

        if (nfds == 0) {
            ::poll(nullptr, 0, poll_ms);
            continue;
        }

        int ready = ::poll(pfds.data(), nfds, poll_ms);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            result.error_message = format_errno("poll", errno);
            return result;
        }

        if (stdout_idx >= 0 && (pfds[static_cast<std::size_t>(stdout_idx)].revents &
                                (POLLIN | POLLHUP | POLLERR))) {
            drain_stream(stdout_read.get(), result.stdout_data, result.stdout_truncated,
                         config.max_output_bytes, stdout_closed);
        }
        if (stderr_idx >= 0 && (pfds[static_cast<std::size_t>(stderr_idx)].revents &
                                (POLLIN | POLLHUP | POLLERR))) {
            drain_stream(stderr_read.get(), result.stderr_data, result.stderr_truncated,
                         config.max_output_bytes, stderr_closed);
        }
        if (err_idx >= 0 && (pfds[static_cast<std::size_t>(err_idx)].revents &
                             (POLLIN | POLLHUP | POLLERR))) {
            bool ignored_trunc = false;
            drain_stream(err_read.get(), exec_err_buf, ignored_trunc, 64, err_closed);
        }
    }

    // Do a final non-blocking drain after exit/timeout so trailing bytes written
    // just before termination are captured.
    if (!stdout_closed) {
        drain_stream(stdout_read.get(), result.stdout_data, result.stdout_truncated,
                     config.max_output_bytes, stdout_closed);
    }
    if (!stderr_closed) {
        drain_stream(stderr_read.get(), result.stderr_data, result.stderr_truncated,
                     config.max_output_bytes, stderr_closed);
    }
    if (!err_closed) {
        bool ignored_trunc = false;
        drain_stream(err_read.get(), exec_err_buf, ignored_trunc, 64, err_closed);
    }

    if (exec_err_buf.size() >= sizeof(child_exec_errno)) {
        std::memcpy(&child_exec_errno, exec_err_buf.data(), sizeof(child_exec_errno));
        result.error_message = format_errno("child setup/execve", child_exec_errno);
    }

    if (config.rootfs.enabled) {
        result.rootfs_staging_cleaned_up = staging.cleanup();
    }
    if (cgroup_active) {
        cgroup.collect_telemetry_and_cleanup(result.resources);
    }

    result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start);
    return result;
}

}  // namespace safebox
