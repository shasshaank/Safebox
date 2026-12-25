#include "safebox/process_launcher.hpp"

#include "safebox/unique_fd.hpp"

#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <string>
#include <vector>

namespace safebox {
namespace {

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

void write_child_error_and_exit(int err_fd, int err_code) noexcept {
    // Best-effort single write of errno before _exit(127).
    // Uses _exit(2) (not exit(3)) so parent stdio buffers and atexit handlers
    // are never invoked in the child.
    ssize_t ignored = ::write(err_fd, &err_code, sizeof(err_code));
    (void)ignored;
    ::_exit(127);
}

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

    UniqueFd stdout_read, stdout_write;
    UniqueFd stderr_read, stderr_write;
    UniqueFd err_read, err_write;
    if (!create_cloexec_pipe(stdout_read, stdout_write, result.error_message) ||
        !create_cloexec_pipe(stderr_read, stderr_write, result.error_message) ||
        !create_cloexec_pipe(err_read, err_write, result.error_message)) {
        return result;
    }

    if (!set_nonblocking(stdout_read.get(), result.error_message) ||
        !set_nonblocking(stderr_read.get(), result.error_message) ||
        !set_nonblocking(err_read.get(), result.error_message)) {
        return result;
    }

    const auto start = std::chrono::steady_clock::now();
    const auto deadline = start + config.timeout;

    const pid_t pid = ::fork();
    if (pid < 0) {
        result.error_message = format_errno("fork", errno);
        return result;
    }

    if (pid == 0) {
        // --- Child process ---
        // Place child in its own process group so timeouts/cleanup can signal
        // the entire process tree (child + any descendants).
        ::setpgid(0, 0);

        // Close unused pipe ends (O_CLOEXEC also closes them on execve).
        stdout_read.reset();
        stderr_read.reset();
        err_read.reset();

        // Redirect stdin to /dev/null so the child cannot read controller input.
        int devnull = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (devnull < 0) {
            write_child_error_and_exit(err_write.get(), errno);
        }
        if (::dup2(devnull, STDIN_FILENO) < 0) {
            int err = errno;
            ::close(devnull);
            write_child_error_and_exit(err_write.get(), err);
        }
        ::close(devnull);

        if (::dup2(stdout_write.get(), STDOUT_FILENO) < 0 ||
            ::dup2(stderr_write.get(), STDERR_FILENO) < 0) {
            write_child_error_and_exit(err_write.get(), errno);
        }
        stdout_write.reset();
        stderr_write.reset();

        if (!config.working_directory.empty()) {
            if (::chdir(config.working_directory.c_str()) != 0) {
                write_child_error_and_exit(err_write.get(), errno);
            }
        }

        // execve(2) replaces the process image directly with the explicit
        // environment. On success, err_write is automatically closed because
        // it carries O_CLOEXEC.
        ::execve(config.executable.c_str(), argv.data(), envp.data());
        write_child_error_and_exit(err_write.get(), errno);
    }

    // --- Parent process ---
    ChildProcessGuard guard(pid);
    // Eliminate the fork/exec race with setpgid(0, 0) in the child.
    if (::setpgid(pid, pid) != 0 && errno != EACCES && errno != ESRCH) {
        result.error_message = format_errno("setpgid", errno);
        return result;
    }

    stdout_write.reset();
    stderr_write.reset();
    err_write.reset();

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
            kill_group_and_reap(guard, SIGKILL, result);
            child_exited = true;
            break;
        }

        if (!child_exited) {
            siginfo_t info{};
            int rc = ::waitid(P_PID, static_cast<id_t>(guard.pid()), &info,
                              WEXITED | WNOWAIT | WNOHANG);
            if (rc == 0 && info.si_pid == guard.pid()) {
                // Leader has exited, still unreaped: kill any surviving
                // grandchildren in its process group before reaping PID.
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

    result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start);
    return result;
}

}  // namespace safebox
