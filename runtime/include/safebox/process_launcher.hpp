#pragma once

#include <chrono>
#include <cstddef>
#include <string>
#include <vector>

namespace safebox {

struct LaunchConfig {
    // Absolute path to executable invoked via execve(2) (no shell interpretation).
    std::string executable;
    // Arguments passed to the executable (argv[1..]; argv[0] is set to executable).
    std::vector<std::string> args;
    // Optional working directory applied in the child before execve(2).
    std::string working_directory;
    // Explicit allowlisted environment ("KEY=VALUE" entries).
    // The parent's environ is never inherited implicitly.
    std::vector<std::string> env;
    // Wall-monotonic execution timeout enforced via steady_clock + poll(2).
    std::chrono::milliseconds timeout{5000};
    // Maximum bytes captured per stream (stdout/stderr) to bound parent memory.
    // Excess output is drained and discarded so the child does not deadlock on
    // a full pipe buffer.
    std::size_t max_output_bytes{1024 * 1024};
};

struct LaunchResult {
    std::string stdout_data;
    std::string stderr_data;
    bool stdout_truncated{false};
    bool stderr_truncated{false};
    bool timed_out{false};
    bool exited{false};
    int exit_code{-1};
    bool signaled{false};
    int term_signal{0};
    std::chrono::milliseconds elapsed{0};
    // Non-empty when the launcher itself failed (invalid config, fork/pipe/exec error).
    std::string error_message;

    [[nodiscard]] bool ok() const noexcept { return error_message.empty(); }
};

LaunchResult run_process(const LaunchConfig& config);

}  // namespace safebox
