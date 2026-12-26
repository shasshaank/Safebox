#pragma once

#include "safebox/landlock.hpp"
#include "safebox/resources.hpp"
#include "safebox/rootfs.hpp"
#include "safebox/seccomp.hpp"

#include <sys/types.h>

#include <chrono>
#include <cstddef>
#include <optional>
#include <string>
#include <vector>

namespace safebox {

struct IsolationStatus {
    bool user_ns{false};
    bool mount_ns{false};
    bool pid_ns{false};
    bool net_ns{false};
    bool rootfs{false};
    bool landlock{false};
    bool seccomp{false};
    bool cgroups{false};
    bool rlimits{false};
};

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
    // When true, spawn the child in a new rootless user namespace (CLONE_NEWUSER)
    // and fail closed if creation, UID/GID mapping, or child verification fails.
    bool enable_user_ns{false};
    // Optional inside-namespace UID/GID. Defaults to the invoking user's
    // geteuid()/getegid() so candidate code keeps a non-zero UID/GID.
    std::optional<uid_t> user_ns_uid;
    std::optional<gid_t> user_ns_gid;
    // Optional host-side UID/GID written into /proc/<pid>/{uid,gid}_map.
    // Defaults to geteuid()/getegid(). Non-matching values are rejected by the
    // kernel with EPERM for unprivileged callers.
    std::optional<uid_t> user_ns_host_uid;
    std::optional<gid_t> user_ns_host_gid;
    // When true, spawn the child in a new mount namespace (CLONE_NEWNS) inside
    // the user namespace and recursively mark mount propagation MS_PRIVATE.
    // Requires enable_user_ns=true for rootless execution.
    // Note: CLONE_NEWNS alone does NOT restrict access to host files.
    bool enable_mount_ns{false};
    // Optional absolute path to an existing directory on which to mount a
    // bounded temporary tmpfs (size=16m,mode=0700,MS_NOSUID|MS_NODEV) inside
    // the private mount namespace. Requires enable_mount_ns=true.
    std::string mount_tmpfs_target;
    // When true, spawn the child in a new PID namespace (CLONE_NEWPID) inside
    // the user namespace. The child runs directly as PID 1 inside the new
    // namespace so candidate sees PID 1, while the parent supervises it from
    // outside using its ancestor-namespace PID. Requires enable_user_ns=true.
    // Note: /proc is not remounted in this milestone.
    bool enable_pid_ns{false};
    // When true, spawn the child in a new isolated network namespace
    // (CLONE_NEWNET) inside the user namespace. No host interfaces, routes,
    // veth pairs, bridges, NAT, or DNS are configured, and loopback is left in
    // its kernel default state (DOWN). Requires enable_user_ns=true.
    bool enable_net_ns{false};
    // Optional Landlock filesystem policy applied in the child after namespace
    // setup, stdio redirection, and chdir(2), before seccomp and execve(2).
    // Fails closed if Landlock is unavailable or any rule fails.
    LandlockPolicy landlock;
    // Optional seccomp-BPF syscall filter applied immediately before final
    // setup confirmation and execve(2). Fails closed if installation fails.
    SeccompPolicy seccomp;
    // Optional resource enforcement policy (cgroups v2 aggregate limits and/or
    // per-process POSIX rlimits). Wall-clock timeout remains controlled by `timeout`.
    ResourcePolicy resources;
    // Optional controlled root filesystem constructed via pivot_root(2) inside
    // the private mount namespace (requires enable_user_ns and enable_mount_ns).
    RootfsPolicy rootfs;
};

struct LaunchResult {
    pid_t child_pid{-1};
    // Runtime-detected Landlock ABI version when Landlock was requested (0 otherwise).
    int landlock_abi{0};
    // Whether the temporary rootfs staging directory was cleanly removed (when rootfs enabled).
    bool rootfs_staging_cleaned_up{false};
    std::string rootfs_staging_dir;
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
    // Restrictions verified as established before candidate execve(2).
    IsolationStatus isolation;
    // Detailed resource-enforcement probe, per-limit status, and telemetry.
    ResourceEnforcementStatus resources;
    // Non-empty when the launcher itself failed (invalid config, fork/clone/pipe/mapping/exec error).
    std::string error_message;

    [[nodiscard]] bool ok() const noexcept { return error_message.empty(); }
};

LaunchResult run_process(const LaunchConfig& config);

}  // namespace safebox
