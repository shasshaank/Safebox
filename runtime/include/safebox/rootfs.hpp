#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace safebox {

struct RootfsBindMount {
    // Absolute source path on the host (validated to exist before spawn).
    std::string source;
    // Absolute destination path inside the constructed root (e.g. "/workspace").
    std::string destination;
    bool writable{false};
    bool allow_exec{false};
    // Default false: do not recursively bind arbitrary nested host mounts.
    bool recursive{false};
};

struct RootfsSymlink {
    // Absolute symlink path inside the constructed root (e.g. "/bin").
    std::string link_path;
    // Link target string (e.g. "usr/bin").
    std::string target;
};

struct RootfsPolicy {
    bool enabled{false};
    // Host directory under which the unique per-execution staging dir is created.
    std::string staging_parent{"/tmp"};
    // Bounded tmpfs sizes (MiB).
    std::size_t root_size_mb{16};
    std::size_t tmp_size_mb{64};
    // Mount isolated /tmp tmpfs (1777, MS_NOSUID|MS_NODEV).
    bool mount_tmp{true};
    // Mount fresh procfs for the candidate PID namespace (requires enable_pid_ns=true).
    bool mount_proc{true};
    // Construct minimal /dev tmpfs with null, zero, random, urandom only.
    bool mount_dev{true};
    // Optional minimal /run tmpfs (0755, MS_NOSUID|MS_NODEV|MS_NOEXEC).
    bool mount_run{false};
    // Explicit bind mounts (workspace + runtime dependencies). Nothing is
    // mounted implicitly.
    std::vector<RootfsBindMount> mounts;
    // Explicit symlinks inside the new root (e.g., /bin -> usr/bin).
    std::vector<RootfsSymlink> symlinks;
};

// Plain-data representations passed across clone(2) so child_entry() performs
// zero heap allocations.
struct RootfsBindMountRaw {
    const char* source{nullptr};
    const char* destination{nullptr};
    bool writable{false};
    bool allow_exec{false};
    bool recursive{false};
};

struct RootfsSymlinkRaw {
    const char* link_path{nullptr};
    const char* target{nullptr};
};

struct RootfsSpecRaw {
    const char* staging_dir{nullptr};
    std::size_t root_size_mb{16};
    std::size_t tmp_size_mb{64};
    bool mount_tmp{true};
    bool mount_proc{true};
    bool mount_dev{true};
    bool mount_run{false};
    const RootfsBindMountRaw* mounts{nullptr};
    std::size_t mount_count{0};
    const RootfsSymlinkRaw* symlinks{nullptr};
    std::size_t symlink_count{0};
};

// Validates rootfs policy configuration and dependency existence before spawn.
bool validate_rootfs_policy(const RootfsPolicy& policy,
                            bool enable_user_ns,
                            bool enable_mount_ns,
                            bool enable_pid_ns,
                            std::string& error);

// RAII owner for the per-execution host staging directory.
// Inside the child's private mount namespace, the tmpfs mounted over this
// directory vanishes automatically when the child exits; the destructor then
// removes the empty staging directory on the host.
class RootfsStagingDir {
public:
    RootfsStagingDir() noexcept = default;
    ~RootfsStagingDir() noexcept;

    RootfsStagingDir(const RootfsStagingDir&) = delete;
    RootfsStagingDir& operator=(const RootfsStagingDir&) = delete;

    bool create(const std::string& parent_dir, std::string& error);
    bool cleanup() noexcept;

    [[nodiscard]] const std::string& path() const noexcept { return path_; }
    [[nodiscard]] bool created() const noexcept { return created_; }

private:
    std::string path_;
    bool created_{false};
    bool cleaned_up_{false};
};

// Constructs the controlled rootfs inside the child's private mount namespace,
// mounts fresh /proc (when enabled) before pivot_root(2), switches root via
// pivot_root(2), detaches and removes /.old_root, and verifies detachment.
//
// Async-signal-safe: performs zero heap allocations.
// Returns true only after pivot_root(2) and old-root detachment both succeed.
bool apply_rootfs(const RootfsSpecRaw& spec, int& errno_out) noexcept;

}  // namespace safebox
