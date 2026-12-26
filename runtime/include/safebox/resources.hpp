#pragma once

#include <sys/types.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace safebox {

enum class LimitState {
    NotRequested,
    Applied,
    Unsupported,
    Unavailable,
    Failed,
};

[[nodiscard]] const char* limit_state_name(LimitState state) noexcept;

struct ResourcePolicy {
    bool enable_cgroups{false};
    // When true, fail closed if cgroups v2 delegation is unavailable or any
    // requested cgroup-backed limit cannot be enforced.
    bool require_cgroups{false};
    // Optional explicit delegated parent cgroup v2 directory.
    // When empty, auto-discovers from /proc/self/cgroup.
    std::string cgroup_parent;

    bool enable_rlimits{false};
    // When true, fail closed if any requested rlimit fails to apply.
    bool require_rlimits{false};

    // CPU time limit in seconds (RLIMIT_CPU; per-process, NOT wall-clock time).
    std::optional<std::uint64_t> cpu_seconds;
    // cgroup v2 CPU bandwidth quota (cpu.max: "<quota> <period>").
    std::optional<std::uint64_t> cpu_quota_us;
    std::uint64_t cpu_period_us{100000};
    // Aggregate memory limit in bytes (cgroup v2 memory.max).
    std::optional<std::uint64_t> memory_bytes;
    // Swap limit in bytes (cgroup v2 memory.swap.max). Defaults to 0 when
    // memory_bytes is configured so swap cannot bypass memory.max.
    std::optional<std::uint64_t> memory_swap_bytes;
    // Per-process virtual address space limit in bytes (RLIMIT_AS; NOT RSS).
    std::optional<std::uint64_t> address_space_bytes;
    // Aggregate process/thread limit for the workload (cgroup v2 pids.max).
    std::optional<std::uint64_t> max_pids;
    // Per-real-UID process/thread limit (RLIMIT_NPROC; affects all processes
    // owned by the same host UID — NOT equivalent to cgroup pids.max).
    std::optional<std::uint64_t> rlimit_nproc;
    // Per-process open file descriptor limit (RLIMIT_NOFILE).
    std::optional<std::uint64_t> max_open_files;
    // Per-process maximum file size in bytes (RLIMIT_FSIZE).
    std::optional<std::uint64_t> max_file_size_bytes;
    // Per-process maximum core dump size in bytes (RLIMIT_CORE; 0 disables dumps).
    std::optional<std::uint64_t> max_core_bytes;

    [[nodiscard]] bool has_any_cgroup_limit() const noexcept {
        return cpu_quota_us.has_value() || memory_bytes.has_value() ||
               memory_swap_bytes.has_value() || max_pids.has_value();
    }

    [[nodiscard]] bool has_any_rlimit() const noexcept {
        return cpu_seconds.has_value() || address_space_bytes.has_value() ||
               rlimit_nproc.has_value() || max_open_files.has_value() ||
               max_file_size_bytes.has_value() || max_core_bytes.has_value();
    }
};

struct ResourceEnforcementStatus {
    bool cgroup_v2_mounted{false};
    bool cgroup_delegated{false};
    std::string cgroup_parent;
    std::string cgroup_path;
    std::string cgroup_controllers;
    bool cgroup_kill_available{false};
    bool cgroup_kill_used{false};
    bool cgroup_cleaned_up{false};
    std::string cgroup_unavailable_reason;

    LimitState cgroup_cpu_max{LimitState::NotRequested};
    LimitState cgroup_memory_max{LimitState::NotRequested};
    LimitState cgroup_memory_swap_max{LimitState::NotRequested};
    LimitState cgroup_pids_max{LimitState::NotRequested};

    LimitState rlimit_cpu{LimitState::NotRequested};
    LimitState rlimit_as{LimitState::NotRequested};
    LimitState rlimit_nofile{LimitState::NotRequested};
    LimitState rlimit_fsize{LimitState::NotRequested};
    LimitState rlimit_core{LimitState::NotRequested};
    LimitState rlimit_nproc{LimitState::NotRequested};

    // Telemetry collected before cgroup removal.
    bool oom_killed{false};
    bool pids_max_hit{false};
    std::uint64_t memory_peak_bytes{0};
    std::uint64_t pids_peak{0};
    std::uint64_t cpu_usage_usec{0};
    std::vector<std::string> warnings;

    [[nodiscard]] bool any_cgroup_applied() const noexcept {
        return cgroup_cpu_max == LimitState::Applied ||
               cgroup_memory_max == LimitState::Applied ||
               cgroup_memory_swap_max == LimitState::Applied ||
               cgroup_pids_max == LimitState::Applied;
    }

    [[nodiscard]] bool any_rlimit_applied() const noexcept {
        return rlimit_cpu == LimitState::Applied ||
               rlimit_as == LimitState::Applied ||
               rlimit_nofile == LimitState::Applied ||
               rlimit_fsize == LimitState::Applied ||
               rlimit_core == LimitState::Applied ||
               rlimit_nproc == LimitState::Applied;
    }
};

// Plain-data rlimit payload passed across fork(2)/clone(2) for zero-allocation
// enforcement in child_entry().
struct RlimitSpecRaw {
    bool set_cpu{false};
    std::uint64_t cpu_seconds{0};
    bool set_as{false};
    std::uint64_t as_bytes{0};
    bool set_nofile{false};
    std::uint64_t nofile{0};
    bool set_fsize{false};
    std::uint64_t fsize_bytes{0};
    bool set_core{false};
    std::uint64_t core_bytes{0};
    bool set_nproc{false};
    std::uint64_t nproc{0};
    bool require_all{false};
};

// Bitmask reported by child_entry() after attempting setrlimit(2) calls.
constexpr std::uint8_t kRlimitBitCpu = 1U << 0;
constexpr std::uint8_t kRlimitBitAs = 1U << 1;
constexpr std::uint8_t kRlimitBitNofile = 1U << 2;
constexpr std::uint8_t kRlimitBitFsize = 1U << 3;
constexpr std::uint8_t kRlimitBitCore = 1U << 4;
constexpr std::uint8_t kRlimitBitNproc = 1U << 5;

// Validates policy values before spawning the child.
bool validate_resource_policy(const ResourcePolicy& policy, std::string& error);

// Applies configured rlimits (soft == hard so the candidate cannot raise them).
// Async-signal-safe: zero heap allocations.
// Returns true on success (or on partial success when !spec.require_all).
// Sets applied_mask to indicate which rlimits succeeded.
bool apply_rlimits(const RlimitSpecRaw& spec,
                   std::uint8_t& applied_mask,
                   int& errno_out) noexcept;

// RAII owner for a per-execution delegated cgroup v2 directory.
class CgroupScope {
public:
    CgroupScope() noexcept = default;
    ~CgroupScope() noexcept;

    CgroupScope(const CgroupScope&) = delete;
    CgroupScope& operator=(const CgroupScope&) = delete;

    // Attempts to detect cgroups v2 delegation, create a dedicated cgroup, and
    // configure requested limits. Populates status accurately.
    // Returns true if the cgroup is active and usable, false if unavailable/failed
    // (error is populated only on hard/required failure).
    bool setup(const ResourcePolicy& policy,
               ResourceEnforcementStatus& status,
               std::string& error);

    // Moves pid into this cgroup by writing to cgroup.procs.
    bool attach_pid(pid_t pid, std::string& error);

    // Terminates all processes in this cgroup (prefers cgroup.kill, falls back
    // to killing PIDs listed in cgroup.procs).
    bool kill_all(ResourceEnforcementStatus& status) noexcept;

    // Reads memory/pids/cpu telemetry and removes the cgroup directory.
    void collect_telemetry_and_cleanup(ResourceEnforcementStatus& status) noexcept;

    [[nodiscard]] bool active() const noexcept { return active_; }
    [[nodiscard]] const std::string& path() const noexcept { return path_; }
    [[nodiscard]] bool has_cgroup_kill() const noexcept { return has_kill_; }

private:
    bool active_{false};
    bool has_kill_{false};
    bool cleaned_up_{false};
    std::string path_;
};

// Probes cgroups v2 availability and delegated parent without creating a cgroup.
void probe_cgroup_v2(std::string_view explicit_parent, ResourceEnforcementStatus& status);

}  // namespace safebox
