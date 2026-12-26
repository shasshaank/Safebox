#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace safebox {

struct LandlockRule {
    // Absolute path to an existing file or directory.
    std::string path;
    bool read{false};
    bool write{false};
    bool exec{false};
};

struct LandlockPolicy {
    bool enabled{false};
    // Minimum required kernel Landlock ABI version (default 1).
    // If the runtime-detected ABI is lower, enforcement fails closed.
    int min_abi_version{1};
    // Explicit allowlist of filesystem paths and permissions.
    // Nothing is granted implicitly (not "/", not $HOME, not the controller dir).
    std::vector<LandlockRule> rules;
};

// Plain-data rule entry passed across fork(2)/clone(2) so child_entry()
// performs zero heap allocations.
struct LandlockRuleRaw {
    const char* path{nullptr};
    bool read{false};
    bool write{false};
    bool exec{false};
};

// Probes the highest Landlock ABI version supported by the running kernel.
// Returns > 0 on success, or -1 with errno_out set if unsupported/unavailable.
int probe_landlock_abi(int& errno_out) noexcept;

// Validates policy structure and (unless check_host_exists is false, e.g. when
// paths live inside a pivot_root'd rootfs) checks that every rule path exists
// before spawning the child.
bool validate_landlock_policy(const LandlockPolicy& policy,
                              std::string& error,
                              bool check_host_exists = true);

// Applies Landlock restrictions to the calling thread. Must be called inside
// the child process before execve(2). Sets prctl(PR_SET_NO_NEW_PRIVS, 1) before
// landlock_restrict_self(2).
//
// Returns true on success (after landlock_restrict_self(2) succeeds).
// On failure, returns false and sets errno_out to the relevant errno value.
bool apply_landlock_policy(const LandlockRuleRaw* rules,
                           std::size_t rule_count,
                           int min_abi_version,
                           int& abi_out,
                           int& errno_out) noexcept;

}  // namespace safebox
