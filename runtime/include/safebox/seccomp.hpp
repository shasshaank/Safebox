#pragma once

#include <string>

namespace safebox {

enum class SeccompProfile {
    Disabled,
    // Conservative default-deny x86_64 allowlist suitable for Python/pytest
    // candidate workloads while blocking namespaces, mounts, kernel modules,
    // ptrace, BPF, keyctl, io_uring, seccomp modification, and foreign ABIs.
    Default,
};

struct SeccompPolicy {
    SeccompProfile profile{SeccompProfile::Disabled};

    [[nodiscard]] bool enabled() const noexcept {
        return profile != SeccompProfile::Disabled;
    }
};

// Validates seccomp policy configuration before spawning the child.
bool validate_seccomp_policy(const SeccompPolicy& policy, std::string& error);

// Installs PR_SET_NO_NEW_PRIVS and the classic BPF seccomp filter on the
// calling thread. Must be called inside the child immediately before final
// confirmation and execve(2).
//
// Async-signal-safe: performs zero heap allocations.
// Returns true on success; on failure returns false with errno_out set.
bool apply_seccomp_policy(SeccompProfile profile, int& errno_out) noexcept;

}  // namespace safebox
