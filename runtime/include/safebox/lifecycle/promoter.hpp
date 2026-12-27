#pragma once

#include "safebox/lifecycle/state.hpp"

#include <cstddef>
#include <string>
#include <vector>

namespace safebox::lifecycle {

struct PromoteOptions {
    std::string evidence_dir;
    std::string repo_path;
    std::string public_key_path;
    bool require_signature{false};
    std::string approval_file;  // Empty => <evidence_dir>/approval.json
};

struct PromoteResult {
    bool ok{false};
    FailureState failure_state{FailureState::None};
    std::string run_id;
    std::string baseline_oid;
    std::string candidate_id;
    std::size_t applied_changes{0};
    std::vector<std::string> applied_paths;
    bool rolled_back{false};
    std::string error_message;
};

// Promotes an explicitly approved candidate into `repo_path`.
// Re-verifies evidence integrity, optional/required signature, exact approval
// bindings (run_id, baseline_oid, candidate_id, policy_id, manifest_sha256),
// target HEAD baseline, and conflict-free working-tree state for every affected
// path. Preserves unrelated user changes and rolls back atomically on error.
PromoteResult promote_candidate(const PromoteOptions& options);

}  // namespace safebox::lifecycle
