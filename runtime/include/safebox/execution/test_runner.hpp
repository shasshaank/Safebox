#pragma once

#include "safebox/execution/execution_result.hpp"
#include "safebox/git/repository.hpp"
#include "safebox/provenance/verification_plan.hpp"

#include <string>
#include <vector>

namespace safebox::execution {

// Loads and validates a trusted JSON ExecutionPolicy file from outside the
// candidate repository. Never accepts shell strings or missing executables.
bool load_execution_policy(const std::string& path,
                           ExecutionPolicy& out,
                           std::string& error);

// Executes planned and policy-approved tests inside the full isolated SafeBox
// runtime. For baseline_unchanged tests, reads the immutable Git blob via
// `git show <baseline_oid>:<path>` and bind-mounts it read-only over
// `/workspace/<path>` so candidate code cannot modify the baseline test copy.
std::vector<TestExecutionResult> execute_verification_plan(
    const git::GitRepository& repo,
    const provenance::VerificationPlan& plan,
    const ExecutionPolicy& policy,
    ExecutionSummary& summary_out,
    std::string& error);

// Returns UTC ISO-8601 timestamp string (e.g. "2026-12-27T12:00:00Z").
std::string utc_timestamp_iso8601();

}  // namespace safebox::execution
