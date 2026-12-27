#pragma once

#include "safebox/lifecycle/state.hpp"
#include "safebox/process_launcher.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace safebox::lifecycle {

struct WrapConfig {
    std::string repo_path;
    std::string base_ref{"HEAD"};
    std::string policy_path;
    std::string evidence_dir;
    std::string signing_key_path;
    std::vector<std::string> test_patterns;
    std::vector<std::string> agent_command;  // Explicit argv array (no shell).
    std::uint64_t agent_timeout_ms{0};       // 0 => use policy.timeout_ms.
};

struct AgentExecutionInfo {
    bool executed{false};
    bool exited{false};
    int exit_code{-1};
    bool signaled{false};
    int term_signal{0};
    bool timed_out{false};
    std::int64_t duration_ms{0};
    bool security_enforcement_ok{false};
    IsolationStatus isolation_requested;
    IsolationStatus isolation_enforced;
    std::string stdout_artifact;
    std::string stderr_artifact;
    std::string failure_reason;
};

struct WrapResult {
    bool ok{false};
    int recommended_exit_code{2};
    std::string run_id;
    std::string run_status;
    std::string baseline_oid;
    std::string candidate_id;
    std::string policy_id;
    std::string policy_schema_version;
    std::string policy_sha256;
    bool egress_enabled{false};
    std::size_t egress_allowed{0};
    std::size_t egress_denied{0};
    std::string egress_audit_artifact;
    LifecycleState lifecycle_state{LifecycleState::Created};
    FailureState failure_state{FailureState::None};
    bool bundle_complete{false};
    bool security_enforcement_complete{false};
    bool signed_ok{false};
    std::string manifest_path;
    std::string signature_path;
    std::string manifest_sha256;
    std::size_t changes_count{0};
    std::size_t total_tests{0};
    std::size_t passed_tests{0};
    std::size_t failed_tests{0};
    std::size_t timed_out_tests{0};
    std::size_t terminated_tests{0};
    std::size_t skipped_tests{0};
    std::size_t infrastructure_errors{0};
    std::size_t independent_baseline_passed{0};
    std::size_t candidate_authored_passed{0};
    std::size_t security_enforcement_failures{0};
    AgentExecutionInfo agent;
    std::string network_note{
        "Network namespace isolation is enabled by default; remote agent connectivity is disabled."
    };
    std::string error_message;
};

// Executes an arbitrary external agent inside the full SafeBox sandbox against
// an isolated candidate workspace (never the trusted original repo). After the
// agent exits, captures resulting candidate changes and runs the full analysis,
// provenance, verification-plan, isolated test execution, and evidence pipeline.
WrapResult run_wrapped_agent(const WrapConfig& config);

struct SnapshotVerifyConfig {
    std::string repo_path;
    std::string base_ref{"HEAD"};
    std::string policy_path;
    std::string evidence_dir;
    std::string signing_key_path;
    std::vector<std::string> test_patterns;
    std::uint64_t snapshot_delay_ms{0};  // Optional test hook for race detection.
};

// Snapshot-based verification: captures staged, unstaged, and untracked changes
// into an isolated workspace before running analysis and isolated tests.
// Never mounts or executes against the original working tree.
WrapResult run_snapshot_verification(const SnapshotVerifyConfig& config);

}  // namespace safebox::lifecycle
