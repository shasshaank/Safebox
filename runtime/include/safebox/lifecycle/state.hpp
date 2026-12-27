#pragma once

#include "safebox/git/change_set.hpp"

#include <string>
#include <vector>

namespace safebox::lifecycle {

enum class WorkflowMode {
    Wrap,
    Snapshot,
};

enum class LifecycleState {
    Created,
    CandidateReady,
    AgentRunning,
    CandidateCaptured,
    Analyzed,
    VerificationRunning,
    EvidenceComplete,
    AwaitingApproval,
    Approved,
    Promoted,
};

enum class FailureState {
    None,
    AgentFailure,
    SnapshotFailure,
    AnalysisIncomplete,
    VerificationFailure,
    InfrastructureFailure,
    SecurityEnforcementFailure,
    EvidenceIntegrityFailure,
    ApprovalRejected,
    PromotionConflict,
    PromotionFailure,
};

[[nodiscard]] const char* workflow_mode_name(WorkflowMode mode) noexcept;
[[nodiscard]] const char* lifecycle_state_name(LifecycleState state) noexcept;
[[nodiscard]] const char* failure_state_name(FailureState failure) noexcept;

bool parse_workflow_mode(const std::string& s, WorkflowMode& out) noexcept;
bool parse_lifecycle_state(const std::string& s, LifecycleState& out) noexcept;
bool parse_failure_state(const std::string& s, FailureState& out) noexcept;

// Enforces deterministic, auditable lifecycle state transitions.
// Disallows agent_running in snapshot mode and prevents skipping approval.
[[nodiscard]] bool is_valid_transition(WorkflowMode mode,
                                       LifecycleState from,
                                       LifecycleState to) noexcept;

struct StateTransitionEvent {
    std::string from_state;
    std::string to_state;
    std::string timestamp;
    std::string note;
};

struct LifecycleRecord {
    std::string schema_version{"1.0"};
    WorkflowMode mode{WorkflowMode::Snapshot};
    LifecycleState current_state{LifecycleState::Created};
    FailureState failure_state{FailureState::None};
    std::string failure_reason;
    std::string run_id;
    std::string baseline_oid;
    std::string candidate_id;
    std::string policy_id;
    std::string manifest_sha256;
    std::string created_at;
    std::string updated_at;
    std::vector<StateTransitionEvent> history;

    bool transition(LifecycleState next, const std::string& note, std::string& error);
    void record_failure(FailureState failure, const std::string& reason);
};

// Computes a deterministic SHA-256 candidate identity over baseline_oid and
// normalized sorted ChangeSet entries.
bool compute_candidate_id(const std::string& baseline_oid,
                          const git::ChangeSet& cs,
                          std::string& candidate_id_out,
                          std::string& error);

// Persists lifecycle state atomically to `<evidence_dir>/lifecycle_state.json`.
bool save_lifecycle_record(const std::string& state_path,
                           const LifecycleRecord& record,
                           std::string& error);

// Loads lifecycle state from `<state_path>` safely (O_NOFOLLOW).
bool load_lifecycle_record(const std::string& state_path,
                           LifecycleRecord& out,
                           std::string& error);

}  // namespace safebox::lifecycle
