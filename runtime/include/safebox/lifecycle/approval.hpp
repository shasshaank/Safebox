#pragma once

#include "safebox/lifecycle/state.hpp"

#include <cstddef>
#include <string>
#include <vector>

namespace safebox::lifecycle {

struct ReviewSummary {
    bool ok{false};
    std::string evidence_dir;
    std::string run_id;
    std::string run_status;
    std::string workflow_mode;
    std::string lifecycle_state;
    std::string failure_state;
    std::string baseline_oid;
    std::string candidate_id;
    std::string policy_id;
    std::string policy_sha256;
    std::string manifest_sha256;

    std::size_t changes_count{0};
    std::size_t direct_impact_count{0};
    std::size_t transitive_impact_count{0};
    bool analysis_complete{false};
    std::size_t uncertainty_warnings_count{0};

    std::size_t total_tests{0};
    std::size_t independent_baseline_passed{0};
    std::size_t candidate_authored_passed{0};
    std::size_t failed_tests{0};
    std::size_t skipped_tests{0};
    std::size_t timed_out_tests{0};
    std::size_t terminated_tests{0};
    std::size_t infrastructure_errors{0};

    bool security_enforcement_complete{false};
    std::size_t security_enforcement_failures{0};

    bool evidence_valid{false};
    std::string signature_status;
    bool approved{false};
    std::string approver;
    std::string approved_at;
    std::vector<std::string> warnings;
    std::vector<std::string> errors;
};

struct ApprovalRecord {
    std::string schema_version{"1.0"};
    std::string run_id;
    std::string baseline_oid;
    std::string candidate_id;
    std::string policy_id;
    std::string policy_sha256;
    std::string manifest_sha256;
    std::string approver;
    std::string approved_at;
    std::string note;
    bool signature_verified{false};
    std::string signature_status;
};

struct ApproveOptions {
    std::string evidence_dir;
    std::string public_key_path;
    bool require_signature{false};
    std::string approver;
    std::string approval_file;  // Empty => <evidence_dir>/approval.json
    std::string note;
};

struct ApproveResult {
    bool ok{false};
    std::string approval_path;
    ApprovalRecord record;
    std::string error_message;
};

bool review_evidence(const std::string& evidence_dir,
                     const std::string& public_key_path,
                     ReviewSummary& out,
                     std::string& error);

std::string format_review_text(const ReviewSummary& summary);

bool approve_evidence(const ApproveOptions& options, ApproveResult& out);

bool load_approval_record(const std::string& approval_path,
                          ApprovalRecord& out,
                          std::string& error);

}  // namespace safebox::lifecycle
