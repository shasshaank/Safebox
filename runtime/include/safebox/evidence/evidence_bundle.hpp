#pragma once

#include "safebox/analysis/impact_analyzer.hpp"
#include "safebox/execution/execution_result.hpp"
#include "safebox/git/change_set.hpp"
#include "safebox/provenance/test_provenance.hpp"
#include "safebox/provenance/verification_plan.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace safebox::evidence {

constexpr const char* kEvidenceSchemaVersion = "1.0";
constexpr const char* kSafeboxVersion = "0.1.0";

struct EvidenceBundle {
    std::string run_id;
    std::string safebox_version{kSafeboxVersion};
    std::string schema_version{kEvidenceSchemaVersion};
    std::string timestamp;
    std::string policy_id;
    std::string policy_schema_version;
    std::string policy_sha256;
    std::string workflow_mode;  // "" | "wrap" | "snapshot"
    std::string candidate_id;   // Deterministic SHA-256 candidate identity
    std::string run_status;  // verified | partially_verified | failed | incomplete_security | infrastructure_error
    bool bundle_complete{false};
    bool security_enforcement_complete{false};

    git::ChangeSet change_set;
    analysis::ImpactReport impact;
    provenance::ProvenanceReport provenance;
    provenance::VerificationPlan plan;
    std::vector<execution::TestExecutionResult> test_results;
    execution::ExecutionSummary summary;

    // Optional promotable candidate payload (hashed as candidate_changes.json).
    std::string candidate_changes_json;
    // Optional extra artifacts (e.g., logs/agent.stdout, logs/agent.stderr).
    std::map<std::string, std::string> extra_artifacts;

    std::vector<std::string> analysis_warnings;
};

struct EvidenceWriteResult {
    bool ok{false};
    bool complete{false};
    bool signed_ok{false};
    std::string manifest_path;
    std::string signature_path;
    std::string manifest_sha256;
    std::string public_key_sha256;
    std::map<std::string, std::string> artifact_hashes;
    std::string error_message;
};

struct EvidenceVerificationResult {
    bool ok{false};
    bool manifest_valid{false};
    bool schema_supported{false};
    bool bundle_complete{false};
    bool artifacts_valid{false};
    std::string signature_status;  // valid | invalid | missing | unsigned | present_unverified_no_key
    std::string run_id;
    std::string schema_version;
    std::string run_status;
    std::vector<std::string> errors;
    std::string trust_disclaimer{
        "A valid signature proves integrity and signing key authenticity, not test adequacy or code safety."
    };
};

}  // namespace safebox::evidence
