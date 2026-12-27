#pragma once

#include "safebox/evidence/evidence_bundle.hpp"

#include <string>
#include <vector>

namespace safebox::evidence {

// Generates a unique run identifier (timestamp + random hex bytes).
std::string generate_run_id();

// Assembles a complete in-memory EvidenceBundle from completed analysis and
// execution outputs. Does not invent missing telemetry or hide failures.
EvidenceBundle build_evidence_bundle(
    const std::string& run_id,
    const std::string& policy_id,
    const git::ChangeSet& change_set,
    const analysis::ImpactReport& impact,
    const provenance::ProvenanceReport& provenance,
    const provenance::VerificationPlan& plan,
    const std::vector<execution::TestExecutionResult>& test_results,
    const execution::ExecutionSummary& summary,
    bool complete = true);

}  // namespace safebox::evidence
