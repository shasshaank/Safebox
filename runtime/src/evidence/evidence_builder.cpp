#include "safebox/evidence/evidence_builder.hpp"

#include "safebox/execution/test_runner.hpp"

#include <openssl/rand.h>

#include <cstdio>
#include <string>

namespace safebox::evidence {

std::string generate_run_id() {
    unsigned char rnd[8]{};
    RAND_bytes(rnd, sizeof(rnd));
    char hex[17];
    for (int i = 0; i < 8; ++i) {
        std::snprintf(hex + i * 2, 3, "%02x", rnd[i]);
    }
    hex[16] = '\0';
    return std::string("run-") + execution::utc_timestamp_iso8601() + "-" + hex;
}

EvidenceBundle build_evidence_bundle(
    const std::string& run_id,
    const std::string& policy_id,
    const git::ChangeSet& change_set,
    const analysis::ImpactReport& impact,
    const provenance::ProvenanceReport& provenance,
    const provenance::VerificationPlan& plan,
    const std::vector<execution::TestExecutionResult>& test_results,
    const execution::ExecutionSummary& summary,
    bool complete) {
    EvidenceBundle bundle;
    bundle.run_id = run_id;
    bundle.timestamp = execution::utc_timestamp_iso8601();
    bundle.policy_id = policy_id;
    bundle.bundle_complete = complete;
    bundle.security_enforcement_complete = (summary.security_enforcement_failures == 0);

    bundle.change_set = change_set;
    bundle.impact = impact;
    bundle.provenance = provenance;
    bundle.plan = plan;
    bundle.test_results = test_results;
    bundle.summary = summary;
    bundle.analysis_warnings = plan.uncertainty_warnings;

    if (!complete) {
        bundle.run_status = "incomplete";
    } else if (summary.security_enforcement_failures > 0) {
        bundle.run_status = "incomplete_security";
    } else if (summary.infrastructure_errors > 0) {
        bundle.run_status = "infrastructure_error";
    } else if (summary.failed > 0 || summary.timed_out > 0 || summary.terminated > 0) {
        bundle.run_status = "failed";
    } else if (summary.independent_baseline_passed > 0 && plan.analysis_complete) {
        bundle.run_status = "verified";
    } else {
        bundle.run_status = "partially_verified";
    }
    return bundle;
}

}  // namespace safebox::evidence
