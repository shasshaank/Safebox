#pragma once

#include "safebox/analysis/impact_analyzer.hpp"
#include "safebox/git/change_set.hpp"
#include "safebox/provenance/test_provenance.hpp"

#include <string>
#include <vector>

namespace safebox::provenance {

struct PlannedTestItem {
    std::string path;
    std::string baseline_path;
    TestProvenanceStatus provenance{TestProvenanceStatus::Unknown};
    bool content_changed{false};
    bool independent{false};
    std::string reason;
};

struct VerificationPlan {
    std::string repo_root;
    std::string baseline_ref;
    std::string baseline_oid;
    std::string head_oid;

    std::vector<std::string> changed_components;
    std::vector<std::string> affected_components;
    std::vector<PlannedTestItem> recommended_baseline_tests;
    std::vector<PlannedTestItem> candidate_added_tests;
    std::vector<PlannedTestItem> candidate_modified_tests;
    std::vector<PlannedTestItem> deleted_tests;
    std::vector<PlannedTestItem> renamed_tests;
    std::vector<PlannedTestItem> unknown_provenance_tests;
    std::vector<std::string> suggested_additional_tests;
    std::vector<analysis::DependencyEdge> unresolved_dependencies;
    std::vector<analysis::IncompleteAnalysisItem> incomplete_analysis;
    std::vector<std::string> uncertainty_warnings;
    bool analysis_complete{true};
    bool empty{true};
};

// Combines ChangeSet, ImpactReport, and ProvenanceReport into a deterministic
// recommendation plan. Does NOT execute tests or approve changes.
VerificationPlan build_verification_plan(const git::ChangeSet& change_set,
                                         const analysis::ImpactReport& impact,
                                         const ProvenanceReport& provenance);

}  // namespace safebox::provenance
