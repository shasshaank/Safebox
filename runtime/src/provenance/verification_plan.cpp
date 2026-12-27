#include "safebox/provenance/verification_plan.hpp"

#include "safebox/analysis/dependency_graph.hpp"

#include <algorithm>
#include <set>
#include <string>

namespace safebox::provenance {

VerificationPlan build_verification_plan(const git::ChangeSet& change_set,
                                         const analysis::ImpactReport& impact,
                                         const ProvenanceReport& provenance) {
    VerificationPlan plan;
    plan.repo_root = change_set.repo_root;
    plan.baseline_ref = change_set.baseline_ref;
    plan.baseline_oid = change_set.baseline_oid;
    plan.head_oid = change_set.head_oid;
    plan.empty = change_set.changes.empty();
    plan.analysis_complete = impact.analysis_complete;

    if (plan.empty) {
        return plan;
    }

    plan.changed_components = impact.directly_changed;
    std::set<std::string> affected_set(impact.directly_affected.begin(),
                                       impact.directly_affected.end());
    affected_set.insert(impact.transitively_affected.begin(),
                        impact.transitively_affected.end());
    plan.affected_components.assign(affected_set.begin(), affected_set.end());

    std::set<std::string> affected_tests(impact.affected_tests.begin(),
                                         impact.affected_tests.end());
    std::set<std::string> changed_tests;
    for (const auto& entry : provenance.entries) {
        if (entry.status != TestProvenanceStatus::BaselineUnchanged) {
            changed_tests.insert(entry.path);
        }
    }

    bool has_affected_baseline_test = false;
    for (const auto& entry : provenance.entries) {
        PlannedTestItem item;
        item.path = entry.path;
        item.baseline_path = entry.baseline_path;
        item.provenance = entry.status;
        item.content_changed = entry.content_changed;
        item.independent = entry.independent;

        switch (entry.status) {
            case TestProvenanceStatus::BaselineUnchanged:
                if (affected_tests.count(entry.path) > 0) {
                    item.reason = "unchanged baseline test covering changed or affected component (priority)";
                    plan.recommended_baseline_tests.push_back(std::move(item));
                    has_affected_baseline_test = true;
                }
                break;
            case TestProvenanceStatus::CandidateAdded:
                item.reason = "added by candidate; useful supplementary signal, not independent verification";
                plan.candidate_added_tests.push_back(std::move(item));
                break;
            case TestProvenanceStatus::CandidateModified:
                item.reason = "modified by candidate; NOT independent baseline verification";
                plan.candidate_modified_tests.push_back(std::move(item));
                break;
            case TestProvenanceStatus::CandidateDeleted:
                item.reason = "deleted by candidate; inspect whether verification coverage was removed";
                plan.deleted_tests.push_back(std::move(item));
                plan.uncertainty_warnings.push_back(
                    "baseline test deleted by candidate: " + entry.path);
                break;
            case TestProvenanceStatus::Renamed:
                item.reason = entry.content_changed
                    ? "renamed from " + entry.baseline_path + " with modified content; review before trusting"
                    : "renamed from " + entry.baseline_path + " with unchanged blob OID";
                plan.renamed_tests.push_back(std::move(item));
                break;
            case TestProvenanceStatus::Unknown:
                item.reason = entry.trust_note;
                plan.unknown_provenance_tests.push_back(std::move(item));
                plan.uncertainty_warnings.push_back(
                    "test provenance unknown: " + entry.path);
                break;
        }
    }

    if (!plan.candidate_modified_tests.empty()) {
        plan.uncertainty_warnings.push_back(
            "candidate modified existing baseline tests; do not treat them as independent verification");
    }

    // Suggest additional review/tests for changed non-test source files without
    // any affected unchanged baseline test.
    for (const auto& ch : change_set.changes) {
        if (ch.type == git::ChangeType::Deleted) continue;
        if (changed_tests.count(ch.path) > 0) continue;
        const std::string lang = analysis::detect_language(ch.path);
        if ((lang == "python" || lang == "javascript" || lang == "typescript") &&
            !has_affected_baseline_test) {
            plan.suggested_additional_tests.push_back(
                "add or run independent tests covering " + ch.path +
                " (no unchanged baseline test linked by static imports)");
        }
    }

    plan.unresolved_dependencies = impact.unresolved_dependencies;
    plan.incomplete_analysis = impact.incomplete_analysis;
    for (const auto& note : impact.uncertainty_notes) {
        plan.uncertainty_warnings.push_back(note);
    }

    // Deduplicate warnings deterministically.
    std::sort(plan.uncertainty_warnings.begin(), plan.uncertainty_warnings.end());
    plan.uncertainty_warnings.erase(
        std::unique(plan.uncertainty_warnings.begin(), plan.uncertainty_warnings.end()),
        plan.uncertainty_warnings.end());

    return plan;
}

}  // namespace safebox::provenance
