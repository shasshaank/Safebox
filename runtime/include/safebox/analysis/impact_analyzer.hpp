#pragma once

#include "safebox/analysis/dependency_graph.hpp"
#include "safebox/git/change_set.hpp"

#include <string>
#include <vector>

namespace safebox::analysis {

struct ImpactReport {
    std::vector<std::string> directly_changed;
    std::vector<std::string> directly_affected;
    std::vector<std::string> transitively_affected;
    std::vector<std::string> affected_tests;
    std::vector<std::string> config_changes;
    std::vector<DependencyEdge> unresolved_dependencies;
    std::vector<IncompleteAnalysisItem> incomplete_analysis;
    std::vector<std::string> uncertainty_notes;
    bool analysis_complete{true};
};

// Conservative impact analyzer. Never equates missing dependency edges with
// proof that a component is unaffected.
ImpactReport analyze_impact(const git::ChangeSet& change_set,
                            const DependencyGraph& graph);

}  // namespace safebox::analysis
