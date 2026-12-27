#include "safebox/analysis/impact_analyzer.hpp"

#include <algorithm>
#include <set>
#include <string>
#include <vector>

namespace safebox::analysis {

ImpactReport analyze_impact(const git::ChangeSet& change_set,
                            const DependencyGraph& graph) {
    ImpactReport report;

    std::set<std::string> changed_set;
    std::set<std::string> config_set;
    std::set<std::string> affected_tests_set;

    for (const auto& ch : change_set.changes) {
        changed_set.insert(ch.path);
        if (!ch.old_path.empty()) {
            // Include old_path when looking up reverse dependents of renamed files.
            changed_set.insert(ch.old_path);
        }
        if (is_config_file(ch.path)) {
            config_set.insert(ch.path);
            report.uncertainty_notes.push_back(
                "configuration/dependency file changed: " + ch.path +
                " (may have broad impact not captured by import edges)");
            report.analysis_complete = false;
        }
        if (ch.is_binary) {
            report.uncertainty_notes.push_back(
                "binary file changed: " + ch.path +
                " (static dependency analysis unavailable for binary content)");
            report.analysis_complete = false;
        }
        if (ch.is_symlink) {
            report.uncertainty_notes.push_back(
                "symlink changed: " + ch.path +
                " (target is not followed during static analysis)");
            report.analysis_complete = false;
        }
        const std::string lang = detect_language(ch.path);
        if (lang != "python" && lang != "javascript" && lang != "typescript" &&
            lang != "config" && lang != "docs" && !ch.is_binary) {
            report.analysis_complete = false;
            report.uncertainty_notes.push_back(
                "changed file has unsupported/unknown language (" + lang + "): " + ch.path);
        }
    }

    report.directly_changed.assign(changed_set.begin(), changed_set.end());
    report.config_changes.assign(config_set.begin(), config_set.end());

    // Direct dependents (excluding directly changed nodes).
    std::set<std::string> direct_set;
    for (const auto& id : report.directly_changed) {
        for (const auto& dep : graph.direct_dependents(id)) {
            if (changed_set.count(dep) == 0) {
                direct_set.insert(dep);
            }
        }
    }
    report.directly_affected.assign(direct_set.begin(), direct_set.end());

    // Transitive dependents beyond direct dependents.
    std::set<std::string> transitive_set;
    for (const auto& dep : graph.transitive_dependents(report.directly_changed)) {
        if (changed_set.count(dep) == 0 && direct_set.count(dep) == 0) {
            transitive_set.insert(dep);
        }
    }
    report.transitively_affected.assign(transitive_set.begin(), transitive_set.end());

    // Collect tests among directly changed, directly affected, and transitively affected.
    auto check_test = [&](const std::string& id) {
        if (const auto* node = graph.find_node(id); node != nullptr && node->kind == NodeKind::Test) {
            affected_tests_set.insert(id);
        }
    };
    for (const auto& id : report.directly_changed) check_test(id);
    for (const auto& id : report.directly_affected) check_test(id);
    for (const auto& id : report.transitively_affected) check_test(id);
    report.affected_tests.assign(affected_tests_set.begin(), affected_tests_set.end());

    // Collect unresolved edges touching changed/affected components.
    std::set<std::string> relevant_nodes = changed_set;
    relevant_nodes.insert(direct_set.begin(), direct_set.end());
    relevant_nodes.insert(transitive_set.begin(), transitive_set.end());

    for (const auto& e : graph.edges) {
        if ((e.confidence == DepConfidence::Unresolved || e.confidence == DepConfidence::Unsupported) &&
            relevant_nodes.count(e.source) > 0) {
            report.unresolved_dependencies.push_back(e);
        }
    }

    // Propagate incomplete items touching relevant nodes.
    for (const auto& item : graph.incomplete_items) {
        if (relevant_nodes.count(item.path) > 0) {
            report.incomplete_analysis.push_back(item);
            report.analysis_complete = false;
        }
    }

    if (!report.unresolved_dependencies.empty()) {
        report.uncertainty_notes.push_back(
            "unresolved imports present in changed/affected components; "
            "external or dynamic dependencies may introduce additional impact");
    }

    if (!change_set.changes.empty() && report.affected_tests.empty()) {
        report.uncertainty_notes.push_back(
            "no affected tests discovered by static analysis "
            "(absence of discovered edges does NOT prove components are unaffected)");
    }

    return report;
}

}  // namespace safebox::analysis
