#include "safebox/provenance/test_provenance.hpp"

#include "safebox/analysis/dependency_graph.hpp"

#include <algorithm>
#include <map>
#include <set>
#include <string>

namespace safebox::provenance {

const char* provenance_status_name(TestProvenanceStatus status) noexcept {
    switch (status) {
        case TestProvenanceStatus::BaselineUnchanged: return "baseline_unchanged";
        case TestProvenanceStatus::CandidateModified: return "candidate_modified";
        case TestProvenanceStatus::CandidateAdded:    return "candidate_added";
        case TestProvenanceStatus::CandidateDeleted:  return "candidate_deleted";
        case TestProvenanceStatus::Renamed:           return "renamed";
        case TestProvenanceStatus::Unknown:           return "unknown";
    }
    return "unknown";
}

ProvenanceReport classify_test_provenance(const git::ChangeSet& change_set,
                                          const ProvenanceConfig& config) {
    ProvenanceReport report;
    report.patterns_used = config.test_patterns.empty()
        ? analysis::default_test_patterns()
        : config.test_patterns;

    std::map<std::string, git::TreeEntry> baseline_map;
    for (const auto& entry : change_set.baseline_tree) {
        baseline_map[entry.path] = entry;
    }

    std::map<std::string, git::FileChange> change_by_path;
    std::set<std::string> rename_sources;
    for (const auto& ch : change_set.changes) {
        change_by_path[ch.path] = ch;
        if (ch.type == git::ChangeType::Renamed && !ch.old_path.empty()) {
            rename_sources.insert(ch.old_path);
        }
    }

    std::set<std::string> working_set(change_set.working_files.begin(),
                                      change_set.working_files.end());

    // Gather every candidate/baseline path matching configured test patterns.
    std::set<std::string> test_paths;
    for (const auto& [p, _] : baseline_map) {
        if (rename_sources.count(p) > 0) continue;  // tracked via rename target
        if (analysis::matches_test_pattern(p, report.patterns_used)) {
            test_paths.insert(p);
        }
    }
    for (const auto& p : working_set) {
        if (analysis::matches_test_pattern(p, report.patterns_used)) {
            test_paths.insert(p);
        }
    }
    for (const auto& ch : change_set.changes) {
        const bool new_matches = analysis::matches_test_pattern(ch.path, report.patterns_used);
        const bool old_matches = !ch.old_path.empty() &&
                                 analysis::matches_test_pattern(ch.old_path, report.patterns_used);
        if (new_matches || old_matches) {
            test_paths.insert(ch.path);
        }
    }

    for (const auto& path : test_paths) {
        TestProvenanceEntry entry;
        entry.path = path;

        const auto ch_it = change_by_path.find(path);
        const auto base_it = baseline_map.find(path);

        if (ch_it != change_by_path.end()) {
            const auto& ch = ch_it->second;
            entry.baseline_oid = ch.baseline_oid;
            entry.candidate_oid = ch.candidate_oid;
            entry.staged = ch.staged;
            entry.unstaged = ch.unstaged;
            entry.untracked = ch.untracked;

            switch (ch.type) {
                case git::ChangeType::Renamed:
                    entry.status = TestProvenanceStatus::Renamed;
                    entry.baseline_path = ch.old_path;
                    entry.content_changed =
                        ch.baseline_oid.empty() || ch.candidate_oid.empty() ||
                        ch.baseline_oid != ch.candidate_oid;
                    entry.independent = false;
                    entry.trust_note = entry.content_changed
                        ? "renamed AND content modified by candidate; not independent baseline verification"
                        : "renamed from baseline with identical blob OID; review rename before treating as independent";
                    break;
                case git::ChangeType::Added:
                case git::ChangeType::Copied:
                    if (ch.candidate_oid.empty() && !ch.is_symlink) {
                        entry.status = TestProvenanceStatus::Unknown;
                        entry.trust_note = "candidate content OID unavailable; provenance cannot be established";
                    } else {
                        entry.status = TestProvenanceStatus::CandidateAdded;
                        entry.content_changed = true;
                        entry.independent = false;
                        entry.trust_note =
                            "added by candidate (did not exist in baseline); useful signal but not independent verification";
                    }
                    break;
                case git::ChangeType::Deleted:
                    entry.status = TestProvenanceStatus::CandidateDeleted;
                    entry.baseline_path = path;
                    entry.content_changed = true;
                    entry.independent = false;
                    entry.trust_note =
                        "baseline test deleted by candidate; verify coverage was not weakened";
                    break;
                case git::ChangeType::Modified:
                case git::ChangeType::TypeChanged:
                    if (ch.baseline_oid.empty() || (ch.candidate_oid.empty() && !ch.is_symlink)) {
                        entry.status = TestProvenanceStatus::Unknown;
                        entry.trust_note = "missing baseline or candidate OID; provenance cannot be established";
                    } else {
                        entry.status = TestProvenanceStatus::CandidateModified;
                        entry.baseline_path = path;
                        entry.content_changed = (ch.baseline_oid != ch.candidate_oid);
                        entry.independent = false;
                        entry.trust_note = entry.content_changed
                            ? "modified by candidate; NOT independent baseline verification"
                            : "metadata/mode changed by candidate with identical blob OID; review change";
                    }
                    break;
            }
        } else if (base_it != baseline_map.end() && working_set.count(path) > 0) {
            entry.baseline_path = path;
            entry.baseline_oid = base_it->second.oid;
            entry.candidate_oid = base_it->second.oid;
            if (entry.baseline_oid.empty()) {
                entry.status = TestProvenanceStatus::Unknown;
                entry.independent = false;
                entry.trust_note = "baseline blob OID missing; provenance cannot be established";
            } else {
                entry.status = TestProvenanceStatus::BaselineUnchanged;
                entry.content_changed = false;
                entry.independent = true;
                entry.trust_note =
                    "existed in baseline with unchanged content; stronger evidence, though adequacy is not proven";
            }
        } else {
            entry.status = TestProvenanceStatus::Unknown;
            entry.independent = false;
            entry.trust_note = "file state inconsistent between baseline and working tree";
        }

        report.entries.push_back(std::move(entry));
    }

    std::sort(report.entries.begin(), report.entries.end(),
              [](const TestProvenanceEntry& a, const TestProvenanceEntry& b) {
                  return a.path < b.path;
              });
    return report;
}

}  // namespace safebox::provenance
