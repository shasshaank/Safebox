#pragma once

#include "safebox/git/change_set.hpp"

#include <string>
#include <vector>

namespace safebox::provenance {

enum class TestProvenanceStatus {
    BaselineUnchanged,
    CandidateModified,
    CandidateAdded,
    CandidateDeleted,
    Renamed,
    Unknown,
};

[[nodiscard]] const char* provenance_status_name(TestProvenanceStatus status) noexcept;

struct TestProvenanceEntry {
    std::string path;
    std::string baseline_path;  // Populated for Renamed (and existing baseline tests).
    TestProvenanceStatus status{TestProvenanceStatus::Unknown};
    std::string baseline_oid;
    std::string candidate_oid;
    bool content_changed{false};
    bool staged{false};
    bool unstaged{false};
    bool untracked{false};
    // True ONLY for BaselineUnchanged (still does not guarantee adequacy).
    bool independent{false};
    std::string trust_note;
};

struct ProvenanceConfig {
    // Configurable test-file patterns (globs matched against basename/path).
    // Empty uses default_test_patterns().
    std::vector<std::string> test_patterns;
};

struct ProvenanceReport {
    std::vector<std::string> patterns_used;
    std::vector<TestProvenanceEntry> entries;
};

// Classifies test provenance using baseline tree OIDs, ChangeSet metadata, and
// candidate content OIDs. Does not treat candidate-modified or candidate-added
// tests as independent baseline verification.
ProvenanceReport classify_test_provenance(const git::ChangeSet& change_set,
                                          const ProvenanceConfig& config = {});

}  // namespace safebox::provenance
