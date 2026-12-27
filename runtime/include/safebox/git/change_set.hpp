#pragma once

#include "safebox/git/repository.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace safebox::git {

enum class ChangeType {
    Added,
    Modified,
    Deleted,
    Renamed,
    Copied,
    TypeChanged,
};

[[nodiscard]] const char* change_type_name(ChangeType type) noexcept;

struct FileChange {
    // Candidate path (for renames/copies, the destination path).
    std::string path;
    // Original baseline path (populated for Renamed/Copied).
    std::string old_path;
    ChangeType type{ChangeType::Modified};

    std::string baseline_oid;
    std::string candidate_oid;
    std::string baseline_mode;
    std::string candidate_mode;

    bool mode_changed{false};
    bool staged{false};
    bool unstaged{false};
    bool untracked{false};
    bool is_binary{false};
    bool is_symlink{false};
    std::uint64_t candidate_size_bytes{0};
    // -1 when unavailable (e.g. binary file or untracked file).
    std::int64_t additions{-1};
    std::int64_t deletions{-1};
    // Similarity percentage (0..100) for renames/copies.
    int rename_score{0};
};

struct ChangeSet {
    std::string repo_root;
    std::string head_oid;
    std::string baseline_ref;
    std::string baseline_oid;
    std::vector<FileChange> changes;
    // Full baseline tree snapshot for provenance classification.
    std::vector<TreeEntry> baseline_tree;
    // All candidate working-tree paths (tracked + untracked, excluding deleted).
    std::vector<std::string> working_files;
};

// Detects staged, unstaged, untracked, deleted, renamed, binary, and metadata
// changes between baseline_ref and the current working tree (strictly read-only).
bool detect_change_set(const GitRepository& repo,
                       const std::string& baseline_ref,
                       ChangeSet& out,
                       std::string& error);

}  // namespace safebox::git
