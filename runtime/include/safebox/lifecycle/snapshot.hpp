#pragma once

#include "safebox/git/change_set.hpp"
#include "safebox/git/repository.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace safebox::lifecycle {

// RAII temporary workspace directory created with mode 0700 under /tmp.
// Recursively cleaned up on destruction unless release() is called.
class TempWorkspace {
public:
    TempWorkspace() noexcept = default;
    ~TempWorkspace() noexcept { cleanup(); }

    TempWorkspace(const TempWorkspace&) = delete;
    TempWorkspace& operator=(const TempWorkspace&) = delete;
    TempWorkspace(TempWorkspace&& other) noexcept;
    TempWorkspace& operator=(TempWorkspace&& other) noexcept;

    bool create(const std::string& prefix, std::string& error);
    void cleanup() noexcept;

    [[nodiscard]] const std::string& root_dir() const noexcept { return root_dir_; }
    [[nodiscard]] const std::string& work_dir() const noexcept { return work_dir_; }
    [[nodiscard]] bool valid() const noexcept { return !root_dir_.empty(); }

private:
    std::string root_dir_;
    std::string work_dir_;
};

// Represents one captured file/symlink/deletion for promotable evidence storage.
struct CapturedChange {
    std::string path;
    std::string old_path;
    git::ChangeType type{git::ChangeType::Modified};
    std::string baseline_oid;
    std::string candidate_oid;
    std::string baseline_mode;
    std::string candidate_mode;
    bool mode_changed{false};
    bool is_symlink{false};
    bool is_binary{false};
    bool staged{false};
    bool unstaged{false};
    bool untracked{false};
    // Empty for deletions; SHA-256 of raw file bytes or symlink target string.
    std::string content_sha256;
    std::string symlink_target;
    // Raw bytes of regular file (populated only when within size limit).
    std::string raw_content;
    bool content_included{false};
};

struct CandidateSnapshot {
    TempWorkspace workspace;
    std::string source_repo_root;
    std::string head_oid;
    std::string baseline_ref;
    std::string baseline_oid;
    std::string candidate_id;
    git::ChangeSet change_set;
    std::vector<CapturedChange> captured_changes;
    bool promotable{true};
    std::string non_promotable_reason;
};

struct RepoFileFingerprint {
    bool exists{false};
    bool is_symlink{false};
    bool is_regular{false};
    std::uint64_t size_bytes{0};
    std::uint32_t mode{0};
    std::int64_t mtime_sec{0};
    std::int64_t mtime_nsec{0};
    std::string oid;
    std::string symlink_target;

    bool operator==(const RepoFileFingerprint& o) const noexcept = default;
};

struct RepoFingerprint {
    std::string head_oid;
    std::string baseline_oid;
    std::map<std::string, RepoFileFingerprint> files;

    bool operator==(const RepoFingerprint& o) const noexcept = default;
};

// Validates that a repository-relative path contains no traversal, absolute
// prefix, NUL byte, or .git directory access.
[[nodiscard]] bool is_safe_repo_rel_path(const std::string& rel) noexcept;

// Checks that a symlink target stays within the repository when resolved
// lexically relative to `rel_path`.
[[nodiscard]] bool is_safe_symlink_target(const std::string& rel_path,
                                          const std::string& target) noexcept;

// Computes a deterministic SHA-256-free Git blob object ID (SHA-1 or SHA-256
// depending on expected_hex_len: 40 -> SHA-1, 64 -> SHA-256).
bool compute_git_blob_oid(const std::string& content,
                          std::size_t expected_hex_len,
                          std::string& oid_out,
                          std::string& error);

// Reads baseline commit files (without .git/) into a clean isolated workspace.
bool create_baseline_workspace(const git::GitRepository& repo,
                               const std::string& baseline_ref,
                               TempWorkspace& ws_out,
                               std::string& baseline_oid_out,
                               std::string& head_oid_out,
                               std::string& error);

// Captures staged, unstaged, and untracked changes from `repo` into an isolated
// workspace built from `baseline_ref` + captured changes. Detects concurrent
// repository modifications and fails closed without modifying `repo`.
bool create_snapshot_workspace(const git::GitRepository& repo,
                               const std::string& baseline_ref,
                               CandidateSnapshot& out,
                               std::string& error,
                               std::uint64_t pre_finalize_delay_ms = 0);

// Compares an isolated candidate `work_dir` (e.g., after wrapped agent exited)
// against the trusted `repo`'s baseline commit tree, returning ChangeSet and
// CapturedChange entries without trusting any metadata inside `work_dir`.
bool capture_workspace_changes(const git::GitRepository& repo,
                               const std::string& baseline_ref,
                               const std::string& baseline_oid,
                               const std::string& head_oid,
                               const std::string& work_dir,
                               git::ChangeSet& cs_out,
                               std::vector<CapturedChange>& captured_out,
                               std::string& candidate_id_out,
                               bool& promotable_out,
                               std::string& non_promotable_reason_out,
                               std::string& error);

// Serializes CapturedChange entries into deterministic JSON for
// `candidate_changes.json` (stored inside the evidence bundle).
std::string serialize_candidate_changes_json(const std::string& baseline_oid,
                                             const std::string& candidate_id,
                                             bool promotable,
                                             const std::string& non_promotable_reason,
                                             const std::vector<CapturedChange>& changes);

// Computes a deterministic fingerprint of HEAD, baseline, tracked, and untracked
// files in `repo`.
bool compute_repo_fingerprint(const git::GitRepository& repo,
                              const std::string& baseline_ref,
                              RepoFingerprint& out,
                              std::string& error);

}  // namespace safebox::lifecycle
