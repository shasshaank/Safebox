#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace safebox::git {

struct TreeEntry {
    std::string mode;
    std::string type;
    std::string oid;
    std::string path;
};

struct GitCommandResult {
    bool ok{false};
    int exit_code{-1};
    std::string stdout_data;
    std::string stderr_data;
    std::string error_message;
};

struct WorkingFileInfo {
    bool exists{false};
    bool is_symlink{false};
    bool is_regular{false};
    bool is_binary{false};
    std::uint64_t size_bytes{0};
    std::string mode;
    std::string oid;
};

// Read-only, hardened wrapper around /usr/bin/git.
//
// Security guarantees:
// - Executes git via execve(2) argument arrays (never via a shell).
// - Sanitizes environment (no HOME, no global/system gitconfig, no prompts,
//   GIT_OPTIONAL_LOCKS=0 so .git/index is not refreshed).
// - Disables hooks, fsmonitor, pager, attributesFile, external diff, textconv,
//   and file protocol on every invocation.
class GitRepository {
public:
    GitRepository() = default;
    static bool open(const std::string& path, GitRepository& out, std::string& error);

    [[nodiscard]] const std::string& root() const noexcept { return root_; }

    // Runs git with hardened flags and argument array inside this repository.
    GitCommandResult run_git(const std::vector<std::string>& args,
                             std::size_t max_output_bytes = 16 * 1024 * 1024) const;

    // Resolves a commit-ish reference to a full commit object ID (read-only).
    // Rejects option-like refs starting with '-'.
    bool resolve_commit(const std::string& ref, std::string& oid_out, std::string& error) const;

    // Returns current HEAD commit OID, or empty string if unborn.
    bool get_head_commit(std::string& oid_out, std::string& error) const;

    // Lists all entries in the given commit tree (git ls-tree -r -z).
    bool list_tree(const std::string& commit_oid,
                   std::vector<TreeEntry>& out,
                   std::string& error) const;

    // Lists all tracked paths in the index (git ls-files -z).
    bool list_tracked_files(std::vector<std::string>& out, std::string& error) const;

    // Lists all untracked, non-ignored files (git ls-files --others --exclude-standard -z).
    bool list_untracked_files(std::vector<std::string>& out, std::string& error) const;

    // Inspects a working-tree file safely using lstat(2), binary NUL scan, and
    // git hash-object --no-filters (never executes clean/smudge filters and
    // never follows symlinks outside the repository).
    bool inspect_working_file(const std::string& rel_path,
                              WorkingFileInfo& info,
                              std::string& error) const;

private:
    explicit GitRepository(std::string root,
                           std::string empty_tree_oid = {},
                           std::vector<std::string> disabled_keys = {})
        : root_(std::move(root)),
          empty_tree_oid_(std::move(empty_tree_oid)),
          disabled_config_keys_(std::move(disabled_keys)) {}
    std::string root_;
    std::string empty_tree_oid_;
    std::vector<std::string> disabled_config_keys_;
};

}  // namespace safebox::git
