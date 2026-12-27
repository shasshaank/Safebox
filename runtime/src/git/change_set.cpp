#include "safebox/git/change_set.hpp"

#include <algorithm>
#include <cstdlib>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace safebox::git {
namespace {

constexpr const char* kZeroOid = "0000000000000000000000000000000000000000";

bool is_zero_oid(const std::string& oid) noexcept {
    return oid.empty() || oid == kZeroOid ||
           oid.find_first_not_of('0') == std::string::npos;
}

std::vector<std::string> split_nul(const std::string& data) {
    std::vector<std::string> out;
    std::size_t start = 0;
    while (start < data.size()) {
        const std::size_t nul = data.find('\0', start);
        if (nul == std::string::npos) {
            out.emplace_back(data.substr(start));
            break;
        }
        out.emplace_back(data.substr(start, nul - start));
        start = nul + 1;
    }
    return out;
}

ChangeType parse_status_code(const std::string& code, int& score_out) noexcept {
    score_out = 0;
    if (code.empty()) return ChangeType::Modified;
    const char c = code[0];
    if ((c == 'R' || c == 'C') && code.size() > 1) {
        score_out = std::atoi(code.c_str() + 1);
    }
    switch (c) {
        case 'A': return ChangeType::Added;
        case 'D': return ChangeType::Deleted;
        case 'R': return ChangeType::Renamed;
        case 'C': return ChangeType::Copied;
        case 'T': return ChangeType::TypeChanged;
        default:  return ChangeType::Modified;
    }
}

struct RawDiffEntry {
    std::string old_mode;
    std::string new_mode;
    std::string old_oid;
    std::string new_oid;
    std::string status;
    std::string path;
    std::string old_path;
};

std::vector<RawDiffEntry> parse_raw_diff_z(const std::string& stdout_data) {
    std::vector<RawDiffEntry> out;
    const auto tokens = split_nul(stdout_data);
    std::size_t i = 0;
    while (i < tokens.size()) {
        const std::string& header = tokens[i];
        if (header.empty() || header.front() != ':') {
            ++i;
            continue;
        }
        // :<old_mode> <new_mode> <old_oid> <new_oid> <status>
        RawDiffEntry e;
        std::size_t pos = 1;
        auto next_field = [&]() -> std::string {
            const std::size_t sp = header.find(' ', pos);
            if (sp == std::string::npos) {
                std::string s = header.substr(pos);
                pos = header.size();
                return s;
            }
            std::string s = header.substr(pos, sp - pos);
            pos = sp + 1;
            return s;
        };
        e.old_mode = next_field();
        e.new_mode = next_field();
        e.old_oid = next_field();
        e.new_oid = next_field();
        e.status = next_field();
        ++i;

        if (!e.status.empty() && (e.status[0] == 'R' || e.status[0] == 'C')) {
            if (i + 1 < tokens.size()) {
                e.old_path = tokens[i];
                e.path = tokens[i + 1];
                i += 2;
                out.push_back(std::move(e));
            }
        } else if (i < tokens.size()) {
            e.path = tokens[i];
            ++i;
            out.push_back(std::move(e));
        }
    }
    return out;
}

struct NumstatEntry {
    std::string path;
    bool is_binary{false};
    std::int64_t additions{-1};
    std::int64_t deletions{-1};
};

std::map<std::string, NumstatEntry> parse_numstat_z(const std::string& stdout_data) {
    std::map<std::string, NumstatEntry> out;
    const auto tokens = split_nul(stdout_data);
    std::size_t i = 0;
    while (i < tokens.size()) {
        const std::string& tok = tokens[i++];
        if (tok.empty()) continue;
        const std::size_t t1 = tok.find('\t');
        const std::size_t t2 = (t1 == std::string::npos) ? std::string::npos : tok.find('\t', t1 + 1);
        if (t1 == std::string::npos || t2 == std::string::npos) continue;

        const std::string add_s = tok.substr(0, t1);
        const std::string del_s = tok.substr(t1 + 1, t2 - t1 - 1);
        std::string path = tok.substr(t2 + 1);
        if (path.empty()) {
            // Rename/copy format in numstat -z: "<add>\t<del>\t\0<old>\0<new>\0"
            if (i + 1 < tokens.size()) {
                ++i;  // skip old_path
                path = tokens[i++];
            } else {
                continue;
            }
        }

        NumstatEntry ns;
        ns.path = path;
        if (add_s == "-" || del_s == "-") {
            ns.is_binary = true;
            ns.additions = -1;
            ns.deletions = -1;
        } else {
            ns.additions = std::strtoll(add_s.c_str(), nullptr, 10);
            ns.deletions = std::strtoll(del_s.c_str(), nullptr, 10);
        }
        out[path] = std::move(ns);
    }
    return out;
}

}  // namespace

const char* change_type_name(ChangeType type) noexcept {
    switch (type) {
        case ChangeType::Added:       return "added";
        case ChangeType::Modified:    return "modified";
        case ChangeType::Deleted:     return "deleted";
        case ChangeType::Renamed:     return "renamed";
        case ChangeType::Copied:      return "copied";
        case ChangeType::TypeChanged: return "type_changed";
    }
    return "unknown";
}

bool detect_change_set(const GitRepository& repo,
                       const std::string& baseline_ref,
                       ChangeSet& out,
                       std::string& error) {
    out = ChangeSet{};
    out.repo_root = repo.root();
    out.baseline_ref = baseline_ref;

    if (!repo.get_head_commit(out.head_oid, error)) {
        return false;
    }
    if (!repo.resolve_commit(baseline_ref, out.baseline_oid, error)) {
        return false;
    }
    if (!repo.list_tree(out.baseline_oid, out.baseline_tree, error)) {
        return false;
    }

    std::vector<std::string> tracked;
    std::vector<std::string> untracked;
    if (!repo.list_tracked_files(tracked, error) ||
        !repo.list_untracked_files(untracked, error)) {
        return false;
    }

    // 1. Net diff from baseline commit -> working tree (captures staged, unstaged, combined).
    GitCommandResult net_res = repo.run_git({
        "diff", "--raw", "-z", "--no-abbrev", "--full-index", "--no-ext-diff", "--no-textconv", "-M", out.baseline_oid,
    });
    if (!net_res.ok) {
        error = "git diff (baseline..worktree) failed: " + net_res.error_message;
        return false;
    }

    // 2. Staged diff from baseline commit -> index.
    GitCommandResult staged_res = repo.run_git({
        "diff", "--cached", "--raw", "-z", "--no-abbrev", "--full-index", "--no-ext-diff", "--no-textconv", "-M", out.baseline_oid,
    });
    if (!staged_res.ok) {
        error = "git diff --cached failed: " + staged_res.error_message;
        return false;
    }

    // 3. Unstaged diff from index -> working tree.
    GitCommandResult unstaged_res = repo.run_git({
        "diff", "--raw", "-z", "--no-abbrev", "--full-index", "--no-ext-diff", "--no-textconv", "-M",
    });
    if (!unstaged_res.ok) {
        error = "git diff (index..worktree) failed: " + unstaged_res.error_message;
        return false;
    }

    // 4. Numstat for binary detection and line counts.
    GitCommandResult numstat_res = repo.run_git({
        "diff", "--numstat", "-z", "--no-ext-diff", "--no-textconv", "-M", out.baseline_oid,
    });
    if (!numstat_res.ok) {
        error = "git diff --numstat failed: " + numstat_res.error_message;
        return false;
    }
    const auto numstats = parse_numstat_z(numstat_res.stdout_data);

    std::set<std::string> staged_paths;
    std::map<std::string, RawDiffEntry> staged_entries;
    for (auto& e : parse_raw_diff_z(staged_res.stdout_data)) {
        staged_paths.insert(e.path);
        if (!e.old_path.empty()) staged_paths.insert(e.old_path);
        staged_entries[e.path] = e;
    }

    std::set<std::string> unstaged_paths;
    for (const auto& e : parse_raw_diff_z(unstaged_res.stdout_data)) {
        unstaged_paths.insert(e.path);
        if (!e.old_path.empty()) unstaged_paths.insert(e.old_path);
    }

    std::map<std::string, FileChange> change_map;
    std::set<std::string> deleted_paths;

    for (const auto& raw : parse_raw_diff_z(net_res.stdout_data)) {
        FileChange fc;
        fc.path = raw.path;
        fc.old_path = raw.old_path;
        fc.type = parse_status_code(raw.status, fc.rename_score);
        fc.baseline_oid = is_zero_oid(raw.old_oid) ? "" : raw.old_oid;
        fc.candidate_oid = is_zero_oid(raw.new_oid) ? "" : raw.new_oid;
        fc.baseline_mode = (raw.old_mode == "000000") ? "" : raw.old_mode;
        fc.candidate_mode = (raw.new_mode == "000000") ? "" : raw.new_mode;
        fc.mode_changed = !fc.baseline_mode.empty() && !fc.candidate_mode.empty() &&
                          fc.baseline_mode != fc.candidate_mode;
        fc.staged = staged_paths.count(fc.path) > 0 ||
                    (!fc.old_path.empty() && staged_paths.count(fc.old_path) > 0);
        fc.unstaged = unstaged_paths.count(fc.path) > 0 ||
                      (!fc.old_path.empty() && unstaged_paths.count(fc.old_path) > 0);
        fc.is_symlink = (fc.candidate_mode == "120000" || fc.baseline_mode == "120000");

        if (auto it = numstats.find(fc.path); it != numstats.end()) {
            fc.is_binary = it->second.is_binary;
            fc.additions = it->second.additions;
            fc.deletions = it->second.deletions;
        }

        if (fc.type == ChangeType::Deleted) {
            deleted_paths.insert(fc.path);
        } else {
            WorkingFileInfo info;
            std::string inspect_err;
            if (repo.inspect_working_file(fc.path, info, inspect_err) && info.exists) {
                fc.candidate_size_bytes = info.size_bytes;
                fc.is_symlink = fc.is_symlink || info.is_symlink;
                if (info.is_binary) fc.is_binary = true;
                if (fc.candidate_oid.empty() && !info.oid.empty()) {
                    fc.candidate_oid = info.oid;
                }
                if (fc.candidate_mode.empty() && !info.mode.empty()) {
                    fc.candidate_mode = info.mode;
                }
            }
        }
        change_map[fc.path] = std::move(fc);
    }

    // Handle edge case: file staged vs baseline, then reverted in working tree.
    for (const auto& [path, raw] : staged_entries) {
        if (change_map.count(path) > 0) continue;
        FileChange fc;
        fc.path = raw.path;
        fc.old_path = raw.old_path;
        fc.type = parse_status_code(raw.status, fc.rename_score);
        fc.baseline_oid = is_zero_oid(raw.old_oid) ? "" : raw.old_oid;
        fc.candidate_oid = is_zero_oid(raw.new_oid) ? "" : raw.new_oid;
        fc.baseline_mode = (raw.old_mode == "000000") ? "" : raw.old_mode;
        fc.candidate_mode = (raw.new_mode == "000000") ? "" : raw.new_mode;
        fc.staged = true;
        fc.unstaged = unstaged_paths.count(path) > 0;
        change_map[path] = std::move(fc);
    }

    // 5. Add untracked non-ignored files.
    for (const auto& path : untracked) {
        if (change_map.count(path) > 0) continue;
        FileChange fc;
        fc.path = path;
        fc.type = ChangeType::Added;
        fc.untracked = true;
        WorkingFileInfo info;
        std::string inspect_err;
        if (!repo.inspect_working_file(path, info, inspect_err)) {
            error = inspect_err;
            return false;
        }
        if (info.exists) {
            fc.candidate_oid = info.oid;
            fc.candidate_mode = info.mode;
            fc.is_binary = info.is_binary;
            fc.is_symlink = info.is_symlink;
            fc.candidate_size_bytes = info.size_bytes;
        }
        change_map[path] = std::move(fc);
    }

    // Build deterministic change list sorted by path.
    out.changes.reserve(change_map.size());
    for (auto& [_, fc] : change_map) {
        out.changes.push_back(std::move(fc));
    }

    // Build working_files set (tracked minus deleted + untracked).
    std::set<std::string> wf;
    for (const auto& p : tracked) {
        if (deleted_paths.count(p) == 0) {
            wf.insert(p);
        }
    }
    for (const auto& p : untracked) {
        wf.insert(p);
    }
    out.working_files.assign(wf.begin(), wf.end());
    return true;
}

}  // namespace safebox::git
