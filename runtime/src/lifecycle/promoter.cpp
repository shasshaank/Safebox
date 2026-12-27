#include "safebox/lifecycle/promoter.hpp"

#include "safebox/evidence/crypto.hpp"
#include "safebox/evidence/evidence_verifier.hpp"
#include "safebox/git/repository.hpp"
#include "safebox/lifecycle/approval.hpp"
#include "safebox/lifecycle/snapshot.hpp"
#include "safebox/unique_fd.hpp"
#include "safebox/util/json.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <string>
#include <vector>

namespace safebox::lifecycle {
namespace {

bool read_file_at_nofollow(int parent_fd,
                           const std::string& base_name,
                           std::string& out,
                           std::string& error) {
    UniqueFd fd(::openat(parent_fd, base_name.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    if (!fd) {
        error = "openat(" + base_name + ") failed: " + std::strerror(errno);
        return false;
    }
    struct stat st{};
    if (::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
        error = "not a regular file: " + base_name;
        return false;
    }
    out.clear();
    std::array<char, 8192> buf{};
    for (;;) {
        const ssize_t n = ::read(fd.get(), buf.data(), buf.size());
        if (n > 0) {
            out.append(buf.data(), static_cast<std::size_t>(n));
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            error = "read(" + base_name + ") failed: " + std::strerror(errno);
            return false;
        }
        break;
    }
    return true;
}

bool read_symlink_at_exact(int parent_fd,
                           const std::string& base_name,
                           std::string& target_out,
                           std::string& error) {
    std::vector<char> buf(4096);
    for (;;) {
        const ssize_t n = ::readlinkat(parent_fd, base_name.c_str(), buf.data(), buf.size());
        if (n < 0) {
            error = "readlinkat(" + base_name + ") failed: " + std::strerror(errno);
            return false;
        }
        if (static_cast<std::size_t>(n) < buf.size()) {
            target_out.assign(buf.data(), static_cast<std::size_t>(n));
            return true;
        }
        if (buf.size() >= 65536) {
            error = "symlink target too long: " + base_name;
            return false;
        }
        buf.resize(buf.size() * 2);
    }
}

std::string get_str(const json::Value& obj, const char* key) {
    const auto* v = obj.find(key);
    return (v && v->is_string()) ? v->string_val : std::string{};
}

bool get_bool(const json::Value& obj, const char* key) {
    const auto* v = obj.find(key);
    return (v && v->is_bool()) ? v->bool_val : false;
}

mode_t posix_mode_from_git(const std::string& mode) noexcept {
    return (mode == "100755") ? 0755 : 0644;
}

// Opens the immediate parent directory of `rel_path` relative to `root_fd`
// step-by-step using O_DIRECTORY | O_NOFOLLOW to defeat parent symlink races.
bool open_parent_nofollow(int root_fd,
                          const std::string& rel_path,
                          UniqueFd& parent_fd_out,
                          std::string& base_name_out,
                          std::string& error) {
    if (!is_safe_repo_rel_path(rel_path)) {
        error = "refusing unsafe relative path: " + rel_path;
        return false;
    }
    UniqueFd cur(::dup(root_fd));
    if (!cur) {
        error = std::string("dup(root_fd) failed: ") + std::strerror(errno);
        return false;
    }
    std::size_t pos = 0;
    while (true) {
        const auto slash = rel_path.find('/', pos);
        if (slash == std::string::npos) {
            base_name_out = rel_path.substr(pos);
            parent_fd_out = std::move(cur);
            return true;
        }
        const std::string seg = rel_path.substr(pos, slash - pos);
        const int next_fd = ::openat(cur.get(), seg.c_str(),
                                     O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0) {
            error = "refusing unsafe/symlink parent directory '" + seg + "' in " +
                    rel_path + ": " + std::strerror(errno);
            return false;
        }
        cur.reset(next_fd);
        pos = slash + 1;
    }
}

struct CreatedDirEntry {
    UniqueFd parent_fd;
    std::string name;
};

// Walks/creates parent directories strictly relative to `repo_root_fd` using
// mkdirat + openat(O_DIRECTORY | O_NOFOLLOW). Records newly created dirs via
// anchored (parent_fd, name) pairs for safe rollback via unlinkat(AT_REMOVEDIR).
bool ensure_parent_dirs_at(int repo_root_fd,
                           const std::string& rel_path,
                           std::vector<CreatedDirEntry>& created_dirs,
                           UniqueFd& parent_fd_out,
                           std::string& base_name_out,
                           std::string& error) {
    if (!is_safe_repo_rel_path(rel_path)) {
        error = "refusing unsafe relative path: " + rel_path;
        return false;
    }
    UniqueFd cur(::dup(repo_root_fd));
    if (!cur) {
        error = std::string("dup(repo_root_fd) failed: ") + std::strerror(errno);
        return false;
    }
    std::size_t pos = 0;
    while (true) {
        const auto slash = rel_path.find('/', pos);
        if (slash == std::string::npos) {
            base_name_out = rel_path.substr(pos);
            parent_fd_out = std::move(cur);
            return true;
        }
        const std::string seg = rel_path.substr(pos, slash - pos);
        bool created = false;
        if (::mkdirat(cur.get(), seg.c_str(), 0755) == 0) {
            created = true;
        } else if (errno != EEXIST) {
            error = "mkdirat(" + seg + ") in " + rel_path + " failed: " + std::strerror(errno);
            return false;
        }
        const int next_fd = ::openat(cur.get(), seg.c_str(),
                                     O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0) {
            if (created) {
                (void)::unlinkat(cur.get(), seg.c_str(), AT_REMOVEDIR);
            }
            error = "parent component '" + seg + "' in " + rel_path +
                    " is not a real directory: " + std::strerror(errno);
            return false;
        }
        if (created) {
            UniqueFd dup_parent(::dup(cur.get()));
            if (dup_parent) {
                created_dirs.push_back({std::move(dup_parent), seg});
            }
        }
        cur.reset(next_fd);
        pos = slash + 1;
    }
}

struct PlannedOp {
    std::string path;
    std::string old_path;
    std::string type;
    std::string baseline_oid;
    std::string baseline_mode;
    std::string candidate_mode;
    bool is_symlink{false};
    std::string symlink_target;
    std::string content;
    std::string content_sha256;
};

struct BackupEntry {
    std::string rel_path;
    UniqueFd parent_fd;
    std::string base_name;
    bool existed{false};
    bool is_symlink{false};
    std::string symlink_target;
    std::string content;
    mode_t mode{0644};
    dev_t dev{0};
    ino_t ino{0};
};

// Captures a backup anchored to `parent_fd` (never reopened by full string path).
// Allows missing parent directories only for `allow_missing_parent` (Added/Copied/Renamed dst).
bool capture_backup_at(int repo_root_fd,
                       const std::string& rel_path,
                       bool allow_missing_parent,
                       BackupEntry& out,
                       std::string& error) {
    out = BackupEntry{};
    out.rel_path = rel_path;

    UniqueFd parent_fd;
    std::string base_name;
    if (!open_parent_nofollow(repo_root_fd, rel_path, parent_fd, base_name, error)) {
        if (allow_missing_parent) {
            // Confirm failure was simply ENOENT on an intermediate dir, NOT ELOOP/ENOTDIR.
            UniqueFd cur(::dup(repo_root_fd));
            if (!cur) return false;
            std::size_t pos = 0;
            bool purely_missing = true;
            while (true) {
                const auto slash = rel_path.find('/', pos);
                if (slash == std::string::npos) break;
                const std::string seg = rel_path.substr(pos, slash - pos);
                const int next_fd = ::openat(cur.get(), seg.c_str(),
                                             O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                if (next_fd < 0) {
                    purely_missing = (errno == ENOENT);
                    break;
                }
                cur.reset(next_fd);
                pos = slash + 1;
            }
            if (purely_missing) {
                error.clear();
                out.existed = false;
                return true;
            }
        }
        return false;
    }

    struct stat st{};
    if (::fstatat(parent_fd.get(), base_name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT) {
            out.parent_fd = std::move(parent_fd);
            out.base_name = std::move(base_name);
            out.existed = false;
            return true;
        }
        error = "fstatat(" + rel_path + ") failed: " + std::strerror(errno);
        return false;
    }

    out.parent_fd = std::move(parent_fd);
    out.base_name = std::move(base_name);
    out.existed = true;
    out.dev = st.st_dev;
    out.ino = st.st_ino;

    if (S_ISLNK(st.st_mode)) {
        out.is_symlink = true;
        return read_symlink_at_exact(out.parent_fd.get(), out.base_name, out.symlink_target, error);
    }
    if (S_ISREG(st.st_mode)) {
        out.mode = static_cast<mode_t>(st.st_mode & 07777);
        return read_file_at_nofollow(out.parent_fd.get(), out.base_name, out.content, error);
    }
    error = "unsupported target file type (refusing non-regular, non-symlink): " + rel_path;
    return false;
}

bool write_atomic_regular_at(int parent_fd,
                             const std::string& base_name,
                             const std::string& content,
                             mode_t mode,
                             std::string& error) {
    const std::string tmp = ".safebox-tmp-" + std::to_string(::getpid()) + "-" + base_name;
    (void)::unlinkat(parent_fd, tmp.c_str(), 0);
    UniqueFd fd(::openat(parent_fd, tmp.c_str(),
                         O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (!fd) {
        error = "openat(" + tmp + ") failed: " + std::strerror(errno);
        return false;
    }
    std::size_t off = 0;
    while (off < content.size()) {
        const ssize_t n = ::write(fd.get(), content.data() + off, content.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            error = "write(" + tmp + ") failed: " + std::strerror(errno);
            (void)::unlinkat(parent_fd, tmp.c_str(), 0);
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    if (::fchmod(fd.get(), mode) != 0) {
        error = "fchmod(" + tmp + ") failed: " + std::strerror(errno);
        (void)::unlinkat(parent_fd, tmp.c_str(), 0);
        return false;
    }
    fd.reset();
    if (::renameat(parent_fd, tmp.c_str(), parent_fd, base_name.c_str()) != 0) {
        error = "renameat(" + tmp + ", " + base_name + ") failed: " + std::strerror(errno);
        (void)::unlinkat(parent_fd, tmp.c_str(), 0);
        return false;
    }
    return true;
}

bool write_atomic_symlink_at(int parent_fd,
                             const std::string& base_name,
                             const std::string& target,
                             std::string& error) {
    const std::string tmp = ".safebox-lnk-" + std::to_string(::getpid()) + "-" + base_name;
    (void)::unlinkat(parent_fd, tmp.c_str(), 0);
    if (::symlinkat(target.c_str(), parent_fd, tmp.c_str()) != 0) {
        error = "symlinkat(" + tmp + ") failed: " + std::strerror(errno);
        return false;
    }
    if (::renameat(parent_fd, tmp.c_str(), parent_fd, base_name.c_str()) != 0) {
        error = "renameat(" + tmp + ", " + base_name + ") failed: " + std::strerror(errno);
        (void)::unlinkat(parent_fd, tmp.c_str(), 0);
        return false;
    }
    return true;
}

// Revalidates that an anchored target matches its captured backup snapshot
// immediately before mutating it (defends against concurrent replacement).
bool revalidate_against_backup(int parent_fd,
                               const std::string& base_name,
                               const BackupEntry* backup,
                               std::string& error) {
    struct stat st{};
    const int rc = ::fstatat(parent_fd, base_name.c_str(), &st, AT_SYMLINK_NOFOLLOW);
    if (!backup || !backup->existed) {
        if (rc == 0) {
            error = "concurrent modification detected: file appeared before apply: " + base_name;
            return false;
        }
        if (errno != ENOENT) {
            error = "fstatat(" + base_name + ") failed during revalidation: " + std::strerror(errno);
            return false;
        }
        return true;
    }
    if (rc != 0) {
        error = "concurrent modification detected: file disappeared before apply: " + base_name;
        return false;
    }
    if (st.st_dev != backup->dev || st.st_ino != backup->ino) {
        error = "concurrent replacement detected (inode changed) before apply: " + base_name;
        return false;
    }
    return true;
}

const BackupEntry* find_backup(const std::vector<BackupEntry>& backups,
                               const std::string& rel_path) noexcept {
    for (const auto& be : backups) {
        if (be.rel_path == rel_path) return &be;
    }
    return nullptr;
}

void restore_backups_at(int repo_root_fd,
                        const std::vector<BackupEntry>& backups,
                        const std::vector<CreatedDirEntry>& created_dirs,
                        const std::vector<std::string>& newly_created_paths) noexcept {
    std::string ignored;
    // Remove files created in directories that didn't exist before apply.
    for (auto it = newly_created_paths.rbegin(); it != newly_created_paths.rend(); ++it) {
        UniqueFd pfd;
        std::string bname;
        if (open_parent_nofollow(repo_root_fd, *it, pfd, bname, ignored)) {
            (void)::unlinkat(pfd.get(), bname.c_str(), 0);
        }
    }
    // Restore backed-up entries strictly via their anchored parent_fd.
    for (auto it = backups.rbegin(); it != backups.rend(); ++it) {
        if (!it->parent_fd) continue;
        if (!it->existed) {
            (void)::unlinkat(it->parent_fd.get(), it->base_name.c_str(), 0);
        } else if (it->is_symlink) {
            (void)write_atomic_symlink_at(it->parent_fd.get(), it->base_name,
                                          it->symlink_target, ignored);
        } else {
            (void)write_atomic_regular_at(it->parent_fd.get(), it->base_name,
                                          it->content, it->mode, ignored);
        }
    }
    // Remove newly created directories in reverse order via anchored parent_fd.
    for (auto it = created_dirs.rbegin(); it != created_dirs.rend(); ++it) {
        if (it->parent_fd) {
            (void)::unlinkat(it->parent_fd.get(), it->name.c_str(), AT_REMOVEDIR);
        }
    }
}

bool verify_target_matches_baseline(int repo_root_fd,
                                    const std::string& rel_path,
                                    const std::string& expected_oid,
                                    const std::string& expected_mode,
                                    std::size_t oid_len,
                                    std::string& error) {
    UniqueFd parent_fd;
    std::string base_name;
    if (!open_parent_nofollow(repo_root_fd, rel_path, parent_fd, base_name, error)) {
        return false;
    }
    struct stat st{};
    if (::fstatat(parent_fd.get(), base_name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT) {
            error = "conflict: expected baseline file is missing in target repo: " + rel_path;
        } else {
            error = "fstatat(" + rel_path + ") failed: " + std::strerror(errno);
        }
        return false;
    }
    const bool actual_symlink = S_ISLNK(st.st_mode);
    const bool expect_symlink = (expected_mode == "120000");
    if (actual_symlink != expect_symlink) {
        error = "conflict: file type differs from baseline for " + rel_path;
        return false;
    }
    std::string actual_oid;
    if (actual_symlink) {
        std::string target;
        if (!read_symlink_at_exact(parent_fd.get(), base_name, target, error)) return false;
        if (!compute_git_blob_oid(target, oid_len, actual_oid, error)) return false;
    } else if (S_ISREG(st.st_mode)) {
        std::string content;
        if (!read_file_at_nofollow(parent_fd.get(), base_name, content, error)) return false;
        if (!compute_git_blob_oid(content, oid_len, actual_oid, error)) return false;
        const std::string actual_mode = ((st.st_mode & 0111) != 0) ? "100755" : "100644";
        if (!expected_mode.empty() && actual_mode != expected_mode) {
            error = "conflict: file mode differs from baseline for " + rel_path;
            return false;
        }
    } else {
        error = "conflict: unsupported file type at " + rel_path;
        return false;
    }
    if (!expected_oid.empty() && actual_oid != expected_oid) {
        error = "conflict: target file modified since baseline verification: " + rel_path;
        return false;
    }
    return true;
}

bool verify_post_apply_state(int repo_root_fd, const PlannedOp& op, std::string& error) {
    if (op.type == "renamed" && !op.old_path.empty()) {
        UniqueFd old_pfd;
        std::string old_name;
        if (open_parent_nofollow(repo_root_fd, op.old_path, old_pfd, old_name, error)) {
            struct stat st{};
            if (::fstatat(old_pfd.get(), old_name.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
                error = "post-apply verification failed: renamed old_path still exists: " + op.old_path;
                return false;
            }
        }
    }

    UniqueFd pfd;
    std::string bname;
    if (!open_parent_nofollow(repo_root_fd, op.path, pfd, bname, error)) {
        if (op.type == "deleted") {
            error.clear();
            return true;
        }
        return false;
    }
    struct stat st{};
    const int rc = ::fstatat(pfd.get(), bname.c_str(), &st, AT_SYMLINK_NOFOLLOW);
    if (op.type == "deleted") {
        if (rc == 0) {
            error = "post-apply verification failed: deleted file still exists: " + op.path;
            return false;
        }
        return true;
    }
    if (rc != 0) {
        error = "post-apply verification failed: applied file missing: " + op.path;
        return false;
    }
    if (op.is_symlink) {
        if (!S_ISLNK(st.st_mode)) {
            error = "post-apply verification failed: expected symlink at " + op.path;
            return false;
        }
        std::string actual_target;
        if (!read_symlink_at_exact(pfd.get(), bname, actual_target, error) ||
            actual_target != op.symlink_target) {
            error = "post-apply verification failed: symlink target mismatch at " + op.path;
            return false;
        }
        return true;
    }
    if (!S_ISREG(st.st_mode)) {
        error = "post-apply verification failed: expected regular file at " + op.path;
        return false;
    }
    std::string actual_content;
    std::string actual_sha;
    if (!read_file_at_nofollow(pfd.get(), bname, actual_content, error) ||
        !evidence::sha256_hex(actual_content, actual_sha, error) ||
        actual_sha != op.content_sha256) {
        error = "post-apply verification failed: content SHA-256 mismatch at " + op.path;
        return false;
    }
    const mode_t expected_mode = posix_mode_from_git(op.candidate_mode);
    if ((st.st_mode & 0777) != expected_mode) {
        error = "post-apply verification failed: mode mismatch at " + op.path;
        return false;
    }
    return true;
}

}  // namespace

PromoteResult promote_candidate(const PromoteOptions& options) {
    PromoteResult out;
    if (options.evidence_dir.empty() || options.repo_path.empty()) {
        out.failure_state = FailureState::PromotionFailure;
        out.error_message = "evidence_dir and repo_path are required";
        return out;
    }

    LifecycleRecord rec;
    const std::string state_path = options.evidence_dir + "/lifecycle_state.json";
    std::string state_err;
    const bool has_state = load_lifecycle_record(state_path, rec, state_err);

    auto fail = [&](FailureState fs, const std::string& msg, bool persist = true) {
        out.ok = false;
        out.failure_state = fs;
        out.error_message = msg;
        if (persist && has_state) {
            rec.record_failure(fs, msg);
            std::string ignored;
            (void)save_lifecycle_record(state_path, rec, ignored);
        }
        return out;
    };

    // --- Step 1: Validate evidence bundle, signature, manifest, and approval ---
    const auto ver = evidence::verify_evidence_bundle(
        options.evidence_dir, options.public_key_path);
    if (!ver.ok) {
        return fail(FailureState::EvidenceIntegrityFailure,
                    "evidence verification failed before promotion: " +
                        (ver.errors.empty() ? "invalid bundle" : ver.errors.front()),
                    /*persist=*/false);
    }
    if (options.require_signature &&
        (options.public_key_path.empty() || ver.signature_status != "valid")) {
        return fail(FailureState::ApprovalRejected,
                    "valid Ed25519 signature required for promotion (got " +
                        ver.signature_status + ")",
                    /*persist=*/false);
    }

    UniqueFd ev_dir_fd(::open(options.evidence_dir.c_str(),
                              O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!ev_dir_fd) {
        return fail(FailureState::EvidenceIntegrityFailure,
                    "evidence directory cannot be opened safely: " + std::string(std::strerror(errno)),
                    /*persist=*/false);
    }

    std::string manifest_raw;
    std::string err;
    if (!read_file_at_nofollow(ev_dir_fd.get(), "manifest.json", manifest_raw, err)) {
        return fail(FailureState::EvidenceIntegrityFailure, err, /*persist=*/false);
    }
    std::string manifest_sha256;
    if (!evidence::sha256_hex(manifest_raw, manifest_sha256, err)) {
        return fail(FailureState::EvidenceIntegrityFailure, err, /*persist=*/false);
    }
    json::Value manifest;
    if (!json::parse(manifest_raw, manifest, err) || !manifest.is_object()) {
        return fail(FailureState::EvidenceIntegrityFailure, "invalid manifest.json", /*persist=*/false);
    }

    const std::string run_id = get_str(manifest, "run_id");
    const std::string baseline_oid = get_str(manifest, "baseline_oid");
    const std::string candidate_id = get_str(manifest, "candidate_id");
    const std::string policy_id = get_str(manifest, "policy_id");
    const std::string policy_sha256 = get_str(manifest, "policy_sha256");
    const std::string run_status = get_str(manifest, "run_status");
    out.run_id = run_id;
    out.baseline_oid = baseline_oid;
    out.candidate_id = candidate_id;

    if (run_status == "incomplete" || run_status == "incomplete_security" ||
        run_status == "infrastructure_error" || run_status == "failed") {
        return fail(FailureState::ApprovalRejected,
                    "cannot promote run with run_status=" + run_status,
                    /*persist=*/false);
    }

    const std::string approval_path = options.approval_file.empty()
        ? (options.evidence_dir + "/approval.json")
        : options.approval_file;
    ApprovalRecord app;
    if (!load_approval_record(approval_path, app, err)) {
        return fail(FailureState::ApprovalRejected,
                    "missing or invalid approval record: " + err,
                    /*persist=*/false);
    }
    if (app.run_id != run_id ||
        app.baseline_oid != baseline_oid ||
        app.candidate_id != candidate_id ||
        app.policy_id != policy_id ||
        (!policy_sha256.empty() && app.policy_sha256 != policy_sha256) ||
        app.manifest_sha256 != manifest_sha256) {
        return fail(FailureState::ApprovalRejected,
                    "approval record does not match evidence manifest identity/digest",
                    /*persist=*/false);
    }
    if (options.require_signature && !app.signature_verified) {
        return fail(FailureState::ApprovalRejected,
                    "approval was not recorded against a verified signature",
                    /*persist=*/false);
    }
    if (has_state && rec.current_state != LifecycleState::Approved) {
        return fail(FailureState::ApprovalRejected,
                    std::string("cannot promote from lifecycle state=") +
                        lifecycle_state_name(rec.current_state),
                    /*persist=*/false);
    }

    std::string cc_raw;
    if (!read_file_at_nofollow(ev_dir_fd.get(), "candidate_changes.json", cc_raw, err)) {
        return fail(FailureState::PromotionFailure,
                    "missing promotable candidate_changes.json artifact: " + err);
    }
    json::Value cc_root;
    if (!json::parse(cc_raw, cc_root, err) || !cc_root.is_object()) {
        return fail(FailureState::EvidenceIntegrityFailure, "invalid candidate_changes.json");
    }
    if (!get_bool(cc_root, "promotable")) {
        return fail(FailureState::PromotionFailure,
                    "candidate is marked non-promotable: " +
                        get_str(cc_root, "non_promotable_reason"));
    }
    if (get_str(cc_root, "baseline_oid") != baseline_oid ||
        get_str(cc_root, "candidate_id") != candidate_id) {
        return fail(FailureState::EvidenceIntegrityFailure,
                    "candidate_changes.json identity does not match manifest");
    }

    const auto* changes_arr = cc_root.find("changes");
    if (!changes_arr || !changes_arr->is_array()) {
        return fail(FailureState::EvidenceIntegrityFailure,
                    "candidate_changes.json missing changes array");
    }

    std::vector<PlannedOp> ops;
    for (const auto& item : changes_arr->array_val) {
        if (!item.is_object()) {
            return fail(FailureState::EvidenceIntegrityFailure, "invalid change entry");
        }
        PlannedOp op;
        op.path = get_str(item, "path");
        op.old_path = get_str(item, "old_path");
        op.type = get_str(item, "type");
        op.baseline_oid = get_str(item, "baseline_oid");
        op.baseline_mode = get_str(item, "baseline_mode");
        op.candidate_mode = get_str(item, "candidate_mode");
        op.is_symlink = get_bool(item, "is_symlink");
        op.content_sha256 = get_str(item, "content_sha256");

        if (!is_safe_repo_rel_path(op.path) ||
            (!op.old_path.empty() && !is_safe_repo_rel_path(op.old_path))) {
            return fail(FailureState::PromotionFailure,
                        "refusing unsafe path in candidate changes: " + op.path);
        }
        if (op.type != "added" && op.type != "modified" && op.type != "deleted" &&
            op.type != "renamed" && op.type != "copied" && op.type != "type_changed") {
            return fail(FailureState::PromotionFailure,
                        "unsupported change type in candidate changes: " + op.type);
        }

        if (op.type != "deleted") {
            if (op.is_symlink) {
                op.symlink_target = get_str(item, "symlink_target");
                if (!is_safe_symlink_target(op.path, op.symlink_target)) {
                    return fail(FailureState::PromotionFailure,
                                "refusing symlink escaping target repository: " + op.path +
                                    " -> " + op.symlink_target);
                }
                std::string sha;
                if (!evidence::sha256_hex(op.symlink_target, sha, err) || sha != op.content_sha256) {
                    return fail(FailureState::EvidenceIntegrityFailure,
                                "symlink content SHA-256 mismatch for " + op.path);
                }
            } else {
                if (!get_bool(item, "content_included")) {
                    return fail(FailureState::PromotionFailure,
                                "missing file payload for " + op.path);
                }
                if (!evidence::base64_decode_bytes(get_str(item, "content_base64"), op.content)) {
                    return fail(FailureState::EvidenceIntegrityFailure,
                                "invalid base64 payload for " + op.path);
                }
                std::string sha;
                if (!evidence::sha256_hex(op.content, sha, err) || sha != op.content_sha256) {
                    return fail(FailureState::EvidenceIntegrityFailure,
                                "file content SHA-256 mismatch for " + op.path);
                }
            }
        }
        ops.push_back(std::move(op));
    }

    // --- Step 2: Open and anchor the target repository root FD ---
    git::GitRepository repo;
    if (!git::GitRepository::open(options.repo_path, repo, err)) {
        return fail(FailureState::PromotionFailure, err);
    }
    UniqueFd repo_root_fd(::open(repo.root().c_str(),
                                 O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!repo_root_fd) {
        return fail(FailureState::PromotionFailure,
                    "target repository root cannot be opened safely: " +
                        std::string(std::strerror(errno)));
    }

    // --- Step 3: Validate repository identity and baseline ---
    std::string target_head;
    if (!repo.get_head_commit(target_head, err)) {
        return fail(FailureState::PromotionFailure, err);
    }
    if (target_head != baseline_oid) {
        return fail(FailureState::PromotionConflict,
                    "target repository HEAD (" + target_head +
                        ") does not match verified baseline (" + baseline_oid + ")");
    }

    // --- Step 4: Validate every affected path (anchored to repo_root_fd) ---
    const std::size_t oid_len = baseline_oid.size();
    for (const auto& op : ops) {
        if (op.type == "added" || op.type == "copied") {
            UniqueFd pfd;
            std::string bname;
            if (open_parent_nofollow(repo_root_fd.get(), op.path, pfd, bname, err)) {
                struct stat st{};
                if (::fstatat(pfd.get(), bname.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
                    return fail(FailureState::PromotionConflict,
                                "conflict: destination already exists in target repo: " + op.path);
                }
            } else {
                // Reject symlinked or non-directory intermediate parent even if leaf doesn't exist.
                BackupEntry probe;
                if (!capture_backup_at(repo_root_fd.get(), op.path, true, probe, err)) {
                    return fail(FailureState::PromotionConflict, err);
                }
            }
        } else if (op.type == "renamed") {
            if (!verify_target_matches_baseline(repo_root_fd.get(), op.old_path,
                                                op.baseline_oid, op.baseline_mode, oid_len, err)) {
                return fail(FailureState::PromotionConflict, err);
            }
            BackupEntry probe;
            if (!capture_backup_at(repo_root_fd.get(), op.path, true, probe, err)) {
                return fail(FailureState::PromotionConflict, err);
            }
            if (probe.existed) {
                return fail(FailureState::PromotionConflict,
                            "conflict: rename destination already exists: " + op.path);
            }
        } else {
            if (!verify_target_matches_baseline(repo_root_fd.get(), op.path,
                                                op.baseline_oid, op.baseline_mode, oid_len, err)) {
                return fail(FailureState::PromotionConflict, err);
            }
        }
    }

    // --- Step 5: Create trusted anchored backups ---
    std::vector<BackupEntry> backups;
    for (const auto& op : ops) {
        if (op.type == "renamed" && !op.old_path.empty()) {
            BackupEntry be;
            if (!capture_backup_at(repo_root_fd.get(), op.old_path, false, be, err)) {
                return fail(FailureState::PromotionFailure, err);
            }
            backups.push_back(std::move(be));
        }
        const bool allow_missing_parent =
            (op.type == "added" || op.type == "copied" || op.type == "renamed");
        BackupEntry be;
        if (!capture_backup_at(repo_root_fd.get(), op.path, allow_missing_parent, be, err)) {
            return fail(FailureState::PromotionFailure, err);
        }
        backups.push_back(std::move(be));
    }

    // --- Step 6: Apply changes using anchored dir-FD operations (with revalidation & rollback) ---
    std::vector<CreatedDirEntry> created_dirs;
    std::vector<std::string> newly_created_paths;

    for (const auto& op : ops) {
        if (op.type == "renamed" && !op.old_path.empty()) {
            UniqueFd old_pfd;
            std::string old_name;
            if (!open_parent_nofollow(repo_root_fd.get(), op.old_path, old_pfd, old_name, err) ||
                !revalidate_against_backup(old_pfd.get(), old_name,
                                           find_backup(backups, op.old_path), err) ||
                ::unlinkat(old_pfd.get(), old_name.c_str(), 0) != 0) {
                if (err.empty()) {
                    err = "unlinkat(" + op.old_path + ") failed: " + std::strerror(errno);
                }
                restore_backups_at(repo_root_fd.get(), backups, created_dirs, newly_created_paths);
                out.rolled_back = true;
                return fail(FailureState::PromotionFailure, err);
            }
        }

        if (op.type == "deleted") {
            UniqueFd pfd;
            std::string bname;
            if (!open_parent_nofollow(repo_root_fd.get(), op.path, pfd, bname, err) ||
                !revalidate_against_backup(pfd.get(), bname, find_backup(backups, op.path), err) ||
                ::unlinkat(pfd.get(), bname.c_str(), 0) != 0) {
                if (err.empty()) {
                    err = "unlinkat(" + op.path + ") failed: " + std::strerror(errno);
                }
                restore_backups_at(repo_root_fd.get(), backups, created_dirs, newly_created_paths);
                out.rolled_back = true;
                return fail(FailureState::PromotionFailure, err);
            }
        } else {
            UniqueFd pfd;
            std::string bname;
            const std::size_t dirs_before = created_dirs.size();
            if (!ensure_parent_dirs_at(repo_root_fd.get(), op.path, created_dirs, pfd, bname, err)) {
                restore_backups_at(repo_root_fd.get(), backups, created_dirs, newly_created_paths);
                out.rolled_back = true;
                return fail(FailureState::PromotionFailure, err);
            }
            const BackupEntry* be = find_backup(backups, op.path);
            if (!revalidate_against_backup(pfd.get(), bname, be, err)) {
                restore_backups_at(repo_root_fd.get(), backups, created_dirs, newly_created_paths);
                out.rolled_back = true;
                return fail(FailureState::PromotionFailure, err);
            }
            const bool wrote = op.is_symlink
                ? write_atomic_symlink_at(pfd.get(), bname, op.symlink_target, err)
                : write_atomic_regular_at(pfd.get(), bname, op.content,
                                          posix_mode_from_git(op.candidate_mode), err);
            if (!wrote) {
                restore_backups_at(repo_root_fd.get(), backups, created_dirs, newly_created_paths);
                out.rolled_back = true;
                return fail(FailureState::PromotionFailure, err);
            }
            if (created_dirs.size() > dirs_before || (be && !be->existed)) {
                newly_created_paths.push_back(op.path);
            }
        }
        out.applied_paths.push_back(op.path);
    }

    // --- Step 7: Post-apply verification (anchored to repo_root_fd) ---
    for (const auto& op : ops) {
        if (!verify_post_apply_state(repo_root_fd.get(), op, err)) {
            restore_backups_at(repo_root_fd.get(), backups, created_dirs, newly_created_paths);
            out.rolled_back = true;
            return fail(FailureState::PromotionFailure, err);
        }
    }

    // --- Step 8: Finalize promotion ---
    out.applied_changes = out.applied_paths.size();
    out.ok = true;
    out.failure_state = FailureState::None;

    if (has_state) {
        std::string terr;
        (void)rec.transition(LifecycleState::Promoted,
                             "promoted " + std::to_string(out.applied_changes) + " changes",
                             terr);
        (void)save_lifecycle_record(state_path, rec, terr);
    }
    return out;
}

}  // namespace safebox::lifecycle
