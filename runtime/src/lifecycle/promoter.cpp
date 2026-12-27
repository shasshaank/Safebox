#include "safebox/lifecycle/promoter.hpp"

#include "safebox/evidence/crypto.hpp"
#include "safebox/evidence/evidence_verifier.hpp"
#include "safebox/git/repository.hpp"
#include "safebox/lifecycle/approval.hpp"
#include "safebox/lifecycle/snapshot.hpp"
#include "safebox/unique_fd.hpp"
#include "safebox/util/json.hpp"

#include <dirent.h>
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

bool read_file_nofollow(const std::string& path, std::string& out, std::string& error) {
    UniqueFd fd(::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    if (!fd) {
        error = "open(" + path + ") failed: " + std::strerror(errno);
        return false;
    }
    struct stat st{};
    if (::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
        error = "not a regular file: " + path;
        return false;
    }
    out.clear();
    std::array<char, 8192> buf{};
    for (;;) {
        ssize_t n = ::read(fd.get(), buf.data(), buf.size());
        if (n > 0) {
            out.append(buf.data(), static_cast<std::size_t>(n));
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            error = "read(" + path + ") failed: " + std::strerror(errno);
            return false;
        }
        break;
    }
    return true;
}

bool read_symlink_exact(const std::string& full_path,
                        std::string& target_out,
                        std::string& error) {
    std::vector<char> buf(4096);
    for (;;) {
        const ssize_t n = ::readlink(full_path.c_str(), buf.data(), buf.size());
        if (n < 0) {
            error = "readlink(" + full_path + ") failed: " + std::strerror(errno);
            return false;
        }
        if (static_cast<std::size_t>(n) < buf.size()) {
            target_out.assign(buf.data(), static_cast<std::size_t>(n));
            return true;
        }
        if (buf.size() >= 65536) {
            error = "symlink target too long: " + full_path;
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
};

struct BackupEntry {
    std::string full_path;
    bool existed{false};
    bool is_symlink{false};
    std::string symlink_target;
    std::string content;
    mode_t mode{0644};
};

bool capture_backup(const std::string& full_path, BackupEntry& out, std::string& error) {
    out = BackupEntry{};
    out.full_path = full_path;
    struct stat st{};
    if (::lstat(full_path.c_str(), &st) != 0) {
        if (errno == ENOENT) {
            out.existed = false;
            return true;
        }
        error = "lstat(" + full_path + ") failed: " + std::strerror(errno);
        return false;
    }
    out.existed = true;
    if (S_ISLNK(st.st_mode)) {
        out.is_symlink = true;
        return read_symlink_exact(full_path, out.symlink_target, error);
    }
    if (S_ISREG(st.st_mode)) {
        out.mode = static_cast<mode_t>(st.st_mode & 07777);
        return read_file_nofollow(full_path, out.content, error);
    }
    error = "unsupported target file type: " + full_path;
    return false;
}

bool write_atomic_regular(const std::string& full_path,
                          const std::string& content,
                          mode_t mode,
                          std::string& error) {
    const std::string tmp = full_path + ".safebox-tmp-" + std::to_string(::getpid());
    ::unlink(tmp.c_str());
    UniqueFd fd(::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (!fd) {
        error = "open(" + tmp + ") failed: " + std::strerror(errno);
        return false;
    }
    std::size_t off = 0;
    while (off < content.size()) {
        ssize_t n = ::write(fd.get(), content.data() + off, content.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            error = "write(" + tmp + ") failed: " + std::strerror(errno);
            ::unlink(tmp.c_str());
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    if (::fchmod(fd.get(), mode) != 0) {
        error = "fchmod(" + tmp + ") failed: " + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    fd.reset();
    if (::rename(tmp.c_str(), full_path.c_str()) != 0) {
        error = "rename(" + tmp + ", " + full_path + ") failed: " + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

bool write_atomic_symlink(const std::string& full_path,
                          const std::string& target,
                          std::string& error) {
    const std::string tmp = full_path + ".safebox-lnk-" + std::to_string(::getpid());
    ::unlink(tmp.c_str());
    if (::symlink(target.c_str(), tmp.c_str()) != 0) {
        error = "symlink(" + tmp + ") failed: " + std::strerror(errno);
        return false;
    }
    if (::rename(tmp.c_str(), full_path.c_str()) != 0) {
        error = "rename(" + tmp + ", " + full_path + ") failed: " + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

void restore_backups(const std::vector<BackupEntry>& backups,
                     const std::vector<std::string>& created_dirs) noexcept {
    std::string ignored;
    for (auto it = backups.rbegin(); it != backups.rend(); ++it) {
        if (!it->existed) {
            ::unlink(it->full_path.c_str());
        } else if (it->is_symlink) {
            (void)write_atomic_symlink(it->full_path, it->symlink_target, ignored);
        } else {
            (void)write_atomic_regular(it->full_path, it->content, it->mode, ignored);
        }
    }
    for (auto it = created_dirs.rbegin(); it != created_dirs.rend(); ++it) {
        ::rmdir(it->c_str());
    }
}

bool ensure_dirs_tracked(const std::string& repo_root,
                         const std::string& rel_path,
                         std::vector<std::string>& created_dirs,
                         std::string& error) {
    std::string cur = repo_root;
    std::size_t pos = 0;
    while (true) {
        const auto slash = rel_path.find('/', pos);
        if (slash == std::string::npos) break;
        const std::string seg = rel_path.substr(pos, slash - pos);
        cur += "/" + seg;
        struct stat st{};
        if (::lstat(cur.c_str(), &st) == 0) {
            if (!S_ISDIR(st.st_mode)) {
                error = "parent path is not a directory: " + cur;
                return false;
            }
        } else {
            if (::mkdir(cur.c_str(), 0755) != 0) {
                error = "mkdir(" + cur + ") failed: " + std::strerror(errno);
                return false;
            }
            created_dirs.push_back(cur);
        }
        pos = slash + 1;
    }
    return true;
}

// Opens the immediate parent directory of `rel_path` relative to `repo_root_fd`
// step-by-step with O_DIRECTORY | O_NOFOLLOW to prevent parent symlink races.
bool open_parent_nofollow(int repo_root_fd,
                          const std::string& rel_path,
                          UniqueFd& parent_fd_out,
                          std::string& base_name_out,
                          std::string& error) {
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
        ssize_t n = ::read(fd.get(), buf.data(), buf.size());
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
        std::vector<char> buf(4096);
        const ssize_t n = ::readlinkat(parent_fd.get(), base_name.c_str(), buf.data(), buf.size());
        if (n < 0 || static_cast<std::size_t>(n) >= buf.size()) {
            error = "readlinkat(" + rel_path + ") failed";
            return false;
        }
        const std::string target(buf.data(), static_cast<std::size_t>(n));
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

    // 1. Re-verify evidence bundle integrity and optional/required signature.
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

    // 2. Load manifest.json and compute exact SHA-256 digest.
    std::string manifest_raw;
    std::string err;
    if (!read_file_nofollow(options.evidence_dir + "/manifest.json", manifest_raw, err)) {
        return fail(FailureState::EvidenceIntegrityFailure, err);
    }
    std::string manifest_sha256;
    if (!evidence::sha256_hex(manifest_raw, manifest_sha256, err)) {
        return fail(FailureState::EvidenceIntegrityFailure, err);
    }
    json::Value manifest;
    if (!json::parse(manifest_raw, manifest, err) || !manifest.is_object()) {
        return fail(FailureState::EvidenceIntegrityFailure, "invalid manifest.json");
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
                    "cannot promote run with run_status=" + run_status);
    }

    // 3. Load and verify approval bindings.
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

    // 4. Load verified candidate_changes.json payload.
    std::string cc_raw;
    if (!read_file_nofollow(options.evidence_dir + "/candidate_changes.json", cc_raw, err)) {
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

        if (!is_safe_repo_rel_path(op.path) ||
            (!op.old_path.empty() && !is_safe_repo_rel_path(op.old_path))) {
            return fail(FailureState::PromotionFailure,
                        "refusing unsafe path in candidate changes: " + op.path);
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
                if (!evidence::sha256_hex(op.symlink_target, sha, err) ||
                    sha != get_str(item, "content_sha256")) {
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
                if (!evidence::sha256_hex(op.content, sha, err) ||
                    sha != get_str(item, "content_sha256")) {
                    return fail(FailureState::EvidenceIntegrityFailure,
                                "file content SHA-256 mismatch for " + op.path);
                }
            }
        }
        ops.push_back(std::move(op));
    }

    // 5. Open target repository and verify HEAD + conflict-free affected paths.
    git::GitRepository repo;
    if (!git::GitRepository::open(options.repo_path, repo, err)) {
        return fail(FailureState::PromotionFailure, err);
    }
    std::string target_head;
    if (!repo.get_head_commit(target_head, err)) {
        return fail(FailureState::PromotionFailure, err);
    }
    if (target_head != baseline_oid) {
        return fail(FailureState::PromotionConflict,
                    "target repository HEAD (" + target_head +
                        ") does not match verified baseline (" + baseline_oid + ")");
    }

    UniqueFd repo_root_fd(::open(repo.root().c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!repo_root_fd) {
        return fail(FailureState::PromotionFailure,
                    "target repository root cannot be opened safely: " + std::string(std::strerror(errno)));
    }

    const std::size_t oid_len = baseline_oid.size();
    for (const auto& op : ops) {
        if (op.type == "added") {
            struct stat st{};
            const std::string full = repo.root() + "/" + op.path;
            if (::lstat(full.c_str(), &st) == 0) {
                return fail(FailureState::PromotionConflict,
                            "conflict: file already exists in target repo: " + op.path);
            }
        } else if (op.type == "renamed") {
            if (!verify_target_matches_baseline(repo_root_fd.get(), op.old_path,
                                                op.baseline_oid, op.baseline_mode, oid_len, err)) {
                return fail(FailureState::PromotionConflict, err);
            }
            struct stat st{};
            const std::string dst = repo.root() + "/" + op.path;
            if (::lstat(dst.c_str(), &st) == 0) {
                return fail(FailureState::PromotionConflict,
                            "conflict: rename destination already exists: " + op.path);
            }
        } else if (op.type == "copied") {
            struct stat st{};
            const std::string dst = repo.root() + "/" + op.path;
            if (::lstat(dst.c_str(), &st) == 0) {
                return fail(FailureState::PromotionConflict,
                            "conflict: copy destination already exists: " + op.path);
            }
        } else {
            if (!verify_target_matches_baseline(repo_root_fd.get(), op.path,
                                                op.baseline_oid, op.baseline_mode, oid_len, err)) {
                return fail(FailureState::PromotionConflict, err);
            }
        }
    }

    // 6. Backup all affected target paths before applying anything.
    std::vector<BackupEntry> backups;
    for (const auto& op : ops) {
        if (op.type == "renamed" && !op.old_path.empty()) {
            BackupEntry be;
            if (!capture_backup(repo.root() + "/" + op.old_path, be, err)) {
                return fail(FailureState::PromotionFailure, err);
            }
            backups.push_back(std::move(be));
        }
        BackupEntry be;
        if (!capture_backup(repo.root() + "/" + op.path, be, err)) {
            return fail(FailureState::PromotionFailure, err);
        }
        backups.push_back(std::move(be));
    }

    // 7. Apply atomically with full rollback on any error.
    std::vector<std::string> created_dirs;
    for (const auto& op : ops) {
        if (op.type == "renamed" && !op.old_path.empty()) {
            const std::string old_full = repo.root() + "/" + op.old_path;
            if (::unlink(old_full.c_str()) != 0) {
                err = "unlink(" + old_full + ") failed: " + std::strerror(errno);
                restore_backups(backups, created_dirs);
                out.rolled_back = true;
                return fail(FailureState::PromotionFailure, err);
            }
        }

        const std::string full = repo.root() + "/" + op.path;
        if (op.type == "deleted") {
            if (::unlink(full.c_str()) != 0) {
                err = "unlink(" + full + ") failed: " + std::strerror(errno);
                restore_backups(backups, created_dirs);
                out.rolled_back = true;
                return fail(FailureState::PromotionFailure, err);
            }
        } else {
            if (!ensure_dirs_tracked(repo.root(), op.path, created_dirs, err)) {
                restore_backups(backups, created_dirs);
                out.rolled_back = true;
                return fail(FailureState::PromotionFailure, err);
            }
            const bool wrote = op.is_symlink
                ? write_atomic_symlink(full, op.symlink_target, err)
                : write_atomic_regular(full, op.content, posix_mode_from_git(op.candidate_mode), err);
            if (!wrote) {
                restore_backups(backups, created_dirs);
                out.rolled_back = true;
                return fail(FailureState::PromotionFailure, err);
            }
        }
        out.applied_paths.push_back(op.path);
    }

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
