#include "safebox/lifecycle/snapshot.hpp"

#include "safebox/evidence/crypto.hpp"
#include "safebox/lifecycle/state.hpp"
#include "safebox/unique_fd.hpp"
#include "safebox/util/json.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace safebox::lifecycle {
namespace {

constexpr std::size_t kMaxSinglePromotableBytes = 8 * 1024 * 1024;
constexpr std::size_t kMaxTotalPromotableBytes = 32 * 1024 * 1024;

using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

std::string bytes_to_hex(const unsigned char* data, std::size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0x0F]);
        out.push_back(kHex[data[i] & 0x0F]);
    }
    return out;
}

void remove_recursive(const std::string& path) noexcept {
    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        // Ensure owner can traverse/delete even if candidate chmodded dirs.
        (void)::chmod(path.c_str(), 0700);
        DIR* dir = ::opendir(path.c_str());
        if (dir) {
            while (struct dirent* ent = ::readdir(dir)) {
                const std::string name = ent->d_name;
                if (name == "." || name == "..") continue;
                remove_recursive(path + "/" + name);
            }
            ::closedir(dir);
        }
        ::rmdir(path.c_str());
    } else {
        ::unlink(path.c_str());
    }
}

bool ensure_parent_dirs(const std::string& base_dir,
                        const std::string& rel_path,
                        std::string& error) {
    std::string cur = base_dir;
    std::size_t pos = 0;
    while (true) {
        const auto slash = rel_path.find('/', pos);
        if (slash == std::string::npos) break;
        const std::string seg = rel_path.substr(pos, slash - pos);
        cur += "/" + seg;
        struct stat st{};
        if (::lstat(cur.c_str(), &st) == 0) {
            if (S_ISLNK(st.st_mode)) {
                error = "refusing to traverse symlink parent directory: " + cur;
                return false;
            }
            if (!S_ISDIR(st.st_mode)) {
                // Replace conflicting non-directory if present (e.g., TypeChanged).
                if (::unlink(cur.c_str()) != 0) {
                    error = "failed to replace non-directory parent " + cur + ": " +
                            std::strerror(errno);
                    return false;
                }
                if (::mkdir(cur.c_str(), 0700) != 0) {
                    error = "mkdir(" + cur + ") failed: " + std::strerror(errno);
                    return false;
                }
            }
        } else {
            if (::mkdir(cur.c_str(), 0700) != 0 && errno != EEXIST) {
                error = "mkdir(" + cur + ") failed: " + std::strerror(errno);
                return false;
            }
        }
        pos = slash + 1;
    }
    return true;
}

bool write_regular_file_mode(const std::string& full_path,
                             const std::string& content,
                             mode_t mode,
                             std::string& error) {
    // Unlink first in case a symlink or read-only file sits at full_path.
    struct stat st{};
    if (::lstat(full_path.c_str(), &st) == 0) {
        if (S_ISDIR(st.st_mode)) {
            remove_recursive(full_path);
        } else {
            ::unlink(full_path.c_str());
        }
    }
    UniqueFd fd(::open(full_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (!fd) {
        error = "open(" + full_path + ") failed: " + std::strerror(errno);
        return false;
    }
    std::size_t off = 0;
    while (off < content.size()) {
        ssize_t n = ::write(fd.get(), content.data() + off, content.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            error = "write(" + full_path + ") failed: " + std::strerror(errno);
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    if (::fchmod(fd.get(), mode) != 0) {
        error = "fchmod(" + full_path + ") failed: " + std::strerror(errno);
        return false;
    }
    return true;
}

bool write_symlink_exact(const std::string& full_path,
                         const std::string& target,
                         std::string& error) {
    struct stat st{};
    if (::lstat(full_path.c_str(), &st) == 0) {
        if (S_ISDIR(st.st_mode)) {
            remove_recursive(full_path);
        } else {
            ::unlink(full_path.c_str());
        }
    }
    if (::symlink(target.c_str(), full_path.c_str()) != 0) {
        error = "symlink(" + full_path + ") failed: " + std::strerror(errno);
        return false;
    }
    return true;
}

bool read_file_nofollow(const std::string& full_path,
                        std::string& out,
                        std::size_t max_bytes,
                        std::string& error) {
    UniqueFd fd(::open(full_path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    if (!fd) {
        error = "open(" + full_path + ") failed: " + std::strerror(errno);
        return false;
    }
    struct stat st{};
    if (::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
        error = "not a regular file: " + full_path;
        return false;
    }
    out.clear();
    std::array<char, 8192> buf{};
    for (;;) {
        ssize_t n = ::read(fd.get(), buf.data(), buf.size());
        if (n > 0) {
            if (out.size() + static_cast<std::size_t>(n) > max_bytes) {
                error = "file exceeds max read size: " + full_path;
                return false;
            }
            out.append(buf.data(), static_cast<std::size_t>(n));
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            error = "read(" + full_path + ") failed: " + std::strerror(errno);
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

bool looks_binary(const std::string& data) noexcept {
    const std::size_t scan = std::min<std::size_t>(data.size(), 8192);
    for (std::size_t i = 0; i < scan; ++i) {
        if (data[i] == '\0') return true;
    }
    return false;
}

struct DirCloser {
    void operator()(DIR* d) const noexcept {
        if (d) ::closedir(d);
    }
};

bool walk_work_dir(const std::string& root_dir,
                   const std::string& rel_prefix,
                   std::map<std::string, struct stat>& out,
                   std::string& error) {
    const std::string dir_path = rel_prefix.empty() ? root_dir : root_dir + "/" + rel_prefix;
    DIR* dir = ::opendir(dir_path.c_str());
    if (!dir) {
        error = "opendir(" + dir_path + ") failed: " + std::strerror(errno);
        return false;
    }
    std::unique_ptr<DIR, DirCloser> guard(dir);
    while (struct dirent* ent = ::readdir(guard.get())) {
        const std::string name = ent->d_name;
        if (name == "." || name == "..") continue;
        const std::string rel = rel_prefix.empty() ? name : rel_prefix + "/" + name;
        const std::string full = root_dir + "/" + rel;
        struct stat st{};
        if (::lstat(full.c_str(), &st) != 0) {
            error = "lstat(" + full + ") failed: " + std::strerror(errno);
            return false;
        }
        if (S_ISDIR(st.st_mode)) {
            if (!walk_work_dir(root_dir, rel, out, error)) return false;
        } else if (S_ISREG(st.st_mode) || S_ISLNK(st.st_mode)) {
            out[rel] = st;
        } else {
            error = "unsupported special file type in candidate workspace: " + rel;
            return false;
        }
    }
    return true;
}

std::string mode_string_from_stat(const struct stat& st) {
    if (S_ISLNK(st.st_mode)) return "120000";
    if ((st.st_mode & 0111) != 0) return "100755";
    return "100644";
}

mode_t posix_mode_from_git_mode(const std::string& mode) noexcept {
    return (mode == "100755") ? 0755 : 0644;
}

bool materialize_baseline_tree(const git::GitRepository& repo,
                               const std::string& baseline_oid,
                               const std::string& work_dir,
                               std::string& error) {
    std::vector<git::TreeEntry> tree;
    if (!repo.list_tree(baseline_oid, tree, error)) {
        return false;
    }
    for (const auto& ent : tree) {
        if (ent.type != "blob") continue;
        if (!is_safe_repo_rel_path(ent.path)) {
            error = "unsafe path in baseline tree: " + ent.path;
            return false;
        }
        if (!ensure_parent_dirs(work_dir, ent.path, error)) {
            return false;
        }
        const std::string full = work_dir + "/" + ent.path;
        auto show = repo.run_git({"show", baseline_oid + ":" + ent.path}, 32 * 1024 * 1024);
        if (!show.ok) {
            error = "failed to read baseline blob " + ent.path + ": " + show.error_message;
            return false;
        }
        if (ent.mode == "120000") {
            if (!write_symlink_exact(full, show.stdout_data, error)) return false;
        } else if (ent.mode == "100644" || ent.mode == "100755") {
            if (!write_regular_file_mode(full, show.stdout_data,
                                         posix_mode_from_git_mode(ent.mode), error)) {
                return false;
            }
        } else {
            error = "unsupported baseline git mode " + ent.mode + " for " + ent.path;
            return false;
        }
    }
    return true;
}

}  // namespace

TempWorkspace::TempWorkspace(TempWorkspace&& other) noexcept
    : root_dir_(std::move(other.root_dir_)),
      work_dir_(std::move(other.work_dir_)) {
    other.root_dir_.clear();
    other.work_dir_.clear();
}

TempWorkspace& TempWorkspace::operator=(TempWorkspace&& other) noexcept {
    if (this != &other) {
        cleanup();
        root_dir_ = std::move(other.root_dir_);
        work_dir_ = std::move(other.work_dir_);
        other.root_dir_.clear();
        other.work_dir_.clear();
    }
    return *this;
}

bool TempWorkspace::create(const std::string& prefix, std::string& error) {
    cleanup();
    std::string tmpl = "/tmp/" + prefix + "-XXXXXX";
    char* created = ::mkdtemp(tmpl.data());
    if (!created) {
        error = std::string("mkdtemp failed: ") + std::strerror(errno);
        return false;
    }
    root_dir_ = created;
    if (::chmod(root_dir_.c_str(), 0700) != 0) {
        error = std::string("chmod workspace root failed: ") + std::strerror(errno);
        cleanup();
        return false;
    }
    work_dir_ = root_dir_ + "/work";
    if (::mkdir(work_dir_.c_str(), 0700) != 0) {
        error = std::string("mkdir work dir failed: ") + std::strerror(errno);
        cleanup();
        return false;
    }
    return true;
}

void TempWorkspace::cleanup() noexcept {
    if (!root_dir_.empty()) {
        remove_recursive(root_dir_);
        root_dir_.clear();
        work_dir_.clear();
    }
}

bool is_safe_repo_rel_path(const std::string& rel) noexcept {
    if (rel.empty() || rel.front() == '/' || rel.back() == '/') return false;
    if (rel.find('\0') != std::string::npos) return false;
    std::size_t pos = 0;
    while (pos < rel.size()) {
        const auto slash = rel.find('/', pos);
        const std::string_view seg = (slash == std::string::npos)
            ? std::string_view(rel).substr(pos)
            : std::string_view(rel).substr(pos, slash - pos);
        if (seg.empty() || seg == "." || seg == ".." || seg == ".git") return false;
        if (slash == std::string::npos) break;
        pos = slash + 1;
    }
    return true;
}

bool is_safe_symlink_target(const std::string& rel_path,
                            const std::string& target) noexcept {
    if (target.empty() || target.front() == '/') return false;
    if (target.find('\0') != std::string::npos) return false;

    std::vector<std::string_view> stack;
    // Push parent directory components of rel_path.
    std::size_t pos = 0;
    while (true) {
        const auto slash = rel_path.find('/', pos);
        if (slash == std::string::npos) break;
        const std::string_view seg(rel_path.data() + pos, slash - pos);
        if (!seg.empty() && seg != ".") stack.push_back(seg);
        pos = slash + 1;
    }
    // Walk target segments.
    pos = 0;
    while (pos <= target.size()) {
        const auto slash = target.find('/', pos);
        const std::string_view seg = (slash == std::string::npos)
            ? std::string_view(target).substr(pos)
            : std::string_view(target).substr(pos, slash - pos);
        if (!seg.empty() && seg != ".") {
            if (seg == "..") {
                if (stack.empty()) return false;  // Escapes repository root.
                stack.pop_back();
            } else if (seg == ".git" && stack.empty()) {
                return false;
            } else {
                stack.push_back(seg);
            }
        }
        if (slash == std::string::npos) break;
        pos = slash + 1;
    }
    return true;
}

bool compute_git_blob_oid(const std::string& content,
                          std::size_t expected_hex_len,
                          std::string& oid_out,
                          std::string& error) {
    const EVP_MD* md = (expected_hex_len == 64) ? EVP_sha256() : EVP_sha1();
    EvpMdCtxPtr ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx) {
        error = "EVP_MD_CTX_new failed";
        return false;
    }
    const std::string header = "blob " + std::to_string(content.size());
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    if (EVP_DigestInit_ex(ctx.get(), md, nullptr) != 1 ||
        EVP_DigestUpdate(ctx.get(), header.data(), header.size()) != 1 ||
        EVP_DigestUpdate(ctx.get(), "\0", 1) != 1 ||
        EVP_DigestUpdate(ctx.get(), content.data(), content.size()) != 1 ||
        EVP_DigestFinal_ex(ctx.get(), digest, &digest_len) != 1) {
        error = "OpenSSL git blob hash failed";
        return false;
    }
    oid_out = bytes_to_hex(digest, digest_len);
    return true;
}

bool compute_repo_fingerprint(const git::GitRepository& repo,
                              const std::string& baseline_ref,
                              RepoFingerprint& out,
                              std::string& error) {
    out = RepoFingerprint{};
    if (!repo.get_head_commit(out.head_oid, error)) return false;
    if (!repo.resolve_commit(baseline_ref, out.baseline_oid, error)) return false;

    std::vector<std::string> tracked;
    std::vector<std::string> untracked;
    if (!repo.list_tracked_files(tracked, error) ||
        !repo.list_untracked_files(untracked, error)) {
        return false;
    }
    std::set<std::string> all_paths(tracked.begin(), tracked.end());
    all_paths.insert(untracked.begin(), untracked.end());

    const std::size_t oid_len = out.baseline_oid.size();
    for (const auto& rel : all_paths) {
        if (!is_safe_repo_rel_path(rel)) continue;
        RepoFileFingerprint fp;
        const std::string full = repo.root() + "/" + rel;
        struct stat st{};
        if (::lstat(full.c_str(), &st) != 0) {
            if (errno == ENOENT) {
                fp.exists = false;
                out.files[rel] = std::move(fp);
                continue;
            }
            error = "lstat(" + full + ") failed: " + std::strerror(errno);
            return false;
        }
        fp.exists = true;
        fp.is_symlink = S_ISLNK(st.st_mode);
        fp.is_regular = S_ISREG(st.st_mode);
        fp.size_bytes = static_cast<std::uint64_t>(st.st_size);
        fp.mode = static_cast<std::uint32_t>(st.st_mode & 07777);
        fp.mtime_sec = static_cast<std::int64_t>(st.st_mtim.tv_sec);
        fp.mtime_nsec = static_cast<std::int64_t>(st.st_mtim.tv_nsec);
        if (fp.is_symlink) {
            if (!read_symlink_exact(full, fp.symlink_target, error)) return false;
            if (!compute_git_blob_oid(fp.symlink_target, oid_len, fp.oid, error)) return false;
        } else if (fp.is_regular) {
            std::string content;
            if (!read_file_nofollow(full, content, 64 * 1024 * 1024, error)) return false;
            if (!compute_git_blob_oid(content, oid_len, fp.oid, error)) return false;
        } else {
            error = "unsupported special file in repository: " + rel;
            return false;
        }
        out.files[rel] = std::move(fp);
    }
    return true;
}

bool create_baseline_workspace(const git::GitRepository& repo,
                               const std::string& baseline_ref,
                               TempWorkspace& ws_out,
                               std::string& baseline_oid_out,
                               std::string& head_oid_out,
                               std::string& error) {
    if (!repo.get_head_commit(head_oid_out, error)) return false;
    if (!repo.resolve_commit(baseline_ref, baseline_oid_out, error)) return false;
    if (!ws_out.create("safebox-ws", error)) return false;
    if (!materialize_baseline_tree(repo, baseline_oid_out, ws_out.work_dir(), error)) {
        ws_out.cleanup();
        return false;
    }
    return true;
}

bool create_snapshot_workspace(const git::GitRepository& repo,
                               const std::string& baseline_ref,
                               CandidateSnapshot& out,
                               std::string& error,
                               std::uint64_t pre_finalize_delay_ms) {
    out = CandidateSnapshot{};
    out.source_repo_root = repo.root();
    out.baseline_ref = baseline_ref;

    RepoFingerprint fp_before;
    if (!compute_repo_fingerprint(repo, baseline_ref, fp_before, error)) {
        return false;
    }

    if (!git::detect_change_set(repo, baseline_ref, out.change_set, error)) {
        return false;
    }
    out.head_oid = out.change_set.head_oid;
    out.baseline_oid = out.change_set.baseline_oid;

    if (!out.workspace.create("safebox-snap", error)) {
        return false;
    }
    if (!materialize_baseline_tree(repo, out.baseline_oid, out.workspace.work_dir(), error)) {
        out.workspace.cleanup();
        return false;
    }

    std::size_t total_payload_bytes = 0;

    for (const auto& ch : out.change_set.changes) {
        if (!is_safe_repo_rel_path(ch.path)) {
            error = "unsafe changed path in repository: " + ch.path;
            out.workspace.cleanup();
            return false;
        }
        if (!ch.old_path.empty() && !is_safe_repo_rel_path(ch.old_path)) {
            error = "unsafe old_path in repository: " + ch.old_path;
            out.workspace.cleanup();
            return false;
        }

        CapturedChange cc;
        cc.path = ch.path;
        cc.old_path = ch.old_path;
        cc.type = ch.type;
        cc.baseline_oid = ch.baseline_oid;
        cc.candidate_oid = ch.candidate_oid;
        cc.baseline_mode = ch.baseline_mode;
        cc.candidate_mode = ch.candidate_mode;
        cc.mode_changed = ch.mode_changed;
        cc.is_symlink = ch.is_symlink;
        cc.is_binary = ch.is_binary;
        cc.staged = ch.staged;
        cc.unstaged = ch.unstaged;
        cc.untracked = ch.untracked;

        if (ch.type == git::ChangeType::Renamed && !ch.old_path.empty()) {
            const std::string old_full = out.workspace.work_dir() + "/" + ch.old_path;
            ::unlink(old_full.c_str());
        }

        const std::string dst_full = out.workspace.work_dir() + "/" + ch.path;
        if (ch.type == git::ChangeType::Deleted) {
            ::unlink(dst_full.c_str());
            out.captured_changes.push_back(std::move(cc));
            continue;
        }

        const std::string src_full = repo.root() + "/" + ch.path;
        struct stat st{};
        if (::lstat(src_full.c_str(), &st) != 0) {
            // File vanished concurrently!
            error = "concurrent repository modification detected: file disappeared: " + ch.path;
            out.workspace.cleanup();
            return false;
        }
        if (!ensure_parent_dirs(out.workspace.work_dir(), ch.path, error)) {
            out.workspace.cleanup();
            return false;
        }
        if (S_ISLNK(st.st_mode)) {
            cc.is_symlink = true;
            cc.candidate_mode = "120000";
            if (!read_symlink_exact(src_full, cc.symlink_target, error)) {
                out.workspace.cleanup();
                return false;
            }
            if (!evidence::sha256_hex(cc.symlink_target, cc.content_sha256, error)) {
                out.workspace.cleanup();
                return false;
            }
            if (!write_symlink_exact(dst_full, cc.symlink_target, error)) {
                out.workspace.cleanup();
                return false;
            }
            cc.content_included = true;
        } else if (S_ISREG(st.st_mode)) {
            cc.is_symlink = false;
            cc.candidate_mode = ((st.st_mode & 0111) != 0) ? "100755" : "100644";
            std::string content;
            if (!read_file_nofollow(src_full, content, 64 * 1024 * 1024, error)) {
                out.workspace.cleanup();
                return false;
            }
            if (!evidence::sha256_hex(content, cc.content_sha256, error)) {
                out.workspace.cleanup();
                return false;
            }
            if (!write_regular_file_mode(dst_full, content,
                                         posix_mode_from_git_mode(cc.candidate_mode), error)) {
                out.workspace.cleanup();
                return false;
            }
            if (content.size() <= kMaxSinglePromotableBytes &&
                total_payload_bytes + content.size() <= kMaxTotalPromotableBytes) {
                cc.raw_content = std::move(content);
                cc.content_included = true;
                total_payload_bytes += cc.raw_content.size();
            } else {
                out.promotable = false;
                out.non_promotable_reason = "candidate payload exceeds promotable artifact size limit";
            }
        } else {
            error = "unsupported special file in working tree: " + ch.path;
            out.workspace.cleanup();
            return false;
        }
        out.captured_changes.push_back(std::move(cc));
    }

    if (pre_finalize_delay_ms > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(pre_finalize_delay_ms));
    }

    // Detect concurrent repository modifications during snapshot capture!
    RepoFingerprint fp_after;
    if (!compute_repo_fingerprint(repo, baseline_ref, fp_after, error)) {
        out.workspace.cleanup();
        return false;
    }
    if (fp_before != fp_after) {
        error = "concurrent repository modification detected during snapshot creation";
        out.workspace.cleanup();
        return false;
    }

    if (!compute_candidate_id(out.baseline_oid, out.change_set, out.candidate_id, error)) {
        out.workspace.cleanup();
        return false;
    }
    return true;
}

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
                               std::string& error) {
    cs_out = git::ChangeSet{};
    cs_out.repo_root = work_dir;
    cs_out.baseline_ref = baseline_ref;
    cs_out.baseline_oid = baseline_oid;
    cs_out.head_oid = head_oid;
    captured_out.clear();
    promotable_out = true;
    non_promotable_reason_out.clear();

    if (!repo.list_tree(baseline_oid, cs_out.baseline_tree, error)) {
        return false;
    }
    std::map<std::string, git::TreeEntry> base_map;
    for (const auto& ent : cs_out.baseline_tree) {
        if (ent.type == "blob") {
            base_map[ent.path] = ent;
        }
    }

    std::map<std::string, struct stat> ws_files;
    if (!walk_work_dir(work_dir, "", ws_files, error)) {
        return false;
    }

    const std::size_t oid_len = baseline_oid.size();
    std::size_t total_payload_bytes = 0;

    // 1. Check all files currently present in candidate workspace.
    for (const auto& [rel, st] : ws_files) {
        if (!is_safe_repo_rel_path(rel)) {
            error = "unsafe path produced in candidate workspace: " + rel;
            return false;
        }
        cs_out.working_files.push_back(rel);

        const std::string full = work_dir + "/" + rel;
        const std::string cand_mode = mode_string_from_stat(st);
        std::string cand_oid;
        std::string content_sha256;
        std::string raw_content;
        std::string symlink_target;
        bool is_symlink = S_ISLNK(st.st_mode);
        bool is_binary = false;

        if (is_symlink) {
            if (!read_symlink_exact(full, symlink_target, error)) return false;
            if (!compute_git_blob_oid(symlink_target, oid_len, cand_oid, error)) return false;
            if (!evidence::sha256_hex(symlink_target, content_sha256, error)) return false;
        } else {
            if (!read_file_nofollow(full, raw_content, 64 * 1024 * 1024, error)) return false;
            is_binary = looks_binary(raw_content);
            if (!compute_git_blob_oid(raw_content, oid_len, cand_oid, error)) return false;
            if (!evidence::sha256_hex(raw_content, content_sha256, error)) return false;
        }

        auto bit = base_map.find(rel);
        if (bit == base_map.end()) {
            git::FileChange fc;
            fc.path = rel;
            fc.type = git::ChangeType::Added;
            fc.candidate_oid = cand_oid;
            fc.candidate_mode = cand_mode;
            fc.is_symlink = is_symlink;
            fc.is_binary = is_binary;
            fc.untracked = true;
            fc.candidate_size_bytes = static_cast<std::uint64_t>(st.st_size);
            cs_out.changes.push_back(fc);

            CapturedChange cc;
            cc.path = rel;
            cc.type = fc.type;
            cc.candidate_oid = cand_oid;
            cc.candidate_mode = cand_mode;
            cc.is_symlink = is_symlink;
            cc.is_binary = is_binary;
            cc.untracked = true;
            cc.content_sha256 = content_sha256;
            cc.symlink_target = symlink_target;
            if (is_symlink) {
                cc.content_included = true;
            } else if (raw_content.size() <= kMaxSinglePromotableBytes &&
                       total_payload_bytes + raw_content.size() <= kMaxTotalPromotableBytes) {
                cc.raw_content = std::move(raw_content);
                cc.content_included = true;
                total_payload_bytes += cc.raw_content.size();
            } else {
                promotable_out = false;
                non_promotable_reason_out = "candidate payload exceeds promotable artifact size limit";
            }
            captured_out.push_back(std::move(cc));
        } else {
            const auto& base_ent = bit->second;
            const bool oid_changed = (cand_oid != base_ent.oid);
            const bool mode_changed = (cand_mode != base_ent.mode);
            if (oid_changed || mode_changed) {
                git::FileChange fc;
                fc.path = rel;
                const bool type_changed = ((cand_mode == "120000") != (base_ent.mode == "120000"));
                fc.type = type_changed ? git::ChangeType::TypeChanged : git::ChangeType::Modified;
                fc.baseline_oid = base_ent.oid;
                fc.candidate_oid = cand_oid;
                fc.baseline_mode = base_ent.mode;
                fc.candidate_mode = cand_mode;
                fc.mode_changed = mode_changed;
                fc.is_symlink = is_symlink || (base_ent.mode == "120000");
                fc.is_binary = is_binary;
                fc.unstaged = true;
                fc.candidate_size_bytes = static_cast<std::uint64_t>(st.st_size);
                cs_out.changes.push_back(fc);

                CapturedChange cc;
                cc.path = rel;
                cc.type = fc.type;
                cc.baseline_oid = base_ent.oid;
                cc.candidate_oid = cand_oid;
                cc.baseline_mode = base_ent.mode;
                cc.candidate_mode = cand_mode;
                cc.mode_changed = mode_changed;
                cc.is_symlink = is_symlink;
                cc.is_binary = is_binary;
                cc.unstaged = true;
                cc.content_sha256 = content_sha256;
                cc.symlink_target = symlink_target;
                if (is_symlink) {
                    cc.content_included = true;
                } else if (raw_content.size() <= kMaxSinglePromotableBytes &&
                           total_payload_bytes + raw_content.size() <= kMaxTotalPromotableBytes) {
                    cc.raw_content = std::move(raw_content);
                    cc.content_included = true;
                    total_payload_bytes += cc.raw_content.size();
                } else {
                    promotable_out = false;
                    non_promotable_reason_out = "candidate payload exceeds promotable artifact size limit";
                }
                captured_out.push_back(std::move(cc));
            }
        }
    }

    // 2. Check for files deleted from baseline.
    for (const auto& [rel, base_ent] : base_map) {
        if (ws_files.count(rel) > 0) continue;
        git::FileChange fc;
        fc.path = rel;
        fc.type = git::ChangeType::Deleted;
        fc.baseline_oid = base_ent.oid;
        fc.baseline_mode = base_ent.mode;
        fc.is_symlink = (base_ent.mode == "120000");
        fc.unstaged = true;
        cs_out.changes.push_back(fc);

        CapturedChange cc;
        cc.path = rel;
        cc.type = fc.type;
        cc.baseline_oid = base_ent.oid;
        cc.baseline_mode = base_ent.mode;
        cc.is_symlink = fc.is_symlink;
        cc.unstaged = true;
        captured_out.push_back(std::move(cc));
    }

    std::sort(cs_out.changes.begin(), cs_out.changes.end(),
              [](const auto& a, const auto& b) { return a.path < b.path; });
    std::sort(captured_out.begin(), captured_out.end(),
              [](const auto& a, const auto& b) { return a.path < b.path; });
    std::sort(cs_out.working_files.begin(), cs_out.working_files.end());

    return compute_candidate_id(baseline_oid, cs_out, candidate_id_out, error);
}

std::string serialize_candidate_changes_json(const std::string& baseline_oid,
                                             const std::string& candidate_id,
                                             bool promotable,
                                             const std::string& non_promotable_reason,
                                             const std::vector<CapturedChange>& changes) {
    std::vector<json::Value> items;
    items.reserve(changes.size());
    for (const auto& cc : changes) {
        std::map<std::string, json::Value> obj{
            {"path", json::Value::make_string(cc.path)},
            {"old_path", json::Value::make_string(cc.old_path)},
            {"type", json::Value::make_string(git::change_type_name(cc.type))},
            {"baseline_oid", json::Value::make_string(cc.baseline_oid)},
            {"candidate_oid", json::Value::make_string(cc.candidate_oid)},
            {"baseline_mode", json::Value::make_string(cc.baseline_mode)},
            {"candidate_mode", json::Value::make_string(cc.candidate_mode)},
            {"mode_changed", json::Value::make_bool(cc.mode_changed)},
            {"is_symlink", json::Value::make_bool(cc.is_symlink)},
            {"is_binary", json::Value::make_bool(cc.is_binary)},
            {"staged", json::Value::make_bool(cc.staged)},
            {"unstaged", json::Value::make_bool(cc.unstaged)},
            {"untracked", json::Value::make_bool(cc.untracked)},
            {"content_sha256", json::Value::make_string(cc.content_sha256)},
            {"content_included", json::Value::make_bool(cc.content_included)},
        };
        if (cc.type != git::ChangeType::Deleted) {
            if (cc.is_symlink) {
                obj["symlink_target"] = json::Value::make_string(cc.symlink_target);
            } else if (cc.content_included) {
                obj["content_base64"] = json::Value::make_string(
                    evidence::base64_encode_bytes(cc.raw_content));
            }
        }
        items.push_back(json::Value::make_object(std::move(obj)));
    }
    const auto root = json::Value::make_object({
        {"schema_version", json::Value::make_string("1.0")},
        {"baseline_oid", json::Value::make_string(baseline_oid)},
        {"candidate_id", json::Value::make_string(candidate_id)},
        {"promotable", json::Value::make_bool(promotable)},
        {"non_promotable_reason", json::Value::make_string(non_promotable_reason)},
        {"changes", json::Value::make_array(std::move(items))},
    });
    return json::serialize(root, true);
}

}  // namespace safebox::lifecycle
