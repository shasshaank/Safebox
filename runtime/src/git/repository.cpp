#include "safebox/git/repository.hpp"

#include "safebox/process_launcher.hpp"
#include "safebox/unique_fd.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace safebox::git {
namespace {

constexpr const char* kGitExecutable = "/usr/bin/git";
constexpr std::size_t kBinaryProbeBytes = 8192;

std::string trim_trailing_newline(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) {
        s.pop_back();
    }
    return s;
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

std::vector<std::string> hardened_git_env() {
    return {
        "PATH=/usr/local/bin:/usr/bin:/bin",
        "LC_ALL=C",
        "HOME=/nonexistent",
        "GIT_CONFIG_NOSYSTEM=1",
        "GIT_CONFIG_GLOBAL=/dev/null",
        "GIT_TERMINAL_PROMPT=0",
        "GIT_OPTIONAL_LOCKS=0",
        "GIT_PAGER=cat",
        "GIT_ATTR_NOSYSTEM=1",
    };
}

LaunchResult exec_git_raw(const std::vector<std::string>& full_args,
                          std::size_t max_output_bytes) {
    LaunchConfig cfg;
    cfg.executable = kGitExecutable;
    cfg.args = full_args;
    cfg.env = hardened_git_env();
    cfg.timeout = std::chrono::milliseconds(10000);
    cfg.max_output_bytes = max_output_bytes;
    return run_process(cfg);
}

constexpr const char* kEmptyTreeSha1 = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
constexpr const char* kEmptyTreeSha256 =
    "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321";

std::vector<std::string> hardened_prefix_args(const std::string& repo_path,
                                              const std::string& empty_tree_oid = "",
                                              const std::vector<std::string>& disabled_keys = {}) {
    std::vector<std::string> args = {
        "--no-optional-locks",
    };
    if (!empty_tree_oid.empty()) {
        args.emplace_back("--attr-source=" + empty_tree_oid);
    }
    args.insert(args.end(), {
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.fsmonitor=false",
        "-c", "core.pager=cat",
        "-c", "core.editor=false",
        "-c", "core.askPass=/bin/false",
        "-c", "core.sshCommand=/bin/false",
        "-c", "core.quotePath=false",
        "-c", "core.attributesFile=/dev/null",
        "-c", "diff.external=",
        "-c", "diff.renames=true",
        "-c", "protocol.file.allow=never",
    });
    for (const auto& key : disabled_keys) {
        args.emplace_back("-c");
        args.emplace_back(key + "=");
    }
    args.emplace_back("-C");
    args.emplace_back(repo_path);
    return args;
}

bool is_binary_file(const std::string& abs_path) noexcept {
    UniqueFd fd(::open(abs_path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    if (!fd) {
        return false;
    }
    std::array<char, kBinaryProbeBytes> buf{};
    ssize_t n = ::read(fd.get(), buf.data(), buf.size());
    if (n <= 0) {
        return false;
    }
    return std::memchr(buf.data(), '\0', static_cast<std::size_t>(n)) != nullptr;
}

}  // namespace

bool GitRepository::open(const std::string& path, GitRepository& out, std::string& error) {
    if (path.empty()) {
        error = "repository path must not be empty";
        return false;
    }
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
        error = "repository path does not exist or is not a directory: " + path;
        return false;
    }

    auto args = hardened_prefix_args(path);
    args.emplace_back("rev-parse");
    args.emplace_back("--show-toplevel");
    LaunchResult res = exec_git_raw(args, 64 * 1024);
    if (!res.ok() || res.timed_out || res.stdout_truncated || !res.exited || res.exit_code != 0) {
        error = "not a readable Git repository: " + path +
                (res.stderr_data.empty() ? "" : " (" + trim_trailing_newline(res.stderr_data) + ")");
        return false;
    }
    const std::string top = trim_trailing_newline(res.stdout_data);
    if (top.empty()) {
        error = "git rev-parse returned empty repository root";
        return false;
    }

    // Detect object format so --attr-source points to the empty tree (ignoring
    // committed and working-tree .gitattributes).
    std::string empty_tree = kEmptyTreeSha1;
    {
        auto fmt_args = hardened_prefix_args(top);
        fmt_args.emplace_back("rev-parse");
        fmt_args.emplace_back("--show-object-format");
        LaunchResult fmt_res = exec_git_raw(fmt_args, 4096);
        if (fmt_res.ok() && fmt_res.exited && fmt_res.exit_code == 0) {
            const std::string fmt = trim_trailing_newline(fmt_res.stdout_data);
            if (fmt == "sha256") {
                empty_tree = kEmptyTreeSha256;
            }
        }
    }

    // Read-only enumeration of any repo-local executable driver config keys
    // (filter.*, diff.*, merge.*, etc.) so we neutralize them explicitly on
    // every subsequent git invocation — even if .git/info/attributes references them.
    std::vector<std::string> disabled_keys;
    {
        auto cfg_args = hardened_prefix_args(top);
        cfg_args.insert(cfg_args.end(), {
            "config", "--local", "-z", "--name-only", "--get-regexp",
            "^(filter\\..*\\.(clean|smudge|process)|diff\\..*\\.(command|textconv)|core\\.(sshcommand|gitproxy|askpass))$",
        });
        LaunchResult cfg_res = exec_git_raw(cfg_args, 256 * 1024);
        if (cfg_res.ok() && cfg_res.exited && cfg_res.exit_code == 0) {
            for (auto& key : split_nul(cfg_res.stdout_data)) {
                if (!key.empty()) {
                    disabled_keys.push_back(std::move(key));
                }
            }
        }
    }

    out = GitRepository(top, std::move(empty_tree), std::move(disabled_keys));
    return true;
}

GitCommandResult GitRepository::run_git(const std::vector<std::string>& args,
                                        std::size_t max_output_bytes) const {
    GitCommandResult out;
    auto full_args = hardened_prefix_args(root_, empty_tree_oid_, disabled_config_keys_);
    full_args.insert(full_args.end(), args.begin(), args.end());
    LaunchResult res = exec_git_raw(full_args, max_output_bytes);
    if (!res.ok()) {
        out.error_message = res.error_message;
        return out;
    }
    if (res.timed_out) {
        out.error_message = "git command timed out";
        return out;
    }
    if (res.stdout_truncated || res.stderr_truncated) {
        out.error_message = "git command output exceeded maximum buffer limit";
        return out;
    }
    out.exit_code = res.exit_code;
    out.stdout_data = std::move(res.stdout_data);
    out.stderr_data = std::move(res.stderr_data);
    out.ok = res.exited && res.exit_code == 0;
    if (!out.ok && out.error_message.empty()) {
        out.error_message = trim_trailing_newline(out.stderr_data);
    }
    return out;
}

bool GitRepository::resolve_commit(const std::string& ref,
                                   std::string& oid_out,
                                   std::string& error) const {
    if (ref.empty() || ref.front() == '-') {
        error = "invalid git reference: " + ref;
        return false;
    }
    const std::string commit_expr = ref + "^{commit}";
    GitCommandResult res = run_git({"rev-parse", "--verify", "--end-of-options", commit_expr});
    if (!res.ok) {
        error = "failed to resolve baseline ref '" + ref + "': " + res.error_message;
        return false;
    }
    oid_out = trim_trailing_newline(res.stdout_data);
    if (oid_out.size() < 40) {
        error = "unexpected commit OID returned for ref '" + ref + "'";
        return false;
    }
    return true;
}

bool GitRepository::get_head_commit(std::string& oid_out, std::string& error) const {
    oid_out.clear();
    GitCommandResult res = run_git({"rev-parse", "--verify", "--quiet", "HEAD^{commit}"});
    if (!res.ok) {
        // Distinguish unborn HEAD (exit 1, no stderr) from real errors.
        if (res.exit_code == 1 && res.stderr_data.empty()) {
            return true;
        }
        error = "failed to read HEAD commit: " + res.error_message;
        return false;
    }
    oid_out = trim_trailing_newline(res.stdout_data);
    return true;
}

bool GitRepository::list_tree(const std::string& commit_oid,
                              std::vector<TreeEntry>& out,
                              std::string& error) const {
    out.clear();
    if (commit_oid.empty() || commit_oid.front() == '-') {
        error = "invalid commit OID for ls-tree";
        return false;
    }
    GitCommandResult res = run_git({"ls-tree", "-r", "-z", commit_oid});
    if (!res.ok) {
        error = "git ls-tree failed: " + res.error_message;
        return false;
    }
    for (const auto& rec : split_nul(res.stdout_data)) {
        if (rec.empty()) continue;
        const std::size_t tab = rec.find('\t');
        if (tab == std::string::npos) continue;
        const std::string meta = rec.substr(0, tab);
        const std::string path = rec.substr(tab + 1);
        const std::size_t sp1 = meta.find(' ');
        const std::size_t sp2 = (sp1 == std::string::npos) ? std::string::npos : meta.find(' ', sp1 + 1);
        if (sp1 == std::string::npos || sp2 == std::string::npos) continue;
        TreeEntry entry;
        entry.mode = meta.substr(0, sp1);
        entry.type = meta.substr(sp1 + 1, sp2 - sp1 - 1);
        entry.oid = meta.substr(sp2 + 1);
        entry.path = path;
        out.push_back(std::move(entry));
    }
    std::sort(out.begin(), out.end(), [](const TreeEntry& a, const TreeEntry& b) {
        return a.path < b.path;
    });
    return true;
}

bool GitRepository::list_tracked_files(std::vector<std::string>& out, std::string& error) const {
    out.clear();
    GitCommandResult res = run_git({"ls-files", "-z"});
    if (!res.ok) {
        error = "git ls-files failed: " + res.error_message;
        return false;
    }
    for (auto& p : split_nul(res.stdout_data)) {
        if (!p.empty()) {
            out.push_back(std::move(p));
        }
    }
    std::sort(out.begin(), out.end());
    return true;
}

bool GitRepository::list_untracked_files(std::vector<std::string>& out, std::string& error) const {
    out.clear();
    GitCommandResult res = run_git({"ls-files", "--others", "--exclude-standard", "-z"});
    if (!res.ok) {
        error = "git ls-files --others failed: " + res.error_message;
        return false;
    }
    for (auto& p : split_nul(res.stdout_data)) {
        if (!p.empty()) {
            out.push_back(std::move(p));
        }
    }
    std::sort(out.begin(), out.end());
    return true;
}

bool GitRepository::inspect_working_file(const std::string& rel_path,
                                         WorkingFileInfo& info,
                                         std::string& error) const {
    info = WorkingFileInfo{};
    if (rel_path.empty() || rel_path.front() == '/' ||
        rel_path.find('\0') != std::string::npos) {
        error = "invalid working file path";
        return false;
    }
    // Reject '..' traversal segments.
    for (std::size_t pos = 0; pos < rel_path.size();) {
        const auto slash = rel_path.find('/', pos);
        const std::string_view seg = (slash == std::string::npos)
            ? std::string_view(rel_path).substr(pos)
            : std::string_view(rel_path).substr(pos, slash - pos);
        if (seg == "..") {
            error = "refusing traversal segment in working file path: " + rel_path;
            return false;
        }
        if (slash == std::string::npos) break;
        pos = slash + 1;
    }
    const std::string abs_path = root_ + "/" + rel_path;
    struct stat st{};
    if (::lstat(abs_path.c_str(), &st) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            info.exists = false;
            return true;
        }
        error = "lstat failed for " + rel_path + ": " + std::strerror(errno);
        return false;
    }

    info.exists = true;
    info.size_bytes = static_cast<std::uint64_t>(st.st_size);
    if (S_ISLNK(st.st_mode)) {
        info.is_symlink = true;
        info.mode = "120000";
        // Do not follow symlinks; leave oid populated from git diff if available.
        return true;
    }
    if (S_ISREG(st.st_mode)) {
        info.is_regular = true;
        info.mode = (st.st_mode & S_IXUSR) ? "100755" : "100644";
        info.is_binary = is_binary_file(abs_path);

        // --no-filters ensures clean/smudge filters configured by the repo never run.
        GitCommandResult res = run_git({"hash-object", "--no-filters", "--", rel_path});
        if (!res.ok) {
            error = "git hash-object failed for " + rel_path + ": " + res.error_message;
            return false;
        }
        info.oid = trim_trailing_newline(res.stdout_data);
        return true;
    }
    return true;
}

}  // namespace safebox::git
