#include "safebox/resources.hpp"

#include "safebox/unique_fd.hpp"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstring>
#include <sstream>
#include <string>
#include <string_view>

namespace safebox {
namespace {

constexpr unsigned long kCgroup2SuperMagic = 0x63677270UL;
constexpr const char* kCgroupRoot = "/sys/fs/cgroup";

std::atomic<std::uint64_t> g_cgroup_seq{0};

std::string format_errno(const std::string& context, int err) {
    return context + ": " + std::strerror(err) + " (errno=" + std::to_string(err) + ")";
}

bool read_small_file(const std::string& path, std::string& out) {
    out.clear();
    UniqueFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (!fd) {
        return false;
    }
    char buf[4096];
    for (;;) {
        ssize_t n = ::read(fd.get(), buf, sizeof(buf));
        if (n > 0) {
            out.append(buf, static_cast<std::size_t>(n));
            if (out.size() > 65536) {
                break;
            }
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
    return true;
}

std::string trim_whitespace(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\n' || s.front() == '\r')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\n' || s.back() == '\r')) {
        s.remove_suffix(1);
    }
    return std::string(s);
}

bool write_cgroup_file(const std::string& path, const std::string& content, std::string& error) {
    UniqueFd fd(::open(path.c_str(), O_WRONLY | O_CLOEXEC));
    if (!fd) {
        error = format_errno("open(" + path + ")", errno);
        return false;
    }
    std::size_t offset = 0;
    while (offset < content.size()) {
        ssize_t n = ::write(fd.get(), content.data() + offset, content.size() - offset);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            error = format_errno("write(" + path + ")", errno);
            return false;
        }
        offset += static_cast<std::size_t>(n);
    }
    return true;
}

bool file_exists(const std::string& path) noexcept {
    struct stat st{};
    return ::stat(path.c_str(), &st) == 0;
}

bool has_token(std::string_view haystack, std::string_view needle) noexcept {
    std::size_t pos = 0;
    while (pos < haystack.size()) {
        while (pos < haystack.size() && (haystack[pos] == ' ' || haystack[pos] == '\n' || haystack[pos] == '\t')) {
            ++pos;
        }
        std::size_t end = pos;
        while (end < haystack.size() && haystack[end] != ' ' && haystack[end] != '\n' && haystack[end] != '\t') {
            ++end;
        }
        if (haystack.substr(pos, end - pos) == needle) {
            return true;
        }
        pos = end;
    }
    return false;
}

bool parse_kv_u64(const std::string& text, std::string_view key, std::uint64_t& value_out) {
    std::istringstream iss(text);
    std::string k;
    std::uint64_t v = 0;
    while (iss >> k >> v) {
        if (k == key) {
            value_out = v;
            return true;
        }
    }
    return false;
}

bool parse_single_u64(const std::string& text, std::uint64_t& value_out) {
    std::istringstream iss(trim_whitespace(text));
    std::uint64_t v = 0;
    if (iss >> v) {
        value_out = v;
        return true;
    }
    return false;
}

bool is_cgroup_v2_mounted() noexcept {
    struct statfs fs{};
    if (::statfs(kCgroupRoot, &fs) != 0) {
        return false;
    }
    return static_cast<unsigned long>(fs.f_type) == kCgroup2SuperMagic;
}

std::string parent_dir(const std::string& path) {
    auto slash = path.rfind('/');
    if (slash == std::string::npos || slash == 0) {
        return "/";
    }
    return path.substr(0, slash);
}

bool is_usable_delegated_parent(const std::string& dir, std::string& subtree_controllers_out) {
    if (::access(dir.c_str(), W_OK | X_OK) != 0) {
        return false;
    }
    std::string subtree;
    if (!read_small_file(dir + "/cgroup.subtree_control", subtree)) {
        return false;
    }
    subtree = trim_whitespace(subtree);
    if (subtree.empty()) {
        return false;
    }
    subtree_controllers_out = std::move(subtree);
    return true;
}

bool set_hard_rlimit(int resource, std::uint64_t limit, int& err_out) noexcept {
    struct rlimit rl{};
    rl.rlim_cur = static_cast<rlim_t>(limit);
    rl.rlim_max = static_cast<rlim_t>(limit);
    if (::setrlimit(resource, &rl) != 0) {
        err_out = errno;
        return false;
    }
    return true;
}

}  // namespace

const char* limit_state_name(LimitState state) noexcept {
    switch (state) {
        case LimitState::NotRequested: return "not_requested";
        case LimitState::Applied: return "applied";
        case LimitState::Unsupported: return "unsupported";
        case LimitState::Unavailable: return "unavailable";
        case LimitState::Failed: return "failed";
    }
    return "unknown";
}

bool validate_resource_policy(const ResourcePolicy& policy, std::string& error) {
    if (!policy.cgroup_parent.empty()) {
        if (policy.cgroup_parent.front() != '/' ||
            policy.cgroup_parent.rfind(kCgroupRoot, 0) != 0) {
            error = "cgroup_parent must be an absolute path under /sys/fs/cgroup";
            return false;
        }
    }
    if (policy.cpu_quota_us.has_value()) {
        if (*policy.cpu_quota_us == 0) {
            error = "cpu_quota_us must be positive";
            return false;
        }
        if (policy.cpu_period_us == 0) {
            error = "cpu_period_us must be positive";
            return false;
        }
    }
    if (policy.memory_bytes.has_value() && *policy.memory_bytes == 0) {
        error = "memory_bytes must be positive";
        return false;
    }
    if (policy.max_pids.has_value() && *policy.max_pids == 0) {
        error = "max_pids must be positive";
        return false;
    }
    if (policy.cpu_seconds.has_value() && *policy.cpu_seconds == 0) {
        error = "cpu_seconds must be positive";
        return false;
    }
    if (policy.address_space_bytes.has_value() && *policy.address_space_bytes == 0) {
        error = "address_space_bytes must be positive";
        return false;
    }
    if (policy.rlimit_nproc.has_value() && *policy.rlimit_nproc == 0) {
        error = "rlimit_nproc must be positive";
        return false;
    }
    if (policy.max_open_files.has_value() && *policy.max_open_files == 0) {
        error = "max_open_files must be positive";
        return false;
    }
    if (policy.max_file_size_bytes.has_value() && *policy.max_file_size_bytes == 0) {
        error = "max_file_size_bytes must be positive";
        return false;
    }
    return true;
}

bool apply_rlimits(const RlimitSpecRaw& spec,
                   std::uint8_t& applied_mask,
                   int& errno_out) noexcept {
    applied_mask = 0;
    errno_out = 0;

    auto apply_one = [&](bool enabled, int res, std::uint64_t val, std::uint8_t bit) -> bool {
        if (!enabled) {
            return true;
        }
        int err = 0;
        if (!set_hard_rlimit(res, val, err)) {
            if (errno_out == 0) {
                errno_out = err;
            }
            return !spec.require_all;
        }
        applied_mask = static_cast<std::uint8_t>(applied_mask | bit);
        return true;
    };

    // Order matters: apply RLIMIT_NOFILE last among non-CPU limits (though
    // all setup FDs are already open), and RLIMIT_CORE/FSIZE/AS/NPROC/CPU.
    if (!apply_one(spec.set_core, RLIMIT_CORE, spec.core_bytes, kRlimitBitCore)) return false;
    if (!apply_one(spec.set_fsize, RLIMIT_FSIZE, spec.fsize_bytes, kRlimitBitFsize)) return false;
    if (!apply_one(spec.set_as, RLIMIT_AS, spec.as_bytes, kRlimitBitAs)) return false;
    if (!apply_one(spec.set_nproc, RLIMIT_NPROC, spec.nproc, kRlimitBitNproc)) return false;
    if (!apply_one(spec.set_cpu, RLIMIT_CPU, spec.cpu_seconds, kRlimitBitCpu)) return false;
    if (!apply_one(spec.set_nofile, RLIMIT_NOFILE, spec.nofile, kRlimitBitNofile)) return false;
    return true;
}

void probe_cgroup_v2(std::string_view explicit_parent, ResourceEnforcementStatus& status) {
    status.cgroup_v2_mounted = is_cgroup_v2_mounted();
    if (!status.cgroup_v2_mounted) {
        status.cgroup_delegated = false;
        status.cgroup_unavailable_reason = "cgroups v2 is not mounted at /sys/fs/cgroup";
        return;
    }

    if (!explicit_parent.empty()) {
        std::string dir(explicit_parent);
        std::string subtree;
        if (is_usable_delegated_parent(dir, subtree)) {
            status.cgroup_delegated = true;
            status.cgroup_parent = dir;
            status.cgroup_controllers = subtree;
        } else {
            status.cgroup_delegated = false;
            status.cgroup_parent = dir;
            status.cgroup_unavailable_reason =
                "explicit cgroup_parent is not writable or has no enabled subtree_control controllers";
        }
        return;
    }

    std::string proc_cg;
    if (!read_small_file("/proc/self/cgroup", proc_cg)) {
        status.cgroup_delegated = false;
        status.cgroup_unavailable_reason = "failed to read /proc/self/cgroup";
        return;
    }

    std::string rel;
    std::istringstream iss(proc_cg);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.rfind("0::", 0) == 0) {
            rel = line.substr(3);
            break;
        }
    }
    if (rel.empty()) {
        status.cgroup_delegated = false;
        status.cgroup_unavailable_reason = "process is not in a unified cgroups v2 hierarchy";
        return;
    }

    std::string current = std::string(kCgroupRoot) + rel;
    for (;;) {
        std::string subtree;
        if (is_usable_delegated_parent(current, subtree)) {
            status.cgroup_delegated = true;
            status.cgroup_parent = current;
            status.cgroup_controllers = subtree;
            return;
        }
        if (current == kCgroupRoot) {
            break;
        }
        current = parent_dir(current);
    }

    status.cgroup_delegated = false;
    status.cgroup_unavailable_reason =
        "no writable delegated cgroup v2 ancestor with enabled subtree_control controllers";
}

CgroupScope::~CgroupScope() noexcept {
    if (active_ && !cleaned_up_) {
        ResourceEnforcementStatus ignored;
        kill_all(ignored);
        collect_telemetry_and_cleanup(ignored);
    }
}

bool CgroupScope::setup(const ResourcePolicy& policy,
                        ResourceEnforcementStatus& status,
                        std::string& error) {
    auto mark_unavailable_limits = [&]() {
        if (policy.cpu_quota_us.has_value()) status.cgroup_cpu_max = LimitState::Unavailable;
        if (policy.memory_bytes.has_value()) status.cgroup_memory_max = LimitState::Unavailable;
        if (policy.memory_swap_bytes.has_value() || policy.memory_bytes.has_value()) {
            status.cgroup_memory_swap_max = LimitState::Unavailable;
        }
        if (policy.max_pids.has_value()) status.cgroup_pids_max = LimitState::Unavailable;
    };

    probe_cgroup_v2(policy.cgroup_parent, status);
    if (!status.cgroup_v2_mounted || !status.cgroup_delegated) {
        mark_unavailable_limits();
        if (policy.require_cgroups) {
            error = "cgroups v2 enforcement required but unavailable: " +
                    status.cgroup_unavailable_reason;
            return false;
        }
        status.warnings.push_back("cgroups v2 unavailable: " + status.cgroup_unavailable_reason);
        return false;
    }

    const std::uint64_t seq = g_cgroup_seq.fetch_add(1, std::memory_order_relaxed);
    const std::string cg_path = status.cgroup_parent + "/safebox-" +
                                std::to_string(::getpid()) + "-" + std::to_string(seq);

    if (::mkdir(cg_path.c_str(), 0700) != 0) {
        const std::string msg = format_errno("mkdir(" + cg_path + ")", errno);
        mark_unavailable_limits();
        status.cgroup_unavailable_reason = msg;
        if (policy.require_cgroups) {
            error = "failed to create per-execution cgroup: " + msg;
            return false;
        }
        status.warnings.push_back("cgroup creation failed: " + msg);
        return false;
    }

    path_ = cg_path;
    active_ = true;
    cleaned_up_ = false;
    status.cgroup_path = cg_path;

    std::string controllers;
    if (read_small_file(cg_path + "/cgroup.controllers", controllers)) {
        status.cgroup_controllers = trim_whitespace(controllers);
    }
    has_kill_ = file_exists(cg_path + "/cgroup.kill");
    status.cgroup_kill_available = has_kill_;

    bool any_required_missing = false;
    std::string missing_detail;

    auto record_issue = [&](const std::string& msg) {
        any_required_missing = true;
        if (!missing_detail.empty()) {
            missing_detail += "; ";
        }
        missing_detail += msg;
        status.warnings.push_back(msg);
    };

    if (policy.cpu_quota_us.has_value()) {
        if (!has_token(status.cgroup_controllers, "cpu")) {
            status.cgroup_cpu_max = LimitState::Unsupported;
            record_issue("cpu controller is not delegated in " + cg_path);
        } else {
            const std::string val = std::to_string(*policy.cpu_quota_us) + " " +
                                    std::to_string(policy.cpu_period_us) + "\n";
            std::string write_err;
            if (!write_cgroup_file(cg_path + "/cpu.max", val, write_err)) {
                status.cgroup_cpu_max = LimitState::Failed;
                record_issue(write_err);
            } else {
                status.cgroup_cpu_max = LimitState::Applied;
            }
        }
    }

    if (policy.memory_bytes.has_value()) {
        if (!has_token(status.cgroup_controllers, "memory")) {
            status.cgroup_memory_max = LimitState::Unsupported;
            status.cgroup_memory_swap_max = LimitState::Unsupported;
            record_issue("memory controller is not delegated in " + cg_path);
        } else {
            std::string write_err;
            if (!write_cgroup_file(cg_path + "/memory.max",
                                   std::to_string(*policy.memory_bytes) + "\n", write_err)) {
                status.cgroup_memory_max = LimitState::Failed;
                record_issue(write_err);
            } else {
                status.cgroup_memory_max = LimitState::Applied;
                // Prefer atomic group OOM killing when supported.
                std::string ignored;
                (void)write_cgroup_file(cg_path + "/memory.oom.group", "1\n", ignored);
            }

            // Default swap limit to 0 when memory.max is configured so swap
            // cannot silently bypass the memory limit.
            const std::uint64_t swap_limit = policy.memory_swap_bytes.value_or(0);
            if (!file_exists(cg_path + "/memory.swap.max")) {
                status.cgroup_memory_swap_max = LimitState::Unsupported;
                if (policy.memory_swap_bytes.has_value()) {
                    record_issue("memory.swap.max is not supported in " + cg_path);
                }
            } else if (!write_cgroup_file(cg_path + "/memory.swap.max",
                                          std::to_string(swap_limit) + "\n", write_err)) {
                status.cgroup_memory_swap_max = LimitState::Failed;
                record_issue(write_err);
            } else {
                status.cgroup_memory_swap_max = LimitState::Applied;
            }
        }
    } else if (policy.memory_swap_bytes.has_value()) {
        if (!has_token(status.cgroup_controllers, "memory") ||
            !file_exists(cg_path + "/memory.swap.max")) {
            status.cgroup_memory_swap_max = LimitState::Unsupported;
            record_issue("memory.swap.max is not delegated/supported in " + cg_path);
        } else {
            std::string write_err;
            if (!write_cgroup_file(cg_path + "/memory.swap.max",
                                   std::to_string(*policy.memory_swap_bytes) + "\n", write_err)) {
                status.cgroup_memory_swap_max = LimitState::Failed;
                record_issue(write_err);
            } else {
                status.cgroup_memory_swap_max = LimitState::Applied;
            }
        }
    }

    if (policy.max_pids.has_value()) {
        if (!has_token(status.cgroup_controllers, "pids")) {
            status.cgroup_pids_max = LimitState::Unsupported;
            record_issue("pids controller is not delegated in " + cg_path);
        } else {
            std::string write_err;
            if (!write_cgroup_file(cg_path + "/pids.max",
                                   std::to_string(*policy.max_pids) + "\n", write_err)) {
                status.cgroup_pids_max = LimitState::Failed;
                record_issue(write_err);
            } else {
                status.cgroup_pids_max = LimitState::Applied;
            }
        }
    }

    if (policy.require_cgroups && any_required_missing) {
        error = "required cgroup v2 limits could not be enforced: " + missing_detail;
        return false;
    }
    return true;
}

bool CgroupScope::attach_pid(pid_t pid, std::string& error) {
    if (!active_) {
        error = "cgroup scope is not active";
        return false;
    }
    return write_cgroup_file(path_ + "/cgroup.procs", std::to_string(pid) + "\n", error);
}

bool CgroupScope::kill_all(ResourceEnforcementStatus& status) noexcept {
    if (!active_) {
        return false;
    }
    if (has_kill_) {
        std::string ignored_err;
        if (write_cgroup_file(path_ + "/cgroup.kill", "1\n", ignored_err)) {
            status.cgroup_kill_used = true;
            return true;
        }
    }
    // Fallback: iterate PIDs listed in cgroup.procs and send SIGKILL.
    bool killed_any = false;
    std::string procs;
    if (read_small_file(path_ + "/cgroup.procs", procs)) {
        std::istringstream iss(procs);
        pid_t p = -1;
        while (iss >> p) {
            if (p > 0) {
                if (::kill(p, SIGKILL) == 0) {
                    killed_any = true;
                }
            }
        }
    }
    return killed_any;
}

void CgroupScope::collect_telemetry_and_cleanup(ResourceEnforcementStatus& status) noexcept {
    if (!active_ || cleaned_up_) {
        return;
    }

    std::string text;
    if (read_small_file(path_ + "/memory.events", text)) {
        std::uint64_t oom_kill = 0;
        if (parse_kv_u64(text, "oom_kill", oom_kill) && oom_kill > 0) {
            status.oom_killed = true;
        }
    }
    if (read_small_file(path_ + "/pids.events", text)) {
        std::uint64_t max_hits = 0;
        if (parse_kv_u64(text, "max", max_hits) && max_hits > 0) {
            status.pids_max_hit = true;
        }
    }
    if (read_small_file(path_ + "/memory.peak", text)) {
        (void)parse_single_u64(text, status.memory_peak_bytes);
    }
    if (read_small_file(path_ + "/pids.peak", text)) {
        (void)parse_single_u64(text, status.pids_peak);
    }
    if (read_small_file(path_ + "/cpu.stat", text)) {
        (void)parse_kv_u64(text, "usage_usec", status.cpu_usage_usec);
    }

    // Retry rmdir briefly while exiting tasks finish being reaped by kernel.
    for (int attempt = 0; attempt < 20; ++attempt) {
        if (::rmdir(path_.c_str()) == 0 || errno == ENOENT) {
            cleaned_up_ = true;
            status.cgroup_cleaned_up = true;
            return;
        }
        if (errno != EBUSY) {
            break;
        }
        ::poll(nullptr, 0, 10);
    }
    status.cgroup_cleaned_up = false;
    cleaned_up_ = true;
}

}  // namespace safebox
