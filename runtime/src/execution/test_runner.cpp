#include "safebox/execution/test_runner.hpp"

#include "safebox/evidence/crypto.hpp"
#include "safebox/unique_fd.hpp"
#include "safebox/util/json.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

namespace safebox::execution {
namespace {

class TempBaselineFile {
public:
    TempBaselineFile() noexcept = default;
    ~TempBaselineFile() noexcept { cleanup(); }

    TempBaselineFile(const TempBaselineFile&) = delete;
    TempBaselineFile& operator=(const TempBaselineFile&) = delete;

    bool create(const std::string& content, std::string& sha256_out, std::string& error) {
        char tmpl[] = "/tmp/safebox-baseline-XXXXXX";
        const int fd = ::mkstemp(tmpl);
        if (fd < 0) {
            error = std::string("mkstemp failed: ") + std::strerror(errno);
            return false;
        }
        UniqueFd guard(fd);
        std::size_t off = 0;
        while (off < content.size()) {
            ssize_t n = ::write(guard.get(), content.data() + off, content.size() - off);
            if (n < 0) {
                if (errno == EINTR) continue;
                error = std::string("write baseline test failed: ") + std::strerror(errno);
                ::unlink(tmpl);
                return false;
            }
            off += static_cast<std::size_t>(n);
        }
        // Make materialized baseline copy strictly read-only.
        if (::fchmod(guard.get(), 0444) != 0) {
            error = std::string("fchmod baseline test failed: ") + std::strerror(errno);
            ::unlink(tmpl);
            return false;
        }
        path_ = tmpl;
        created_ = true;
        return evidence::sha256_hex(content, sha256_out, error);
    }

    void cleanup() noexcept {
        if (created_) {
            ::unlink(path_.c_str());
            created_ = false;
        }
    }

    [[nodiscard]] const std::string& path() const noexcept { return path_; }

private:
    std::string path_;
    bool created_{false};
};

bool read_policy_file(const std::string& path, std::string& out, std::string& error) {
    UniqueFd fd(::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    if (!fd) {
        error = "failed to open policy file " + path + ": " + std::strerror(errno);
        return false;
    }
    struct stat st{};
    if (::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
        error = "policy path is not a regular file: " + path;
        return false;
    }
    out.clear();
    std::array<char, 4096> buf{};
    for (;;) {
        ssize_t n = ::read(fd.get(), buf.data(), buf.size());
        if (n > 0) {
            out.append(buf.data(), static_cast<std::size_t>(n));
            if (out.size() > 1024 * 1024) {
                error = "policy file too large";
                return false;
            }
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            error = "failed to read policy file: " + std::string(std::strerror(errno));
            return false;
        }
        break;
    }
    return true;
}

bool get_string_array(const json::Value* val, std::vector<std::string>& out, std::string& error,
                      const char* field) {
    if (!val) return true;
    if (!val->is_array()) {
        error = std::string("policy field '") + field + "' must be an array of strings";
        return false;
    }
    out.clear();
    for (const auto& elem : val->array_val) {
        if (!elem.is_string() || elem.string_val.empty()) {
            error = std::string("policy field '") + field + "' must contain non-empty strings";
            return false;
        }
        out.push_back(elem.string_val);
    }
    return true;
}

bool get_opt_u64(const json::Value* val, std::optional<std::uint64_t>& out,
                 std::string& error, const char* field) {
    if (!val) return true;
    if (val->is_null()) {
        out.reset();
        return true;
    }
    if (!val->is_int() || val->int_val < 0) {
        error = std::string("policy field '") + field + "' must be a non-negative integer";
        return false;
    }
    out = static_cast<std::uint64_t>(val->int_val);
    return true;
}

bool security_controls_satisfied(const IsolationStatus& req,
                                 const IsolationStatus& enf,
                                 std::string& reason_out) {
    auto check = [&](bool r, bool e, const char* name) {
        if (r && !e) {
            if (!reason_out.empty()) reason_out += ", ";
            reason_out += name;
        }
    };
    check(req.user_ns, enf.user_ns, "user_ns");
    check(req.mount_ns, enf.mount_ns, "mount_ns");
    check(req.pid_ns, enf.pid_ns, "pid_ns");
    check(req.net_ns, enf.net_ns, "net_ns");
    check(req.rootfs, enf.rootfs, "rootfs");
    check(req.landlock, enf.landlock, "landlock");
    check(req.seccomp, enf.seccomp, "seccomp");
    check(req.rlimits, enf.rlimits, "rlimits");
    check(req.cgroups, enf.cgroups, "cgroups");
    return reason_out.empty();
}

std::string sanitize_id(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (unsigned char c : raw) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('_');
        }
    }
    return out.empty() ? "test" : out;
}

TestExecutionResult run_single_test(const git::GitRepository& repo,
                                    const std::string& workspace_dir,
                                    const std::string& baseline_oid,
                                    const std::string& test_id,
                                    const std::string& test_path,
                                    TestCategory category,
                                    provenance::TestProvenanceStatus prov_status,
                                    bool independent,
                                    const std::vector<std::string>& command,
                                    const ExecutionPolicy& policy) {
    TestExecutionResult res;
    res.test_id = test_id;
    res.test_path = test_path;
    res.category = category;
    res.provenance = prov_status;
    res.independent = independent;
    res.baseline_oid = baseline_oid;
    res.command = command;
    res.started_at = utc_timestamp_iso8601();

    res.isolation_requested.user_ns = true;
    res.isolation_requested.mount_ns = true;
    res.isolation_requested.pid_ns = true;
    res.isolation_requested.net_ns = !policy.allow_network;
    res.isolation_requested.rootfs = true;
    res.isolation_requested.landlock = true;
    res.isolation_requested.seccomp = true;
    res.isolation_requested.cgroups = policy.require_cgroups;
    res.isolation_requested.rlimits = policy.cpu_seconds.has_value() ||
                                      policy.max_open_files.has_value() ||
                                      policy.max_file_size_bytes.has_value() ||
                                      policy.max_core_bytes.has_value() ||
                                      policy.address_space_bytes.has_value();

    if (command.empty() || command.front().empty() || command.front().front() != '/') {
        res.status = TestStatus::InfrastructureError;
        res.failure_reason = "test command executable must be an absolute path";
        res.finished_at = utc_timestamp_iso8601();
        return res;
    }

    // Materialize immutable baseline test blob when executing baseline_unchanged.
    TempBaselineFile baseline_file;
    if (category == TestCategory::BaselineUnchanged && !test_path.empty()) {
        const std::string spec = baseline_oid + ":" + test_path;
        auto git_res = repo.run_git({"show", spec}, 4 * 1024 * 1024);
        if (!git_res.ok) {
            res.status = TestStatus::InfrastructureError;
            res.failure_reason = "failed to materialize baseline test blob " + spec + ": " +
                                 git_res.error_message;
            res.finished_at = utc_timestamp_iso8601();
            return res;
        }
        std::string mat_err;
        if (!baseline_file.create(git_res.stdout_data, res.baseline_sha256, mat_err)) {
            res.status = TestStatus::InfrastructureError;
            res.failure_reason = mat_err;
            res.finished_at = utc_timestamp_iso8601();
            return res;
        }
        res.baseline_materialized = true;
    }

    LaunchConfig cfg;
    cfg.executable = command[0];
    for (std::size_t i = 1; i < command.size(); ++i) {
        cfg.args.push_back(command[i]);
    }
    cfg.working_directory = "/workspace";
    cfg.env = policy.env_allowlist;
    cfg.timeout = std::chrono::milliseconds(static_cast<std::int64_t>(policy.timeout_ms));
    cfg.max_output_bytes = policy.max_output_bytes;

    // Mandatory isolation controls.
    cfg.enable_user_ns = true;
    cfg.enable_mount_ns = true;
    cfg.enable_pid_ns = true;
    cfg.enable_net_ns = !policy.allow_network;

    // Controlled rootfs via pivot_root(2).
    cfg.rootfs.enabled = true;
    cfg.rootfs.mount_tmp = true;
    cfg.rootfs.mount_proc = true;
    cfg.rootfs.mount_dev = true;
    cfg.rootfs.mounts.push_back({"/usr", "/usr", false, true, false});
    cfg.rootfs.mounts.push_back({"/etc/ld.so.cache", "/etc/ld.so.cache", false, false, false});
    cfg.rootfs.mounts.push_back({workspace_dir, "/workspace", policy.writable_workspace, false, false});
    for (const auto& extra : policy.extra_ro_mounts) {
        cfg.rootfs.mounts.push_back({extra.source, extra.destination, false, extra.allow_exec, false});
    }
    // Overlay immutable materialized baseline test file read-only over /workspace/<path>.
    if (res.baseline_materialized) {
        cfg.rootfs.mounts.push_back(
            {baseline_file.path(), "/workspace/" + test_path, false, false, false});
    }
    cfg.rootfs.symlinks.push_back({"/bin", "usr/bin"});
    cfg.rootfs.symlinks.push_back({"/lib", "usr/lib"});
    cfg.rootfs.symlinks.push_back({"/lib64", "usr/lib64"});

    // Landlock rules evaluated inside the constructed rootfs after pivot_root(2).
    cfg.landlock.enabled = true;
    cfg.landlock.rules.push_back({"/usr", true, false, true});
    cfg.landlock.rules.push_back({"/etc/ld.so.cache", true, false, false});
    cfg.landlock.rules.push_back({"/dev", true, true, false});
    cfg.landlock.rules.push_back({"/proc", true, false, false});
    cfg.landlock.rules.push_back({"/tmp", true, true, false});
    cfg.landlock.rules.push_back({"/workspace", true, policy.writable_workspace, false});
    for (const auto& p : policy.extra_landlock_rx_paths) {
        cfg.landlock.rules.push_back({p, true, false, true});
    }
    for (const auto& p : policy.extra_landlock_ro_paths) {
        cfg.landlock.rules.push_back({p, true, false, false});
    }

    // Seccomp-BPF filter.
    cfg.seccomp.profile = SeccompProfile::Default;

    // Resource limits (cgroups v2 + rlimits).
    cfg.resources.enable_cgroups = policy.enable_cgroups;
    cfg.resources.require_cgroups = policy.require_cgroups;
    cfg.resources.cgroup_parent = policy.cgroup_parent;
    cfg.resources.memory_bytes = policy.memory_bytes;
    cfg.resources.max_pids = policy.max_pids;
    cfg.resources.enable_rlimits = res.isolation_requested.rlimits;
    cfg.resources.require_rlimits = policy.require_isolation;
    cfg.resources.cpu_seconds = policy.cpu_seconds;
    cfg.resources.max_open_files = policy.max_open_files;
    cfg.resources.max_file_size_bytes = policy.max_file_size_bytes;
    cfg.resources.max_core_bytes = policy.max_core_bytes;
    cfg.resources.address_space_bytes = policy.address_space_bytes;

    const auto start = std::chrono::steady_clock::now();
    LaunchResult lr = run_process(cfg);
    res.duration_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - start)
                          .count();
    res.finished_at = utc_timestamp_iso8601();

    res.exited = lr.exited;
    res.exit_code = lr.exit_code;
    res.signaled = lr.signaled;
    res.term_signal = lr.term_signal;
    res.timed_out = lr.timed_out;
    res.stdout_truncated = lr.stdout_truncated;
    res.stderr_truncated = lr.stderr_truncated;
    res.stdout_data = std::move(lr.stdout_data);
    res.stderr_data = std::move(lr.stderr_data);
    res.isolation_enforced = lr.isolation;
    res.resources = std::move(lr.resources);

    std::string missing_controls;
    res.security_enforcement_ok =
        security_controls_satisfied(res.isolation_requested, res.isolation_enforced, missing_controls);

    if (!lr.ok()) {
        res.status = TestStatus::InfrastructureError;
        res.failure_reason = lr.error_message;
        return res;
    }
    if (policy.require_isolation && !res.security_enforcement_ok) {
        res.status = TestStatus::InfrastructureError;
        res.failure_reason = "mandatory isolation controls not enforced: " + missing_controls;
        return res;
    }
    if (lr.timed_out) {
        res.status = TestStatus::TimedOut;
        res.failure_reason = "test exceeded timeout_ms=" + std::to_string(policy.timeout_ms);
        return res;
    }
    if (lr.signaled) {
        res.status = TestStatus::Terminated;
        res.failure_reason = res.resources.oom_killed
            ? "terminated by cgroup OOM killer (SIGKILL)"
            : "terminated by signal " + std::to_string(lr.term_signal);
        return res;
    }
    if (lr.exited && lr.exit_code == 0) {
        res.status = TestStatus::Passed;
        return res;
    }
    res.status = TestStatus::Failed;
    res.failure_reason = "test exited with code " + std::to_string(lr.exit_code);
    return res;
}

}  // namespace

const char* test_category_name(TestCategory cat) noexcept {
    switch (cat) {
        case TestCategory::BaselineUnchanged:  return "baseline_unchanged";
        case TestCategory::CandidateModified:  return "candidate_modified";
        case TestCategory::CandidateAdded:     return "candidate_added";
        case TestCategory::AdditionalApproved: return "additional_approved";
    }
    return "unknown";
}

const char* test_status_name(TestStatus status) noexcept {
    switch (status) {
        case TestStatus::Passed:              return "passed";
        case TestStatus::Failed:              return "failed";
        case TestStatus::TimedOut:            return "timed_out";
        case TestStatus::Terminated:          return "terminated";
        case TestStatus::Skipped:             return "skipped";
        case TestStatus::InfrastructureError: return "infrastructure_error";
    }
    return "infrastructure_error";
}

std::string utc_timestamp_iso8601() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm utc{};
    gmtime_r(&tt, &utc);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &utc);
    return buf;
}

bool load_execution_policy(const std::string& path, ExecutionPolicy& out, std::string& error) {
    out = ExecutionPolicy{};
    std::string content;
    if (!read_policy_file(path, content, error)) {
        return false;
    }
    json::Value root;
    if (!json::parse(content, root, error) || !root.is_object()) {
        if (error.empty()) error = "policy file must be a JSON object";
        return false;
    }

    if (const auto* v = root.find("policy_id")) {
        if (!v->is_string() || v->string_val.empty()) {
            error = "policy_id must be a non-empty string";
            return false;
        }
        out.policy_id = v->string_val;
    }
    if (!get_string_array(root.find("test_command_prefix"), out.test_command_prefix, error,
                          "test_command_prefix")) {
        return false;
    }
    if (out.test_command_prefix.empty() || out.test_command_prefix.front().front() != '/') {
        error = "test_command_prefix[0] must be an absolute executable path";
        return false;
    }
    if (!get_string_array(root.find("env_allowlist"), out.env_allowlist, error, "env_allowlist")) {
        return false;
    }
    if (!get_string_array(root.find("extra_landlock_rx_paths"), out.extra_landlock_rx_paths, error,
                          "extra_landlock_rx_paths")) {
        return false;
    }
    if (!get_string_array(root.find("extra_landlock_ro_paths"), out.extra_landlock_ro_paths, error,
                          "extra_landlock_ro_paths")) {
        return false;
    }

    if (const auto* v = root.find("extra_ro_mounts")) {
        if (!v->is_array()) {
            error = "extra_ro_mounts must be an array of objects";
            return false;
        }
        for (const auto& item : v->array_val) {
            if (!item.is_object()) {
                error = "extra_ro_mounts entries must be objects";
                return false;
            }
            const auto* src = item.find("source");
            const auto* dst = item.find("destination");
            if (!src || !src->is_string() || !dst || !dst->is_string()) {
                error = "extra_ro_mounts entries require string 'source' and 'destination'";
                return false;
            }
            ExtraMount em;
            em.source = src->string_val;
            em.destination = dst->string_val;
            if (const auto* ex = item.find("allow_exec"); ex && ex->is_bool()) {
                em.allow_exec = ex->bool_val;
            }
            out.extra_ro_mounts.push_back(std::move(em));
        }
    }

    if (const auto* v = root.find("additional_tests")) {
        if (!v->is_array()) {
            error = "additional_tests must be an array";
            return false;
        }
        for (const auto& item : v->array_val) {
            if (!item.is_object()) {
                error = "additional_tests entries must be objects";
                return false;
            }
            const auto* id = item.find("id");
            const auto* cmd = item.find("command");
            if (!id || !id->is_string() || id->string_val.empty()) {
                error = "additional_tests entries require non-empty string 'id'";
                return false;
            }
            ApprovedTestCommand atc;
            atc.id = id->string_val;
            if (!get_string_array(cmd, atc.command, error, "additional_tests.command") ||
                atc.command.empty() || atc.command.front().front() != '/') {
                if (error.empty()) error = "additional_tests command must start with absolute path";
                return false;
            }
            out.additional_tests.push_back(std::move(atc));
        }
    }

    auto read_bool = [&](const char* k, bool& dst) {
        if (const auto* v = root.find(k)) {
            if (!v->is_bool()) {
                error = std::string("policy field '") + k + "' must be boolean";
                return false;
            }
            dst = v->bool_val;
        }
        return true;
    };
    if (!read_bool("include_candidate_modified", out.include_candidate_modified) ||
        !read_bool("include_candidate_added", out.include_candidate_added) ||
        !read_bool("allow_network", out.allow_network) ||
        !read_bool("writable_workspace", out.writable_workspace) ||
        !read_bool("require_isolation", out.require_isolation) ||
        !read_bool("enable_cgroups", out.enable_cgroups) ||
        !read_bool("require_cgroups", out.require_cgroups)) {
        return false;
    }

    if (const auto* v = root.find("cgroup_parent")) {
        if (!v->is_string()) {
            error = "cgroup_parent must be a string";
            return false;
        }
        out.cgroup_parent = v->string_val;
    }
    if (const auto* v = root.find("timeout_ms")) {
        if (!v->is_int() || v->int_val <= 0) {
            error = "timeout_ms must be a positive integer";
            return false;
        }
        out.timeout_ms = static_cast<std::uint64_t>(v->int_val);
    }
    if (const auto* v = root.find("max_output_bytes")) {
        if (!v->is_int() || v->int_val <= 0) {
            error = "max_output_bytes must be a positive integer";
            return false;
        }
        out.max_output_bytes = static_cast<std::size_t>(v->int_val);
    }

    if (!get_opt_u64(root.find("memory_bytes"), out.memory_bytes, error, "memory_bytes") ||
        !get_opt_u64(root.find("cpu_seconds"), out.cpu_seconds, error, "cpu_seconds") ||
        !get_opt_u64(root.find("max_pids"), out.max_pids, error, "max_pids") ||
        !get_opt_u64(root.find("max_open_files"), out.max_open_files, error, "max_open_files") ||
        !get_opt_u64(root.find("max_file_size_bytes"), out.max_file_size_bytes, error, "max_file_size_bytes") ||
        !get_opt_u64(root.find("max_core_bytes"), out.max_core_bytes, error, "max_core_bytes") ||
        !get_opt_u64(root.find("address_space_bytes"), out.address_space_bytes, error, "address_space_bytes")) {
        return false;
    }
    return true;
}

std::vector<TestExecutionResult> execute_verification_plan(
    const git::GitRepository& baseline_repo,
    const std::string& workspace_dir,
    const provenance::VerificationPlan& plan,
    const ExecutionPolicy& policy,
    ExecutionSummary& summary_out,
    std::string& error) {
    (void)error;
    summary_out = ExecutionSummary{};
    std::vector<TestExecutionResult> results;

    auto record = [&](TestExecutionResult r) {
        ++summary_out.total;
        switch (r.status) {
            case TestStatus::Passed:
                ++summary_out.passed;
                if (r.category == TestCategory::BaselineUnchanged && r.independent) {
                    ++summary_out.independent_baseline_passed;
                } else if (r.category == TestCategory::CandidateModified ||
                           r.category == TestCategory::CandidateAdded) {
                    ++summary_out.candidate_authored_passed;
                }
                break;
            case TestStatus::Failed:              ++summary_out.failed; break;
            case TestStatus::TimedOut:            ++summary_out.timed_out; break;
            case TestStatus::Terminated:          ++summary_out.terminated; break;
            case TestStatus::Skipped:             ++summary_out.skipped; break;
            case TestStatus::InfrastructureError: ++summary_out.infrastructure_errors; break;
        }
        if (!r.security_enforcement_ok) {
            ++summary_out.security_enforcement_failures;
        }
        results.push_back(std::move(r));
    };

    // 1. Recommended unchanged baseline tests (immutable Git blob overlay).
    for (const auto& item : plan.recommended_baseline_tests) {
        auto cmd = policy.test_command_prefix;
        cmd.push_back(item.path);
        record(run_single_test(
            baseline_repo, workspace_dir, plan.baseline_oid,
            "baseline_" + sanitize_id(item.path),
            item.path,
            TestCategory::BaselineUnchanged,
            item.provenance,
            true,
            cmd,
            policy));
    }

    // 2. Candidate-modified tests (explicitly labelled NOT independent).
    if (policy.include_candidate_modified) {
        for (const auto& item : plan.candidate_modified_tests) {
            auto cmd = policy.test_command_prefix;
            cmd.push_back(item.path);
            record(run_single_test(
                baseline_repo, workspace_dir, plan.baseline_oid,
                "cand_mod_" + sanitize_id(item.path),
                item.path,
                TestCategory::CandidateModified,
                item.provenance,
                false,
                cmd,
                policy));
        }
    }

    // 3. Candidate-added tests (explicitly labelled NOT independent).
    if (policy.include_candidate_added) {
        for (const auto& item : plan.candidate_added_tests) {
            auto cmd = policy.test_command_prefix;
            cmd.push_back(item.path);
            record(run_single_test(
                baseline_repo, workspace_dir, plan.baseline_oid,
                "cand_add_" + sanitize_id(item.path),
                item.path,
                TestCategory::CandidateAdded,
                item.provenance,
                false,
                cmd,
                policy));
        }
    }

    // 4. Policy-approved additional test commands.
    for (const auto& extra : policy.additional_tests) {
        record(run_single_test(
            baseline_repo, workspace_dir, plan.baseline_oid,
            "extra_" + sanitize_id(extra.id),
            "",
            TestCategory::AdditionalApproved,
            provenance::TestProvenanceStatus::Unknown,
            false,
            extra.command,
            policy));
    }

    return results;
}

std::vector<TestExecutionResult> execute_verification_plan(
    const git::GitRepository& repo,
    const provenance::VerificationPlan& plan,
    const ExecutionPolicy& policy,
    ExecutionSummary& summary_out,
    std::string& error) {
    return execute_verification_plan(repo, repo.root(), plan, policy, summary_out, error);
}

}  // namespace safebox::execution
