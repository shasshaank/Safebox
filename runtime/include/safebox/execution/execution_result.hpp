#pragma once

#include "safebox/process_launcher.hpp"
#include "safebox/provenance/test_provenance.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace safebox::execution {

enum class TestCategory {
    BaselineUnchanged,
    CandidateModified,
    CandidateAdded,
    AdditionalApproved,
};

enum class TestStatus {
    Passed,
    Failed,
    TimedOut,
    Terminated,
    Skipped,
    InfrastructureError,
};

[[nodiscard]] const char* test_category_name(TestCategory cat) noexcept;
[[nodiscard]] const char* test_status_name(TestStatus status) noexcept;

struct ApprovedTestCommand {
    std::string id;
    std::vector<std::string> command;  // Explicit argv array (no shell).
};

struct ExtraMount {
    std::string source;
    std::string destination;
    bool allow_exec{false};
};

struct EgressPolicy {
    bool enabled{false};
    std::vector<std::string> allowed_hosts;
    std::vector<int> allowed_ports{443};
    bool allow_ip_literals{false};
    bool allow_private_ips{false};
    std::uint64_t connect_timeout_ms{5000};
    std::uint64_t request_timeout_ms{15000};
    std::size_t max_request_bytes{1 * 1024 * 1024};
    std::size_t max_response_bytes{4 * 1024 * 1024};
    std::size_t max_connections{32};
};

struct ExecutionPolicy {
    std::string schema_version{"1.0"};
    std::string policy_id{"default"};
    std::string policy_sha256;
    bool schema_migrated_from_legacy{false};
    // Explicit argv prefix for discovered Python/pytest tests.
    // Must be approved in the trusted policy file (never read from candidate repo).
    std::vector<std::string> test_command_prefix{"/usr/bin/python3.12", "-m", "pytest", "-q"};
    // Explicitly approved additional test commands.
    std::vector<ApprovedTestCommand> additional_tests;
    // Explicit environment entries ("KEY=VALUE"); never inherits host env or keys.
    std::vector<std::string> env_allowlist{
        "PATH=/usr/local/bin:/usr/bin:/bin",
        "LANG=C.UTF-8",
        "PYTHONDONTWRITEBYTECODE=1",
        "PYTHONNOUSERSITE=1",
    };
    // Optional extra read-only mounts inside the rootfs (e.g., virtualenv/site-packages).
    std::vector<ExtraMount> extra_ro_mounts;
    // Optional extra Landlock read/exec paths inside the new rootfs (e.g., "/venv").
    std::vector<std::string> extra_landlock_rx_paths;
    std::vector<std::string> extra_landlock_ro_paths;

    bool include_candidate_modified{true};
    bool include_candidate_added{true};
    bool allow_network{false};
    bool writable_workspace{false};
    bool require_isolation{true};
    bool enable_cgroups{true};
    bool require_cgroups{false};
    std::string cgroup_parent;

    std::uint64_t timeout_ms{10000};
    std::size_t max_output_bytes{256 * 1024};
    std::optional<std::uint64_t> memory_bytes{256 * 1024 * 1024};
    std::optional<std::uint64_t> cpu_seconds{10};
    std::optional<std::uint64_t> max_pids{64};
    std::optional<std::uint64_t> max_open_files{128};
    std::optional<std::uint64_t> max_file_size_bytes{16 * 1024 * 1024};
    std::optional<std::uint64_t> max_core_bytes{0};
    std::optional<std::uint64_t> address_space_bytes;
    EgressPolicy egress;
};

struct TestExecutionResult {
    std::string test_id;
    std::string test_path;
    TestCategory category{TestCategory::BaselineUnchanged};
    provenance::TestProvenanceStatus provenance{provenance::TestProvenanceStatus::Unknown};
    bool independent{false};
    bool baseline_materialized{false};
    std::string baseline_oid;
    std::string baseline_sha256;

    std::vector<std::string> command;
    std::string started_at;
    std::string finished_at;
    std::int64_t duration_ms{0};

    bool exited{false};
    int exit_code{-1};
    bool signaled{false};
    int term_signal{0};
    bool timed_out{false};
    bool stdout_truncated{false};
    bool stderr_truncated{false};
    std::string stdout_data;
    std::string stderr_data;

    IsolationStatus isolation_requested;
    IsolationStatus isolation_enforced;
    bool security_enforcement_ok{false};
    ResourceEnforcementStatus resources;

    TestStatus status{TestStatus::InfrastructureError};
    std::string failure_reason;
};

struct ExecutionSummary {
    std::size_t total{0};
    std::size_t passed{0};
    std::size_t failed{0};
    std::size_t timed_out{0};
    std::size_t terminated{0};
    std::size_t skipped{0};
    std::size_t infrastructure_errors{0};
    std::size_t independent_baseline_passed{0};
    std::size_t candidate_authored_passed{0};
    std::size_t security_enforcement_failures{0};
};

}  // namespace safebox::execution
