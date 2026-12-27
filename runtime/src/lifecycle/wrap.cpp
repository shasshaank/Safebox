#include "safebox/lifecycle/wrap.hpp"

#include "safebox/analysis/dependency_graph.hpp"
#include "safebox/analysis/impact_analyzer.hpp"
#include "safebox/evidence/evidence_builder.hpp"
#include "safebox/evidence/evidence_serializer.hpp"
#include "safebox/execution/test_runner.hpp"
#include "safebox/git/repository.hpp"
#include "safebox/lifecycle/snapshot.hpp"
#include "safebox/net/egress_proxy.hpp"
#include "safebox/provenance/test_provenance.hpp"
#include "safebox/provenance/verification_plan.hpp"
#include "safebox/unique_fd.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <string>
#include <vector>

namespace safebox::lifecycle {
namespace {

bool ensure_dir_0700(const std::string& path, std::string& error) {
    if (::mkdir(path.c_str(), 0700) != 0 && errno != EEXIST) {
        error = "mkdir(" + path + ") failed: " + std::strerror(errno);
        return false;
    }
    if (::chmod(path.c_str(), 0700) != 0) {
        error = "chmod(" + path + ") failed: " + std::strerror(errno);
        return false;
    }
    return true;
}

bool write_log_0400(const std::string& path, const std::string& data, std::string& error) {
    const std::string tmp = path + ".tmp";
    ::unlink(tmp.c_str());
    UniqueFd fd(::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    if (!fd) {
        error = "open(" + tmp + ") failed: " + std::strerror(errno);
        return false;
    }
    std::size_t off = 0;
    while (off < data.size()) {
        ssize_t n = ::write(fd.get(), data.data() + off, data.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            error = "write(" + tmp + ") failed: " + std::strerror(errno);
            ::unlink(tmp.c_str());
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    (void)::fchmod(fd.get(), 0400);
    fd.reset();
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        error = "rename(" + tmp + ", " + path + ") failed: " + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

bool check_isolation_satisfied(const IsolationStatus& req,
                               const IsolationStatus& enf,
                               std::string& missing_out) {
    missing_out.clear();
    auto chk = [&](bool r, bool e, const char* name) {
        if (r && !e) {
            if (!missing_out.empty()) missing_out += ", ";
            missing_out += name;
        }
    };
    chk(req.user_ns, enf.user_ns, "user_ns");
    chk(req.mount_ns, enf.mount_ns, "mount_ns");
    chk(req.pid_ns, enf.pid_ns, "pid_ns");
    chk(req.net_ns, enf.net_ns, "net_ns");
    chk(req.rootfs, enf.rootfs, "rootfs");
    chk(req.landlock, enf.landlock, "landlock");
    chk(req.seccomp, enf.seccomp, "seccomp");
    chk(req.rlimits, enf.rlimits, "rlimits");
    chk(req.cgroups, enf.cgroups, "cgroups");
    return missing_out.empty();
}

void persist_state(const std::string& evidence_dir, const LifecycleRecord& rec) {
    if (evidence_dir.empty()) return;
    std::string ignored;
    (void)save_lifecycle_record(evidence_dir + "/lifecycle_state.json", rec, ignored);
}

void finish_verification_pipeline(
    WorkflowMode mode,
    const git::GitRepository& repo,
    const std::string& workspace_dir,
    const std::string& candidate_id,
    const git::ChangeSet& cs,
    const std::vector<CapturedChange>& captured,
    bool promotable,
    const std::string& non_promotable_reason,
    const execution::ExecutionPolicy& policy,
    const std::string& evidence_dir,
    const std::string& signing_key_path,
    const std::vector<std::string>& test_patterns,
    const std::map<std::string, std::string>& extra_artifacts,
    LifecycleRecord& rec,
    WrapResult& out) {
    std::string err;

    // Analysis (always read against the isolated workspace_dir, never source repo).
    const auto graph = analysis::build_dependency_graph(
        workspace_dir, cs.working_files, test_patterns);
    const auto impact = analysis::analyze_impact(cs, graph);

    provenance::ProvenanceConfig pcfg;
    pcfg.test_patterns = test_patterns;
    const auto prov = provenance::classify_test_provenance(cs, pcfg);
    const auto plan = provenance::build_verification_plan(cs, impact, prov);

    (void)rec.transition(LifecycleState::Analyzed,
                         impact.analysis_complete ? "analysis complete" : "analysis incomplete",
                         err);
    persist_state(evidence_dir, rec);

    (void)rec.transition(LifecycleState::VerificationRunning, "executing verification plan", err);
    persist_state(evidence_dir, rec);

    execution::ExecutionSummary summary;
    const auto results = execution::execute_verification_plan(
        repo, workspace_dir, plan, policy, summary, err);

    const std::string run_id = rec.run_id;
    auto bundle = evidence::build_evidence_bundle(
        run_id, policy.policy_id, cs, impact, prov, plan, results, summary, /*complete=*/true);
    bundle.policy_schema_version = policy.schema_version;
    bundle.policy_sha256 = policy.policy_sha256;
    bundle.workflow_mode = workflow_mode_name(mode);
    bundle.candidate_id = candidate_id;
    bundle.candidate_changes_json = serialize_candidate_changes_json(
        cs.baseline_oid, candidate_id, promotable, non_promotable_reason, captured);
    bundle.extra_artifacts = extra_artifacts;

    const auto write_res = evidence::write_evidence_bundle(
        bundle, evidence_dir, signing_key_path);

    out.run_id = run_id;
    out.run_status = bundle.run_status;
    out.baseline_oid = cs.baseline_oid;
    out.candidate_id = candidate_id;
    out.policy_id = policy.policy_id;
    out.policy_schema_version = policy.schema_version;
    out.policy_sha256 = policy.policy_sha256;
    out.bundle_complete = write_res.complete;
    out.security_enforcement_complete = bundle.security_enforcement_complete;
    out.signed_ok = write_res.signed_ok;
    out.manifest_path = write_res.manifest_path;
    out.signature_path = write_res.signature_path;
    out.manifest_sha256 = write_res.manifest_sha256;
    out.changes_count = cs.changes.size();
    out.total_tests = summary.total;
    out.passed_tests = summary.passed;
    out.failed_tests = summary.failed;
    out.timed_out_tests = summary.timed_out;
    out.terminated_tests = summary.terminated;
    out.skipped_tests = summary.skipped;
    out.infrastructure_errors = summary.infrastructure_errors;
    out.independent_baseline_passed = summary.independent_baseline_passed;
    out.candidate_authored_passed = summary.candidate_authored_passed;
    out.security_enforcement_failures = summary.security_enforcement_failures;

    rec.manifest_sha256 = write_res.manifest_sha256;

    if (!write_res.ok) {
        rec.record_failure(FailureState::EvidenceIntegrityFailure, write_res.error_message);
        persist_state(evidence_dir, rec);
        out.ok = false;
        out.failure_state = rec.failure_state;
        out.lifecycle_state = rec.current_state;
        out.error_message = write_res.error_message;
        out.recommended_exit_code = 2;
        return;
    }

    (void)rec.transition(LifecycleState::EvidenceComplete, "evidence bundle finalized", err);
    if (!signing_key_path.empty() && !write_res.signed_ok) {
        rec.record_failure(FailureState::EvidenceIntegrityFailure, write_res.error_message);
        persist_state(evidence_dir, rec);
        out.ok = false;
        out.failure_state = rec.failure_state;
        out.lifecycle_state = rec.current_state;
        out.error_message = write_res.error_message;
        out.recommended_exit_code = 2;
        return;
    }

    (void)rec.transition(LifecycleState::AwaitingApproval, "ready for human review", err);

    if (summary.security_enforcement_failures > 0) {
        rec.record_failure(FailureState::SecurityEnforcementFailure,
                           "mandatory security controls failed during test execution");
        out.recommended_exit_code = 2;
    } else if (summary.infrastructure_errors > 0) {
        rec.record_failure(FailureState::InfrastructureFailure,
                           "infrastructure error occurred during test execution");
        out.recommended_exit_code = 2;
    } else if (summary.failed > 0 || summary.timed_out > 0 || summary.terminated > 0) {
        rec.record_failure(FailureState::VerificationFailure,
                           "one or more tests failed or timed out");
        out.recommended_exit_code = 1;
    } else {
        out.recommended_exit_code = 0;
    }

    persist_state(evidence_dir, rec);
    out.ok = true;
    out.lifecycle_state = rec.current_state;
    out.failure_state = rec.failure_state;
}

}  // namespace

WrapResult run_wrapped_agent(const WrapConfig& config) {
    WrapResult out;
    LifecycleRecord rec;
    rec.mode = WorkflowMode::Wrap;
    rec.run_id = evidence::generate_run_id();
    rec.created_at = execution::utc_timestamp_iso8601();
    rec.updated_at = rec.created_at;
    out.run_id = rec.run_id;

    std::string err;
    if (config.policy_path.empty() || config.evidence_dir.empty()) {
        out.error_message = "policy_path and evidence_dir are required";
        return out;
    }
    if (config.agent_command.empty() || config.agent_command.front().empty() ||
        config.agent_command.front().front() != '/') {
        out.error_message = "agent command executable must be an absolute path";
        return out;
    }

    if (!ensure_dir_0700(config.evidence_dir, err) ||
        !ensure_dir_0700(config.evidence_dir + "/logs", err)) {
        out.error_message = err;
        return out;
    }
    persist_state(config.evidence_dir, rec);

    execution::ExecutionPolicy policy;
    if (!execution::load_execution_policy(config.policy_path, policy, err)) {
        rec.record_failure(FailureState::InfrastructureFailure, err);
        persist_state(config.evidence_dir, rec);
        out.failure_state = rec.failure_state;
        out.error_message = err;
        return out;
    }
    rec.policy_id = policy.policy_id;
    out.policy_id = policy.policy_id;
    out.policy_schema_version = policy.schema_version;
    out.policy_sha256 = policy.policy_sha256;
    out.egress_enabled = policy.egress.enabled;

    // Optional host-side controlled AF_UNIX egress proxy (deny-by-default).
    // Agent remains inside isolated CLONE_NEWNET with loopback DOWN.
    std::unique_ptr<net::EgressProxy> egress_proxy;
    if (policy.egress.enabled) {
        egress_proxy = std::make_unique<net::EgressProxy>(policy.egress);
        if (!egress_proxy->start(err)) {
            rec.record_failure(FailureState::InfrastructureFailure,
                               "failed to start egress proxy: " + err);
            persist_state(config.evidence_dir, rec);
            out.failure_state = rec.failure_state;
            out.error_message = "failed to start egress proxy: " + err;
            return out;
        }
        out.network_note =
            "Controlled AF_UNIX egress proxy enabled (hostname/port-level filtering only; "
            "no TLS interception; direct AF_INET/AF_INET6 disabled inside CLONE_NEWNET).";
    }

    git::GitRepository repo;
    if (!git::GitRepository::open(config.repo_path, repo, err)) {
        rec.record_failure(FailureState::InfrastructureFailure, err);
        persist_state(config.evidence_dir, rec);
        out.failure_state = rec.failure_state;
        out.error_message = err;
        return out;
    }

    // 1. Materialize clean baseline into an isolated candidate workspace.
    TempWorkspace ws;
    std::string baseline_oid;
    std::string head_oid;
    if (!create_baseline_workspace(repo, config.base_ref, ws, baseline_oid, head_oid, err)) {
        rec.record_failure(FailureState::SnapshotFailure, err);
        persist_state(config.evidence_dir, rec);
        out.failure_state = rec.failure_state;
        out.error_message = err;
        return out;
    }
    rec.baseline_oid = baseline_oid;
    out.baseline_oid = baseline_oid;
    (void)rec.transition(LifecycleState::CandidateReady, "clean baseline materialized", err);
    persist_state(config.evidence_dir, rec);

    // 2. Execute external agent inside full mandatory SafeBox isolation.
    // Network stays disabled by default (enable_net_ns = !policy.allow_network).
    LaunchConfig cfg;
    cfg.executable = config.agent_command[0];
    for (std::size_t i = 1; i < config.agent_command.size(); ++i) {
        cfg.args.push_back(config.agent_command[i]);
    }
    cfg.working_directory = "/workspace";
    cfg.env = policy.env_allowlist;
    if (egress_proxy) {
        cfg.env.push_back(std::string("SAFEBOX_EGRESS_SOCKET=") + net::kSandboxEgressSocketPath);
    }
    const std::uint64_t agent_timeout =
        (config.agent_timeout_ms > 0) ? config.agent_timeout_ms : policy.timeout_ms;
    cfg.timeout = std::chrono::milliseconds(static_cast<std::int64_t>(agent_timeout));
    cfg.max_output_bytes = policy.max_output_bytes;

    cfg.enable_user_ns = true;
    cfg.enable_mount_ns = true;
    cfg.enable_pid_ns = true;
    cfg.enable_net_ns = !policy.allow_network;

    cfg.rootfs.enabled = true;
    cfg.rootfs.mount_tmp = true;
    cfg.rootfs.mount_proc = true;
    cfg.rootfs.mount_dev = true;
    if (egress_proxy) {
        cfg.rootfs.mount_run = true;
        cfg.rootfs.mounts.push_back(
            {egress_proxy->socket_path(), net::kSandboxEgressSocketPath, true, false, false});
    }
    cfg.rootfs.mounts.push_back({"/usr", "/usr", false, true, false});
    cfg.rootfs.mounts.push_back({"/etc/ld.so.cache", "/etc/ld.so.cache", false, false, false});
    // Only the isolated candidate workspace is mounted writable at /workspace.
    // Original repo, policy, evidence dir, and signing keys are never mounted.
    cfg.rootfs.mounts.push_back({ws.work_dir(), "/workspace", true, false, false});
    for (const auto& extra : policy.extra_ro_mounts) {
        cfg.rootfs.mounts.push_back({extra.source, extra.destination, false, extra.allow_exec, false});
    }
    cfg.rootfs.symlinks.push_back({"/bin", "usr/bin"});
    cfg.rootfs.symlinks.push_back({"/lib", "usr/lib"});
    cfg.rootfs.symlinks.push_back({"/lib64", "usr/lib64"});

    cfg.landlock.enabled = true;
    cfg.landlock.rules.push_back({"/usr", true, false, true});
    cfg.landlock.rules.push_back({"/etc/ld.so.cache", true, false, false});
    cfg.landlock.rules.push_back({"/dev", true, true, false});
    cfg.landlock.rules.push_back({"/proc", true, false, false});
    cfg.landlock.rules.push_back({"/tmp", true, true, false});
    cfg.landlock.rules.push_back({"/workspace", true, true, false});
    if (egress_proxy) {
        cfg.landlock.rules.push_back({net::kSandboxEgressSocketPath, true, true, false});
    }
    for (const auto& p : policy.extra_landlock_rx_paths) {
        cfg.landlock.rules.push_back({p, true, false, true});
    }
    for (const auto& p : policy.extra_landlock_ro_paths) {
        cfg.landlock.rules.push_back({p, true, false, false});
    }

    cfg.seccomp.profile = SeccompProfile::Default;

    const bool use_rlimits = policy.cpu_seconds.has_value() ||
                             policy.max_open_files.has_value() ||
                             policy.max_file_size_bytes.has_value() ||
                             policy.max_core_bytes.has_value() ||
                             policy.address_space_bytes.has_value();
    cfg.resources.enable_cgroups = policy.enable_cgroups;
    cfg.resources.require_cgroups = policy.require_cgroups;
    cfg.resources.cgroup_parent = policy.cgroup_parent;
    cfg.resources.memory_bytes = policy.memory_bytes;
    cfg.resources.max_pids = policy.max_pids;
    cfg.resources.enable_rlimits = use_rlimits;
    cfg.resources.require_rlimits = policy.require_isolation;
    cfg.resources.cpu_seconds = policy.cpu_seconds;
    cfg.resources.max_open_files = policy.max_open_files;
    cfg.resources.max_file_size_bytes = policy.max_file_size_bytes;
    cfg.resources.max_core_bytes = policy.max_core_bytes;
    cfg.resources.address_space_bytes = policy.address_space_bytes;

    out.agent.isolation_requested.user_ns = true;
    out.agent.isolation_requested.mount_ns = true;
    out.agent.isolation_requested.pid_ns = true;
    out.agent.isolation_requested.net_ns = !policy.allow_network;
    out.agent.isolation_requested.rootfs = true;
    out.agent.isolation_requested.landlock = true;
    out.agent.isolation_requested.seccomp = true;
    out.agent.isolation_requested.cgroups = policy.require_cgroups;
    out.agent.isolation_requested.rlimits = use_rlimits;

    (void)rec.transition(LifecycleState::AgentRunning, "launching sandboxed agent", err);
    persist_state(config.evidence_dir, rec);

    const auto start = std::chrono::steady_clock::now();
    LaunchResult lr = run_process(cfg);
    std::string egress_audit_data;
    if (egress_proxy) {
        egress_proxy->stop();
        const auto est = egress_proxy->stats();
        out.egress_allowed = est.allowed_connections;
        out.egress_denied = est.denied_connections;
        egress_audit_data = egress_proxy->audit_jsonl();
        std::string aerr;
        out.egress_audit_artifact = "logs/egress_audit.jsonl";
        (void)write_log_0400(config.evidence_dir + "/" + out.egress_audit_artifact,
                             egress_audit_data, aerr);
    }
    out.agent.duration_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - start)
                                .count();
    out.agent.executed = lr.ok();
    out.agent.exited = lr.exited;
    out.agent.exit_code = lr.exit_code;
    out.agent.signaled = lr.signaled;
    out.agent.term_signal = lr.term_signal;
    out.agent.timed_out = lr.timed_out;
    out.agent.isolation_enforced = lr.isolation;

    std::string missing_iso;
    out.agent.security_enforcement_ok = check_isolation_satisfied(
        out.agent.isolation_requested, out.agent.isolation_enforced, missing_iso);

    // Always persist agent stdout/stderr outside the workspace.
    const std::string agent_stdout_rel = "logs/agent.stdout";
    const std::string agent_stderr_rel = "logs/agent.stderr";
    std::string log_err;
    (void)write_log_0400(config.evidence_dir + "/" + agent_stdout_rel, lr.stdout_data, log_err);
    (void)write_log_0400(config.evidence_dir + "/" + agent_stderr_rel, lr.stderr_data, log_err);
    out.agent.stdout_artifact = agent_stdout_rel;
    out.agent.stderr_artifact = agent_stderr_rel;

    if (!lr.ok()) {
        out.agent.failure_reason = lr.error_message;
        const FailureState fs = out.agent.security_enforcement_ok
            ? FailureState::InfrastructureFailure
            : FailureState::SecurityEnforcementFailure;
        rec.record_failure(fs, lr.error_message);
        persist_state(config.evidence_dir, rec);
        out.ok = false;
        out.lifecycle_state = rec.current_state;
        out.failure_state = rec.failure_state;
        out.error_message = lr.error_message;
        out.recommended_exit_code = 2;
        return out;
    }

    if (policy.require_isolation && !out.agent.security_enforcement_ok) {
        out.agent.failure_reason = "mandatory isolation controls failed: " + missing_iso;
        rec.record_failure(FailureState::SecurityEnforcementFailure, out.agent.failure_reason);
        persist_state(config.evidence_dir, rec);
        out.ok = false;
        out.lifecycle_state = rec.current_state;
        out.failure_state = rec.failure_state;
        out.error_message = out.agent.failure_reason;
        out.recommended_exit_code = 2;
        return out;
    }

    if (lr.timed_out) {
        out.agent.failure_reason = "agent exceeded timeout_ms=" + std::to_string(agent_timeout);
        rec.record_failure(FailureState::AgentFailure, out.agent.failure_reason);
        persist_state(config.evidence_dir, rec);
        out.ok = false;
        out.lifecycle_state = rec.current_state;
        out.failure_state = rec.failure_state;
        out.error_message = out.agent.failure_reason;
        out.recommended_exit_code = 1;
        return out;
    }

    if (lr.signaled || !lr.exited || lr.exit_code != 0) {
        out.agent.failure_reason = lr.signaled
            ? "agent terminated by signal " + std::to_string(lr.term_signal)
            : "agent exited with code " + std::to_string(lr.exit_code);
        rec.record_failure(FailureState::AgentFailure, out.agent.failure_reason);
        persist_state(config.evidence_dir, rec);
        out.ok = false;
        out.lifecycle_state = rec.current_state;
        out.failure_state = rec.failure_state;
        out.error_message = out.agent.failure_reason;
        out.recommended_exit_code = 1;
        return out;
    }

    // 3. Capture candidate changes produced by agent in isolated workspace.
    git::ChangeSet cs;
    std::vector<CapturedChange> captured;
    std::string candidate_id;
    bool promotable = true;
    std::string non_promotable_reason;
    if (!capture_workspace_changes(repo, config.base_ref, baseline_oid, head_oid,
                                   ws.work_dir(), cs, captured, candidate_id,
                                   promotable, non_promotable_reason, err)) {
        rec.record_failure(FailureState::SnapshotFailure, err);
        persist_state(config.evidence_dir, rec);
        out.ok = false;
        out.lifecycle_state = rec.current_state;
        out.failure_state = rec.failure_state;
        out.error_message = err;
        out.recommended_exit_code = 2;
        return out;
    }

    rec.candidate_id = candidate_id;
    (void)rec.transition(LifecycleState::CandidateCaptured, "agent changes captured", err);
    persist_state(config.evidence_dir, rec);

    std::map<std::string, std::string> extra_artifacts{
        {agent_stdout_rel, lr.stdout_data},
        {agent_stderr_rel, lr.stderr_data},
    };
    if (!out.egress_audit_artifact.empty()) {
        extra_artifacts[out.egress_audit_artifact] = egress_audit_data;
    }
    finish_verification_pipeline(
        WorkflowMode::Wrap, repo, ws.work_dir(), candidate_id, cs, captured,
        promotable, non_promotable_reason, policy, config.evidence_dir,
        config.signing_key_path, config.test_patterns, extra_artifacts, rec, out);
    return out;
}

WrapResult run_snapshot_verification(const SnapshotVerifyConfig& config) {
    WrapResult out;
    out.network_note =
        "Snapshot mode verifies changes AFTER they were made outside SafeBox; "
        "it cannot prevent unsafe actions taken prior to snapshot capture.";

    LifecycleRecord rec;
    rec.mode = WorkflowMode::Snapshot;
    rec.run_id = evidence::generate_run_id();
    rec.created_at = execution::utc_timestamp_iso8601();
    rec.updated_at = rec.created_at;
    out.run_id = rec.run_id;

    std::string err;
    if (config.policy_path.empty() || config.evidence_dir.empty()) {
        out.error_message = "policy_path and evidence_dir are required";
        return out;
    }

    if (!ensure_dir_0700(config.evidence_dir, err) ||
        !ensure_dir_0700(config.evidence_dir + "/logs", err)) {
        out.error_message = err;
        return out;
    }
    persist_state(config.evidence_dir, rec);

    execution::ExecutionPolicy policy;
    if (!execution::load_execution_policy(config.policy_path, policy, err)) {
        rec.record_failure(FailureState::InfrastructureFailure, err);
        persist_state(config.evidence_dir, rec);
        out.failure_state = rec.failure_state;
        out.error_message = err;
        return out;
    }
    rec.policy_id = policy.policy_id;
    out.policy_id = policy.policy_id;
    out.policy_schema_version = policy.schema_version;
    out.policy_sha256 = policy.policy_sha256;
    out.egress_enabled = policy.egress.enabled;

    // Optional host-side controlled AF_UNIX egress proxy (deny-by-default).
    // Agent remains inside isolated CLONE_NEWNET with loopback DOWN.
    std::unique_ptr<net::EgressProxy> egress_proxy;
    if (policy.egress.enabled) {
        egress_proxy = std::make_unique<net::EgressProxy>(policy.egress);
        if (!egress_proxy->start(err)) {
            rec.record_failure(FailureState::InfrastructureFailure,
                               "failed to start egress proxy: " + err);
            persist_state(config.evidence_dir, rec);
            out.failure_state = rec.failure_state;
            out.error_message = "failed to start egress proxy: " + err;
            return out;
        }
        out.network_note =
            "Controlled AF_UNIX egress proxy enabled (hostname/port-level filtering only; "
            "no TLS interception; direct AF_INET/AF_INET6 disabled inside CLONE_NEWNET).";
    }

    git::GitRepository repo;
    if (!git::GitRepository::open(config.repo_path, repo, err)) {
        rec.record_failure(FailureState::InfrastructureFailure, err);
        persist_state(config.evidence_dir, rec);
        out.failure_state = rec.failure_state;
        out.error_message = err;
        return out;
    }

    CandidateSnapshot snap;
    if (!create_snapshot_workspace(repo, config.base_ref, snap, err, config.snapshot_delay_ms)) {
        rec.record_failure(FailureState::SnapshotFailure, err);
        persist_state(config.evidence_dir, rec);
        out.ok = false;
        out.lifecycle_state = rec.current_state;
        out.failure_state = rec.failure_state;
        out.error_message = err;
        out.recommended_exit_code = 2;
        return out;
    }

    rec.baseline_oid = snap.baseline_oid;
    rec.candidate_id = snap.candidate_id;
    (void)rec.transition(LifecycleState::CandidateReady, "snapshot workspace prepared", err);
    // Snapshot mode transitions directly to candidate_captured (never agent_running).
    (void)rec.transition(LifecycleState::CandidateCaptured, "snapshot captured and verified consistent", err);
    persist_state(config.evidence_dir, rec);

    std::map<std::string, std::string> extra_artifacts;
    finish_verification_pipeline(
        WorkflowMode::Snapshot, repo, snap.workspace.work_dir(), snap.candidate_id,
        snap.change_set, snap.captured_changes, snap.promotable,
        snap.non_promotable_reason, policy, config.evidence_dir,
        config.signing_key_path, config.test_patterns, extra_artifacts, rec, out);
    return out;
}

}  // namespace safebox::lifecycle
