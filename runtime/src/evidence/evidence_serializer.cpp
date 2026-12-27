#include "safebox/evidence/evidence_serializer.hpp"

#include "safebox/evidence/crypto.hpp"
#include "safebox/unique_fd.hpp"
#include "safebox/util/json.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace safebox::evidence {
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

bool write_file_atomic(const std::string& path,
                       const std::string& content,
                       mode_t final_mode,
                       std::string& error) {
    const std::string tmp_path = path + ".tmp";
    // Remove stale temp file if writable; ignore ENOENT.
    ::unlink(tmp_path.c_str());

    UniqueFd fd(::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    if (!fd) {
        error = "open(" + tmp_path + ") failed: " + std::strerror(errno);
        return false;
    }
    std::size_t off = 0;
    while (off < content.size()) {
        ssize_t n = ::write(fd.get(), content.data() + off, content.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            error = "write(" + tmp_path + ") failed: " + std::strerror(errno);
            ::unlink(tmp_path.c_str());
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    (void)::fchmod(fd.get(), final_mode);
    fd.reset();

    if (::rename(tmp_path.c_str(), path.c_str()) != 0) {
        error = "rename(" + tmp_path + ", " + path + ") failed: " + std::strerror(errno);
        ::unlink(tmp_path.c_str());
        return false;
    }
    return true;
}

std::string sanitize_filename(const std::string& raw) {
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

json::Value str_vec_to_json(const std::vector<std::string>& v) {
    std::vector<json::Value> arr;
    arr.reserve(v.size());
    for (const auto& s : v) arr.push_back(json::Value::make_string(s));
    return json::Value::make_array(std::move(arr));
}

json::Value isolation_to_json(const IsolationStatus& iso) {
    return json::Value::make_object({
        {"user_ns", json::Value::make_bool(iso.user_ns)},
        {"mount_ns", json::Value::make_bool(iso.mount_ns)},
        {"pid_ns", json::Value::make_bool(iso.pid_ns)},
        {"net_ns", json::Value::make_bool(iso.net_ns)},
        {"rootfs", json::Value::make_bool(iso.rootfs)},
        {"landlock", json::Value::make_bool(iso.landlock)},
        {"seccomp", json::Value::make_bool(iso.seccomp)},
        {"cgroups", json::Value::make_bool(iso.cgroups)},
        {"rlimits", json::Value::make_bool(iso.rlimits)},
    });
}

json::Value build_change_set_json(const git::ChangeSet& cs) {
    std::vector<json::Value> items;
    for (const auto& ch : cs.changes) {
        items.push_back(json::Value::make_object({
            {"path", json::Value::make_string(ch.path)},
            {"old_path", json::Value::make_string(ch.old_path)},
            {"type", json::Value::make_string(git::change_type_name(ch.type))},
            {"baseline_oid", json::Value::make_string(ch.baseline_oid)},
            {"candidate_oid", json::Value::make_string(ch.candidate_oid)},
            {"staged", json::Value::make_bool(ch.staged)},
            {"unstaged", json::Value::make_bool(ch.unstaged)},
            {"untracked", json::Value::make_bool(ch.untracked)},
            {"is_binary", json::Value::make_bool(ch.is_binary)},
            {"mode_changed", json::Value::make_bool(ch.mode_changed)},
        }));
    }
    return json::Value::make_object({
        {"baseline_ref", json::Value::make_string(cs.baseline_ref)},
        {"baseline_oid", json::Value::make_string(cs.baseline_oid)},
        {"head_oid", json::Value::make_string(cs.head_oid)},
        {"changes", json::Value::make_array(std::move(items))},
    });
}

json::Value planned_vec_to_json(const std::vector<provenance::PlannedTestItem>& items) {
    std::vector<json::Value> arr;
    for (const auto& t : items) {
        arr.push_back(json::Value::make_object({
            {"path", json::Value::make_string(t.path)},
            {"baseline_path", json::Value::make_string(t.baseline_path)},
            {"provenance", json::Value::make_string(provenance::provenance_status_name(t.provenance))},
            {"content_changed", json::Value::make_bool(t.content_changed)},
            {"independent", json::Value::make_bool(t.independent)},
            {"reason", json::Value::make_string(t.reason)},
        }));
    }
    return json::Value::make_array(std::move(arr));
}

json::Value build_plan_json(const EvidenceBundle& b) {
    return json::Value::make_object({
        {"analysis_complete", json::Value::make_bool(b.plan.analysis_complete)},
        {"empty", json::Value::make_bool(b.plan.empty)},
        {"changed_components", str_vec_to_json(b.plan.changed_components)},
        {"affected_components", str_vec_to_json(b.plan.affected_components)},
        {"recommended_baseline_tests", planned_vec_to_json(b.plan.recommended_baseline_tests)},
        {"candidate_added_tests", planned_vec_to_json(b.plan.candidate_added_tests)},
        {"candidate_modified_tests", planned_vec_to_json(b.plan.candidate_modified_tests)},
        {"deleted_tests", planned_vec_to_json(b.plan.deleted_tests)},
        {"renamed_tests", planned_vec_to_json(b.plan.renamed_tests)},
        {"unknown_provenance_tests", planned_vec_to_json(b.plan.unknown_provenance_tests)},
        {"suggested_additional_tests", str_vec_to_json(b.plan.suggested_additional_tests)},
        {"uncertainty_warnings", str_vec_to_json(b.plan.uncertainty_warnings)},
    });
}

json::Value build_summary_json(const EvidenceBundle& b) {
    return json::Value::make_object({
        {"total_tests", json::Value::make_int(static_cast<std::int64_t>(b.summary.total))},
        {"passed_tests", json::Value::make_int(static_cast<std::int64_t>(b.summary.passed))},
        {"failed_tests", json::Value::make_int(static_cast<std::int64_t>(b.summary.failed))},
        {"timed_out_tests", json::Value::make_int(static_cast<std::int64_t>(b.summary.timed_out))},
        {"terminated_tests", json::Value::make_int(static_cast<std::int64_t>(b.summary.terminated))},
        {"skipped_tests", json::Value::make_int(static_cast<std::int64_t>(b.summary.skipped))},
        {"infrastructure_errors", json::Value::make_int(static_cast<std::int64_t>(b.summary.infrastructure_errors))},
        {"independent_baseline_passed", json::Value::make_int(static_cast<std::int64_t>(b.summary.independent_baseline_passed))},
        {"candidate_authored_passed", json::Value::make_int(static_cast<std::int64_t>(b.summary.candidate_authored_passed))},
        {"security_enforcement_failures", json::Value::make_int(static_cast<std::int64_t>(b.summary.security_enforcement_failures))},
        {"unresolved_warning_count", json::Value::make_int(static_cast<std::int64_t>(b.analysis_warnings.size()))},
    });
}

}  // namespace

EvidenceWriteResult write_evidence_bundle(const EvidenceBundle& bundle,
                                          const std::string& evidence_dir,
                                          const std::string& signing_key_path) {
    EvidenceWriteResult out;
    if (evidence_dir.empty()) {
        out.error_message = "evidence_dir must not be empty";
        return out;
    }

    const std::string logs_dir = evidence_dir + "/logs";
    if (!ensure_dir_0700(evidence_dir, out.error_message) ||
        !ensure_dir_0700(logs_dir, out.error_message)) {
        return out;
    }

    const std::string manifest_path = evidence_dir + "/manifest.json";
    out.manifest_path = manifest_path;

    // Write initial incomplete manifest so an interrupted run can never look complete.
    {
        auto partial = json::Value::make_object({
            {"schema_version", json::Value::make_string(bundle.schema_version)},
            {"safebox_version", json::Value::make_string(bundle.safebox_version)},
            {"run_id", json::Value::make_string(bundle.run_id)},
            {"timestamp", json::Value::make_string(bundle.timestamp)},
            {"policy_id", json::Value::make_string(bundle.policy_id)},
            {"bundle_complete", json::Value::make_bool(false)},
            {"run_status", json::Value::make_string("incomplete")},
            {"artifacts", json::Value::make_object({})},
            {"summary", build_summary_json(bundle)},
        });
        std::string err;
        (void)write_file_atomic(manifest_path, json::serialize(partial, true), 0600, err);
    }

    std::map<std::string, std::string> artifacts;
    auto save_artifact = [&](const std::string& rel_path, const std::string& content) -> bool {
        const std::string full = evidence_dir + "/" + rel_path;
        if (!write_file_atomic(full, content, 0400, out.error_message)) {
            return false;
        }
        std::string hex;
        if (!sha256_hex(content, hex, out.error_message)) {
            return false;
        }
        artifacts[rel_path] = std::move(hex);
        return true;
    };

    // 1. Write stdout/stderr log artifacts first and collect their hashes.
    std::vector<json::Value> test_items;
    std::vector<json::Value> resource_items;
    for (const auto& t : bundle.test_results) {
        const std::string base = sanitize_filename(t.test_id);
        const std::string stdout_rel = "logs/" + base + ".stdout";
        const std::string stderr_rel = "logs/" + base + ".stderr";
        if (!save_artifact(stdout_rel, t.stdout_data) ||
            !save_artifact(stderr_rel, t.stderr_data)) {
            return out;
        }

        test_items.push_back(json::Value::make_object({
            {"test_id", json::Value::make_string(t.test_id)},
            {"test_path", json::Value::make_string(t.test_path)},
            {"category", json::Value::make_string(execution::test_category_name(t.category))},
            {"provenance", json::Value::make_string(provenance::provenance_status_name(t.provenance))},
            {"independent", json::Value::make_bool(t.independent)},
            {"baseline_materialized", json::Value::make_bool(t.baseline_materialized)},
            {"baseline_oid", json::Value::make_string(t.baseline_oid)},
            {"baseline_sha256", json::Value::make_string(t.baseline_sha256)},
            {"command", str_vec_to_json(t.command)},
            {"started_at", json::Value::make_string(t.started_at)},
            {"finished_at", json::Value::make_string(t.finished_at)},
            {"duration_ms", json::Value::make_int(t.duration_ms)},
            {"exited", json::Value::make_bool(t.exited)},
            {"exit_code", json::Value::make_int(t.exit_code)},
            {"signaled", json::Value::make_bool(t.signaled)},
            {"term_signal", json::Value::make_int(t.term_signal)},
            {"timed_out", json::Value::make_bool(t.timed_out)},
            {"stdout_truncated", json::Value::make_bool(t.stdout_truncated)},
            {"stderr_truncated", json::Value::make_bool(t.stderr_truncated)},
            {"stdout_artifact", json::Value::make_string(stdout_rel)},
            {"stdout_sha256", json::Value::make_string(artifacts[stdout_rel])},
            {"stderr_artifact", json::Value::make_string(stderr_rel)},
            {"stderr_sha256", json::Value::make_string(artifacts[stderr_rel])},
            {"isolation_requested", isolation_to_json(t.isolation_requested)},
            {"isolation_enforced", isolation_to_json(t.isolation_enforced)},
            {"security_enforcement_ok", json::Value::make_bool(t.security_enforcement_ok)},
            {"status", json::Value::make_string(execution::test_status_name(t.status))},
            {"failure_reason", json::Value::make_string(t.failure_reason)},
        }));

        // Honest resource telemetry: emit null when cgroup measurement unavailable.
        const auto& r = t.resources;
        const bool has_cg = r.cgroup_delegated && !r.cgroup_path.empty();
        resource_items.push_back(json::Value::make_object({
            {"test_id", json::Value::make_string(t.test_id)},
            {"cgroup_v2_mounted", json::Value::make_bool(r.cgroup_v2_mounted)},
            {"cgroup_delegated", json::Value::make_bool(r.cgroup_delegated)},
            {"cgroup_controllers", json::Value::make_string(r.cgroup_controllers)},
            {"cgroup_cleaned_up", json::Value::make_bool(r.cgroup_cleaned_up)},
            {"oom_killed", has_cg ? json::Value::make_bool(r.oom_killed) : json::Value::make_null()},
            {"pids_max_hit", has_cg ? json::Value::make_bool(r.pids_max_hit) : json::Value::make_null()},
            {"memory_peak_bytes", has_cg ? json::Value::make_int(static_cast<std::int64_t>(r.memory_peak_bytes)) : json::Value::make_null()},
            {"pids_peak", has_cg ? json::Value::make_int(static_cast<std::int64_t>(r.pids_peak)) : json::Value::make_null()},
            {"cpu_usage_usec", has_cg ? json::Value::make_int(static_cast<std::int64_t>(r.cpu_usage_usec)) : json::Value::make_null()},
            {"timed_out", json::Value::make_bool(t.timed_out)},
            {"limits", json::Value::make_object({
                {"cgroup_cpu_max", json::Value::make_string(limit_state_name(r.cgroup_cpu_max))},
                {"cgroup_memory_max", json::Value::make_string(limit_state_name(r.cgroup_memory_max))},
                {"cgroup_memory_swap_max", json::Value::make_string(limit_state_name(r.cgroup_memory_swap_max))},
                {"cgroup_pids_max", json::Value::make_string(limit_state_name(r.cgroup_pids_max))},
                {"rlimit_cpu", json::Value::make_string(limit_state_name(r.rlimit_cpu))},
                {"rlimit_as", json::Value::make_string(limit_state_name(r.rlimit_as))},
                {"rlimit_nofile", json::Value::make_string(limit_state_name(r.rlimit_nofile))},
                {"rlimit_fsize", json::Value::make_string(limit_state_name(r.rlimit_fsize))},
                {"rlimit_core", json::Value::make_string(limit_state_name(r.rlimit_core))},
            })},
        }));
    }

    // 2. Write structured JSON artifacts.
    if (!save_artifact("change_set.json", json::serialize(build_change_set_json(bundle.change_set), true)) ||
        !save_artifact("verification_plan.json", json::serialize(build_plan_json(bundle), true)) ||
        !save_artifact("test_results.json", json::serialize(json::Value::make_object({
            {"tests", json::Value::make_array(std::move(test_items))},
        }), true)) ||
        !save_artifact("resource_usage.json", json::serialize(json::Value::make_object({
            {"resources", json::Value::make_array(std::move(resource_items))},
        }), true))) {
        return out;
    }

    // 2b. Optional promotable candidate payload and extra artifacts (e.g. agent logs).
    if (!bundle.candidate_changes_json.empty()) {
        if (!save_artifact("candidate_changes.json", bundle.candidate_changes_json)) {
            return out;
        }
    }
    for (const auto& [rel_path, content] : bundle.extra_artifacts) {
        if (!save_artifact(rel_path, content)) {
            return out;
        }
    }

    // 3. Finalize canonical manifest.json.
    std::map<std::string, json::Value> art_obj;
    for (const auto& [k, h] : artifacts) {
        art_obj[k] = json::Value::make_string(h);
    }

    std::map<std::string, json::Value> manifest_fields{
        {"schema_version", json::Value::make_string(bundle.schema_version)},
        {"safebox_version", json::Value::make_string(bundle.safebox_version)},
        {"run_id", json::Value::make_string(bundle.run_id)},
        {"timestamp", json::Value::make_string(bundle.timestamp)},
        {"policy_id", json::Value::make_string(bundle.policy_id)},
        {"baseline_oid", json::Value::make_string(bundle.change_set.baseline_oid)},
        {"head_oid", json::Value::make_string(bundle.change_set.head_oid)},
        {"bundle_complete", json::Value::make_bool(bundle.bundle_complete)},
        {"security_enforcement_complete", json::Value::make_bool(bundle.security_enforcement_complete)},
        {"run_status", json::Value::make_string(bundle.run_status)},
        {"artifacts", json::Value::make_object(std::move(art_obj))},
        {"summary", build_summary_json(bundle)},
        {"warnings", str_vec_to_json(bundle.analysis_warnings)},
    };
    if (!bundle.policy_schema_version.empty()) {
        manifest_fields["policy_schema_version"] = json::Value::make_string(bundle.policy_schema_version);
    }
    if (!bundle.policy_sha256.empty()) {
        manifest_fields["policy_sha256"] = json::Value::make_string(bundle.policy_sha256);
    }
    if (!bundle.workflow_mode.empty()) {
        manifest_fields["workflow_mode"] = json::Value::make_string(bundle.workflow_mode);
    }
    if (!bundle.candidate_id.empty()) {
        manifest_fields["candidate_id"] = json::Value::make_string(bundle.candidate_id);
    }
    auto manifest = json::Value::make_object(std::move(manifest_fields));

    const std::string manifest_bytes = json::serialize(manifest, true);
    if (!write_file_atomic(manifest_path, manifest_bytes, 0400, out.error_message)) {
        return out;
    }
    if (!sha256_hex(manifest_bytes, out.manifest_sha256, out.error_message)) {
        return out;
    }

    out.artifact_hashes = std::move(artifacts);
    out.complete = bundle.bundle_complete;

    // 4. Optional detached Ed25519 signature (only when complete).
    if (!signing_key_path.empty()) {
        if (!bundle.bundle_complete) {
            out.error_message = "refusing to sign incomplete evidence bundle";
            return out;
        }
        std::string sig_b64;
        std::string pub_pem;
        if (!ed25519_sign_base64(signing_key_path, manifest_bytes, sig_b64, pub_pem, out.error_message)) {
            return out;
        }
        if (!pub_pem.empty()) {
            (void)sha256_hex(pub_pem, out.public_key_sha256, out.error_message);
        }
        const std::string sig_path = evidence_dir + "/manifest.sig";
        if (!write_file_atomic(sig_path, sig_b64 + "\n", 0400, out.error_message)) {
            return out;
        }
        out.signature_path = sig_path;
        out.signed_ok = true;
    }

    out.ok = true;
    return out;
}

}  // namespace safebox::evidence
