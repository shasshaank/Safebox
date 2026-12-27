#include "safebox/lifecycle/approval.hpp"

#include "safebox/evidence/crypto.hpp"
#include "safebox/evidence/evidence_verifier.hpp"
#include "safebox/execution/test_runner.hpp"
#include "safebox/unique_fd.hpp"
#include "safebox/util/json.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <sstream>
#include <string>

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

bool write_file_excl_0400(const std::string& path,
                          const std::string& content,
                          std::string& error) {
    UniqueFd fd(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (!fd) {
        error = "failed to create approval file " + path + ": " + std::strerror(errno);
        return false;
    }
    std::size_t off = 0;
    while (off < content.size()) {
        ssize_t n = ::write(fd.get(), content.data() + off, content.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            error = "write(" + path + ") failed: " + std::strerror(errno);
            ::unlink(path.c_str());
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    (void)::fchmod(fd.get(), 0400);
    return true;
}

std::size_t get_size_field(const json::Value* obj, const char* key) {
    if (!obj) return 0;
    const auto* v = obj->find(key);
    if (!v || !v->is_int() || v->int_val < 0) return 0;
    return static_cast<std::size_t>(v->int_val);
}

std::string get_str_field(const json::Value* obj, const char* key) {
    if (!obj) return {};
    const auto* v = obj->find(key);
    return (v && v->is_string()) ? v->string_val : std::string{};
}

}  // namespace

bool load_approval_record(const std::string& approval_path,
                          ApprovalRecord& out,
                          std::string& error) {
    out = ApprovalRecord{};
    std::string raw;
    if (!read_file_nofollow(approval_path, raw, error)) {
        return false;
    }
    json::Value root;
    if (!json::parse(raw, root, error) || !root.is_object()) {
        if (error.empty()) error = "approval record must be a JSON object";
        return false;
    }
    for (const char* req : {"schema_version", "run_id", "baseline_oid", "candidate_id",
                            "policy_id", "manifest_sha256", "approver", "approved_at"}) {
        if (!root.find(req) || !root.find(req)->is_string()) {
            error = std::string("approval record missing string field: ") + req;
            return false;
        }
    }
    out.schema_version = get_str_field(&root, "schema_version");
    out.run_id = get_str_field(&root, "run_id");
    out.baseline_oid = get_str_field(&root, "baseline_oid");
    out.candidate_id = get_str_field(&root, "candidate_id");
    out.policy_id = get_str_field(&root, "policy_id");
    out.policy_sha256 = get_str_field(&root, "policy_sha256");
    out.manifest_sha256 = get_str_field(&root, "manifest_sha256");
    out.approver = get_str_field(&root, "approver");
    out.approved_at = get_str_field(&root, "approved_at");
    out.note = get_str_field(&root, "note");
    out.signature_status = get_str_field(&root, "signature_status");
    if (const auto* v = root.find("signature_verified"); v && v->is_bool()) {
        out.signature_verified = v->bool_val;
    }
    return true;
}

bool review_evidence(const std::string& evidence_dir,
                     const std::string& public_key_path,
                     ReviewSummary& out,
                     std::string& error) {
    out = ReviewSummary{};
    out.evidence_dir = evidence_dir;

    const auto ver = evidence::verify_evidence_bundle(evidence_dir, public_key_path);
    out.evidence_valid = ver.ok;
    out.signature_status = ver.signature_status;
    out.run_id = ver.run_id;
    out.run_status = ver.run_status;
    out.errors = ver.errors;

    std::string manifest_raw;
    if (!read_file_nofollow(evidence_dir + "/manifest.json", manifest_raw, error)) {
        out.errors.push_back(error);
        return false;
    }
    (void)evidence::sha256_hex(manifest_raw, out.manifest_sha256, error);

    json::Value manifest;
    if (!json::parse(manifest_raw, manifest, error) || !manifest.is_object()) {
        error = "invalid manifest.json";
        out.errors.push_back(error);
        return false;
    }

    out.workflow_mode = get_str_field(&manifest, "workflow_mode");
    out.baseline_oid = get_str_field(&manifest, "baseline_oid");
    out.candidate_id = get_str_field(&manifest, "candidate_id");
    out.policy_id = get_str_field(&manifest, "policy_id");
    if (const auto* v = manifest.find("security_enforcement_complete"); v && v->is_bool()) {
        out.security_enforcement_complete = v->bool_val;
    }

    const auto* summary = manifest.find("summary");
    out.total_tests = get_size_field(summary, "total_tests");
    out.independent_baseline_passed = get_size_field(summary, "independent_baseline_passed");
    out.candidate_authored_passed = get_size_field(summary, "candidate_authored_passed");
    out.failed_tests = get_size_field(summary, "failed_tests");
    out.skipped_tests = get_size_field(summary, "skipped_tests");
    out.timed_out_tests = get_size_field(summary, "timed_out_tests");
    out.terminated_tests = get_size_field(summary, "terminated_tests");
    out.infrastructure_errors = get_size_field(summary, "infrastructure_errors");
    out.security_enforcement_failures = get_size_field(summary, "security_enforcement_failures");
    out.uncertainty_warnings_count = get_size_field(summary, "unresolved_warning_count");

    if (const auto* w = manifest.find("warnings"); w && w->is_array()) {
        for (const auto& item : w->array_val) {
            if (item.is_string()) out.warnings.push_back(item.string_val);
        }
    }

    // Read change_set.json for change count.
    std::string cs_raw;
    if (read_file_nofollow(evidence_dir + "/change_set.json", cs_raw, error)) {
        json::Value cs_j;
        if (json::parse(cs_raw, cs_j, error) && cs_j.is_object()) {
            if (const auto* ch = cs_j.find("changes"); ch && ch->is_array()) {
                out.changes_count = ch->array_val.size();
            }
        }
    }

    // Read verification_plan.json for impact completeness.
    std::string plan_raw;
    if (read_file_nofollow(evidence_dir + "/verification_plan.json", plan_raw, error)) {
        json::Value plan_j;
        if (json::parse(plan_raw, plan_j, error) && plan_j.is_object()) {
            if (const auto* ac = plan_j.find("analysis_complete"); ac && ac->is_bool()) {
                out.analysis_complete = ac->bool_val;
            }
            if (const auto* aff = plan_j.find("affected_components"); aff && aff->is_array()) {
                out.direct_impact_count = aff->array_val.size();
            }
        }
    }

    // Read lifecycle_state.json if present.
    LifecycleRecord rec;
    std::string state_err;
    if (load_lifecycle_record(evidence_dir + "/lifecycle_state.json", rec, state_err)) {
        if (out.workflow_mode.empty()) {
            out.workflow_mode = workflow_mode_name(rec.mode);
        }
        out.lifecycle_state = lifecycle_state_name(rec.current_state);
        out.failure_state = failure_state_name(rec.failure_state);
    }

    // Read approval.json if present.
    ApprovalRecord app;
    std::string app_err;
    if (load_approval_record(evidence_dir + "/approval.json", app, app_err)) {
        out.approved = true;
        out.approver = app.approver;
        out.approved_at = app.approved_at;
    }

    error.clear();
    out.ok = true;
    return true;
}

std::string format_review_text(const ReviewSummary& s) {
    std::ostringstream os;
    os << "SafeBox Verification Review\n"
       << "  Evidence dir:        " << s.evidence_dir << "\n"
       << "  Run ID:              " << s.run_id << "\n"
       << "  Workflow mode:       " << (s.workflow_mode.empty() ? "verify" : s.workflow_mode) << "\n"
       << "  Lifecycle state:     " << (s.lifecycle_state.empty() ? "unknown" : s.lifecycle_state) << "\n"
       << "  Baseline OID:        " << s.baseline_oid << "\n"
       << "  Candidate ID:        " << (s.candidate_id.empty() ? "<none>" : s.candidate_id) << "\n"
       << "  Policy ID:           " << s.policy_id << "\n"
       << "  Manifest SHA-256:    " << s.manifest_sha256 << "\n"
       << "  Changes detected:    " << s.changes_count << "\n"
       << "  Affected components: " << s.direct_impact_count
       << " (analysis_complete=" << (s.analysis_complete ? "true" : "false")
       << ", warnings=" << s.uncertainty_warnings_count << ")\n"
       << "  Tests:\n"
       << "    total:                       " << s.total_tests << "\n"
       << "    independent baseline passed: " << s.independent_baseline_passed << "\n"
       << "    candidate-authored passed:   " << s.candidate_authored_passed << "\n"
       << "    failed:                      " << s.failed_tests << "\n"
       << "    skipped:                     " << s.skipped_tests << "\n"
       << "    timed_out:                   " << s.timed_out_tests << "\n"
       << "    terminated:                  " << s.terminated_tests << "\n"
       << "    infrastructure_errors:       " << s.infrastructure_errors << "\n"
       << "  Security enforced:   " << (s.security_enforcement_complete ? "true" : "false")
       << " (failures=" << s.security_enforcement_failures << ")\n"
       << "  Evidence integrity:  " << (s.evidence_valid ? "valid" : "INVALID")
       << " (signature=" << s.signature_status << ")\n"
       << "  Overall status:      " << s.run_status << "\n"
       << "  Approval:            " << (s.approved ? ("approved by " + s.approver + " at " + s.approved_at)
                                                  : "not yet approved") << "\n";
    if (!s.warnings.empty()) {
        os << "  Warnings:\n";
        for (const auto& w : s.warnings) {
            os << "    ! " << w << "\n";
        }
    }
    if (!s.errors.empty()) {
        os << "  Errors:\n";
        for (const auto& e : s.errors) {
            os << "    * " << e << "\n";
        }
    }
    return os.str();
}

bool approve_evidence(const ApproveOptions& options, ApproveResult& out) {
    out = ApproveResult{};
    if (options.evidence_dir.empty()) {
        out.error_message = "evidence_dir is required";
        return false;
    }

    const std::string approval_path = options.approval_file.empty()
        ? (options.evidence_dir + "/approval.json")
        : options.approval_file;
    out.approval_path = approval_path;

    struct stat existing_st{};
    if (::lstat(approval_path.c_str(), &existing_st) == 0) {
        out.error_message = "approval record already exists: " + approval_path;
        return false;
    }

    // 1. Independently verify evidence bundle first.
    const auto ver = evidence::verify_evidence_bundle(
        options.evidence_dir, options.public_key_path);
    if (!ver.ok) {
        out.error_message = "evidence verification failed; refusing approval";
        if (!ver.errors.empty()) {
            out.error_message += ": " + ver.errors.front();
        }
        return false;
    }
    if (options.require_signature) {
        if (options.public_key_path.empty() || ver.signature_status != "valid") {
            out.error_message = "signature required for approval, but signature_status=" +
                                ver.signature_status;
            return false;
        }
    }

    // 2. Load manifest and reject unsafe / incomplete / failed runs.
    std::string manifest_raw;
    std::string err;
    if (!read_file_nofollow(options.evidence_dir + "/manifest.json", manifest_raw, err)) {
        out.error_message = err;
        return false;
    }
    std::string manifest_sha256;
    if (!evidence::sha256_hex(manifest_raw, manifest_sha256, err)) {
        out.error_message = err;
        return false;
    }
    json::Value manifest;
    if (!json::parse(manifest_raw, manifest, err) || !manifest.is_object()) {
        out.error_message = "invalid manifest.json";
        return false;
    }

    const std::string run_status = get_str_field(&manifest, "run_status");
    const auto* sec_complete = manifest.find("security_enforcement_complete");
    const auto* summary = manifest.find("summary");

    if (run_status == "incomplete" || run_status == "incomplete_security" ||
        run_status == "infrastructure_error" || run_status == "failed") {
        out.error_message = "cannot approve run with run_status=" + run_status;
        return false;
    }
    if (!sec_complete || !sec_complete->is_bool() || !sec_complete->bool_val ||
        get_size_field(summary, "security_enforcement_failures") > 0) {
        out.error_message = "cannot approve run with incomplete security enforcement";
        return false;
    }
    if (get_size_field(summary, "infrastructure_errors") > 0) {
        out.error_message = "cannot approve run with infrastructure errors";
        return false;
    }

    const std::string baseline_oid = get_str_field(&manifest, "baseline_oid");
    const std::string candidate_id = get_str_field(&manifest, "candidate_id");
    const std::string policy_id = get_str_field(&manifest, "policy_id");
    const std::string policy_sha256 = get_str_field(&manifest, "policy_sha256");
    const std::string run_id = get_str_field(&manifest, "run_id");
    if (candidate_id.empty() || baseline_oid.empty()) {
        out.error_message = "evidence manifest missing baseline_oid or candidate_id; cannot bind approval";
        return false;
    }

    // Check lifecycle state if present.
    LifecycleRecord rec;
    const std::string state_path = options.evidence_dir + "/lifecycle_state.json";
    const bool has_state = load_lifecycle_record(state_path, rec, err);
    if (has_state) {
        if (rec.failure_state != FailureState::None) {
            out.error_message = std::string("cannot approve run with failure_state=") +
                                failure_state_name(rec.failure_state);
            return false;
        }
        if (rec.current_state != LifecycleState::AwaitingApproval &&
            rec.current_state != LifecycleState::EvidenceComplete) {
            out.error_message = std::string("cannot approve run in lifecycle state=") +
                                lifecycle_state_name(rec.current_state);
            return false;
        }
    }

    // 3. Build and persist immutable approval record (0400).
    ApprovalRecord app;
    app.schema_version = "1.0";
    app.run_id = run_id;
    app.baseline_oid = baseline_oid;
    app.candidate_id = candidate_id;
    app.policy_id = policy_id;
    app.policy_sha256 = policy_sha256;
    app.manifest_sha256 = manifest_sha256;
    app.approver = options.approver.empty() ? "human" : options.approver;
    app.approved_at = execution::utc_timestamp_iso8601();
    app.note = options.note;
    app.signature_verified = (ver.signature_status == "valid");
    app.signature_status = ver.signature_status;

    const auto obj = json::Value::make_object({
        {"schema_version", json::Value::make_string(app.schema_version)},
        {"run_id", json::Value::make_string(app.run_id)},
        {"baseline_oid", json::Value::make_string(app.baseline_oid)},
        {"candidate_id", json::Value::make_string(app.candidate_id)},
        {"policy_id", json::Value::make_string(app.policy_id)},
        {"policy_sha256", json::Value::make_string(app.policy_sha256)},
        {"manifest_sha256", json::Value::make_string(app.manifest_sha256)},
        {"approver", json::Value::make_string(app.approver)},
        {"approved_at", json::Value::make_string(app.approved_at)},
        {"note", json::Value::make_string(app.note)},
        {"signature_verified", json::Value::make_bool(app.signature_verified)},
        {"signature_status", json::Value::make_string(app.signature_status)},
    });

    if (!write_file_excl_0400(approval_path, json::serialize(obj, true), out.error_message)) {
        return false;
    }

    if (has_state) {
        std::string terr;
        if (rec.current_state == LifecycleState::EvidenceComplete) {
            (void)rec.transition(LifecycleState::AwaitingApproval, "review before approval", terr);
        }
        (void)rec.transition(LifecycleState::Approved, "explicitly approved by " + app.approver, terr);
        (void)save_lifecycle_record(state_path, rec, terr);
    }

    out.ok = true;
    out.record = std::move(app);
    return true;
}

}  // namespace safebox::lifecycle
