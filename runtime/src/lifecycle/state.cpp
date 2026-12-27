#include "safebox/lifecycle/state.hpp"

#include "safebox/evidence/crypto.hpp"
#include "safebox/execution/test_runner.hpp"
#include "safebox/unique_fd.hpp"
#include "safebox/util/json.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <string>
#include <vector>

namespace safebox::lifecycle {
namespace {

bool write_file_atomic_0600(const std::string& path,
                            const std::string& content,
                            std::string& error) {
    const std::string tmp = path + ".tmp";
    ::unlink(tmp.c_str());

    UniqueFd fd(::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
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
    (void)::fchmod(fd.get(), 0600);
    fd.reset();
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        error = "rename(" + tmp + ", " + path + ") failed: " + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

bool read_regular_file(const std::string& path, std::string& out, std::string& error) {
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
            if (out.size() > 8 * 1024 * 1024) {
                error = "lifecycle state file exceeds size limit";
                return false;
            }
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

}  // namespace

const char* workflow_mode_name(WorkflowMode mode) noexcept {
    switch (mode) {
        case WorkflowMode::Wrap:     return "wrap";
        case WorkflowMode::Snapshot: return "snapshot";
    }
    return "snapshot";
}

const char* lifecycle_state_name(LifecycleState state) noexcept {
    switch (state) {
        case LifecycleState::Created:             return "created";
        case LifecycleState::CandidateReady:      return "candidate_ready";
        case LifecycleState::AgentRunning:        return "agent_running";
        case LifecycleState::CandidateCaptured:   return "candidate_captured";
        case LifecycleState::Analyzed:            return "analyzed";
        case LifecycleState::VerificationRunning: return "verification_running";
        case LifecycleState::EvidenceComplete:    return "evidence_complete";
        case LifecycleState::AwaitingApproval:    return "awaiting_approval";
        case LifecycleState::Approved:            return "approved";
        case LifecycleState::Promoted:            return "promoted";
    }
    return "created";
}

const char* failure_state_name(FailureState failure) noexcept {
    switch (failure) {
        case FailureState::None:                       return "none";
        case FailureState::AgentFailure:               return "agent_failure";
        case FailureState::SnapshotFailure:            return "snapshot_failure";
        case FailureState::AnalysisIncomplete:         return "analysis_incomplete";
        case FailureState::VerificationFailure:        return "verification_failure";
        case FailureState::InfrastructureFailure:      return "infrastructure_failure";
        case FailureState::SecurityEnforcementFailure: return "security_enforcement_failure";
        case FailureState::EvidenceIntegrityFailure:   return "evidence_integrity_failure";
        case FailureState::ApprovalRejected:           return "approval_rejected";
        case FailureState::PromotionConflict:          return "promotion_conflict";
        case FailureState::PromotionFailure:           return "promotion_failure";
    }
    return "none";
}

bool parse_workflow_mode(const std::string& s, WorkflowMode& out) noexcept {
    if (s == "wrap") { out = WorkflowMode::Wrap; return true; }
    if (s == "snapshot") { out = WorkflowMode::Snapshot; return true; }
    return false;
}

bool parse_lifecycle_state(const std::string& s, LifecycleState& out) noexcept {
    if (s == "created") { out = LifecycleState::Created; return true; }
    if (s == "candidate_ready") { out = LifecycleState::CandidateReady; return true; }
    if (s == "agent_running") { out = LifecycleState::AgentRunning; return true; }
    if (s == "candidate_captured") { out = LifecycleState::CandidateCaptured; return true; }
    if (s == "analyzed") { out = LifecycleState::Analyzed; return true; }
    if (s == "verification_running") { out = LifecycleState::VerificationRunning; return true; }
    if (s == "evidence_complete") { out = LifecycleState::EvidenceComplete; return true; }
    if (s == "awaiting_approval") { out = LifecycleState::AwaitingApproval; return true; }
    if (s == "approved") { out = LifecycleState::Approved; return true; }
    if (s == "promoted") { out = LifecycleState::Promoted; return true; }
    return false;
}

bool parse_failure_state(const std::string& s, FailureState& out) noexcept {
    if (s == "none") { out = FailureState::None; return true; }
    if (s == "agent_failure") { out = FailureState::AgentFailure; return true; }
    if (s == "snapshot_failure") { out = FailureState::SnapshotFailure; return true; }
    if (s == "analysis_incomplete") { out = FailureState::AnalysisIncomplete; return true; }
    if (s == "verification_failure") { out = FailureState::VerificationFailure; return true; }
    if (s == "infrastructure_failure") { out = FailureState::InfrastructureFailure; return true; }
    if (s == "security_enforcement_failure") { out = FailureState::SecurityEnforcementFailure; return true; }
    if (s == "evidence_integrity_failure") { out = FailureState::EvidenceIntegrityFailure; return true; }
    if (s == "approval_rejected") { out = FailureState::ApprovalRejected; return true; }
    if (s == "promotion_conflict") { out = FailureState::PromotionConflict; return true; }
    if (s == "promotion_failure") { out = FailureState::PromotionFailure; return true; }
    return false;
}

bool is_valid_transition(WorkflowMode mode,
                         LifecycleState from,
                         LifecycleState to) noexcept {
    switch (from) {
        case LifecycleState::Created:
            return to == LifecycleState::CandidateReady;
        case LifecycleState::CandidateReady:
            if (mode == WorkflowMode::Wrap) {
                return to == LifecycleState::AgentRunning;
            }
            // Snapshot mode must NOT enter agent_running.
            return to == LifecycleState::CandidateCaptured;
        case LifecycleState::AgentRunning:
            return mode == WorkflowMode::Wrap && to == LifecycleState::CandidateCaptured;
        case LifecycleState::CandidateCaptured:
            return to == LifecycleState::Analyzed;
        case LifecycleState::Analyzed:
            return to == LifecycleState::VerificationRunning;
        case LifecycleState::VerificationRunning:
            return to == LifecycleState::EvidenceComplete;
        case LifecycleState::EvidenceComplete:
            return to == LifecycleState::AwaitingApproval;
        case LifecycleState::AwaitingApproval:
            return to == LifecycleState::Approved;
        case LifecycleState::Approved:
            return to == LifecycleState::Promoted;
        case LifecycleState::Promoted:
            return false;
    }
    return false;
}

bool LifecycleRecord::transition(LifecycleState next,
                                 const std::string& note,
                                 std::string& error) {
    if (!is_valid_transition(mode, current_state, next)) {
        error = std::string("invalid lifecycle transition in mode '") +
                workflow_mode_name(mode) + "': " +
                lifecycle_state_name(current_state) + " -> " +
                lifecycle_state_name(next);
        return false;
    }
    const std::string now = execution::utc_timestamp_iso8601();
    if (created_at.empty()) created_at = now;
    StateTransitionEvent ev;
    ev.from_state = lifecycle_state_name(current_state);
    ev.to_state = lifecycle_state_name(next);
    ev.timestamp = now;
    ev.note = note;
    history.push_back(std::move(ev));
    current_state = next;
    updated_at = now;
    return true;
}

void LifecycleRecord::record_failure(FailureState failure, const std::string& reason) {
    failure_state = failure;
    failure_reason = reason;
    const std::string now = execution::utc_timestamp_iso8601();
    if (created_at.empty()) created_at = now;
    updated_at = now;
}

bool compute_candidate_id(const std::string& baseline_oid,
                          const git::ChangeSet& cs,
                          std::string& candidate_id_out,
                          std::string& error) {
    std::vector<json::Value> entries;
    entries.reserve(cs.changes.size());
    std::vector<git::FileChange> sorted = cs.changes;
    std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) {
        if (a.path != b.path) return a.path < b.path;
        return a.old_path < b.old_path;
    });
    for (const auto& ch : sorted) {
        entries.push_back(json::Value::make_object({
            {"path", json::Value::make_string(ch.path)},
            {"old_path", json::Value::make_string(ch.old_path)},
            {"type", json::Value::make_string(git::change_type_name(ch.type))},
            {"baseline_oid", json::Value::make_string(ch.baseline_oid)},
            {"candidate_oid", json::Value::make_string(ch.candidate_oid)},
            {"baseline_mode", json::Value::make_string(ch.baseline_mode)},
            {"candidate_mode", json::Value::make_string(ch.candidate_mode)},
            {"is_symlink", json::Value::make_bool(ch.is_symlink)},
            {"untracked", json::Value::make_bool(ch.untracked)},
        }));
    }
    const auto canonical = json::Value::make_object({
        {"baseline_oid", json::Value::make_string(baseline_oid)},
        {"changes", json::Value::make_array(std::move(entries))},
    });
    return evidence::sha256_hex(json::serialize(canonical, false), candidate_id_out, error);
}

bool save_lifecycle_record(const std::string& state_path,
                           const LifecycleRecord& record,
                           std::string& error) {
    std::vector<json::Value> hist;
    hist.reserve(record.history.size());
    for (const auto& ev : record.history) {
        hist.push_back(json::Value::make_object({
            {"from", json::Value::make_string(ev.from_state)},
            {"to", json::Value::make_string(ev.to_state)},
            {"timestamp", json::Value::make_string(ev.timestamp)},
            {"note", json::Value::make_string(ev.note)},
        }));
    }
    const auto obj = json::Value::make_object({
        {"schema_version", json::Value::make_string(record.schema_version)},
        {"mode", json::Value::make_string(workflow_mode_name(record.mode))},
        {"current_state", json::Value::make_string(lifecycle_state_name(record.current_state))},
        {"failure_state", json::Value::make_string(failure_state_name(record.failure_state))},
        {"failure_reason", json::Value::make_string(record.failure_reason)},
        {"run_id", json::Value::make_string(record.run_id)},
        {"baseline_oid", json::Value::make_string(record.baseline_oid)},
        {"candidate_id", json::Value::make_string(record.candidate_id)},
        {"policy_id", json::Value::make_string(record.policy_id)},
        {"manifest_sha256", json::Value::make_string(record.manifest_sha256)},
        {"created_at", json::Value::make_string(record.created_at)},
        {"updated_at", json::Value::make_string(record.updated_at)},
        {"history", json::Value::make_array(std::move(hist))},
    });
    return write_file_atomic_0600(state_path, json::serialize(obj, true), error);
}

bool load_lifecycle_record(const std::string& state_path,
                           LifecycleRecord& out,
                           std::string& error) {
    out = LifecycleRecord{};
    std::string raw;
    if (!read_regular_file(state_path, raw, error)) {
        return false;
    }
    json::Value root;
    if (!json::parse(raw, root, error) || !root.is_object()) {
        if (error.empty()) error = "lifecycle state must be a JSON object";
        return false;
    }
    auto get_str = [&](const char* k, std::string& dst) {
        if (const auto* v = root.find(k); v && v->is_string()) {
            dst = v->string_val;
            return true;
        }
        return false;
    };

    get_str("schema_version", out.schema_version);
    std::string mode_s, state_s, fail_s;
    if (!get_str("mode", mode_s) || !parse_workflow_mode(mode_s, out.mode)) {
        error = "invalid or missing lifecycle mode";
        return false;
    }
    if (!get_str("current_state", state_s) || !parse_lifecycle_state(state_s, out.current_state)) {
        error = "invalid or missing lifecycle current_state";
        return false;
    }
    if (!get_str("failure_state", fail_s) || !parse_failure_state(fail_s, out.failure_state)) {
        error = "invalid or missing lifecycle failure_state";
        return false;
    }
    get_str("failure_reason", out.failure_reason);
    get_str("run_id", out.run_id);
    get_str("baseline_oid", out.baseline_oid);
    get_str("candidate_id", out.candidate_id);
    get_str("policy_id", out.policy_id);
    get_str("manifest_sha256", out.manifest_sha256);
    get_str("created_at", out.created_at);
    get_str("updated_at", out.updated_at);

    if (const auto* h = root.find("history"); h && h->is_array()) {
        for (const auto& item : h->array_val) {
            if (!item.is_object()) continue;
            StateTransitionEvent ev;
            if (const auto* v = item.find("from"); v && v->is_string()) ev.from_state = v->string_val;
            if (const auto* v = item.find("to"); v && v->is_string()) ev.to_state = v->string_val;
            if (const auto* v = item.find("timestamp"); v && v->is_string()) ev.timestamp = v->string_val;
            if (const auto* v = item.find("note"); v && v->is_string()) ev.note = v->string_val;
            out.history.push_back(std::move(ev));
        }
    }
    return true;
}

}  // namespace safebox::lifecycle
