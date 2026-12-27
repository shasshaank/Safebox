#include "safebox/analysis/dependency_graph.hpp"
#include "safebox/analysis/impact_analyzer.hpp"
#include "safebox/evidence/evidence_builder.hpp"
#include "safebox/evidence/evidence_serializer.hpp"
#include "safebox/evidence/evidence_verifier.hpp"
#include "safebox/execution/test_runner.hpp"
#include "safebox/git/change_set.hpp"
#include "safebox/git/repository.hpp"
#include "safebox/lifecycle/approval.hpp"
#include "safebox/lifecycle/promoter.hpp"
#include "safebox/lifecycle/state.hpp"
#include "safebox/lifecycle/wrap.hpp"
#include "safebox/policy/policy.hpp"
#include "safebox/provenance/test_provenance.hpp"
#include "safebox/provenance/verification_plan.hpp"

#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

std::string json_escape(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char c : input) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

void write_str_array(std::ostream& os, const std::vector<std::string>& items) {
    os << "[";
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0) os << ", ";
        os << "\"" << json_escape(items[i]) << "\"";
    }
    os << "]";
}

void write_planned_tests(std::ostream& os,
                         const std::vector<safebox::provenance::PlannedTestItem>& items) {
    os << "[";
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0) os << ", ";
        const auto& t = items[i];
        os << "{\"path\": \"" << json_escape(t.path)
           << "\", \"baseline_path\": \"" << json_escape(t.baseline_path)
           << "\", \"provenance\": \"" << safebox::provenance::provenance_status_name(t.provenance)
           << "\", \"content_changed\": " << (t.content_changed ? "true" : "false")
           << ", \"independent\": " << (t.independent ? "true" : "false")
           << ", \"reason\": \"" << json_escape(t.reason) << "\"}";
    }
    os << "]";
}

void write_edges(std::ostream& os, const std::vector<safebox::analysis::DependencyEdge>& edges) {
    os << "[";
    for (std::size_t i = 0; i < edges.size(); ++i) {
        if (i > 0) os << ", ";
        const auto& e = edges[i];
        os << "{\"source\": \"" << json_escape(e.source)
           << "\", \"target\": \"" << json_escape(e.target)
           << "\", \"type\": \"" << safebox::analysis::dep_type_name(e.type)
           << "\", \"confidence\": \"" << safebox::analysis::dep_confidence_name(e.confidence)
           << "\", \"raw_specifier\": \"" << json_escape(e.raw_specifier)
           << "\", \"line\": " << e.line << "}";
    }
    os << "]";
}

void write_incomplete(std::ostream& os,
                      const std::vector<safebox::analysis::IncompleteAnalysisItem>& items) {
    os << "[";
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0) os << ", ";
        const auto& it = items[i];
        os << "{\"path\": \"" << json_escape(it.path)
           << "\", \"language\": \"" << json_escape(it.language)
           << "\", \"reason\": \"" << json_escape(it.reason) << "\"}";
    }
    os << "]";
}

void print_json(const safebox::git::ChangeSet& cs,
                const safebox::analysis::DependencyGraph& graph,
                const safebox::analysis::ImpactReport& impact,
                const safebox::provenance::ProvenanceReport& prov,
                const safebox::provenance::VerificationPlan& plan) {
    std::cout << "{\n"
              << "  \"repo_root\": \"" << json_escape(cs.repo_root) << "\",\n"
              << "  \"head_oid\": \"" << json_escape(cs.head_oid) << "\",\n"
              << "  \"baseline_ref\": \"" << json_escape(cs.baseline_ref) << "\",\n"
              << "  \"baseline_oid\": \"" << json_escape(cs.baseline_oid) << "\",\n"
              << "  \"change_set\": [\n";
    for (std::size_t i = 0; i < cs.changes.size(); ++i) {
        const auto& ch = cs.changes[i];
        std::cout << "    {\"path\": \"" << json_escape(ch.path)
                  << "\", \"old_path\": \"" << json_escape(ch.old_path)
                  << "\", \"type\": \"" << safebox::git::change_type_name(ch.type)
                  << "\", \"baseline_oid\": \"" << json_escape(ch.baseline_oid)
                  << "\", \"candidate_oid\": \"" << json_escape(ch.candidate_oid)
                  << "\", \"baseline_mode\": \"" << json_escape(ch.baseline_mode)
                  << "\", \"candidate_mode\": \"" << json_escape(ch.candidate_mode)
                  << "\", \"mode_changed\": " << (ch.mode_changed ? "true" : "false")
                  << ", \"staged\": " << (ch.staged ? "true" : "false")
                  << ", \"unstaged\": " << (ch.unstaged ? "true" : "false")
                  << ", \"untracked\": " << (ch.untracked ? "true" : "false")
                  << ", \"is_binary\": " << (ch.is_binary ? "true" : "false")
                  << ", \"is_symlink\": " << (ch.is_symlink ? "true" : "false")
                  << ", \"additions\": " << ch.additions
                  << ", \"deletions\": " << ch.deletions
                  << ", \"rename_score\": " << ch.rename_score << "}"
                  << (i + 1 < cs.changes.size() ? "," : "") << "\n";
    }
    std::cout << "  ],\n"
              << "  \"dependency_graph\": {\n"
              << "    \"node_count\": " << graph.nodes.size() << ",\n"
              << "    \"edges\": ";
    write_edges(std::cout, graph.edges);
    std::cout << "\n  },\n"
              << "  \"impact\": {\n"
              << "    \"analysis_complete\": " << (impact.analysis_complete ? "true" : "false") << ",\n"
              << "    \"directly_changed\": ";
    write_str_array(std::cout, impact.directly_changed);
    std::cout << ",\n    \"directly_affected\": ";
    write_str_array(std::cout, impact.directly_affected);
    std::cout << ",\n    \"transitively_affected\": ";
    write_str_array(std::cout, impact.transitively_affected);
    std::cout << ",\n    \"affected_tests\": ";
    write_str_array(std::cout, impact.affected_tests);
    std::cout << ",\n    \"config_changes\": ";
    write_str_array(std::cout, impact.config_changes);
    std::cout << ",\n    \"unresolved_dependencies\": ";
    write_edges(std::cout, impact.unresolved_dependencies);
    std::cout << ",\n    \"incomplete_analysis\": ";
    write_incomplete(std::cout, impact.incomplete_analysis);
    std::cout << ",\n    \"uncertainty_notes\": ";
    write_str_array(std::cout, impact.uncertainty_notes);
    std::cout << "\n  },\n"
              << "  \"test_provenance\": [\n";
    for (std::size_t i = 0; i < prov.entries.size(); ++i) {
        const auto& e = prov.entries[i];
        std::cout << "    {\"path\": \"" << json_escape(e.path)
                  << "\", \"baseline_path\": \"" << json_escape(e.baseline_path)
                  << "\", \"status\": \"" << safebox::provenance::provenance_status_name(e.status)
                  << "\", \"baseline_oid\": \"" << json_escape(e.baseline_oid)
                  << "\", \"candidate_oid\": \"" << json_escape(e.candidate_oid)
                  << "\", \"content_changed\": " << (e.content_changed ? "true" : "false")
                  << ", \"staged\": " << (e.staged ? "true" : "false")
                  << ", \"unstaged\": " << (e.unstaged ? "true" : "false")
                  << ", \"untracked\": " << (e.untracked ? "true" : "false")
                  << ", \"independent\": " << (e.independent ? "true" : "false")
                  << ", \"trust_note\": \"" << json_escape(e.trust_note) << "\"}"
                  << (i + 1 < prov.entries.size() ? "," : "") << "\n";
    }
    std::cout << "  ],\n"
              << "  \"verification_plan\": {\n"
              << "    \"empty\": " << (plan.empty ? "true" : "false") << ",\n"
              << "    \"analysis_complete\": " << (plan.analysis_complete ? "true" : "false") << ",\n"
              << "    \"tests_executed\": false,\n"
              << "    \"changed_components\": ";
    write_str_array(std::cout, plan.changed_components);
    std::cout << ",\n    \"affected_components\": ";
    write_str_array(std::cout, plan.affected_components);
    std::cout << ",\n    \"recommended_baseline_tests\": ";
    write_planned_tests(std::cout, plan.recommended_baseline_tests);
    std::cout << ",\n    \"candidate_added_tests\": ";
    write_planned_tests(std::cout, plan.candidate_added_tests);
    std::cout << ",\n    \"candidate_modified_tests\": ";
    write_planned_tests(std::cout, plan.candidate_modified_tests);
    std::cout << ",\n    \"deleted_tests\": ";
    write_planned_tests(std::cout, plan.deleted_tests);
    std::cout << ",\n    \"renamed_tests\": ";
    write_planned_tests(std::cout, plan.renamed_tests);
    std::cout << ",\n    \"unknown_provenance_tests\": ";
    write_planned_tests(std::cout, plan.unknown_provenance_tests);
    std::cout << ",\n    \"suggested_additional_tests\": ";
    write_str_array(std::cout, plan.suggested_additional_tests);
    std::cout << ",\n    \"unresolved_dependencies\": ";
    write_edges(std::cout, plan.unresolved_dependencies);
    std::cout << ",\n    \"incomplete_analysis\": ";
    write_incomplete(std::cout, plan.incomplete_analysis);
    std::cout << ",\n    \"uncertainty_warnings\": ";
    write_str_array(std::cout, plan.uncertainty_warnings);
    std::cout << "\n  }\n"
              << "}\n";
}

void print_text(const safebox::git::ChangeSet& cs,
                const safebox::provenance::VerificationPlan& plan) {
    std::cout << "SafeBox Analysis (read-only; no tests executed)\n"
              << "Repository: " << cs.repo_root << "\n"
              << "Baseline:   " << cs.baseline_ref << " (" << cs.baseline_oid << ")\n"
              << "HEAD:       " << (cs.head_oid.empty() ? "<unborn>" : cs.head_oid) << "\n"
              << "Changes:    " << cs.changes.size() << "\n";
    for (const auto& ch : cs.changes) {
        std::cout << "  - [" << safebox::git::change_type_name(ch.type) << "] " << ch.path;
        if (!ch.old_path.empty()) std::cout << " (from " << ch.old_path << ")";
        if (ch.staged) std::cout << " [staged]";
        if (ch.unstaged) std::cout << " [unstaged]";
        if (ch.untracked) std::cout << " [untracked]";
        if (ch.is_binary) std::cout << " [binary]";
        std::cout << "\n";
    }
    std::cout << "Verification Plan (" << (plan.empty ? "empty" : "populated")
              << ", analysis_complete=" << (plan.analysis_complete ? "true" : "false") << "):\n";
    auto dump_section = [](const char* title,
                           const std::vector<safebox::provenance::PlannedTestItem>& items) {
        if (items.empty()) return;
        std::cout << "  " << title << ":\n";
        for (const auto& item : items) {
            std::cout << "    * " << item.path << " — " << item.reason << "\n";
        }
    };
    dump_section("Recommended unchanged baseline tests", plan.recommended_baseline_tests);
    dump_section("Candidate-added tests (not independent)", plan.candidate_added_tests);
    dump_section("Candidate-modified tests (NOT independent)", plan.candidate_modified_tests);
    dump_section("Deleted baseline tests", plan.deleted_tests);
    dump_section("Renamed tests", plan.renamed_tests);
    dump_section("Unknown provenance tests", plan.unknown_provenance_tests);
    if (!plan.uncertainty_warnings.empty()) {
        std::cout << "  Warnings:\n";
        for (const auto& w : plan.uncertainty_warnings) {
            std::cout << "    ! " << w << "\n";
        }
    }
}

void print_usage(const char* prog) {
    std::cerr << "Usage:\n"
              << "  " << prog << " analyze --repo PATH [--base REF] [--format json|text] [--test-pattern GLOB]...\n"
              << "  " << prog << " verify --repo PATH [--base REF] --policy FILE --evidence-dir DIR [--signing-key PEM] [--test-pattern GLOB]...\n"
              << "  " << prog << " wrap --repo PATH [--base REF] --policy FILE --evidence-dir DIR [--signing-key PEM] [--agent-timeout-ms MS] [--test-pattern GLOB]... -- CMD [ARGS...]\n"
              << "  " << prog << " review DIR [--public-key PEM] [--format text|json]\n"
              << "  " << prog << " approve DIR [--public-key PEM] [--require-signature] [--approver NAME] [--approval-file PATH] [--note TEXT]\n"
              << "  " << prog << " promote DIR --repo PATH [--public-key PEM] [--require-signature] [--approval-file PATH]\n"
              << "  " << prog << " policy validate|show|id FILE\n"
              << "  " << prog << " policy defaults\n"
              << "  " << prog << " policy template strict-offline|local-development|remote-agent|test-verification\n"
              << "  " << prog << " verify-evidence DIR [--public-key PEM]\n";
}

void print_wrap_result_json(const safebox::lifecycle::WrapResult& r,
                            const std::string& evidence_dir,
                            bool include_agent) {
    std::cout << "{\n"
              << "  \"ok\": " << (r.ok ? "true" : "false") << ",\n"
              << "  \"run_id\": \"" << json_escape(r.run_id) << "\",\n"
              << "  \"run_status\": \"" << json_escape(r.run_status) << "\",\n"
              << "  \"workflow_mode\": \"" << (include_agent ? "wrap" : "snapshot") << "\",\n"
              << "  \"lifecycle_state\": \"" << safebox::lifecycle::lifecycle_state_name(r.lifecycle_state) << "\",\n"
              << "  \"failure_state\": \"" << safebox::lifecycle::failure_state_name(r.failure_state) << "\",\n"
              << "  \"baseline_oid\": \"" << json_escape(r.baseline_oid) << "\",\n"
              << "  \"candidate_id\": \"" << json_escape(r.candidate_id) << "\",\n"
              << "  \"policy_id\": \"" << json_escape(r.policy_id) << "\",\n"
              << "  \"policy_schema_version\": \"" << json_escape(r.policy_schema_version) << "\",\n"
              << "  \"policy_sha256\": \"" << json_escape(r.policy_sha256) << "\",\n"
              << "  \"egress\": {\n"
              << "    \"enabled\": " << (r.egress_enabled ? "true" : "false") << ",\n"
              << "    \"allowed_connections\": " << r.egress_allowed << ",\n"
              << "    \"denied_connections\": " << r.egress_denied << ",\n"
              << "    \"audit_artifact\": \"" << json_escape(r.egress_audit_artifact) << "\"\n"
              << "  },\n"
              << "  \"bundle_complete\": " << (r.bundle_complete ? "true" : "false") << ",\n"
              << "  \"security_enforcement_complete\": " << (r.security_enforcement_complete ? "true" : "false") << ",\n"
              << "  \"signed\": " << (r.signed_ok ? "true" : "false") << ",\n"
              << "  \"evidence_dir\": \"" << json_escape(evidence_dir) << "\",\n"
              << "  \"manifest_path\": \"" << json_escape(r.manifest_path) << "\",\n"
              << "  \"signature_path\": \"" << json_escape(r.signature_path) << "\",\n"
              << "  \"manifest_sha256\": \"" << json_escape(r.manifest_sha256) << "\",\n"
              << "  \"changes_count\": " << r.changes_count << ",\n"
              << "  \"note\": \"" << json_escape(r.network_note) << "\",\n"
              << "  \"error\": \"" << json_escape(r.error_message) << "\",\n";
    if (include_agent) {
        std::cout << "  \"agent\": {\n"
                  << "    \"executed\": " << (r.agent.executed ? "true" : "false") << ",\n"
                  << "    \"exited\": " << (r.agent.exited ? "true" : "false") << ",\n"
                  << "    \"exit_code\": " << r.agent.exit_code << ",\n"
                  << "    \"signaled\": " << (r.agent.signaled ? "true" : "false") << ",\n"
                  << "    \"term_signal\": " << r.agent.term_signal << ",\n"
                  << "    \"timed_out\": " << (r.agent.timed_out ? "true" : "false") << ",\n"
                  << "    \"duration_ms\": " << r.agent.duration_ms << ",\n"
                  << "    \"security_enforcement_ok\": " << (r.agent.security_enforcement_ok ? "true" : "false") << ",\n"
                  << "    \"stdout_artifact\": \"" << json_escape(r.agent.stdout_artifact) << "\",\n"
                  << "    \"stderr_artifact\": \"" << json_escape(r.agent.stderr_artifact) << "\",\n"
                  << "    \"failure_reason\": \"" << json_escape(r.agent.failure_reason) << "\"\n"
                  << "  },\n";
    }
    std::cout << "  \"summary\": {\n"
              << "    \"total_tests\": " << r.total_tests << ",\n"
              << "    \"passed_tests\": " << r.passed_tests << ",\n"
              << "    \"failed_tests\": " << r.failed_tests << ",\n"
              << "    \"timed_out_tests\": " << r.timed_out_tests << ",\n"
              << "    \"terminated_tests\": " << r.terminated_tests << ",\n"
              << "    \"skipped_tests\": " << r.skipped_tests << ",\n"
              << "    \"infrastructure_errors\": " << r.infrastructure_errors << ",\n"
              << "    \"independent_baseline_passed\": " << r.independent_baseline_passed << ",\n"
              << "    \"candidate_authored_passed\": " << r.candidate_authored_passed << ",\n"
              << "    \"security_enforcement_failures\": " << r.security_enforcement_failures << "\n"
              << "  }\n"
              << "}\n";
}

int cmd_verify(int argc, char* argv[]) {
    safebox::lifecycle::SnapshotVerifyConfig cfg;
    cfg.repo_path = ".";
    cfg.base_ref = "HEAD";

    for (int i = 2; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "--repo" && i + 1 < argc) {
            cfg.repo_path = argv[++i];
        } else if (arg == "--base" && i + 1 < argc) {
            cfg.base_ref = argv[++i];
        } else if (arg == "--policy" && i + 1 < argc) {
            cfg.policy_path = argv[++i];
        } else if (arg == "--evidence-dir" && i + 1 < argc) {
            cfg.evidence_dir = argv[++i];
        } else if (arg == "--signing-key" && i + 1 < argc) {
            cfg.signing_key_path = argv[++i];
        } else if (arg == "--test-pattern" && i + 1 < argc) {
            cfg.test_patterns.emplace_back(argv[++i]);
        } else if (arg == "--snapshot-delay-ms" && i + 1 < argc) {
            cfg.snapshot_delay_ms = static_cast<std::uint64_t>(std::strtoull(argv[++i], nullptr, 10));
        } else {
            std::cerr << "Unknown or incomplete option: " << arg << "\n";
            print_usage(argv[0]);
            return 2;
        }
    }

    if (cfg.policy_path.empty() || cfg.evidence_dir.empty()) {
        std::cerr << "Error: --policy and --evidence-dir are required\n";
        print_usage(argv[0]);
        return 2;
    }

    const auto res = safebox::lifecycle::run_snapshot_verification(cfg);
    print_wrap_result_json(res, cfg.evidence_dir, false);
    return res.recommended_exit_code;
}

int cmd_wrap(int argc, char* argv[]) {
    safebox::lifecycle::WrapConfig cfg;
    cfg.repo_path = ".";
    cfg.base_ref = "HEAD";

    int i = 2;
    for (; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "--") {
            ++i;
            break;
        } else if (arg == "--repo" && i + 1 < argc) {
            cfg.repo_path = argv[++i];
        } else if (arg == "--base" && i + 1 < argc) {
            cfg.base_ref = argv[++i];
        } else if (arg == "--policy" && i + 1 < argc) {
            cfg.policy_path = argv[++i];
        } else if (arg == "--evidence-dir" && i + 1 < argc) {
            cfg.evidence_dir = argv[++i];
        } else if (arg == "--signing-key" && i + 1 < argc) {
            cfg.signing_key_path = argv[++i];
        } else if (arg == "--agent-timeout-ms" && i + 1 < argc) {
            cfg.agent_timeout_ms = static_cast<std::uint64_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (arg == "--test-pattern" && i + 1 < argc) {
            cfg.test_patterns.emplace_back(argv[++i]);
        } else {
            std::cerr << "Unknown or incomplete option: " << arg << "\n";
            print_usage(argv[0]);
            return 2;
        }
    }
    for (; i < argc; ++i) {
        cfg.agent_command.emplace_back(argv[i]);
    }
    if (cfg.policy_path.empty() || cfg.evidence_dir.empty() || cfg.agent_command.empty()) {
        std::cerr << "Error: --policy, --evidence-dir, and '-- <agent-cmd>...' are required\n";
        print_usage(argv[0]);
        return 2;
    }

    const auto res = safebox::lifecycle::run_wrapped_agent(cfg);
    print_wrap_result_json(res, cfg.evidence_dir, true);
    return res.recommended_exit_code;
}

int cmd_review(int argc, char* argv[]) {
    if (argc < 3) {
        print_usage(argv[0]);
        return 2;
    }
    std::string evidence_dir = argv[2];
    std::string public_key_path;
    std::string format = "text";
    for (int i = 3; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "--public-key" && i + 1 < argc) {
            public_key_path = argv[++i];
        } else if (arg == "--format" && i + 1 < argc) {
            format = argv[++i];
        } else {
            std::cerr << "Unknown or incomplete option: " << arg << "\n";
            print_usage(argv[0]);
            return 2;
        }
    }
    safebox::lifecycle::ReviewSummary summary;
    std::string err;
    if (!safebox::lifecycle::review_evidence(evidence_dir, public_key_path, summary, err)) {
        std::cerr << "Error: " << err << "\n";
        return 1;
    }
    if (format == "json") {
        std::cout << "{\n"
                  << "  \"evidence_valid\": " << (summary.evidence_valid ? "true" : "false") << ",\n"
                  << "  \"run_id\": \"" << json_escape(summary.run_id) << "\",\n"
                  << "  \"workflow_mode\": \"" << json_escape(summary.workflow_mode) << "\",\n"
                  << "  \"lifecycle_state\": \"" << json_escape(summary.lifecycle_state) << "\",\n"
                  << "  \"failure_state\": \"" << json_escape(summary.failure_state) << "\",\n"
                  << "  \"baseline_oid\": \"" << json_escape(summary.baseline_oid) << "\",\n"
                  << "  \"candidate_id\": \"" << json_escape(summary.candidate_id) << "\",\n"
                  << "  \"policy_id\": \"" << json_escape(summary.policy_id) << "\",\n"
                  << "  \"manifest_sha256\": \"" << json_escape(summary.manifest_sha256) << "\",\n"
                  << "  \"changes_count\": " << summary.changes_count << ",\n"
                  << "  \"affected_components\": " << summary.direct_impact_count << ",\n"
                  << "  \"analysis_complete\": " << (summary.analysis_complete ? "true" : "false") << ",\n"
                  << "  \"uncertainty_warnings_count\": " << summary.uncertainty_warnings_count << ",\n"
                  << "  \"total_tests\": " << summary.total_tests << ",\n"
                  << "  \"independent_baseline_passed\": " << summary.independent_baseline_passed << ",\n"
                  << "  \"candidate_authored_passed\": " << summary.candidate_authored_passed << ",\n"
                  << "  \"failed_tests\": " << summary.failed_tests << ",\n"
                  << "  \"skipped_tests\": " << summary.skipped_tests << ",\n"
                  << "  \"timed_out_tests\": " << summary.timed_out_tests << ",\n"
                  << "  \"terminated_tests\": " << summary.terminated_tests << ",\n"
                  << "  \"infrastructure_errors\": " << summary.infrastructure_errors << ",\n"
                  << "  \"security_enforcement_complete\": " << (summary.security_enforcement_complete ? "true" : "false") << ",\n"
                  << "  \"security_enforcement_failures\": " << summary.security_enforcement_failures << ",\n"
                  << "  \"signature_status\": \"" << json_escape(summary.signature_status) << "\",\n"
                  << "  \"run_status\": \"" << json_escape(summary.run_status) << "\",\n"
                  << "  \"approved\": " << (summary.approved ? "true" : "false") << ",\n"
                  << "  \"approver\": \"" << json_escape(summary.approver) << "\",\n"
                  << "  \"approved_at\": \"" << json_escape(summary.approved_at) << "\",\n"
                  << "  \"warnings\": ";
        write_str_array(std::cout, summary.warnings);
        std::cout << ",\n  \"errors\": ";
        write_str_array(std::cout, summary.errors);
        std::cout << "\n}\n";
    } else {
        std::cout << safebox::lifecycle::format_review_text(summary);
    }
    return summary.evidence_valid ? 0 : 1;
}

int cmd_approve(int argc, char* argv[]) {
    if (argc < 3) {
        print_usage(argv[0]);
        return 2;
    }
    safebox::lifecycle::ApproveOptions opts;
    opts.evidence_dir = argv[2];
    for (int i = 3; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "--public-key" && i + 1 < argc) {
            opts.public_key_path = argv[++i];
        } else if (arg == "--require-signature") {
            opts.require_signature = true;
        } else if (arg == "--approver" && i + 1 < argc) {
            opts.approver = argv[++i];
        } else if (arg == "--approval-file" && i + 1 < argc) {
            opts.approval_file = argv[++i];
        } else if (arg == "--note" && i + 1 < argc) {
            opts.note = argv[++i];
        } else {
            std::cerr << "Unknown or incomplete option: " << arg << "\n";
            print_usage(argv[0]);
            return 2;
        }
    }
    safebox::lifecycle::ApproveResult res;
    const bool ok = safebox::lifecycle::approve_evidence(opts, res);
    std::cout << "{\n"
              << "  \"ok\": " << (ok ? "true" : "false") << ",\n"
              << "  \"approval_path\": \"" << json_escape(res.approval_path) << "\",\n"
              << "  \"run_id\": \"" << json_escape(res.record.run_id) << "\",\n"
              << "  \"baseline_oid\": \"" << json_escape(res.record.baseline_oid) << "\",\n"
              << "  \"candidate_id\": \"" << json_escape(res.record.candidate_id) << "\",\n"
              << "  \"manifest_sha256\": \"" << json_escape(res.record.manifest_sha256) << "\",\n"
              << "  \"signature_verified\": " << (res.record.signature_verified ? "true" : "false") << ",\n"
              << "  \"signature_status\": \"" << json_escape(res.record.signature_status) << "\",\n"
              << "  \"error\": \"" << json_escape(res.error_message) << "\"\n"
              << "}\n";
    return ok ? 0 : 1;
}

int cmd_promote(int argc, char* argv[]) {
    if (argc < 3) {
        print_usage(argv[0]);
        return 2;
    }
    safebox::lifecycle::PromoteOptions opts;
    opts.evidence_dir = argv[2];
    for (int i = 3; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "--repo" && i + 1 < argc) {
            opts.repo_path = argv[++i];
        } else if (arg == "--public-key" && i + 1 < argc) {
            opts.public_key_path = argv[++i];
        } else if (arg == "--require-signature") {
            opts.require_signature = true;
        } else if (arg == "--approval-file" && i + 1 < argc) {
            opts.approval_file = argv[++i];
        } else {
            std::cerr << "Unknown or incomplete option: " << arg << "\n";
            print_usage(argv[0]);
            return 2;
        }
    }
    if (opts.repo_path.empty()) {
        std::cerr << "Error: --repo is required for promote\n";
        print_usage(argv[0]);
        return 2;
    }
    const auto res = safebox::lifecycle::promote_candidate(opts);
    std::cout << "{\n"
              << "  \"ok\": " << (res.ok ? "true" : "false") << ",\n"
              << "  \"failure_state\": \"" << safebox::lifecycle::failure_state_name(res.failure_state) << "\",\n"
              << "  \"run_id\": \"" << json_escape(res.run_id) << "\",\n"
              << "  \"baseline_oid\": \"" << json_escape(res.baseline_oid) << "\",\n"
              << "  \"candidate_id\": \"" << json_escape(res.candidate_id) << "\",\n"
              << "  \"applied_changes\": " << res.applied_changes << ",\n"
              << "  \"applied_paths\": ";
    write_str_array(std::cout, res.applied_paths);
    std::cout << ",\n  \"rolled_back\": " << (res.rolled_back ? "true" : "false") << ",\n"
              << "  \"error\": \"" << json_escape(res.error_message) << "\"\n"
              << "}\n";
    return res.ok ? 0 : 1;
}

int cmd_policy(int argc, char* argv[]) {
    if (argc < 3) {
        print_usage(argv[0]);
        return 2;
    }
    const std::string_view sub = argv[2];
    if (sub == "defaults") {
        safebox::execution::ExecutionPolicy def;
        std::cout << safebox::policy::serialize_canonical_policy(def, true);
        return 0;
    }
    if (sub == "template") {
        if (argc < 4) {
            std::cerr << "Error: policy template requires a template name\n";
            return 2;
        }
        std::string json_out, err;
        if (!safebox::policy::get_policy_template(argv[3], json_out, err)) {
            std::cerr << "Error: " << err << "\n";
            return 2;
        }
        std::cout << json_out;
        return 0;
    }
    if (sub == "validate" || sub == "show" || sub == "id") {
        if (argc < 4) {
            std::cerr << "Error: policy " << sub << " requires a policy file path\n";
            return 2;
        }
        const auto res = safebox::policy::load_and_validate_policy(argv[3]);
        if (sub == "validate") {
            std::cout << "{\n"
                      << "  \"ok\": " << (res.ok ? "true" : "false") << ",\n"
                      << "  \"schema_version\": \"" << json_escape(res.schema_version) << "\",\n"
                      << "  \"policy_id\": \"" << json_escape(res.policy_id) << "\",\n"
                      << "  \"policy_sha256\": \"" << json_escape(res.policy_sha256) << "\",\n"
                      << "  \"migrated_from_legacy\": " << (res.migrated_from_legacy ? "true" : "false") << ",\n"
                      << "  \"warnings\": ";
            write_str_array(std::cout, res.warnings);
            std::cout << ",\n  \"errors\": ";
            write_str_array(std::cout, res.errors);
            std::cout << "\n}\n";
            return res.ok ? 0 : 1;
        }
        if (!res.ok) {
            for (const auto& e : res.errors) {
                std::cerr << "Error: " << e << "\n";
            }
            return 1;
        }
        if (sub == "id") {
            std::cout << res.policy_sha256 << "\n";
            return 0;
        }
        std::cout << safebox::policy::serialize_canonical_policy(res.policy, true);
        return 0;
    }
    std::cerr << "Unknown policy subcommand: " << sub << "\n";
    print_usage(argv[0]);
    return 2;
}

int cmd_verify_evidence(int argc, char* argv[]) {
    if (argc < 3) {
        print_usage(argv[0]);
        return 2;
    }
    std::string evidence_dir = argv[2];
    std::string public_key_path;
    for (int i = 3; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "--public-key" && i + 1 < argc) {
            public_key_path = argv[++i];
        } else {
            std::cerr << "Unknown or incomplete option: " << arg << "\n";
            print_usage(argv[0]);
            return 2;
        }
    }

    const auto res = safebox::evidence::verify_evidence_bundle(evidence_dir, public_key_path);
    std::cout << "{\n"
              << "  \"ok\": " << (res.ok ? "true" : "false") << ",\n"
              << "  \"manifest_valid\": " << (res.manifest_valid ? "true" : "false") << ",\n"
              << "  \"schema_supported\": " << (res.schema_supported ? "true" : "false") << ",\n"
              << "  \"schema_version\": \"" << json_escape(res.schema_version) << "\",\n"
              << "  \"bundle_complete\": " << (res.bundle_complete ? "true" : "false") << ",\n"
              << "  \"artifacts_valid\": " << (res.artifacts_valid ? "true" : "false") << ",\n"
              << "  \"signature_status\": \"" << json_escape(res.signature_status) << "\",\n"
              << "  \"run_id\": \"" << json_escape(res.run_id) << "\",\n"
              << "  \"run_status\": \"" << json_escape(res.run_status) << "\",\n"
              << "  \"trust_disclaimer\": \"" << json_escape(res.trust_disclaimer) << "\",\n"
              << "  \"errors\": ";
    write_str_array(std::cout, res.errors);
    std::cout << "\n}\n";
    return res.ok ? 0 : 1;
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc < 2 || std::string_view(argv[1]) == "--help" || std::string_view(argv[1]) == "-h") {
        print_usage(argv[0]);
        return argc < 2 ? 2 : 0;
    }
    const std::string_view cmd = argv[1];
    if (cmd == "verify") {
        return cmd_verify(argc, argv);
    }
    if (cmd == "wrap") {
        return cmd_wrap(argc, argv);
    }
    if (cmd == "review") {
        return cmd_review(argc, argv);
    }
    if (cmd == "approve") {
        return cmd_approve(argc, argv);
    }
    if (cmd == "promote") {
        return cmd_promote(argc, argv);
    }
    if (cmd == "policy") {
        return cmd_policy(argc, argv);
    }
    if (cmd == "verify-evidence") {
        return cmd_verify_evidence(argc, argv);
    }
    if (cmd != "analyze") {
        std::cerr << "Unknown command: " << cmd << "\n";
        print_usage(argv[0]);
        return 2;
    }

    std::string repo_path = ".";
    std::string base_ref = "HEAD";
    std::string format = "json";
    std::vector<std::string> test_patterns;

    for (int i = 2; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "--repo" && i + 1 < argc) {
            repo_path = argv[++i];
        } else if (arg == "--base" && i + 1 < argc) {
            base_ref = argv[++i];
        } else if (arg == "--format" && i + 1 < argc) {
            format = argv[++i];
        } else if (arg == "--test-pattern" && i + 1 < argc) {
            test_patterns.emplace_back(argv[++i]);
        } else {
            std::cerr << "Unknown or incomplete option: " << arg << "\n";
            print_usage(argv[0]);
            return 2;
        }
    }

    if (format != "json" && format != "text") {
        std::cerr << "Invalid --format value (expected json or text): " << format << "\n";
        return 2;
    }

    safebox::git::GitRepository repo;
    std::string error;
    if (!safebox::git::GitRepository::open(repo_path, repo, error)) {
        std::cerr << "Error: " << error << "\n";
        return 1;
    }

    safebox::git::ChangeSet cs;
    if (!safebox::git::detect_change_set(repo, base_ref, cs, error)) {
        std::cerr << "Error: " << error << "\n";
        return 1;
    }

    const auto graph = safebox::analysis::build_dependency_graph(
        cs.repo_root, cs.working_files, test_patterns);
    const auto impact = safebox::analysis::analyze_impact(cs, graph);

    safebox::provenance::ProvenanceConfig pcfg;
    pcfg.test_patterns = test_patterns;
    const auto prov = safebox::provenance::classify_test_provenance(cs, pcfg);
    const auto plan = safebox::provenance::build_verification_plan(cs, impact, prov);

    if (format == "json") {
        print_json(cs, graph, impact, prov, plan);
    } else {
        print_text(cs, plan);
    }
    return 0;
}
