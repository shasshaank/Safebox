#include "safebox/analysis/dependency_graph.hpp"
#include "safebox/analysis/impact_analyzer.hpp"
#include "safebox/evidence/evidence_builder.hpp"
#include "safebox/evidence/evidence_serializer.hpp"
#include "safebox/evidence/evidence_verifier.hpp"
#include "safebox/execution/test_runner.hpp"
#include "safebox/git/change_set.hpp"
#include "safebox/git/repository.hpp"
#include "safebox/provenance/test_provenance.hpp"
#include "safebox/provenance/verification_plan.hpp"

#include <cstdio>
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
              << "  " << prog << " verify-evidence DIR [--public-key PEM]\n";
}

int cmd_verify(int argc, char* argv[]) {
    std::string repo_path = ".";
    std::string base_ref = "HEAD";
    std::string policy_path;
    std::string evidence_dir;
    std::string signing_key_path;
    std::vector<std::string> test_patterns;

    for (int i = 2; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "--repo" && i + 1 < argc) {
            repo_path = argv[++i];
        } else if (arg == "--base" && i + 1 < argc) {
            base_ref = argv[++i];
        } else if (arg == "--policy" && i + 1 < argc) {
            policy_path = argv[++i];
        } else if (arg == "--evidence-dir" && i + 1 < argc) {
            evidence_dir = argv[++i];
        } else if (arg == "--signing-key" && i + 1 < argc) {
            signing_key_path = argv[++i];
        } else if (arg == "--test-pattern" && i + 1 < argc) {
            test_patterns.emplace_back(argv[++i]);
        } else {
            std::cerr << "Unknown or incomplete option: " << arg << "\n";
            print_usage(argv[0]);
            return 2;
        }
    }

    if (policy_path.empty() || evidence_dir.empty()) {
        std::cerr << "Error: --policy and --evidence-dir are required\n";
        print_usage(argv[0]);
        return 2;
    }

    std::string error;
    safebox::execution::ExecutionPolicy policy;
    if (!safebox::execution::load_execution_policy(policy_path, policy, error)) {
        std::cerr << "Error loading policy: " << error << "\n";
        return 2;
    }

    safebox::git::GitRepository repo;
    if (!safebox::git::GitRepository::open(repo_path, repo, error)) {
        std::cerr << "Error: " << error << "\n";
        return 2;
    }

    safebox::git::ChangeSet cs;
    if (!safebox::git::detect_change_set(repo, base_ref, cs, error)) {
        std::cerr << "Error: " << error << "\n";
        return 2;
    }

    const auto graph = safebox::analysis::build_dependency_graph(
        cs.repo_root, cs.working_files, test_patterns);
    const auto impact = safebox::analysis::analyze_impact(cs, graph);

    safebox::provenance::ProvenanceConfig pcfg;
    pcfg.test_patterns = test_patterns;
    const auto prov = safebox::provenance::classify_test_provenance(cs, pcfg);
    const auto plan = safebox::provenance::build_verification_plan(cs, impact, prov);

    safebox::execution::ExecutionSummary summary;
    const auto results = safebox::execution::execute_verification_plan(
        repo, plan, policy, summary, error);

    const std::string run_id = safebox::evidence::generate_run_id();
    const auto bundle = safebox::evidence::build_evidence_bundle(
        run_id, policy.policy_id, cs, impact, prov, plan, results, summary, /*complete=*/true);

    const auto write_res = safebox::evidence::write_evidence_bundle(
        bundle, evidence_dir, signing_key_path);

    std::cout << "{\n"
              << "  \"ok\": " << (write_res.ok ? "true" : "false") << ",\n"
              << "  \"run_id\": \"" << json_escape(run_id) << "\",\n"
              << "  \"run_status\": \"" << json_escape(bundle.run_status) << "\",\n"
              << "  \"bundle_complete\": " << (write_res.complete ? "true" : "false") << ",\n"
              << "  \"security_enforcement_complete\": " << (bundle.security_enforcement_complete ? "true" : "false") << ",\n"
              << "  \"signed\": " << (write_res.signed_ok ? "true" : "false") << ",\n"
              << "  \"evidence_dir\": \"" << json_escape(evidence_dir) << "\",\n"
              << "  \"manifest_path\": \"" << json_escape(write_res.manifest_path) << "\",\n"
              << "  \"signature_path\": \"" << json_escape(write_res.signature_path) << "\",\n"
              << "  \"manifest_sha256\": \"" << json_escape(write_res.manifest_sha256) << "\",\n"
              << "  \"error\": \"" << json_escape(write_res.error_message) << "\",\n"
              << "  \"summary\": {\n"
              << "    \"total_tests\": " << summary.total << ",\n"
              << "    \"passed_tests\": " << summary.passed << ",\n"
              << "    \"failed_tests\": " << summary.failed << ",\n"
              << "    \"timed_out_tests\": " << summary.timed_out << ",\n"
              << "    \"terminated_tests\": " << summary.terminated << ",\n"
              << "    \"skipped_tests\": " << summary.skipped << ",\n"
              << "    \"infrastructure_errors\": " << summary.infrastructure_errors << ",\n"
              << "    \"independent_baseline_passed\": " << summary.independent_baseline_passed << ",\n"
              << "    \"candidate_authored_passed\": " << summary.candidate_authored_passed << ",\n"
              << "    \"security_enforcement_failures\": " << summary.security_enforcement_failures << "\n"
              << "  }\n"
              << "}\n";

    if (!write_res.ok) {
        return 2;
    }
    if (!signing_key_path.empty() && !write_res.signed_ok) {
        return 2;
    }
    if (summary.infrastructure_errors > 0) {
        return 2;
    }
    if (summary.failed > 0 || summary.timed_out > 0 || summary.terminated > 0 ||
        summary.security_enforcement_failures > 0) {
        return 1;
    }
    return 0;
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
