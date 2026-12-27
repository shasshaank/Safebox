#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace safebox::analysis {

enum class NodeKind {
    Source,
    Test,
    Config,
    Module,
    Package,
    External,
    Unknown,
};

enum class DepType {
    Import,
    RelativeImport,
    DynamicImport,
    ConfigReference,
    Unknown,
};

enum class DepConfidence {
    Resolved,
    Approximate,
    Unresolved,
    Unsupported,
};

[[nodiscard]] const char* node_kind_name(NodeKind kind) noexcept;
[[nodiscard]] const char* dep_type_name(DepType type) noexcept;
[[nodiscard]] const char* dep_confidence_name(DepConfidence confidence) noexcept;

struct GraphNode {
    std::string id;        // Repo-relative path (or "ext:<name>" for external).
    std::string path;      // Repo-relative path (empty for external nodes).
    std::string language;  // "python", "javascript", "typescript", "config", etc.
    NodeKind kind{NodeKind::Unknown};
};

struct DependencyEdge {
    std::string source;
    std::string target;
    DepType type{DepType::Import};
    DepConfidence confidence{DepConfidence::Resolved};
    std::string raw_specifier;
    std::size_t line{0};
};

struct IncompleteAnalysisItem {
    std::string path;
    std::string language;
    std::string reason;
};

struct DependencyGraph {
    std::vector<GraphNode> nodes;
    std::vector<DependencyEdge> edges;
    std::vector<IncompleteAnalysisItem> incomplete_items;

    [[nodiscard]] const GraphNode* find_node(const std::string& id) const noexcept;
    [[nodiscard]] std::vector<std::string> direct_dependencies(const std::string& id) const;
    [[nodiscard]] std::vector<std::string> direct_dependents(const std::string& id) const;
    // BFS over reverse edges (handles cycles deterministically).
    [[nodiscard]] std::vector<std::string> transitive_dependents(
        const std::vector<std::string>& start_ids) const;
    [[nodiscard]] std::vector<DependencyEdge> unresolved_edges() const;
};

// Static dependency graph builder (never executes or imports candidate code).
// Supports Python and basic JS/TS import analysis; reports unsupported languages
// and non-literal dynamic imports in graph.incomplete_items.
DependencyGraph build_dependency_graph(const std::string& repo_root,
                                       const std::vector<std::string>& files,
                                       const std::vector<std::string>& test_patterns);

// Configurable test-file glob matching helper shared with provenance.
[[nodiscard]] std::vector<std::string> default_test_patterns();
[[nodiscard]] bool matches_test_pattern(const std::string& rel_path,
                                        const std::vector<std::string>& patterns);
[[nodiscard]] std::string detect_language(const std::string& rel_path);
[[nodiscard]] bool is_config_file(const std::string& rel_path);

}  // namespace safebox::analysis
