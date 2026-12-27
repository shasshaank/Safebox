#include "safebox/analysis/dependency_graph.hpp"

#include "safebox/unique_fd.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <map>
#include <queue>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace safebox::analysis {
namespace {

constexpr std::size_t kMaxSourceReadBytes = 2 * 1024 * 1024;

std::string basename_of(std::string_view path) {
    const auto slash = path.rfind('/');
    return std::string(slash == std::string_view::npos ? path : path.substr(slash + 1));
}

std::string dirname_of(std::string_view path) {
    const auto slash = path.rfind('/');
    if (slash == std::string_view::npos) return "";
    return std::string(path.substr(0, slash));
}

std::string extension_of(std::string_view path) {
    const std::string base = basename_of(path);
    const auto dot = base.rfind('.');
    if (dot == std::string_view::npos || dot == 0) return "";
    std::string ext = base.substr(dot);
    std::transform(ext.begin(), ext.end(), ext.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return ext;
}

std::string trim(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
        s.remove_prefix(1);
    }
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
        s.remove_suffix(1);
    }
    return std::string(s);
}

bool glob_match(std::string_view pat, std::string_view text) noexcept {
    std::size_t pi = 0, ti = 0;
    std::size_t star = std::string_view::npos, match = 0;
    while (ti < text.size()) {
        if (pi < pat.size() && (pat[pi] == '?' || pat[pi] == text[ti])) {
            ++pi;
            ++ti;
        } else if (pi < pat.size() && pat[pi] == '*') {
            star = pi++;
            match = ti;
        } else if (star != std::string_view::npos) {
            pi = star + 1;
            ti = ++match;
        } else {
            return false;
        }
    }
    while (pi < pat.size() && pat[pi] == '*') {
        ++pi;
    }
    return pi == pat.size();
}

std::string normalize_rel_path(std::string_view path) {
    std::vector<std::string_view> parts;
    std::size_t pos = 0;
    while (pos < path.size()) {
        while (pos < path.size() && path[pos] == '/') ++pos;
        std::size_t end = pos;
        while (end < path.size() && path[end] != '/') ++end;
        const std::string_view seg = path.substr(pos, end - pos);
        if (seg.empty() || seg == ".") {
            // skip
        } else if (seg == "..") {
            if (!parts.empty()) parts.pop_back();
        } else {
            parts.push_back(seg);
        }
        pos = end;
    }
    std::string out;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) out.push_back('/');
        out.append(parts[i]);
    }
    return out;
}

bool read_file_safe(const std::string& abs_path, std::string& out) {
    out.clear();
    // Never follow symlinks when scanning untrusted repository files.
    UniqueFd fd(::open(abs_path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    if (!fd) return false;
    struct stat st{};
    if (::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) return false;
    if (static_cast<std::size_t>(st.st_size) > kMaxSourceReadBytes) return false;
    char buf[8192];
    for (;;) {
        ssize_t n = ::read(fd.get(), buf, sizeof(buf));
        if (n > 0) {
            out.append(buf, static_cast<std::size_t>(n));
            if (out.size() > kMaxSourceReadBytes) return false;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    return true;
}

std::string resolve_python_module(const std::string& current_file,
                                  int relative_level,
                                  const std::string& module_name,
                                  const std::set<std::string>& file_set) {
    std::vector<std::string> base_dirs;
    if (relative_level > 0) {
        std::string dir = dirname_of(current_file);
        for (int i = 1; i < relative_level; ++i) {
            if (dir.empty()) return "";
            dir = dirname_of(dir);
        }
        base_dirs.push_back(dir);
    } else {
        base_dirs.push_back("");
        base_dirs.push_back("src");
        const std::string cur_dir = dirname_of(current_file);
        if (!cur_dir.empty()) base_dirs.push_back(cur_dir);
    }

    std::string mod_path = module_name;
    std::replace(mod_path.begin(), mod_path.end(), '.', '/');

    for (const auto& base : base_dirs) {
        const std::string prefix = base.empty() ? mod_path
                                                : (mod_path.empty() ? base : base + "/" + mod_path);
        if (prefix.empty()) continue;
        if (file_set.count(prefix + ".py") > 0) return prefix + ".py";
        if (file_set.count(prefix + "/__init__.py") > 0) return prefix + "/__init__.py";
    }
    return "";
}

std::string strip_python_comment_outside_strings(const std::string& line,
                                                 char& triple_quote_state) {
    std::string out;
    out.reserve(line.size());
    bool in_single = false;
    bool in_double = false;
    for (std::size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (triple_quote_state != '\0') {
            if (c == triple_quote_state && i + 2 < line.size() &&
                line[i + 1] == triple_quote_state && line[i + 2] == triple_quote_state) {
                triple_quote_state = '\0';
                i += 2;
            }
            continue;
        }
        if (in_single) {
            out.push_back(c);
            if (c == '\\' && i + 1 < line.size()) {
                out.push_back(line[++i]);
            } else if (c == '\'') {
                in_single = false;
            }
            continue;
        }
        if (in_double) {
            out.push_back(c);
            if (c == '\\' && i + 1 < line.size()) {
                out.push_back(line[++i]);
            } else if (c == '"') {
                in_double = false;
            }
            continue;
        }
        if ((c == '\'' || c == '"') && i + 2 < line.size() &&
            line[i + 1] == c && line[i + 2] == c) {
            triple_quote_state = c;
            i += 2;
            continue;
        }
        if (c == '#') {
            break;
        }
        if (c == '\'') in_single = true;
        if (c == '"') in_double = true;
        out.push_back(c);
    }
    return out;
}

bool extract_string_literal(const std::string& text, std::size_t start, std::string& value_out) {
    while (start < text.size() && std::isspace(static_cast<unsigned char>(text[start]))) {
        ++start;
    }
    if (start >= text.size() || (text[start] != '\'' && text[start] != '"')) {
        return false;
    }
    const char quote = text[start++];
    std::string val;
    while (start < text.size()) {
        if (text[start] == '\\' && start + 1 < text.size()) {
            val.push_back(text[start + 1]);
            start += 2;
            continue;
        }
        if (text[start] == quote) {
            value_out = std::move(val);
            return true;
        }
        val.push_back(text[start++]);
    }
    return false;
}

void parse_python_imports(const std::string& rel_path,
                          const std::string& content,
                          const std::set<std::string>& file_set,
                          DependencyGraph& graph) {
    std::istringstream iss(content);
    std::string raw_line;
    std::size_t line_no = 0;
    char triple_state = '\0';

    std::string pending_stmt;
    std::size_t pending_line = 0;
    int paren_depth = 0;

    auto process_stmt = [&](const std::string& stmt, std::size_t stmt_line) {
        const std::string s = trim(stmt);
        if (s.empty()) return;

        // Dynamic imports: importlib.import_module(...) or __import__(...)
        for (const std::string_view marker : {"import_module(", "__import__("}) {
            std::size_t pos = 0;
            while ((pos = s.find(marker, pos)) != std::string::npos) {
                const std::size_t arg_start = pos + marker.size();
                std::string lit;
                if (extract_string_literal(s, arg_start, lit) && !lit.empty()) {
                    const std::string resolved = resolve_python_module(rel_path, 0, lit, file_set);
                    if (!resolved.empty()) {
                        graph.edges.push_back({rel_path, resolved, DepType::DynamicImport,
                                               DepConfidence::Approximate, lit, stmt_line});
                    } else {
                        graph.edges.push_back({rel_path, "ext:" + lit, DepType::DynamicImport,
                                               DepConfidence::Unresolved, lit, stmt_line});
                    }
                } else {
                    graph.edges.push_back({rel_path, "dynamic:<expr>", DepType::DynamicImport,
                                           DepConfidence::Unresolved, std::string(marker) + "...)",
                                           stmt_line});
                    graph.incomplete_items.push_back({
                        rel_path,
                        "python",
                        "non-literal dynamic import at line " + std::to_string(stmt_line),
                    });
                }
                pos = arg_start;
            }
        }

        // Case 1: "import a, b.c as d"
        if (s.rfind("import ", 0) == 0) {
            std::istringstream parts(s.substr(7));
            std::string item;
            while (std::getline(parts, item, ',')) {
                item = trim(item);
                const auto sp = item.find_first_of(" \t");
                const std::string mod = (sp == std::string::npos) ? item : item.substr(0, sp);
                if (mod.empty()) continue;
                const std::string resolved = resolve_python_module(rel_path, 0, mod, file_set);
                if (!resolved.empty()) {
                    graph.edges.push_back({rel_path, resolved, DepType::Import,
                                           DepConfidence::Resolved, mod, stmt_line});
                } else {
                    graph.edges.push_back({rel_path, "ext:" + mod, DepType::Import,
                                           DepConfidence::Unresolved, mod, stmt_line});
                }
            }
            return;
        }

        // Case 2: "from [.][.]pkg.sub import x, y"
        if (s.rfind("from ", 0) == 0) {
            const std::size_t imp_pos = s.find(" import ");
            if (imp_pos == std::string::npos) return;
            std::string raw_mod = trim(s.substr(5, imp_pos - 5));
            std::string names = trim(s.substr(imp_pos + 8));
            if (!names.empty() && names.front() == '(') names.erase(names.begin());
            if (!names.empty() && names.back() == ')') names.pop_back();

            int rel_level = 0;
            while (rel_level < static_cast<int>(raw_mod.size()) &&
                   raw_mod[static_cast<std::size_t>(rel_level)] == '.') {
                ++rel_level;
            }
            const std::string mod_name = raw_mod.substr(static_cast<std::size_t>(rel_level));
            const DepType dtype = (rel_level > 0) ? DepType::RelativeImport : DepType::Import;

            bool matched_child = false;
            std::istringstream parts(names);
            std::string item;
            while (std::getline(parts, item, ',')) {
                item = trim(item);
                if (item.empty()) continue;
                const auto sp = item.find_first_of(" \t");
                const std::string sym = (sp == std::string::npos) ? item : item.substr(0, sp);
                if (sym.empty() || sym == "*") continue;

                const std::string full_mod = mod_name.empty() ? sym : (mod_name + "." + sym);
                const std::string child_res =
                    resolve_python_module(rel_path, rel_level, full_mod, file_set);
                if (!child_res.empty()) {
                    graph.edges.push_back({rel_path, child_res, dtype,
                                           DepConfidence::Resolved, raw_mod + ":" + sym, stmt_line});
                    matched_child = true;
                }
            }

            if (!mod_name.empty()) {
                const std::string mod_res =
                    resolve_python_module(rel_path, rel_level, mod_name, file_set);
                if (!mod_res.empty()) {
                    graph.edges.push_back({rel_path, mod_res, dtype,
                                           DepConfidence::Resolved, raw_mod, stmt_line});
                } else if (!matched_child) {
                    const DepConfidence conf = (rel_level > 0)
                        ? DepConfidence::Unresolved
                        : DepConfidence::Unresolved;
                    graph.edges.push_back({rel_path, "ext:" + raw_mod, dtype,
                                           conf, raw_mod, stmt_line});
                }
            } else if (!matched_child && rel_level > 0) {
                graph.edges.push_back({rel_path, "ext:" + raw_mod, dtype,
                                       DepConfidence::Unresolved, raw_mod, stmt_line});
            }
        }
    };

    while (std::getline(iss, raw_line)) {
        ++line_no;
        const std::string cleaned = strip_python_comment_outside_strings(raw_line, triple_state);
        const std::string t = trim(cleaned);
        if (paren_depth == 0 && t.empty()) continue;

        if (paren_depth == 0) {
            pending_stmt = t;
            pending_line = line_no;
        } else {
            pending_stmt.push_back(' ');
            pending_stmt += t;
        }
        for (char c : cleaned) {
            if (c == '(') ++paren_depth;
            else if (c == ')' && paren_depth > 0) --paren_depth;
        }
        if (paren_depth == 0) {
            process_stmt(pending_stmt, pending_line);
            pending_stmt.clear();
        }
    }
    if (!pending_stmt.empty()) {
        process_stmt(pending_stmt, pending_line);
    }
}

std::string resolve_js_specifier(const std::string& current_file,
                                 const std::string& spec,
                                 const std::set<std::string>& file_set) {
    if (spec.empty() || spec.front() != '.') {
        return "";
    }
    const std::string base = normalize_rel_path(dirname_of(current_file) + "/" + spec);
    if (file_set.count(base) > 0) return base;
    for (const char* ext : {".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs"}) {
        if (file_set.count(base + ext) > 0) return base + ext;
        if (file_set.count(base + "/index" + ext) > 0) return base + "/index" + ext;
    }
    return "";
}

void parse_js_ts_imports(const std::string& rel_path,
                         const std::string& language,
                         const std::string& content,
                         const std::set<std::string>& file_set,
                         DependencyGraph& graph) {
    std::istringstream iss(content);
    std::string line;
    std::size_t line_no = 0;
    while (std::getline(iss, line)) {
        ++line_no;
        const std::string t = trim(line);
        if (t.rfind("//", 0) == 0) continue;

        auto emit_spec = [&](const std::string& spec, DepType dtype) {
            const std::string resolved = resolve_js_specifier(rel_path, spec, file_set);
            if (!resolved.empty()) {
                graph.edges.push_back({rel_path, resolved, dtype,
                                       DepConfidence::Resolved, spec, line_no});
            } else {
                graph.edges.push_back({rel_path, "ext:" + spec, dtype,
                                       DepConfidence::Unresolved, spec, line_no});
            }
        };

        // import/export ... from "spec"
        const std::size_t from_pos = t.find(" from ");
        if ((t.rfind("import ", 0) == 0 || t.rfind("export ", 0) == 0) &&
            from_pos != std::string::npos) {
            std::string spec;
            if (extract_string_literal(t, from_pos + 6, spec)) {
                emit_spec(spec, spec.rfind(".", 0) == 0 ? DepType::RelativeImport : DepType::Import);
            }
        }
        // require("spec")
        std::size_t req_pos = 0;
        while ((req_pos = t.find("require(", req_pos)) != std::string::npos) {
            std::string spec;
            if (extract_string_literal(t, req_pos + 8, spec)) {
                emit_spec(spec, DepType::Import);
            } else {
                graph.incomplete_items.push_back({
                    rel_path, language,
                    "non-literal require() at line " + std::to_string(line_no),
                });
            }
            req_pos += 8;
        }
        // dynamic import("spec")
        std::size_t dyn_pos = 0;
        while ((dyn_pos = t.find("import(", dyn_pos)) != std::string::npos) {
            std::string spec;
            if (extract_string_literal(t, dyn_pos + 7, spec)) {
                emit_spec(spec, DepType::DynamicImport);
            } else {
                graph.incomplete_items.push_back({
                    rel_path, language,
                    "non-literal dynamic import() at line " + std::to_string(line_no),
                });
            }
            dyn_pos += 7;
        }
    }
}

}  // namespace

const char* node_kind_name(NodeKind kind) noexcept {
    switch (kind) {
        case NodeKind::Source:   return "source";
        case NodeKind::Test:     return "test";
        case NodeKind::Config:   return "config";
        case NodeKind::Module:   return "module";
        case NodeKind::Package:  return "package";
        case NodeKind::External: return "external";
        case NodeKind::Unknown:  return "unknown";
    }
    return "unknown";
}

const char* dep_type_name(DepType type) noexcept {
    switch (type) {
        case DepType::Import:          return "import";
        case DepType::RelativeImport:  return "relative_import";
        case DepType::DynamicImport:   return "dynamic_import";
        case DepType::ConfigReference: return "config_reference";
        case DepType::Unknown:         return "unknown";
    }
    return "unknown";
}

const char* dep_confidence_name(DepConfidence confidence) noexcept {
    switch (confidence) {
        case DepConfidence::Resolved:    return "resolved";
        case DepConfidence::Approximate: return "approximate";
        case DepConfidence::Unresolved:  return "unresolved";
        case DepConfidence::Unsupported: return "unsupported";
    }
    return "unknown";
}

std::vector<std::string> default_test_patterns() {
    return {
        "test_*.py",
        "*_test.py",
        "*.test.js",
        "*.spec.js",
        "*.test.jsx",
        "*.spec.jsx",
        "*.test.ts",
        "*.spec.ts",
        "*.test.tsx",
        "*.spec.tsx",
    };
}

bool matches_test_pattern(const std::string& rel_path,
                          const std::vector<std::string>& patterns) {
    const std::string base = basename_of(rel_path);
    for (const auto& pat : patterns) {
        if (pat.find('/') != std::string::npos) {
            if (glob_match(pat, rel_path)) return true;
        } else {
            if (glob_match(pat, base)) return true;
        }
    }
    return false;
}

std::string detect_language(const std::string& rel_path) {
    if (is_config_file(rel_path)) return "config";
    const std::string ext = extension_of(rel_path);
    if (ext == ".py" || ext == ".pyi") return "python";
    if (ext == ".js" || ext == ".mjs" || ext == ".cjs" || ext == ".jsx") return "javascript";
    if (ext == ".ts" || ext == ".tsx") return "typescript";
    if (ext == ".c") return "c";
    if (ext == ".cc" || ext == ".cpp" || ext == ".cxx" || ext == ".hpp" || ext == ".h") return "cpp";
    if (ext == ".go") return "go";
    if (ext == ".rs") return "rust";
    if (ext == ".java") return "java";
    if (ext == ".rb") return "ruby";
    if (ext == ".sh") return "shell";
    if (ext == ".md" || ext == ".txt" || ext == ".rst") return "docs";
    return "unknown";
}

bool is_config_file(const std::string& rel_path) {
    const std::string base = basename_of(rel_path);
    if (base == "pyproject.toml" || base == "setup.py" || base == "setup.cfg" ||
        base == "package.json" || base == "package-lock.json" ||
        base == "CMakeLists.txt" || base == "Makefile" ||
        base == "pytest.ini" || base == "tox.ini" || base == "conftest.py" ||
        base == "tsconfig.json") {
        return true;
    }
    if (base.rfind("requirements", 0) == 0 && extension_of(base) == ".txt") {
        return true;
    }
    return false;
}

const GraphNode* DependencyGraph::find_node(const std::string& id) const noexcept {
    for (const auto& n : nodes) {
        if (n.id == id) return &n;
    }
    return nullptr;
}

std::vector<std::string> DependencyGraph::direct_dependencies(const std::string& id) const {
    std::set<std::string> out;
    for (const auto& e : edges) {
        if (e.source == id) out.insert(e.target);
    }
    return {out.begin(), out.end()};
}

std::vector<std::string> DependencyGraph::direct_dependents(const std::string& id) const {
    std::set<std::string> out;
    for (const auto& e : edges) {
        if (e.target == id) out.insert(e.source);
    }
    return {out.begin(), out.end()};
}

std::vector<std::string> DependencyGraph::transitive_dependents(
    const std::vector<std::string>& start_ids) const {
    std::map<std::string, std::vector<std::string>> rev;
    for (const auto& e : edges) {
        if (e.confidence == DepConfidence::Resolved || e.confidence == DepConfidence::Approximate) {
            rev[e.target].push_back(e.source);
        }
    }
    std::set<std::string> initial(start_ids.begin(), start_ids.end());
    std::set<std::string> visited(start_ids.begin(), start_ids.end());
    std::queue<std::string> q;
    for (const auto& id : start_ids) {
        q.push(id);
    }
    while (!q.empty()) {
        const std::string cur = q.front();
        q.pop();
        auto it = rev.find(cur);
        if (it == rev.end()) continue;
        for (const auto& dep : it->second) {
            if (visited.insert(dep).second) {
                q.push(dep);
            }
        }
    }
    std::vector<std::string> result;
    for (const auto& id : visited) {
        if (initial.count(id) == 0) {
            result.push_back(id);
        }
    }
    return result;
}

std::vector<DependencyEdge> DependencyGraph::unresolved_edges() const {
    std::vector<DependencyEdge> out;
    for (const auto& e : edges) {
        if (e.confidence == DepConfidence::Unresolved || e.confidence == DepConfidence::Unsupported) {
            out.push_back(e);
        }
    }
    return out;
}

DependencyGraph build_dependency_graph(const std::string& repo_root,
                                       const std::vector<std::string>& files,
                                       const std::vector<std::string>& test_patterns) {
    DependencyGraph graph;
    const auto patterns = test_patterns.empty() ? default_test_patterns() : test_patterns;
    std::set<std::string> file_set(files.begin(), files.end());

    for (const auto& rel : files) {
        GraphNode node;
        node.id = rel;
        node.path = rel;
        node.language = detect_language(rel);
        if (matches_test_pattern(rel, patterns)) {
            node.kind = NodeKind::Test;
        } else if (is_config_file(rel)) {
            node.kind = NodeKind::Config;
        } else if (basename_of(rel) == "__init__.py") {
            node.kind = NodeKind::Package;
        } else if (node.language == "python" || node.language == "javascript" ||
                   node.language == "typescript" || node.language == "c" ||
                   node.language == "cpp" || node.language == "go" ||
                   node.language == "rust" || node.language == "java" ||
                   node.language == "ruby" || node.language == "shell") {
            node.kind = NodeKind::Source;
        } else {
            node.kind = NodeKind::Unknown;
        }
        graph.nodes.push_back(std::move(node));
    }

    for (const auto& node : graph.nodes) {
        if (node.language == "docs" || node.language == "config") {
            continue;
        }
        if (node.language != "python" && node.language != "javascript" &&
            node.language != "typescript") {
            if (node.kind == NodeKind::Source || node.kind == NodeKind::Test) {
                graph.incomplete_items.push_back({
                    node.path,
                    node.language,
                    "static dependency analysis not implemented for language: " + node.language,
                });
            }
            continue;
        }

        std::string content;
        if (!read_file_safe(repo_root + "/" + node.path, content)) {
            graph.incomplete_items.push_back({
                node.path,
                node.language,
                "could not read file safely (symlink, oversized, or inaccessible)",
            });
            continue;
        }

        if (node.language == "python") {
            parse_python_imports(node.path, content, file_set, graph);
        } else {
            parse_js_ts_imports(node.path, node.language, content, file_set, graph);
        }
    }

    std::sort(graph.nodes.begin(), graph.nodes.end(),
              [](const GraphNode& a, const GraphNode& b) { return a.id < b.id; });
    std::sort(graph.edges.begin(), graph.edges.end(),
              [](const DependencyEdge& a, const DependencyEdge& b) {
                  if (a.source != b.source) return a.source < b.source;
                  if (a.target != b.target) return a.target < b.target;
                  return a.line < b.line;
              });
    return graph;
}

}  // namespace safebox::analysis
