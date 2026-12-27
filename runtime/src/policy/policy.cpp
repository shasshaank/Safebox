#include "safebox/policy/policy.hpp"

#include "safebox/evidence/crypto.hpp"
#include "safebox/unique_fd.hpp"
#include "safebox/util/json.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace safebox::policy {
namespace {

constexpr std::size_t kMaxPolicyFileBytes = 1024 * 1024;  // 1 MiB

bool is_ip_literal(const std::string& s) noexcept {
    struct in_addr a4{};
    struct in6_addr a6{};
    return ::inet_pton(AF_INET, s.c_str(), &a4) == 1 ||
           ::inet_pton(AF_INET6, s.c_str(), &a6) == 1;
}

bool read_policy_file_safe(const std::string& path, std::string& out, std::string& error) {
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
            if (out.size() + static_cast<std::size_t>(n) > kMaxPolicyFileBytes) {
                error = "policy file exceeds maximum allowed size (1 MiB)";
                return false;
            }
            out.append(buf.data(), static_cast<std::size_t>(n));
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

bool is_safe_abs_path(const std::string& p) noexcept {
    if (p.empty() || p.front() != '/' || p.find('\0') != std::string::npos) return false;
    std::size_t pos = 0;
    while (pos < p.size()) {
        const auto slash = p.find('/', pos);
        const std::string_view seg = (slash == std::string::npos)
            ? std::string_view(p).substr(pos)
            : std::string_view(p).substr(pos, slash - pos);
        if (seg == "..") return false;
        if (slash == std::string::npos) break;
        pos = slash + 1;
    }
    return true;
}

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

json::Value str_vec_json(const std::vector<std::string>& v) {
    std::vector<json::Value> arr;
    arr.reserve(v.size());
    for (const auto& s : v) arr.push_back(json::Value::make_string(s));
    return json::Value::make_array(std::move(arr));
}

json::Value opt_u64_json(const std::optional<std::uint64_t>& v) {
    if (!v.has_value()) return json::Value::make_null();
    return json::Value::make_int(static_cast<std::int64_t>(*v));
}

json::Value policy_to_canonical_json(const execution::ExecutionPolicy& p) {
    std::vector<json::Value> mounts;
    for (const auto& m : p.extra_ro_mounts) {
        mounts.push_back(json::Value::make_object({
            {"allow_exec", json::Value::make_bool(m.allow_exec)},
            {"destination", json::Value::make_string(m.destination)},
            {"source", json::Value::make_string(m.source)},
        }));
    }
    std::vector<json::Value> add_tests;
    for (const auto& t : p.additional_tests) {
        add_tests.push_back(json::Value::make_object({
            {"command", str_vec_json(t.command)},
            {"id", json::Value::make_string(t.id)},
        }));
    }
    std::vector<json::Value> ports;
    std::vector<int> sorted_ports = p.egress.allowed_ports;
    std::sort(sorted_ports.begin(), sorted_ports.end());
    sorted_ports.erase(std::unique(sorted_ports.begin(), sorted_ports.end()), sorted_ports.end());
    for (int port : sorted_ports) {
        ports.push_back(json::Value::make_int(port));
    }
    std::vector<std::string> sorted_hosts = p.egress.allowed_hosts;
    for (auto& h : sorted_hosts) h = to_lower_ascii(h);
    std::sort(sorted_hosts.begin(), sorted_hosts.end());
    sorted_hosts.erase(std::unique(sorted_hosts.begin(), sorted_hosts.end()), sorted_hosts.end());

    return json::Value::make_object({
        {"additional_tests", json::Value::make_array(std::move(add_tests))},
        {"address_space_bytes", opt_u64_json(p.address_space_bytes)},
        {"allow_network", json::Value::make_bool(p.allow_network)},
        {"cgroup_parent", json::Value::make_string(p.cgroup_parent)},
        {"cpu_seconds", opt_u64_json(p.cpu_seconds)},
        {"egress", json::Value::make_object({
            {"allow_ip_literals", json::Value::make_bool(p.egress.allow_ip_literals)},
            {"allow_private_ips", json::Value::make_bool(p.egress.allow_private_ips)},
            {"allowed_hosts", str_vec_json(sorted_hosts)},
            {"allowed_ports", json::Value::make_array(std::move(ports))},
            {"connect_timeout_ms", json::Value::make_int(static_cast<std::int64_t>(p.egress.connect_timeout_ms))},
            {"enabled", json::Value::make_bool(p.egress.enabled)},
            {"max_connections", json::Value::make_int(static_cast<std::int64_t>(p.egress.max_connections))},
            {"max_request_bytes", json::Value::make_int(static_cast<std::int64_t>(p.egress.max_request_bytes))},
            {"max_response_bytes", json::Value::make_int(static_cast<std::int64_t>(p.egress.max_response_bytes))},
            {"request_timeout_ms", json::Value::make_int(static_cast<std::int64_t>(p.egress.request_timeout_ms))},
        })},
        {"enable_cgroups", json::Value::make_bool(p.enable_cgroups)},
        {"env_allowlist", str_vec_json(p.env_allowlist)},
        {"extra_landlock_ro_paths", str_vec_json(p.extra_landlock_ro_paths)},
        {"extra_landlock_rx_paths", str_vec_json(p.extra_landlock_rx_paths)},
        {"extra_ro_mounts", json::Value::make_array(std::move(mounts))},
        {"include_candidate_added", json::Value::make_bool(p.include_candidate_added)},
        {"include_candidate_modified", json::Value::make_bool(p.include_candidate_modified)},
        {"max_core_bytes", opt_u64_json(p.max_core_bytes)},
        {"max_file_size_bytes", opt_u64_json(p.max_file_size_bytes)},
        {"max_open_files", opt_u64_json(p.max_open_files)},
        {"max_output_bytes", json::Value::make_int(static_cast<std::int64_t>(p.max_output_bytes))},
        {"max_pids", opt_u64_json(p.max_pids)},
        {"memory_bytes", opt_u64_json(p.memory_bytes)},
        {"policy_id", json::Value::make_string(p.policy_id)},
        {"require_cgroups", json::Value::make_bool(p.require_cgroups)},
        {"require_isolation", json::Value::make_bool(p.require_isolation)},
        {"schema_version", json::Value::make_string(kPolicySchemaVersion)},
        {"test_command_prefix", str_vec_json(p.test_command_prefix)},
        {"timeout_ms", json::Value::make_int(static_cast<std::int64_t>(p.timeout_ms))},
        {"writable_workspace", json::Value::make_bool(p.writable_workspace)},
    });
}

}  // namespace

bool is_valid_hostname_pattern(const std::string& raw,
                               bool allow_ip_literals,
                               std::string& error) {
    if (raw.empty()) {
        error = "hostname must not be empty";
        return false;
    }
    if (raw.find("://") != std::string::npos || raw.find('/') != std::string::npos ||
        raw.find('@') != std::string::npos || raw.find(' ') != std::string::npos ||
        raw.find(':') != std::string::npos) {
        error = "must be a bare hostname (no scheme, port, userinfo, path, or whitespace): " + raw;
        return false;
    }
    std::string h = to_lower_ascii(raw);
    if (!h.empty() && h.back() == '.') h.pop_back();
    if (h.empty() || h.size() > 253) {
        error = "invalid hostname length: " + raw;
        return false;
    }
    if (h == "*" || h == "localhost") {
        error = "overly broad or prohibited hostname pattern: " + raw;
        return false;
    }
    if (is_ip_literal(h)) {
        if (!allow_ip_literals) {
            error = "IP literal not permitted unless allow_ip_literals=true: " + raw;
            return false;
        }
        return true;
    }
    if (h.rfind("*.", 0) == 0) {
        h = h.substr(2);
        if (h.find('.') == std::string::npos || h.find('*') != std::string::npos) {
            error = "wildcard pattern must be '*.domain.tld' with at least two domain labels: " + raw;
            return false;
        }
    } else if (h.find('*') != std::string::npos) {
        error = "wildcard '*' is only allowed as a leading '*.' prefix: " + raw;
        return false;
    }
    // Validate DNS labels.
    std::size_t pos = 0;
    while (pos <= h.size()) {
        const auto dot = h.find('.', pos);
        const std::string_view label = (dot == std::string::npos)
            ? std::string_view(h).substr(pos)
            : std::string_view(h).substr(pos, dot - pos);
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') {
            error = "invalid DNS label in hostname: " + raw;
            return false;
        }
        for (char c : label) {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
                error = "invalid character in hostname: " + raw;
                return false;
            }
        }
        if (dot == std::string::npos) break;
        pos = dot + 1;
    }
    return true;
}

std::string serialize_canonical_policy(const execution::ExecutionPolicy& policy, bool pretty) {
    return json::serialize(policy_to_canonical_json(policy), pretty);
}

bool compute_policy_sha256(const execution::ExecutionPolicy& policy,
                           std::string& hex_out,
                           std::string& error) {
    return evidence::sha256_hex(serialize_canonical_policy(policy, false), hex_out, error);
}

PolicyValidationResult validate_policy_json(const std::string& raw_json) {
    PolicyValidationResult res;
    execution::ExecutionPolicy& out = res.policy;
    out = execution::ExecutionPolicy{};

    json::Value root;
    std::string err;
    if (!json::parse(raw_json, root, err) || !root.is_object()) {
        res.errors.push_back("$: invalid policy JSON: " +
                             (err.empty() ? "root must be a JSON object" : err));
        return res;
    }

    // Strict allowlist of top-level keys (reject unknown security-sensitive fields).
    static const std::set<std::string> kKnownTopKeys = {
        "schema_version", "policy_id", "test_command_prefix", "additional_tests",
        "env_allowlist", "extra_ro_mounts", "extra_landlock_rx_paths",
        "extra_landlock_ro_paths", "include_candidate_modified",
        "include_candidate_added", "allow_network", "writable_workspace",
        "require_isolation", "enable_cgroups", "require_cgroups",
        "cgroup_parent", "timeout_ms", "max_output_bytes", "memory_bytes",
        "cpu_seconds", "max_pids", "max_open_files", "max_file_size_bytes",
        "max_core_bytes", "address_space_bytes", "egress",
    };
    for (const auto& [k, _] : root.object_val) {
        if (kKnownTopKeys.count(k) == 0) {
            res.errors.push_back("$." + k + ": unknown policy field");
        }
    }

    // Schema version (migrate unversioned legacy policies with warning).
    if (const auto* sv = root.find("schema_version")) {
        if (!sv->is_string()) {
            res.errors.push_back("$.schema_version: must be a string");
        } else if (sv->string_val != kPolicySchemaVersion) {
            res.errors.push_back("$.schema_version: unsupported version '" + sv->string_val +
                                 "' (expected '" + kPolicySchemaVersion + "')");
        } else {
            out.schema_version = sv->string_val;
        }
    } else {
        out.schema_version = kPolicySchemaVersion;
        out.schema_migrated_from_legacy = true;
        res.migrated_from_legacy = true;
        res.warnings.push_back("$.schema_version: omitted; migrated legacy unversioned policy to schema_version '1.0'");
    }

    auto read_bool = [&](const char* k, bool& dst) {
        if (const auto* v = root.find(k)) {
            if (!v->is_bool()) {
                res.errors.push_back(std::string("$.") + k + ": must be a boolean");
            } else {
                dst = v->bool_val;
            }
        }
    };
    auto read_str_arr = [&](const char* k, std::vector<std::string>& dst, bool paths = false) {
        if (const auto* v = root.find(k)) {
            if (!v->is_array()) {
                res.errors.push_back(std::string("$.") + k + ": must be an array of strings");
                return;
            }
            dst.clear();
            for (std::size_t i = 0; i < v->array_val.size(); ++i) {
                const auto& el = v->array_val[i];
                if (!el.is_string() || el.string_val.empty()) {
                    res.errors.push_back(std::string("$.") + k + "[" + std::to_string(i) +
                                         "]: must be a non-empty string");
                    continue;
                }
                if (paths && !is_safe_abs_path(el.string_val)) {
                    res.errors.push_back(std::string("$.") + k + "[" + std::to_string(i) +
                                         "]: must be a safe absolute path without '..'");
                    continue;
                }
                dst.push_back(el.string_val);
            }
        }
    };
    auto read_opt_u64 = [&](const char* k, std::optional<std::uint64_t>& dst,
                            std::uint64_t min_val, std::uint64_t max_val) {
        if (const auto* v = root.find(k)) {
            if (v->is_null()) {
                dst.reset();
            } else if (!v->is_int() || v->int_val < 0) {
                res.errors.push_back(std::string("$.") + k + ": must be a non-negative integer or null");
            } else {
                const auto u = static_cast<std::uint64_t>(v->int_val);
                if (u < min_val || u > max_val) {
                    res.errors.push_back(std::string("$.") + k + ": value " + std::to_string(u) +
                                         " out of range [" + std::to_string(min_val) + ", " +
                                         std::to_string(max_val) + "]");
                } else {
                    dst = u;
                }
            }
        }
    };

    if (const auto* v = root.find("policy_id")) {
        if (!v->is_string() || v->string_val.empty() || v->string_val.size() > 128) {
            res.errors.push_back("$.policy_id: must be a non-empty string (<= 128 chars)");
        } else {
            out.policy_id = v->string_val;
        }
    }

    read_str_arr("test_command_prefix", out.test_command_prefix);
    if (out.test_command_prefix.empty() || !is_safe_abs_path(out.test_command_prefix.front())) {
        res.errors.push_back("$.test_command_prefix[0]: must be an absolute executable path without '..'");
    }

    read_str_arr("env_allowlist", out.env_allowlist);
    for (std::size_t i = 0; i < out.env_allowlist.size(); ++i) {
        if (out.env_allowlist[i].find('=') == std::string::npos ||
            out.env_allowlist[i].front() == '=') {
            res.errors.push_back("$.env_allowlist[" + std::to_string(i) +
                                 "]: must be in KEY=VALUE format");
        }
    }

    read_str_arr("extra_landlock_rx_paths", out.extra_landlock_rx_paths, true);
    read_str_arr("extra_landlock_ro_paths", out.extra_landlock_ro_paths, true);

    if (const auto* v = root.find("extra_ro_mounts")) {
        if (!v->is_array()) {
            res.errors.push_back("$.extra_ro_mounts: must be an array");
        } else {
            static const std::set<std::string> kMountKeys = {"source", "destination", "allow_exec"};
            for (std::size_t i = 0; i < v->array_val.size(); ++i) {
                const auto& item = v->array_val[i];
                const std::string pfx = "$.extra_ro_mounts[" + std::to_string(i) + "]";
                if (!item.is_object()) {
                    res.errors.push_back(pfx + ": must be an object");
                    continue;
                }
                for (const auto& [mk, _] : item.object_val) {
                    if (kMountKeys.count(mk) == 0) {
                        res.errors.push_back(pfx + "." + mk + ": unknown mount field");
                    }
                }
                const auto* src = item.find("source");
                const auto* dst = item.find("destination");
                if (!src || !src->is_string() || !is_safe_abs_path(src->string_val)) {
                    res.errors.push_back(pfx + ".source: must be a safe absolute path");
                    continue;
                }
                if (!dst || !dst->is_string() || !is_safe_abs_path(dst->string_val) ||
                    dst->string_val == "/" || dst->string_val == "/.old_root") {
                    res.errors.push_back(pfx + ".destination: must be a safe non-root absolute path");
                    continue;
                }
                execution::ExtraMount em;
                em.source = src->string_val;
                em.destination = dst->string_val;
                if (const auto* ex = item.find("allow_exec")) {
                    if (!ex->is_bool()) {
                        res.errors.push_back(pfx + ".allow_exec: must be a boolean");
                    } else {
                        em.allow_exec = ex->bool_val;
                    }
                }
                out.extra_ro_mounts.push_back(std::move(em));
            }
        }
    }

    if (const auto* v = root.find("additional_tests")) {
        if (!v->is_array()) {
            res.errors.push_back("$.additional_tests: must be an array");
        } else {
            static const std::set<std::string> kTestKeys = {"id", "command"};
            for (std::size_t i = 0; i < v->array_val.size(); ++i) {
                const auto& item = v->array_val[i];
                const std::string pfx = "$.additional_tests[" + std::to_string(i) + "]";
                if (!item.is_object()) {
                    res.errors.push_back(pfx + ": must be an object");
                    continue;
                }
                for (const auto& [tk, _] : item.object_val) {
                    if (kTestKeys.count(tk) == 0) {
                        res.errors.push_back(pfx + "." + tk + ": unknown additional_tests field");
                    }
                }
                const auto* id = item.find("id");
                const auto* cmd = item.find("command");
                if (!id || !id->is_string() || id->string_val.empty()) {
                    res.errors.push_back(pfx + ".id: must be a non-empty string");
                    continue;
                }
                if (!cmd || !cmd->is_array() || cmd->array_val.empty()) {
                    res.errors.push_back(pfx + ".command: must be a non-empty array of strings");
                    continue;
                }
                execution::ApprovedTestCommand atc;
                atc.id = id->string_val;
                bool cmd_ok = true;
                for (std::size_t j = 0; j < cmd->array_val.size(); ++j) {
                    if (!cmd->array_val[j].is_string() || cmd->array_val[j].string_val.empty()) {
                        res.errors.push_back(pfx + ".command[" + std::to_string(j) + "]: must be non-empty string");
                        cmd_ok = false;
                    } else {
                        atc.command.push_back(cmd->array_val[j].string_val);
                    }
                }
                if (cmd_ok && !is_safe_abs_path(atc.command.front())) {
                    res.errors.push_back(pfx + ".command[0]: must be an absolute path without '..'");
                    cmd_ok = false;
                }
                if (cmd_ok) out.additional_tests.push_back(std::move(atc));
            }
        }
    }

    read_bool("include_candidate_modified", out.include_candidate_modified);
    read_bool("include_candidate_added", out.include_candidate_added);
    read_bool("allow_network", out.allow_network);
    read_bool("writable_workspace", out.writable_workspace);
    read_bool("require_isolation", out.require_isolation);
    read_bool("enable_cgroups", out.enable_cgroups);
    read_bool("require_cgroups", out.require_cgroups);

    if (const auto* v = root.find("cgroup_parent")) {
        if (!v->is_string()) {
            res.errors.push_back("$.cgroup_parent: must be a string");
        } else if (!v->string_val.empty() && !is_safe_abs_path(v->string_val)) {
            res.errors.push_back("$.cgroup_parent: must be empty or a safe absolute path");
        } else {
            out.cgroup_parent = v->string_val;
        }
    }

    if (const auto* v = root.find("timeout_ms")) {
        if (!v->is_int() || v->int_val < 1 || v->int_val > 3600000) {
            res.errors.push_back("$.timeout_ms: must be an integer in [1, 3600000]");
        } else {
            out.timeout_ms = static_cast<std::uint64_t>(v->int_val);
        }
    }
    if (const auto* v = root.find("max_output_bytes")) {
        if (!v->is_int() || v->int_val < 1 || v->int_val > 64 * 1024 * 1024) {
            res.errors.push_back("$.max_output_bytes: must be an integer in [1, 67108864]");
        } else {
            out.max_output_bytes = static_cast<std::size_t>(v->int_val);
        }
    }

    read_opt_u64("memory_bytes", out.memory_bytes, 1024 * 1024, 64ULL * 1024 * 1024 * 1024);
    read_opt_u64("cpu_seconds", out.cpu_seconds, 1, 3600);
    read_opt_u64("max_pids", out.max_pids, 1, 4096);
    read_opt_u64("max_open_files", out.max_open_files, 16, 65536);
    read_opt_u64("max_file_size_bytes", out.max_file_size_bytes, 1, 10ULL * 1024 * 1024 * 1024);
    read_opt_u64("max_core_bytes", out.max_core_bytes, 0, 1024ULL * 1024 * 1024);
    read_opt_u64("address_space_bytes", out.address_space_bytes, 1024 * 1024, 64ULL * 1024 * 1024 * 1024);

    // Optional egress proxy policy.
    if (const auto* ev = root.find("egress")) {
        if (!ev->is_object()) {
            res.errors.push_back("$.egress: must be an object");
        } else {
            static const std::set<std::string> kEgressKeys = {
                "enabled", "allowed_hosts", "allowed_ports", "allow_ip_literals",
                "allow_private_ips", "connect_timeout_ms", "request_timeout_ms",
                "max_request_bytes", "max_response_bytes", "max_connections",
            };
            for (const auto& [ek, _] : ev->object_val) {
                if (kEgressKeys.count(ek) == 0) {
                    res.errors.push_back("$.egress." + ek + ": unknown egress policy field");
                }
            }
            auto ebool = [&](const char* k, bool& dst) {
                if (const auto* v = ev->find(k)) {
                    if (!v->is_bool()) {
                        res.errors.push_back(std::string("$.egress.") + k + ": must be a boolean");
                    } else {
                        dst = v->bool_val;
                    }
                }
            };
            auto eu64 = [&](const char* k, auto& dst, std::uint64_t lo, std::uint64_t hi) {
                if (const auto* v = ev->find(k)) {
                    if (!v->is_int() || v->int_val < 0 ||
                        static_cast<std::uint64_t>(v->int_val) < lo ||
                        static_cast<std::uint64_t>(v->int_val) > hi) {
                        res.errors.push_back(std::string("$.egress.") + k +
                                             ": must be an integer in [" + std::to_string(lo) +
                                             ", " + std::to_string(hi) + "]");
                    } else {
                        dst = static_cast<std::decay_t<decltype(dst)>>(v->int_val);
                    }
                }
            };
            ebool("enabled", out.egress.enabled);
            ebool("allow_ip_literals", out.egress.allow_ip_literals);
            ebool("allow_private_ips", out.egress.allow_private_ips);
            eu64("connect_timeout_ms", out.egress.connect_timeout_ms, 100, 60000);
            eu64("request_timeout_ms", out.egress.request_timeout_ms, 100, 300000);
            eu64("max_request_bytes", out.egress.max_request_bytes, 1024, 64 * 1024 * 1024);
            eu64("max_response_bytes", out.egress.max_response_bytes, 1024, 64 * 1024 * 1024);
            eu64("max_connections", out.egress.max_connections, 1, 512);

            if (const auto* hp = ev->find("allowed_ports")) {
                if (!hp->is_array()) {
                    res.errors.push_back("$.egress.allowed_ports: must be an array of integers");
                } else {
                    out.egress.allowed_ports.clear();
                    for (std::size_t i = 0; i < hp->array_val.size(); ++i) {
                        const auto& p = hp->array_val[i];
                        if (!p.is_int() || p.int_val < 1 || p.int_val > 65535) {
                            res.errors.push_back("$.egress.allowed_ports[" + std::to_string(i) +
                                                 "]: must be an integer in [1, 65535]");
                        } else {
                            out.egress.allowed_ports.push_back(static_cast<int>(p.int_val));
                        }
                    }
                }
            }
            if (const auto* hh = ev->find("allowed_hosts")) {
                if (!hh->is_array()) {
                    res.errors.push_back("$.egress.allowed_hosts: must be an array of hostnames");
                } else {
                    out.egress.allowed_hosts.clear();
                    for (std::size_t i = 0; i < hh->array_val.size(); ++i) {
                        const auto& h = hh->array_val[i];
                        if (!h.is_string()) {
                            res.errors.push_back("$.egress.allowed_hosts[" + std::to_string(i) +
                                                 "]: must be a string");
                            continue;
                        }
                        std::string herr;
                        if (!is_valid_hostname_pattern(h.string_val, out.egress.allow_ip_literals, herr)) {
                            res.errors.push_back("$.egress.allowed_hosts[" + std::to_string(i) +
                                                 "]: " + herr);
                        } else {
                            out.egress.allowed_hosts.push_back(to_lower_ascii(h.string_val));
                        }
                    }
                }
            }
        }
    }

    // Conflict / invariant checks.
    if (out.require_cgroups && !out.enable_cgroups) {
        res.errors.push_back("$.require_cgroups: cannot be true when enable_cgroups is false");
    }
    if (out.egress.enabled && out.allow_network) {
        res.errors.push_back("$.egress.enabled: conflicts with allow_network=true (controlled egress requires isolated network namespace)");
    }
    if (out.egress.enabled && out.egress.allowed_hosts.empty()) {
        res.errors.push_back("$.egress.allowed_hosts: must list at least one approved hostname when egress.enabled=true");
    }
    if (out.egress.enabled && out.egress.allowed_ports.empty()) {
        res.errors.push_back("$.egress.allowed_ports: must list at least one approved port when egress.enabled=true");
    }
    if (out.allow_network) {
        res.warnings.push_back("$.allow_network: true disables network namespace isolation (NOT recommended)");
    }
    if (!out.require_isolation) {
        res.warnings.push_back("$.require_isolation: false weakens mandatory isolation checks");
    }
    if (out.egress.allow_private_ips) {
        res.warnings.push_back("$.egress.allow_private_ips: true allows access to loopback/private/link-local IP ranges");
    }

    if (!res.errors.empty()) {
        res.ok = false;
        return res;
    }

    std::string sha_err;
    if (!compute_policy_sha256(out, out.policy_sha256, sha_err)) {
        res.errors.push_back("failed to compute policy SHA-256: " + sha_err);
        res.ok = false;
        return res;
    }

    res.ok = true;
    res.schema_version = out.schema_version;
    res.policy_id = out.policy_id;
    res.policy_sha256 = out.policy_sha256;
    return res;
}

PolicyValidationResult load_and_validate_policy(const std::string& path) {
    PolicyValidationResult res;
    std::string raw;
    std::string err;
    if (!read_policy_file_safe(path, raw, err)) {
        res.errors.push_back(err);
        return res;
    }
    return validate_policy_json(raw);
}

bool get_policy_template(const std::string& name, std::string& json_out, std::string& error) {
    execution::ExecutionPolicy p;
    p.schema_version = kPolicySchemaVersion;
    p.require_isolation = true;
    p.allow_network = false;
    p.enable_cgroups = true;
    p.require_cgroups = false;

    if (name == "strict-offline") {
        p.policy_id = "strict-offline";
        p.writable_workspace = false;
        p.timeout_ms = 5000;
        p.max_output_bytes = 65536;
        p.memory_bytes = 128 * 1024 * 1024;
        p.cpu_seconds = 5;
        p.max_pids = 32;
        p.max_open_files = 64;
        p.max_file_size_bytes = 1024 * 1024;
        p.max_core_bytes = 0;
        p.egress.enabled = false;
    } else if (name == "local-development") {
        p.policy_id = "local-development";
        p.writable_workspace = true;
        p.timeout_ms = 30000;
        p.max_output_bytes = 512 * 1024;
        p.memory_bytes = 512 * 1024 * 1024;
        p.cpu_seconds = 30;
        p.max_pids = 64;
        p.max_open_files = 256;
        p.max_file_size_bytes = 16 * 1024 * 1024;
        p.max_core_bytes = 0;
        p.egress.enabled = false;
    } else if (name == "remote-agent") {
        p.policy_id = "remote-agent";
        p.writable_workspace = true;
        p.timeout_ms = 60000;
        p.max_output_bytes = 1024 * 1024;
        p.memory_bytes = 512 * 1024 * 1024;
        p.cpu_seconds = 60;
        p.max_pids = 64;
        p.max_open_files = 256;
        p.max_file_size_bytes = 16 * 1024 * 1024;
        p.max_core_bytes = 0;
        p.egress.enabled = true;
        p.egress.allowed_hosts = {"api.example.com"};
        p.egress.allowed_ports = {443};
        p.egress.allow_ip_literals = false;
        p.egress.allow_private_ips = false;
        p.egress.connect_timeout_ms = 5000;
        p.egress.request_timeout_ms = 15000;
        p.egress.max_request_bytes = 1024 * 1024;
        p.egress.max_response_bytes = 4 * 1024 * 1024;
        p.egress.max_connections = 32;
    } else if (name == "test-verification") {
        p.policy_id = "test-verification";
        p.writable_workspace = false;
        p.include_candidate_modified = true;
        p.include_candidate_added = true;
        p.timeout_ms = 15000;
        p.max_output_bytes = 256 * 1024;
        p.memory_bytes = 256 * 1024 * 1024;
        p.cpu_seconds = 15;
        p.max_pids = 64;
        p.max_open_files = 128;
        p.max_file_size_bytes = 8 * 1024 * 1024;
        p.max_core_bytes = 0;
        p.egress.enabled = false;
    } else {
        error = "unknown policy template '" + name +
                "' (expected: strict-offline, local-development, remote-agent, test-verification)";
        return false;
    }
    json_out = serialize_canonical_policy(p, true);
    return true;
}

}  // namespace safebox::policy
