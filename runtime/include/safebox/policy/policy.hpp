#pragma once

#include "safebox/execution/execution_result.hpp"

#include <string>
#include <vector>

namespace safebox::policy {

constexpr const char* kPolicySchemaVersion = "1.0";

struct PolicyValidationResult {
    bool ok{false};
    std::string schema_version;
    std::string policy_id;
    std::string policy_sha256;
    bool migrated_from_legacy{false};
    std::vector<std::string> warnings;
    std::vector<std::string> errors;
    execution::ExecutionPolicy policy;
};

// Validates a JSON policy string strictly:
// - Rejects duplicate keys, embedded NUL, surrogates, trailing garbage.
// - Validates schema_version (supports explicit "1.0", migrates unversioned
//   legacy policies with a warning).
// - Rejects unknown fields (including unknown security-sensitive keys) with
//   explicit field paths (e.g. "$.egress.allow_hosts").
// - Validates types, ranges, hostnames, ports, paths, and conflicting settings.
// - Computes deterministic canonical policy_sha256 over normalized JSON.
PolicyValidationResult validate_policy_json(const std::string& raw_json);

// Loads a trusted policy file (O_NOFOLLOW, regular file, bounded size) and
// validates it strictly.
PolicyValidationResult load_and_validate_policy(const std::string& path);

// Returns canonical pretty or compact JSON representation of a normalized policy.
std::string serialize_canonical_policy(const execution::ExecutionPolicy& policy,
                                       bool pretty = true);

// Computes deterministic lowercase hex SHA-256 over the compact canonical policy.
bool compute_policy_sha256(const execution::ExecutionPolicy& policy,
                           std::string& hex_out,
                           std::string& error);

// Returns JSON template for one of:
//   strict-offline | local-development | remote-agent | test-verification
bool get_policy_template(const std::string& name, std::string& json_out, std::string& error);

// Validates a single egress hostname pattern (exact or strict "*.domain.tld").
bool is_valid_hostname_pattern(const std::string& host,
                               bool allow_ip_literals,
                               std::string& error);

}  // namespace safebox::policy
