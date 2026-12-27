#include "safebox/lifecycle/snapshot.hpp"
#include "safebox/net/egress_proxy.hpp"
#include "safebox/policy/policy.hpp"
#include "safebox/util/json.hpp"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string input(reinterpret_cast<const char*>(data), size);

    // 1. JSON parser
    {
        safebox::json::Value v;
        std::string err;
        (void)safebox::json::parse(input, v, err);
    }
    // 2. Policy validator
    {
        (void)safebox::policy::validate_policy_json(input);
    }
    // 3. Path & symlink validation
    {
        (void)safebox::lifecycle::is_safe_repo_rel_path(input);
        (void)safebox::lifecycle::is_safe_symlink_target("a/b/c.py", input);
    }
    // 4. Egress host allowlist check
    {
        safebox::execution::EgressPolicy ep;
        ep.allowed_hosts = {"api.example.com", "*.trusted.org"};
        std::string norm;
        (void)safebox::net::EgressProxy::is_host_allowed(ep, input, norm);
    }
    return 0;
}

#ifndef SAFEBOX_LIBFUZZER
int main() {
    const std::vector<std::string> corpus = {
        "",
        "{}",
        "{\"schema_version\":\"1.0\"}",
        "{\"schema_version\":\"1.0\",\"schema_version\":\"1.0\"}",
        "{\"a\":\"\\u0000\"}",
        "{\"a\":\"\\uD800\"}",
        "{\"a\":[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]}",
        "../../etc/passwd",
        "/etc/passwd",
        "a/b/../c",
        "a/.git/config",
        "API.EXAMPLE.COM.",
        "sub.trusted.org",
        "evil.trusted.org.attacker.com",
        "127.0.0.1",
        "[::1]",
    };
    for (const auto& s : corpus) {
        (void)LLVMFuzzerTestOneInput(
            reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
    }
    std::cout << "safebox_fuzz corpus OK (" << corpus.size() << " cases)\n";
    return 0;
}
#endif
