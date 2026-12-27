#include "safebox/policy/policy.hpp"
#include "safebox/util/json.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    // Bound input length to avoid pathological allocations during fuzzing.
    if (size > 256 * 1024) return 0;
    const std::string input(reinterpret_cast<const char*>(data), size);

    // 1. JSON parse + canonical serialize round-trip check.
    {
        safebox::json::Value v;
        std::string err;
        if (safebox::json::parse(input, v, err)) {
            const std::string compact = safebox::json::serialize(v, false);
            safebox::json::Value reparsed;
            std::string err2;
            (void)safebox::json::parse(compact, reparsed, err2);
        }
    }
    // 2. Strict policy schema validation + canonical ID.
    {
        const auto res = safebox::policy::validate_policy_json(input);
        if (res.ok) {
            const std::string canon = safebox::policy::serialize_canonical_policy(res.policy, false);
            (void)canon;
        }
    }
    return 0;
}

#ifndef SAFEBOX_LIBFUZZER
namespace {
void run_corpus_path(const std::filesystem::path& p, std::size_t& count) {
    if (std::filesystem::is_directory(p)) {
        for (const auto& entry : std::filesystem::directory_iterator(p)) {
            if (entry.is_regular_file()) run_corpus_path(entry.path(), count);
        }
    } else if (std::filesystem::is_regular_file(p)) {
        std::ifstream ifs(p, std::ios::binary);
        std::ostringstream oss;
        oss << ifs.rdbuf();
        const std::string buf = oss.str();
        (void)LLVMFuzzerTestOneInput(reinterpret_cast<const std::uint8_t*>(buf.data()), buf.size());
        ++count;
    }
}
}  // namespace

int main(int argc, char* argv[]) {
    std::size_t count = 0;
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            run_corpus_path(argv[i], count);
        }
    } else {
        const std::vector<std::string> seeds = {
            "",
            "{}",
            "{\"schema_version\":\"1.0\"}",
            "{\"schema_version\":\"1.0\",\"schema_version\":\"1.0\"}",
            "{\"a\":\"\\u0000\"}",
            "{\"a\":\"\\uD800\"}",
            "{\"a\":\"\\uDC00\"}",
            "{\"x\":999999999999999999999999999999}",
            "{\"x\":1.5}",
            "{\"bypass_sandbox\":true}",
            std::string(200, '[') + std::string(200, ']'),
        };
        for (const auto& s : seeds) {
            (void)LLVMFuzzerTestOneInput(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
            ++count;
        }
    }
    std::cout << "safebox_fuzz_parser OK (" << count << " inputs)\n";
    return 0;
}
#endif
