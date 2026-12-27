#include "safebox/lifecycle/snapshot.hpp"
#include "safebox/net/egress_proxy.hpp"
#include "safebox/policy/policy.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size > 16 * 1024) return 0;
    const std::string input(reinterpret_cast<const char*>(data), size);

    (void)safebox::lifecycle::is_safe_repo_rel_path(input);
    (void)safebox::lifecycle::is_safe_symlink_target("src/nested/file.py", input);

    std::string err;
    (void)safebox::policy::is_valid_hostname_pattern(input, false, err);
    (void)safebox::policy::is_valid_hostname_pattern(input, true, err);

    safebox::execution::EgressPolicy ep;
    ep.allowed_hosts = {"api.example.com", "*.trusted.org"};
    std::string norm;
    (void)safebox::net::EgressProxy::is_host_allowed(ep, input, norm);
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
            "", "/", "../etc/passwd", "../../../../etc/shadow",
            "src/../secret", "a/.git/hooks/pre-commit", "src/file\0bad",
            "src/valid.py", "API.EXAMPLE.COM.", "*.trusted.org",
            "evil.trusted.org.attacker.com", "127.0.0.1", "[::1]",
            "user:pass@api.example.com", "https://api.example.com/path",
        };
        for (const auto& s : seeds) {
            (void)LLVMFuzzerTestOneInput(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
            ++count;
        }
    }
    std::cout << "safebox_fuzz_paths OK (" << count << " inputs)\n";
    return 0;
}
#endif
