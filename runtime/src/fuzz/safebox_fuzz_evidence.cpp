#include "safebox/evidence/evidence_verifier.hpp"
#include "safebox/lifecycle/approval.hpp"
#include "safebox/lifecycle/promoter.hpp"

#include <cstdlib>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

void write_bytes(const std::string& path, const std::uint8_t* data, std::size_t size) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return;
    std::size_t off = 0;
    while (off < size) {
        const ssize_t n = ::write(fd, data + off, size - off);
        if (n <= 0) break;
        off += static_cast<std::size_t>(n);
    }
    ::close(fd);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size > 256 * 1024) return 0;

    char tmpl[] = "/tmp/safebox-fuzz-ev-XXXXXX";
    if (!::mkdtemp(tmpl)) return 0;
    const std::string dir = tmpl;

    write_bytes(dir + "/manifest.json", data, size);
    write_bytes(dir + "/approval.json", data, size);
    write_bytes(dir + "/candidate_changes.json", data, size);

    // 1. Evidence bundle verification.
    (void)safebox::evidence::verify_evidence_bundle(dir, "");

    // 2. Approval record parsing.
    {
        safebox::lifecycle::ApprovalRecord rec;
        std::string err;
        (void)safebox::lifecycle::load_approval_record(dir + "/approval.json", rec, err);
    }

    // 3. Promotion preflight validation (must never touch real repositories).
    {
        safebox::lifecycle::PromoteOptions opts;
        opts.evidence_dir = dir;
        opts.repo_path = dir;
        (void)safebox::lifecycle::promote_candidate(opts);
    }

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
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
            "{\"schema_version\":\"1.0\",\"bundle_complete\":true,\"artifacts\":{\"../evil\":\"00\"}}",
            "{\"schema_version\":\"1.0\",\"bundle_complete\":false}",
            "{\"schema_version\":\"99.0\"}",
            "{\"schema_version\":\"1.0\",\"run_id\":\"x\",\"baseline_oid\":\"a\",\"candidate_id\":\"b\",\"policy_id\":\"p\",\"manifest_sha256\":\"m\",\"approver\":\"u\",\"approved_at\":\"t\"}",
        };
        for (const auto& s : seeds) {
            (void)LLVMFuzzerTestOneInput(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
            ++count;
        }
    }
    std::cout << "safebox_fuzz_evidence OK (" << count << " inputs)\n";
    return 0;
}
#endif
