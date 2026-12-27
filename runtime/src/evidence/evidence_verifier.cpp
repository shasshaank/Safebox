#include "safebox/evidence/evidence_verifier.hpp"

#include "safebox/evidence/crypto.hpp"
#include "safebox/unique_fd.hpp"
#include "safebox/util/json.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <string>
#include <string_view>

namespace safebox::evidence {
namespace {

bool read_regular_file_at(int dir_fd, const std::string& rel, std::string& out, std::string& error) {
    // Walk parent directories using O_DIRECTORY | O_NOFOLLOW to prevent symlink substitution.
    UniqueFd cur_fd(::dup(dir_fd));
    if (!cur_fd) {
        error = std::string("dup failed: ") + std::strerror(errno);
        return false;
    }
    std::size_t pos = 0;
    while (true) {
        const auto slash = rel.find('/', pos);
        if (slash == std::string::npos) break;
        const std::string seg = rel.substr(pos, slash - pos);
        const int next_fd = ::openat(cur_fd.get(), seg.c_str(),
                                     O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0) {
            error = "unsafe or missing directory component '" + seg + "' in " + rel + ": " +
                    std::strerror(errno);
            return false;
        }
        cur_fd.reset(next_fd);
        pos = slash + 1;
    }
    const std::string base = rel.substr(pos);
    UniqueFd fd(::openat(cur_fd.get(), base.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    if (!fd) {
        error = "missing or unreadable file " + rel + ": " + std::strerror(errno);
        return false;
    }
    struct stat st{};
    if (::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
        error = "not a regular file: " + rel;
        return false;
    }
    out.clear();
    std::array<char, 8192> buf{};
    for (;;) {
        ssize_t n = ::read(fd.get(), buf.data(), buf.size());
        if (n > 0) {
            out.append(buf.data(), static_cast<std::size_t>(n));
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            error = "read failed for " + rel + ": " + std::strerror(errno);
            return false;
        }
        break;
    }
    return true;
}

bool is_safe_rel_artifact(std::string_view rel) noexcept {
    if (rel.empty() || rel.front() == '/' || rel.find('\0') != std::string_view::npos) return false;
    if (rel.find('\\') != std::string_view::npos) return false;
    std::size_t pos = 0;
    while (pos < rel.size()) {
        const auto slash = rel.find('/', pos);
        const auto seg = (slash == std::string_view::npos) ? rel.substr(pos) : rel.substr(pos, slash - pos);
        if (seg.empty() || seg == "." || seg == "..") return false;
        if (slash == std::string_view::npos) break;
        pos = slash + 1;
    }
    return true;
}

}  // namespace

EvidenceVerificationResult verify_evidence_bundle(const std::string& evidence_dir,
                                                  const std::string& public_key_path) {
    EvidenceVerificationResult res;
    res.signature_status = "unsigned";

    UniqueFd dir_fd(::open(evidence_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!dir_fd) {
        res.errors.push_back("evidence directory missing, not a directory, or is a symlink: " +
                             evidence_dir + " (" + std::strerror(errno) + ")");
        return res;
    }

    std::string manifest_bytes;
    std::string err;
    if (!read_regular_file_at(dir_fd.get(), "manifest.json", manifest_bytes, err)) {
        res.errors.push_back(err);
        return res;
    }

    json::Value manifest;
    if (!json::parse(manifest_bytes, manifest, err) || !manifest.is_object()) {
        res.errors.push_back("invalid manifest.json: " + (err.empty() ? "not an object" : err));
        return res;
    }

    // Check required fields.
    for (const char* req : {"schema_version", "safebox_version", "run_id",
                            "timestamp", "policy_id", "bundle_complete",
                            "run_status", "artifacts", "summary"}) {
        if (!manifest.find(req)) {
            res.errors.push_back(std::string("missing required manifest field: ") + req);
        }
    }
    if (!res.errors.empty()) {
        return res;
    }

    const auto* sv = manifest.find("schema_version");
    if (!sv->is_string()) {
        res.errors.push_back("schema_version must be a string");
        return res;
    }
    res.schema_version = sv->string_val;
    res.schema_supported = (sv->string_val == kEvidenceSchemaVersion);
    if (!res.schema_supported) {
        res.errors.push_back("unsupported evidence schema_version: " + sv->string_val +
                             " (expected " + kEvidenceSchemaVersion + ")");
        return res;
    }

    const auto* rid = manifest.find("run_id");
    const auto* rs = manifest.find("run_status");
    const auto* bc = manifest.find("bundle_complete");
    if (rid->is_string()) res.run_id = rid->string_val;
    if (rs->is_string()) res.run_status = rs->string_val;
    if (!bc->is_bool()) {
        res.errors.push_back("bundle_complete must be a boolean");
        return res;
    }
    res.bundle_complete = bc->bool_val;
    if (!res.bundle_complete) {
        res.errors.push_back("evidence bundle is incomplete (bundle_complete=false)");
        return res;
    }
    res.manifest_valid = true;

    // Verify all referenced artifact SHA-256 digests.
    const auto* artifacts = manifest.find("artifacts");
    if (!artifacts->is_object()) {
        res.errors.push_back("artifacts must be an object");
        return res;
    }
    bool all_hashes_ok = true;
    for (const auto& [rel, expected_val] : artifacts->object_val) {
        if (!is_safe_rel_artifact(rel)) {
            res.errors.push_back("unsafe artifact path in manifest: " + rel);
            all_hashes_ok = false;
            continue;
        }
        if (!expected_val.is_string()) {
            res.errors.push_back("artifact hash must be a string for: " + rel);
            all_hashes_ok = false;
            continue;
        }
        std::string art_bytes;
        std::string actual_hex;
        if (!read_regular_file_at(dir_fd.get(), rel, art_bytes, err) ||
            !sha256_hex(art_bytes, actual_hex, err)) {
            res.errors.push_back("artifact verification failed (" + rel + "): " + err);
            all_hashes_ok = false;
            continue;
        }
        if (actual_hex != expected_val.string_val) {
            res.errors.push_back("artifact SHA-256 mismatch for " + rel);
            all_hashes_ok = false;
        }
    }
    res.artifacts_valid = all_hashes_ok;

    // Verify detached Ed25519 signature if present or requested (anchored at dir_fd).
    struct stat sig_st{};
    const bool sig_exists = (::fstatat(dir_fd.get(), "manifest.sig", &sig_st, AT_SYMLINK_NOFOLLOW) == 0);

    if (!public_key_path.empty()) {
        if (!sig_exists) {
            res.signature_status = "missing";
            res.errors.push_back("public key provided but manifest.sig is missing");
        } else {
            std::string sig_b64;
            if (!read_regular_file_at(dir_fd.get(), "manifest.sig", sig_b64, err)) {
                res.signature_status = "invalid";
                res.errors.push_back(err);
            } else if (!ed25519_verify_base64(public_key_path, manifest_bytes, sig_b64, err)) {
                res.signature_status = "invalid";
                res.errors.push_back(err);
            } else {
                res.signature_status = "valid";
            }
        }
    } else if (sig_exists) {
        res.signature_status = "present_unverified_no_key";
    } else {
        res.signature_status = "unsigned";
    }

    res.ok = res.manifest_valid && res.schema_supported && res.bundle_complete &&
             res.artifacts_valid && res.errors.empty() &&
             (public_key_path.empty() || res.signature_status == "valid");
    return res;
}

}  // namespace safebox::evidence
