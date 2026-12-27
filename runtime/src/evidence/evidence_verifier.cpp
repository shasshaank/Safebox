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

bool read_regular_file(const std::string& path, std::string& out, std::string& error) {
    UniqueFd fd(::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    if (!fd) {
        error = "missing or unreadable file " + path + ": " + std::strerror(errno);
        return false;
    }
    struct stat st{};
    if (::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
        error = "not a regular file: " + path;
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
            error = "read failed for " + path + ": " + std::strerror(errno);
            return false;
        }
        break;
    }
    return true;
}

bool is_safe_rel_artifact(std::string_view rel) noexcept {
    if (rel.empty() || rel.front() == '/') return false;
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

    const std::string manifest_path = evidence_dir + "/manifest.json";
    std::string manifest_bytes;
    std::string err;
    if (!read_regular_file(manifest_path, manifest_bytes, err)) {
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
        std::string actual_hex;
        if (!sha256_file_hex(evidence_dir + "/" + rel, actual_hex, err)) {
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

    // Verify detached Ed25519 signature if present or requested.
    const std::string sig_path = evidence_dir + "/manifest.sig";
    struct stat sig_st{};
    const bool sig_exists = (::lstat(sig_path.c_str(), &sig_st) == 0);

    if (!public_key_path.empty()) {
        if (!sig_exists) {
            res.signature_status = "missing";
            res.errors.push_back("public key provided but manifest.sig is missing");
        } else {
            std::string sig_b64;
            if (!read_regular_file(sig_path, sig_b64, err)) {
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
