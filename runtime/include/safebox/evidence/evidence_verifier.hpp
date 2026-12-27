#pragma once

#include "safebox/evidence/evidence_bundle.hpp"

#include <string>

namespace safebox::evidence {

// Verifies schema version, required fields, completeness, every artifact's
// SHA-256 hash, and (when public_key_path is provided) the detached Ed25519
// signature over manifest.json.
EvidenceVerificationResult verify_evidence_bundle(
    const std::string& evidence_dir,
    const std::string& public_key_path = "");

}  // namespace safebox::evidence
