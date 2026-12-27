#pragma once

#include "safebox/evidence/evidence_bundle.hpp"

#include <string>

namespace safebox::evidence {

// Writes an evidence bundle to `evidence_dir` with restrictive permissions
// (dir 0700, files 0400 after finalization).
//
// Writes an incomplete marker manifest first so interrupted runs are never
// mistaken for complete bundles. If `signing_key_path` is non-empty and the
// bundle is complete, signs the canonical bytes of manifest.json with Ed25519
// and writes detached manifest.sig. Never writes private key material.
EvidenceWriteResult write_evidence_bundle(const EvidenceBundle& bundle,
                                          const std::string& evidence_dir,
                                          const std::string& signing_key_path = "");

}  // namespace safebox::evidence
