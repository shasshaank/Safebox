#pragma once

#include <string>

namespace safebox::evidence {

// Computes lowercase hexadecimal SHA-256 digest of bytes using OpenSSL EVP.
bool sha256_hex(const std::string& data, std::string& hex_out, std::string& error);

// Computes lowercase hexadecimal SHA-256 digest of a regular file (O_NOFOLLOW).
bool sha256_file_hex(const std::string& path, std::string& hex_out, std::string& error);

// Base64 helpers backed by OpenSSL EVP.
std::string base64_encode_bytes(const std::string& data);
bool base64_decode_bytes(const std::string& input, std::string& out);

// Signs `data` with a user-supplied PEM Ed25519 private key via OpenSSL EVP.
// Never generates or replaces keys. Returns Base64-encoded signature.
bool ed25519_sign_base64(const std::string& private_key_path,
                         const std::string& data,
                         std::string& sig_base64_out,
                         std::string& pub_pem_out,
                         std::string& error);

// Verifies a Base64-encoded Ed25519 signature over `data` using a PEM public key.
bool ed25519_verify_base64(const std::string& public_key_path,
                           const std::string& data,
                           const std::string& sig_base64,
                           std::string& error);

}  // namespace safebox::evidence
