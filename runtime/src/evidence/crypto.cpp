#include "safebox/evidence/crypto.hpp"

#include "safebox/unique_fd.hpp"

#include <fcntl.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace safebox::evidence {
namespace {

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;

std::string bytes_to_hex(const unsigned char* data, std::size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0x0F]);
        out.push_back(kHex[data[i] & 0x0F]);
    }
    return out;
}

std::string read_file_bytes(const std::string& path, std::string& error) {
    UniqueFd fd(::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    if (!fd) {
        error = "failed to open " + path + ": " + std::strerror(errno);
        return {};
    }
    struct stat st{};
    if (::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
        error = "path is not a regular file: " + path;
        return {};
    }
    std::string data;
    std::array<char, 8192> buf{};
    for (;;) {
        ssize_t n = ::read(fd.get(), buf.data(), buf.size());
        if (n > 0) {
            data.append(buf.data(), static_cast<std::size_t>(n));
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            error = "read failed for " + path + ": " + std::strerror(errno);
            return {};
        }
        break;
    }
    return data;
}

std::string base64_encode(const unsigned char* data, std::size_t len) {
    const int enc_len = 4 * static_cast<int>((len + 2) / 3);
    std::string out(static_cast<std::size_t>(enc_len), '\0');
    const int actual = EVP_EncodeBlock(
        reinterpret_cast<unsigned char*>(out.data()), data, static_cast<int>(len));
    if (actual < 0) return {};
    out.resize(static_cast<std::size_t>(actual));
    return out;
}

bool base64_decode(const std::string& input, std::vector<unsigned char>& out) {
    std::string cleaned;
    cleaned.reserve(input.size());
    for (char c : input) {
        if (c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
        cleaned.push_back(c);
    }
    if (cleaned.empty() || cleaned.size() % 4 != 0) {
        return false;
    }
    std::size_t pad = 0;
    if (cleaned.size() >= 1 && cleaned[cleaned.size() - 1] == '=') ++pad;
    if (cleaned.size() >= 2 && cleaned[cleaned.size() - 2] == '=') ++pad;

    out.assign((cleaned.size() / 4) * 3, 0);
    const int decoded = EVP_DecodeBlock(
        out.data(),
        reinterpret_cast<const unsigned char*>(cleaned.data()),
        static_cast<int>(cleaned.size()));
    if (decoded < 0) {
        return false;
    }
    if (static_cast<std::size_t>(decoded) < pad) {
        return false;
    }
    out.resize(static_cast<std::size_t>(decoded) - pad);
    return true;
}

}  // namespace

std::string base64_encode_bytes(const std::string& data) {
    if (data.empty()) return {};
    return base64_encode(reinterpret_cast<const unsigned char*>(data.data()), data.size());
}

bool base64_decode_bytes(const std::string& input, std::string& out) {
    if (input.empty()) {
        out.clear();
        return true;
    }
    std::vector<unsigned char> buf;
    if (!base64_decode(input, buf)) {
        return false;
    }
    out.assign(reinterpret_cast<const char*>(buf.data()), buf.size());
    return true;
}

bool sha256_hex(const std::string& data, std::string& hex_out, std::string& error) {
    EvpMdCtxPtr ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx) {
        error = "EVP_MD_CTX_new failed";
        return false;
    }
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(ctx.get(), data.data(), data.size()) != 1 ||
        EVP_DigestFinal_ex(ctx.get(), digest, &digest_len) != 1) {
        error = "OpenSSL SHA-256 digest failed";
        return false;
    }
    hex_out = bytes_to_hex(digest, digest_len);
    return true;
}

bool sha256_file_hex(const std::string& path, std::string& hex_out, std::string& error) {
    UniqueFd fd(::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    if (!fd) {
        error = "failed to open " + path + ": " + std::strerror(errno);
        return false;
    }
    struct stat st{};
    if (::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
        error = "path is not a regular file: " + path;
        return false;
    }
    EvpMdCtxPtr ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        error = "OpenSSL SHA-256 init failed";
        return false;
    }
    std::array<unsigned char, 8192> buf{};
    for (;;) {
        ssize_t n = ::read(fd.get(), buf.data(), buf.size());
        if (n > 0) {
            if (EVP_DigestUpdate(ctx.get(), buf.data(), static_cast<std::size_t>(n)) != 1) {
                error = "OpenSSL SHA-256 update failed";
                return false;
            }
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            error = "read failed for " + path + ": " + std::strerror(errno);
            return false;
        }
        break;
    }
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    if (EVP_DigestFinal_ex(ctx.get(), digest, &digest_len) != 1) {
        error = "OpenSSL SHA-256 finalize failed";
        return false;
    }
    hex_out = bytes_to_hex(digest, digest_len);
    return true;
}

bool ed25519_sign_base64(const std::string& private_key_path,
                         const std::string& data,
                         std::string& sig_base64_out,
                         std::string& pub_pem_out,
                         std::string& error) {
    sig_base64_out.clear();
    pub_pem_out.clear();

    const std::string pem = read_file_bytes(private_key_path, error);
    if (pem.empty()) {
        if (error.empty()) error = "private key file is empty";
        return false;
    }

    BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free);
    if (!bio) {
        error = "BIO_new_mem_buf failed";
        return false;
    }

    EvpPkeyPtr pkey(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr), &EVP_PKEY_free);
    if (!pkey) {
        error = "failed to parse Ed25519 private key from " + private_key_path;
        return false;
    }
    if (EVP_PKEY_id(pkey.get()) != EVP_PKEY_ED25519) {
        error = "signing key must be an Ed25519 private key";
        return false;
    }

    // Export corresponding public key PEM (never private key material).
    BioPtr pub_bio(BIO_new(BIO_s_mem()), &BIO_free);
    if (pub_bio && PEM_write_bio_PUBKEY(pub_bio.get(), pkey.get()) == 1) {
        char* pub_data = nullptr;
        const long pub_len = BIO_get_mem_data(pub_bio.get(), &pub_data);
        if (pub_data != nullptr && pub_len > 0) {
            pub_pem_out.assign(pub_data, static_cast<std::size_t>(pub_len));
        }
    }

    EvpMdCtxPtr ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx) {
        error = "EVP_MD_CTX_new failed";
        return false;
    }
    // Ed25519 requires digest = NULL in EVP_DigestSignInit.
    if (EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
        error = "EVP_DigestSignInit failed for Ed25519";
        return false;
    }
    std::size_t sig_len = 0;
    if (EVP_DigestSign(ctx.get(), nullptr, &sig_len,
                       reinterpret_cast<const unsigned char*>(data.data()), data.size()) != 1) {
        error = "EVP_DigestSign sizing failed";
        return false;
    }
    std::vector<unsigned char> sig(sig_len);
    if (EVP_DigestSign(ctx.get(), sig.data(), &sig_len,
                       reinterpret_cast<const unsigned char*>(data.data()), data.size()) != 1) {
        error = "EVP_DigestSign failed";
        return false;
    }
    sig.resize(sig_len);
    sig_base64_out = base64_encode(sig.data(), sig.size());
    if (sig_base64_out.empty()) {
        error = "base64 encoding failed";
        return false;
    }
    return true;
}

bool ed25519_verify_base64(const std::string& public_key_path,
                           const std::string& data,
                           const std::string& sig_base64,
                           std::string& error) {
    const std::string pem = read_file_bytes(public_key_path, error);
    if (pem.empty()) {
        if (error.empty()) error = "public key file is empty";
        return false;
    }
    BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free);
    if (!bio) {
        error = "BIO_new_mem_buf failed";
        return false;
    }
    EvpPkeyPtr pkey(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr), &EVP_PKEY_free);
    if (!pkey) {
        error = "failed to parse Ed25519 public key from " + public_key_path;
        return false;
    }
    if (EVP_PKEY_id(pkey.get()) != EVP_PKEY_ED25519) {
        error = "verification key must be an Ed25519 public key";
        return false;
    }

    std::vector<unsigned char> sig;
    if (!base64_decode(sig_base64, sig) || sig.size() != 64) {
        error = "invalid Base64 Ed25519 signature format";
        return false;
    }

    EvpMdCtxPtr ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx || EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
        error = "EVP_DigestVerifyInit failed for Ed25519";
        return false;
    }
    const int rc = EVP_DigestVerify(
        ctx.get(), sig.data(), sig.size(),
        reinterpret_cast<const unsigned char*>(data.data()), data.size());
    if (rc != 1) {
        error = "Ed25519 signature verification failed";
        return false;
    }
    return true;
}

}  // namespace safebox::evidence
