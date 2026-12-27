#include "AccessPassword.h"
#include "DirectNetwork.h"
#include "SettingsStore.h"
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <cstdint>

namespace tv::access {
namespace {
constexpr std::string_view kPrefix = "pbkdf2-sha256-600000:";
constexpr ULONGLONG kIterations = 600000;
constexpr size_t kMaxPasswordBytes = 256;
constexpr size_t kSaltLen = settings::kLocalKeyHexLen;

std::string derive(std::string_view password, std::string_view salt) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) return {};
    uint8_t key[32]{};
    const auto status = BCryptDeriveKeyPBKDF2(
        alg, reinterpret_cast<PUCHAR>(const_cast<char*>(password.data())), static_cast<ULONG>(password.size()),
        reinterpret_cast<PUCHAR>(const_cast<char*>(salt.data())), static_cast<ULONG>(salt.size()),
        kIterations, key, sizeof(key), 0);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (status != 0) return {};
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    for (uint8_t b : key) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}
} // namespace

bool isValidPassword(std::string_view password) {
    const auto characters = std::count_if(password.begin(), password.end(),
                                          [](char c) { return (static_cast<unsigned char>(c) & 0xC0) != 0x80; });
    return static_cast<size_t>(characters) >= kMinPasswordLength && password.size() <= kMaxPasswordBytes;
}

std::string hashPassword(std::string_view password) {
    const std::string salt = settings::generateLocalKey();
    if (salt.empty()) return {};
    const std::string key = derive(password, salt);
    if (key.empty()) return {};
    return std::string(kPrefix) + salt + ":" + key;
}

bool passwordMatches(std::string_view password, std::string_view record) {
    if (password.size() > kMaxPasswordBytes || !record.starts_with(kPrefix)) return false;
    record.remove_prefix(kPrefix.size());
    if (record.size() <= kSaltLen + 1 || record[kSaltLen] != ':') return false;
    const std::string key = derive(password, record.substr(0, kSaltLen));
    return !key.empty() && constantTimeEqual(key, record.substr(kSaltLen + 1));
}

} // namespace tv::access
