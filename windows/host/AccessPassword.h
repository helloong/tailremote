#pragma once
#include <string>
#include <string_view>

namespace tv::access {

// The panel checks the same minimum before it sends the password.
inline constexpr size_t kMinPasswordLength = 6;

bool isValidPassword(std::string_view password);

// Salted PBKDF2-HMAC-SHA256 record, or {} when the system crypto fails.
std::string hashPassword(std::string_view password);

// False for a record this version cannot read, so a damaged one keeps viewers out.
bool passwordMatches(std::string_view password, std::string_view record);

} // namespace tv::access
