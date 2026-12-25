#include "core/totp.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <array>
#include <cstdio>

namespace gatehouse::core {

std::string Base32Encode(const std::vector<std::uint8_t>& data) {
  static constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  std::string out;
  std::uint32_t buffer = 0;
  unsigned bits = 0;
  for (const std::uint8_t byte : data) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += kAlphabet[(buffer >> bits) & 31u];
    }
  }
  if (bits > 0) out += kAlphabet[(buffer << (5 - bits)) & 31u];
  return out;
}

std::string TotpCode(const std::vector<std::uint8_t>& secret,
                     std::int64_t step) {
  std::array<unsigned char, 8> message{};
  auto rest = static_cast<std::uint64_t>(step);
  for (std::size_t i = message.size(); i-- > 0; rest >>= 8)
    message[i] = static_cast<unsigned char>(rest & 0xffu);
  std::array<unsigned char, EVP_MAX_MD_SIZE> mac{};
  unsigned int size = 0;
  if (HMAC(EVP_sha1(), secret.data(), static_cast<int>(secret.size()),
           message.data(), message.size(), mac.data(), &size) == nullptr ||
      size != 20)
    return {};
  const std::size_t offset = mac[19] & 0x0fu;
  const std::uint32_t number =
      (static_cast<std::uint32_t>(mac[offset] & 0x7fu) << 24) |
      (static_cast<std::uint32_t>(mac[offset + 1]) << 16) |
      (static_cast<std::uint32_t>(mac[offset + 2]) << 8) |
      static_cast<std::uint32_t>(mac[offset + 3]);
  std::array<char, 8> text{};
  std::snprintf(text.data(), text.size(), "%06u", number % 1000000u);
  return text.data();
}

std::optional<std::int64_t> MatchTotp(const std::vector<std::uint8_t>& secret,
                                      std::string_view code, std::int64_t now,
                                      std::int64_t last_step) {
  if (code.size() != 6) return std::nullopt;
  const std::int64_t current = now / 30;
  for (std::int64_t step = current - 1; step <= current + 1; ++step) {
    if (step <= last_step) continue;
    const std::string expected = TotpCode(secret, step);
    if (expected.size() == code.size() &&
        CRYPTO_memcmp(expected.data(), code.data(), code.size()) == 0)
      return step;
  }
  return std::nullopt;
}

}  // namespace gatehouse::core
