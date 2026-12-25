#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace gatehouse::core {

// RFC 4648 base32 without padding.
[[nodiscard]] std::string Base32Encode(const std::vector<std::uint8_t>& data);

// Six-digit code of RFC 6238 (SHA-1, 30 s) for a time step; empty on error.
[[nodiscard]] std::string TotpCode(const std::vector<std::uint8_t>& secret,
                                   std::int64_t step);

// Returns the step whose code matches, allowing clocks to differ by one step.
// Steps up to last_step are used up.
[[nodiscard]] std::optional<std::int64_t> MatchTotp(
    const std::vector<std::uint8_t>& secret, std::string_view code,
    std::int64_t now, std::int64_t last_step);

}  // namespace gatehouse::core
