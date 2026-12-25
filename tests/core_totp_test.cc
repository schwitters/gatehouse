#include "core/totp.h"

#include <gtest/gtest.h>

#include <string>

namespace gatehouse::core {
namespace {

const std::string kText = "12345678901234567890";
const std::vector<std::uint8_t> kSecret(kText.begin(), kText.end());

// RFC 6238, appendix B, last six digits.
TEST(TotpTest, KnownCodes) {
  EXPECT_EQ(TotpCode(kSecret, 59 / 30), "287082");
  EXPECT_EQ(TotpCode(kSecret, 1111111109 / 30), "081804");
  EXPECT_EQ(TotpCode(kSecret, 2000000000 / 30), "279037");
  EXPECT_EQ(TotpCode(kSecret, 20000000000 / 30), "353130");
}

// RFC 4648, section 10, without padding.
TEST(TotpTest, Base32) {
  EXPECT_EQ(Base32Encode({}), "");
  EXPECT_EQ(Base32Encode({'f'}), "MY");
  EXPECT_EQ(Base32Encode({'f', 'o', 'o', 'b', 'a'}), "MZXW6YTB");
  EXPECT_EQ(Base32Encode({'f', 'o', 'o', 'b', 'a', 'r'}), "MZXW6YTBOI");
}

TEST(TotpTest, AcceptsOneStepOfClockDifferenceAndNoReplay) {
  constexpr std::int64_t kNow = 2000000000;
  constexpr std::int64_t kStep = kNow / 30;
  for (const std::int64_t offset : {-1, 0, 1})
    EXPECT_EQ(MatchTotp(kSecret, TotpCode(kSecret, kStep + offset), kNow, 0),
              kStep + offset);
  EXPECT_FALSE(MatchTotp(kSecret, TotpCode(kSecret, kStep - 2), kNow, 0));
  EXPECT_FALSE(MatchTotp(kSecret, TotpCode(kSecret, kStep + 2), kNow, 0));
  EXPECT_FALSE(MatchTotp(kSecret, TotpCode(kSecret, kStep), kNow, kStep));
  EXPECT_FALSE(MatchTotp(kSecret, "", kNow, 0));
  EXPECT_FALSE(MatchTotp(kSecret, "27903", kNow, 0));
}

}  // namespace
}  // namespace gatehouse::core
