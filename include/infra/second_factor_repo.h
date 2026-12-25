#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "core/result.h"
#include "infra/sqlite_db.h"

namespace gatehouse::infra {

struct TotpRow {
  std::vector<std::uint8_t> nonce;
  std::vector<std::uint8_t> secret_enc;
  std::int64_t last_step{0};
};

// Second factor of administrators: secrets, recovery codes and the browsers
// that have shown a code.
class SecondFactorRepo final {
 public:
  static constexpr int kMaxFailures = 5;
  static constexpr std::int64_t kLockSeconds = 15 * 60;

  explicit SecondFactorRepo(SqliteDb& db) : db_(db) {}

  [[nodiscard]] core::Result<std::optional<TotpRow>> Get(const std::string& uid);

  // Replaces everything stored for uid, also its sessions.
  [[nodiscard]] core::Result<void> Enroll(
      const std::string& uid, const TotpRow& row, std::int64_t now,
      const std::vector<std::vector<std::uint8_t>>& recovery_hashes);
  // Removes everything stored for uid. False if there was nothing.
  [[nodiscard]] core::Result<bool> Reset(const std::string& uid);

  // Counts an attempt before the code is checked, so parallel requests cannot
  // get more than kMaxFailures. False while uid is locked.
  [[nodiscard]] core::Result<bool> BeginAttempt(const std::string& uid,
                                                std::int64_t now);
  // Uses up a time step and clears the failures. False if it was used before.
  [[nodiscard]] core::Result<bool> AcceptStep(const std::string& uid,
                                              std::int64_t step);
  // Uses up a recovery code and clears the failures. False if unknown.
  [[nodiscard]] core::Result<bool> UseRecoveryCode(
      const std::string& uid, const std::vector<std::uint8_t>& hash);
  [[nodiscard]] core::Result<std::int64_t> CountRecoveryCodes(
      const std::string& uid);

  [[nodiscard]] core::Result<void> InsertSession(
      const std::vector<std::uint8_t>& token_hash, const std::string& uid,
      std::int64_t expires_at);
  // The uid of a valid session, or empty.
  [[nodiscard]] core::Result<std::string> SessionUid(
      const std::vector<std::uint8_t>& token_hash, std::int64_t now);
  [[nodiscard]] core::Result<void> DeleteSession(
      const std::vector<std::uint8_t>& token_hash);
  [[nodiscard]] core::Result<void> DeleteExpired(std::int64_t now);

 private:
  SqliteDb& db_;
};

}  // namespace gatehouse::infra
